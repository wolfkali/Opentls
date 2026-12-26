//! Kernel TLS offload without the kernel: the exported states drive a
//! user-space stand-in for the kernel (one record layer per direction,
//! rebuilt from [`KtlsKeys`] alone, rekeyed by [`KtlsTx::Rekey`] /
//! `take_ktls_rx_rekey`, records split by content type as the kernel
//! delivers them), facing a peer that stays in user space. Covers the three
//! AEADs in TLS 1.3 and 1.2, large transfers, `KeyUpdate` in both directions,
//! `NewSessionTicket` after the offload, `close_notify`, refused records and
//! the export refusals. The real kernel path is `tests/ktls.rs` (skipped
//! without the `tls` module).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::expect_used
)]

use crate::Error;
use crate::alert::AlertDescription;
use crate::client::ClientConnection;
use crate::config::{ClientConfig, ServerConfig};
use crate::ktls::{KtlsDirection, KtlsKeys, KtlsTx};
use crate::record::{ContentType, MAX_CIPHERTEXT_LEN_TLS12, RecordCipher, split_record};
use crate::server::ServerConnection;
use crate::sign::SingleCert;
use crate::stream::Connection;
use crate::suites::{CipherSuite, ProtocolVersion};
use crate::test_common::{Ca, Kind};
use crate::ticket::AeadTicketer;
use crate::verify::WebPkiVerifier;
use std::sync::{Arc, OnceLock};

const HOST: &str = "serveur.example";

fn ca() -> &'static Ca {
    static CA: OnceLock<Ca> = OnceLock::new();
    CA.get_or_init(|| Ca::new("kTLS CA"))
}

/// Configurations for one suite (TLS 1.3 server with tickets).
fn configs(suite: CipherSuite) -> (ClientConfig, ServerConfig) {
    let cert = ca().certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let tls12 = !CipherSuite::TLS13.contains(&suite);
    let versions: &[ProtocolVersion] = if tls12 {
        &[ProtocolVersion::Tls12]
    } else {
        &[ProtocolVersion::Tls13]
    };
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca().store())))
        .with_protocol_versions(versions)
        .unwrap()
        .with_cipher_suites(&[suite])
        .unwrap();
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_protocol_versions(versions)
        .unwrap()
        .with_cipher_suites(&[suite])
        .unwrap()
        .with_session_tickets(Arc::new(AeadTicketer::new(3600).unwrap()), 2)
        .unwrap();
    (cc, sc)
}

/// Feeds `wire` to a user-space connection; the application data it
/// yields is kept in `RECEIVED` order and returned by [`drain`] (read as it
/// arrives: the input buffer applies back-pressure).
fn feed(conn: &mut dyn Connection, wire: &[u8]) -> Result<(), Error> {
    let mut off = 0;
    while off < wire.len() {
        let n = conn.read_tls(&wire[off..]);
        off += n;
        conn.process()?;
        let got = take_plain(conn);
        PENDING.with(|p| p.borrow_mut().extend_from_slice(&got));
        if n == 0 && got.is_empty() {
            break;
        }
    }
    Ok(())
}

thread_local! {
    /// Application data read by [`feed`], not yet returned by [`drain`].
    static PENDING: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn take_plain(conn: &mut dyn Connection) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = conn.recv(&mut buf);
        if n == 0 {
            return out;
        }
        out.extend_from_slice(&buf[..n]);
    }
}

/// Application data received by user-space connections through [`feed`].
fn drain(conn: &mut dyn Connection) -> Vec<u8> {
    let mut out = PENDING.with(|p| std::mem::take(&mut *p.borrow_mut()));
    out.extend(take_plain(conn));
    out
}

/// Handshake stopped as soon as the client is connected: the server's
/// `NewSessionTicket`s (TLS 1.3) are still in its output, as when a real
/// client offloads before they arrive.
fn handshake(suite: CipherSuite) -> (ClientConnection, ServerConnection) {
    let (cc, sc) = configs(suite);
    let mut c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc));
    for _ in 0..16 {
        let w = c.take_tls();
        feed(&mut s, &w).unwrap();
        if !c.is_handshaking() {
            assert!(!s.is_handshaking());
            return (c, s);
        }
        let w = s.take_tls();
        feed(&mut c, &w).unwrap();
    }
    panic!("handshake did not finish");
}

/// The stand-in for the kernel of one offloaded side.
struct Kernel {
    tx: RecordCipher,
    rx: RecordCipher,
    /// Application data delivered to the reader.
    received: Vec<u8>,
}

impl Kernel {
    /// Offloads both directions of `conn`.
    fn offload(conn: &mut dyn Connection) -> Self {
        let tx = conn.ktls_export(KtlsDirection::Tx).unwrap();
        let rx = conn.ktls_export(KtlsDirection::Rx).unwrap();
        conn.ktls_commit(KtlsDirection::Tx).unwrap();
        conn.ktls_commit(KtlsDirection::Rx).unwrap();
        Self {
            tx: RecordCipher::from_ktls(&tx).unwrap(),
            rx: RecordCipher::from_ktls(&rx).unwrap(),
            received: Vec::new(),
        }
    }

    /// What the socket emits: queued records and key changes, then `app`.
    fn send(&mut self, conn: &mut dyn Connection, app: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        self.flush(conn, &mut wire);
        for chunk in app.chunks(16384) {
            self.tx
                .seal(ContentType::ApplicationData, chunk, 0, &mut wire)
                .unwrap();
            conn.ktls_sent(chunk.len()).unwrap();
            self.flush(conn, &mut wire);
        }
        wire
    }

    fn flush(&mut self, conn: &mut dyn Connection, wire: &mut Vec<u8>) {
        while let Some(ev) = conn.ktls_next_tx() {
            match ev {
                KtlsTx::Record { content_type, data } => {
                    assert_ne!(content_type, ContentType::ApplicationData);
                    self.tx.seal(content_type, &data, 0, wire).unwrap();
                }
                KtlsTx::Rekey(k) => self.tx = RecordCipher::from_ktls(&k).unwrap(),
            }
        }
    }

    /// What the socket receives: records opened, application data kept,
    /// other records handed to the connection; receive key replaced after a
    /// `KeyUpdate`.
    fn receive(&mut self, conn: &mut dyn Connection, mut wire: Vec<u8>) -> Result<(), Error> {
        let mut at = 0;
        while at < wire.len() {
            let (_, n) = split_record(&wire[at..], MAX_CIPHERTEXT_LEN_TLS12)
                .unwrap()
                .unwrap();
            let (typ, plain) = self.rx.open(&mut wire[at..at + n]).unwrap();
            at += n;
            if typ == ContentType::ApplicationData {
                self.received.extend_from_slice(plain);
                continue;
            }
            let plain = plain.to_vec();
            conn.ktls_receive_record(typ.to_u8(), &plain)?;
            if let Some(k) = conn.take_ktls_rx_rekey() {
                self.rx = RecordCipher::from_ktls(&k).unwrap();
            }
        }
        Ok(())
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

const ALL: [CipherSuite; 6] = [
    CipherSuite::Tls13Aes128GcmSha256,
    CipherSuite::Tls13Aes256GcmSha384,
    CipherSuite::Tls13ChaCha20Poly1305Sha256,
    CipherSuite::EcdheEcdsaAes128GcmSha256,
    CipherSuite::EcdheEcdsaAes256GcmSha384,
    CipherSuite::EcdheEcdsaChaCha20Poly1305Sha256,
];

/// Offloaded client facing a user-space server: tickets after the offload,
/// large transfers both ways, key updates both ways, `close_notify` both
/// ways.
#[test]
fn offloaded_client_with_user_space_server() {
    for suite in ALL {
        let tls13 = CipherSuite::TLS13.contains(&suite);
        let (mut c, mut s) = handshake(suite);
        let mut k = Kernel::offload(&mut c);
        assert!(c.ktls_offloaded(KtlsDirection::Tx) && c.ktls_offloaded(KtlsDirection::Rx));
        // Application data no longer goes through the connection.
        assert!(matches!(c.send(b"x"), Err(Error::InvalidConfig(_))));

        // Tickets sent by the server after the client offloaded.
        // (TLS 1.2: the ticket came inside the handshake.)
        let before = c.take_sessions().len();
        let w = s.take_tls();
        k.receive(&mut c, w).unwrap();
        if tls13 {
            assert_eq!((before, c.take_sessions().len()), (0, 2), "{suite:?}");
        }

        // 300 KB each way.
        let up = pattern(300_000, 1);
        let w = k.send(&mut c, &up);
        feed(&mut s, &w).unwrap();
        assert_eq!(drain(&mut s), up, "{suite:?}");
        let down = pattern(300_000, 2);
        s.send(&down).unwrap();
        let w = s.take_tls();
        k.receive(&mut c, w).unwrap();
        assert_eq!(std::mem::take(&mut k.received), down, "{suite:?}");

        if tls13 {
            // Client update requesting the server's: kernel TX rekeyed after
            // the KeyUpdate record, server answer rekeys the kernel RX.
            c.key_update(true).unwrap();
            let w = k.send(&mut c, b"after client update");
            feed(&mut s, &w).unwrap();
            assert_eq!(drain(&mut s), b"after client update");
            s.send(b"after server answer").unwrap();
            let w = s.take_tls();
            k.receive(&mut c, w).unwrap();
            assert_eq!(std::mem::take(&mut k.received), b"after server answer");
            // Server update requesting the client's: the client answers
            // through the kernel queue.
            s.key_update(true).unwrap();
            s.send(b"server second key").unwrap();
            let w = s.take_tls();
            k.receive(&mut c, w).unwrap();
            assert_eq!(std::mem::take(&mut k.received), b"server second key");
            let w = k.send(&mut c, b"client third key");
            feed(&mut s, &w).unwrap();
            assert_eq!(drain(&mut s), b"client third key");
        } else {
            assert!(c.key_update(false).is_err());
        }

        // close_notify both ways.
        c.close().unwrap();
        let w = k.send(&mut c, b"");
        feed(&mut s, &w).unwrap();
        assert!(s.peer_has_closed(), "{suite:?}");
        s.close().unwrap();
        let w = s.take_tls();
        k.receive(&mut c, w).unwrap();
        assert!(c.peer_has_closed(), "{suite:?}");
    }
}

/// Offloaded server facing a user-space client.
#[test]
fn offloaded_server_with_user_space_client() {
    for suite in ALL {
        let tls13 = CipherSuite::TLS13.contains(&suite);
        let (mut c, mut s) = handshake(suite);
        // Bytes still to emit (tickets): export refused until they leave.
        if tls13 {
            assert!(matches!(
                s.ktls_export(KtlsDirection::Tx),
                Err(Error::InvalidConfig(_))
            ));
        }
        let w = s.take_tls();
        feed(&mut c, &w).unwrap();
        let mut k = Kernel::offload(&mut s);
        let up = pattern(70_000, 3);
        c.send(&up).unwrap();
        let w = c.take_tls();
        k.receive(&mut s, w).unwrap();
        assert_eq!(std::mem::take(&mut k.received), up, "{suite:?}");
        let down = pattern(70_000, 4);
        let w = k.send(&mut s, &down);
        feed(&mut c, &w).unwrap();
        assert_eq!(drain(&mut c), down, "{suite:?}");
        if tls13 {
            s.key_update(false).unwrap();
            let w = k.send(&mut s, b"rekeyed");
            feed(&mut c, &w).unwrap();
            assert_eq!(drain(&mut c), b"rekeyed");
            c.key_update(false).unwrap();
            c.send(b"client rekeyed").unwrap();
            let w = c.take_tls();
            k.receive(&mut s, w).unwrap();
            assert_eq!(std::mem::take(&mut k.received), b"client rekeyed");
        }
        // A fatal alert from the peer ends the offloaded side.
        let mut alert = Vec::new();
        k_peer_alert(&mut c, &mut alert);
        assert_eq!(
            k.receive(&mut s, alert).unwrap_err(),
            Error::AlertReceived(AlertDescription::InternalError)
        );
    }
}

/// A user-space client emitting a fatal `internal_error` alert.
fn k_peer_alert(c: &mut ClientConnection, out: &mut Vec<u8>) {
    let _ = c.ktls_receive_failed(AlertDescription::InternalError);
    // The client is in user space: its alert went to the normal output.
    *out = c.take_tls();
    assert!(!out.is_empty());
}

/// A record the kernel refused: the connection fails and queues its alert
/// for the kernel to send.
#[test]
fn refused_record_queues_the_alert() {
    let (mut c, mut s) = handshake(CipherSuite::Tls13Aes128GcmSha256);
    let w = s.take_tls();
    feed(&mut c, &w).unwrap();
    let mut k = Kernel::offload(&mut c);
    let e = c.ktls_receive_failed(AlertDescription::BadRecordMac);
    assert_eq!(e.alert(), Some(AlertDescription::BadRecordMac));
    let w = k.send(&mut c, b"");
    assert!(feed(&mut s, &w).is_err());
    assert!(matches!(
        c.process(),
        Err(Error::Protocol {
            alert: AlertDescription::BadRecordMac,
            ..
        })
    ));
    assert!(c.ktls_next_tx().is_none());
}

/// Export refusals and the record boundary gap.
#[test]
fn export_preconditions() {
    let (cc, sc) = configs(CipherSuite::Tls13Aes128GcmSha256);
    let c = ClientConnection::new(Arc::new(cc), HOST).unwrap();
    assert!(c.ktls_export(KtlsDirection::Tx).is_err());
    let s = ServerConnection::new(Arc::new(sc));
    assert!(s.ktls_export(KtlsDirection::Rx).is_err());

    let (mut c, mut s) = handshake(CipherSuite::Tls13Aes128GcmSha256);
    // Partial record buffered: RX refused until it is completed.
    let w = s.take_tls();
    assert_eq!(c.ktls_record_boundary_gap(), 0);
    c.read_tls(&w[..3]);
    assert_eq!(c.ktls_record_boundary_gap(), 2);
    assert!(c.ktls_export(KtlsDirection::Rx).is_err());
    let len = usize::from(u16::from_be_bytes([w[3], w[4]]));
    c.read_tls(&w[3..10]);
    assert_eq!(c.ktls_record_boundary_gap(), 5 + len - 10);
    c.read_tls(&w[10..5 + len]);
    assert_eq!(c.ktls_record_boundary_gap(), 0);
    // Complete but unprocessed: still refused; processed: accepted.
    assert!(c.ktls_export(KtlsDirection::Rx).is_err());
    c.process().unwrap();
    let keys: KtlsKeys = c.ktls_export(KtlsDirection::Rx).unwrap();
    assert_eq!(keys.sequence(), 1);
    // TX: pending output refused.
    c.send(b"pending").unwrap();
    assert!(c.ktls_export(KtlsDirection::Tx).is_err());
    let _ = c.take_tls();
    c.ktls_commit(KtlsDirection::Tx).unwrap();
    assert!(c.ktls_export(KtlsDirection::Tx).is_err());
    c.ktls_commit(KtlsDirection::Rx).unwrap();
    // Receiving in the kernel: the input buffer is closed.
    assert_eq!(c.read_tls(b"x"), 0);
    // A record type the kernel never delivers here.
    assert!(c.ktls_receive_record(23, b"data").is_err());
}

/// Record size limit below 2^14 negotiated: sending stays in user space.
#[test]
fn small_record_limit_keeps_sending_in_user_space() {
    let (cc, sc) = configs(CipherSuite::Tls13ChaCha20Poly1305Sha256);
    let mut c =
        ClientConnection::new(Arc::new(cc.with_record_size_limit(1024).unwrap()), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(sc.with_record_size_limit(1024).unwrap()));
    let (rc, rs) = crate::test_common::pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(c.ktls_export(KtlsDirection::Tx).is_err());
    assert!(c.ktls_export(KtlsDirection::Rx).is_ok());
}
