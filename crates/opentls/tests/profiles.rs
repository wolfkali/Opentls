//! Security profiles applied to TLS and the diagnostics of block 5
//! (decisions.md §1.34, opentls-api.md §6.3 and §6.5): every client profile
//! against every server profile, policy failures (`ErrorKind::Policy`)
//! against peers that cannot meet a profile (façade peers restricted by
//! their groups, core peers restricted by their suites), configuration
//! refusals, `ConnectionInfo` / `PeerIdentity` contents, the audit hook
//! (once per completed handshake, never on failure) and stable error
//! codes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST};
use opentls::{
    CipherSuite, ClientAuth, ClientConfig, ClientConnection, ConnectionInfo, EarlyDataStatus,
    Error, ErrorKind, Identity, KeyExchangeGroup, PeerIdentity, ProtocolVersion, ProtocolVersions,
    SecurityProfile, ServerConfig, ServerConnection, TlsStream,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const PROFILES: [SecurityProfile; 3] = [
    SecurityProfile::Standard,
    SecurityProfile::PostQuantumHybrid,
    SecurityProfile::SovereignPqc,
];

/// I/O-free endpoint; façade errors are kept typed.
trait Side {
    fn take(&mut self) -> Vec<u8>;
    /// Feeds `data`; `Err(Some(e))` for a façade error, `Err(None)` for a
    /// core endpoint's error.
    fn feed(&mut self, data: &[u8]) -> Result<(), Option<Error>>;
}

macro_rules! side {
    ($t:ty, $wrap:expr) => {
        impl Side for $t {
            fn take(&mut self) -> Vec<u8> {
                self.take_tls()
            }
            fn feed(&mut self, data: &[u8]) -> Result<(), Option<Error>> {
                let mut off = 0;
                while off < data.len() {
                    let n = self.read_tls(&data[off..]);
                    off += n;
                    self.process().map_err($wrap)?;
                    if n == 0 {
                        break;
                    }
                }
                Ok(())
            }
        }
    };
}

side!(ClientConnection, Some);
side!(ServerConnection, Some);
side!(tls_proto::client::ClientConnection, |_| None);
side!(tls_proto::server::ServerConnection, |_| None);

type Outcome = Result<(), Option<Error>>;

/// Shuttles bytes until nothing moves; the first error of each side.
fn pump(a: &mut dyn Side, b: &mut dyn Side) -> (Outcome, Outcome) {
    let (mut ra, mut rb) = (Ok(()), Ok(()));
    for _ in 0..64 {
        let to_b = a.take();
        if !to_b.is_empty()
            && let Err(e) = b.feed(&to_b)
        {
            rb = rb.and(Err(e));
        }
        let to_a = b.take();
        if !to_a.is_empty()
            && let Err(e) = a.feed(&to_a)
        {
            ra = ra.and(Err(e));
        }
        if to_b.is_empty() && to_a.is_empty() {
            break;
        }
    }
    (ra, rb)
}

/// Category of a façade failure.
fn kind(r: &Outcome) -> Option<ErrorKind> {
    match r {
        Err(Some(e)) => Some(e.kind()),
        _ => None,
    }
}

fn client(ca: &Ca, profile: SecurityProfile) -> ClientConfig {
    ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .security_profile(profile)
        .build()
        .unwrap()
}

fn server(ca: &Ca, profile: SecurityProfile) -> ServerConfig {
    ServerConfig::builder(ca.server())
        .security_profile(profile)
        .build()
        .unwrap()
}

/// Groups a profile accepts.
fn allowed(profile: SecurityProfile) -> Vec<KeyExchangeGroup> {
    match profile {
        SecurityProfile::PostQuantumHybrid => vec![
            KeyExchangeGroup::X25519MlKem768,
            KeyExchangeGroup::SecP256r1MlKem768,
            KeyExchangeGroup::SecP384r1MlKem1024,
            KeyExchangeGroup::MlKem1024X448,
        ],
        SecurityProfile::SovereignPqc => vec![
            KeyExchangeGroup::SecP384r1MlKem1024,
            KeyExchangeGroup::MlKem1024X448,
        ],
        _ => KeyExchangeGroup::defaults(),
    }
}

#[test]
fn every_profile_against_every_profile() {
    let ca = Ca::new("Profile CA");
    for cp in PROFILES {
        for sp in PROFILES {
            let mut c = ClientConnection::new(&client(&ca, cp), HOST).unwrap();
            let mut s = ServerConnection::new(&server(&ca, sp));
            let (rc, rs) = pump(&mut c, &mut s);
            assert!(rc.is_ok() && rs.is_ok(), "{cp:?} -> {sp:?}: {rc:?} {rs:?}");
            let (ci, si) = (c.info(), s.info());
            assert!(ci.is_handshake_complete() && si.is_handshake_complete());
            assert_eq!(ci.security_profile(), cp);
            assert_eq!(si.security_profile(), sp);
            let group = ci.key_exchange_group().unwrap();
            assert_eq!(si.key_exchange_group(), Some(group));
            assert!(allowed(cp).contains(&group), "{cp:?} -> {sp:?}: {group}");
            assert!(allowed(sp).contains(&group), "{cp:?} -> {sp:?}: {group}");
            assert!(ci.is_post_quantum() && si.is_post_quantum());
            assert_eq!(ci.protocol_version(), Some(ProtocolVersion::Tls13));
            if cp == SecurityProfile::SovereignPqc || sp == SecurityProfile::SovereignPqc {
                assert_eq!(ci.cipher_suite(), Some(CipherSuite::Tls13Aes256GcmSha384));
            }
            assert_eq!(ci.cipher_suite(), si.cipher_suite());
        }
    }
}

#[test]
fn a_classical_peer_is_a_policy_failure() {
    let ca = Ca::new("Profile CA");
    let classical = [KeyExchangeGroup::X25519, KeyExchangeGroup::Secp256r1];
    let classical_server = ServerConfig::builder(ca.server())
        .key_exchange_groups(&classical)
        .build()
        .unwrap();
    let classical_client = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .key_exchange_groups(&classical)
        .build()
        .unwrap();
    for profile in [
        SecurityProfile::PostQuantumHybrid,
        SecurityProfile::SovereignPqc,
    ] {
        // Strict client, classical server: the client reports Policy, the
        // (unrestricted) server a plain protocol failure.
        let mut c = ClientConnection::new(&client(&ca, profile), HOST).unwrap();
        let mut s = ServerConnection::new(&classical_server);
        let (rc, rs) = pump(&mut c, &mut s);
        assert_eq!(kind(&rc), Some(ErrorKind::Policy), "{profile:?}");
        assert_eq!(kind(&rs), Some(ErrorKind::Protocol), "{profile:?}");
        let Err(Some(e)) = rc else { panic!("{rc:?}") };
        assert_eq!(e.code(), 11);
        assert_eq!(e.alert(), Some(40));
        assert!(!c.info().is_handshake_complete());

        // Classical client, strict server.
        let mut c = ClientConnection::new(&classical_client, HOST).unwrap();
        let mut s = ServerConnection::new(&server(&ca, profile));
        let (rc, rs) = pump(&mut c, &mut s);
        assert_eq!(kind(&rs), Some(ErrorKind::Policy), "{profile:?}");
        assert_eq!(kind(&rc), Some(ErrorKind::AlertReceived), "{profile:?}");
    }

    // A hybrid-only client still fails against a Sovereign server when it
    // narrowed its groups to category 3.
    let narrow = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .security_profile(SecurityProfile::PostQuantumHybrid)
        .key_exchange_groups(&[KeyExchangeGroup::X25519MlKem768])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&narrow, HOST).unwrap();
    let mut s = ServerConnection::new(&server(&ca, SecurityProfile::SovereignPqc));
    let (rc, rs) = pump(&mut c, &mut s);
    assert_eq!(kind(&rc), Some(ErrorKind::Policy));
    assert_eq!(kind(&rs), Some(ErrorKind::Policy));
}

/// Core endpoints restricted to `TLS_AES_128_GCM_SHA256` (the façade has
/// no suite selection): peers that cannot meet `SovereignPqc`.
fn aes128_server(ca: &Ca) -> tls_proto::server::ServerConnection {
    let p = ca.issue(&format!("DNS:{HOST}"), "serverAuth");
    let key = formats_store::key::PrivateKey::from_pem(p.key.as_bytes()).unwrap();
    let chain = vec![
        pki_x509::X509::from_pem(p.chain.as_bytes())
            .unwrap()
            .der()
            .to_vec(),
    ];
    let certified = tls_proto::sign::CertifiedKey::new(
        chain,
        Arc::new(tls_proto::sign::LocalSigningKey::new(key).unwrap()),
    )
    .unwrap();
    let config = tls_proto::config::ServerConfig::new(Arc::new(tls_proto::sign::SingleCert(
        Arc::new(certified),
    )))
    .with_cipher_suites(&[tls_proto::suites::CipherSuite::Tls13Aes128GcmSha256])
    .unwrap();
    tls_proto::server::ServerConnection::new(Arc::new(config))
}

fn aes128_client(ca: &Ca) -> tls_proto::client::ClientConnection {
    let mut store = pki_x509::verify::TrustStore::new();
    store.add(pki_x509::X509::from_pem(ca.pem().as_bytes()).unwrap());
    let config = tls_proto::config::ClientConfig::new(Arc::new(
        tls_proto::verify::WebPkiVerifier::new(store),
    ))
    .with_cipher_suites(&[tls_proto::suites::CipherSuite::Tls13Aes128GcmSha256])
    .unwrap()
    .with_groups(
        &[tls_proto::kx::NamedGroup::SecP384r1MlKem1024],
        &[tls_proto::kx::NamedGroup::SecP384r1MlKem1024],
    )
    .unwrap();
    tls_proto::client::ClientConnection::new(Arc::new(config), HOST).unwrap()
}

#[test]
fn sovereign_requires_aes256_suites() {
    let ca = Ca::new("Profile CA");
    let mut c = ClientConnection::new(&client(&ca, SecurityProfile::SovereignPqc), HOST).unwrap();
    let mut s = aes128_server(&ca);
    let (rc, rs) = pump(&mut c, &mut s);
    assert_eq!(kind(&rc), Some(ErrorKind::Policy));
    assert!(rs.is_err());

    let mut c = aes128_client(&ca);
    let mut s = ServerConnection::new(&server(&ca, SecurityProfile::SovereignPqc));
    let (rc, rs) = pump(&mut c, &mut s);
    assert_eq!(kind(&rs), Some(ErrorKind::Policy));
    assert!(rc.is_err());

    // The same AES-128 peers are fine for the other profiles.
    for profile in [
        SecurityProfile::Standard,
        SecurityProfile::PostQuantumHybrid,
    ] {
        let mut c = ClientConnection::new(&client(&ca, profile), HOST).unwrap();
        let mut s = aes128_server(&ca);
        let (rc, rs) = pump(&mut c, &mut s);
        assert!(rc.is_ok() && rs.is_ok(), "{profile:?}");
        assert_eq!(
            c.info().cipher_suite(),
            Some(CipherSuite::Tls13Aes128GcmSha256)
        );
    }
}

#[test]
fn contradictory_settings_are_configuration_errors() {
    let ca = Ca::new("Profile CA");
    for profile in [
        SecurityProfile::PostQuantumHybrid,
        SecurityProfile::SovereignPqc,
    ] {
        let e = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .security_profile(profile)
            .protocol_versions(ProtocolVersions::Tls13AndHardenedTls12)
            .build()
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config);
        assert_eq!(e.code(), 6);
        let e = ServerConfig::builder(ca.server())
            .security_profile(profile)
            .key_exchange_groups(&[KeyExchangeGroup::X25519])
            .build()
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config);
        let e = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .security_profile(profile)
            .key_exchange_groups(&[KeyExchangeGroup::MlKem768])
            .build()
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "pure ML-KEM is not hybrid");
    }
    let e = ServerConfig::builder(ca.server())
        .security_profile(SecurityProfile::SovereignPqc)
        .key_exchange_groups(&[KeyExchangeGroup::X25519MlKem768])
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    // Experimental HQC groups are outside both post-quantum profiles.
    for profile in [
        SecurityProfile::PostQuantumHybrid,
        SecurityProfile::SovereignPqc,
    ] {
        let e = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .security_profile(profile)
            .key_exchange_groups(&[KeyExchangeGroup::HqcKem256X448])
            .build()
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "HQC outside {profile:?}");
    }
    // Narrowing within the profile is accepted and negotiated.
    let narrow = ServerConfig::builder(ca.server())
        .security_profile(SecurityProfile::SovereignPqc)
        .key_exchange_groups(&[KeyExchangeGroup::MlKem1024X448])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&client(&ca, SecurityProfile::SovereignPqc), HOST).unwrap();
    let mut s = ServerConnection::new(&narrow);
    let (rc, rs) = pump(&mut c, &mut s);
    assert!(rc.is_ok() && rs.is_ok());
    assert_eq!(
        c.info().key_exchange_group(),
        Some(KeyExchangeGroup::MlKem1024X448)
    );
}

/// ML-DSA-65 server identity for [`HOST`].
fn mldsa_server(ca: &Ca) -> Identity {
    let key = formats_store::key::PrivateKey::generate(formats_store::key::KeySpec::MlDsa(
        crypto_core::pqc::MlDsaParams::MlDsa65,
    ))
    .unwrap();
    let p = ca.issue_with_key(&format!("DNS:{HOST}"), "serverAuth", key);
    Identity::from_pem(p.chain.as_bytes(), p.key.as_bytes()).unwrap()
}

#[test]
fn connection_info_reports_peer_identity_and_signature() {
    let ca = Ca::new("Profile CA");
    let client_ca = Ca::new("Client CA");
    let config = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .client_identity(client_ca.client())
        .alpn_protocols(["h2"])
        .build()
        .unwrap();

    // Classical server signature, no client authentication.
    let plain = ServerConfig::builder(ca.server())
        .alpn_protocols(["h2"])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&config, HOST).unwrap();
    let before = c.info();
    assert!(!before.is_handshake_complete());
    assert_eq!(before.protocol_version(), None);
    assert_eq!(before.peer_identity(), &PeerIdentity::None);
    let mut s = ServerConnection::new(&plain);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let ci = c.info();
    assert_eq!(ci.alpn_protocol(), Some(&b"h2"[..]));
    assert!(!ci.is_resumed());
    assert_eq!(ci.early_data_status(), EarlyDataStatus::NotOffered);
    assert!(!ci.peer_signature_is_post_quantum());
    let leaf = ci.peer_identity().end_entity().unwrap();
    assert!(leaf.subject().contains("CN=entity"));
    assert_eq!(
        ci.peer_identity(),
        &PeerIdentity::Certificates(c.peer_certificates())
    );
    assert_eq!(s.info().peer_identity(), &PeerIdentity::None);
    assert_eq!(c.info(), ci, "a snapshot is stable");

    // ML-DSA-65 server signature, client authenticated.
    let pq = ServerConfig::builder(mldsa_server(&ca))
        .security_profile(SecurityProfile::PostQuantumHybrid)
        .client_auth(ClientAuth::Required(client_ca.anchors()))
        .alpn_protocols(["h2"])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&config, HOST).unwrap();
    let mut s = ServerConnection::new(&pq);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    let (ci, si) = (c.info(), s.info());
    assert!(ci.peer_signature_is_post_quantum());
    assert!(ci.is_post_quantum());
    assert!(!si.peer_signature_is_post_quantum(), "P-256 client");
    match si.peer_identity() {
        PeerIdentity::Certificates(chain) => assert_eq!(chain.len(), 1),
        other => panic!("{other:?}"),
    }
    // Connection (either side) gives the same snapshot.
    assert_eq!(opentls::Connection::Client(c).info(), ci);
}

/// Hook recording the infos it receives.
fn recorder() -> (
    Arc<Mutex<Vec<ConnectionInfo>>>,
    impl Fn(&ConnectionInfo) + Send + Sync + 'static,
) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = Arc::clone(&seen);
    (seen, move |i: &ConnectionInfo| {
        s.lock().unwrap().push(i.clone());
    })
}

#[test]
fn audit_hook_runs_once_per_completed_handshake() {
    let ca = Ca::new("Profile CA");
    let (client_seen, client_hook) = recorder();
    let (server_seen, server_hook) = recorder();
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .security_profile(SecurityProfile::PostQuantumHybrid)
        .audit_hook(client_hook)
        .build()
        .unwrap();
    let sc = ServerConfig::builder(ca.server())
        .audit_hook(server_hook)
        .build()
        .unwrap();
    for _ in 0..2 {
        let mut c = ClientConnection::new(&cc, HOST).unwrap();
        let mut s = ServerConnection::new(&sc);
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        // Data and key updates after the handshake do not call it again.
        c.send(b"ping").unwrap();
        c.key_update(true).unwrap();
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        s.send(b"pong").unwrap();
        let (rc, rs) = pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        assert_eq!(client_seen.lock().unwrap().last(), Some(&c.info()));
    }
    let client_seen = client_seen.lock().unwrap();
    assert_eq!(client_seen.len(), 2);
    assert_eq!(server_seen.lock().unwrap().len(), 2);
    assert!(client_seen.iter().all(|i| i.is_handshake_complete()
        && i.is_post_quantum()
        && i.security_profile() == SecurityProfile::PostQuantumHybrid));
    drop(client_seen);

    // A failed handshake is not reported.
    let count = Arc::new(AtomicUsize::new(0));
    let n = Arc::clone(&count);
    let strict = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .security_profile(SecurityProfile::SovereignPqc)
        .audit_hook(move |_: &ConnectionInfo| {
            n.fetch_add(1, Ordering::Relaxed);
        })
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&strict, HOST).unwrap();
    let mut s = aes128_server(&ca);
    let (rc, _) = pump(&mut c, &mut s);
    assert_eq!(kind(&rc), Some(ErrorKind::Policy));
    assert_eq!(count.load(Ordering::Relaxed), 0);
}

/// Runs `serve` on one accepted connection in a thread; returns the port.
fn serve_once<F, R>(serve: F) -> (u16, std::thread::JoinHandle<R>)
where
    F: FnOnce(TcpStream) -> R + Send + 'static,
    R: Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        serve(tcp)
    });
    (port, h)
}

#[test]
fn streams_report_info_policy_errors_and_audit() {
    let ca = Ca::new("Profile CA");
    let count = Arc::new(AtomicUsize::new(0));
    let n = Arc::clone(&count);
    let sc = ServerConfig::builder(ca.server())
        .security_profile(SecurityProfile::SovereignPqc)
        .audit_hook(move |i: &ConnectionInfo| {
            assert!(i.is_post_quantum());
            n.fetch_add(1, Ordering::Relaxed);
        })
        .build()
        .unwrap();
    let server = sc.clone();
    let (port, h) = serve_once(move |tcp| {
        let mut tls = TlsStream::accept(&server, tcp).unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).unwrap();
        tls.write_all(&buf).unwrap();
        tls.shutdown().unwrap();
        tls.info()
    });
    let mut tls = TlsStream::connect(
        &client(&ca, SecurityProfile::Standard),
        HOST,
        TcpStream::connect(("127.0.0.1", port)).unwrap(),
    )
    .unwrap();
    tls.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf).unwrap();
    let si = h.join().unwrap();
    let ci = tls.info();
    assert_eq!(
        ci.key_exchange_group(),
        Some(KeyExchangeGroup::SecP384r1MlKem1024)
    );
    assert_eq!(si.key_exchange_group(), ci.key_exchange_group());
    assert_eq!(si.security_profile(), SecurityProfile::SovereignPqc);
    assert_eq!(count.load(Ordering::Relaxed), 1);

    // A strict server refuses a classical client: Policy through the
    // blocking stream, with the same code as the I/O-free connection.
    let server = sc.clone();
    let (port, h) = serve_once(move |tcp| TlsStream::accept(&server, tcp).map(|_| ()));
    let classical = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .key_exchange_groups(&[KeyExchangeGroup::X25519])
        .build()
        .unwrap();
    let e = TlsStream::connect(
        &classical,
        HOST,
        TcpStream::connect(("127.0.0.1", port)).unwrap(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AlertReceived);
    let e = h.join().unwrap().unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Policy);
    assert_eq!(e.code(), ErrorKind::Policy.code());
    assert_eq!(count.load(Ordering::Relaxed), 1);

    // A strict client refuses a classical server.
    let classical_server = ServerConfig::builder(ca.server())
        .key_exchange_groups(&[KeyExchangeGroup::X25519])
        .build()
        .unwrap();
    let (port, h) = serve_once(move |tcp| TlsStream::accept(&classical_server, tcp).map(|_| ()));
    let e = TlsStream::connect(
        &client(&ca, SecurityProfile::PostQuantumHybrid),
        HOST,
        TcpStream::connect(("127.0.0.1", port)).unwrap(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Policy);
    assert_eq!(h.join().unwrap().unwrap_err().kind(), ErrorKind::Protocol);
}

#[test]
fn version_is_reported() {
    assert!(opentls::version().starts_with("OpenTLS "));
    assert!(opentls::version().contains(env!("CARGO_PKG_VERSION")));
}
