//! DER serialisation of a [`StoredSession`] in OpenSSL's `SSL_SESSION`
//! format (`ssl/ssl_asn1.c`), for `i2d_SSL_SESSION` /
//! `d2i_SSL_SESSION` and `PEM_*_SSL_SESSION`: a session saved by
//! one can be resumed with the other.
//!
//! ```text
//! SSLSession ::= SEQUENCE {
//!   version            INTEGER (1),
//!   sslVersion         INTEGER,          -- 0x0304 or 0x0303
//!   cipher             OCTET STRING,     -- suite identifier (2 bytes)
//!   sessionID          OCTET STRING,     -- SHA-256 of the ticket
//!   masterKey          OCTET STRING,     -- resumption PSK (1.3) / master secret (1.2)
//!   keyArg         [0] IMPLICIT OCTET STRING OPTIONAL,  -- ignored
//!   time           [1] INTEGER OPTIONAL, -- receipt (s since the epoch)
//!   timeout        [2] INTEGER OPTIONAL, -- lifetime (s)
//!   peer           [3] Certificate OPTIONAL,
//!   sidCtx         [4] OCTET STRING OPTIONAL,
//!   verifyResult   [5] INTEGER OPTIONAL,
//!   hostName       [6] OCTET STRING OPTIONAL,
//!   …              [7], [8], [11], [12], [17], [18], [19], [20] ignored
//!   lifetimeHint   [9] INTEGER OPTIONAL,
//!   ticket        [10] OCTET STRING OPTIONAL,
//!   flags         [13] INTEGER OPTIONAL, -- bit 0: Extended Master Secret
//!   ageAdd        [14] INTEGER OPTIONAL,
//!   maxEarlyData  [15] INTEGER OPTIONAL, -- 0-RTT allowed by the ticket
//!   alpnSelected  [16] OCTET STRING OPTIONAL }
//! ```
//!
//! Intended deviations from OpenSSL:
//! - only sessions resumable by ticket are accepted (no server-side
//!   session cache by identifier, parent module);
//! - a TLS 1.2 session without *Extended Master Secret* (bit 0 of `flags`)
//!   is refused (decisions.md §1.18), as is a suite or a version
//!   outside the base;
//! - only the server's certificate (`peer`) is kept, as in
//!   OpenSSL (the chain is not serialised).

use super::{MASTER_SECRET_LEN, ServerSession, ServerSessionState, StoredSession, secret_len};
use crate::Error;
use crate::alert::AlertDescription;
use crate::suites::{CipherSuite, ProtocolVersion};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::secret::SecretBytes;
use formats_store::der::{
    Class, Constructed, Encode, OctetString, Raw, Reader, SmallUint, Tag, to_secret,
};

/// Structure version.
const VERSION: u64 = 1;
/// `SSL_SESS_FLAG_EXTMS`.
const FLAG_EXTMS: u64 = 1;
/// Longest accepted session (ticket and certificate included).
pub const MAX_SESSION_DER_LEN: usize = 256 * 1024;

/// Invalid session or outside the base.
const fn bad(reason: &'static str) -> Error {
    Error::InvalidConfig(reason)
}

/// `[n] EXPLICIT inner` element.
struct Explicit<'a>(u8, &'a dyn Encode);

impl Encode for Explicit<'_> {
    fn encoded_len(&self) -> Result<usize, formats_store::Error> {
        Constructed {
            tag: Tag::context(self.0, true),
            items: &[self.1],
        }
        .encoded_len()
    }
    fn encode(&self, w: &mut formats_store::der::Writer<'_>) -> Result<(), formats_store::Error> {
        Constructed {
            tag: Tag::context(self.0, true),
            items: &[self.1],
        }
        .encode(w)
    }
}

impl StoredSession {
    /// `SSL_SESSION` DER encoding (module `ticket::der`); `verify_result`:
    /// result of the server verification (`X509_V_*`, 0 = success),
    /// returned by [`StoredSession::from_der`].
    ///
    /// The result contains the resumption secret: it is wiped on
    /// release.
    ///
    /// # Errors
    ///
    /// Session too large for the encoding.
    pub fn to_der(&self, verify_result: i64) -> Result<SecretBytes, Error> {
        let mut sid_hash = [0u8; 32];
        crypto_core::digest::hash(DigestAlgorithm::Sha256, &self.ticket, &mut sid_hash)?;
        // Session resumed by identifier: its identifier; otherwise, like
        // OpenSSL, the SHA-256 of the ticket.
        let sid: &[u8] = if self.ticket.is_empty() {
            &self.session_id
        } else {
            &sid_hash
        };
        let version = match self.suite.version() {
            ProtocolVersion::Tls13 => 0x0304,
            ProtocolVersion::Tls12 => 0x0303,
        };
        let cipher = self.suite.to_u16().to_be_bytes();
        let (time, timeout) = (
            SmallUint(self.received_ms / 1000),
            SmallUint(u64::from(self.lifetime)),
        );
        let verify = SmallUint(u64::try_from(verify_result).unwrap_or(0));
        let (ver, sv) = (SmallUint(VERSION), SmallUint(version));
        let (c, s, m) = (
            OctetString(&cipher),
            OctetString(sid),
            OctetString(self.secret.expose_secret()),
        );
        let (host, ticket) = (
            OctetString(self.server_name.as_bytes()),
            OctetString(&self.ticket),
        );
        let (flags, age_add) = (SmallUint(FLAG_EXTMS), SmallUint(u64::from(self.age_add)));
        let alpn = self.alpn.as_deref().map(OctetString);
        let early = SmallUint(u64::from(self.max_early_data));
        let peer = self.peer_certs.first().map(|c| Raw(c));

        let e1 = Explicit(1, &time);
        let e2 = Explicit(2, &timeout);
        let e4 = Explicit(4, &OctetString(&[]));
        let e9 = Explicit(9, &timeout);
        let e10 = Explicit(10, &ticket);
        let mut items: Vec<&dyn Encode> = vec![&ver, &sv, &c, &s, &m, &e1, &e2];
        let e3 = peer.as_ref().map(|p| Explicit(3, p));
        if let Some(e) = &e3 {
            items.push(e);
        }
        items.push(&e4);
        let e5 = Explicit(5, &verify);
        if verify_result > 0 {
            items.push(&e5);
        }
        let e6 = Explicit(6, &host);
        if !self.server_name.is_empty() {
            items.push(&e6);
        }
        if self.lifetime != 0 {
            items.push(&e9);
        }
        if !self.ticket.is_empty() {
            items.push(&e10);
        }
        let e13 = Explicit(13, &flags);
        if version == 0x0303 {
            items.push(&e13);
        }
        let e14 = Explicit(14, &age_add);
        if self.age_add != 0 {
            items.push(&e14);
        }
        let e15 = Explicit(15, &early);
        if self.max_early_data != 0 {
            items.push(&e15);
        }
        let e16 = alpn.as_ref().map(|a| Explicit(16, a));
        if let Some(e) = &e16 {
            items.push(e);
        }
        to_secret(&Constructed {
            tag: Tag::SEQUENCE,
            items: &items,
        })
        .map_err(|_| Error::internal("session too large"))
    }

    /// Decodes an `SSL_SESSION` session (module `ticket::der`): session
    /// and recorded server verification result.
    ///
    /// A decoded session has no server name if the file does not
    /// carry one (OpenSSL records it only if the server accepted the
    /// SNI): see [`StoredSession::adopt_server_name`].
    ///
    /// # Errors
    ///
    /// Invalid DER, session without a ticket, suite or version outside the
    /// base, TLS 1.2 without *Extended Master Secret*.
    pub fn from_der(der: &[u8]) -> Result<(Self, i64), Error> {
        if der.len() > MAX_SESSION_DER_LEN {
            return Err(bad("session too large"));
        }
        let asn1 = |_| bad("session: invalid DER");
        let mut top = Reader::new(der);
        let mut r = top.sequence().map_err(asn1)?;
        top.finish().map_err(asn1)?;
        if r.u64().map_err(asn1)? != VERSION {
            return Err(bad("session: unknown structure version"));
        }
        let ssl_version = r.u64().map_err(asn1)?;
        let suite = match r.octet_string().map_err(asn1)? {
            [a, b] => CipherSuite::from_u16(u16::from_be_bytes([*a, *b])),
            _ => None,
        }
        .ok_or(Error::Prohibited {
            alert: AlertDescription::HandshakeFailure,
            what: "session suite",
            reason: "outside the tls-proto base",
        })?;
        let expected = match suite.version() {
            ProtocolVersion::Tls13 => 0x0304,
            ProtocolVersion::Tls12 => 0x0303,
        };
        if ssl_version != expected {
            return Err(bad("session: version inconsistent with the suite"));
        }
        let sid = r.octet_string().map_err(asn1)?;
        if sid.len() > 32 {
            return Err(bad("session: identifier too long"));
        }
        let master = r.octet_string().map_err(asn1)?;
        let want = match suite.version() {
            ProtocolVersion::Tls13 => secret_len(suite),
            ProtocolVersion::Tls12 => MASTER_SECRET_LEN,
        };
        if master.len() != want {
            return Err(bad("session: secret of invalid size"));
        }

        let mut s = Self {
            suite,
            secret: SecretBytes::from_slice(master),
            ticket: Vec::new(),
            session_id: Vec::new(),
            age_add: 0,
            lifetime: 0,
            received_ms: 0,
            server_name: String::new(),
            alpn: None,
            peer_certs: Vec::new(),
            peer_rpk: None,
            max_early_data: 0,
            quic_params: None,
            trust_generation: 0,
        };
        let (mut timeout, mut hint, mut flags, mut verify) = (0u64, 0u64, 0u64, 0i64);
        let mut last: Option<u8> = None;
        while !r.is_empty() {
            let tlv = r.read_tlv().map_err(asn1)?;
            let n = tlv.tag.number();
            if tlv.tag.class() != Class::Context || last.is_some_and(|l| n <= l) {
                return Err(bad("session: unexpected field"));
            }
            last = Some(n);
            if n == 0 {
                // keyArg (SSLv2), not applicable.
                continue;
            }
            if !tlv.tag.is_constructed() {
                return Err(bad("session: unexpected field"));
            }
            let mut f = r.enter(&tlv).map_err(asn1)?;
            match n {
                1 => s.received_ms = f.u64().map_err(asn1)?.saturating_mul(1000),
                2 => timeout = f.u64().map_err(asn1)?,
                3 => {
                    let cert = f.read(Tag::SEQUENCE).map_err(asn1)?;
                    s.peer_certs = vec![cert.raw.to_vec()];
                }
                5 => {
                    verify = f.integer().and_then(|i| i.to_i64()).map_err(asn1)?;
                }
                6 => {
                    let h = f.octet_string().map_err(asn1)?;
                    let ok = crate::handshake::ext::is_valid_host_name(h)
                        || pki_x509::hostname::parse_ip(h).is_some();
                    s.server_name = core::str::from_utf8(h)
                        .ok()
                        .filter(|_| ok)
                        .ok_or(bad("session: invalid server name"))?
                        .to_owned();
                }
                9 => hint = f.u64().map_err(asn1)?,
                10 => s.ticket = f.octet_string().map_err(asn1)?.to_vec(),
                13 => flags = f.u64().map_err(asn1)?,
                14 => {
                    s.age_add = u32::try_from(f.u64().map_err(asn1)?)
                        .map_err(|_| bad("session: ageAdd out of bounds"))?;
                }
                15 => {
                    s.max_early_data = u32::try_from(f.u64().map_err(asn1)?)
                        .map_err(|_| bad("session: maxEarlyData out of bounds"))?;
                }
                16 => s.alpn = Some(f.octet_string().map_err(asn1)?.to_vec()),
                _ => {
                    // Fields not applicable here (PSK identity, SRP, early
                    // data, exchange group…): ignored.
                    let _ = f.read_tlv().map_err(asn1)?;
                }
            }
            f.finish().map_err(asn1)?;
        }
        if s.ticket.is_empty() && suite.version() == ProtocolVersion::Tls12 && !sid.is_empty() {
            // TLS 1.2 session resumable by identifier.
            s.session_id = sid.to_vec();
        } else if s.ticket.is_empty() || s.ticket.len() > usize::from(u16::MAX) {
            return Err(bad("session without a ticket: resumption impossible"));
        }
        if suite.version() == ProtocolVersion::Tls12 && flags & FLAG_EXTMS == 0 {
            return Err(Error::Prohibited {
                alert: AlertDescription::HandshakeFailure,
                what: "TLS 1.2 session without Extended Master Secret",
                reason: "decisions.md §1.18",
            });
        }
        let life = if hint != 0 { hint } else { timeout };
        s.lifetime = u32::try_from(life.min(u64::from(
            crate::handshake::msgs::NewSessionTicket::MAX_LIFETIME,
        )))
        .unwrap_or(0);
        Ok((s, verify))
    }

    /// Binds to the name `name` a session that carries none (session decoded
    /// from an OpenSSL file: the application that reuses it designates the
    /// intended server). No effect if the session already has a name.
    pub fn adopt_server_name(&mut self, name: &str) {
        if self.server_name.is_empty() {
            name.clone_into(&mut self.server_name);
        }
    }

    /// Server certificates of the original session (DER, end entity
    /// first; only the end entity after [`StoredSession::from_der`]).
    #[must_use]
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        &self.peer_certs
    }

    /// Session identifier as OpenSSL reports it (`SSL_SESSION_get_id`): the
    /// server's identifier for a TLS 1.2 session resumed by identifier,
    /// otherwise the SHA-256 of the ticket.
    #[must_use]
    pub fn id(&self) -> Vec<u8> {
        if self.ticket.is_empty() {
            return self.session_id.clone();
        }
        let mut sid = [0u8; 32];
        match crypto_core::digest::hash(DigestAlgorithm::Sha256, &self.ticket, &mut sid) {
            Ok(_) => sid.to_vec(),
            Err(_) => Vec::new(),
        }
    }

    /// Ticket lifetime (s).
    #[must_use]
    pub const fn lifetime(&self) -> u32 {
        self.lifetime
    }

    /// Ticket receipt date (ms since the Unix epoch).
    #[must_use]
    pub const fn received_ms(&self) -> u64 {
        self.received_ms
    }
}

/// Field carrying the complete server state (private extension of the
/// format: only OpenTLS reads it back).
const SERVER_STATE_TAG: u8 = 30;

impl ServerSession {
    /// `SSL_SESSION` DER encoding of a server session (`i2d_SSL_SESSION`
    /// of a server, for an application cache shared between processes):
    /// OpenSSL's fields (identifier `id`, secret, dates, `sid_ctx`) followed
    /// by the complete state in a private field `[30]`. Contains the
    /// session secret: wiped on release.
    ///
    /// # Errors
    ///
    /// Session too large for the encoding.
    pub fn to_der(&self, id: &[u8], sid_ctx: &[u8]) -> Result<SecretBytes, Error> {
        let st = &self.0;
        let version = match st.suite.version() {
            ProtocolVersion::Tls13 => 0x0304,
            ProtocolVersion::Tls12 => 0x0303,
        };
        let cipher = st.suite.to_u16().to_be_bytes();
        let state = st.encode()?;
        let (ver, sv) = (SmallUint(VERSION), SmallUint(version));
        let (c, i, m) = (
            OctetString(&cipher),
            OctetString(id),
            OctetString(st.secret.expose_secret()),
        );
        let (time, timeout) = (
            SmallUint(st.issued_ms / 1000),
            SmallUint(u64::from(st.lifetime)),
        );
        let (ctx, flags, blob) = (
            OctetString(sid_ctx),
            SmallUint(FLAG_EXTMS),
            OctetString(state.expose_secret()),
        );
        let (e1, e2, e4) = (Explicit(1, &time), Explicit(2, &timeout), Explicit(4, &ctx));
        let (e13, e30) = (Explicit(13, &flags), Explicit(SERVER_STATE_TAG, &blob));
        let mut items: Vec<&dyn Encode> = vec![&ver, &sv, &c, &i, &m, &e1, &e2, &e4];
        if version == 0x0303 {
            items.push(&e13);
        }
        items.push(&e30);
        to_secret(&Constructed {
            tag: Tag::SEQUENCE,
            items: &items,
        })
        .map_err(|_| Error::internal("session too large"))
    }

    /// Decodes a server session written by [`ServerSession::to_der`]:
    /// state, identifier and `sid_ctx`.
    ///
    /// # Errors
    ///
    /// Invalid DER, no server state (client session), state inconsistent
    /// with the visible fields.
    pub fn from_der(der: &[u8]) -> Result<(Self, Vec<u8>, Vec<u8>), Error> {
        if der.len() > MAX_SESSION_DER_LEN {
            return Err(bad("session too large"));
        }
        let asn1 = |_| bad("session: invalid DER");
        let mut top = Reader::new(der);
        let mut r = top.sequence().map_err(asn1)?;
        top.finish().map_err(asn1)?;
        if r.u64().map_err(asn1)? != VERSION {
            return Err(bad("session: unknown structure version"));
        }
        let _ssl_version = r.u64().map_err(asn1)?;
        let cipher = r.octet_string().map_err(asn1)?.to_vec();
        let id = r.octet_string().map_err(asn1)?.to_vec();
        if id.len() > 32 {
            return Err(bad("session: identifier too long"));
        }
        let _master = r.octet_string().map_err(asn1)?;
        let (mut sid_ctx, mut state) = (Vec::new(), None);
        while !r.is_empty() {
            let tlv = r.read_tlv().map_err(asn1)?;
            if tlv.tag.class() != Class::Context || !tlv.tag.is_constructed() {
                return Err(bad("session: unexpected field"));
            }
            let mut f = r.enter(&tlv).map_err(asn1)?;
            match tlv.tag.number() {
                4 => sid_ctx = f.octet_string().map_err(asn1)?.to_vec(),
                SERVER_STATE_TAG => {
                    state = ServerSessionState::decode(f.octet_string().map_err(asn1)?);
                    if state.is_none() {
                        return Err(bad("session: invalid server state"));
                    }
                }
                _ => {
                    let _ = f.read_tlv().map_err(asn1)?;
                }
            }
            f.finish().map_err(asn1)?;
        }
        if sid_ctx.len() > 32 {
            return Err(bad("session: sid_ctx too long"));
        }
        let state = state.ok_or(bad("session: not a server session"))?;
        if cipher != state.suite.to_u16().to_be_bytes() {
            return Err(bad("session: suite inconsistent with the state"));
        }
        Ok((Self(state), id, sid_ctx))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn sample(suite: CipherSuite) -> StoredSession {
        let n = match suite.version() {
            ProtocolVersion::Tls13 => secret_len(suite),
            ProtocolVersion::Tls12 => MASTER_SECRET_LEN,
        };
        StoredSession {
            suite,
            secret: SecretBytes::from_slice(&vec![7u8; n]),
            ticket: vec![1, 2, 3, 4],
            age_add: 0xb32f_213b,
            lifetime: 7200,
            received_ms: 1_796_000_000_000,
            server_name: "serveur.example".into(),
            alpn: Some(b"h2".to_vec()),
            peer_certs: vec![vec![0x30, 0x03, 0x02, 0x01, 0x05], vec![0x30, 0x00]],
            peer_rpk: None,
            max_early_data: 16_384,
            quic_params: None,
            trust_generation: 0,
            session_id: Vec::new(),
        }
    }

    #[test]
    fn round_trip() {
        for suite in [
            CipherSuite::Tls13Aes256GcmSha384,
            CipherSuite::EcdheEcdsaAes128GcmSha256,
        ] {
            let s = sample(suite);
            let der = s.to_der(18).unwrap();
            let (d, v) = StoredSession::from_der(der.expose_secret()).unwrap();
            assert_eq!(v, 18);
            assert_eq!(d.suite, s.suite);
            assert_eq!(d.secret.expose_secret(), s.secret.expose_secret());
            assert_eq!(d.ticket, s.ticket);
            assert_eq!(d.age_add, s.age_add);
            assert_eq!(d.lifetime, 7200);
            assert_eq!(d.received_ms, s.received_ms);
            assert_eq!(d.server_name, s.server_name);
            assert_eq!(d.alpn, s.alpn);
            assert_eq!(d.max_early_data, 16_384);
            assert_eq!(d.peer_certs, vec![s.peer_certs[0].clone()]);
            // Identical re-encoding.
            assert_eq!(d.to_der(18).unwrap().expose_secret(), der.expose_secret());
        }
    }

    #[test]
    fn refusals() {
        let s = sample(CipherSuite::EcdheEcdsaAes128GcmSha256);
        let der = s.to_der(0).unwrap().expose_secret().to_vec();
        // Without the EMS flag ([13] INTEGER 1 = ad 03 02 01 01).
        let pos = der
            .windows(5)
            .position(|w| w == [0xad, 3, 2, 1, 1])
            .unwrap();
        let mut no_ems = der.clone();
        no_ems.drain(pos..pos + 5);
        // Length of the outer SEQUENCE (short form or 0x81/0x82).
        fix_outer_len(&mut no_ems);
        assert!(matches!(
            StoredSession::from_der(&no_ems),
            Err(Error::Prohibited { .. })
        ));
        // Unknown suite (TLS_RSA_WITH_AES_128_CBC_SHA).
        let mut weak = der.clone();
        let c = weak
            .windows(4)
            .position(|w| w == [4, 2, 0xc0, 0x2b])
            .unwrap();
        weak[c + 2] = 0x00;
        weak[c + 3] = 0x2f;
        assert!(StoredSession::from_der(&weak).is_err());
        // Trailing data.
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(StoredSession::from_der(&trailing).is_err());
        assert!(StoredSession::from_der(&der[..der.len() - 1]).is_err());
    }

    /// Truncations and tampering: error or session, never a panic.
    #[test]
    fn mutations_do_not_panic() {
        for suite in [
            CipherSuite::Tls13Aes128GcmSha256,
            CipherSuite::EcdheRsaAes256GcmSha384,
        ] {
            let der = sample(suite).to_der(0).unwrap().expose_secret().to_vec();
            for n in 0..der.len() {
                let _ = StoredSession::from_der(&der[..n]);
            }
            for i in 0..der.len() {
                for x in [0x01u8, 0x80, 0xff] {
                    let mut m = der.clone();
                    m[i] ^= x;
                    let _ = StoredSession::from_der(&m);
                }
            }
        }
    }

    /// Recomputes the length of the outer SEQUENCE after removing bytes.
    fn fix_outer_len(v: &mut Vec<u8>) {
        let (hl, _) = match v[1] {
            0x81 => (3, 0),
            0x82 => (4, 0),
            _ => (2, 0),
        };
        let body: Vec<u8> = v[hl..].to_vec();
        let mut out = vec![0x30];
        match body.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend(body);
        *v = out;
    }

    #[test]
    fn server_session_round_trip() {
        let st = ServerSessionState {
            suite: CipherSuite::Tls13Aes128GcmSha256,
            secret: SecretBytes::from_slice(&[3u8; 32]),
            issued_ms: 1_796_000_000_000,
            age_add: 5,
            lifetime: 300,
            server_name: Some("a.example".into()),
            peer_certs: vec![vec![1, 2]],
            max_early_data: 0,
            alpn: Some(b"h2".to_vec()),
            context: Vec::new(),
            trust_generation: 4,
        };
        let s = ServerSession(st);
        let der = s.to_der(&[9; 32], b"ctx").unwrap();
        let (d, id, ctx) = ServerSession::from_der(der.expose_secret()).unwrap();
        assert_eq!(id, [9; 32]);
        assert_eq!(ctx, b"ctx");
        assert_eq!(d.lifetime(), 300);
        assert_eq!(d.server_name(), Some("a.example"));
        assert_eq!(d.0.trust_generation, 4);
        // A client session is not a server session, and conversely.
        let client = sample(CipherSuite::Tls13Aes128GcmSha256).to_der(0).unwrap();
        assert!(ServerSession::from_der(client.expose_secret()).is_err());
        assert!(StoredSession::from_der(der.expose_secret()).is_err());
    }

    #[test]
    fn tls12_session_id_round_trip() {
        let mut s = sample(CipherSuite::EcdheEcdsaAes128GcmSha256);
        s.ticket = Vec::new();
        s.session_id = vec![4; 32];
        let der = s.to_der(0).unwrap();
        let (d, _) = StoredSession::from_der(der.expose_secret()).unwrap();
        assert!(d.ticket.is_empty());
        assert_eq!(d.session_id, vec![4; 32]);
    }
}
