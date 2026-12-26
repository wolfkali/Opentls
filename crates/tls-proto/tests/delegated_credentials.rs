//! Delegated Credentials (RFC 9345) in TLS 1.3, in memory: server and
//! client credentials, fallback to the certificate key when the peer did
//! not opt in, and refusals (expired, valid for too long, wrong scheme,
//! certificate without `DelegationUsage`, unsolicited, wrong signature, in a
//! non end-entity entry), plus TLS 1.2 where the extension is ignored.
//! Experimental FN-DSA (decisions.md §1.36): credential keys and
//! certificate keys, used only when the FN-DSA schemes are listed.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use crypto_core::pqc::{CompositeMlDsaParams, FnDsaParams};
use formats_store::key::PrivateKey;
use std::sync::Arc;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::delegated_credential::{self as dcm, DelegatedCredential, DelegationParams, Role};
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, LocalSigningKey, SingleCert};
use tls_proto::sigs::SignatureScheme;
use tls_proto::suites::ProtocolVersion;
use tls_proto::ticket::system_clock;
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";
const DU: (&str, &str) = ("1.3.6.1.4.1.44363.44", "DER:0500");
const DAY: u64 = 86_400;

fn now() -> u64 {
    system_clock() / 1000
}

/// Server clock 2.5 days in the past.
fn past_clock() -> u64 {
    system_clock() - 5 * DAY * 1000 / 2
}

/// Server clock 2 days in the future.
fn future_clock() -> u64 {
    system_clock() + 2 * DAY * 1000
}

/// End-entity certificate (P-256, valid from 10 days ago for 30 days) with
/// the `extra` extensions, and its key.
struct Ee {
    der: Vec<u8>,
    key: PrivateKey,
}

fn ee(ca: &Ca, eku: &str, san: &str, extra: &[(&str, &str)]) -> Ee {
    let (cert, key) = ca.issue_with(Kind::P256, san, eku, (-10 * 86_400, 30 * 86_400), extra);
    Ee {
        der: cert.der().to_vec(),
        key,
    }
}

fn params(role: Role, dc_scheme: SignatureScheme, at: u64, lifetime: u64) -> DelegationParams {
    DelegationParams {
        role,
        algorithm: SignatureScheme::EcdsaP256Sha256,
        dc_cert_verify_algorithm: dc_scheme,
        now: at,
        lifetime,
    }
}

/// Server certificate + credential (Ed25519 key by default) issued with
/// `p`; returns the `CertifiedKey`.
fn certified_with_dc(e: &Ee, dc_key: PrivateKey, p: &DelegationParams) -> Arc<CertifiedKey> {
    let dc = dcm::issue(&e.der, &e.key, &dc_key.public_key(), p).unwrap();
    Arc::new(
        base(e)
            .with_delegated_credential(&dc, signer(dc_key))
            .unwrap(),
    )
}

fn base(e: &Ee) -> CertifiedKey {
    CertifiedKey::new(vec![e.der.clone()], signer(e.key_clone())).unwrap()
}

fn signer(k: PrivateKey) -> Arc<LocalSigningKey> {
    Arc::new(LocalSigningKey::new(k).unwrap())
}

impl Ee {
    fn key_clone(&self) -> PrivateKey {
        PrivateKey::from_der(self.key.to_der().unwrap().expose_secret()).unwrap()
    }
}

fn client(ca: &Ca) -> ClientConfig {
    ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
}

fn connect(
    client: ClientConfig,
    server: ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), Error>,
    Result<(), Error>,
) {
    let mut c = ClientConnection::new(Arc::new(client), HOST).unwrap();
    let mut s = ServerConnection::new(Arc::new(server));
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs)
}

/// Asserts that `r` failed with `alert` and a reason containing `why`.
fn refused(r: Result<(), Error>, alert: AlertDescription, why: &str) {
    let e = r.unwrap_err();
    assert_eq!(e.alert(), Some(alert), "{e:?}");
    assert!(format!("{e:?}").contains(why), "{e:?}");
}

fn server_ee(ca: &Ca) -> Ee {
    ee(ca, "serverAuth", &format!("DNS:{HOST}"), &[DU])
}

#[test]
fn server_delegated_credential_used() {
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    let p = params(Role::Server, SignatureScheme::Ed25519, now(), DAY);
    let ck = certified_with_dc(&e, common::key(Kind::Ed25519), &p);
    let cc = client(&ca)
        .with_delegated_credentials(&[SignatureScheme::Ed25519])
        .unwrap();
    let (c, s, rc, rs) = connect(cc, ServerConfig::new(Arc::new(SingleCert(ck))));
    rc.unwrap();
    rs.unwrap();
    assert!(c.peer_delegated_credential().is_some());
    assert!(s.used_delegated_credential());
    assert_eq!(c.peer_signature_scheme(), Some(SignatureScheme::Ed25519));
    assert_eq!(s.local_signature_scheme(), Some(SignatureScheme::Ed25519));
    let dc = DelegatedCredential::decode(c.peer_delegated_credential().unwrap()).unwrap();
    assert_eq!(dc.dc_cert_verify_algorithm, 0x0807);
}

#[test]
fn composite_delegated_credential() {
    // A composite ML-DSA credential key under an ECDSA certificate.
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    let scheme = SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa44Ed25519);
    let p = params(Role::Server, scheme, now(), DAY);
    let key = common::key(Kind::Composite(CompositeMlDsaParams::MlDsa44Ed25519));
    let ck = certified_with_dc(&e, key, &p);
    let cc = client(&ca).with_delegated_credentials(&[scheme]).unwrap();
    let (c, _s, rc, rs) = connect(cc, ServerConfig::new(Arc::new(SingleCert(ck))));
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.peer_signature_scheme(), Some(scheme));
}

#[test]
fn fn_dsa_credential_key_only_when_listed() {
    // Experimental FN-DSA credential key (provisional code point, §1.36)
    // under an ECDSA certificate: the same opt-in as a handshake
    // signature, the scheme listed explicitly.
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    let scheme = SignatureScheme::FnDsa(FnDsaParams::FnDsa512);
    let p = params(Role::Server, scheme, now(), DAY);
    let ck = certified_with_dc(&e, common::key(Kind::FnDsa(FnDsaParams::FnDsa512)), &p);
    let cc = client(&ca).with_delegated_credentials(&[scheme]).unwrap();
    let (c, s, rc, rs) = connect(cc, ServerConfig::new(Arc::new(SingleCert(Arc::clone(&ck)))));
    rc.unwrap();
    rs.unwrap();
    assert!(s.used_delegated_credential());
    assert_eq!(c.peer_signature_scheme(), Some(scheme));
    // Not listed by the client: the certificate key signs.
    let (c, s, rc, rs) = connect(
        dc_client(&ca),
        ServerConfig::new(Arc::new(SingleCert(Arc::clone(&ck)))),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(!s.used_delegated_credential());
    assert_eq!(
        c.peer_signature_scheme(),
        Some(SignatureScheme::EcdsaP256Sha256)
    );
    // Sent anyway: refused.
    let k = common::key(Kind::FnDsa(FnDsaParams::FnDsa512));
    let dc = dcm::issue(&e.der, &e.key, &k.public_key(), &p).unwrap();
    let (_c, _s, rc, _rs) = connect(dc_client(&ca), forced(&e, &dc, k));
    refused(
        rc,
        AlertDescription::IllegalParameter,
        "dc_cert_verify_algorithm not offered",
    );
}

#[test]
fn fn_dsa_certificate_signs_credential_only_when_listed() {
    // FN-DSA end-entity certificate (experimental) delegating to Ed25519:
    // the credential's `algorithm` is FN-DSA, which the client must list in
    // `signature_algorithms`, and the chain needs the verifier's opt-in.
    let ca = Ca::new("DC CA");
    let fn_dsa = SignatureScheme::FnDsa(FnDsaParams::FnDsa512);
    let (cert, key) = ca.issue_with(
        Kind::FnDsa(FnDsaParams::FnDsa512),
        &format!("DNS:{HOST}"),
        "serverAuth",
        (-10 * 86_400, 30 * 86_400),
        &[DU],
    );
    let e = Ee {
        der: cert.der().to_vec(),
        key,
    };
    let mut p = params(Role::Server, SignatureScheme::Ed25519, now(), DAY);
    p.algorithm = fn_dsa;
    let k = common::key(Kind::Ed25519);
    let dc = dcm::issue(&e.der, &e.key, &k.public_key(), &p).unwrap();
    let ck = Arc::new(base(&e).with_delegated_credential(&dc, signer(k)).unwrap());
    let mut schemes = SignatureScheme::DEFAULT.to_vec();
    schemes.push(fn_dsa);
    let opted_in = ClientConfig::new(Arc::new(
        WebPkiVerifier::new(ca.store()).experimental_fn_dsa(),
    ))
    .with_signature_schemes(&schemes)
    .unwrap()
    .with_delegated_credentials(&[SignatureScheme::Ed25519])
    .unwrap();
    let (c, s, rc, rs) = connect(
        opted_in,
        ServerConfig::new(Arc::new(SingleCert(Arc::clone(&ck)))),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(s.used_delegated_credential());
    assert_eq!(c.peer_signature_scheme(), Some(SignatureScheme::Ed25519));
    // FN-DSA not listed: neither the credential nor the certificate key
    // can sign for this client.
    let plain = ClientConfig::new(Arc::new(
        WebPkiVerifier::new(ca.store()).experimental_fn_dsa(),
    ))
    .with_delegated_credentials(&[SignatureScheme::Ed25519])
    .unwrap();
    let (_c, _s, rc, rs) = connect(plain, ServerConfig::new(Arc::new(SingleCert(ck))));
    assert!(rc.is_err());
    assert_eq!(
        rs.unwrap_err().alert(),
        Some(AlertDescription::HandshakeFailure)
    );
}

#[test]
fn fallback_to_certificate_key() {
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    let p = params(Role::Server, SignatureScheme::Ed25519, now(), DAY);
    let ck = certified_with_dc(&e, common::key(Kind::Ed25519), &p);
    // Client without the extension.
    let (c, s, rc, rs) = connect(
        client(&ca),
        ServerConfig::new(Arc::new(SingleCert(Arc::clone(&ck)))),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(c.peer_delegated_credential().is_none());
    assert!(!s.used_delegated_credential());
    assert_eq!(
        c.peer_signature_scheme(),
        Some(SignatureScheme::EcdsaP256Sha256)
    );
    // Client accepting another credential scheme only.
    let cc = client(&ca)
        .with_delegated_credentials(&[SignatureScheme::EcdsaP384Sha384])
        .unwrap();
    let (c, _s, rc, rs) = connect(cc, ServerConfig::new(Arc::new(SingleCert(Arc::clone(&ck)))));
    rc.unwrap();
    rs.unwrap();
    assert!(c.peer_delegated_credential().is_none());
    // Expired for the server too: not sent.
    let p = params(Role::Server, SignatureScheme::Ed25519, now() - 3 * DAY, DAY);
    let ck = certified_with_dc(&e, common::key(Kind::Ed25519), &p);
    let cc = client(&ca)
        .with_delegated_credentials(&[SignatureScheme::Ed25519])
        .unwrap();
    let (c, _s, rc, rs) = connect(cc, ServerConfig::new(Arc::new(SingleCert(ck))));
    rc.unwrap();
    rs.unwrap();
    assert!(c.peer_delegated_credential().is_none());
}

#[test]
fn expired_credential_refused() {
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    // Expires 2 days ago; the server's clock (2.5 days late) still sends it.
    let p = params(Role::Server, SignatureScheme::Ed25519, now() - 3 * DAY, DAY);
    let ck = certified_with_dc(&e, common::key(Kind::Ed25519), &p);
    let sc = ServerConfig::new(Arc::new(SingleCert(ck))).with_clock(past_clock);
    let cc = client(&ca)
        .with_delegated_credentials(&[SignatureScheme::Ed25519])
        .unwrap();
    let (_c, _s, rc, rs) = connect(cc, sc);
    refused(rc, AlertDescription::IllegalParameter, "expired");
    assert!(matches!(
        rs.unwrap_err(),
        Error::AlertReceived(AlertDescription::IllegalParameter)
    ));
}

#[test]
fn credential_valid_for_too_long_refused() {
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    // Expires in 8 days: issued "2 days from now" for 6 days (the server's
    // clock is 2 days ahead); the client sees 8 days > 7.
    let p = params(
        Role::Server,
        SignatureScheme::Ed25519,
        now() + 2 * DAY,
        6 * DAY,
    );
    let ck = certified_with_dc(&e, common::key(Kind::Ed25519), &p);
    let sc = ServerConfig::new(Arc::new(SingleCert(ck))).with_clock(future_clock);
    let cc = client(&ca)
        .with_delegated_credentials(&[SignatureScheme::Ed25519])
        .unwrap();
    let (_c, _s, rc, _rs) = connect(cc, sc);
    refused(rc, AlertDescription::IllegalParameter, "more than 7 days");
}

/// Server sending `dc` unconditionally with the signing key `key`.
fn forced(e: &Ee, dc: &DelegatedCredential, key: PrivateKey) -> ServerConfig {
    let ck = base(e)
        .with_unchecked_delegated_credential(Role::Server, dc, signer(key))
        .unwrap();
    ServerConfig::new(Arc::new(SingleCert(Arc::new(ck))))
}

fn dc_client(ca: &Ca) -> ClientConfig {
    client(ca)
        .with_delegated_credentials(&[SignatureScheme::Ed25519, SignatureScheme::EcdsaP256Sha256])
        .unwrap()
}

#[test]
fn unsolicited_credential_is_unexpected_message() {
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    let k = common::key(Kind::Ed25519);
    let p = params(Role::Server, SignatureScheme::Ed25519, now(), DAY);
    let dc = dcm::issue(&e.der, &e.key, &k.public_key(), &p).unwrap();
    let (_c, _s, rc, _rs) = connect(client(&ca), forced(&e, &dc, k));
    refused(
        rc,
        AlertDescription::UnexpectedMessage,
        "without being offered",
    );
}

#[test]
fn scheme_not_offered_refused() {
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    let k = common::key(Kind::P384);
    let p = params(Role::Server, SignatureScheme::EcdsaP384Sha384, now(), DAY);
    let dc = dcm::issue(&e.der, &e.key, &k.public_key(), &p).unwrap();
    // The client accepts Ed25519 and P-256 credentials only.
    let (_c, _s, rc, _rs) = connect(dc_client(&ca), forced(&e, &dc, k));
    refused(
        rc,
        AlertDescription::IllegalParameter,
        "dc_cert_verify_algorithm not offered",
    );
}

#[test]
fn certificate_without_delegation_usage_refused() {
    let ca = Ca::new("DC CA");
    let e = ee(&ca, "serverAuth", &format!("DNS:{HOST}"), &[]);
    let k = common::key(Kind::Ed25519);
    // Hand-made credential (issue refuses such a certificate).
    let mut dc = DelegatedCredential {
        valid_time: u32::try_from(11 * DAY).unwrap(),
        dc_cert_verify_algorithm: SignatureScheme::Ed25519.to_u16(),
        spki: k.public_key().to_der().unwrap(),
        algorithm: SignatureScheme::EcdsaP256Sha256.to_u16(),
        signature: Vec::new(),
    };
    dc.signature = e
        .key
        .sign(
            &SignatureScheme::EcdsaP256Sha256.algorithm(),
            &dc.signed_content(Role::Server, &e.der).unwrap(),
        )
        .unwrap();
    assert!(
        dcm::issue(
            &e.der,
            &e.key,
            &k.public_key(),
            &params(Role::Server, SignatureScheme::Ed25519, now(), DAY)
        )
        .is_err()
    );
    assert!(matches!(
        base(&e).with_delegated_credential(&dc, signer(e.key_clone())),
        Err(Error::InvalidConfig(_))
    ));
    let (_c, _s, rc, _rs) = connect(dc_client(&ca), forced(&e, &dc, k));
    refused(rc, AlertDescription::IllegalParameter, "DelegationUsage");
}

#[test]
fn wrong_credential_signature_refused() {
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    let k = common::key(Kind::Ed25519);
    let p = params(Role::Server, SignatureScheme::Ed25519, now(), DAY);
    let mut dc = dcm::issue(&e.der, &e.key, &k.public_key(), &p).unwrap();
    // Signed for the client side: wrong context string.
    let pc = params(Role::Client, SignatureScheme::Ed25519, now(), DAY);
    dc.signature = dcm::issue(&e.der, &e.key, &k.public_key(), &pc)
        .unwrap()
        .signature;
    let (_c, _s, rc, _rs) = connect(dc_client(&ca), forced(&e, &dc, k));
    refused(
        rc,
        AlertDescription::IllegalParameter,
        "wrong delegated credential signature",
    );
}

#[test]
fn certificate_verify_not_from_credential_key_refused() {
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    let k = common::key(Kind::Ed25519);
    let p = params(Role::Server, SignatureScheme::Ed25519, now(), DAY);
    let dc = dcm::issue(&e.der, &e.key, &k.public_key(), &p).unwrap();
    // Another Ed25519 key signs the CertificateVerify.
    let (_c, _s, rc, _rs) = connect(dc_client(&ca), forced(&e, &dc, common::key(Kind::Ed25519)));
    refused(rc, AlertDescription::DecryptError, "invalid signature");
    // A P-256 key signs (ECDSA): the scheme differs from the valid
    // credential's dc_cert_verify_algorithm (Ed25519).
    let (_c, _s, rc, _rs) = connect(dc_client(&ca), forced(&e, &dc, common::key(Kind::P256)));
    refused(
        rc,
        AlertDescription::IllegalParameter,
        "differs from dc_cert_verify_algorithm",
    );
}

#[test]
fn configuration_checks() {
    let ca = Ca::new("DC CA");
    assert!(client(&ca).with_delegated_credentials(&[]).is_err());
    assert!(
        client(&ca)
            .with_delegated_credentials(&[SignatureScheme::RsaPssRsaeSha256])
            .is_err()
    );
    let e = server_ee(&ca);
    let k = common::key(Kind::Ed25519);
    let p = params(Role::Server, SignatureScheme::Ed25519, now(), DAY);
    let dc = dcm::issue(&e.der, &e.key, &k.public_key(), &p).unwrap();
    // Key that is not the credential's.
    assert!(matches!(
        base(&e).with_delegated_credential(&dc, signer(common::key(Kind::Ed25519))),
        Err(Error::KeyMismatch)
    ));
    // Key unable to produce the credential scheme.
    assert!(
        base(&e)
            .with_delegated_credential(&dc, signer(common::key(Kind::P256)))
            .is_err()
    );
    // Raw public key alone: no certificate to delegate from.
    let rpk = CertifiedKey::raw_public_key(signer(e.key_clone())).unwrap();
    assert!(rpk.with_delegated_credential(&dc, signer(k)).is_err());
}

#[test]
fn client_delegated_credential() {
    let ca = Ca::new("DC CA");
    let server = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let ce = ee(&ca, "clientAuth", "DNS:client.example", &[DU]);
    let k = common::key(Kind::Ed25519);
    let p = params(Role::Client, SignatureScheme::Ed25519, now(), DAY);
    let dc = dcm::issue(&ce.der, &ce.key, &k.public_key(), &p).unwrap();
    let client_ck = Arc::new(base(&ce).with_delegated_credential(&dc, signer(k)).unwrap());
    let sc = |dc: bool| {
        let s = ServerConfig::new(Arc::new(SingleCert(Arc::clone(&server))))
            .with_client_auth(Arc::new(WebPkiVerifier::new(ca.store())));
        if dc {
            s.with_client_delegated_credentials(&[SignatureScheme::Ed25519])
                .unwrap()
        } else {
            s
        }
    };
    // Requested: used.
    let (c, s, rc, rs) = connect(
        client(&ca).with_client_auth(Arc::clone(&client_ck)),
        sc(true),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(c.used_delegated_credential());
    assert!(s.peer_delegated_credential().is_some());
    assert_eq!(s.peer_signature_scheme(), Some(SignatureScheme::Ed25519));
    // Not requested: the certificate key signs.
    let (c, s, rc, rs) = connect(
        client(&ca).with_client_auth(Arc::clone(&client_ck)),
        sc(false),
    );
    rc.unwrap();
    rs.unwrap();
    assert!(!c.used_delegated_credential());
    assert!(s.peer_delegated_credential().is_none());
    assert_eq!(
        s.peer_signature_scheme(),
        Some(SignatureScheme::EcdsaP256Sha256)
    );
    // A server credential (server context) is never sent by a client.
    let ps = params(Role::Server, SignatureScheme::Ed25519, now(), DAY);
    let k2 = common::key(Kind::Ed25519);
    let sdc = dcm::issue(&ce.der, &ce.key, &k2.public_key(), &ps).unwrap();
    let wrong = Arc::new(
        base(&ce)
            .with_delegated_credential(&sdc, signer(k2))
            .unwrap(),
    );
    let (c, _s, rc, rs) = connect(client(&ca).with_client_auth(wrong), sc(true));
    rc.unwrap();
    rs.unwrap();
    assert!(!c.used_delegated_credential());
}

#[test]
fn client_unsolicited_credential_refused_by_server() {
    let ca = Ca::new("DC CA");
    let server = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let ce = ee(&ca, "clientAuth", "DNS:client.example", &[DU]);
    let k = common::key(Kind::Ed25519);
    let p = params(Role::Client, SignatureScheme::Ed25519, now(), DAY);
    let dc = dcm::issue(&ce.der, &ce.key, &k.public_key(), &p).unwrap();
    let ck = base(&ce)
        .with_unchecked_delegated_credential(Role::Client, &dc, signer(k))
        .unwrap();
    let sc = ServerConfig::new(Arc::new(SingleCert(server)))
        .with_client_auth(Arc::new(WebPkiVerifier::new(ca.store())));
    let (_c, _s, _rc, rs) = connect(client(&ca).with_client_auth(Arc::new(ck)), sc);
    refused(
        rs,
        AlertDescription::UnexpectedMessage,
        "without being offered",
    );
}

#[test]
fn ignored_in_tls12() {
    let ca = Ca::new("DC CA");
    let e = server_ee(&ca);
    let p = params(Role::Server, SignatureScheme::Ed25519, now(), DAY);
    let ck = certified_with_dc(&e, common::key(Kind::Ed25519), &p);
    let cc = client(&ca)
        .with_delegated_credentials(&[SignatureScheme::Ed25519])
        .unwrap()
        .with_protocol_versions(&[ProtocolVersion::Tls12])
        .unwrap();
    let sc = ServerConfig::new(Arc::new(SingleCert(ck)))
        .with_protocol_versions(&[ProtocolVersion::Tls13, ProtocolVersion::Tls12])
        .unwrap();
    let (c, s, rc, rs) = connect(cc, sc);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::Tls12));
    assert!(c.peer_delegated_credential().is_none());
    assert!(!s.used_delegated_credential());
}
