//! Raw public keys (RFC 7250) through the façade only, in memory: key-only
//! server and client identities, trusted key lists, fallback to X.509 when
//! anchors are also configured, refusal of an untrusted key, resumption,
//! and the configuration checks. Keys are generated at test time
//! (`common`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST, pump};
use opentls::{
    CertificateError, CertificateType, ClientAuth, ClientConfig, ClientConnection, ErrorKind,
    Identity, RawPublicKey, ServerConfig, ServerConnection,
};

/// Key-only identity with a fresh key.
fn key_only(ca: &Ca) -> Identity {
    let p = ca.issue("DNS:unused.example", "serverAuth");
    Identity::from_key_pem(p.key.as_bytes()).unwrap()
}

fn exchange(c: &mut ClientConnection, s: &mut ServerConnection) {
    c.send(b"ping").unwrap();
    let (rc, rs) = pump(c, s);
    rc.unwrap();
    rs.unwrap();
    let mut buf = [0u8; 16];
    let n = s.recv(&mut buf);
    assert_eq!(&buf[..n], b"ping");
}

#[test]
fn raw_public_key_types_round_trip() {
    let ca = Ca::new("Test CA");
    let p = ca.issue("DNS:unused.example", "serverAuth");
    let id = Identity::from_key_pem(p.key.as_bytes()).unwrap();
    assert!(!id.has_certificate());
    let der_id = Identity::from_key_pkcs8_der(&p.key_der).unwrap();
    let key = id.raw_public_key().unwrap();
    assert_eq!(key, der_id.raw_public_key().unwrap());
    assert_eq!(RawPublicKey::from_der(key.der()).unwrap(), key);
    let pem = key.to_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
    assert_eq!(RawPublicKey::from_pem(pem.as_bytes()).unwrap(), key);
    // The certified identity's public key is the same key.
    let full = Identity::from_pem(p.chain.as_bytes(), p.key.as_bytes()).unwrap();
    assert!(full.has_certificate());
    assert_eq!(full.raw_public_key().unwrap(), key);
    assert!(RawPublicKey::from_der(b"\x30\x00").is_err());
    assert!(!format!("{key:?}").is_empty());
}

#[test]
fn server_raw_public_key_without_certificate() {
    let ca = Ca::new("Test CA");
    let id = key_only(&ca);
    let server = ServerConfig::builder_raw_public_key(id.clone())
        .build()
        .unwrap();
    let client = ClientConfig::builder()
        .trusted_raw_public_keys([id.raw_public_key().unwrap()])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.server_certificate_type(), CertificateType::RawPublicKey);
    assert_eq!(s.server_certificate_type(), CertificateType::RawPublicKey);
    assert_eq!(c.client_certificate_type(), CertificateType::X509);
    assert_eq!(c.peer_raw_public_key(), Some(id.raw_public_key().unwrap()));
    assert!(c.peer_certificates().is_empty());
    assert_eq!(s.peer_raw_public_key(), None);
    exchange(&mut c, &mut s);

    // Resumption (tickets are on by default) keeps the server key.
    s.send(b"x").unwrap();
    let _ = pump(&mut c, &mut s);
    let mut sessions = c.take_sessions();
    let session = sessions.pop().unwrap();
    let mut c = ClientConnection::resume(&client, HOST, session).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed());
    assert_eq!(c.peer_raw_public_key(), Some(id.raw_public_key().unwrap()));
}

#[test]
fn untrusted_server_key_is_refused() {
    let ca = Ca::new("Test CA");
    let server = ServerConfig::builder_raw_public_key(key_only(&ca))
        .build()
        .unwrap();
    let client = ClientConfig::builder()
        .trusted_raw_public_keys([key_only(&ca).raw_public_key().unwrap()])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    assert!(rc.is_err() && rs.is_err());
    let e = c.process().unwrap_err();
    assert_eq!(
        e.kind(),
        ErrorKind::Certificate(CertificateError::UntrustedRawPublicKey)
    );
    assert_eq!(e.alert(), Some(46));
}

#[test]
fn anchors_and_raw_keys_together() {
    let ca = Ca::new("Test CA");
    let certified = ca.server();
    // Server with a certificate, presenting its key on request.
    let server = ServerConfig::builder_raw_public_key(certified.clone())
        .build()
        .unwrap();
    let both = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .trusted_raw_public_keys([certified.raw_public_key().unwrap()])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&both, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.server_certificate_type(), CertificateType::RawPublicKey);

    // A client without raw keys gets the chain, verified as usual.
    let x509 = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&x509, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.server_certificate_type(), CertificateType::X509);
    assert_eq!(c.peer_certificates().len(), 1);
    assert_eq!(c.peer_raw_public_key(), None);

    // A plain X.509 server: the client with both falls back to the chain.
    let plain = ServerConfig::builder(ca.server()).build().unwrap();
    let mut c = ClientConnection::new(&both, HOST).unwrap();
    let mut s = ServerConnection::new(&plain);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(c.server_certificate_type(), CertificateType::X509);

    // Raw keys only against a plain X.509 server: the chain is refused.
    let raw_only = ClientConfig::builder()
        .trusted_raw_public_keys([certified.raw_public_key().unwrap()])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&raw_only, HOST).unwrap();
    let mut s = ServerConnection::new(&plain);
    let (rc, _) = pump(&mut c, &mut s);
    assert!(rc.is_err());
    assert!(matches!(
        c.process().unwrap_err().kind(),
        ErrorKind::Certificate(_)
    ));
}

#[test]
fn client_raw_public_keys() {
    let ca = Ca::new("Test CA");
    let server_id = key_only(&ca);
    let client_id = key_only(&ca);
    let trusted = vec![client_id.raw_public_key().unwrap()];
    let server = ServerConfig::builder_raw_public_key(server_id.clone())
        .client_auth(ClientAuth::RequiredRawPublicKeys(trusted.clone()))
        .build()
        .unwrap();
    let client = ClientConfig::builder()
        .trusted_raw_public_keys([server_id.raw_public_key().unwrap()])
        .client_identity(client_id.clone())
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&client, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.client_certificate_type(), CertificateType::RawPublicKey);
    assert_eq!(c.client_certificate_type(), CertificateType::RawPublicKey);
    assert_eq!(
        s.peer_raw_public_key(),
        Some(client_id.raw_public_key().unwrap())
    );
    exchange(&mut c, &mut s);

    // Unknown client key: refused by the server.
    let stranger = ClientConfig::builder()
        .trusted_raw_public_keys([server_id.raw_public_key().unwrap()])
        .client_identity(key_only(&ca))
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&stranger, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        s.process().unwrap_err().certificate_error(),
        Some(CertificateError::UntrustedRawPublicKey)
    );

    // No client identity: required is refused, optional accepted.
    let anonymous = ClientConfig::builder()
        .trusted_raw_public_keys([server_id.raw_public_key().unwrap()])
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&anonymous, HOST).unwrap();
    let mut s = ServerConnection::new(&server);
    let _ = pump(&mut c, &mut s);
    assert_eq!(
        s.process().unwrap_err().certificate_error(),
        Some(CertificateError::Required)
    );
    let optional = ServerConfig::builder_raw_public_key(server_id)
        .client_auth(ClientAuth::OptionalRawPublicKeys(trusted))
        .build()
        .unwrap();
    let mut c = ClientConnection::new(&anonymous, HOST).unwrap();
    let mut s = ServerConnection::new(&optional);
    let (rc, rs) = pump(&mut c, &mut s);
    rc.unwrap();
    rs.unwrap();
    assert_eq!(s.peer_raw_public_key(), None);
}

#[test]
fn raw_key_configurations_are_checked() {
    let ca = Ca::new("Test CA");
    // A key-only identity needs the raw key builder.
    let e = ServerConfig::builder(key_only(&ca)).build().unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    // Neither anchors nor raw keys.
    let e = ClientConfig::builder()
        .trusted_raw_public_keys([])
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    // Empty client raw key list.
    let e = ServerConfig::builder_raw_public_key(key_only(&ca))
        .client_auth(ClientAuth::RequiredRawPublicKeys(Vec::new()))
        .build()
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
}
