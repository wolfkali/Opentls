//! TLS identities with composite ML-DSA keys (RFC 10073, experimental
//! draft-ietf-tls-composite-mldsa code points, decisions.md §1.35) through
//! the façade: identities built from every import path (PEM, encrypted
//! PEM, PKCS#8 DER, encrypted PKCS#8 DER, `KeyPair`), server and client
//! authentication for several variants, opt-in refusals with typed errors,
//! SNI fallback to a classical identity, RSASSA-PKCS1-v1_5 variants refused
//! for TLS, CSRs signed with a composite key.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST, PASSWORD, Pem};
use crypto_core::pqc::CompositeMlDsaParams;
use formats_store::key::{KeySpec, PrivateKey};
use opentls::{
    Certificate, ClientAuth, ClientConfig, ClientConnection, CsrBuilder, ErrorKind, Identity,
    KeyPair, ServerConfig, ServerConnection, Signer, Verifier,
};

/// Variants exercised in TLS: one per classical family.
const VARIANTS: [CompositeMlDsaParams; 4] = [
    CompositeMlDsaParams::MlDsa44Ed25519,
    CompositeMlDsaParams::MlDsa65EcdsaP256,
    CompositeMlDsaParams::MlDsa87EcdsaP384,
    CompositeMlDsaParams::MlDsa44Rsa2048Pss,
];

/// The three RSASSA-PKCS1-v1_5 composites (cannot sign `CertificateVerify`).
const PKCS15: [CompositeMlDsaParams; 3] = [
    CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15,
    CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15,
    CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15,
];

fn composite_key(p: CompositeMlDsaParams) -> PrivateKey {
    PrivateKey::generate(KeySpec::CompositeMlDsa(p)).unwrap()
}

fn issue(ca: &Ca, p: CompositeMlDsaParams, san: &str, eku: &str) -> Pem {
    ca.issue_with_key(san, eku, composite_key(p))
}

fn server_pem(ca: &Ca, p: CompositeMlDsaParams) -> Pem {
    issue(ca, p, &format!("DNS:{HOST}"), "serverAuth")
}

fn identity(pem: &Pem) -> Identity {
    Identity::from_pem(pem.chain.as_bytes(), pem.key.as_bytes()).unwrap()
}

/// Handshake in memory; returns the connections and the first façade error
/// of each side.
fn connect(
    cc: &ClientConfig,
    sc: &ServerConfig,
) -> (
    ClientConnection,
    ServerConnection,
    Option<opentls::Error>,
    Option<opentls::Error>,
) {
    let mut c = ClientConnection::new(cc, HOST).unwrap();
    let mut s = ServerConnection::new(sc);
    let (mut ec, mut es) = (None, None);
    for _ in 0..64 {
        let to_s = c.take_tls();
        if !to_s.is_empty() && es.is_none() {
            es = feed_server(&mut s, &to_s).err();
        }
        let to_c = s.take_tls();
        if !to_c.is_empty() && ec.is_none() {
            ec = feed_client(&mut c, &to_c).err();
        }
        if to_s.is_empty() && to_c.is_empty() {
            break;
        }
    }
    (c, s, ec, es)
}

fn feed_server(s: &mut ServerConnection, mut data: &[u8]) -> opentls::Result<()> {
    while !data.is_empty() {
        let n = s.read_tls(data);
        data = &data[n..];
        s.process()?;
        if n == 0 {
            break;
        }
    }
    Ok(())
}

fn feed_client(c: &mut ClientConnection, mut data: &[u8]) -> opentls::Result<()> {
    while !data.is_empty() {
        let n = c.read_tls(data);
        data = &data[n..];
        c.process()?;
        if n == 0 {
            break;
        }
    }
    Ok(())
}

fn established(cc: &ClientConfig, sc: &ServerConfig) -> (ClientConnection, ServerConnection) {
    let (c, s, ec, es) = connect(cc, sc);
    assert!(ec.is_none(), "client: {ec:?}");
    assert!(es.is_none(), "server: {es:?}");
    assert!(!c.is_handshaking() && !s.is_handshaking());
    (c, s)
}

fn composite_client(ca: &Ca) -> ClientConfig {
    ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .enable_experimental_composite_signatures()
        .build()
        .unwrap()
}

#[test]
fn identities_from_every_import_path() {
    let ca = Ca::new("Composite CA");
    let pem = server_pem(&ca, CompositeMlDsaParams::MlDsa65EcdsaP256);
    let chain = vec![Certificate::from_pem(pem.chain.as_bytes()).unwrap()];
    let pair = KeyPair::from_pkcs8_der(&pem.key_der).unwrap();
    let encrypted_der = pair.to_encrypted_pkcs8_der(PASSWORD).unwrap();
    let identities = [
        identity(&pem),
        Identity::from_pem_with_password(
            pem.chain.as_bytes(),
            pem.encrypted_key.as_bytes(),
            PASSWORD,
        )
        .unwrap(),
        Identity::from_pkcs8_der(&chain, &pem.key_der).unwrap(),
        Identity::from_encrypted_pkcs8_der(&chain, &encrypted_der, PASSWORD).unwrap(),
        Identity::from_key_pair(&chain, &pair).unwrap(),
    ];
    let cc = composite_client(&ca);
    for id in identities {
        assert_eq!(id.certificates()[0], chain[0]);
        let sc = ServerConfig::builder(id).build().unwrap();
        let (c, _) = established(&cc, &sc);
        assert!(c.info().peer_signature_is_post_quantum());
    }
    // A composite key that is not the certificate's.
    let other = KeyPair::from_pkcs8_der(
        composite_key(CompositeMlDsaParams::MlDsa65EcdsaP256)
            .to_der()
            .unwrap()
            .expose_secret(),
    )
    .unwrap();
    assert_eq!(
        Identity::from_key_pair(&chain, &other).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn server_and_client_authentication_per_variant() {
    let ca = Ca::new("Composite CA");
    for p in VARIANTS {
        let client_id = identity(&issue(&ca, p, "DNS:client.example", "clientAuth"));
        let cc = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .client_identity(client_id)
            .enable_experimental_composite_signatures()
            .build()
            .unwrap();
        let sc = ServerConfig::builder(identity(&server_pem(&ca, p)))
            .client_auth(ClientAuth::Required(ca.anchors()))
            .enable_experimental_composite_signatures()
            .build()
            .unwrap();
        let (c, s) = established(&cc, &sc);
        assert!(c.info().peer_signature_is_post_quantum(), "{p:?}");
        assert!(s.info().peer_signature_is_post_quantum(), "{p:?}");
        assert!(s.info().peer_identity().end_entity().is_some(), "{p:?}");
    }
}

#[test]
fn server_identity_without_opt_in_fails_with_typed_errors() {
    let ca = Ca::new("Composite CA");
    // Building the identity and the configuration succeeds: the opt-in is
    // a client-side offer.
    let sc = ServerConfig::builder(identity(&server_pem(
        &ca,
        CompositeMlDsaParams::MlDsa44Ed25519,
    )))
    .build()
    .unwrap();
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .build()
        .unwrap();
    let (c, s, ec, es) = connect(&cc, &sc);
    // The server has no certificate for the offered schemes: it aborts with
    // `handshake_failure`, which the client receives.
    assert_eq!(es.unwrap().kind(), ErrorKind::Protocol);
    assert_eq!(ec.unwrap().kind(), ErrorKind::AlertReceived);
    assert!(c.is_handshaking() || s.is_handshaking());
}

#[test]
fn client_identity_without_server_opt_in_is_not_sent() {
    let ca = Ca::new("Composite CA");
    let client_id = identity(&issue(
        &ca,
        CompositeMlDsaParams::MlDsa87EcdsaP384,
        "DNS:client.example",
        "clientAuth",
    ));
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .client_identity(client_id)
        .enable_experimental_composite_signatures()
        .build()
        .unwrap();
    // Required authentication: the client has no usable scheme, sends no
    // certificate and the server refuses with `certificate_required`.
    let sc = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Required(ca.anchors()))
        .build()
        .unwrap();
    let (_, _, _, es) = connect(&cc, &sc);
    assert_eq!(
        es.unwrap().kind(),
        ErrorKind::Certificate(opentls::CertificateError::Required)
    );
    // Optional authentication: the handshake completes, anonymously.
    let sc = ServerConfig::builder(ca.server())
        .client_auth(ClientAuth::Optional(ca.anchors()))
        .build()
        .unwrap();
    let (_, s) = established(&cc, &sc);
    assert!(s.info().peer_identity().end_entity().is_none());
}

#[test]
fn sni_falls_back_to_a_classical_identity() {
    let ca = Ca::new("Composite CA");
    // Composite identity for the client's name, classical default.
    let sc = ServerConfig::builder(identity(&ca.issue("DNS:default.example", "serverAuth")))
        .add_sni_identity(
            HOST,
            identity(&server_pem(&ca, CompositeMlDsaParams::MlDsa65EcdsaP256)),
        )
        .build()
        .unwrap();
    // A client offering composites gets the composite identity.
    let (c, _) = established(&composite_client(&ca), &sc);
    assert!(c.info().peer_signature_is_post_quantum());
    // A client without the opt-in gets the default identity, which does not
    // cover its name: a typed certificate error rather than a signature
    // failure.
    let cc = ClientConfig::builder()
        .trust_anchors(ca.anchors())
        .build()
        .unwrap();
    let (_, _, ec, _) = connect(&cc, &sc);
    assert!(matches!(
        ec.unwrap().kind(),
        ErrorKind::Certificate(opentls::CertificateError::NameMismatch)
    ));

    // Classical default covering the name: the client without opt-in
    // completes with a classical signature.
    let sc = ServerConfig::builder(ca.server())
        .add_sni_identity(
            HOST,
            identity(&server_pem(&ca, CompositeMlDsaParams::MlDsa65EcdsaP256)),
        )
        .build()
        .unwrap();
    let (c, _) = established(&cc, &sc);
    assert!(!c.info().peer_signature_is_post_quantum());
    let (c, _) = established(&composite_client(&ca), &sc);
    assert!(c.info().peer_signature_is_post_quantum());
}

#[test]
fn pkcs1_v15_composites_are_refused_for_tls() {
    let ca = Ca::new("Composite CA");
    for p in PKCS15 {
        let pem = server_pem(&ca, p);
        let chain = vec![Certificate::from_pem(pem.chain.as_bytes()).unwrap()];
        let pair = KeyPair::from_pkcs8_der(&pem.key_der).unwrap();
        let errors = [
            Identity::from_pem(pem.chain.as_bytes(), pem.key.as_bytes()).unwrap_err(),
            Identity::from_key_pair(&chain, &pair).unwrap_err(),
            Identity::from_key_pem(pem.key.as_bytes()).unwrap_err(),
        ];
        for e in errors {
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{p:?}");
            assert!(e.to_string().contains("PKCS1-v1_5"), "{p:?}: {e}");
        }
        // The key still signs outside TLS (X.509, envelopes).
        let sig = pair.sign(b"m").unwrap();
        chain[0].verify(b"m", &sig).unwrap();
    }
}

#[test]
fn csr_signed_with_a_composite_key() {
    for p in [
        CompositeMlDsaParams::MlDsa44Ed25519,
        CompositeMlDsaParams::MlDsa87EcdsaP384,
        CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15,
    ] {
        let key =
            KeyPair::from_pkcs8_der(composite_key(p).to_der().unwrap().expose_secret()).unwrap();
        let request = CsrBuilder::new()
            .subject_common_name("app.example")
            .dns_name("app.example")
            .build(&key)
            .unwrap();
        request.verify_signature().unwrap();
        let back =
            opentls::CertificateRequest::from_pem(request.to_pem().unwrap().as_bytes()).unwrap();
        back.verify_signature().unwrap();
        assert!(back.subject().contains("app.example"), "{p:?}");
    }
}
