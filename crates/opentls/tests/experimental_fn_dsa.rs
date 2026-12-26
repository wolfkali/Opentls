//! Experimental FN-DSA through the façade (decisions.md §1.36, provisional
//! non-interoperable OIDs and TLS code points): the stable API refuses
//! FN-DSA PKCS#8 / SPKI / certificates; `opentls::experimental::fn_dsa`
//! and the `experimental_fn_dsa` builder switches enable key import and
//! export, CSRs, chain verification and TLS 1.3 authentication.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{Ca, HOST, PASSWORD};
use crypto_core::pqc::FnDsaParams;
use formats_store::key::{KeySpec, PrivateKey};
use opentls::experimental::fn_dsa::{self, Variant};
use opentls::{
    Certificate, CertificateChain, ClientAuth, ClientConfig, ClientConnection, CsrBuilder,
    ErrorKind, Identity, KeyPair, PublicKey, Purpose, ServerConfig, ServerConnection, Signer,
    Verifier,
};

fn fn_dsa_key(p: FnDsaParams) -> PrivateKey {
    PrivateKey::generate(KeySpec::FnDsa(p)).unwrap()
}

fn connect(
    cc: &ClientConfig,
    sc: &ServerConfig,
) -> (Option<opentls::Error>, Option<opentls::Error>) {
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
    (ec, es)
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

#[test]
fn stable_api_refuses_fn_dsa_containers() {
    let key = fn_dsa_key(FnDsaParams::FnDsa512);
    let der = key.to_der().unwrap();
    let spki = key.public_key().to_der().unwrap();
    assert_eq!(
        KeyPair::from_pkcs8_der(der.expose_secret())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        PublicKey::from_der(&spki).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    // Certificate with an FN-DSA key: parsed, but its key is refused and
    // its chain does not verify without the opt-in.
    let ca = Ca::new("CA");
    let pem = ca.issue_with_key(&format!("DNS:{HOST}"), "serverAuth", key);
    let cert = Certificate::from_pem(pem.chain.as_bytes()).unwrap();
    assert!(cert.public_key().is_err());
    let chain = CertificateChain::new(vec![cert]).unwrap();
    let purpose = Purpose::Server(HOST.to_owned());
    assert!(chain.verify(&ca.anchors(), &purpose, None).is_err());
    fn_dsa::verify_chain(&chain, &ca.anchors(), &purpose, None).unwrap();
    // Identity from PEM: refused by the stable path, accepted by the
    // experimental one.
    assert_eq!(
        Identity::from_pem(pem.chain.as_bytes(), pem.key.as_bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    fn_dsa::identity_from_pem(pem.chain.as_bytes(), pem.key.as_bytes()).unwrap();
}

#[test]
fn keys_round_trip_sign_and_csr() {
    let pair = fn_dsa::generate(Variant::FnDsa512).unwrap();
    let public = pair.public_key();
    let pem = public.to_pem().unwrap();
    assert_eq!(fn_dsa::public_key_from_pem(pem.as_bytes()).unwrap(), public);
    assert_eq!(
        fn_dsa::public_key_from_der(&public.to_der()).unwrap(),
        public
    );
    let sig = pair.sign(b"message").unwrap();
    public.verify(b"message", &sig).unwrap();
    assert!(public.verify(b"other", &sig).is_err());
    // Same signatures as the stable raw-key form of the same key.
    let der = public.to_der();
    let raw = PublicKey::from_raw(&der[der.len() - FnDsaParams::FnDsa512.pk_len()..]).unwrap();
    raw.verify(b"message", &sig).unwrap();

    let encrypted = pair.to_encrypted_pkcs8_pem(PASSWORD).unwrap();
    let back = fn_dsa::key_pair_from_pem(encrypted.as_bytes(), Some(PASSWORD)).unwrap();
    assert_eq!(back.public_key(), public);
    assert!(KeyPair::from_pem(encrypted.as_bytes(), Some(PASSWORD)).is_err());
    // Only FN-DSA keys go through the experimental functions.
    let ec = KeyPair::generate(opentls::SecurityProfile::Standard).unwrap();
    let ec_pem = ec.to_encrypted_pkcs8_pem(PASSWORD).unwrap();
    assert!(fn_dsa::key_pair_from_pem(ec_pem.as_bytes(), Some(PASSWORD)).is_err());

    let csr = CsrBuilder::new()
        .subject_common_name("fndsa.example")
        .dns_name("fndsa.example")
        .build(&pair)
        .unwrap();
    csr.verify_signature().unwrap();
}

#[test]
fn tls_server_and_client_authentication() {
    let ca = Ca::new("CA");
    for p in [FnDsaParams::FnDsa512, FnDsaParams::FnDsa1024] {
        let server = ca.issue_with_key(&format!("DNS:{HOST}"), "serverAuth", fn_dsa_key(p));
        let client = ca.issue_with_key("DNS:client.example", "clientAuth", fn_dsa_key(p));
        let server_id =
            || fn_dsa::identity_from_pem(server.chain.as_bytes(), server.key.as_bytes()).unwrap();
        let client_id =
            fn_dsa::identity_from_pem(client.chain.as_bytes(), client.key.as_bytes()).unwrap();
        let cc = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .client_identity(client_id)
            .experimental_fn_dsa()
            .build()
            .unwrap();
        let sc = ServerConfig::builder(server_id())
            .client_auth(ClientAuth::Required(ca.anchors()))
            .experimental_fn_dsa()
            .build()
            .unwrap();
        let (ec, es) = connect(&cc, &sc);
        assert!(ec.is_none(), "{p:?} client: {ec:?}");
        assert!(es.is_none(), "{p:?} server: {es:?}");

        // Client without the opt-in: the FN-DSA scheme is never offered.
        let plain = ClientConfig::builder()
            .trust_anchors(ca.anchors())
            .build()
            .unwrap();
        let sc = ServerConfig::builder(server_id()).build().unwrap();
        let (ec, _) = connect(&plain, &sc);
        assert!(ec.is_some(), "{p:?}");
    }
}
