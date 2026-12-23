//! Block 1 of the high-level API (decisions.md §1.34): identities from key
//! pairs and PKCS#12, encrypted exports, identity signatures, system trust
//! store. The PKI is generated at test time; no key is committed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use common::{Ca, HOST};
use crypto_core::pqc::MlDsaParams;
use formats_store::key::{KeySpec, PrivateKey};
use opentls::{
    Certificate, ErrorKind, Identity, KeyPair, SecurityProfile, Signer, TrustStore, Verifier,
};

/// End-entity certificate of `key`, issued by `ca`, and the key pair.
fn certified(ca: &Ca, key: PrivateKey) -> (Vec<Certificate>, KeyPair) {
    let der = key.to_der().unwrap();
    let pair = KeyPair::from_pkcs8_der(der.expose_secret()).unwrap();
    let pem = ca.issue_with_key(&format!("DNS:{HOST}"), "serverAuth", key);
    (
        Certificate::all_from_pem(pem.chain.as_bytes()).unwrap(),
        pair,
    )
}

#[test]
fn identity_from_key_pair_signs_like_its_certificate() {
    let ca = Ca::new("CA");
    for (key, profile) in [
        (
            PrivateKey::generate(KeySpec::MlDsa(MlDsaParams::MlDsa65)).unwrap(),
            SecurityProfile::PostQuantumHybrid,
        ),
        (
            PrivateKey::generate(KeySpec::MlDsa(MlDsaParams::MlDsa87)).unwrap(),
            SecurityProfile::SovereignPqc,
        ),
    ] {
        let (chain, pair) = certified(&ca, key);
        assert_eq!(pair.profile(), Some(profile));
        let id = Identity::from_key_pair(&chain, &pair).unwrap();
        let sig = id.sign(b"msg").unwrap();
        chain[0].verify(b"msg", &sig).unwrap();
        pair.public_key().verify(b"msg", &sig).unwrap();
        // A key pair that is not the certificate's.
        let other = KeyPair::generate(profile).unwrap();
        assert!(Identity::from_key_pair(&chain, &other).is_err());
    }
    assert!(
        Identity::from_key_pair(&[], &KeyPair::generate(SecurityProfile::Standard).unwrap())
            .is_err()
    );
}

#[test]
fn pkcs12_round_trip_and_refusals() {
    let ca = Ca::new("CA");
    let id = ca.server();
    let p12 = id.to_pkcs12(b"pw").unwrap();
    let back = Identity::from_pkcs12(&p12, b"pw").unwrap();
    assert_eq!(back.certificates(), id.certificates());
    let sig = back.sign(b"m").unwrap();
    id.certificates()[0].verify(b"m", &sig).unwrap();
    assert_eq!(
        Identity::from_pkcs12(&p12, b"wrong").unwrap_err().kind(),
        ErrorKind::Decryption
    );
    let mut tampered = p12.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 1;
    assert!(Identity::from_pkcs12(&tampered, b"pw").is_err());
    assert!(Identity::from_pkcs12(b"\x30\x00", b"pw").is_err());
    assert_eq!(
        id.to_pkcs12(b"").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    // A raw public key identity has no certificate to export.
    let p = ca.issue("DNS:x.example", "serverAuth");
    let raw = Identity::from_key_pem(p.key.as_bytes()).unwrap();
    assert_eq!(
        raw.to_pkcs12(b"pw").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    // Still signs.
    raw.sign(b"m").unwrap();
}

#[test]
fn encrypted_key_export_reloads_the_identity() {
    let ca = Ca::new("CA");
    let p = ca.issue(&format!("DNS:{HOST}"), "serverAuth");
    let id = Identity::from_pem(p.chain.as_bytes(), p.key.as_bytes()).unwrap();
    let key = id.to_encrypted_pkcs8_pem(b"pw").unwrap();
    assert!(key.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
    let back = Identity::from_pem_with_password(p.chain.as_bytes(), key.as_bytes(), b"pw").unwrap();
    let sig = back.sign(b"m").unwrap();
    id.certificates()[0].verify(b"m", &sig).unwrap();
    assert!(id.to_encrypted_pkcs8_pem(b"").is_err());
    assert!(!format!("{id:?}").contains("BEGIN"));
}

#[test]
fn system_trust_store() {
    let present = TrustStore::SYSTEM_BUNDLES
        .iter()
        .any(|p| std::path::Path::new(p).exists());
    match TrustStore::system() {
        Ok(store) => assert!(present && !store.is_empty()),
        Err(e) => assert!(!present, "{e}"),
    }
}
