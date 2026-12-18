//! Module error state (separate test binary: the state is process-global
//! and permanent).
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::missing_docs_in_private_items
)]

use crypto_core::Error;
use crypto_core::aead::Gcm;
use crypto_core::cipher::Aes;
use crypto_core::digest::DigestAlgorithm as D;
use crypto_core::ec::{EcCurve, EcPrivateKey};
use crypto_core::mac::HmacAny;
use crypto_core::pqc::{MlKemDecapsKey, MlKemParams};
use crypto_core::selftest::{self, Family};

/// Once the error state is raised, all gates refuse, including for families
/// already tested, and the state is never cleared.
#[test]
fn error_state_blocks_every_family() {
    let key = EcPrivateKey::generate(EcCurve::P256).unwrap();
    let gcm = Gcm::new(Aes::new(&[0u8; 16]).unwrap());
    selftest::enter_error_state();
    let st = |r: Result<(), Error>| assert_eq!(r, Err(Error::SelfTestFailed));
    st(selftest::state());
    st(selftest::run(Family::Digest));
    st(selftest::run_all());
    st(EcPrivateKey::generate(EcCurve::P256).map(|_| ()));
    st(key.ecdh(key.public_key()).map(|_| ()));
    st(gcm
        .seal_in_place(&[0u8; 12], b"", &mut [0u8; 4])
        .map(|_| ()));
    st(HmacAny::new(D::Sha256, b"k").map(|_| ()));
    st(crypto_core::rand::bytes(&mut [0u8; 8]));
    st(MlKemDecapsKey::generate(MlKemParams::MlKem512).map(|_| ()));
    let mut okm = [0u8; 16];
    st(crypto_core::kdf::hkdf(
        D::Sha256,
        b"",
        b"ikm",
        b"",
        &mut okm,
    ));
    // Families added with their own gate.
    let p = crypto_core::kdf::Argon2Params::new(
        crypto_core::kdf::Argon2Variant::Argon2id,
        b"pw",
        b"saltsalt",
    );
    st(crypto_core::kdf::argon2(&p, &mut okm));
    st(crypto_core::kdf::tls12_prf(
        D::Sha256,
        b"s",
        b"l",
        b"",
        &mut okm,
    ));
    let siv = crypto_core::aead::AesGcmSiv::new(&[0u8; 16]).unwrap();
    st(siv.seal_in_place(&[0; 12], b"", &mut [0u8; 4]).map(|_| ()));
    let siv = crypto_core::aead::AesSiv::new(&[0u8; 32]).unwrap();
    st(siv.seal_in_place(&[], &mut [0u8; 4]).map(|_| ()));
    let aes = Aes::new(&[0u8; 16]).unwrap();
    let mut w = [0u8; 24];
    st(crypto_core::cipher::keywrap::aes_key_wrap(&aes, &[0; 16], &mut w).map(|_| ()));
    st(crypto_core::cipher::keywrap::aes_key_wrap_pad(&aes, &[0; 5], &mut w).map(|_| ()));
    let suite = crypto_core::hpke::Suite {
        kem: crypto_core::hpke::Kem::X25519Sha256,
        kdf: crypto_core::hpke::Kdf::HkdfSha256,
        aead: crypto_core::hpke::Aead::Aes128Gcm,
    };
    st(crypto_core::hpke::setup_base_sender(suite, &[9; 32], b"").map(|_| ()));
    st(crypto_core::pqc::CompositeMlDsaPrivateKey::generate(
        crypto_core::pqc::CompositeMlDsaParams::MlDsa44Ed25519,
    )
    .map(|_| ()));
    let ek = MlKemDecapsKey::from_seed(MlKemParams::MlKem512, &[0; 64]);
    st(ek
        .encaps_key()
        .encapsulate_deterministic(&[0; 32])
        .map(|_| ()));
}
