//! Module self-tests: KATs of all families and extended PCTs.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::missing_docs_in_private_items
)]

use crypto_core::curve448::{Ed448PrivateKey, X448PrivateKey};
use crypto_core::curve25519::{Ed25519PrivateKey, X25519PrivateKey};
use crypto_core::ec::{EcCurve, EcPrivateKey};
use crypto_core::pqc::{
    MlDsaParams, MlDsaPrivateKey, MlKemDecapsKey, MlKemParams, SlhDsaParams, SlhDsaPrivateKey,
};
use crypto_core::rsa::RsaPrivateKey;
use crypto_core::selftest::{self, Family};

/// All KATs pass; the module stays in normal operation.
#[test]
fn all_kats_pass() {
    selftest::run_all().unwrap();
    for f in Family::ALL {
        selftest::run(f).unwrap();
    }
    selftest::state().unwrap();
}

/// Key generations with extended PCTs: all succeed without raising the
/// error state.
#[test]
fn key_generation_with_full_pairwise_tests() {
    selftest::set_full_pairwise_tests(true);
    for c in [EcCurve::P256, EcCurve::P384] {
        EcPrivateKey::generate(c).unwrap();
    }
    X25519PrivateKey::generate().unwrap();
    X448PrivateKey::generate().unwrap();
    Ed25519PrivateKey::generate().unwrap();
    Ed448PrivateKey::generate().unwrap();
    MlKemDecapsKey::generate(MlKemParams::MlKem768).unwrap();
    MlDsaPrivateKey::generate(MlDsaParams::MlDsa44).unwrap();
    SlhDsaPrivateKey::generate(SlhDsaParams::Shake128f).unwrap();
    RsaPrivateKey::generate(2048, &[1, 0, 1]).unwrap();
    selftest::state().unwrap();
}
