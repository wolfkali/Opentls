//! Certificates signed with stateful hash-based signatures (RFC 9802,
//! verification only, decisions.md §1.35): the HSS, XMSS and XMSS^MT
//! example certificates of RFC 9802 Appendices A to C, and generated XMSS /
//! XMSS^MT CA → EC leaf chains (`tests/data/hbs/SOURCE`), through
//! signature verification and path validation; tampered signatures and
//! mismatched keys are refused (parameters: `formats-store`
//! `tests/hbs_keys.rs`).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use formats_store::der::Time;
use formats_store::key::PublicKey;
use pki_x509::X509;
use pki_x509::display;
use pki_x509::verify::{self, Purpose, TrustStore, VerifyError, VerifyParams};
use std::path::PathBuf;

/// Certificate of `tests/data/hbs`.
fn cert(name: &str) -> X509 {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/hbs")
        .join(name);
    X509::from_pem(&std::fs::read(path).unwrap()).unwrap()
}

/// Verification parameters at 2027-01-01, `check_ss_signature` set so that
/// the anchors' own hash-based signatures are verified too.
fn params() -> VerifyParams {
    let mut p = VerifyParams {
        time: Some(Time::from_unix(1_798_761_600).unwrap()),
        ..VerifyParams::default()
    };
    p.flags.check_ss_signature = true;
    p
}

/// Copy of `x` with one byte of its signature flipped.
fn tampered(x: &X509) -> X509 {
    let mut der = x.der().to_vec();
    let n = der.len();
    der[n - 10] ^= 1;
    X509::from_der(der).unwrap()
}

#[test]
fn rfc9802_examples_verify() {
    for (file, alg, kind) in [
        ("rfc9802-hss.pem", "LMS", "HSS"),
        ("rfc9802-xmss.pem", "XMSS", "XMSS"),
        ("rfc9802-xmssmt.pem", "XMSSMT", "XMSS^MT"),
    ] {
        let x = cert(file);
        let c = x.cert().unwrap();
        let key = c.public_key().unwrap();
        assert_eq!(key.algorithm(), alg, "{file}");
        match (&key, kind) {
            (PublicKey::Hss(k), "HSS") => {
                assert_eq!(k.levels(), 1);
                assert_eq!(k.top().lms_params().name(), "LMS_SHA256_M32_H5");
            }
            (PublicKey::Xmss(k), "XMSS") => assert_eq!(k.params().name(), "XMSS-SHA2_10_256"),
            (PublicKey::XmssMt(k), "XMSS^MT") => {
                assert_eq!(k.params().name(), "XMSSMT-SHA2_20/2_256");
            }
            _ => panic!("{file}: unexpected key {key:?}"),
        }
        c.verify_signature(&key).unwrap();
        // SPKI round trip (raw key, parameters absent).
        assert_eq!(
            PublicKey::from_der(&key.to_der().unwrap())
                .unwrap()
                .to_der()
                .unwrap(),
            key.to_der().unwrap()
        );
        // Path validation with the certificate as its own anchor.
        let mut store = TrustStore::new();
        store.add(x.clone());
        let res = verify::verify(&x, &[], &store, &params());
        assert!(res.is_valid(), "{file}: {}", res.error);
        // Tampered signature.
        let bad = tampered(&x);
        assert!(
            bad.cert().unwrap().verify_signature(&key).is_err(),
            "{file}"
        );
        let mut store = TrustStore::new();
        store.add(bad.clone());
        let res = verify::verify(&bad, &[], &store, &params());
        assert!(!res.is_valid(), "{file}");
        // Text output names the parameter sets.
        let text = display::x509_text(&c, 0).unwrap();
        assert!(
            String::from_utf8_lossy(&text).contains("Public-Key"),
            "{file}"
        );
    }
}

#[test]
fn generated_chains_verify() {
    for kind in ["xmss", "xmssmt"] {
        let ca = cert(&format!("{kind}-ca.pem"));
        let leaf = cert(&format!("{kind}-leaf.pem"));
        let mut store = TrustStore::new();
        store.add(ca.clone());
        let mut p = params();
        p.purpose = Some(Purpose::SslServer);
        let res = verify::verify(&leaf, &[], &store, &p);
        assert!(res.is_valid(), "{kind}: {}", res.error);
        assert_eq!(res.chain.len(), 2);
        // Tampered leaf signature.
        let res = verify::verify(&tampered(&leaf), &[], &store, &p);
        assert_eq!(res.error, VerifyError::CERT_SIGNATURE_FAILURE, "{kind}");
        // Wrong anchor: the other scheme's CA (same structure, other key).
        let other = cert(if kind == "xmss" {
            "xmssmt-ca.pem"
        } else {
            "xmss-ca.pem"
        });
        let key = other.cert().unwrap().public_key().unwrap();
        assert!(
            leaf.cert().unwrap().verify_signature(&key).is_err(),
            "{kind}"
        );
    }
}
