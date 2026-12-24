//! Stateful hash-based keys in the formats (RFC 9802, decisions.md §1.35):
//! HSS / XMSS / XMSS^MT `SubjectPublicKeyInfo` (raw key in the BIT STRING,
//! parameters absent), signature `AlgorithmIdentifier`s, verification
//! through [`PublicKey::verify`], and refusal of every stateful private
//! key (PKCS#8, plaintext or not) with a typed policy error.
//!
//! Vectors: RFC 8554 Appendix F test case 2 and the XMSS reference
//! vectors, read from `crypto-core/tests/data/hbs`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use formats_store::Error;
use formats_store::der::Reader;
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::signature::SignatureAlgorithm;
use formats_store::spki::AlgorithmIdentifier;
use std::path::PathBuf;

/// `id-alg-hss-lms-hashsig` content octets.
const HSS: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x03, 0x11,
];
/// `id-alg-xmss-hashsig` content octets.
const XMSS: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x22];
/// `id-alg-xmssmt-hashsig` content octets.
const XMSSMT: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x23];

/// DER TLV (short or two-byte long form).
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match content.len() {
        n if n < 128 => v.push(n as u8),
        n if n < 256 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend_from_slice(content);
    v
}

/// `AlgorithmIdentifier` with `oid`, and NULL parameters if `null`.
fn alg_id(oid: &[u8], null: bool) -> Vec<u8> {
    let mut c = tlv(0x06, oid);
    if null {
        c.extend([0x05, 0x00]);
    }
    tlv(0x30, &c)
}

/// SPKI for the raw key `pk`.
fn spki(oid: &[u8], pk: &[u8], null: bool) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend_from_slice(pk);
    let mut c = alg_id(oid, null);
    c.extend(tlv(0x03, &bits));
    tlv(0x30, &c)
}

/// `(pk, msg, sig)` of entry `name` of a `crypto-core/tests/data/hbs` file.
fn vector(file: &str, name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../crypto-core/tests/data/hbs")
        .join(file);
    let text = std::fs::read_to_string(path).unwrap();
    let block = text
        .split("\n[")
        .find(|b| b.starts_with(name))
        .unwrap_or_else(|| panic!("{name}"));
    let field = |k: &str| {
        let line = block
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k} = ")))
            .unwrap();
        (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    (field("pk"), field("msg"), field("sig"))
}

/// Signature algorithm read from an encoded `AlgorithmIdentifier`.
fn sig_alg(der: &[u8]) -> Result<SignatureAlgorithm, Error> {
    let mut r = Reader::new(der);
    SignatureAlgorithm::from_algorithm(&AlgorithmIdentifier::read(&mut r).unwrap())
}

#[test]
fn spki_round_trip_and_verify() {
    let cases = [
        (
            HSS,
            "rfc8554-appendix-f.txt",
            "RFC 8554 Test Case 2",
            "LMS",
            SignatureAlgorithm::Hss,
        ),
        (
            XMSS,
            "xmss-reference.txt",
            "XMSS 0x00000010]",
            "XMSS",
            SignatureAlgorithm::Xmss,
        ),
        (
            XMSSMT,
            "xmss-reference.txt",
            "XMSSMT 0x00000022]",
            "XMSSMT",
            SignatureAlgorithm::XmssMt,
        ),
    ];
    for (oid, file, name, alg, sa) in cases {
        let (pk, msg, sig) = vector(file, name);
        let der = spki(oid, &pk, false);
        let key = PublicKey::from_der(&der).unwrap();
        assert_eq!(key.algorithm(), alg);
        assert_eq!(key.to_der().unwrap(), der, "{name}");
        assert_eq!(key.key_bytes().unwrap(), pk);
        assert_eq!(SignatureAlgorithm::default_for(&key).unwrap(), sa);
        assert_eq!(sig_alg(&alg_id(oid, false)).unwrap(), sa);
        assert_eq!(sa.to_der().unwrap(), alg_id(oid, false));
        key.verify(&sa, &msg, &sig).unwrap();
        let mut bad = sig.clone();
        bad[sig.len() / 2] ^= 4;
        assert!(matches!(
            key.verify(&sa, &msg, &bad),
            Err(Error::SignatureInvalid)
        ));
        // Another algorithm than the key's.
        let other = if sa == SignatureAlgorithm::Hss {
            SignatureAlgorithm::Xmss
        } else {
            SignatureAlgorithm::Hss
        };
        assert!(sa.matches_key(&key));
        assert!(!other.matches_key(&key));
        assert!(matches!(
            key.verify(&other, &msg, &sig),
            Err(Error::UnsupportedParameters)
        ));
        // Parameters present (RFC 9802 §4, §7: MUST be absent).
        assert!(matches!(
            PublicKey::from_der(&spki(oid, &pk, true)),
            Err(Error::UnsupportedParameters)
        ));
        assert!(matches!(
            sig_alg(&alg_id(oid, true)),
            Err(Error::UnsupportedParameters)
        ));
        // Truncated key.
        assert!(PublicKey::from_der(&spki(oid, &pk[..pk.len() - 1], false)).is_err());
        // Text output.
        let text = formats_store::display::public_key_text(&key, 0).unwrap();
        assert!(text.contains("Public-Key"), "{text}");
    }
}

#[test]
fn stateful_private_keys_are_refused() {
    for oid in [HSS, XMSS, XMSSMT] {
        // OneAsymmetricKey v0 { version, alg, OCTET STRING privateKey }.
        let mut c = tlv(0x02, &[0]);
        c.extend(alg_id(oid, false));
        c.extend(tlv(0x04, &[0u8; 64]));
        let der = tlv(0x30, &c);
        let err = PrivateKey::from_der(&der).unwrap_err();
        assert!(err.is_prohibited(), "{err:?}");
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            formats_store::base64::encode_to_string(&der)
        );
        assert!(
            PrivateKey::from_pem(pem.as_bytes())
                .unwrap_err()
                .is_prohibited()
        );
    }
}
