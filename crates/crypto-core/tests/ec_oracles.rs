//! Active-set elliptic curves (P-256, P-384) against `openssl`
//! (OpenSSL 4.0.3). Other curves are retired and refused by name
//! (`docs/specs/decisions.md` §1.12).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::*;
use crypto_core::digest::{DigestAlgorithm as D, hash};
use crypto_core::ec::{EcCurve, EcPrivateKey, EcPublicKey, EcdsaNonce};

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

fn curve_oid(c: EcCurve) -> &'static [u8] {
    match c {
        EcCurve::P256 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        EcCurve::P384 => &[0x2b, 0x81, 0x04, 0x00, 0x22],
    }
}

/// Active-set curves.
const CURVES: [EcCurve; 2] = [EcCurve::P256, EcCurve::P384];

/// ECPrivateKey (SEC 1 / RFC 5915) DER.
fn sec1_der(k: &EcPrivateKey) -> Vec<u8> {
    let c = k.public_key().curve();
    let mut pubbits = vec![0u8];
    pubbits.extend(k.public_key().to_sec1(false));
    der_seq(&[
        der_uint(&[1]),
        der_tlv(0x04, k.d().expose_secret()),
        der_tlv(0xa0, &der_tlv(0x06, curve_oid(c))),
        der_tlv(0xa1, &der_tlv(0x03, &pubbits)),
    ])
}

fn spki_der(p: &EcPublicKey) -> Vec<u8> {
    let alg = der_seq(&[
        der_tlv(0x06, OID_EC_PUBLIC_KEY),
        der_tlv(0x06, curve_oid(p.curve())),
    ]);
    let mut bits = vec![0u8];
    bits.extend(p.to_sec1(false));
    der_seq(&[alg, der_tlv(0x03, &bits)])
}

fn sig_der(r: &[u8], s: &[u8]) -> Vec<u8> {
    der_seq(&[der_uint(r), der_uint(s)])
}

fn pkeyutl(key: &std::path::Path, args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let mut a = vec![
        "pkeyutl",
        "-inkey",
        key.to_str().unwrap(),
        "-keyform",
        "DER",
    ];
    a.extend_from_slice(args);
    try_openssl(&a, input).or_else(|| try_openssl_allow_sha1(&a, input))
}

#[test]
fn names_and_sizes() {
    assert_eq!(EcCurve::from_name("P-256").unwrap(), EcCurve::P256);
    assert_eq!(EcCurve::from_name("secp256r1").unwrap(), EcCurve::P256);
    assert_eq!(EcCurve::P256.name(), "prime256v1");
    assert_eq!(EcCurve::P384.field_len(), 48);
    assert_eq!(EcCurve::P384.scalar_len(), 48);
    assert_eq!(EcCurve::P384.security_bits(), 192);
    assert!(EcCurve::from_name("secp192r1").is_err());
    // Retired curves (§1.12): explicit refusal.
    for n in [
        "P-224",
        "P-521",
        "secp521r1",
        "secp256k1",
        "brainpoolP256r1",
        "SM2",
    ] {
        assert!(
            matches!(
                EcCurve::from_name(n),
                Err(crypto_core::Error::Prohibited { .. })
            ),
            "{n}"
        );
    }
}

#[test]
fn deterministic_ecdsa_is_identical_to_openssl() {
    if !openssl_available() {
        return;
    }
    for curve in CURVES {
        let key = EcPrivateKey::generate(curve).unwrap();
        let path = temp_file("ec.der", &sec1_der(&key));
        for (name, alg) in [
            ("SHA256", D::Sha256),
            ("SHA384", D::Sha384),
            ("SHA512", D::Sha512),
        ] {
            let mut dg = vec![0u8; alg.output_len()];
            hash(alg, curve.name().as_bytes(), &mut dg).unwrap();
            let (r, s) = key.sign(&dg, EcdsaNonce::Deterministic(alg)).unwrap();
            let theirs = pkeyutl(
                &path,
                &[
                    "-sign",
                    "-pkeyopt",
                    &format!("digest:{name}"),
                    "-pkeyopt",
                    "nonce-type:1",
                ],
                &dg,
            )
            .unwrap_or_else(|| panic!("openssl {curve:?}"));
            assert_eq!(hex(&sig_der(&r, &s)), hex(&theirs), "{curve:?} {name}");
            key.public_key().verify(&dg, &r, &s).unwrap();
        }
    }
}

#[test]
fn random_ecdsa_interoperates() {
    if !openssl_available() {
        return;
    }
    for curve in CURVES {
        let key = EcPrivateKey::generate(curve).unwrap();
        let path = temp_file("ec.der", &sec1_der(&key));
        let mut dg = [0u8; 32];
        hash(D::Sha256, b"random", &mut dg).unwrap();
        let (r, s) = key.sign(&dg, EcdsaNonce::Random).unwrap();
        let sigp = temp_file("ec.sig", &sig_der(&r, &s));
        assert!(
            pkeyutl(
                &path,
                &[
                    "-verify",
                    "-pkeyopt",
                    "digest:SHA256",
                    "-sigfile",
                    sigp.to_str().unwrap()
                ],
                &dg
            )
            .is_some(),
            "{curve:?}"
        );
        let theirs = pkeyutl(&path, &["-sign", "-pkeyopt", "digest:SHA256"], &dg).unwrap();
        let it = der_items(&theirs);
        key.public_key().verify(&dg, &it[0].1, &it[1].1).unwrap();
        let mut bad = dg;
        bad[3] ^= 0x10;
        assert!(key.public_key().verify(&bad, &r, &s).is_err());
        assert!(key.public_key().verify(&dg, &s, &r).is_err());
        assert!(key.public_key().verify(&dg, &[0], &s).is_err());
    }
}

#[test]
fn ecdh_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for curve in CURVES {
        let theirs = openssl(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                &format!("ec_paramgen_curve:{}", curve.name()),
                "-outform",
                "DER",
            ],
            b"",
        );
        let tpath = temp_file("ec-theirs.der", &theirs);
        let tpub = openssl(
            &[
                "pkey",
                "-inform",
                "DER",
                "-in",
                tpath.to_str().unwrap(),
                "-pubout",
                "-outform",
                "DER",
            ],
            b"",
        );
        let point = &der_items(&tpub)[1].1[1..];
        let their_pub = EcPublicKey::from_sec1(curve, point).unwrap();
        let ours = EcPrivateKey::generate(curve).unwrap();
        let opath = temp_file("ec-ours.der", &spki_der(ours.public_key()));
        let z_theirs = openssl(
            &[
                "pkeyutl",
                "-derive",
                "-inkey",
                tpath.to_str().unwrap(),
                "-keyform",
                "DER",
                "-peerkey",
                opath.to_str().unwrap(),
                "-peerform",
                "DER",
            ],
            b"",
        );
        let z = ours.ecdh(&their_pub).unwrap();
        assert_eq!(hex(z.expose_secret()), hex(&z_theirs), "{curve:?}");
        assert_eq!(z.len(), curve.field_len());
    }
}

#[test]
fn compressed_points_match_openssl() {
    if !openssl_available() {
        return;
    }
    for curve in CURVES {
        for _ in 0..3 {
            let key = EcPrivateKey::generate(curve).unwrap();
            let path = temp_file("ec.der", &sec1_der(&key));
            let comp = openssl(
                &[
                    "ec",
                    "-inform",
                    "DER",
                    "-in",
                    path.to_str().unwrap(),
                    "-pubout",
                    "-outform",
                    "DER",
                    "-conv_form",
                    "compressed",
                ],
                b"",
            );
            let point = &der_items(&comp)[1].1[1..];
            assert_eq!(
                hex(&key.public_key().to_sec1(true)),
                hex(point),
                "{curve:?}"
            );
            let back = EcPublicKey::from_sec1(curve, point).unwrap();
            assert_eq!(&back, key.public_key());
        }
    }
}

#[test]
fn invalid_points_and_scalars_are_rejected() {
    for &curve in EcCurve::ALL {
        let key = EcPrivateKey::generate(curve).unwrap();
        let mut enc = key.public_key().to_sec1(false);
        let last = enc.len() - 1;
        enc[last] ^= 1; // off the curve
        assert!(EcPublicKey::from_sec1(curve, &enc).is_err(), "{curve:?}");
        assert!(EcPublicKey::from_sec1(curve, &[0x00]).is_err());
        assert!(EcPublicKey::from_sec1(curve, &enc[..enc.len() - 1]).is_err());
        let flen = curve.field_len();
        let mut big = vec![0x04];
        big.extend(vec![0xff; 2 * flen]); // coordinates ≥ p
        assert!(EcPublicKey::from_sec1(curve, &big).is_err());
        assert!(EcPrivateKey::from_bytes(curve, &[0]).is_err());
        assert!(EcPrivateKey::from_bytes(curve, &vec![0xff; curve.scalar_len()]).is_err());
        // Round trip and symmetric ECDH.
        let other = EcPrivateKey::generate(curve).unwrap();
        let again = EcPrivateKey::from_bytes(curve, key.d().expose_secret()).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        assert_eq!(
            key.ecdh(other.public_key()).unwrap().expose_secret(),
            other.ecdh(key.public_key()).unwrap().expose_secret()
        );
        let comp = key.public_key().to_sec1(true);
        assert_eq!(
            &EcPublicKey::from_sec1(curve, &comp).unwrap(),
            key.public_key()
        );
    }
}

/// Consistent import of a `(d, Q)` pair (`EC_KEY_check_key`): accepted if
/// `d·G = Q`, refused otherwise or on another curve.
#[test]
fn ec_pairwise_import() {
    for curve in [EcCurve::P256, EcCurve::P384] {
        let a = EcPrivateKey::generate(curve).unwrap();
        let b = EcPrivateKey::generate(curve).unwrap();
        let d = a.d();
        let ok = EcPrivateKey::from_parts(curve, d.expose_secret(), a.public_key()).unwrap();
        assert_eq!(
            ok.public_key().to_sec1(false),
            a.public_key().to_sec1(false)
        );
        assert!(EcPrivateKey::from_parts(curve, d.expose_secret(), b.public_key()).is_err());
    }
    let a = EcPrivateKey::generate(EcCurve::P256).unwrap();
    let other = EcPrivateKey::generate(EcCurve::P384).unwrap();
    assert!(
        EcPrivateKey::from_parts(EcCurve::P256, a.d().expose_secret(), other.public_key()).is_err()
    );
}
