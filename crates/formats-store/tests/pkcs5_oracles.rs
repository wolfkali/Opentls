//! Differential tests of encrypted PKCS#8 (PBES2) against `openssl` 4.x.
//! Ephemeral keys and passwords, generated on the fly.
//!
//! - Files from `openssl pkcs8 -topk8` (base SHA-2 PRFs, each AES)
//!   decrypted here identically to the plaintext PKCS#8.
//! - Files produced here: same DER structure as OpenSSL (salt and IV
//!   aside) and decrypted by `openssl pkcs8`.
//! - Wrong password: a single error; proscribed (§1.9) and
//!   removed schemes (SHA-1 PRF, SHA-224, SHA-512/t, scrypt, Camellia, ARIA;
//!   `docs/specs/decisions.md` §1.11 and §1.12) refused.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{openssl, openssl_available, try_openssl};
use formats_store::Error;
use formats_store::key::PrivateKey;
use formats_store::pkcs5::{Cipher, Kdf, Pbes2Params, Prf};

/// Test password, non-ASCII: PBES2 takes the UTF-8 bytes as
/// they are, as in OpenSSL.
const PASS: &str = "pässwörd-Ω";

/// `asn1parse` tree without the hex dumps (salt, IV, ciphertext).
fn shape(der: &[u8]) -> Vec<String> {
    let text = String::from_utf8(openssl(&["asn1parse", "-inform", "DER"], der)).unwrap();
    text.lines()
        .map(|l| {
            l.split("[HEX DUMP]")
                .next()
                .unwrap_or("")
                .trim_end()
                .to_owned()
        })
        .collect()
}

/// `openssl pkcs8 -topk8` options and the equivalent parameters here.
fn variants() -> Vec<(Vec<&'static str>, Pbes2Params)> {
    let pbkdf2 = |prf, cipher| Pbes2Params {
        kdf: Kdf::Pbkdf2 {
            prf,
            iterations: 2048,
        },
        cipher,
        salt_len: 16,
    };
    vec![
        (vec![], Pbes2Params::openssl_default()),
        (
            vec!["-v2", "aes-128-cbc"],
            pbkdf2(Prf::HmacSha256, Cipher::Aes128Cbc),
        ),
        (
            vec!["-v2", "aes-192-cbc"],
            pbkdf2(Prf::HmacSha256, Cipher::Aes192Cbc),
        ),
        (
            vec!["-v2prf", "hmacWithSHA384"],
            pbkdf2(Prf::HmacSha384, Cipher::Aes256Cbc),
        ),
        (
            vec!["-v2prf", "hmacWithSHA512"],
            pbkdf2(Prf::HmacSha512, Cipher::Aes256Cbc),
        ),
    ]
}

#[test]
fn openssl_encrypted_keys_are_read_and_ours_match_its_structure() {
    if !openssl_available() {
        return;
    }
    let pass_arg = format!("pass:{PASS}");
    for alg in ["EC", "ED25519"] {
        let key_pem = if alg == "EC" {
            openssl(
                &[
                    "genpkey",
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                ],
                b"",
            )
        } else {
            openssl(&["genpkey", "-algorithm", alg], b"")
        };
        let plain = openssl(
            &["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"],
            &key_pem,
        );
        for (opts, params) in variants() {
            let mut a = vec!["pkcs8", "-topk8", "-outform", "DER", "-passout", &pass_arg];
            a.extend(&opts);
            let enc = openssl(&a, &key_pem);

            let key = PrivateKey::from_encrypted_der(&enc, PASS.as_bytes())
                .unwrap_or_else(|e| panic!("{alg} {opts:?}: {e}"));
            assert!(key.to_der().unwrap().ct_eq(&plain), "{alg} {opts:?}");
            assert_eq!(
                PrivateKey::from_encrypted_der(&enc, b"wrong").err(),
                Some(Error::DecryptionFailed),
                "{alg} {opts:?}"
            );

            // Our ciphertext: same structure, readable by OpenSSL.
            let ours = key.to_encrypted_der(PASS.as_bytes(), &params).unwrap();
            assert_eq!(shape(&ours), shape(&enc), "{alg} {opts:?}: structure");
            let back = openssl(
                &[
                    "pkey", "-inform", "DER", "-passin", &pass_arg, "-outform", "DER",
                ],
                &ours,
            );
            assert_eq!(back, plain, "{alg} {opts:?}: OpenSSL decrypts");
        }
    }
}

#[test]
fn encrypted_pem_round_trip_with_openssl() {
    if !openssl_available() {
        return;
    }
    let pass_arg = format!("pass:{PASS}");
    let key_pem = openssl(&["genpkey", "-algorithm", "ML-DSA-44"], b"");
    let key = PrivateKey::from_pem(&key_pem).unwrap();
    for params in [Pbes2Params::default(), Pbes2Params::openssl_default()] {
        let pem = key.to_encrypted_pem(PASS.as_bytes(), &params).unwrap();
        assert!(
            pem.expose_secret()
                .starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
        );
        assert_eq!(
            PrivateKey::from_pem(pem.expose_secret()).err(),
            Some(Error::PasswordRequired)
        );
        let back =
            PrivateKey::from_pem_with_password(pem.expose_secret(), PASS.as_bytes()).unwrap();
        assert!(
            back.to_der()
                .unwrap()
                .ct_eq(key.to_der().unwrap().expose_secret())
        );
        let out = openssl(&["pkey", "-passin", &pass_arg], pem.expose_secret());
        assert_eq!(out, key_pem, "{params:?}");
    }
    // Plaintext key read even if a password is supplied.
    assert!(PrivateKey::from_pem_with_password(&key_pem, b"unused").is_ok());
}

#[test]
fn prohibited_encryption_schemes_are_refused() {
    if !openssl_available() {
        return;
    }
    let key_pem = openssl(&["genpkey", "-algorithm", "ED25519"], b"");
    let cases: [&[&str]; 11] = [
        &["-v1", "PBE-SHA1-3DES"],
        &["-v1", "PBE-SHA1-RC2-40"],
        &["-v1", "PBE-MD5-DES"],
        &["-v2", "des3"],
        // Removed (§1.11, §1.12).
        &["-v2prf", "hmacWithSHA1"],
        &["-v2prf", "hmacWithSHA224"],
        &["-v2prf", "hmacWithSHA512-256"],
        &["-scrypt"],
        &["-v2", "camellia-128-cbc"],
        &["-v2", "aria-256-cbc"],
        &["-v2", "seed-cbc"],
    ];
    let mut seen = 0;
    for opts in cases {
        let mut a = vec!["pkcs8", "-topk8", "-outform", "DER", "-passout", "pass:x"];
        a.extend(opts);
        // Some schemes require OpenSSL's "legacy" provider.
        let Some(enc) = try_openssl(&a, &key_pem) else {
            continue;
        };
        seen += 1;
        assert!(
            matches!(
                PrivateKey::from_encrypted_der(&enc, b"x"),
                Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
            ),
            "{opts:?}"
        );
    }
    assert!(seen >= 8, "too few proscribed schemes produced by OpenSSL");

    // Historical PEM encryption (EVP_BytesToKey + MD5).
    let rsa = openssl(&["genpkey", "-algorithm", "RSA"], b"");
    if let Some(legacy) = try_openssl(
        &["rsa", "-traditional", "-aes256", "-passout", "pass:x"],
        &rsa,
    ) {
        assert!(matches!(
            PrivateKey::from_pem_with_password(&legacy, b"x"),
            Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
        ));
    }
}
