//! Differential tests of printing (`EVP_PKEY_print_*`) against
//! `openssl` 4.x: text byte-for-byte identical to `openssl pkey -text`,
//! `-text_pub` and `pkeyparam -text`, for each family of the base.
//! Ephemeral keys.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{openssl, openssl_available};
use formats_store::display;
use formats_store::key::PrivateKey;
use formats_store::params::DomainParams;

/// `genpkey` arguments for each family.
fn families() -> Vec<Vec<&'static str>> {
    vec![
        vec!["-algorithm", "RSA"],
        vec!["-algorithm", "RSA-PSS"],
        vec![
            "-algorithm",
            "RSA-PSS",
            "-pkeyopt",
            "rsa_pss_keygen_md:sha256",
            "-pkeyopt",
            "rsa_pss_keygen_mgf1_md:sha256",
            "-pkeyopt",
            "rsa_pss_keygen_saltlen:32",
        ],
        vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        vec!["-algorithm", "X25519"],
        vec!["-algorithm", "X448"],
        vec!["-algorithm", "ED25519"],
        vec!["-algorithm", "ED448"],
        vec!["-algorithm", "ML-KEM-512"],
        vec!["-algorithm", "ML-DSA-44"],
        vec!["-algorithm", "SLH-DSA-SHA2-128f"],
    ]
}

#[test]
fn key_text_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for args in families() {
        let pem = openssl(&[&["genpkey"][..], &args].concat(), b"");
        let key = PrivateKey::from_pem(&pem).unwrap();
        let theirs = openssl(&["pkey", "-text", "-noout"], &pem);
        let ours = display::private_key_text(&key, 0).unwrap();
        assert_eq!(
            String::from_utf8_lossy(ours.expose_secret()),
            String::from_utf8_lossy(&theirs),
            "{args:?}"
        );
        let theirs = openssl(&["pkey", "-text_pub", "-noout"], &pem);
        let ours = display::public_key_text(&key.public_key(), 0).unwrap();
        assert_eq!(ours, String::from_utf8_lossy(&theirs), "{args:?}");
    }
}

/// PSS restrictions with MGF1-SHA1 (OpenSSL default value for
/// `rsa_pss_keygen_md` alone): refused at import (§1.11), so neither
/// printed nor re-emitted.
#[test]
fn pss_restrictions_with_sha1_mgf1_are_refused() {
    if !openssl_available() {
        return;
    }
    let pem = openssl(
        &[
            "genpkey",
            "-algorithm",
            "RSA-PSS",
            "-pkeyopt",
            "rsa_pss_keygen_md:sha256",
        ],
        b"",
    );
    assert!(matches!(
        PrivateKey::from_pem(&pem),
        Err(formats_store::Error::Crypto(
            crypto_core::Error::Prohibited { .. }
        ))
    ));
    let public = openssl(&["pkey", "-pubout"], &pem);
    assert!(matches!(
        formats_store::key::PublicKey::from_pem(&public),
        Err(formats_store::Error::Crypto(
            crypto_core::Error::Prohibited { .. }
        ))
    ));
}

#[test]
fn params_text_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for curve in ["P-256", "P-384"] {
        let opt = format!("ec_paramgen_curve:{curve}");
        let args = [
            "genpkey",
            "-genparam",
            "-algorithm",
            "EC",
            "-pkeyopt",
            opt.as_str(),
        ];
        let pem = openssl(&args, b"");
        let p = DomainParams::from_pem(&pem).unwrap();
        let theirs = openssl(&["pkeyparam", "-text", "-noout"], &pem);
        assert_eq!(
            display::params_text(&p, 0).unwrap(),
            String::from_utf8_lossy(&theirs),
            "{args:?}"
        );
    }
    // `ecparam -text`.
    let pem = openssl(&["ecparam", "-name", "prime256v1"], b"");
    let p = DomainParams::from_pem(&pem).unwrap();
    let theirs = openssl(&["ecparam", "-text", "-noout"], &pem);
    assert_eq!(
        display::params_text(&p, 0).unwrap(),
        String::from_utf8_lossy(&theirs)
    );
}

/// `asn1parse`: output identical to `openssl asn1parse -inform DER` (with
/// and without `-i`, with `-dump`), including on corrupted inputs (text
/// up to the error).
#[test]
fn asn1parse_matches_openssl() {
    if !openssl_available() {
        return;
    }
    let key = openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ],
        b"",
    );
    let kp = common::temp_file("akey", &key);
    let cert = openssl(
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            kp.to_str().unwrap(),
            "-subj",
            "/C=FR/O=Société Test/CN=asn1.example",
            "-days",
            "2",
            "-outform",
            "DER",
            "-addext",
            "subjectAltName=DNS:a.example,IP:10.0.0.1",
        ],
        b"",
    );
    let pkcs12 = openssl(
        &[
            "pkcs12",
            "-export",
            "-inkey",
            kp.to_str().unwrap(),
            "-passout",
            "pass:x",
            "-certpbe",
            "NONE",
            "-keypbe",
            "NONE",
        ],
        &openssl(&["x509", "-inform", "DER"], &cert),
    );
    let key_der = openssl(&["pkey", "-outform", "DER"], &key);
    let mut corrupt = cert.clone();
    corrupt.truncate(cert.len() - 10);
    for (name, der) in [
        ("cert", cert),
        ("pkcs12", pkcs12),
        ("key", key_der),
        ("corrupt", corrupt),
        // Indefinite length running past the enclosing definite length
        // (fuzzing find: arithmetic underflow in our port).
        (
            "indefinite overflow",
            vec![0x60, 0x03, 0x26, 0x80, 0x00, 0x00],
        ),
        (
            "indefinite in definite",
            vec![0x30, 0x06, 0x30, 0x80, 0x00, 0x00, 0x05, 0x00],
        ),
    ] {
        let p = common::temp_file("adata", &der);
        for (flags, indent, dump) in [
            (&[][..], false, None),
            (&["-i"][..], true, None),
            (&["-dump"][..], false, Some(usize::MAX)),
            (&["-i", "-dlimit", "8"][..], true, Some(8)),
        ] {
            let mut a = vec!["asn1parse", "-inform", "DER", "-in", p.to_str().unwrap()];
            a.extend_from_slice(flags);
            let out = std::process::Command::new("openssl")
                .args(&a)
                .output()
                .unwrap();
            let ours = display::asn1parse(&der, indent, dump);
            assert_eq!(
                String::from_utf8_lossy(&ours.text),
                String::from_utf8_lossy(&out.stdout),
                "{name} {flags:?}"
            );
            assert_eq!(ours.complete, out.status.success(), "{name} {flags:?}");
        }
    }
}
