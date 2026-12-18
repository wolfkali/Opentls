//! PKCS#12 differential tests against `openssl pkcs12` 4.x. Ephemeral keys,
//! certificates and passwords, generated on the fly.
//!
//! - PFX from `openssl pkcs12 -export -pbmac1_pbkdf2` in its variants
//!   (PBMAC1 SHA-256/512, iterations, no encryption, AES-128, chain,
//!   certificates only, empty or non-ASCII password) read back: key,
//!   certificates and attributes (`friendlyName`, `localKeyID`, section 1.14)
//!   identical to OpenSSL's.
//! - PFX produced here: MAC verified and content opened by OpenSSL; same
//!   outer structure and same `-info` summary as an OpenSSL PFX.
//! - Refusals: wrong password, missing MAC (by default), classic MAC
//!   (PKCS12KDF, removed: `docs/specs/decisions.md` §1.12), proscribed PBEs
//!   (`-legacy`, 3DES), MD5 MAC.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{openssl, openssl_available, temp_file, try_openssl};
use formats_store::Error;
use formats_store::key::PrivateKey;
use formats_store::pem;
use formats_store::pkcs5::{Pbes2Params, Prf};
use formats_store::pkcs12::{self, ExportParams, Integrity, MacParams, ParseOptions};

/// Non-ASCII password (UTF-8 for PBMAC1 and PBES2, as in OpenSSL).
const PASS: &str = "pässwörd-Ω";

/// Test entity: key (PEM), certificate (PEM), two chain certificates
/// (concatenated PEM), and their DER.
struct Fixture {
    /// Entity key (PEM).
    key_pem: Vec<u8>,
    /// Entity certificate (PEM).
    cert_pem: Vec<u8>,
    /// Additional certificates (concatenated PEM).
    chain_pem: Vec<u8>,
    /// Entity certificate (DER).
    cert_der: Vec<u8>,
    /// Additional certificates (DER).
    chain_der: Vec<Vec<u8>>,
}

/// Ephemeral self-signed certificate: (PEM key, PEM certificate).
fn self_signed(cn: &str, alg: &[&str]) -> (Vec<u8>, Vec<u8>) {
    let key = openssl(&[&["genpkey"][..], alg].concat(), b"");
    let key_file = temp_file("p12key", &key);
    let subj = format!("/CN={cn}");
    let cert = openssl(
        &[
            "req",
            "-x509",
            "-key",
            key_file.to_str().unwrap(),
            "-subj",
            &subj,
            "-days",
            "1",
        ],
        b"",
    );
    (key, cert)
}

/// Prepares the entity and the chain.
fn fixture() -> Fixture {
    let (key_pem, cert_pem) = self_signed(
        "entité",
        &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    );
    let mut chain_pem = Vec::new();
    let mut chain_der = Vec::new();
    for cn in ["ca1", "ca2"] {
        let (_, c) = self_signed(cn, &["-algorithm", "ED25519"]);
        chain_der.push(openssl(&["x509", "-outform", "DER"], &c));
        chain_pem.extend(c);
    }
    let cert_der = openssl(&["x509", "-outform", "DER"], &cert_pem);
    Fixture {
        key_pem,
        cert_pem,
        chain_pem,
        cert_der,
        chain_der,
    }
}

/// `openssl pkcs12 -export` with the `extra` options.
fn openssl_export(f: &Fixture, pass: &str, extra: &[&str]) -> Vec<u8> {
    let key = temp_file("k", &f.key_pem);
    let cert = temp_file("c", &f.cert_pem);
    let chain = temp_file("ch", &f.chain_pem);
    let passout = format!("pass:{pass}");
    let mut a = vec![
        "pkcs12",
        "-export",
        "-inkey",
        key.to_str().unwrap(),
        "-in",
        cert.to_str().unwrap(),
        "-certfile",
        chain.to_str().unwrap(),
        "-passout",
        &passout,
    ];
    a.extend(extra);
    openssl(&a, b"")
}

/// Outer `asn1parse` tree without hex dumps, positions or
/// lengths (our bags have no PKCS#9 attributes, OpenSSL's do:
/// only the sizes differ).
fn shape(der: &[u8]) -> Vec<String> {
    let text = String::from_utf8(openssl(&["asn1parse", "-inform", "DER"], der)).unwrap();
    text.lines()
        .map(|l| {
            let l = l.split("[HEX DUMP]").next().unwrap_or("").trim_end();
            let depth = l
                .split_whitespace()
                .next()
                .and_then(|x| x.split_once(':'))
                .map_or("", |(_, d)| d);
            let body = l
                .split_once(" cons: ")
                .map(|(_, b)| format!("cons: {b}"))
                .or_else(|| l.split_once(" prim: ").map(|(_, b)| format!("prim: {b}")))
                .unwrap_or_default();
            format!("{depth} {body}")
        })
        .collect()
}

#[test]
fn openssl_pfx_variants_are_read() {
    if !openssl_available() {
        return;
    }
    let f = fixture();
    let key_der = openssl(&["pkey", "-outform", "DER"], &f.key_pem);
    let variants: Vec<(&str, Vec<&str>, Integrity)> = vec![
        ("PBMAC1", vec!["-name", "mon nom"], Integrity::Pbmac1),
        (
            "PBMAC1 SHA-512",
            vec!["-pbmac1_pbkdf2_md", "sha512"],
            Integrity::Pbmac1,
        ),
        ("1 iteration", vec!["-iter", "1"], Integrity::Pbmac1),
        (
            "no encryption",
            vec!["-keypbe", "NONE", "-certpbe", "NONE"],
            Integrity::Pbmac1,
        ),
        (
            "AES-128",
            vec!["-keypbe", "AES-128-CBC", "-certpbe", "AES-128-CBC"],
            Integrity::Pbmac1,
        ),
    ];
    for (name, extra, integrity) in variants {
        for pass in [PASS, ""] {
            let mut extra = extra.clone();
            extra.push("-pbmac1_pbkdf2");
            let p12 = openssl_export(&f, pass, &extra);
            let got = pkcs12::parse(&p12, pass.as_bytes(), &ParseOptions::default())
                .unwrap_or_else(|e| panic!("{name} \"{pass}\": {e}"));
            assert_eq!(got.integrity, integrity, "{name}");
            assert_eq!(got.keys.len(), 1, "{name}");
            let k = &got.keys[0];
            assert!(k.key.to_der().unwrap().ct_eq(&key_der), "{name}");
            let mut expected = vec![f.cert_der.clone()];
            expected.extend(f.chain_der.iter().cloned());
            let certs: Vec<Vec<u8>> = got.certs.iter().map(|c| c.der.clone()).collect();
            assert_eq!(certs, expected, "{name}");
            // Bag attributes (decisions, section 1.14): `localKeyID` pairs the key with
            // its certificate (SHA-1 of the certificate in OpenSSL: label read
            // as is); `friendlyName` read back.
            let id = k.attributes.local_key_id.clone();
            assert!(id.is_some(), "{name}");
            assert_eq!(got.certs[0].attributes.local_key_id, id, "{name}");
            assert_eq!(got.certs[1].attributes, Default::default(), "{name}");
            if name == "PBMAC1" {
                assert_eq!(k.attributes.friendly_name.as_deref(), Some("mon nom"));
                assert_eq!(
                    got.certs[0].attributes.friendly_name.as_deref(),
                    Some("mon nom")
                );
            }
            assert_eq!(
                pkcs12::parse(&p12, b"faux", &ParseOptions::default()).err(),
                Some(Error::MacVerifyFailed),
                "{name}"
            );
        }
    }

    // Certificates only.
    let p12 = openssl_export(&f, PASS, &["-nokeys", "-pbmac1_pbkdf2"]);
    let got = pkcs12::parse(&p12, PASS.as_bytes(), &ParseOptions::default()).unwrap();
    assert!(got.keys.is_empty());
    assert_eq!(got.certs.len(), 3);

    // Without a MAC: refused by default, accepted on request.
    let p12 = openssl_export(&f, PASS, &["-nomac"]);
    assert_eq!(
        pkcs12::parse(&p12, PASS.as_bytes(), &ParseOptions::default()).err(),
        Some(Error::MacMissing)
    );
    let opts = ParseOptions {
        allow_no_mac: true,
        ..ParseOptions::default()
    };
    let got = pkcs12::parse(&p12, PASS.as_bytes(), &opts).unwrap();
    assert_eq!(got.integrity, Integrity::None);
    assert_eq!(got.keys.len(), 1);
}

#[test]
fn openssl_opens_our_pfx() {
    if !openssl_available() {
        return;
    }
    let f = fixture();
    let key = PrivateKey::from_pem(&f.key_pem).unwrap();
    let chain: Vec<&[u8]> = f.chain_der.iter().map(Vec::as_slice).collect();
    let passin = format!("pass:{PASS}");
    // OpenSSL parameters (PBES2 with 2048 iterations) with a PBMAC1 MAC.
    let like_openssl = ExportParams {
        key_pbe: Some(Pbes2Params::openssl_default()),
        cert_pbe: Some(Pbes2Params::openssl_default()),
        mac: Some(MacParams::Pbmac1 {
            prf: Prf::HmacSha256,
            iterations: 2048,
            salt_len: 16,
        }),
    };
    let variants = vec![
        ExportParams::default(),
        like_openssl,
        ExportParams {
            key_pbe: None,
            cert_pbe: None,
            ..like_openssl
        },
    ];
    for params in variants {
        let p12 = pkcs12::export(
            Some(&key),
            Some(&f.cert_der),
            &chain,
            Some("mon nom"),
            PASS.as_bytes(),
            &params,
        )
        .unwrap();
        // MAC verified by OpenSSL.
        let ok = try_openssl(
            &["pkcs12", "-passin", &passin, "-noout"],
            p12.expose_secret(),
        );
        assert!(ok.is_some(), "{params:?}: MAC refused by OpenSSL");
        // Content: key and certificates.
        let out = openssl(
            &["pkcs12", "-passin", &passin, "-nodes", "-nocerts"],
            p12.expose_secret(),
        );
        let back = PrivateKey::from_pem(&out).unwrap();
        assert!(
            back.to_der()
                .unwrap()
                .ct_eq(key.to_der().unwrap().expose_secret())
        );
        let out = openssl(
            &["pkcs12", "-passin", &passin, "-nokeys"],
            p12.expose_secret(),
        );
        let certs: Vec<Vec<u8>> = pem::iter(&out)
            .map(|b| b.unwrap().decode_public().unwrap())
            .collect();
        let mut expected = vec![f.cert_der.clone()];
        expected.extend(f.chain_der.iter().cloned());
        assert_eq!(certs, expected, "{params:?}");
        // Attributes written here, read back by OpenSSL (decisions, section 1.14): `localKeyID` =
        // SHA-256 of the certificate.
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("friendlyName: mon nom"), "{params:?}");
        let mut sha256 = [0u8; 32];
        crypto_core::digest::hash(
            crypto_core::digest::DigestAlgorithm::Sha256,
            &f.cert_der,
            &mut sha256,
        )
        .unwrap();
        let hexid: Vec<String> = sha256.iter().map(|b| format!("{b:02X}")).collect();
        assert!(
            text.contains(&format!("localKeyID: {}", hexid.join(" "))),
            "{params:?}\n{text}"
        );
    }

    // Defaults: same outer structure and same summary as OpenSSL.
    let ours = pkcs12::export(
        Some(&key),
        Some(&f.cert_der),
        &chain,
        Some("mon nom"),
        PASS.as_bytes(),
        &like_openssl,
    )
    .unwrap();
    let theirs = openssl_export(&f, PASS, &["-pbmac1_pbkdf2", "-name", "mon nom"]);
    assert_eq!(shape(ours.expose_secret()), shape(&theirs));
    // `-info` writes its summary to stderr: explicit capture.
    let info = |d: &[u8]| {
        let mut child = std::process::Command::new("openssl")
            .args(["pkcs12", "-passin", &passin, "-info", "-noout"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), d).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let mut a = out.stderr;
        a.extend(out.stdout);
        a.retain(|&c| c != b'\r');
        a
    };
    let summary = info(&theirs);
    assert!(
        String::from_utf8_lossy(&summary).contains("MAC: PBMAC1 using PBKDF2, Iteration 2048"),
        "{}",
        String::from_utf8_lossy(&summary)
    );
    assert_eq!(info(ours.expose_secret()), summary);

    // OpenTLS default (§1.10): PBMAC1 and PBES2 with 600,000 iterations.
    let hardened = pkcs12::export(
        Some(&key),
        Some(&f.cert_der),
        &chain,
        Some("mon nom"),
        PASS.as_bytes(),
        &ExportParams::default(),
    )
    .unwrap();
    let text = String::from_utf8(info(hardened.expose_secret())).unwrap();
    assert!(
        text.contains("MAC: PBMAC1 using PBKDF2, Iteration 600000"),
        "{text}"
    );
    assert!(text.contains("PBKDF2 PRF: hmacWithSHA256"), "{text}");
    assert!(text.contains("AES-256-CBC, Iteration 600000"), "{text}");
}

#[test]
fn prohibited_pfx_schemes_are_refused() {
    if !openssl_available() {
        return;
    }
    let f = fixture();
    let mut seen = 0;
    for extra in [
        &["-legacy"][..],
        &["-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES"],
        &["-descert"],
        // Classic MAC (PKCS12KDF), OpenSSL default: removed (§1.12).
        &[],
        &["-macalg", "sha512"],
    ] {
        let key = temp_file("k", &f.key_pem);
        let cert = temp_file("c", &f.cert_pem);
        let mut a = vec![
            "pkcs12",
            "-export",
            "-inkey",
            key.to_str().unwrap(),
            "-in",
            cert.to_str().unwrap(),
            "-passout",
            "pass:x",
        ];
        a.extend(extra);
        let Some(p12) = try_openssl(&a, b"") else {
            continue;
        };
        seen += 1;
        assert!(
            matches!(
                pkcs12::parse(&p12, b"x", &ParseOptions::default()),
                Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
            ),
            "{extra:?}"
        );
    }
    assert!(seen >= 4, "too few proscribed PFX produced by OpenSSL");
    // MD5 MAC.
    let p12 = try_openssl(
        &[
            "pkcs12",
            "-export",
            "-inkey",
            temp_file("k", &f.key_pem).to_str().unwrap(),
            "-in",
            temp_file("c", &f.cert_pem).to_str().unwrap(),
            "-passout",
            "pass:x",
            "-macalg",
            "md5",
        ],
        b"",
    );
    if let Some(p12) = p12 {
        assert!(matches!(
            pkcs12::parse(&p12, b"x", &ParseOptions::default()),
            Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
        ));
    }
}
