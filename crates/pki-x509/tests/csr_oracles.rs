//! Differential tests of PKCS#10 CSRs and name building against
//! `openssl` 4.x:
//!
//! - `openssl req -new` CSRs without attributes (every key family) re-read,
//!   verified, printed like `req -text` (default and `-nameopt multiline`);
//! - CSRs built here with the same subject: identical bytes for
//!   deterministic signatures (RSA PKCS#1 v1.5, Ed25519, Ed448), otherwise
//!   accepted by `openssl req -verify`;
//! - CSRs carrying requested extensions (`extensionRequest`): parsed
//!   strictly, printed like `req -text`, copied only under an explicit
//!   policy (`docs/specs/decisions.md` §1.13); other PKCS#9 attributes not
//!   interpreted (§1.12);
//! - DNs built identical to those of `openssl req -subj` under each
//!   `string_mask`, same rejections (lengths, characters);
//! - tampering rejected.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{openssl, openssl_available, temp_file, try_openssl};
use formats_store::key::PrivateKey;
use formats_store::oid;
use pki_x509::csr::RequestBuilder;
use pki_x509::display::{self, flags};
use pki_x509::name::{NameBuilder, StringMask};
use pki_x509::{CertificationRequest, Csr};

/// Key families: (`genpkey` arguments, deterministic signature).
const FAMILIES: [(&[&str], bool); 8] = [
    (&["-algorithm", "RSA"], true),
    (&["-algorithm", "RSA-PSS"], false),
    (
        &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        false,
    ),
    (
        &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        false,
    ),
    (&["-algorithm", "ED25519"], true),
    (&["-algorithm", "ED448"], true),
    (&["-algorithm", "ML-DSA-44"], false),
    (&["-algorithm", "SLH-DSA-SHA2-128f"], false),
];

/// Common subject (multi-valued RDN, non-ASCII characters, IA5).
const SUBJECT: &str = "/C=FR/O=Société Test/OU=Unité+O=Autre/CN=csr.example/emailAddress=a@b.c";

/// Requested extensions.
const EXTENSIONS: &str = "\
subjectAltName = DNS:a.example,IP:10.0.0.1,email:x@y.example
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth,1.2.3.9
subjectKeyIdentifier = hash
nsComment = Commentaire libre
";

/// `req` configuration (`prompt = no`): DN `subj` described in the `[dn]`
/// section (`n.` prefix for repeated types, `+` for a multi-valued
/// attribute, like OpenSSL's `auto_info`; `-subj` would make attributes
/// ignored), literal attributes, mask `mask`, extensions.
fn config(subj: &str, mask: &str, attrs: &[(&str, &str)], exts: Option<&str>) -> String {
    let mut c = format!("[req]\nprompt = no\nstring_mask = {mask}\ndistinguished_name = dn\n");
    if !attrs.is_empty() {
        c.push_str("attributes = att\n");
    }
    if exts.is_some() {
        c.push_str("req_extensions = v3\n");
    }
    c.push_str("[dn]\n");
    for (i, (k, v, multi)) in parse_subj(subj).iter().enumerate() {
        c.push_str(&format!("{i}.{}{k} = {v}\n", if *multi { "+" } else { "" }));
    }
    c.push_str("[att]\n");
    for (k, v) in attrs {
        c.push_str(&format!("{k} = {v}\n"));
    }
    if let Some(e) = exts {
        c.push_str("[v3]\n");
        c.push_str(e);
    }
    c
}

/// `openssl req -new -utf8` with configuration `cfg`: CSR PEM, or `None` if
/// refused.
fn openssl_csr(key_pem: &[u8], cfg: &str) -> Option<Vec<u8>> {
    let kp = temp_file("ckey", key_pem);
    let cp = temp_file("ccfg", cfg.as_bytes());
    try_openssl(
        &[
            "req",
            "-new",
            "-utf8",
            "-config",
            cp.to_str().unwrap(),
            "-key",
            kp.to_str().unwrap(),
        ],
        b"",
    )
}

/// Splits `-subj` (no escapes): (short name, value, multi-valued).
fn parse_subj(subj: &str) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    for rdn in subj.split('/').skip(1) {
        for (i, atv) in rdn.split('+').enumerate() {
            let (k, v) = atv.split_once('=').unwrap();
            out.push((k.to_owned(), v.to_owned(), i > 0));
        }
    }
    out
}

/// DN built here for `subj` under `mask`.
fn build_name(subj: &str, mask: StringMask) -> Result<Vec<u8>, pki_x509::Error> {
    let mut b = NameBuilder::new(mask);
    for (k, v, multi) in parse_subj(subj) {
        let o = oid::from_openssl_name(&k).unwrap();
        b.push(oid::ObjectIdentifier::from_content(&o).unwrap(), &v, multi)?;
    }
    b.to_der()
}

/// Compares two outputs, printing the first differing line.
fn same(ours: &[u8], theirs: &[u8], what: &str) {
    if ours != theirs {
        let o = String::from_utf8_lossy(ours);
        let t = String::from_utf8_lossy(theirs);
        for (i, (a, b)) in o.lines().zip(t.lines()).enumerate() {
            assert_eq!(a, b, "{what}: line {}", i + 1);
        }
        assert_eq!(o, t, "{what}");
    }
}

#[test]
fn csrs_match_openssl() {
    if !openssl_available() {
        return;
    }
    let cfg = config(SUBJECT, "utf8only", &[], None);
    for (args, deterministic) in FAMILIES {
        let what = format!("{args:?}");
        let key_pem = openssl(&[&["genpkey"][..], args].concat(), b"");
        let pem = openssl_csr(&key_pem, &cfg).unwrap();
        let path = temp_file("csr", &pem);
        let path = path.to_str().unwrap();

        // Reading, proof of possession, display.
        let csr = Csr::from_pem(&pem).unwrap();
        let r = csr.request().unwrap();
        r.verify_signature().unwrap();
        assert!(r.attributes.is_empty(), "{what}");
        let theirs = openssl(&["req", "-in", path, "-noout", "-text"], b"");
        same(
            &display::req_text(&r, flags::DEFAULT).unwrap(),
            &theirs,
            &what,
        );
        let theirs = openssl(
            &[
                "req",
                "-in",
                path,
                "-noout",
                "-text",
                "-nameopt",
                "multiline",
            ],
            b"",
        );
        same(
            &display::req_text(&r, flags::MULTILINE).unwrap(),
            &theirs,
            &format!("{what} multiline"),
        );

        // Build with the same elements.
        let mask = StringMask::UTF8ONLY;
        let subject = build_name(SUBJECT, mask).unwrap();
        assert_eq!(subject, r.subject.raw, "{what}: subject");
        let key = PrivateKey::from_pem(&key_pem).unwrap();
        let ours = RequestBuilder { subject }.sign(&key, None).unwrap();
        if deterministic {
            assert_eq!(ours.der(), csr.der(), "{what}: built CSR");
        } else {
            assert_eq!(
                ours.request().unwrap().info,
                r.info,
                "{what}: CertificationRequestInfo"
            );
        }
        let op = temp_file("ours", ours.to_pem().unwrap().as_bytes());
        let v = openssl(
            &["req", "-in", op.to_str().unwrap(), "-noout", "-verify"],
            b"",
        );
        assert!(v.windows(9).any(|w| w == b"verify OK"), "{what}");
    }
}

#[test]
fn empty_request_and_attribute_layout_match_openssl() {
    if !openssl_available() {
        return;
    }
    let key_pem = openssl(&["genpkey", "-algorithm", "ED25519"], b"");
    let key = PrivateKey::from_pem(&key_pem).unwrap();
    // No attribute nor extension: "(none)" then "Requested Extensions:".
    let pem = openssl_csr(&key_pem, &config("/CN=x", "utf8only", &[], None)).unwrap();
    let r_own = Csr::from_pem(&pem).unwrap();
    let r = r_own.request().unwrap();
    assert!(r.attributes.is_empty());
    let p = temp_file("e", &pem);
    same(
        &display::req_text(&r, flags::DEFAULT).unwrap(),
        &openssl(&["req", "-in", p.to_str().unwrap(), "-noout", "-text"], b""),
        "empty",
    );
    let built = RequestBuilder {
        subject: build_name("/CN=x", StringMask::UTF8ONLY).unwrap(),
    }
    .sign(&key, None)
    .unwrap();
    assert_eq!(built.der(), r_own.der());
}

/// OpenSSL CSR carrying requested extensions (`extensionRequest`): parsed
/// strictly, printed like `req -text` (default and multiline), then copied
/// only under an explicit policy (§1.13). Another attribute
/// (`challengePassword`) stays uninterpreted.
#[test]
fn requested_extensions_are_read_and_filtered() {
    use formats_store::der::Time;
    use pki_x509::extension::oids;
    use pki_x509::issue::{CertBuilder, RefusalReason, RequestedExtensionPolicy};
    if !openssl_available() {
        return;
    }
    let key_pem = openssl(&["genpkey", "-algorithm", "ED25519"], b"");
    for (subj, attrs) in [
        ("/CN=exts.example", &[][..]),
        (
            "/CN=attrs.example",
            &[("challengePassword", "mot de passe")][..],
        ),
    ] {
        let pem =
            openssl_csr(&key_pem, &config(subj, "utf8only", attrs, Some(EXTENSIONS))).unwrap();
        let csr = Csr::from_pem(&pem).unwrap();
        let r = csr.request().unwrap();
        r.verify_signature().unwrap();
        assert_eq!(r.extensions.len(), 6, "{subj}");
        let ours = display::req_text(&r, flags::DEFAULT).unwrap();
        if attrs.is_empty() {
            let p = temp_file("xreq", &pem);
            let path = p.to_str().unwrap();
            same(
                &ours,
                &openssl(&["req", "-in", path, "-noout", "-text"], b""),
                "requested extensions",
            );
            same(
                &display::req_text(&r, flags::MULTILINE).unwrap(),
                &openssl(
                    &[
                        "req",
                        "-in",
                        path,
                        "-noout",
                        "-text",
                        "-nameopt",
                        "multiline",
                    ],
                    b"",
                ),
                "requested extensions (multiline)",
            );
        } else {
            let text = String::from_utf8(ours).unwrap();
            assert!(text.contains("(not interpreted)"), "{text}");
        }

        // Filtered copy: SAN and EKU only; SKI reserved to the CA.
        let mut b = CertBuilder {
            serial: vec![1],
            issuer: r.subject.raw.to_vec(),
            subject: r.subject.raw.to_vec(),
            not_before: Time::from_unix(1_767_225_600).unwrap(),
            not_after: Time::from_unix(2_082_758_400).unwrap(),
            spki: r.spki.to_vec(),
            extensions: Vec::new(),
            force_v1: false,
        };
        let policy = RequestedExtensionPolicy {
            allowed: vec![
                oids::SUBJECT_ALT_NAME,
                oids::EXT_KEY_USAGE,
                oids::SUBJECT_KEY_ID,
            ],
            ..RequestedExtensionPolicy::default()
        };
        let report = b
            .apply_requested_extensions(&r.extensions, &policy)
            .unwrap();
        assert_eq!(report.applied.len(), 2, "{subj}");
        assert!(report.refused.contains(&(
            oids::SUBJECT_KEY_ID.as_bytes().to_vec(),
            RefusalReason::ReservedToCa
        )));
        assert_eq!(report.refused.len(), 4, "{subj}");
        let key = PrivateKey::from_pem(&key_pem).unwrap();
        let cert = b.sign(&key, None).unwrap();
        let c = cert.cert().unwrap();
        let san = r
            .extensions
            .iter()
            .find(|e| e.oid == oids::SUBJECT_ALT_NAME)
            .unwrap();
        assert_eq!(
            c.extension(oids::SUBJECT_ALT_NAME).unwrap().value,
            san.value
        );
        assert!(c.extension(oids::BASIC_CONSTRAINTS).is_none());
    }
}

#[test]
fn names_match_openssl_under_each_mask() {
    if !openssl_available() {
        return;
    }
    let key_pem = openssl(&["genpkey", "-algorithm", "ED25519"], b"");
    let subjects = [
        SUBJECT,
        "/C=FR/ST=Île-de-France/L=Paris/O=Ünïcödé/OU=日本/CN=x+serialNumber=12",
        "/DC=example/DC=com/CN=Mixte (ok) 1-2=3?",
        "/CN=😀 hors BMP/name=n/givenName=G/surname=S/initials=I",
        "/CN=x/dnQualifier=q/1.2.3.4=inconnu é/INN=123456789012",
        "/CN=x/emailAddress=é@b.c",
        "/C=FRA/CN=x",
        "/C=F/CN=x",
        "/CN=x/serialNumber=a_b",
        "/CN=x/INN=12a",
        "/CN=x/INN=1234567890123",
    ];
    for mask in ["utf8only", "default", "pkix", "nombstr"] {
        let m = StringMask::from_name(mask).unwrap();
        for subj in subjects {
            let what = format!("{subj} ({mask})");
            let cfg = config(subj, mask, &[], None);
            let theirs = openssl_csr(&key_pem, &cfg);
            let ours = build_name(subj, m);
            match (theirs, ours) {
                (Some(pem), Ok(der)) => {
                    let csr = Csr::from_pem(&pem).unwrap();
                    let r = csr.request().unwrap();
                    assert_eq!(der, r.subject.raw, "{what}");
                }
                (None, Err(_)) => {}
                (t, o) => panic!("{what}: openssl {:?}, OpenTLS {o:?}", t.is_some()),
            }
        }
    }
}

#[test]
fn tampering_and_malformed_requests_are_refused() {
    if !openssl_available() {
        return;
    }
    let key_pem = openssl(&["genpkey", "-algorithm", "ED25519"], b"");
    let pem = openssl_csr(
        &key_pem,
        &config("/CN=tamper.example", "utf8only", &[], Some(EXTENSIONS)),
    )
    .unwrap();
    let csr = Csr::from_pem(&pem).unwrap();
    let der = csr.der();
    // Each subject byte tampered: rejected (parse or signature).
    let pos = der.windows(6).position(|w| w == b"tamper").unwrap();
    for i in pos..pos + 6 {
        let mut bad = der.to_vec();
        bad[i] ^= 0x20;
        let refused =
            CertificationRequest::parse(&bad).map_or(true, |r| r.verify_signature().is_err());
        assert!(refused, "byte {i}");
    }
    // Truncated signature, version 1, trailing data.
    let mut bad = der.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(
        CertificationRequest::parse(&bad)
            .unwrap()
            .verify_signature()
            .is_err()
    );
    let mut v1 = der.to_vec();
    let vpos = v1.windows(3).position(|w| w == [0x02, 0x01, 0x00]).unwrap();
    v1[vpos + 2] = 1;
    assert_eq!(
        CertificationRequest::parse(&v1).unwrap_err(),
        pki_x509::Error::InvalidRequestVersion
    );
    let mut extra = der.to_vec();
    extra.push(0);
    assert!(Csr::from_der(extra).is_err());
    // Any truncation is rejected without panicking.
    for n in 0..der.len() {
        assert!(CertificationRequest::parse(&der[..n]).is_err(), "{n}");
    }
}
