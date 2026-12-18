//! Differential tests of text output against `openssl` 4.x: `x509 -text`
//! (every key family, all standard extensions, short, long and negative
//! serial numbers), `-subject` / `-issuer` under each `-nameopt` preset, and
//! `-hash`. Output compared byte for byte.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{openssl, openssl_available, temp_file};
use pki_x509::X509;
use pki_x509::display::{self, flags};

/// Key families: `genpkey` arguments.
const FAMILIES: [&[&str]; 8] = [
    &["-algorithm", "RSA"],
    &["-algorithm", "RSA-PSS"],
    &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
    &["-algorithm", "ED25519"],
    &["-algorithm", "ED448"],
    &["-algorithm", "ML-DSA-44"],
    &["-algorithm", "SLH-DSA-SHA2-128f"],
];

/// Extensions set on each certificate.
const EXTENSIONS: [&str; 16] = [
    "subjectAltName=DNS:a.example,DNS:*.b.example,IP:10.0.0.1,IP:2001:db8::1,email:x@y.example,URI:https://u.example/p,RID:1.2.3.4,dirName:dir_sect,otherName:1.3.6.1.4.1.311.20.2.3;UTF8:upn@example",
    "issuerAltName=DNS:issuer.example",
    "keyUsage=critical,digitalSignature,nonRepudiation,keyEncipherment,keyCertSign,cRLSign,decipherOnly",
    "extendedKeyUsage=serverAuth,clientAuth,codeSigning,1.2.3.9,1.3.6.1.5.5.7.3.36",
    "basicConstraints=critical,CA:TRUE,pathlen:2",
    "authorityInfoAccess=OCSP;URI:http://ocsp.example/,caIssuers;URI:http://ca.example/ca.crt",
    "subjectInfoAccess=caRepository;URI:http://repo.example/",
    "crlDistributionPoints=URI:http://crl.example/ca.crl,URI:ldap://crl.example/",
    "certificatePolicies=1.2.3.4,2.5.29.32.0,@pol_sect",
    "nameConstraints=critical,permitted;DNS:.example,permitted;email:.example,excluded;IP:192.168.0.0/255.255.0.0,excluded;IP:2001:db8::/ffff:ffff::",
    "policyConstraints=requireExplicitPolicy:1,inhibitPolicyMapping:3",
    "policyMappings=1.2.3.4:1.2.3.5",
    "inhibitAnyPolicy=2",
    "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid:always,issuer:always",
    "nsComment=Commentaire \u{e9}t\u{e9} libre",
];

/// Minimal configuration for the referenced sections.
const CONFIG: &str = "\
[req]
distinguished_name = dn
[dn]
[dir_sect]
C = FR
O = Dir Org
CN = dir.example
[pol_sect]
policyIdentifier = 1.3.6.1.4.1.99999.1
CPS.1 = http://cps.example/
userNotice.1 = @notice
[notice]
explicitText = Texte explicite
organization = Org Notice
noticeNumbers = 1, 2, 3
";

/// Self-signed certificate: (PEM, path).
fn self_signed(args: &[&str], subj: &str, serial: &str, exts: &[&str]) -> (Vec<u8>, String) {
    let key = openssl(&[&["genpkey"][..], args].concat(), b"");
    let kp = temp_file("tkey", &key);
    let mut conf = format!("{CONFIG}[v3]\n");
    for e in exts {
        conf.push_str(e);
        conf.push('\n');
    }
    let cfg = temp_file("tcfg", conf.as_bytes());
    let a = vec![
        "req",
        "-x509",
        "-new",
        "-utf8",
        "-config",
        cfg.to_str().unwrap(),
        "-key",
        kp.to_str().unwrap(),
        "-subj",
        subj,
        "-days",
        "30",
        "-set_serial",
        serial,
        "-extensions",
        "v3",
    ];
    let pem = openssl(&a, b"");
    let p = temp_file("tcert", &pem);
    (pem, p.to_str().unwrap().to_owned())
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
fn text_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for args in FAMILIES {
        let (pem, path) = self_signed(
            args,
            "/C=FR/O=Société, Test/OU=Unité+O=Autre/CN=x509.example/emailAddress=a@b.c",
            "0x00F1E2D3C4B5A69788",
            &EXTENSIONS,
        );
        let x = X509::from_pem(&pem).unwrap();
        let c = x.cert().unwrap();
        let theirs = openssl(&["x509", "-in", &path, "-noout", "-text"], b"");
        same(
            &display::x509_text(&c, flags::DEFAULT).unwrap(),
            &theirs,
            &format!("{args:?}"),
        );
        let theirs = openssl(
            &[
                "x509",
                "-in",
                &path,
                "-noout",
                "-text",
                "-nameopt",
                "multiline",
            ],
            b"",
        );
        same(
            &display::x509_text(&c, flags::MULTILINE).unwrap(),
            &theirs,
            &format!("{args:?} multiline"),
        );
    }
}

#[test]
fn serials_match_openssl() {
    if !openssl_available() {
        return;
    }
    for serial in [
        "0",
        "1",
        "0x7FFFFFFFFFFFFFFF",
        "0x8000000000000000",
        "-5",
        "-0x8000000000000000",
        "-0x8000000000000001",
    ] {
        let (pem, path) = self_signed(FAMILIES[4], "/CN=s", serial, &[]);
        let x = X509::from_pem(&pem).unwrap();
        let c = x.cert().unwrap();
        let theirs = openssl(&["x509", "-in", &path, "-noout", "-text"], b"");
        same(
            &display::x509_text(&c, flags::DEFAULT).unwrap(),
            &theirs,
            serial,
        );
    }
}

#[test]
fn names_and_hash_match_openssl() {
    if !openssl_available() {
        return;
    }
    let subjects = [
        "/C=FR/O=Société, Test/OU=Unité+O=Autre/CN=x509.example/emailAddress=a@b.c",
        "/CN=  Espaces   Multiples  /O=MAJUSCULES/1.2.3.4=inconnu",
        "/CN=#dièse/O=a\"b<c>d;e\\/f",
        "/DC=example/DC=com/CN= tête",
    ];
    let presets: [(&str, u32); 5] = [
        ("compat", 0),
        ("oneline", flags::ONELINE),
        ("RFC2253", flags::RFC2253),
        ("multiline", flags::MULTILINE),
        (
            "utf8,sep_comma_plus,sname,show_type,dump_der",
            flags::UTF8_CONVERT | flags::SEP_COMMA_PLUS | flags::SHOW_TYPE | flags::DUMP_DER,
        ),
    ];
    for subj in subjects {
        let (pem, path) = self_signed(FAMILIES[4], subj, "1", &[]);
        let x = X509::from_pem(&pem).unwrap();
        let c = x.cert().unwrap();
        // Default.
        let mut ours = b"subject=".to_vec();
        ours.extend(display::name_print(&c.subject, 0, flags::DEFAULT).unwrap());
        ours.push(b'\n');
        same(
            &ours,
            &openssl(&["x509", "-in", &path, "-noout", "-subject"], b""),
            subj,
        );
        for (opt, fl) in presets {
            if opt == "compat" {
                continue;
            }
            let theirs = openssl(
                &["x509", "-in", &path, "-noout", "-issuer", "-nameopt", opt],
                b"",
            );
            let mut ours = b"issuer=".to_vec();
            if fl & flags::SEP_MASK == flags::SEP_MULTILINE {
                ours.push(b'\n');
                ours.extend(display::name_print(&c.issuer, 4, fl).unwrap());
            } else {
                ours.extend(display::name_print(&c.issuer, 0, fl).unwrap());
            }
            ours.push(b'\n');
            same(&ours, &theirs, &format!("{subj} {opt}"));
        }
        let h = openssl(&["x509", "-in", &path, "-noout", "-hash"], b"");
        assert_eq!(
            format!("{:08x}\n", display::name_hash(&c.subject).unwrap()).as_bytes(),
            &h[..],
            "{subj}"
        );
    }
}
