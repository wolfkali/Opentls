//! Differential issuance tests against `openssl` 4.x: certificates built by
//! [`pki_x509::issue::CertBuilder`] with [`pki_x509::v3conf`] extensions,
//! compared byte for byte with those of `openssl req -x509` (self-signed)
//! and `openssl x509 -req -CA` (CA-issued), for deterministic signatures
//! (Ed25519, Ed448, RSA PKCS#1 v1.5) and values covering every supported
//! extension; values rejected on both sides. On the OpenTLS side, extensions
//! are passed as a `(name, value)` list: configuration sections, `dirName:`,
//! `otherName:` and `ASN1:` are retired (`docs/specs/decisions.md` §1.12)
//! and rejected (`retired_forms_are_refused`).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::path::{Path, PathBuf};

use common::{openssl, openssl_available, temp_file, try_openssl};
use formats_store::der::Time;
use formats_store::key::PrivateKey;
use pki_x509::issue::{CertBuilder, Issuer};
use pki_x509::name::{NameBuilder, StringMask};
use pki_x509::{Csr, X509};

/// `20260101000000Z`, `20360101000000Z`, `20510101000000Z`.
const T2026: i64 = 1_767_225_600;
/// See [`T2026`].
const T2036: i64 = 2_082_758_400;
/// See [`T2026`].
const T2051: i64 = 2_556_144_000;

/// Key.
fn key(alg: &[&str]) -> PathBuf {
    let pem = openssl(&[&["genpkey"][..], alg].concat(), b"");
    temp_file("ikey", &pem)
}

/// DN built like `-subj` in ASCII.
fn dn(subj: &str) -> Vec<u8> {
    let mut b = NameBuilder::new(StringMask::default());
    for rdn in subj.split('/').skip(1) {
        for (i, atv) in rdn.split('+').enumerate() {
            let (k, v) = atv.split_once('=').unwrap();
            let o = formats_store::oid::from_openssl_name(k).unwrap();
            b.push(
                formats_store::oid::ObjectIdentifier::from_content(&o).unwrap(),
                v,
                i > 0,
            )
            .unwrap();
        }
    }
    b.to_der().unwrap()
}

/// SPKI DER of a PEM private key.
fn spki(k: &Path) -> Vec<u8> {
    PrivateKey::from_pem(&std::fs::read(k).unwrap())
        .unwrap()
        .public_key()
        .to_der()
        .unwrap()
}

/// Extension sets (`default` section of the `-extfile`).
const EXT_SETS: [&[&str]; 9] = [
    &[
        "basicConstraints = critical, CA:TRUE, pathlen:3",
        "keyUsage = critical, digitalSignature, keyCertSign, cRLSign, decipherOnly",
        "extendedKeyUsage = serverAuth, clientAuth, codeSigning, 1.2.3.9, OCSPSigning",
        "subjectKeyIdentifier = hash",
        "authorityKeyIdentifier = keyid:always, issuer",
    ],
    &[
        "subjectAltName = DNS:x.example, DNS:*.y.example, IP:10.0.0.1, IP:2001:db8::42, IP:::1, email:a@b.example, URI:https://u.example/p, RID:1.2.3.4",
        "issuerAltName = DNS:issuer.example, issuer:copy",
        "authorityKeyIdentifier = issuer:always",
    ],
    &[
        "crlDistributionPoints = URI:http://crl.example/ca.crl, URI:ldap://crl.example/b",
        "freshestCRL = URI:http://crl.example/delta.crl",
        "authorityInfoAccess = OCSP;URI:http://ocsp.example/, caIssuers;URI:http://ca.example/ca.crt",
        "subjectInfoAccess = caRepository;URI:http://repo.example/",
    ],
    &[
        "certificatePolicies = critical, 1.2.3.4, 2.5.29.32.0, 1.3.6.1.4.1.99999.1",
        "policyConstraints = requireExplicitPolicy:1, inhibitPolicyMapping:3",
        "policyMappings = 1.2.3.4:1.2.3.5, 1.2.3.6:anyPolicy",
        "inhibitAnyPolicy = 2",
    ],
    &[
        "nameConstraints = critical, permitted;DNS:.example, permitted;email:.example, permitted;IP:192.168.0.0/255.255.0.0, excluded;IP:2001:db8::/ffff:ffff::, permitted;URI:.example",
        "subjectKeyIdentifier = 01:02:03:04",
        "authorityKeyIdentifier = keyid",
    ],
    &[
        "nsCertType = client, server, email, objsign, sslCA",
        "nsComment = Commentaire libre",
        "noCheck = ignored",
        "1.2.3.4.5 = critical, DER:30:03:02:01:07",
        "subjectAltName = DNS:a.example, DNS:b.example, IP:192.0.2.7",
    ],
    &[
        "subjectKeyIdentifier = none",
        "authorityKeyIdentifier = none",
        "basicConstraints = CA:FALSE",
        "keyUsage = nonRepudiation, keyEncipherment, keyAgreement, encipherOnly",
    ],
    &[
        "authorityKeyIdentifier = keyid:nonss, issuer:nonss",
        "subjectKeyIdentifier = hash",
        "subjectAltName = email:copy, DNS:copy.example",
    ],
    &["basicConstraints = CA:true, pathlen:0"],
];

/// OpenSSL `-extfile` file for set `exts`.
fn extfile(exts: &[&str]) -> PathBuf {
    temp_file("iext", exts.join("\n").as_bytes())
}

/// Equivalent `(name, value)` list for OpenTLS (`name = value`).
/// `subjectKeyIdentifier = hash` becomes `hash:sha1`: OpenTLS only uses
/// OpenSSL's SHA-1 method on explicit request (`docs/specs/decisions.md`
/// §1.11, case 2), the default being RFC 7093.
fn entries(exts: &[&str]) -> Option<Vec<(String, String)>> {
    exts.iter()
        .map(|l| {
            l.split_once('=').map(|(n, v)| {
                let (n, v) = (n.trim(), v.trim());
                let v = if n == "subjectKeyIdentifier" && v == "hash" {
                    "hash:sha1"
                } else {
                    v
                };
                (n.to_owned(), v.to_owned())
            })
        })
        .collect()
}

/// Date format of `-not_before`.
fn date(t: i64) -> String {
    let d = Time::from_unix(t).unwrap().to_datetime();
    format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        d.year, d.month, d.day, d.hour, d.minute, d.second
    )
}

/// OpenSSL's self-signed CA and ours.
fn self_signed(k: &Path, subj: &str, exts: &[&str], na: i64) -> (Option<Vec<u8>>, Option<X509>) {
    let text = format!(
        "[req]\ndistinguished_name = dn\nx509_extensions = v3\n[dn]\n[v3]\n{}\n",
        exts.join("\n")
    );
    let cfg = temp_file("icfg", text.as_bytes());
    let theirs = try_openssl(
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            k.to_str().unwrap(),
            "-subj",
            subj,
            "-config",
            cfg.to_str().unwrap(),
            "-set_serial",
            "0x1234",
            "-not_before",
            &date(T2026),
            "-not_after",
            &date(na),
        ],
        b"",
    )
    .map(|pem| X509::from_pem(&pem).unwrap().der().to_vec());
    let key_spki = spki(k);
    let mut b = CertBuilder {
        serial: vec![0x12, 0x34],
        issuer: dn(subj),
        subject: dn(subj),
        not_before: Time::from_unix(T2026).unwrap(),
        not_after: Time::from_unix(na).unwrap(),
        spki: key_spki.clone(),
        extensions: Vec::new(),
        force_v1: false,
    };
    let key = PrivateKey::from_pem(&std::fs::read(k).unwrap()).unwrap();
    let ours = entries(exts).and_then(|list| {
        b.add_extensions(
            &list,
            Issuer::SelfIssued {
                issuer_spki: &key_spki,
            },
        )
        .and_then(|()| b.sign(&key, None))
        .ok()
    });
    (theirs, ours)
}

/// Certificate issued by `ca` for CSR `csr`: OpenSSL's and ours.
fn issued(
    ca: &Path,
    cak: &Path,
    csr: &Path,
    exts: &[&str],
    serial: &str,
) -> (Option<Vec<u8>>, Option<X509>) {
    let ext = extfile(exts);
    let theirs = try_openssl(
        &[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca.to_str().unwrap(),
            "-CAkey",
            cak.to_str().unwrap(),
            "-set_serial",
            serial,
            "-not_before",
            &date(T2026),
            "-not_after",
            &date(T2036),
            "-extfile",
            ext.to_str().unwrap(),
        ],
        b"",
    )
    .map(|pem| X509::from_pem(&pem).unwrap().der().to_vec());
    let cax = X509::from_pem(&std::fs::read(ca).unwrap()).unwrap();
    let csr = Csr::from_pem(&std::fs::read(csr).unwrap()).unwrap();
    let r = csr.request().unwrap();
    let cac = cax.cert().unwrap();
    let mut b = CertBuilder {
        serial: pki_x509::v3conf::integer_content(serial).unwrap(),
        issuer: cac.subject.raw.to_vec(),
        subject: r.subject.raw.to_vec(),
        not_before: Time::from_unix(T2026).unwrap(),
        not_after: Time::from_unix(T2036).unwrap(),
        spki: r.spki.to_vec(),
        extensions: Vec::new(),
        force_v1: false,
    };
    let key = PrivateKey::from_pem(&std::fs::read(cak).unwrap()).unwrap();
    let ours = entries(exts).and_then(|list| {
        b.add_extensions(&list, Issuer::Ca(&cax))
            .and_then(|()| b.sign(&key, None))
            .ok()
    });
    (theirs, ours)
}

/// Compares (identical DER, or failure on both sides).
fn same(r: (Option<Vec<u8>>, Option<X509>), what: &str) {
    match r {
        (Some(t), Some(o)) => {
            if o.der() != t.as_slice() {
                let p = |d: &[u8]| {
                    String::from_utf8_lossy(
                        &pki_x509::display::x509_text(
                            &X509::from_der(d.to_vec()).unwrap().cert().unwrap(),
                            pki_x509::display::flags::DEFAULT,
                        )
                        .unwrap(),
                    )
                    .into_owned()
                };
                let (pt, po) = (p(&t), p(o.der()));
                for (i, (a, b)) in po.lines().zip(pt.lines()).enumerate() {
                    assert_eq!(a, b, "{what}: text line {}", i + 1);
                }
                panic!(
                    "{what}: DER differs\nopenssl {}\nopentls {}",
                    hexs(&t),
                    hexs(o.der())
                );
            }
        }
        (None, None) => {}
        (t, o) => panic!(
            "{what}: openssl {:?}, OpenTLS {:?}",
            t.is_some(),
            o.is_some()
        ),
    }
}

/// Hex (diagnostics).
fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn self_signed_match_openssl() {
    if !openssl_available() {
        return;
    }
    for alg in [
        &["-algorithm", "ED25519"][..],
        &["-algorithm", "ED448"],
        &["-algorithm", "RSA"],
    ] {
        let k = key(alg);
        for (i, exts) in EXT_SETS.iter().enumerate() {
            same(
                self_signed(
                    &k,
                    "/C=FR/O=Org/CN=Root CA/emailAddress=ca@example.org",
                    exts,
                    T2036,
                ),
                &format!("{alg:?} self-signed, set {i}"),
            );
        }
        same(
            self_signed(&k, "/CN=Long", &[], T2051),
            &format!("{alg:?} after 2050"),
        );
    }
}

#[test]
fn issued_match_openssl() {
    if !openssl_available() {
        return;
    }
    for alg in [&["-algorithm", "ED25519"][..], &["-algorithm", "RSA"]] {
        let cak = key(alg);
        // CA with SKI and SAN (for keyid and issuer:copy), then CA without SKI.
        let (ca_der, _) = self_signed(
            &cak,
            "/CN=Issuing CA",
            &[
                "basicConstraints = critical, CA:TRUE",
                "subjectKeyIdentifier = hash",
                "subjectAltName = DNS:ca.example, email:ca@example.org",
            ],
            T2036,
        );
        let ca = temp_file(
            "ica",
            X509::from_der(ca_der.unwrap())
                .unwrap()
                .to_pem()
                .unwrap()
                .as_bytes(),
        );
        let (bare_der, _) =
            self_signed(&cak, "/CN=Bare CA", &["subjectKeyIdentifier = none"], T2036);
        let bare = temp_file(
            "ica",
            X509::from_der(bare_der.unwrap())
                .unwrap()
                .to_pem()
                .unwrap()
                .as_bytes(),
        );
        let lk = key(&["-algorithm", "ED25519"]);
        let csr = openssl(
            &[
                "req",
                "-new",
                "-key",
                lk.to_str().unwrap(),
                "-subj",
                "/C=FR/O=Leaf/CN=leaf.example/emailAddress=leaf@example.org",
                "-config",
                temp_file("ic", b"[req]\ndistinguished_name=dn\n[dn]\n")
                    .to_str()
                    .unwrap(),
            ],
            b"",
        );
        let csr = temp_file("icsr", &csr);
        for (cname, c) in [("CA", &ca), ("CA without SKI", &bare)] {
            for (i, exts) in EXT_SETS.iter().enumerate() {
                same(
                    issued(c, &cak, &csr, exts, "0x0123456789abcdef01"),
                    &format!("{alg:?} {cname}, set {i}"),
                );
            }
            same(
                issued(c, &cak, &csr, &[], "7"),
                &format!("{alg:?} {cname}, no extension"),
            );
            // Deliberate deviation: OpenSSL emits zero and negative serials,
            // OpenTLS refuses them (RFC 5280 §4.1.2.2).
            for serial in ["-5", "0"] {
                let (theirs, ours) = issued(c, &cak, &csr, &[], serial);
                assert!(
                    theirs.is_some() && ours.is_none(),
                    "{alg:?} {cname}, serial {serial}"
                );
            }
        }
        // Deliberate deviation: subject keys refused by the key policy
        // (RSA-1024, removed curve) are not certified (OpenSSL certifies them).
        for weak in [
            &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"][..],
            &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-224"],
        ] {
            let wk = key(weak);
            let wcsr = openssl(
                &[
                    "req",
                    "-new",
                    "-key",
                    wk.to_str().unwrap(),
                    "-subj",
                    "/CN=weak.example",
                    "-config",
                    temp_file("ic", b"[req]\ndistinguished_name=dn\n[dn]\n")
                        .to_str()
                        .unwrap(),
                ],
                b"",
            );
            let wcsr = temp_file("icsr", &wcsr);
            let (theirs, ours) = issued(&ca, &cak, &wcsr, &[], "9");
            assert!(theirs.is_some() && ours.is_none(), "{alg:?} {weak:?}");
        }
    }
}

#[test]
fn invalid_configurations_are_refused() {
    if !openssl_available() {
        return;
    }
    let cak = key(&["-algorithm", "ED25519"]);
    let (ca_der, _) = self_signed(&cak, "/CN=CA", &["basicConstraints = CA:TRUE"], T2036);
    let ca = temp_file(
        "ica",
        X509::from_der(ca_der.unwrap())
            .unwrap()
            .to_pem()
            .unwrap()
            .as_bytes(),
    );
    let lk = key(&["-algorithm", "ED25519"]);
    let csr = openssl(
        &[
            "req",
            "-new",
            "-key",
            lk.to_str().unwrap(),
            "-subj",
            "/CN=x",
            "-config",
            temp_file("ic", b"[req]\ndistinguished_name=dn\n[dn]\n")
                .to_str()
                .unwrap(),
        ],
        b"",
    );
    let csr = temp_file("icsr", &csr);
    for bad in [
        "unknownExtension = foo",
        "X509v3 Basic Constraints = CA:TRUE",
        "subjectAltName = IP:300.1.1.1",
        "subjectAltName = IP:1::2::3",
        "subjectAltName = email:move",
        "subjectAltName = FOO:bar",
        "keyUsage = digitalSignature, inconnu",
        "basicConstraints = CA:peut-etre",
        "policyConstraints = ",
        "authorityKeyIdentifier = keyid:always",
        "nameConstraints = permitted;IP:10.0.0.0",
        "1.2.3 = DER:0g",
    ] {
        same(issued(&ca, &cak, &csr, &[bad], "1"), bad);
    }
}

/// Forms retired with `conf` and `asn1gen` (§1.12): rejected by OpenTLS
/// (OpenSSL accepts them with a configuration).
#[test]
fn retired_forms_are_refused() {
    if !openssl_available() {
        return;
    }
    let k = key(&["-algorithm", "ED25519"]);
    let key_spki = spki(&k);
    let key = PrivateKey::from_pem(&std::fs::read(&k).unwrap()).unwrap();
    for (name, value) in [
        ("subjectAltName", "dirName:dir_sect"),
        (
            "subjectAltName",
            "otherName:1.3.6.1.4.1.311.20.2.3;UTF8:upn@example",
        ),
        ("subjectAltName", "@san_sect"),
        ("crlDistributionPoints", "@dp_sect"),
        ("certificatePolicies", "@pol_sect"),
        ("basicConstraints", "@bc_sect"),
        ("1.2.3.4.6", "ASN1:SEQUENCE:asn_seq"),
    ] {
        let mut b = CertBuilder {
            serial: vec![1],
            issuer: dn("/CN=x"),
            subject: dn("/CN=x"),
            not_before: Time::from_unix(T2026).unwrap(),
            not_after: Time::from_unix(T2036).unwrap(),
            spki: key_spki.clone(),
            extensions: Vec::new(),
            force_v1: false,
        };
        let r = b
            .add_extension(
                name,
                value,
                Issuer::SelfIssued {
                    issuer_spki: &key_spki,
                },
            )
            .and_then(|()| b.sign(&key, None).map(|_| ()));
        assert_eq!(
            r,
            Err(pki_x509::Error::InvalidExtension),
            "{name} = {value}"
        );
    }
}

/// `subjectKeyIdentifier = hash`: RFC 7093 method by default (leading 160
/// bits of the key's SHA-256); `hash:sha1`: OpenSSL's SHA-1 method (§1.11,
/// case 2).
#[test]
fn default_ski_is_rfc7093() {
    if !openssl_available() {
        return;
    }
    let k = key(&["-algorithm", "ED25519"]);
    let key_spki = spki(&k);
    let key = PrivateKey::from_pem(&std::fs::read(&k).unwrap()).unwrap();
    let raw = formats_store::spki::SubjectPublicKeyInfo::parse(&key_spki)
        .unwrap()
        .public_key
        .raw_bytes()
        .to_vec();
    let mut sha256 = vec![0u8; 32];
    crypto_core::digest::hash(
        crypto_core::digest::DigestAlgorithm::Sha256,
        &raw,
        &mut sha256,
    )
    .unwrap();
    let sha1 =
        crypto_core::sha1_id::sha1_identifier(crypto_core::sha1_id::Sha1Use::SubjectKeyId, &[&raw]);
    for (value, want) in [("hash", &sha256[..20]), ("hash:sha1", &sha1[..])] {
        let mut b = CertBuilder {
            serial: vec![1],
            issuer: dn("/CN=x"),
            subject: dn("/CN=x"),
            not_before: Time::from_unix(T2026).unwrap(),
            not_after: Time::from_unix(T2036).unwrap(),
            spki: key_spki.clone(),
            extensions: Vec::new(),
            force_v1: false,
        };
        b.add_extension(
            "subjectKeyIdentifier",
            value,
            Issuer::SelfIssued {
                issuer_spki: &key_spki,
            },
        )
        .unwrap();
        let x = b.sign(&key, None).unwrap();
        let c = x.cert().unwrap();
        let ext = c
            .extension(pki_x509::extension::oids::SUBJECT_KEY_ID)
            .unwrap();
        assert_eq!(
            pki_x509::extension::subject_key_id(ext.value).unwrap(),
            want,
            "{value}"
        );
    }
}
