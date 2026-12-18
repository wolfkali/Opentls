//! Differential tests of `der`, `oid` and `pem` against `openssl` 4.x.
//!
//! - The DER tree read here (position, depth, header size, length,
//!   form, OID name) is compared line by line with `openssl asn1parse`
//!   on certificates and keys generated on the fly.
//! - Each OID registry entry is compared with
//!   `openssl asn1parse -genstr OID:…` (encoding and long name; the short
//!   name must designate the same object).
//! - The PEM produced here is byte-for-byte identical to that
//!   of `openssl pkey`, and OpenSSL's PEM is read back identically.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{openssl, openssl_available, temp_file};
use formats_store::der::{self, Constructed, Encode, Reader, SmallUint, Tag, UintBytes};
use formats_store::oid::{self, REGISTRY};
use formats_store::pem::{self, Label};

/// An `asn1parse` line reduced to what is compared.
fn walk(r: &mut Reader<'_>, out: &mut Vec<String>) {
    while !r.is_empty() {
        let t = r.read_tlv().unwrap();
        let form = if t.tag.is_constructed() {
            "cons"
        } else {
            "prim"
        };
        let mut line = format!(
            "{}:d={}:hl={}:l={}:{form}",
            t.offset,
            r.depth(),
            t.header_len,
            t.value.len()
        );
        if t.tag == Tag::OID {
            let o = t.as_oid().unwrap();
            // OpenSSL shows the long name if it knows it.
            if let Some(info) = o.info() {
                line.push_str(&format!(":{}", info.long_name));
            }
        }
        out.push(line);
        if t.tag.is_constructed() {
            let mut inner = r.enter(&t).unwrap();
            walk(&mut inner, out);
        }
    }
}

/// Tree read by `openssl asn1parse`, in the same format as [`walk`] (OIDs
/// unknown to the registry have no name).
fn openssl_tree(der: &[u8]) -> Vec<String> {
    let text = String::from_utf8(openssl(&["asn1parse", "-inform", "DER"], der)).unwrap();
    text.lines()
        .map(|l| {
            let (off, rest) = l.split_once(":d=").unwrap();
            let depth: String = rest.chars().take_while(char::is_ascii_digit).collect();
            let hl = rest.split_once("hl=").unwrap().1;
            let hl: String = hl.chars().take_while(char::is_ascii_digit).collect();
            let len = rest.split_once(" l=").unwrap().1.trim_start();
            let len: String = len.chars().take_while(char::is_ascii_digit).collect();
            let form = if rest.contains("cons:") {
                "cons"
            } else {
                "prim"
            };
            let mut line = format!("{}:d={depth}:hl={hl}:l={len}:{form}", off.trim());
            if rest.contains("prim: OBJECT") {
                let name = rest.rsplit_once(':').unwrap().1.trim();
                if oid::by_name(name).is_some_and(|i| i.long_name == name) {
                    line.push_str(&format!(":{name}"));
                }
            }
            line
        })
        .collect()
}

/// Ephemeral DER samples: certificates and keys of several families.
fn samples() -> Vec<(String, Vec<u8>)> {
    let mut v = Vec::new();
    for (name, args) in [
        ("cert-ed25519", vec!["-newkey", "ed25519"]),
        (
            "cert-p256",
            vec!["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
        ),
        ("cert-rsa", vec!["-newkey", "rsa:2048"]),
        ("cert-mldsa", vec!["-newkey", "ML-DSA-44"]),
    ] {
        let mut a = vec!["req", "-x509", "-keyout", "/dev/null", "-nodes", "-subj"];
        a.extend([
            "/CN=opentls test/O=Exemple/C=FR",
            "-days",
            "1",
            "-outform",
            "DER",
        ]);
        a.extend(["-addext", "subjectAltName=DNS:a.example,IP:192.0.2.1"]);
        a.extend(args);
        v.push((name.to_owned(), openssl(&a, b"")));
    }
    for (name, alg, opts) in [
        ("key-ec", "EC", vec!["-pkeyopt", "ec_paramgen_curve:P-384"]),
        ("key-ed448", "ED448", vec![]),
        ("key-x25519", "X25519", vec![]),
        ("key-rsa", "RSA", vec![]),
        ("key-mlkem", "ML-KEM-768", vec![]),
        ("key-slhdsa", "SLH-DSA-SHA2-128f", vec![]),
    ] {
        let mut a = vec!["genpkey", "-algorithm", alg, "-outform", "DER"];
        a.extend(opts);
        let key = openssl(&a, b"");
        let public = openssl(
            &["pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
            &key,
        );
        v.push((name.to_owned(), key));
        v.push((format!("{name}-pub"), public));
    }
    v
}

#[test]
fn tree_matches_openssl_asn1parse() {
    if !openssl_available() {
        return;
    }
    for (name, der) in samples() {
        let mut ours = Vec::new();
        let mut r = Reader::new(&der);
        walk(&mut r, &mut ours);
        assert_eq!(ours, openssl_tree(&der), "{name}");
    }
}

#[test]
fn registry_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for e in REGISTRY {
        let dotted = e.oid.to_string();
        let out = temp_file("oid", b"");
        let gen_arg = format!("OID:{dotted}");
        let text = openssl(
            &[
                "asn1parse",
                "-genstr",
                &gen_arg,
                "-out",
                out.to_str().unwrap(),
            ],
            b"",
        );
        let text = String::from_utf8(text).unwrap();
        let ln = text.rsplit_once(':').unwrap().1.trim();
        assert_eq!(ln, e.long_name, "{dotted}");
        let der = std::fs::read(&out).unwrap();
        assert_eq!(der, der::to_vec(&e.oid).unwrap(), "{dotted}");
        // The short name designates the same object.
        let sn_arg = format!("OID:{}", e.short_name);
        let sn_out = temp_file("oid-sn", b"");
        openssl(
            &[
                "asn1parse",
                "-genstr",
                &sn_arg,
                "-noout",
                "-out",
                sn_out.to_str().unwrap(),
            ],
            b"",
        );
        assert_eq!(std::fs::read(&sn_out).unwrap(), der, "{}", e.short_name);
    }
}

#[test]
fn pem_matches_openssl_byte_for_byte() {
    if !openssl_available() {
        return;
    }
    for alg in ["ED25519", "RSA", "ML-DSA-65"] {
        let key_pem = openssl(&["genpkey", "-algorithm", alg], b"");
        let key_der = openssl(&["pkey", "-outform", "DER"], &key_pem);
        let (block, rest) = pem::parse(&key_pem).unwrap();
        assert!(rest.is_empty());
        assert_eq!(block.label(), Label::PrivateKey);
        assert!(block.decode_secret().unwrap().ct_eq(&key_der), "{alg}");
        let ours = pem::encode_secret("PRIVATE KEY", &key_der).unwrap();
        assert!(ours.ct_eq(&key_pem), "{alg}");

        let pub_pem = openssl(&["pkey", "-pubout"], &key_pem);
        let pub_der = openssl(&["pkey", "-pubout", "-outform", "DER"], &key_pem);
        let (block, _) = pem::parse(&pub_pem).unwrap();
        assert_eq!(block.decode_public().unwrap(), pub_der);
        assert_eq!(
            pem::encode_public("PUBLIC KEY", &pub_der)
                .unwrap()
                .as_bytes(),
            pub_pem
        );
    }
}

#[test]
fn certificate_bundle_is_read_in_order() {
    if !openssl_available() {
        return;
    }
    let mut bundle = Vec::new();
    let mut ders = Vec::new();
    for cn in ["/CN=one", "/CN=two", "/CN=three"] {
        let pem_cert = openssl(
            &[
                "req",
                "-x509",
                "-newkey",
                "ed25519",
                "-keyout",
                "/dev/null",
                "-nodes",
                "-subj",
                cn,
            ],
            b"",
        );
        ders.push(openssl(&["x509", "-outform", "DER"], &pem_cert));
        bundle.extend_from_slice(b"# commentaire entre les blocs\n");
        bundle.extend_from_slice(&pem_cert);
    }
    let got: Vec<Vec<u8>> = pem::iter(&bundle)
        .map(|b| b.unwrap().decode_public().unwrap())
        .collect();
    assert_eq!(got, ders);
}

#[test]
fn openssl_reads_our_der() {
    if !openssl_available() {
        return;
    }
    // SEQUENCE { INTEGER 2^200, [0] { INTEGER 65537, OID sha256 }, OCTET STRING (300 bytes) }
    let mut big = vec![1u8];
    big.extend([0u8; 25]);
    let payload = vec![0x5Au8; 300];
    let inner = Constructed {
        tag: Tag::context(0, true),
        items: &[&SmallUint(65_537), &oid::SHA256],
    };
    let seq = Constructed {
        tag: Tag::SEQUENCE,
        items: &[&UintBytes(&big), &inner, &der::OctetString(&payload)],
    };
    let ours = der::to_vec(&seq).unwrap();
    assert_eq!(ours.len(), seq.encoded_len().unwrap());
    let mut tree = Vec::new();
    walk(&mut Reader::new(&ours), &mut tree);
    assert_eq!(tree, openssl_tree(&ours));
    let text = String::from_utf8(openssl(&["asn1parse", "-inform", "DER"], &ours)).unwrap();
    assert!(text.contains(&format!(":01{}", "00".repeat(25))));
    assert!(text.contains(":010001") && text.contains(":sha256"));
}
