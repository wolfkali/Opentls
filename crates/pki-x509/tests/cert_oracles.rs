//! Differential certificate tests against `openssl` 4.x: ephemeral
//! `openssl req -x509` certificates (every key family, all standard
//! extensions), re-read and compared field by field with `openssl x509`;
//! signatures verified; tampering rejected.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{openssl, openssl_available, temp_file};
use crypto_core::digest::DigestAlgorithm;
use formats_store::der::Time;
use formats_store::pem;
use pki_x509::extension::{
    self, AccessDescription, DistributionPoint, KeyUsage, NameConstraints, PolicyConstraints,
    PolicyInformation, oids,
};
use pki_x509::general_name::GeneralName;
use pki_x509::{Certificate, Error, X509};

/// Key families: `genpkey` arguments.
fn families() -> Vec<Vec<&'static str>> {
    vec![
        vec!["-algorithm", "RSA"],
        vec!["-algorithm", "RSA-PSS"],
        vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        vec!["-algorithm", "ED25519"],
        vec!["-algorithm", "ED448"],
        vec!["-algorithm", "ML-DSA-44"],
        vec!["-algorithm", "SLH-DSA-SHA2-128f"],
    ]
}

/// Extensions set on each certificate.
const EXTENSIONS: [&str; 11] = [
    "subjectAltName=DNS:a.example,DNS:*.b.example,IP:10.0.0.1,IP:2001:db8::1,email:x@y.example,URI:https://u.example/p",
    "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
    "extendedKeyUsage=serverAuth,clientAuth",
    "basicConstraints=critical,CA:TRUE,pathlen:2",
    "authorityInfoAccess=OCSP;URI:http://ocsp.example/,caIssuers;URI:http://ca.example/ca.crt",
    "crlDistributionPoints=URI:http://crl.example/ca.crl",
    "certificatePolicies=1.2.3.4,2.5.29.32.0",
    "nameConstraints=critical,permitted;DNS:.example,excluded;IP:192.168.0.0/255.255.0.0",
    "policyConstraints=requireExplicitPolicy:1",
    "inhibitAnyPolicy=2",
    "authorityKeyIdentifier=keyid:always",
];

/// `ASN1_TIME_print`: `Nov 27 08:00:00 2026 GMT`.
fn openssl_time(t: Time) -> String {
    const M: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let d = t.to_datetime();
    format!(
        "{} {:2} {:02}:{:02}:{:02} {} GMT",
        M[usize::from(d.month) - 1],
        d.day,
        d.hour,
        d.minute,
        d.second,
        d.year
    )
}

/// Uppercase hex separated by `:`.
fn colon_hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Self-signed certificate: (PEM, path).
fn self_signed(args: &[&str], subj: &str) -> (Vec<u8>, String) {
    let key = openssl(&[&["genpkey"][..], args].concat(), b"");
    let kp = temp_file("key", &key);
    let mut a = vec![
        "req",
        "-x509",
        "-new",
        "-utf8",
        "-key",
        kp.to_str().unwrap(),
        "-subj",
        subj,
        "-days",
        "30",
        "-set_serial",
        "0x00F1E2D3C4B5A69788",
    ];
    for e in EXTENSIONS {
        a.extend_from_slice(&["-addext", e]);
    }
    let pem = openssl(&a, b"");
    let p = temp_file("cert", &pem);
    (pem, p.to_str().unwrap().to_owned())
}

#[test]
fn fields_match_openssl() {
    if !openssl_available() {
        return;
    }
    for args in families() {
        let (pem_text, path) = self_signed(&args, "/C=FR/O=Société Test/OU=Unité/CN=x509.example");
        let x = X509::from_pem(&pem_text).unwrap();
        let c = x.cert().unwrap();
        let q = |flag: &str| {
            String::from_utf8(openssl(&["x509", "-in", &path, "-noout", flag], b"")).unwrap()
        };
        assert_eq!(c.version, 2);
        assert_eq!(format!("serial={}\n", c.serial_hex()), q("-serial"));
        assert_eq!(
            format!("notBefore={}\n", openssl_time(c.not_before)),
            q("-startdate")
        );
        assert_eq!(
            format!("notAfter={}\n", openssl_time(c.not_after)),
            q("-enddate")
        );
        assert_eq!(
            format!("SHA1 Fingerprint={}\n", colon_hex(&c.fingerprint_sha1())),
            q("-fingerprint")
        );
        let sha256 = String::from_utf8(openssl(
            &["x509", "-in", &path, "-noout", "-fingerprint", "-sha256"],
            b"",
        ))
        .unwrap();
        assert_eq!(
            format!(
                "sha256 Fingerprint={}\n",
                colon_hex(&c.fingerprint(DigestAlgorithm::Sha256).unwrap())
            ),
            sha256
        );
        let pubkey = pem::iter(q("-pubkey").as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .decode_public()
            .unwrap();
        assert_eq!(c.spki, pubkey.as_slice());
        // Self-signature.
        let pk = c.public_key().unwrap();
        c.verify_signature(&pk)
            .unwrap_or_else(|e| panic!("{args:?}: {e}"));
        assert!(c.is_self_issued());
        // Extensions.
        assert_eq!(c.extensions.len(), EXTENSIONS.len() + 1); // + implicit SKI
        let bc = c.basic_constraints().unwrap().unwrap();
        assert!(bc.ca && bc.path_len == Some(2));
        assert!(c.extension(oids::BASIC_CONSTRAINTS).unwrap().critical);
        let ku = c.key_usage().unwrap().unwrap();
        assert_eq!(
            ku.0,
            KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN
        );
        let eku = c.ext_key_usage().unwrap().unwrap();
        assert!(eku[0] == oids::SERVER_AUTH && eku[1] == oids::CLIENT_AUTH);
        let san = c.subject_alt_names().unwrap().unwrap();
        assert!(matches!(san[0], GeneralName::Dns("a.example")));
        assert!(matches!(san[1], GeneralName::Dns("*.b.example")));
        assert!(matches!(san[2], GeneralName::Ip([10, 0, 0, 1])));
        assert!(matches!(san[3], GeneralName::Ip(ip) if ip.len() == 16));
        assert!(matches!(san[4], GeneralName::Rfc822("x@y.example")));
        assert!(matches!(san[5], GeneralName::Uri("https://u.example/p")));
        let ski = c.subject_key_id().unwrap().unwrap();
        let ski_text = String::from_utf8(openssl(
            &[
                "x509",
                "-in",
                &path,
                "-noout",
                "-ext",
                "subjectKeyIdentifier",
            ],
            b"",
        ))
        .unwrap();
        assert!(ski_text.contains(&colon_hex(ski)), "{ski_text}");
        let aki = c.authority_key_id().unwrap().unwrap();
        assert_eq!(aki.key_id, Some(ski));
        let aia =
            AccessDescription::parse_list(c.extension(oids::AUTHORITY_INFO_ACCESS).unwrap().value)
                .unwrap();
        assert!(matches!(
            aia[0].location,
            GeneralName::Uri("http://ocsp.example/")
        ));
        let dp = DistributionPoint::parse_list(
            c.extension(oids::CRL_DISTRIBUTION_POINTS).unwrap().value,
        )
        .unwrap();
        assert_eq!(dp.len(), 1);
        let cp =
            PolicyInformation::parse_list(c.extension(oids::CERTIFICATE_POLICIES).unwrap().value)
                .unwrap();
        assert!(cp[1].policy == oids::ANY_POLICY);
        let nc =
            NameConstraints::parse(c.extension(oids::NAME_CONSTRAINTS).unwrap().value).unwrap();
        assert!(matches!(nc.permitted[0].base, GeneralName::Dns(".example")));
        assert!(matches!(
            nc.excluded[0].base,
            GeneralName::Ip([192, 168, 0, 0, 255, 255, 0, 0])
        ));
        let pc =
            PolicyConstraints::parse(c.extension(oids::POLICY_CONSTRAINTS).unwrap().value).unwrap();
        assert_eq!(pc.require_explicit, Some(1));
        assert_eq!(
            extension::inhibit_any_policy(c.extension(oids::INHIBIT_ANY_POLICY).unwrap().value)
                .unwrap(),
            2
        );
        assert_eq!(c.unsupported_critical_extensions().count(), 0);
        // Names: attributes read back (UTF-8).
        let o = c
            .subject
            .attributes(formats_store::oid::Oid::from_dotted("2.5.4.10"))
            .next()
            .unwrap()
            .text();
        assert_eq!(o.as_deref(), Some("Société Test"));
    }
}

#[test]
fn tampering_is_detected() {
    if !openssl_available() {
        return;
    }
    let (pem_text, _) = self_signed(&["-algorithm", "RSA"], "/CN=t");
    let x = X509::from_pem(&pem_text).unwrap();
    let der = x.der().to_vec();
    let c = x.cert().unwrap();
    let pk = c.public_key().unwrap();
    // Tampered TBS byte (in subject "t"): signature rejected.
    let pos = der
        .windows(3)
        .rposition(|w| w == [0x0C, 0x01, b't'])
        .unwrap();
    let mut bad = der.clone();
    bad[pos + 2] = b'u';
    let bc = Certificate::parse(&bad).unwrap();
    assert!(bc.verify_signature(&pk).is_err());
    // Inner algorithm differs from the outer one: rejected at parse time.
    let sha256_rsa = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    let first = der.windows(9).position(|w| w == sha256_rsa).unwrap();
    let mut bad = der.clone();
    bad[first + 8] = 0x0C;
    assert_eq!(
        Certificate::parse(&bad).err(),
        Some(Error::SignatureAlgorithmMismatch)
    );
    // Truncated.
    assert!(Certificate::parse(&der[..der.len() - 1]).is_err());
}

#[test]
fn v1_and_chain_signature() {
    if !openssl_available() {
        return;
    }
    // CA, then a v1 leaf certificate (no extension) signed by the CA.
    let ca_key = openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ],
        b"",
    );
    let ca_kp = temp_file("cakey", &ca_key);
    let ca = openssl(
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            ca_kp.to_str().unwrap(),
            "-subj",
            "/CN=CA",
            "-days",
            "5",
        ],
        b"",
    );
    let ca_p = temp_file("ca", &ca);
    let leaf_key = openssl(&["genpkey", "-algorithm", "ED25519"], b"");
    let lk = temp_file("lkey", &leaf_key);
    let csr = openssl(
        &[
            "req",
            "-new",
            "-key",
            lk.to_str().unwrap(),
            "-subj",
            "/CN=leaf",
        ],
        b"",
    );
    let csr_p = temp_file("csr", &csr);
    let leaf = openssl(
        &[
            "x509",
            "-req",
            "-in",
            csr_p.to_str().unwrap(),
            "-CA",
            ca_p.to_str().unwrap(),
            "-CAkey",
            ca_kp.to_str().unwrap(),
            "-days",
            "2",
            "-set_serial",
            "7",
        ],
        b"",
    );
    let ca_x = X509::from_pem(&ca).unwrap();
    let leaf_x = X509::from_pem(&leaf).unwrap();
    let ca_c = ca_x.cert().unwrap();
    let leaf_c = leaf_x.cert().unwrap();
    assert_eq!(leaf_c.serial, [7]);
    assert_eq!(leaf_c.issuer.raw, ca_c.subject.raw);
    leaf_c
        .verify_signature(&ca_c.public_key().unwrap())
        .unwrap();
    assert!(
        leaf_c
            .verify_signature(&leaf_c.public_key().unwrap())
            .is_err()
    );
    // CAfile with several certificates.
    let mut both = ca.clone();
    both.extend_from_slice(&leaf);
    assert_eq!(X509::all_from_pem(&both).unwrap().len(), 2);
}
