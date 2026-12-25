//! Signature algorithms promoted by decisions.md §1.35, through the façade
//! (`docs/specs/opentls-api.md` §6.2, `docs/specs/envelope.md` §3):
//!
//! - FN-DSA (Falcon round 3): raw keys and a known-answer signature from
//!   the official KAT (`crypto-core/tests/data/fndsa`);
//! - composite ML-DSA (RFC 10073 Appendix E certificates and PKCS#8 keys,
//!   `pki-x509/tests/data/composite_mldsa_rfc10073`);
//! - HSS / XMSS / XMSS^MT, verification only (RFC 9802 example
//!   certificates and generated XMSS chains, `pki-x509/tests/data/hbs`).
//!
//! Every case has its refusals: other data, changed signature, other key,
//! relabelled envelope, missing export.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use opentls::{
    Certificate, CertificateChain, CertificateError, ErrorKind, KeyPair, PublicKey, Purpose,
    SecurityProfile, Signature, Signer, TrustStore, Verifier,
};
use std::time::{Duration, SystemTime};

/// 2027-01-15: inside the validity of every vendored certificate.
fn at() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn b64(s: &str) -> Vec<u8> {
    formats_store::base64::decode_public_to_vec(s.as_bytes()).unwrap()
}

/// Changes the last byte of a signature envelope's value.
fn tampered(sig: &Signature) -> Signature {
    let mut b = sig.to_bytes();
    let last = b.len() - 1;
    b[last] ^= 1;
    Signature::from_bytes(&b).unwrap()
}

/// Envelope algorithm code (bytes 6 and 7).
fn code(sig: &Signature) -> u16 {
    let b = sig.to_bytes();
    u16::from_be_bytes([b[6], b[7]])
}

// --- FN-DSA ---------------------------------------------------------------

/// First vector of a Falcon round-3 `.rsp` file: (msg, pk, sk, sm).
fn falcon_kat(text: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let block = text
        .split("\n\n")
        .find(|b| b.contains("count = 0"))
        .unwrap();
    let field = |name: &str| {
        let prefix = format!("{name} = ");
        unhex(
            block
                .lines()
                .find_map(|l| l.strip_prefix(prefix.as_str()))
                .unwrap(),
        )
    };
    (field("msg"), field("pk"), field("sk"), field("sm"))
}

/// The KAT signature in the padded format of the envelope: header
/// `0x30 + logn`, salt, compressed `s₂`, zero padding (the KAT's `sm` is
/// `len ‖ salt ‖ msg ‖ 0x20 + logn ‖ compressed s₂`).
fn padded(sm: &[u8], msg_len: usize, logn: u8, sig_len: usize) -> Vec<u8> {
    let salt = &sm[2..42];
    let esig = &sm[42 + msg_len..];
    assert_eq!(esig[0], 0x20 + logn);
    let mut out = vec![0x30 + logn];
    out.extend_from_slice(salt);
    out.extend_from_slice(&esig[1..]);
    assert!(out.len() <= sig_len);
    out.resize(sig_len, 0);
    out
}

#[test]
fn fn_dsa_known_answer_and_round_trip() {
    for (text, logn, sig_len, alg) in [
        (
            include_str!("../../crypto-core/tests/data/fndsa/falcon512-KAT-subset.rsp"),
            9,
            666,
            0x0115,
        ),
        (
            include_str!("../../crypto-core/tests/data/fndsa/falcon1024-KAT-subset.rsp"),
            10,
            1280,
            0x0116,
        ),
    ] {
        let (msg, pk, sk, sm) = falcon_kat(text);
        let public = PublicKey::from_raw(&pk).unwrap();
        assert_eq!(public.to_raw().unwrap(), pk);
        assert!(public.to_der().is_empty());
        assert_eq!(public.to_pem().unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(public.profile(), None);
        let key = KeyPair::from_raw_private_key(&sk).unwrap();
        assert_eq!(key.public_key(), public);
        assert_eq!(key.profile(), None);
        // Known answer: the KAT signature, in an envelope, verifies.
        let kat = Signature::from_raw(&public, &padded(&sm, msg.len(), logn, sig_len)).unwrap();
        assert_eq!(code(&kat), alg);
        public.verify(&msg, &kat).unwrap();
        assert_eq!(
            public.verify(b"other", &kat).unwrap_err().kind(),
            ErrorKind::BadSignature
        );
        // Fresh signatures (hedged).
        let sig = key.sign(b"firmware 2.1").unwrap();
        assert_eq!(code(&sig), alg);
        assert_eq!(sig.raw_value().len(), sig_len);
        public.verify(b"firmware 2.1", &sig).unwrap();
        let back = Signature::from_bytes(&sig.to_bytes()).unwrap();
        public.verify(b"firmware 2.1", &back).unwrap();
        assert_eq!(
            public
                .verify(b"firmware 2.1", &tampered(&sig))
                .unwrap_err()
                .kind(),
            ErrorKind::BadSignature
        );
        // Other key of another algorithm, and an ML-DSA signature checked
        // with the FN-DSA key: algorithm mismatch.
        let ml = KeyPair::generate(SecurityProfile::PostQuantumHybrid).unwrap();
        assert_eq!(
            ml.public_key()
                .verify(b"firmware 2.1", &sig)
                .unwrap_err()
                .kind(),
            ErrorKind::BadSignature
        );
        let ml_sig = ml.sign(b"m").unwrap();
        assert_eq!(
            public.verify(b"m", &ml_sig).unwrap_err().kind(),
            ErrorKind::BadSignature
        );
        // No export, no certification.
        assert_eq!(
            key.to_encrypted_pkcs8_pem(b"pw").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            key.to_encrypted_pkcs8_der(b"pw").unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            opentls::CsrBuilder::new()
                .subject_common_name("x")
                .build(&key)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
        // A wrong size is refused by the envelope bounds.
        assert_eq!(
            Signature::from_raw(&public, &[0x39; 10])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    // Raw encodings: unknown sizes and bad headers.
    let (_, pk, sk, _) = falcon_kat(include_str!(
        "../../crypto-core/tests/data/fndsa/falcon512-KAT-subset.rsp"
    ));
    for bad in [&pk[1..], &[0u8; 64][..]] {
        assert_eq!(
            PublicKey::from_raw(bad).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    let mut wrong_header = pk.clone();
    wrong_header[0] = 0x0A;
    assert!(PublicKey::from_raw(&wrong_header).is_err());
    let mut wrong_header = sk.clone();
    wrong_header[0] = 0x5A;
    assert_eq!(
        KeyPair::from_raw_private_key(&wrong_header)
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert!(KeyPair::from_raw_private_key(&sk[1..]).is_err());
}

// --- Composite ML-DSA ------------------------------------------------------

/// RFC 10073 Appendix E vectors: (name, certificate DER, PKCS#8 DER).
fn composite_vectors() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let text = include_str!("../../pki-x509/tests/data/composite_mldsa_rfc10073/vectors.txt");
    let mut out = Vec::new();
    let (mut name, mut cert) = (String::new(), Vec::new());
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let Some((k, v)) = line.split_once(" = ") else {
            continue;
        };
        match k {
            "tcId" => name = v.to_owned(),
            "x5c" => cert = b64(v),
            "sk_pkcs8" => out.push((name.clone(), cert.clone(), b64(v))),
            _ => {}
        }
    }
    out
}

#[test]
fn composite_identities_sign_verify_and_chain() {
    let vectors = composite_vectors();
    assert_eq!(vectors.len(), 15);
    let mut codes = Vec::new();
    for (name, cert_der, pkcs8) in &vectors {
        let cert = Certificate::from_der(cert_der.clone()).unwrap();
        let key = KeyPair::from_pkcs8_der(pkcs8).unwrap();
        // Out of every profile (§1.34).
        assert_eq!(key.profile(), None, "{name}");
        assert_eq!(key.public_key(), cert.public_key().unwrap(), "{name}");
        let sig = key.sign(b"composite").unwrap();
        codes.push(code(&sig));
        cert.verify(b"composite", &sig).unwrap();
        key.public_key().verify(b"composite", &sig).unwrap();
        assert_eq!(
            cert.verify(b"composite!", &sig).unwrap_err().kind(),
            ErrorKind::BadSignature,
            "{name}"
        );
        assert_eq!(
            cert.verify(b"composite", &tampered(&sig))
                .unwrap_err()
                .kind(),
            ErrorKind::BadSignature,
            "{name}"
        );
        // Self-signed certificate as its own anchor: chain of one.
        let mut store = TrustStore::new();
        store.add(&cert).unwrap();
        let chain = CertificateChain::new(vec![cert.clone()]).unwrap();
        chain.verify(&store, &Purpose::Any, Some(at())).unwrap();
        // (TLS identities with composite keys: experimental code points,
        // decisions.md §1.35, `tests/composite_identities.rs`.)
    }
    // The fifteen variants take the fifteen codes 0x0117 to 0x0125.
    codes.sort_unstable();
    assert_eq!(codes, (0x0117..=0x0125).collect::<Vec<u16>>());
    // A signature of one variant checked with another variant's key.
    let a = KeyPair::from_pkcs8_der(&vectors[0].2).unwrap();
    let b = Certificate::from_der(vectors[1].1.clone()).unwrap();
    assert_eq!(
        b.verify(b"m", &a.sign(b"m").unwrap()).unwrap_err().kind(),
        ErrorKind::BadSignature
    );
    // Encrypted PKCS#8 export and import of a composite key.
    let pem = a.to_encrypted_pkcs8_pem(b"pw").unwrap();
    let back = KeyPair::from_pem(pem.as_bytes(), Some(b"pw")).unwrap();
    assert_eq!(back.public_key(), a.public_key());
}

// --- HSS / XMSS / XMSS^MT (verification only) ------------------------------

/// Certificate of `pki-x509/tests/data/hbs`.
fn hbs_cert(name: &str) -> Certificate {
    let pem = match name {
        "rfc9802-hss.pem" => include_str!("../../pki-x509/tests/data/hbs/rfc9802-hss.pem"),
        "rfc9802-xmss.pem" => include_str!("../../pki-x509/tests/data/hbs/rfc9802-xmss.pem"),
        "rfc9802-xmssmt.pem" => include_str!("../../pki-x509/tests/data/hbs/rfc9802-xmssmt.pem"),
        "xmss-ca.pem" => include_str!("../../pki-x509/tests/data/hbs/xmss-ca.pem"),
        "xmss-leaf.pem" => include_str!("../../pki-x509/tests/data/hbs/xmss-leaf.pem"),
        "xmssmt-ca.pem" => include_str!("../../pki-x509/tests/data/hbs/xmssmt-ca.pem"),
        "xmssmt-leaf.pem" => include_str!("../../pki-x509/tests/data/hbs/xmssmt-leaf.pem"),
        _ => panic!("{name}"),
    };
    Certificate::from_pem(pem.as_bytes()).unwrap()
}

/// `(tbsCertificate, signatureValue)` of a certificate (DER walk of the
/// outer `SEQUENCE`: the TBS, the algorithm, the BIT STRING).
fn tbs_and_signature(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    /// (header length, content length) of the TLV at `b`.
    fn tlv(b: &[u8]) -> (usize, usize) {
        let first = b[1];
        if first < 0x80 {
            return (2, usize::from(first));
        }
        let n = usize::from(first & 0x7F);
        let len = b[2..2 + n]
            .iter()
            .fold(0usize, |acc, &x| (acc << 8) | usize::from(x));
        (2 + n, len)
    }
    let (h, _) = tlv(der);
    let body = &der[h..];
    let (th, tl) = tlv(body);
    let tbs = body[..th + tl].to_vec();
    let rest = &body[th + tl..];
    let (ah, al) = tlv(rest);
    let bits = &rest[ah + al..];
    let (bh, bl) = tlv(bits);
    // Skip the unused-bits byte.
    (tbs, bits[bh + 1..bh + bl].to_vec())
}

#[test]
fn hash_based_certificates_verify_only() {
    for (file, alg) in [
        ("rfc9802-hss.pem", 0x0126),
        ("rfc9802-xmss.pem", 0x0127),
        ("rfc9802-xmssmt.pem", 0x0128),
    ] {
        let cert = hbs_cert(file);
        let key = cert.public_key().unwrap();
        assert_eq!(key.profile(), None);
        // SPKI round trip: a Verifier from the DER key.
        let from_spki = PublicKey::from_der(&key.to_der()).unwrap();
        assert_eq!(from_spki, key);
        // The certificate's own signature, checked through the envelope.
        let (tbs, value) = tbs_and_signature(cert.der());
        let sig = Signature::from_raw(&from_spki, &value).unwrap();
        assert_eq!(code(&sig), alg, "{file}");
        from_spki.verify(&tbs, &sig).unwrap();
        cert.verify(&tbs, &sig).unwrap();
        assert_eq!(
            from_spki.verify(b"other", &sig).unwrap_err().kind(),
            ErrorKind::BadSignature,
            "{file}"
        );
        assert_eq!(
            from_spki.verify(&tbs, &tampered(&sig)).unwrap_err().kind(),
            ErrorKind::BadSignature,
            "{file}"
        );
        // Self-signed anchor: chain of one, also checked for its own
        // signature by the path validation.
        let mut store = TrustStore::new();
        store.add(&cert).unwrap();
        CertificateChain::new(vec![cert.clone()])
            .unwrap()
            .verify(&store, &Purpose::Any, Some(at()))
            .unwrap();
    }
    // A signature value of one scheme relabelled for another key.
    let hss = hbs_cert("rfc9802-hss.pem").public_key().unwrap();
    let xmss = hbs_cert("rfc9802-xmss.pem");
    let (tbs, value) = tbs_and_signature(xmss.der());
    let relabelled = Signature::from_raw(&hss, &value).unwrap();
    assert_eq!(
        hss.verify(&tbs, &relabelled).unwrap_err().kind(),
        ErrorKind::BadSignature
    );
    // No private key: a PKCS#8 HSS / XMSS key does not exist in OpenTLS,
    // so nothing can sign with these algorithms.
}

#[test]
fn hash_based_ca_chains() {
    for kind in ["xmss", "xmssmt"] {
        let ca = hbs_cert(&format!("{kind}-ca.pem"));
        let leaf = hbs_cert(&format!("{kind}-leaf.pem"));
        let mut store = TrustStore::new();
        store.add(&ca).unwrap();
        let chain = CertificateChain::new(vec![leaf.clone()]).unwrap();
        let verified = chain
            .verify(&store, &Purpose::server("leaf.example"), Some(at()))
            .unwrap();
        assert_eq!(verified.certificates().len(), 2, "{kind}");
        // Wrong name, other scheme's CA.
        let e = chain
            .verify(&store, &Purpose::server("other.example"), Some(at()))
            .unwrap_err();
        assert_eq!(
            e.kind(),
            ErrorKind::Certificate(CertificateError::NameMismatch)
        );
        let other = hbs_cert(if kind == "xmss" {
            "xmssmt-ca.pem"
        } else {
            "xmss-ca.pem"
        });
        let mut wrong = TrustStore::new();
        wrong.add(&other).unwrap();
        assert!(matches!(
            chain
                .verify(&wrong, &Purpose::server("leaf.example"), Some(at()))
                .unwrap_err()
                .kind(),
            ErrorKind::Certificate(_)
        ));
        // A changed byte in the leaf's hash-based signature.
        let mut der = leaf.der().to_vec();
        let n = der.len();
        der[n - 10] ^= 1;
        let bad = Certificate::from_der(der).unwrap();
        assert!(
            CertificateChain::new(vec![bad])
                .unwrap()
                .verify(&store, &Purpose::server("leaf.example"), Some(at()))
                .is_err()
        );
    }
}
