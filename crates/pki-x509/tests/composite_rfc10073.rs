//! Composite ML-DSA (RFC 10073) in X.509: interoperability with the RFC's
//! appendix E vectors (certificates and PKCS#8 keys of the 15 retained
//! variants, `tests/data/composite_mldsa_rfc10073/vectors.txt`), then
//! issuance, CSRs, chain verification and OCSP with composite keys.
//!
//! OpenSSL 4.0 does not know these algorithms: no differential test; the
//! vectors (produced by the RFC authors' implementations) are the oracle.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use crypto_core::pqc::CompositeMlDsaParams;
use formats_store::base64;
use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey, PublicKey};
use formats_store::signature::SignatureAlgorithm;
use formats_store::spki::SubjectPublicKeyInfo;
use pki_x509::csr::RequestBuilder;
use pki_x509::issue::{CertBuilder, Issuer};
use pki_x509::name::{NameBuilder, StringMask};
use pki_x509::ocsp::ResponseBuilder;
use pki_x509::verify::{TrustStore, VerifyParams, verify};
use pki_x509::{Csr, X509};

/// Vector file (base64 values).
const VECTORS: &str = include_str!("data/composite_mldsa_rfc10073/vectors.txt");

/// 2027-01-15, inside the validity of the vectors (2026-01-06 → 2036-01-07).
const AT: i64 = 1_800_000_000;

/// One vector: variant name, certificate DER, PKCS#8 DER.
struct Vector {
    tc_id: String,
    x5c: Vec<u8>,
    pkcs8: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    let mut cur: Option<(String, Vec<u8>)> = None;
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let Some((k, v)) = line.split_once(" = ") else {
            continue;
        };
        match k {
            "tcId" => cur = Some((v.to_owned(), Vec::new())),
            "x5c" => cur.as_mut().unwrap().1 = base64::decode_public_to_vec(v.as_bytes()).unwrap(),
            "sk_pkcs8" => {
                let (tc_id, x5c) = cur.take().unwrap();
                out.push(Vector {
                    tc_id,
                    x5c,
                    pkcs8: base64::decode_public_to_vec(v.as_bytes()).unwrap(),
                });
            }
            _ => panic!("unexpected field {k}"),
        }
    }
    out
}

fn params_of(tc_id: &str) -> CompositeMlDsaParams {
    CompositeMlDsaParams::from_name(tc_id).unwrap()
}

fn at() -> VerifyParams {
    VerifyParams {
        time: Some(Time::from_unix(AT).unwrap()),
        ..VerifyParams::default()
    }
}

/// Every vector: the certificate parses, its self-signature verifies with
/// its own composite key, the key and the signature algorithm carry absent
/// parameters, the PKCS#8 key matches the certificate, keys re-encode byte
/// for byte, and a fresh signature by the PKCS#8 key verifies with the
/// certificate's key.
#[test]
fn rfc10073_appendix_e_certificates_and_keys() {
    let all = vectors();
    assert_eq!(all.len(), CompositeMlDsaParams::ALL.len());
    for v in &all {
        let p = params_of(&v.tc_id);
        let x = X509::from_der(v.x5c.clone()).unwrap();
        let c = x.cert().unwrap();
        // Same OID for the key and the signature, parameters absent.
        let sig_alg = SignatureAlgorithm::from_algorithm(&c.signature_algorithm).unwrap();
        assert_eq!(
            sig_alg,
            SignatureAlgorithm::CompositeMlDsa(p),
            "{}",
            v.tc_id
        );
        assert!(c.signature_algorithm.params_absent(), "{}", v.tc_id);
        let spki = SubjectPublicKeyInfo::parse(c.spki).unwrap();
        assert!(spki.algorithm.params_absent(), "{}", v.tc_id);
        assert_eq!(spki.algorithm.oid.to_string(), p.oid());
        // Self-signature.
        let pk = c.public_key().unwrap();
        assert_eq!(pk.algorithm(), p.name());
        c.verify_signature(&pk).unwrap();
        assert_eq!(pk.to_der().unwrap(), c.spki, "{}", v.tc_id);
        // Self-signed anchor: chain of one.
        let mut store = TrustStore::new();
        store.add(x.clone());
        let out = verify(&x, &[], &store, &at());
        assert!(out.is_valid(), "{}: {:?}", v.tc_id, out.error);
        // Private key: re-encoded byte for byte, matching the certificate.
        let sk = PrivateKey::from_der(&v.pkcs8).unwrap();
        assert_eq!(sk.to_der().unwrap().expose_secret(), &v.pkcs8[..]);
        assert_eq!(sk.public_key().to_der().unwrap(), c.spki);
        let sig = sk.sign(&sig_alg, b"interop").unwrap();
        pk.verify(&sig_alg, b"interop", &sig).unwrap();
        // A flipped bit in the certificate signature is refused.
        let mut bad = v.x5c.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let bad = X509::from_der(bad).unwrap();
        assert!(bad.cert().unwrap().verify_signature(&pk).is_err());
    }
}

/// Composite key OIDs with parameters (even NULL) are refused (RFC 10073
/// §5: parameters MUST be absent).
#[test]
fn parameters_must_be_absent() {
    let v = &vectors()[2];
    let c = X509::from_der(v.x5c.clone()).unwrap();
    let spki = c.cert().unwrap().spki.to_vec();
    // 30 82 LL LL | 30 0A 06 08 <OID> | BIT STRING: insert NULL after the OID.
    assert_eq!(&spki[..2], &[0x30, 0x82]);
    assert_eq!(spki[4], 0x30);
    let alg_end = 6 + usize::from(spki[5]);
    let mut alg = vec![0x30, spki[5] + 2];
    alg.extend_from_slice(&spki[6..alg_end]);
    alg.extend_from_slice(&[0x05, 0x00]);
    let bits = &spki[alg_end..];
    let mut body = alg;
    body.extend_from_slice(bits);
    let mut with_null = vec![0x30, 0x82];
    with_null.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    with_null.extend_from_slice(&body);
    assert!(PublicKey::from_der(&spki).is_ok());
    assert!(SubjectPublicKeyInfo::parse(&with_null).is_ok());
    assert_eq!(
        PublicKey::from_der(&with_null).err(),
        Some(formats_store::Error::UnsupportedParameters)
    );
}

/// DN `CN=<cn>`.
fn dn(cn: &str) -> Vec<u8> {
    let mut b = NameBuilder::new(StringMask::default());
    let o = formats_store::oid::from_openssl_name("CN").unwrap();
    b.push(
        formats_store::oid::ObjectIdentifier::from_content(&o).unwrap(),
        cn,
        false,
    )
    .unwrap();
    b.to_der().unwrap()
}

fn entries(e: &[(&str, &str)]) -> Vec<(String, String)> {
    e.iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

/// Certificate `CN=<cn>` for `k`, issued by `issuer` (self-signed if `None`).
fn cert(
    cn: &str,
    k: &PrivateKey,
    issuer: Option<(&X509, &PrivateKey)>,
    exts: &[(&str, &str)],
) -> X509 {
    let spki = k.public_key().to_der().unwrap();
    let mut b = CertBuilder {
        serial: vec![7],
        issuer: issuer.map_or_else(|| dn(cn), |(x, _)| x.cert().unwrap().subject.raw.to_vec()),
        subject: dn(cn),
        not_before: Time::from_unix(AT - 86_400).unwrap(),
        not_after: Time::from_unix(AT + 86_400).unwrap(),
        spki: spki.clone(),
        extensions: Vec::new(),
        force_v1: false,
    };
    match issuer {
        Some((x, ik)) => {
            b.add_extensions(&entries(exts), Issuer::Ca(x)).unwrap();
            b.sign(ik, None).unwrap()
        }
        None => {
            b.add_extensions(&entries(exts), Issuer::SelfIssued { issuer_spki: &spki })
                .unwrap();
            b.sign(k, None).unwrap()
        }
    }
}

const CA: &[(&str, &str)] = &[
    ("basicConstraints", "critical,CA:TRUE"),
    ("keyUsage", "critical,keyCertSign,cRLSign,digitalSignature"),
    ("subjectKeyIdentifier", "hash"),
];

const LEAF: &[(&str, &str)] = &[
    ("basicConstraints", "CA:FALSE"),
    ("keyUsage", "critical,digitalSignature"),
    ("subjectAltName", "DNS:leaf.example"),
    ("authorityKeyIdentifier", "keyid"),
];

/// Root, intermediate and leaf with three different composite variants
/// (ECDSA, RSA PKCS#1 v1.5, EdDSA classical components); the CSR of the leaf
/// is signed with its composite key; an OCSP response signed by the
/// intermediate verifies; a mismatched issuer key is refused.
#[test]
fn composite_chain_csr_and_ocsp() {
    let gen_key = |p| PrivateKey::generate(KeySpec::CompositeMlDsa(p)).unwrap();
    let rk = gen_key(CompositeMlDsaParams::MlDsa87EcdsaP384);
    let ik = gen_key(CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15);
    let lk = gen_key(CompositeMlDsaParams::MlDsa44Ed25519);

    // CSR.
    let csr = RequestBuilder {
        subject: dn("leaf.example"),
    }
    .sign(&lk, None)
    .unwrap();
    let csr = Csr::from_der(csr.der().to_vec()).unwrap();
    let req = csr.request().unwrap();
    req.verify_signature().unwrap();
    assert_eq!(
        SignatureAlgorithm::from_algorithm(&req.signature_algorithm).unwrap(),
        SignatureAlgorithm::CompositeMlDsa(CompositeMlDsaParams::MlDsa44Ed25519)
    );

    let root = cert("Root", &rk, None, CA);
    let int = cert("Int", &ik, Some((&root, &rk)), CA);
    let leaf = cert("leaf.example", &lk, Some((&int, &ik)), LEAF);
    let mut store = TrustStore::new();
    store.add(root.clone());
    let out = verify(&leaf, core::slice::from_ref(&int), &store, &at());
    assert!(out.is_valid(), "{:?}", out.error);
    assert_eq!(out.chain.len(), 3);

    // Without the intermediate: no chain.
    assert!(!verify(&leaf, &[], &store, &at()).is_valid());
    // Leaf signed by the right name but the wrong composite key.
    let forged = cert("leaf.example", &lk, Some((&int, &rk)), LEAF);
    assert!(!verify(&forged, core::slice::from_ref(&int), &store, &at()).is_valid());

    // OCSP response signed with a composite key.
    let resp = ResponseBuilder {
        produced_at: Some(Time::from_unix(AT).unwrap()),
        ..ResponseBuilder::default()
    }
    .sign(&ik, &int, None)
    .unwrap();
    let parsed = resp.response().unwrap();
    let basic = parsed.basic.unwrap();
    basic.verify_signature(&ik.public_key()).unwrap();
    assert!(basic.verify_signature(&rk.public_key()).is_err());
}

/// Brainpool and P-521 composite OIDs are refused as prohibited, in SPKIs and
/// as signature algorithms.
#[test]
fn retired_curve_variants_are_prohibited() {
    for arc in [47u8, 50, 54] {
        // SEQUENCE { SEQUENCE { OID 1.3.6.1.5.5.7.6.<arc> }, BIT STRING { 0 } }
        let oid = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, arc];
        let mut spki = vec![0x30, 0x10, 0x30, 0x0A, 0x06, 0x08];
        spki.extend_from_slice(&oid);
        spki.extend_from_slice(&[0x03, 0x02, 0x00, 0x00]);
        let e = PublicKey::from_der(&spki).unwrap_err();
        assert!(
            matches!(
                e,
                formats_store::Error::Crypto(crypto_core::Error::Prohibited { .. })
            ),
            "{arc}: {e:?}"
        );
    }
}
