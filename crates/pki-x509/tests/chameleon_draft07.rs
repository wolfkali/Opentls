//! Chameleon certificates (experimental, decisions.md §1.35): the example
//! certificates of `draft-bonnell-lamps-chameleon-certs-07` Appendix B
//! (`tests/data/chameleon/SOURCE`). Each base certificate's delta
//! certificate is rebuilt byte for byte; ML-DSA-65 signatures are verified
//! (the P-521 ones cannot be: P-521 is removed from OpenTLS, CLAUDE.md
//! §0.2); tampered descriptors are refused.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use formats_store::der::{Reader, Tag};
use formats_store::key::PublicKey;
use pki_x509::experimental::chameleon::{
    self, DeltaCertificateDescriptor, DeltaError, ID_CE_DELTA_CERTIFICATE_DESCRIPTOR,
};
use pki_x509::{Error, X509};

/// Certificate of `tests/data/chameleon`.
fn cert(name: &str) -> X509 {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/chameleon")
        .join(name);
    X509::from_pem(&std::fs::read(path).unwrap()).unwrap()
}

/// Every (base, expected delta) pair of Appendix B.
const PAIRS: [(&str, &str); 3] = [
    ("b12-mldsa65-root-base.pem", "b11-ec-p521-root.pem"),
    ("b22-ec-ee-base.pem", "b21-mldsa65-ee.pem"),
    ("b32-ec-dual-use-ee-base.pem", "b31-ec-signing-ee.pem"),
];

/// B.1.2 → B.1.1, B.2.2 → B.2.1, B.3.2 → B.3.1: byte-exact rebuild.
#[test]
fn examples_rebuild_byte_exact() {
    for (base, delta) in PAIRS {
        let b = cert(base);
        assert!(chameleon::is_base_certificate(b.der()).unwrap(), "{base}");
        let rebuilt = chameleon::reconstruct_delta(b.der()).unwrap();
        assert_eq!(rebuilt.der(), cert(delta).der(), "{base} -> {delta}");
        assert!(!chameleon::is_base_certificate(rebuilt.der()).unwrap());
        // A delta certificate is not a base certificate.
        assert_eq!(
            chameleon::reconstruct_delta(cert(delta).der()).unwrap_err(),
            Error::DeltaCertificate(DeltaError::NotBaseCertificate)
        );
    }
}

/// ML-DSA-65 signatures: the end-entity delta certificate B.2.1 (rebuilt
/// from B.2.2) verifies with the ML-DSA-65 key of B.1.2, as does B.1.2
/// itself.
#[test]
fn mldsa_signatures_verify() {
    let root = cert("b12-mldsa65-root-base.pem");
    let root_key = root.cert().unwrap().public_key().unwrap();
    root.cert().unwrap().verify_signature(&root_key).unwrap();
    let delta = chameleon::reconstruct_delta(cert("b22-ec-ee-base.pem").der()).unwrap();
    delta.cert().unwrap().verify_signature(&root_key).unwrap();
}

/// Value of the DCD extension of `base`.
fn dcd_value(base: &X509) -> Vec<u8> {
    base.cert()
        .unwrap()
        .extension(ID_CE_DELTA_CERTIFICATE_DESCRIPTOR)
        .unwrap()
        .value
        .to_vec()
}

/// Parse / encode round trip of every example descriptor.
#[test]
fn descriptor_round_trip() {
    for (base, _) in PAIRS {
        let v = dcd_value(&cert(base));
        let d = DeltaCertificateDescriptor::parse(&v).unwrap();
        assert_eq!(d.encode().unwrap(), v, "{base}");
        // Trailing data and truncation are refused.
        let mut long = v.clone();
        long.push(0);
        assert!(DeltaCertificateDescriptor::parse(&long).is_err());
        assert!(DeltaCertificateDescriptor::parse(&v[..v.len() - 1]).is_err());
    }
}

/// Replaces the DCD value of `base` by `value` (same length) in the DER.
fn with_dcd(base: &X509, value: &[u8]) -> Vec<u8> {
    let old = dcd_value(base);
    assert_eq!(old.len(), value.len());
    let der = base.der();
    let pos = der.windows(old.len()).position(|w| w == old).unwrap();
    let mut out = der.to_vec();
    out[pos..pos + old.len()].copy_from_slice(value);
    out
}

/// A tampered signature value still rebuilds (the descriptor is not
/// authenticated by itself) but no longer verifies; the base signature
/// does not cover the change either.
#[test]
fn tampered_signature_value_fails_verification() {
    let root = cert("b12-mldsa65-root-base.pem");
    let root_key = root.cert().unwrap().public_key().unwrap();
    let base = cert("b22-ec-ee-base.pem");
    let mut v = dcd_value(&base);
    let last = v.len() - 1;
    v[last] ^= 1;
    let tampered = with_dcd(&base, &v);
    let delta = chameleon::reconstruct_delta(&tampered).unwrap();
    assert!(delta.cert().unwrap().verify_signature(&root_key).is_err());
}

/// Rule checks on the B.3.2 descriptor (fields after the serial: the
/// subjectPublicKeyInfo, optional extensions, signatureValue).
#[test]
fn descriptor_rules() {
    let base = cert("b32-ec-dual-use-ee-base.pem");
    let v = dcd_value(&base);
    let d = DeltaCertificateDescriptor::parse(&v).unwrap();
    let c = base.cert().unwrap();

    // The same subjectPublicKeyInfo as the base: refused.
    let same_key = DeltaCertificateDescriptor {
        spki: c.spki,
        ..d.clone()
    };
    assert_eq!(rebuild_with(&base, &same_key), Err(DeltaError::SameKey));

    // An issuer field equal to the base issuer: refused (MUST be absent).
    let redundant = DeltaCertificateDescriptor {
        issuer: Some(c.issuer.raw),
        ..d.clone()
    };
    assert_eq!(
        rebuild_with(&base, &redundant),
        Err(DeltaError::RedundantField)
    );

    // An extension equal to the base one: refused.
    let base_ext = first_extension(c.tbs);
    let same_ext = DeltaCertificateDescriptor {
        extensions: Some(vec![base_ext.as_slice()]),
        ..d.clone()
    };
    assert_eq!(
        rebuild_with(&base, &same_ext),
        Err(DeltaError::InvalidExtension)
    );

    // An extension type absent from the base: refused.
    let unknown = [
        0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x24, 0x04, 0x03, 0x30, 0x01, 0x00,
    ];
    let added = DeltaCertificateDescriptor {
        extensions: Some(vec![&unknown[..]]),
        ..d.clone()
    };
    assert_eq!(
        rebuild_with(&base, &added),
        Err(DeltaError::InvalidExtension)
    );
}

/// First extension element of a TBSCertificate.
fn first_extension(tbs: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(tbs);
    let mut t = r.sequence().unwrap();
    while t.peek_tag() != Some(Tag::context(3, true)) {
        t.read_tlv().unwrap();
    }
    let mut e = t.explicit(3).unwrap().unwrap();
    let mut list = e.sequence().unwrap();
    list.read_tlv().unwrap().raw.to_vec()
}

/// Rebuilds after replacing the descriptor of `base` (the base signature
/// becomes invalid, which reconstruction does not check).
fn rebuild_with(base: &X509, d: &DeltaCertificateDescriptor<'_>) -> Result<X509, DeltaError> {
    let new_value = d.encode().unwrap();
    let der = replace_extension_value(base.der(), &dcd_value(base), &new_value);
    chameleon::reconstruct_delta(&der).map_err(|e| match e {
        Error::DeltaCertificate(k) => k,
        other => panic!("{other:?}"),
    })
}

/// Re-encodes `der` with the OCTET STRING content `old` replaced by `new`
/// (lengths of every enclosing element recomputed).
fn replace_extension_value(der: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    fn walk(data: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
        let mut r = Reader::new(data);
        let mut out = Vec::new();
        while !r.is_empty() {
            let t = r.read_tlv().unwrap();
            if t.tag == Tag::OCTET_STRING && t.value == old {
                out.extend(tlv(t.tag.0, new));
            } else if t.tag.is_constructed() {
                out.extend(tlv(t.tag.0, &walk(t.value, old, new)));
            } else {
                out.extend_from_slice(t.raw);
            }
        }
        out
    }
    walk(der, old, new)
}

/// DER element.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// The ML-DSA-65 key of the example root parses (sanity of the vendored
/// data).
#[test]
fn example_keys() {
    let root = cert("b12-mldsa65-root-base.pem");
    let k = PublicKey::from_der(root.cert().unwrap().spki).unwrap();
    assert!(matches!(k, PublicKey::MlDsa(_)));
}
