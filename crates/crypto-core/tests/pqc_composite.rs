//! ML-DSA composite signatures (RFC 10073) against the appendix E vectors
//! (`tests/data/composite_mldsa_rfc10073.txt`, extracted from
//! `lamps-wg/draft-composite-sigs`, commit f0627ab cited by the RFC).
//! OpenSSL 4.0 does not know these algorithms: no differential oracle.
//!
//! For each of the 15 allowed variants:
//! - the reference signatures (empty and supplied context) are accepted,
//!   and refused if the context or message changes;
//! - the reference private key decodes, yields exactly the reference public
//!   key and re-encodes identically (DER included);
//! - a fresh signature is accepted by the reference public key;
//! - tampering with either component is refused.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::expect_used,
    missing_docs
)]

mod common;

use std::collections::HashMap;

use common::unhex;
use crypto_core::Error;
use crypto_core::pqc::{
    CompositeMlDsaParams, CompositeMlDsaPrivateKey, CompositeMlDsaPublicKey, MlDsaParams,
};

/// Vectors: `(m, ctx, records)`.
fn vectors() -> (Vec<u8>, Vec<u8>, Vec<HashMap<String, String>>) {
    let text = include_str!("data/composite_mldsa_rfc10073.txt");
    let mut blocks = Vec::new();
    for block in text.split("\n\n") {
        let rec: HashMap<String, String> = block
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| {
                let (k, v) = l.split_once(" = ").unwrap();
                (k.to_owned(), v.to_owned())
            })
            .collect();
        if !rec.is_empty() {
            blocks.push(rec);
        }
    }
    let head = blocks.remove(0);
    (unhex(&head["m"]), unhex(&head["ctx"]), blocks)
}

fn sig_len(p: CompositeMlDsaParams) -> usize {
    match p.mldsa() {
        MlDsaParams::MlDsa44 => 2420,
        MlDsaParams::MlDsa65 => 3309,
        MlDsaParams::MlDsa87 => 4627,
    }
}

#[test]
fn rfc10073_vectors() {
    let (m, ctx, recs) = vectors();
    assert_eq!(recs.len(), CompositeMlDsaParams::ALL.len());
    let mut seen = Vec::new();
    for rec in &recs {
        let id = &rec["tcId"];
        let p = CompositeMlDsaParams::from_name(id).unwrap();
        seen.push(p);
        let (pk, sk) = (unhex(&rec["pk"]), unhex(&rec["sk"]));
        let (s, s_ctx) = (unhex(&rec["s"]), unhex(&rec["sWithContext"]));

        let public = CompositeMlDsaPublicKey::from_bytes(p, &pk).unwrap();
        assert_eq!(public.as_bytes(), pk.as_slice());
        public
            .verify(&m, &[], &s)
            .unwrap_or_else(|e| panic!("{id}: s: {e}"));
        public
            .verify(&m, &ctx, &s_ctx)
            .unwrap_or_else(|e| panic!("{id}: sWithContext: {e}"));
        assert_eq!(public.verify(&m, &ctx, &s), Err(Error::VerificationFailed));
        assert_eq!(
            public.verify(&m, &[], &s_ctx),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            public.verify(b"other", &[], &s),
            Err(Error::VerificationFailed)
        );

        let private = CompositeMlDsaPrivateKey::from_bytes(p, &sk).unwrap();
        assert_eq!(private.public_key().as_bytes(), pk.as_slice(), "{id}");
        assert_eq!(
            private.to_bytes().unwrap().expose_secret(),
            sk.as_slice(),
            "{id}"
        );

        let fresh = private.sign(&m, &ctx).unwrap();
        public.verify(&m, &ctx, &fresh).unwrap();
        // Tampering with the ML-DSA component, then the classical component.
        for at in [10, sig_len(p) + 8] {
            let mut bad = fresh.clone();
            bad[at] ^= 1;
            assert_eq!(
                public.verify(&m, &ctx, &bad),
                Err(Error::VerificationFailed),
                "{id}"
            );
        }
        // Truncated or extended signature.
        assert!(public.verify(&m, &ctx, &fresh[..fresh.len() - 1]).is_err());
        let mut long = fresh.clone();
        long.push(0);
        assert!(public.verify(&m, &ctx, &long).is_err());
        // Components of two valid signatures mixed: refused (the `Label` binds each
        // component to `M'`, hence to the context).
        let mut mixed = s[..sig_len(p)].to_vec();
        mixed.extend_from_slice(&s_ctx[sig_len(p)..]);
        assert_eq!(
            public.verify(&m, &[], &mixed),
            Err(Error::VerificationFailed)
        );
    }
    seen.sort_by_key(|p| p.oid());
    seen.dedup();
    assert_eq!(seen.len(), CompositeMlDsaParams::ALL.len());
}

#[test]
fn malformed_keys_are_rejected() {
    let (_, _, recs) = vectors();
    for rec in &recs {
        let p = CompositeMlDsaParams::from_name(&rec["tcId"]).unwrap();
        let (pk, sk) = (unhex(&rec["pk"]), unhex(&rec["sk"]));
        // Truncated or extended public key.
        assert!(CompositeMlDsaPublicKey::from_bytes(p, &pk[..pk.len() - 1]).is_err());
        let mut long = pk.clone();
        long.push(0);
        assert!(CompositeMlDsaPublicKey::from_bytes(p, &long).is_err());
        // Truncated or extended private key.
        assert!(CompositeMlDsaPrivateKey::from_bytes(p, &sk[..sk.len() - 1]).is_err());
        let mut long = sk.clone();
        long.push(0);
        assert!(CompositeMlDsaPrivateKey::from_bytes(p, &long).is_err());
        assert!(CompositeMlDsaPrivateKey::from_bytes(p, &sk[..31]).is_err());
    }
    // A key of one variant is not accepted by another with the same ML-DSA
    // set (different RSA size, curve, encoding).
    let find = |p: CompositeMlDsaParams| {
        recs.iter()
            .find(|r| CompositeMlDsaParams::from_name(&r["tcId"]).unwrap() == p)
            .unwrap()
    };
    let p256 = find(CompositeMlDsaParams::MlDsa65EcdsaP256);
    let p384 = CompositeMlDsaParams::MlDsa65EcdsaP384;
    assert!(CompositeMlDsaPrivateKey::from_bytes(p384, &unhex(&p256["sk"])).is_err());
    assert!(CompositeMlDsaPublicKey::from_bytes(p384, &unhex(&p256["pk"])).is_err());
    let rsa3072 = find(CompositeMlDsaParams::MlDsa65Rsa3072Pss);
    let rsa4096 = CompositeMlDsaParams::MlDsa65Rsa4096Pss;
    assert!(CompositeMlDsaPublicKey::from_bytes(rsa4096, &unhex(&rsa3072["pk"])).is_err());
}

#[test]
fn generated_keys_round_trip() {
    // RSA 3072/4096: slow keygen in debug, covered by the reference keys;
    // here one variant of each other family.
    for p in [
        CompositeMlDsaParams::MlDsa44Rsa2048Pss,
        CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15,
        CompositeMlDsaParams::MlDsa44Ed25519,
        CompositeMlDsaParams::MlDsa44EcdsaP256,
        CompositeMlDsaParams::MlDsa65EcdsaP384,
        CompositeMlDsaParams::MlDsa87Ed448,
    ] {
        let key = CompositeMlDsaPrivateKey::generate(p).unwrap();
        let sk = key.to_bytes().unwrap();
        let again = CompositeMlDsaPrivateKey::from_bytes(p, sk.expose_secret()).unwrap();
        assert_eq!(again.public_key().as_bytes(), key.public_key().as_bytes());
        let public = CompositeMlDsaPublicKey::from_bytes(p, key.public_key().as_bytes()).unwrap();
        let sig = again.sign(b"msg", b"ctx").unwrap();
        public.verify(b"msg", b"ctx", &sig).unwrap();
        assert!(public.verify(b"msg", b"", &sig).is_err());
        assert_eq!(key.sign(b"msg", &[0; 256]), Err(Error::InvalidLength));
        // Two generated keys share no component.
        let other = CompositeMlDsaPrivateKey::generate(p).unwrap();
        assert_ne!(
            &other.public_key().as_bytes()[..64],
            &key.public_key().as_bytes()[..64]
        );
    }
}
