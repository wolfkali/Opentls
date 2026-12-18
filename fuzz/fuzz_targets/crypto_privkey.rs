//! crypto-core private-key decoders on arbitrary inputs (ML-DSA expanded
//! keys, SLH-DSA, hybrid ML-KEM decapsulation keys, composite ML-DSA,
//! EC scalars): no panic; an accepted key re-encodes identically; an
//! accepted signing key produces signatures its own public key accepts.
//!
//! First byte: family; inputs are zero-padded to the expected length to
//! reach the deep consistency checks.
#![no_main]

use crypto_core::ec::{EcCurve, EcPrivateKey, EcdsaNonce};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::pqc::{
    CompositeMlDsaParams, CompositeMlDsaPrivateKey, HybridDecapsKey, HybridKemParams, MlDsaParams,
    MlDsaPrivateKey, SlhDsaParams, SlhDsaPrivateKey,
};
use libfuzzer_sys::fuzz_target;

/// Bounded byte reader (zeros past the end).
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn byte(&mut self) -> u8 {
        let (b, rest) = self.0.split_first().map_or((0, &[][..]), |(b, r)| (*b, r));
        self.0 = rest;
        b
    }
    /// Exactly `n` bytes (zero-padded).
    fn exact(&mut self, n: usize) -> Vec<u8> {
        let k = n.min(self.0.len());
        let mut v = self.0[..k].to_vec();
        self.0 = &self.0[k..];
        v.resize(n, 0);
        v
    }
    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

const MLDSA: [MlDsaParams; 3] = [MlDsaParams::MlDsa44, MlDsaParams::MlDsa65, MlDsaParams::MlDsa87];

fuzz_target!(|data: &[u8]| {
    let mut r = Rd(data);
    let msg = b"message";
    match r.byte() % 5 {
        0 => {
            let p = MLDSA[usize::from(r.byte()) % 3];
            let sk = r.exact(p.sk_len());
            if let Ok(k) = MlDsaPrivateKey::from_bytes(p, &sk) {
                assert_eq!(k.to_bytes().expose_secret(), &sk[..], "ML-DSA key re-encoded differently");
                let sig = k.sign(msg, b"", true).expect("signing with an accepted key");
                assert!(k.public_key().verify(msg, b"", &sig).is_ok(), "ML-DSA signature refused");
            }
        }
        1 => {
            // Fast "f" sets only (the decoder rebuilds a top-layer tree).
            let p = [SlhDsaParams::Shake128f, SlhDsaParams::Sha2_128f][usize::from(r.byte() & 1)];
            // Mostly the right length, sometimes another one.
            let len = if r.byte() & 7 == 0 { usize::from(r.byte()) } else { 4 * p.n() };
            let sk = r.exact(len);
            if let Ok(k) = SlhDsaPrivateKey::from_bytes(p, &sk) {
                assert_eq!(k.to_bytes().expose_secret(), &sk[..], "SLH-DSA key re-encoded differently");
            }
        }
        2 => {
            let p = HybridKemParams::ALL[usize::from(r.byte()) % HybridKemParams::ALL.len()];
            let dk = r.exact(p.dk_len());
            if let Ok(k) = HybridDecapsKey::from_bytes(p, &dk) {
                assert_eq!(k.to_bytes().expose_secret(), &dk[..], "hybrid key re-encoded differently");
                let ek = k.encaps_key().expect("public part of an accepted key");
                let (ct, ss) = ek.encapsulate().expect("encapsulation to an accepted key");
                let back = k.decapsulate(&ct).expect("decapsulation of an authentic ciphertext");
                assert_eq!(back.expose_secret(), ss.expose_secret(), "hybrid shared secret mismatch");
            }
        }
        3 => {
            let p = CompositeMlDsaParams::ALL[usize::from(r.byte()) % CompositeMlDsaParams::ALL.len()];
            let sk = r.rest();
            if let Ok(k) = CompositeMlDsaPrivateKey::from_bytes(p, sk) {
                if let Ok(enc) = k.to_bytes() {
                    assert_eq!(enc.expose_secret(), sk, "composite key re-encoded differently");
                }
                let sig = k.sign(msg, b"").expect("signing with an accepted key");
                assert!(k.public_key().verify(msg, b"", &sig).is_ok(), "composite signature refused");
            }
        }
        _ => {
            let c = if r.byte() & 1 == 0 { EcCurve::P256 } else { EcCurve::P384 };
            let len = usize::from(r.byte() % 80);
            let d = r.exact(len);
            if let Ok(k) = EcPrivateKey::from_bytes(c, &d) {
                if len == c.scalar_len() {
                    assert_eq!(k.d().expose_secret(), &d[..], "EC scalar re-encoded differently");
                }
                let dg = [0x55u8; 32];
                let (rr, ss) = k
                    .sign(&dg, EcdsaNonce::Deterministic(DigestAlgorithm::Sha256))
                    .expect("signing with an accepted key");
                assert!(k.public_key().verify(&dg, &rr, &ss).is_ok(), "ECDSA signature refused");
            }
        }
    }
});
