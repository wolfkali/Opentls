//! crypto-core public keys, ciphertexts and signatures on arbitrary
//! inputs: no panic; an accepted key re-encodes identically; ML-KEM
//! decapsulation always returns a key (implicit rejection) and the same
//! one for the same ciphertext; no arbitrary signature is accepted (an
//! acceptance would be a forgery or a verification defect and fails the
//! target). FN-DSA private keys (arm 12) are decoded strictly and must
//! re-encode identically.
//!
//! First byte: family; inputs are zero-padded to the expected length to
//! reach the deep decoders.
#![no_main]

use crypto_core::curve448::{Ed448PublicKey, Ed448Variant, X448PrivateKey};
use crypto_core::curve25519::{Ed25519PublicKey, Ed25519Variant, X25519PrivateKey};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::ec::{EcCurve, EcPublicKey};
use crypto_core::pqc::{
    CompositeMlDsaParams, CompositeMlDsaPublicKey, FnDsaParams, FnDsaPrivateKey, FnDsaPublicKey,
    HybridEncapsKey, HybridKemParams, MlDsaParams, MlDsaPublicKey, MlKemDecapsKey, MlKemEncapsKey,
    MlKemParams, SlhDsaParams, SlhDsaPublicKey,
};
use crypto_core::rsa::{PssSaltLen, RsaPublicKey};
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
    fn arr<const N: usize>(&mut self) -> [u8; N] {
        self.exact(N).try_into().unwrap_or([0; N])
    }
    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
}

const MLKEM: [MlKemParams; 3] = [MlKemParams::MlKem512, MlKemParams::MlKem768, MlKemParams::MlKem1024];
const FNDSA: [FnDsaParams; 2] = [FnDsaParams::FnDsa512, FnDsaParams::FnDsa1024];
const MLDSA: [MlDsaParams; 3] = [MlDsaParams::MlDsa44, MlDsaParams::MlDsa65, MlDsaParams::MlDsa87];

fuzz_target!(|data: &[u8]| {
    let mut r = Rd(data);
    let sel = r.byte();
    let msg = b"message";
    match sel % 14 {
        0 => {
            let p = MLKEM[usize::from(r.byte()) % 3];
            let ek = r.exact(p.ek_len());
            if let Ok(k) = MlKemEncapsKey::from_bytes(p, &ek) {
                assert_eq!(k.as_bytes(), &ek[..], "ek re-encoded differently");
            }
        }
        1 => {
            let p = MLKEM[usize::from(r.byte()) % 3];
            let dk = MlKemDecapsKey::from_seed(p, &r.arr::<64>());
            let ct = r.rest();
            let a = dk.decapsulate(ct);
            assert_eq!(a.is_ok(), ct.len() == p.ct_len(), "length decision");
            if let Ok(a) = a {
                let b = dk.decapsulate(ct).expect("second decapsulation");
                assert_eq!(a.expose_secret(), b.expose_secret(), "implicit rejection not deterministic");
            }
        }
        2 => {
            let p = MLKEM[usize::from(r.byte()) % 3];
            let raw = r.exact(p.dk_len());
            if let Ok(k) = MlKemDecapsKey::from_bytes(p, &raw) {
                assert_eq!(k.to_bytes().expose_secret(), &raw[..], "dk re-encoded differently");
            }
        }
        3 => {
            let p = MLDSA[usize::from(r.byte()) % 3];
            let pk = r.exact(p.pk_len());
            let sig = r.exact(p.sig_len());
            if let Ok(k) = MlDsaPublicKey::from_bytes(p, &pk) {
                assert_eq!(k.as_bytes(), &pk[..]);
                assert!(k.verify(msg, b"", &sig).is_err(), "arbitrary ML-DSA signature accepted");
            }
        }
        4 => {
            // SLH-DSA: only the fast "f" sets (cost per execution).
            let p = [SlhDsaParams::Shake128f, SlhDsaParams::Sha2_128f][usize::from(r.byte() & 1)];
            let pk = r.exact(32);
            let sig = r.exact(p.sig_len());
            if let Ok(k) = SlhDsaPublicKey::from_bytes(p, &pk) {
                assert!(k.verify(msg, b"", &sig).is_err(), "arbitrary SLH-DSA signature accepted");
            }
        }
        5 => {
            let c = if r.byte() & 1 == 0 { EcCurve::P256 } else { EcCurve::P384 };
            let len = usize::from(r.byte() % 100);
            let pt = r.exact(len);
            if let Ok(k) = EcPublicKey::from_sec1(c, &pt) {
                // Re-encode in the received form.
                let compressed = pt.first().is_some_and(|b| *b == 2 || *b == 3);
                assert_eq!(k.to_sec1(compressed), pt, "point re-encoded differently");
                let w = if c == EcCurve::P256 { 32 } else { 48 };
                let (rr, ss) = (r.exact(w), r.exact(w));
                assert!(k.verify(&[0x55; 32], &rr, &ss).is_err(), "arbitrary ECDSA signature accepted");
            }
        }
        // EdDSA: RFC 8032 (cofactorless, like OpenSSL) accepts `S = 0` with
        // a small-order public key and `R` (no private key behind it,
        // nothing forged). Any other accepted arbitrary signature, i.e.
        // with `S ≠ 0`, would be a forgery.
        6 => {
            let pk = Ed25519PublicKey::from_bytes(&r.arr::<32>());
            let sig = r.arr::<64>();
            if pk.verify(msg, &sig, Ed25519Variant::Pure).is_ok() {
                assert!(sig[32..].iter().all(|&b| b == 0), "arbitrary Ed25519 signature accepted");
            }
        }
        7 => {
            let pk = Ed448PublicKey::from_bytes(&r.arr::<57>());
            let sig = r.arr::<114>();
            if pk.verify(msg, &sig, Ed448Variant::Pure(b"")).is_ok() {
                assert!(sig[57..].iter().all(|&b| b == 0), "arbitrary Ed448 signature accepted");
            }
        }
        8 => {
            let sk = X25519PrivateKey::from_bytes(&r.arr::<32>());
            let _ = sk.diffie_hellman(&r.arr::<32>());
            let sk = X448PrivateKey::from_bytes(&r.arr::<56>());
            let _ = sk.diffie_hellman(&r.arr::<56>());
        }
        9 => {
            let p = HybridKemParams::ALL[usize::from(r.byte()) % HybridKemParams::ALL.len()];
            let ek = r.exact(p.ek_len());
            if let Ok(k) = HybridEncapsKey::from_bytes(p, &ek) {
                assert_eq!(k.as_bytes(), &ek[..]);
                // A low-order classical share (e.g. an all-zero X25519 key)
                // is accepted at decoding, like OpenSSL, but encapsulation
                // refuses the all-zero shared secret (RFC 7748 §6.1).
                if let Ok((ct, _)) = k.encapsulate() {
                    assert_eq!(ct.len(), p.ct_len());
                }
            }
        }
        10 => {
            let p = CompositeMlDsaParams::ALL[usize::from(r.byte()) % CompositeMlDsaParams::ALL.len()];
            let len = usize::from(r.byte()) * 16;
            let pk = r.exact(len);
            if let Ok(k) = CompositeMlDsaPublicKey::from_bytes(p, &pk) {
                assert_eq!(k.as_bytes(), &pk[..]);
                assert!(k.verify(msg, b"", r.rest()).is_err(), "arbitrary composite signature accepted");
            }
        }
        11 => {
            let p = FNDSA[usize::from(r.byte() & 1)];
            let pk = r.exact(p.pk_len());
            // Variable signature length: only the padded size is accepted.
            let len = if r.byte() & 1 == 0 { p.sig_len() } else { usize::from(r.byte()) * 8 };
            let sig = r.exact(len);
            if let Ok(k) = FnDsaPublicKey::from_bytes(p, &pk) {
                assert_eq!(k.as_bytes(), &pk[..]);
                assert!(k.verify(msg, &sig).is_err(), "arbitrary FN-DSA signature accepted");
            }
        }
        12 => {
            let p = FNDSA[usize::from(r.byte() & 1)];
            let raw = r.exact(p.sk_len());
            if let Ok(k) = FnDsaPrivateKey::from_bytes(p, &raw) {
                assert_eq!(k.to_bytes().expose_secret(), &raw[..], "FN-DSA sk re-encoded differently");
            }
        }
        _ => {
            let nlen = 256 + usize::from(r.byte() & 1) * 128;
            let n = r.exact(nlen);
            let el = usize::from(r.byte() % 5);
            let e = r.exact(el);
            if let Ok(k) = RsaPublicKey::new(&n, &e) {
                let sig = r.exact(k.size());
                let dg = [0x55u8; 32];
                let sha = DigestAlgorithm::Sha256;
                assert!(k.verify_pss(sha, sha, &dg, PssSaltLen::Auto, &sig).is_err());
                assert!(k.verify_pkcs1v15(Some(sha), &dg, &sig).is_err());
            }
        }
    }
});
