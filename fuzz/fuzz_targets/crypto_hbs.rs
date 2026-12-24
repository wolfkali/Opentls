//! Stateful hash-based signature verification (LMS / HSS, XMSS / XMSS^MT,
//! decisions.md §1.35) on arbitrary inputs: no panic, no unbounded work;
//! an accepted public key re-encodes identically; verification is
//! deterministic and only ever accepts a signature of the exact size of
//! its parameter set.
//!
//! Layout: selector byte (scheme), big-endian `u16` key length and `u16`
//! message length, then the key, the message and the signature (rest).
//! `gen-seeds` writes the RFC 8554 / RFC 9858 / XMSS reference vectors in
//! this layout, so mutations start from valid structures.
#![no_main]

use crypto_core::pqc::hbs::{HssPublicKey, LmsPublicKey, XmssMtPublicKey, XmssPublicKey};
use libfuzzer_sys::fuzz_target;

/// Splits `n` bytes off the front of `d` (fewer if short).
fn take<'a>(d: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (a, b) = d.split_at(n.min(d.len()));
    *d = b;
    a
}

/// Big-endian `u16` (0 if short).
fn u16_of(d: &mut &[u8]) -> usize {
    let b = take(d, 2);
    if b.len() == 2 { usize::from(u16::from_be_bytes([b[0], b[1]])) } else { 0 }
}

fuzz_target!(|data: &[u8]| {
    let mut d = data;
    let sel = take(&mut d, 1).first().copied().unwrap_or(0);
    let pk_len = u16_of(&mut d);
    let msg_len = u16_of(&mut d);
    let pk = take(&mut d, pk_len);
    let msg = take(&mut d, msg_len);
    let sig = d;
    match sel % 4 {
        0 => {
            if let Ok(k) = HssPublicKey::from_bytes(pk) {
                assert_eq!(k.as_bytes(), pk, "HSS key re-encoded differently");
                let a = k.verify(msg, sig);
                assert_eq!(a, k.verify(msg, sig), "HSS verification not deterministic");
            }
        }
        1 => {
            if let Ok(k) = LmsPublicKey::from_bytes(pk) {
                assert_eq!(k.as_bytes(), pk, "LMS key re-encoded differently");
                let a = k.verify(msg, sig);
                if a.is_ok() {
                    let (lms, ots) = (k.lms_params(), k.lmots_params());
                    let len = 8 + ots.signature_len() + lms.height() as usize * lms.m();
                    assert_eq!(sig.len(), len, "LMS signature of the wrong size accepted");
                }
                assert_eq!(a, k.verify(msg, sig), "LMS verification not deterministic");
            }
        }
        2 => {
            if let Ok(k) = XmssPublicKey::from_bytes(pk) {
                assert_eq!(k.as_bytes(), pk, "XMSS key re-encoded differently");
                let a = k.verify(msg, sig);
                if a.is_ok() {
                    assert_eq!(sig.len(), k.params().signature_len());
                }
                assert_eq!(a, k.verify(msg, sig), "XMSS verification not deterministic");
            }
        }
        _ => {
            if let Ok(k) = XmssMtPublicKey::from_bytes(pk) {
                assert_eq!(k.as_bytes(), pk, "XMSS^MT key re-encoded differently");
                let a = k.verify(msg, sig);
                if a.is_ok() {
                    assert_eq!(sig.len(), k.params().signature_len());
                }
                assert_eq!(a, k.verify(msg, sig), "XMSS^MT verification not deterministic");
            }
        }
    }
});
