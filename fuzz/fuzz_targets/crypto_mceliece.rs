//! Classic McEliece decoding (decisions.md §1.35) on arbitrary inputs: no
//! panic; an accepted public key re-encodes identically; decapsulation
//! returns a session key exactly for ciphertexts of the right size with
//! zero padding bits, and the same key for the same ciphertext (implicit
//! rejection is deterministic); an accepted private key decapsulates
//! without panic, whatever its `g` and control bits.
//!
//! First byte: arm and parameter set. Key generation is expensive, so the
//! decapsulation arms use fixed keys generated once per process.
#![no_main]

use crypto_core::pqc::{McElieceDecapsKey, McElieceEncapsKey, McElieceParams};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// Fixed keys: mceliece348864 and mceliece6960119 (the only family with
/// padding bits).
fn keys() -> &'static [McElieceDecapsKey; 2] {
    static K: OnceLock<[McElieceDecapsKey; 2]> = OnceLock::new();
    K.get_or_init(|| {
        [
            McElieceDecapsKey::from_seed(McElieceParams::McEliece348864, &[1; 32]).expect("keygen"),
            McElieceDecapsKey::from_seed(McElieceParams::McEliece6960119, &[2; 32]).expect("keygen"),
        ]
    })
}

/// `data` zero-padded or truncated to `n` bytes.
fn exact(data: &[u8], n: usize) -> Vec<u8> {
    let mut v = data[..n.min(data.len())].to_vec();
    v.resize(n, 0);
    v
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    match sel % 4 {
        0 => {
            // Public key decoding, any set.
            let p = McElieceParams::ALL[usize::from(sel / 4) % 10];
            let pk = exact(rest, p.pk_len());
            if let Ok(k) = McElieceEncapsKey::from_bytes(p, &pk) {
                assert_eq!(k.as_bytes(), &pk[..], "pk re-encoded differently");
            }
            if rest.len() != p.pk_len() {
                assert!(McElieceEncapsKey::from_bytes(p, rest).is_err(), "wrong size accepted");
            }
        }
        1 | 2 => {
            // Decapsulation of arbitrary ciphertexts.
            let k = &keys()[usize::from(sel % 4 == 2)];
            let p = k.params();
            let a = k.decapsulate(rest);
            // mceliece6960119: mt = 1547, the top 5 bits of the last byte
            // are padding.
            let bad_pad = p == McElieceParams::McEliece6960119
                && rest.last().is_some_and(|&b| b >> 3 != 0);
            assert_eq!(a.is_ok(), rest.len() == p.ct_len() && !bad_pad, "length / padding decision");
            if let Ok(a) = a {
                let b = k.decapsulate(rest).expect("second decapsulation");
                assert_eq!(a.expose_secret(), b.expose_secret(), "implicit rejection not deterministic");
            }
        }
        _ => {
            // Private key decoding (mceliece348864), then decapsulation.
            let p = McElieceParams::McEliece348864;
            let mut sk = exact(rest, p.sk_len());
            if sel & 0x80 != 0 {
                // Valid column selection, to reach the deeper checks.
                sk[32..40].copy_from_slice(&0xFFFF_FFFFu64.to_le_bytes());
            }
            if let Ok(k) = McElieceDecapsKey::from_bytes(p, &sk) {
                assert_eq!(k.to_bytes().expose_secret(), &sk[..], "sk re-encoded differently");
                let _ = k.decapsulate(&exact(rest, p.ct_len())).expect("decapsulation");
            }
        }
    }
});
