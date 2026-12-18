//! AES-KW / AES-KWP (RFC 3394 / 5649) and inverse variants: unwrapping
//! arbitrary inputs without panicking; every successful unwrap re-wraps
//! identically (the construction is deterministic); wrapping then
//! unwrapping returns the key.
#![no_main]

use crypto_core::cipher::{Aes, keywrap};
use libfuzzer_sys::fuzz_target;

type Wrap = fn(&Aes, &[u8], &mut [u8]) -> Result<usize, crypto_core::Error>;

const MODES: [(Wrap, Wrap); 4] = [
    (keywrap::aes_key_wrap, keywrap::aes_key_unwrap),
    (keywrap::aes_key_wrap_pad, keywrap::aes_key_unwrap_pad),
    (keywrap::aes_key_wrap_inv, keywrap::aes_key_unwrap_inv),
    (keywrap::aes_key_wrap_pad_inv, keywrap::aes_key_unwrap_pad_inv),
];

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let klen = [16, 24, 32][usize::from(sel >> 4) % 3];
    if rest.len() < klen {
        return;
    }
    let (key, body) = rest.split_at(klen);
    let Ok(aes) = Aes::new(key) else { return };
    let (wrap, unwrap) = MODES[usize::from(sel & 3)];
    let mut out = vec![0u8; body.len() + 16];
    if let Ok(n) = unwrap(&aes, body, &mut out) {
        let mut again = vec![0u8; n + 16];
        let m = wrap(&aes, &out[..n], &mut again).expect("re-wrap failed");
        assert_eq!(&again[..m], body, "inconsistent unwrap");
    }
    let mut w = vec![0u8; body.len() + 16];
    if let Ok(m) = wrap(&aes, body, &mut w) {
        let mut back = vec![0u8; m];
        let n = unwrap(&aes, &w[..m], &mut back).expect("authentic wrapping refused");
        assert_eq!(&back[..n], body, "round trip mismatch");
    }
});
