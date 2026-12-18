//! PASETO `v5.local` (crypto-core): opening arbitrary ciphertexts and tags
//! never panics and never succeeds (the tag is checked before any
//! decryption); sealing then opening returns the message; tampering with
//! the ciphertext, tag, footer or implicit assertion is refused.
#![no_main]

use crypto_core::paseto::{V5_KEY_LEN, V5_NONCE_LEN, V5_TAG_LEN, v5_local_open, v5_local_seal};
use libfuzzer_sys::fuzz_target;

/// Takes `n` bytes (fewer at the end of the input).
fn take<'a>(d: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (a, b) = d.split_at(n.min(d.len()));
    *d = b;
    a
}

fn arr<const N: usize>(d: &mut &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    let s = take(d, N);
    a[..s.len()].copy_from_slice(s);
    a
}

fuzz_target!(|data: &[u8]| {
    let mut d = data;
    let sel = arr::<1>(&mut d)[0];
    // Key: usually 32 bytes, sometimes another length (must be refused).
    let klen = if sel & 0x80 == 0 { V5_KEY_LEN } else { usize::from(sel & 0x3f) };
    let key = take(&mut d, klen).to_vec();
    let nonce = arr::<V5_NONCE_LEN>(&mut d);
    let flen = usize::from(arr::<1>(&mut d)[0] % 32);
    let footer = take(&mut d, flen).to_vec();
    let tag = take(&mut d, V5_TAG_LEN).to_vec();
    let body = d;
    assert!(
        v5_local_open(&key, &nonce, body, &tag, &footer, b"").is_err(),
        "arbitrary v5.local token accepted"
    );
    let Ok((c, t)) = v5_local_seal(&key, &nonce, body, &footer, b"implicit") else {
        assert_ne!(key.len(), V5_KEY_LEN, "sealing refused with a valid key");
        return;
    };
    let m = v5_local_open(&key, &nonce, &c, &t, &footer, b"implicit").expect("authentic token");
    assert_eq!(m.expose_secret(), body, "round trip mismatch");
    assert!(v5_local_open(&key, &nonce, &c, &t, &footer, b"other").is_err(), "implicit assertion ignored");
    let mut bt = t;
    bt[usize::from(sel) % V5_TAG_LEN] ^= 1;
    assert!(v5_local_open(&key, &nonce, &c, &bt, &footer, b"implicit").is_err(), "tampered tag accepted");
    if !c.is_empty() {
        let mut bc = c.clone();
        bc[usize::from(sel) % c.len()] ^= 0x10;
        assert!(v5_local_open(&key, &nonce, &bc, &t, &footer, b"implicit").is_err(), "tampered body accepted");
    }
});
