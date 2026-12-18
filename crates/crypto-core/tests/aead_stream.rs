//! Streaming AEAD encryption (`Gcm::sealer`, `ChaCha20Poly1305::sealer`):
//! for various splits of associated data and plaintext, ciphertext and tag
//! are bit-for-bit identical to one-shot encryption (`seal_in_place`),
//! itself validated against OpenSSL and `cryptography` (`aes_aead.rs`,
//! `chacha_poly.rs`).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::test_bytes;
use crypto_core::aead::{AesGcm, ChaCha20Poly1305};
use crypto_core::cipher::Aes;

/// Splits: successive chunk sizes (cyclic).
const SPLITS: &[&[usize]] = &[
    &[1],
    &[3, 13],
    &[15, 1, 16],
    &[16],
    &[17, 31],
    &[64, 7],
    &[1000],
];

fn chunks(len: usize, split: &[usize]) -> Vec<(usize, usize)> {
    let (mut out, mut at, mut i) = (Vec::new(), 0, 0);
    while at < len {
        let n = split[i % split.len()].min(len - at);
        out.push((at, at + n));
        at += n;
        i += 1;
    }
    out
}

#[test]
fn gcm_sealer_matches_one_shot() {
    for key_len in [16, 32] {
        let gcm = AesGcm::new(Aes::new(&test_bytes(key_len, 1)).unwrap());
        for iv_len in [1, 12, 16, 60] {
            let iv = test_bytes(iv_len, 2);
            for (aad_len, pt_len) in [
                (0, 0),
                (0, 1),
                (5, 0),
                (13, 47),
                (16, 16),
                (40, 300),
                (1, 1025),
            ] {
                let aad = test_bytes(aad_len, 3);
                let pt = test_bytes(pt_len, 4);
                let mut want = pt.clone();
                let want_tag = gcm.seal_in_place(&iv, &aad, &mut want).unwrap();
                for split in SPLITS {
                    let mut s = gcm.sealer(&iv).unwrap();
                    for (a, b) in chunks(aad_len, split) {
                        s.aad(&aad[a..b]).unwrap();
                    }
                    let mut got = pt.clone();
                    for (a, b) in chunks(pt_len, split) {
                        s.encrypt(&mut got[a..b]).unwrap();
                    }
                    s.encrypt(&mut []).unwrap();
                    assert!(s.aad(b"late").is_err() || pt_len == 0);
                    assert_eq!(
                        got, want,
                        "k{key_len} iv{iv_len} {aad_len}/{pt_len} {split:?}"
                    );
                    assert_eq!(s.finish(), want_tag);
                }
            }
        }
    }
}

#[test]
fn chacha_sealer_matches_one_shot() {
    let key: [u8; 32] = test_bytes(32, 5).try_into().unwrap();
    let nonce: [u8; 12] = test_bytes(12, 6).try_into().unwrap();
    let aead = ChaCha20Poly1305::new(&key);
    for (aad_len, pt_len) in [
        (0, 0),
        (0, 1),
        (5, 0),
        (13, 47),
        (16, 64),
        (40, 300),
        (1, 1025),
    ] {
        let aad = test_bytes(aad_len, 7);
        let pt = test_bytes(pt_len, 8);
        let mut want = pt.clone();
        let want_tag = aead.seal_in_place(&nonce, &aad, &mut want).unwrap();
        for split in SPLITS {
            let mut s = aead.sealer(&nonce).unwrap();
            for (a, b) in chunks(aad_len, split) {
                s.aad(&aad[a..b]).unwrap();
            }
            let mut got = pt.clone();
            for (a, b) in chunks(pt_len, split) {
                s.encrypt(&mut got[a..b]).unwrap();
            }
            assert_eq!(got, want, "{aad_len}/{pt_len} {split:?}");
            assert_eq!(s.finish(), want_tag);
        }
    }
}
