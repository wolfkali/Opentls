//! Batch API (decisions.md §1.38): random differential tests, batch versus
//! one-by-one calls, for every algorithm, with mixed lengths, mixed
//! failures and lane counts that are not multiples of 8 or 16.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use crypto_core::Error;
use crypto_core::aead::{AesGcm, ChaCha20Poly1305};
use crypto_core::batch::{
    OpenItem, SealItem, aes_gcm_open_many, aes_gcm_seal_many, chacha20poly1305_open_many,
    chacha20poly1305_seal_many, hash_many,
};
use crypto_core::cipher::Aes;
use crypto_core::digest::{DigestAlgorithm, Hasher};

/// xorshift64* generator (deterministic tests).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Lengths that exercise every path: empty, partial block, block and group
/// boundaries, a typical record, a full TLS record.
const LENGTHS: &[usize] = &[
    0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 511, 512, 513, 1023, 1024, 1025, 1500, 4096, 16384,
];

/// Item counts: below and above the break-evens, not multiples of 8 / 16.
const COUNTS: &[usize] = &[0, 1, 2, 3, 5, 7, 8, 9, 15, 16, 17, 31, 33, 64, 65];

/// One generated message.
struct Msg {
    key: usize,
    nonce: Vec<u8>,
    aad: Vec<u8>,
    pt: Vec<u8>,
}

fn messages(
    rng: &mut Rng,
    n: usize,
    keys: usize,
    nonce_len: impl Fn(&mut Rng) -> usize,
) -> Vec<Msg> {
    (0..n)
        .map(|_| {
            let len = if rng.below(4) == 0 {
                rng.below(3000)
            } else {
                LENGTHS[rng.below(LENGTHS.len())]
            };
            let nl = nonce_len(rng);
            let al = rng.below(40);
            Msg {
                key: rng.below(keys),
                nonce: rng.bytes(nl),
                aad: rng.bytes(al),
                pt: rng.bytes(len),
            }
        })
        .collect()
}

#[test]
fn chacha20poly1305_batch_matches_single() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for &n in COUNTS {
        for round in 0..3 {
            let nkeys = 1 + round * 4;
            let keys: Vec<ChaCha20Poly1305> = (0..nkeys)
                .map(|_| ChaCha20Poly1305::new(&rng.bytes(32).try_into().unwrap()))
                .collect();
            // Some items with a wrong nonce length (refused alone).
            let msgs = messages(
                &mut rng,
                n,
                nkeys,
                |r| if r.below(20) == 0 { 8 } else { 12 },
            );
            let mut bufs: Vec<Vec<u8>> = msgs.iter().map(|m| m.pt.clone()).collect();
            let mut items: Vec<SealItem<'_, ChaCha20Poly1305>> = msgs
                .iter()
                .zip(bufs.iter_mut())
                .map(|(m, b)| SealItem {
                    key: &keys[m.key],
                    nonce: &m.nonce,
                    aad: &m.aad,
                    buf: b,
                })
                .collect();
            let tags = chacha20poly1305_seal_many(&mut items);
            drop(items);
            assert_eq!(tags.len(), n);
            for ((m, b), t) in msgs.iter().zip(&bufs).zip(&tags) {
                let mut single = m.pt.clone();
                let expect = match <[u8; 12]>::try_from(m.nonce.as_slice()) {
                    Ok(nonce) => keys[m.key].seal_in_place(&nonce, &m.aad, &mut single),
                    Err(_) => Err(Error::InvalidLength),
                };
                assert_eq!(*t, expect, "n={n} len={}", m.pt.len());
                assert_eq!(*b, single, "n={n} len={}", m.pt.len());
            }

            // Open with mixed failures: tampered tag, ciphertext or AAD.
            let mut tags_in: Vec<Vec<u8>> = tags
                .iter()
                .map(|t| t.map(|x| x.to_vec()).unwrap_or_else(|_| vec![0; 16]))
                .collect();
            let mut aads: Vec<Vec<u8>> = msgs.iter().map(|m| m.aad.clone()).collect();
            for i in 0..n {
                match rng.below(6) {
                    0 => tags_in[i][rng.below(16)] ^= 1 << rng.below(8),
                    1 if !bufs[i].is_empty() => {
                        let j = rng.below(bufs[i].len());
                        bufs[i][j] ^= 0x80;
                    }
                    2 => aads[i].push(0),
                    3 if rng.below(4) == 0 => tags_in[i].truncate(15),
                    _ => {}
                }
            }
            let before = bufs.clone();
            let mut items: Vec<OpenItem<'_, ChaCha20Poly1305>> = msgs
                .iter()
                .zip(bufs.iter_mut())
                .zip(aads.iter().zip(&tags_in))
                .map(|((m, b), (a, t))| OpenItem {
                    key: &keys[m.key],
                    nonce: &m.nonce,
                    aad: a,
                    buf: b,
                    tag: t,
                })
                .collect();
            let verdicts = chacha20poly1305_open_many(&mut items);
            drop(items);
            for i in 0..n {
                let m = &msgs[i];
                let mut single = before[i].clone();
                let expect = match (
                    <[u8; 12]>::try_from(m.nonce.as_slice()),
                    <[u8; 16]>::try_from(tags_in[i].as_slice()),
                ) {
                    (Ok(nonce), Ok(tag)) => {
                        keys[m.key].open_in_place(&nonce, &aads[i], &mut single, &tag)
                    }
                    _ => Err(Error::InvalidLength),
                };
                assert_eq!(verdicts[i], expect, "n={n} i={i}");
                assert_eq!(bufs[i], single);
                if expect.is_ok() {
                    assert_eq!(bufs[i], m.pt);
                } else {
                    assert_eq!(bufs[i], before[i], "failed item must stay encrypted");
                }
            }
        }
    }
}

#[test]
fn aes_gcm_batch_matches_single() {
    let mut rng = Rng(0xfeed_face_cafe_beef);
    for &n in COUNTS {
        for (round, klen) in [16usize, 32, 16, 32].into_iter().enumerate() {
            let nkeys = 1 + round * 3;
            let keys: Vec<AesGcm> = (0..nkeys)
                .map(|_| AesGcm::new(Aes::new(&rng.bytes(klen)).unwrap()))
                .collect();
            let msgs = messages(&mut rng, n, nkeys, |r| match r.below(20) {
                0 => 0,
                1 => 16,
                2 => 1,
                _ => 12,
            });
            let mut bufs: Vec<Vec<u8>> = msgs.iter().map(|m| m.pt.clone()).collect();
            let mut items: Vec<SealItem<'_, AesGcm>> = msgs
                .iter()
                .zip(bufs.iter_mut())
                .map(|(m, b)| SealItem {
                    key: &keys[m.key],
                    nonce: &m.nonce,
                    aad: &m.aad,
                    buf: b,
                })
                .collect();
            let tags = aes_gcm_seal_many(&mut items);
            drop(items);
            for ((m, b), t) in msgs.iter().zip(&bufs).zip(&tags) {
                let mut single = m.pt.clone();
                let expect = keys[m.key].seal_in_place(&m.nonce, &m.aad, &mut single);
                assert_eq!(*t, expect);
                assert_eq!(*b, single);
            }
            let mut tags_in: Vec<Vec<u8>> = tags
                .iter()
                .map(|t| {
                    let full = t.map(|x| x.to_vec()).unwrap_or_else(|_| vec![0; 16]);
                    full[..12 + rng.below(5)].to_vec()
                })
                .collect();
            for i in 0..n {
                match rng.below(5) {
                    0 => {
                        let j = rng.below(tags_in[i].len());
                        tags_in[i][j] ^= 4;
                    }
                    1 if !bufs[i].is_empty() => {
                        let j = rng.below(bufs[i].len());
                        bufs[i][j] ^= 1;
                    }
                    2 if rng.below(3) == 0 => tags_in[i].truncate(11),
                    _ => {}
                }
            }
            let before = bufs.clone();
            let mut items: Vec<OpenItem<'_, AesGcm>> = msgs
                .iter()
                .zip(bufs.iter_mut())
                .zip(&tags_in)
                .map(|((m, b), t)| OpenItem {
                    key: &keys[m.key],
                    nonce: &m.nonce,
                    aad: &m.aad,
                    buf: b,
                    tag: t,
                })
                .collect();
            let verdicts = aes_gcm_open_many(&mut items);
            drop(items);
            for i in 0..n {
                let m = &msgs[i];
                let mut single = before[i].clone();
                let expect = keys[m.key].open_in_place(&m.nonce, &m.aad, &mut single, &tags_in[i]);
                assert_eq!(verdicts[i], expect, "n={n} i={i}");
                assert_eq!(bufs[i], single);
                if expect.is_ok() {
                    assert_eq!(bufs[i], m.pt);
                } else {
                    assert_eq!(bufs[i], before[i]);
                }
            }
        }
    }
}

fn single_hash(alg: DigestAlgorithm, m: &[u8], out_len: usize) -> Vec<u8> {
    let mut h = Hasher::new(alg);
    h.update(m);
    let mut out = vec![0u8; out_len];
    if alg.is_xof() {
        h.finalize_xof_into(&mut out).unwrap();
    } else {
        h.finalize_into(&mut out).unwrap();
    }
    out
}

#[test]
fn hash_many_matches_single() {
    let mut rng = Rng(0x5eed_0000_1111_2222);
    for &alg in DigestAlgorithm::ALL {
        let b = alg.block_len();
        // Padding boundaries of this algorithm, plus the usual lengths.
        let mut lens: Vec<usize> = LENGTHS.to_vec();
        for d in [
            b - 17,
            b - 16,
            b - 9,
            b - 8,
            b - 1,
            b,
            b + 1,
            2 * b - 1,
            2 * b,
        ] {
            lens.push(d);
        }
        for &n in COUNTS {
            let msgs: Vec<Vec<u8>> = (0..n)
                .map(|_| {
                    let l = if rng.below(3) == 0 {
                        rng.below(2000)
                    } else {
                        lens[rng.below(lens.len())]
                    };
                    rng.bytes(l)
                })
                .collect();
            let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
            let out_lens: Vec<usize> = if alg.is_xof() {
                vec![1, 32, b, b + 1, 500]
            } else {
                vec![alg.output_len()]
            };
            for ol in out_lens {
                let mut out = vec![0u8; n * ol];
                hash_many(alg, &refs, ol, &mut out).unwrap();
                for (i, m) in msgs.iter().enumerate() {
                    assert_eq!(
                        out[i * ol..(i + 1) * ol],
                        single_hash(alg, m, ol)[..],
                        "{alg:?} n={n} i={i} len={} out={ol}",
                        m.len()
                    );
                }
            }
        }
    }
}

#[test]
fn hash_many_equal_lengths() {
    // Equal lengths keep every lane busy until the end (the common case).
    let mut rng = Rng(77);
    for &alg in DigestAlgorithm::ALL {
        for len in [0usize, 32, 64, 1024, 16384] {
            for n in [8usize, 16, 64] {
                let msgs: Vec<Vec<u8>> = (0..n).map(|_| rng.bytes(len)).collect();
                let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
                let ol = if alg.is_xof() { 64 } else { alg.output_len() };
                let mut out = vec![0u8; n * ol];
                hash_many(alg, &refs, ol, &mut out).unwrap();
                for (i, m) in msgs.iter().enumerate() {
                    assert_eq!(out[i * ol..(i + 1) * ol], single_hash(alg, m, ol)[..]);
                }
            }
        }
    }
}

#[test]
fn hash_many_rejects_bad_lengths() {
    let msgs: [&[u8]; 2] = [b"a", b"b"];
    let mut out = [0u8; 64];
    assert_eq!(
        hash_many(DigestAlgorithm::Sha256, &msgs, 32, &mut out[..63]),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        hash_many(DigestAlgorithm::Sha256, &msgs, 31, &mut out[..62]),
        Err(Error::InvalidLength)
    );
    assert_eq!(
        hash_many(DigestAlgorithm::Sha256, &msgs, 32, &mut out[..64]),
        Ok(())
    );
    assert_eq!(
        hash_many(DigestAlgorithm::Shake128, &msgs, 0, &mut []),
        Ok(())
    );
}
