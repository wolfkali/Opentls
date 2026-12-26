//! Batch signature verification (`docs/specs/decisions.md` §1.38):
//! Ed25519 and ML-DSA batches give, item by item, exactly the verdicts of
//! single verification. Random batches (one key, several keys, mixed
//! parameter sets), all valid, one invalid item at every kind of position,
//! many invalid items, malleated and truncated signatures, wrong keys and
//! messages. RFC 8032 vectors through the batch path; Wycheproof vectors in
//! `tests/wycheproof.rs` (`ed25519_batch`, `mldsa_44_verify_batch`);
//! torsion components, small-order points and non-canonical encodings in
//! the unit tests of `curve25519::batch`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

use crypto_core::curve25519::{
    Ed25519PrivateKey, Ed25519PublicKey, Ed25519Variant, ed25519_verify_batch,
    ed25519_verify_batch_with,
};
use crypto_core::pqc::{MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey, mldsa_verify_batch};

/// Deterministic xorshift generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Kinds of corruption applied to an item.
#[derive(Clone, Copy, Debug)]
enum Corrupt {
    /// A bit of the message flipped.
    Message,
    /// A bit of the signature flipped.
    Signature,
    /// The signature of another message.
    Swap,
    /// Another key.
    Key,
}

fn ed_keys(n: usize) -> Vec<Ed25519PrivateKey> {
    (0..n)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            Ed25519PrivateKey::from_seed(&seed)
        })
        .collect()
}

/// A random Ed25519 batch of `n` items over `nkeys` keys, with
/// `bad` corrupted items; checks every verdict against single verification
/// and against the corruption, for both batch methods.
fn ed_case(rng: &mut Rng, n: usize, nkeys: usize, bad: &[usize]) {
    let keys = ed_keys(nkeys);
    let pks: Vec<Ed25519PublicKey> = keys.iter().map(Ed25519PrivateKey::public_key).collect();
    let mut msgs: Vec<Vec<u8>> = (0..n)
        .map(|_| (0..rng.below(300)).map(|_| rng.next() as u8).collect())
        .collect();
    let owner: Vec<usize> = (0..n).map(|_| rng.below(nkeys)).collect();
    let mut sigs: Vec<[u8; 64]> = msgs
        .iter()
        .zip(&owner)
        .map(|(m, &o)| keys[o].sign(m, Ed25519Variant::Pure).unwrap())
        .collect();
    let mut key_idx = owner.clone();
    for &b in bad {
        match [
            Corrupt::Message,
            Corrupt::Signature,
            Corrupt::Swap,
            Corrupt::Key,
        ][rng.below(4)]
        {
            Corrupt::Message => {
                if msgs[b].is_empty() {
                    msgs[b].push(1);
                } else {
                    let i = rng.below(msgs[b].len());
                    msgs[b][i] ^= 1 << rng.below(8);
                }
            }
            Corrupt::Signature => {
                let i = rng.below(64);
                sigs[b][i] ^= 1 << rng.below(8);
            }
            Corrupt::Swap => {
                sigs[b] = keys[owner[b]]
                    .sign(b"another message", Ed25519Variant::Pure)
                    .unwrap();
            }
            Corrupt::Key => {
                key_idx[b] = (owner[b] + 1) % nkeys;
                if nkeys == 1 {
                    sigs[b][0] ^= 0x40;
                }
            }
        }
    }
    let items: Vec<_> = (0..n)
        .map(|i| (&pks[key_idx[i]], msgs[i].as_slice(), &sigs[i]))
        .collect();
    let single: Vec<bool> = items
        .iter()
        .map(|(k, m, s)| k.verify(m, s, Ed25519Variant::Pure).is_ok())
        .collect();
    for (i, &ok) in single.iter().enumerate() {
        assert_eq!(ok, !bad.contains(&i), "item {i}");
    }
    assert_eq!(ed25519_verify_batch(&items).unwrap(), single);
    for comb in [false, true] {
        assert_eq!(
            ed25519_verify_batch_with(&items, comb).unwrap(),
            single,
            "combination {comb}"
        );
    }
}

#[test]
fn ed25519_random_batches() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    // Empty and tiny batches.
    assert!(ed25519_verify_batch(&[]).unwrap().is_empty());
    ed_case(&mut rng, 1, 1, &[]);
    ed_case(&mut rng, 1, 1, &[0]);
    ed_case(&mut rng, 3, 2, &[1]);
    for &(n, nkeys) in &[(8, 1), (8, 8), (33, 1), (64, 3), (64, 64), (130, 2)] {
        // All valid.
        ed_case(&mut rng, n, nkeys, &[]);
        // One invalid item: first, last, middle, random.
        for pos in [0, n - 1, n / 2, rng.below(n)] {
            ed_case(&mut rng, n, nkeys, &[pos]);
        }
        // Many invalid items (a quarter, then all).
        let many: Vec<usize> = (0..n).filter(|_| rng.below(4) == 0).collect();
        ed_case(&mut rng, n, nkeys, &many);
        let all: Vec<usize> = (0..n).collect();
        ed_case(&mut rng, n, nkeys, &all);
    }
}

/// Large batch (Pippenger's method in the batch equation): one key, one
/// invalid item.
#[test]
fn ed25519_large_batch() {
    let mut rng = Rng(42);
    ed_case(&mut rng, 600, 1, &[]);
    ed_case(&mut rng, 600, 2, &[599]);
}

/// RFC 8032 §7.1 vectors (tests 1, 2, 3) through the batch path.
#[test]
fn ed25519_rfc8032_through_batch() {
    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    let vectors = [
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];
    let rows: Vec<(Ed25519PublicKey, Vec<u8>, [u8; 64])> = vectors
        .iter()
        .map(|(pk, m, s)| {
            (
                Ed25519PublicKey::from_bytes(&h(pk).try_into().unwrap()),
                h(m),
                h(s).try_into().unwrap(),
            )
        })
        .collect();
    // Each vector four times (batch equation), plus a corrupted copy.
    let mut items: Vec<_> = (0..4)
        .flat_map(|_| rows.iter().map(|(k, m, s)| (k, m.as_slice(), s)))
        .collect();
    let mut bad = rows[2].2;
    bad[63] ^= 0x10;
    items.push((&rows[2].0, rows[2].1.as_slice(), &bad));
    for comb in [false, true] {
        let v = ed25519_verify_batch_with(&items, comb).unwrap();
        assert!(v[..12].iter().all(|&ok| ok));
        assert!(!v[12]);
    }
}

/// A random ML-DSA batch: `n` items over `nkeys` keys of the parameter sets
/// `params` (cycled), `bad` corrupted items; every verdict equals single
/// verification. Keys are also given as distinct objects with equal bytes
/// (the batch shares their expansion).
fn mldsa_case(rng: &mut Rng, params: &[MlDsaParams], n: usize, nkeys: usize, bad: &[usize]) {
    let keys: Vec<MlDsaPrivateKey> = (0..nkeys)
        .map(|i| MlDsaPrivateKey::from_seed(params[i % params.len()], &[i as u8 + 3; 32]))
        .collect();
    let owner: Vec<usize> = (0..n).map(|_| rng.below(nkeys)).collect();
    // A fresh public-key object per item: same bytes, separate caches.
    let pks: Vec<MlDsaPublicKey> = owner
        .iter()
        .map(|&o| {
            let pk = keys[o].public_key();
            MlDsaPublicKey::from_bytes(pk.params(), pk.as_bytes()).unwrap()
        })
        .collect();
    let mut msgs: Vec<Vec<u8>> = (0..n)
        .map(|_| {
            let l = [0, 5, 64, 135, 136, 137, 700][rng.below(7)];
            (0..l).map(|_| rng.next() as u8).collect()
        })
        .collect();
    let mut sigs: Vec<Vec<u8>> = msgs
        .iter()
        .zip(&owner)
        .map(|(m, &o)| keys[o].sign(m, &[], rng.below(2) == 0).unwrap())
        .collect();
    let mut pk_of: Vec<usize> = (0..n).collect();
    for &b in bad {
        match rng.below(5) {
            0 => msgs[b].push(0),
            1 => {
                let i = rng.below(sigs[b].len());
                sigs[b][i] ^= 1 << rng.below(8);
            }
            2 => {
                sigs[b].pop();
            }
            3 => sigs[b] = keys[owner[b]].sign(b"other", &[], true).unwrap(),
            _ => {
                // Another item's key (of another owner if possible).
                let j = (0..n).find(|&j| owner[j] != owner[b]);
                match j {
                    Some(j) => pk_of[b] = j,
                    None => sigs[b][0] ^= 1,
                }
            }
        }
    }
    let items: Vec<_> = (0..n)
        .map(|i| (&pks[pk_of[i]], msgs[i].as_slice(), sigs[i].as_slice()))
        .collect();
    let single: Vec<bool> = items
        .iter()
        .map(|(k, m, s)| k.verify(m, &[], s).is_ok())
        .collect();
    for (i, &ok) in single.iter().enumerate() {
        assert_eq!(ok, !bad.contains(&i), "item {i}");
    }
    assert_eq!(mldsa_verify_batch(&items).unwrap(), single);
}

#[test]
fn mldsa_random_batches() {
    let mut rng = Rng(0xfeed_beef_1234_5678);
    assert!(mldsa_verify_batch(&[]).unwrap().is_empty());
    let all = [
        MlDsaParams::MlDsa44,
        MlDsaParams::MlDsa65,
        MlDsaParams::MlDsa87,
    ];
    for p in all {
        mldsa_case(&mut rng, &[p], 1, 1, &[]);
        mldsa_case(&mut rng, &[p], 9, 1, &[]);
        mldsa_case(&mut rng, &[p], 9, 1, &[0]);
        mldsa_case(&mut rng, &[p], 17, 3, &[16, 3]);
    }
    // Mixed parameter sets and keys.
    for _ in 0..3 {
        let n = 8 + rng.below(20);
        let bad: Vec<usize> = (0..n).filter(|_| rng.below(3) == 0).collect();
        mldsa_case(&mut rng, &all, n, 5, &bad);
    }
    let every: Vec<usize> = (0..12).collect();
    mldsa_case(&mut rng, &all, 12, 4, &every);
}

/// The batch accepts a signature verified with a non-empty context only
/// as single verification with an empty context does: refused.
#[test]
fn mldsa_batch_uses_the_empty_context() {
    let k = MlDsaPrivateKey::from_seed(MlDsaParams::MlDsa65, &[9; 32]);
    let with_ctx = k.sign(b"m", b"ctx", true).unwrap();
    let without = k.sign(b"m", &[], true).unwrap();
    let items = [
        (k.public_key(), &b"m"[..], with_ctx.as_slice()),
        (k.public_key(), &b"m"[..], without.as_slice()),
    ];
    assert_eq!(mldsa_verify_batch(&items).unwrap(), [false, true]);
}
