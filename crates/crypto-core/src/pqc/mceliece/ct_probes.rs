//! Constant-time audit (dudect) of Classic McEliece secret paths, on
//! mceliece348864: decapsulation (valid ciphertexts, and valid against
//! invalid ones: the implicit rejection path), encoding of a secret error
//! vector, the control bits of a secret permutation, and complete key
//! generation. Ignored by default: `scripts/ct-audit.sh` (release).
//!
//! Key generation retries are public (a failed attempt is discarded), so
//! the key generation probe only draws seeds whose first attempt succeeds
//! (the `δ` stored in a generated private key): both classes then run
//! exactly one attempt, and any timing difference would come from the
//! secret key material itself.

#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use super::benes::controlbits;
use super::*;
use crate::testkit::{Rng, assert_constant_time};
use std::hint::black_box;

/// Random bytes from the test generator.
fn bytes(r: &mut Rng, n: usize) -> Vec<u8> {
    (0..n).map(|_| r.next() as u8).collect()
}

#[test]
#[ignore = "dudect: scripts/ct-audit.sh"]
fn ct_mceliece_secret_paths() {
    let p = McElieceParams::McEliece348864;
    let key = McElieceDecapsKey::from_seed(p, &[7u8; 32]).unwrap();
    let pk = key.encaps_key().unwrap();
    let mut seeds = Rng(0x6d63_656c);
    let mut fill = |b: &mut [u8]| {
        b.iter_mut().for_each(|x| *x = seeds.next() as u8);
        Ok(())
    };
    let mut junk_rng = Rng(0x6a75_6e6b);
    let pool: Vec<Vec<u8>> = (0..64)
        .map(|_| pk.encaps_with(&mut fill).unwrap().0)
        .collect();

    // Decapsulation, valid ciphertexts: fixed against random (decoding
    // work and session key depend on the error positions).
    assert_constant_time(
        "McEliece-348864 decapsulation (fixed vs random e)",
        1_500,
        1,
        |c, r| {
            if c == 0 {
                0usize
            } else {
                (r.next() % 64) as usize
            }
        },
        |&i| {
            black_box(key.decaps_inner(&pool[i]).unwrap());
        },
    );

    // Decapsulation, valid against random (undecodable) ciphertexts:
    // the implicit rejection must not be visible in the timing.
    let junk: Vec<Vec<u8>> = (0..64).map(|_| bytes(&mut junk_rng, p.ct_len())).collect();
    assert_constant_time(
        "McEliece-348864 decapsulation (valid vs rejected)",
        1_500,
        1,
        |c, r| (c, (r.next() % 64) as usize),
        |&(c, i)| {
            let ct = if c == 0 { &pool[i] } else { &junk[i] };
            black_box(key.decaps_inner(ct).unwrap());
        },
    );

    // Encoding and session key of a secret error vector: fixed vector
    // against random weight-t vectors.
    let es: Vec<Vec<u8>> = (0..64)
        .map(|_| {
            let mut e = vec![0u8; p.n() / 8];
            fixed_weight(p, &mut fill, &mut e).unwrap();
            e
        })
        .collect();
    assert_constant_time(
        "McEliece-348864 encode + session key (e)",
        5_000,
        1,
        |c, r| {
            if c == 0 {
                0usize
            } else {
                (r.next() % 64) as usize
            }
        },
        |&i| {
            let mut c = vec![0u8; p.ct_len()];
            encode(p, pk.as_bytes(), &es[i], &mut c).unwrap();
            black_box(session_key(1, &es[i], &c));
        },
    );

    // Control bits of a secret permutation of {0, …, 4095}: identity-like
    // fixed permutation against random ones.
    let n = 1usize << 12;
    assert_constant_time(
        "McEliece control bits (secret permutation)",
        300,
        1,
        |c, r| {
            let mut pi: Vec<i16> = (0..n as i16).collect();
            if c == 1 {
                for i in (1..n).rev() {
                    pi.swap(i, (r.next() % (i as u64 + 1)) as usize);
                }
            }
            pi
        },
        |pi| {
            let mut cb = vec![0u8; p.cond_bytes()];
            controlbits(&mut cb, pi, 12).unwrap();
            black_box(cb);
        },
    );

    // Complete key generation from first-attempt seeds: fixed against
    // random.
    let deltas: Vec<[u8; 32]> = (0..8u8)
        .map(|i| {
            let k = McElieceDecapsKey::from_seed(p, &[i; 32]).unwrap();
            let mut d = [0u8; 32];
            d.copy_from_slice(&k.to_bytes().expose_secret()[..32]);
            d
        })
        .collect();
    assert_constant_time(
        "McEliece-348864 key generation (one attempt)",
        300,
        1,
        |c, r| {
            if c == 0 {
                0usize
            } else {
                (r.next() % 8) as usize
            }
        },
        |&i| {
            black_box(McElieceDecapsKey::from_seed(p, &deltas[i]).unwrap());
        },
    );
}
