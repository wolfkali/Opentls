//! Official Classic McEliece KAT (round-4 package): keys, ciphertexts and
//! session keys reproduced byte for byte.
//!
//! The NIST generator (`nist/kat_kem.c`) seeds `randombytes` (AES-256
//! CTR_DRBG without derivation function, SP 800-90A) with the 48-byte
//! `seed`, then `crypto_kem_keypair` draws the 32-byte `δ` and
//! `crypto_kem_enc` draws the `FixedWeight` samples (`2·τ` bytes per
//! attempt).
//!
//! Source: `mceliece-kat-20221023.tar.gz`
//! (`https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz`,
//! SHA-256 `e63963668d05b78c37bf33994579a12e5792ca086d8d7f2a65df1abc3739dbc3`),
//! `KAT/kem/<set>/kat_kem.rsp`, 10 vectors per set; the files are also
//! reproduced byte for byte by the reference implementation's generator.
//! SHA-256 of the files:
//!
//! | set | `kat_kem.rsp` SHA-256 |
//! |---|---|
//! | mceliece348864 | `76351ed2e95a616ca76230bac579cead21012d89181c7398381d0bbe904ab92c` |
//! | mceliece348864f | `d0d5ea348a181740862dcc8476ff7d00ce44d1c6e36b2145289d97f580f2cd7d` |
//! | mceliece460896 | `fd785edfe1b721fb24fe159cb9f30cc17daec3d188d59a4bf47a83388880192e` |
//! | mceliece460896f | `552da50baff2666db7b64486c88da4e2b65b25c3d5424be682ca08ffce15a356` |
//! | mceliece6688128 | `3f926328959729c61a11b11ab6326246a42d9b3e76943bba2625342ea33723e2` |
//! | mceliece6688128f | `7b64c9882a00bc984e0ca9d3748d0b1bd9215d1bcf921643ee88d28d539303d8` |
//! | mceliece6960119 | `e4d608fa9795c1a1704709ab9df3940ae1dbf0f708cc0dbdf76c8f3173088e46` |
//! | mceliece6960119f | `d6d3e929ff505108fd545d14df5f5bac234cd6d882f0eed3fd628f122e3093c6` |
//! | mceliece8192128 | `beb28fc0d1555a0028afeb6ebc72b8337f424a826be3d49b47759b8bda50db90` |
//! | mceliece8192128f | `3fdb40d47705829c16de4fb5a81f7c095eb4dadc306cfc2c89eff2f483c42402` |
//!
//! Vendored subset (`tests/data/mceliece/kat_kem-count0.txt`, 7 KB):
//! vector `count = 0` of each file, with the public and private keys
//! replaced by their SHA-256 (keys of 6 KB to 1.3 MB); the produced keys
//! are hashed and compared. Full files: `kat_full_files`
//! (`MCELIECE_KAT_DIR`).

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::digest::{DigestAlgorithm, hash};
use crate::rand::CtrDrbg;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sha256(data: &[u8]) -> Vec<u8> {
    let mut d = [0u8; 32];
    hash(DigestAlgorithm::Sha256, data, &mut d).unwrap();
    d.to_vec()
}

fn params_by_name(name: &str) -> McElieceParams {
    *McElieceParams::ALL
        .iter()
        .find(|p| p.name() == name)
        .unwrap_or_else(|| panic!("unknown set {name}"))
}

/// One KAT vector; `pk` / `sk` are either the keys or their SHA-256.
struct Kat {
    count: usize,
    seed: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

/// Parses `name = value` blocks separated by blank lines (`.rsp` files and
/// the vendored subset). Returns `(set name, vector)` pairs; `default`
/// names the set when the block has no `name` line.
fn parse(text: &str, default: &str) -> Vec<(String, Kat)> {
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let mut name = default.to_string();
        let mut k = Kat {
            count: usize::MAX,
            seed: vec![],
            pk: vec![],
            sk: vec![],
            ct: vec![],
            ss: vec![],
        };
        for line in block.lines() {
            let Some((key, val)) = line.split_once(" = ") else {
                continue;
            };
            match key {
                "name" => name = val.to_string(),
                "count" => k.count = val.parse().unwrap(),
                "seed" => k.seed = unhex(val),
                "pk" | "pk_sha256" => k.pk = unhex(val),
                "sk" | "sk_sha256" => k.sk = unhex(val),
                "ct" => k.ct = unhex(val),
                "ss" => k.ss = unhex(val),
                _ => {}
            }
        }
        if k.count != usize::MAX {
            out.push((name, k));
        }
    }
    out
}

/// Replays one vector (keys compared directly or by SHA-256).
fn check(p: McElieceParams, k: &Kat, deep: bool) {
    let mut drbg = CtrDrbg::new(32, false, &k.seed, &[], &[]).unwrap();
    let mut delta = [0u8; 32];
    drbg.generate(&mut delta, &[]).unwrap();
    let key = McElieceDecapsKey::from_seed(p, &delta).unwrap();
    let pk = key.encaps_key().unwrap();
    let sk = key.to_bytes();
    let cmp = |got: &[u8], want: &[u8], what: &str| {
        if want.len() == 32 && got.len() != 32 {
            assert_eq!(
                sha256(got),
                want,
                "{what} sha256, {} count {}",
                p.name(),
                k.count
            );
        } else {
            assert!(got == want, "{what}, {} count {}", p.name(), k.count);
        }
    };
    cmp(pk.as_bytes(), &k.pk, "pk");
    cmp(sk.expose_secret(), &k.sk, "sk");

    let (ct, ss) = pk
        .encaps_with(&mut |b: &mut [u8]| drbg.generate(b, &[]))
        .unwrap();
    assert_eq!(ct, k.ct, "ct, {} count {}", p.name(), k.count);
    assert_eq!(
        ss.expose_secret()[..],
        k.ss[..],
        "ss, {} count {}",
        p.name(),
        k.count
    );
    assert_eq!(
        key.decapsulate(&ct).unwrap().expose_secret()[..],
        k.ss[..],
        "decaps, {} count {}",
        p.name(),
        k.count
    );

    if deep {
        // Import of the private key: decapsulation and the recomputed
        // public key (systematic form in the stored ordering).
        let imported = McElieceDecapsKey::from_bytes(p, sk.expose_secret()).unwrap();
        assert_eq!(
            imported.decapsulate(&ct).unwrap().expose_secret()[..],
            k.ss[..]
        );
        assert_eq!(imported.encaps_key().unwrap(), pk);
        // Re-generation from the stored δ gives the same key.
        let mut d2 = [0u8; 32];
        d2.copy_from_slice(&sk.expose_secret()[..32]);
        let again = McElieceDecapsKey::from_seed(p, &d2).unwrap();
        assert_eq!(again.to_bytes().expose_secret(), sk.expose_secret());
        // Implicit rejection: SHAKE256(0 ‖ s ‖ C) for a corrupted C.
        let mut bad = ct.clone();
        bad[0] ^= 1;
        let rej = key.decapsulate(&bad).unwrap();
        let (_, _, s_off) = p.sk_offsets();
        let want = session_key(0, &sk.expose_secret()[s_off..], &bad);
        assert_eq!(rej.expose_secret(), want.expose_secret());
    }
}

/// Vectors of the vendored subset for the sets in `sets`.
fn subset(sets: &[McElieceParams], deep: bool) {
    let kats = parse(
        include_str!("../../../tests/data/mceliece/kat_kem-count0.txt"),
        "",
    );
    assert_eq!(kats.len(), 10);
    for (name, k) in &kats {
        let p = params_by_name(name);
        if sets.contains(&p) {
            check(p, k, deep);
        }
    }
}

#[test]
fn kat_348864() {
    subset(
        &[
            McElieceParams::McEliece348864,
            McElieceParams::McEliece348864f,
        ],
        true,
    );
}

#[test]
fn kat_460896() {
    subset(
        &[
            McElieceParams::McEliece460896,
            McElieceParams::McEliece460896f,
        ],
        false,
    );
}

#[test]
fn kat_6960119() {
    subset(
        &[
            McElieceParams::McEliece6960119,
            McElieceParams::McEliece6960119f,
        ],
        true,
    );
}

#[test]
fn kat_6688128() {
    subset(
        &[
            McElieceParams::McEliece6688128,
            McElieceParams::McEliece6688128f,
        ],
        false,
    );
}

/// The only family with `n = q` (`τ = t` in `FixedWeight`).
#[test]
fn kat_8192128() {
    subset(
        &[
            McElieceParams::McEliece8192128,
            McElieceParams::McEliece8192128f,
        ],
        true,
    );
}

/// All 10 × 10 vectors of the official files:
/// `$MCELIECE_KAT_DIR/<set>/kat_kem.rsp` (the `KAT/kem` directory of
/// `mceliece-kat-20221023.tar.gz`).
#[test]
#[ignore = "needs MCELIECE_KAT_DIR (official kat_kem.rsp files)"]
fn kat_full_files() {
    let dir = std::env::var("MCELIECE_KAT_DIR").expect("MCELIECE_KAT_DIR");
    for p in McElieceParams::ALL {
        let path = format!("{dir}/{}/kat_kem.rsp", p.name());
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let kats = parse(&text, p.name());
        assert!(!kats.is_empty(), "{path}");
        for (_, k) in &kats {
            check(p, k, false);
        }
    }
}

#[test]
fn sizes() {
    use McElieceParams as P;
    let want = [
        (P::McEliece348864, 261_120, 6492, 96),
        (P::McEliece460896, 524_160, 13_608, 156),
        (P::McEliece6688128, 1_044_992, 13_932, 208),
        (P::McEliece6960119, 1_047_319, 13_948, 194),
        (P::McEliece8192128, 1_357_824, 14_120, 208),
    ];
    for (p, pk, sk, ct) in want {
        assert_eq!(
            (p.pk_len(), p.sk_len(), p.ct_len()),
            (pk, sk, ct),
            "{}",
            p.name()
        );
    }
    for p in P::ALL {
        assert_eq!(p.name().ends_with('f'), p.semi_systematic());
    }
}
