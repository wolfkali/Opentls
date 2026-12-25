//! Official HQC v5.1 KAT (reference implementation v5.1.1,
//! `kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp`): keys, ciphertexts and shared
//! secrets reproduced byte for byte, plus checks of the code and vector
//! layers against straightforward models.
//!
//! The NIST generator (`tests/kats/test_kat.c`) seeds `randombytes` (AES-256
//! CTR_DRBG without derivation function, SP 800-90A) with the 48-byte
//! `seed`, then calls `hqc_kem_keygen` (32 bytes → `seed_KEM`) and
//! `hqc_kem_encaps` (`k/8` bytes → `m`, then 16 bytes → salt).
//!
//! Vendored subset: the first three vectors of each file
//! (`tests/data/hqc/hqc-{1,3,5}-KAT-subset.rsp`). Full files (100 vectors
//! each), from `https://gitlab.com/pqc-hqc/hqc` commit
//! `0b97cb0c70eed06fe1763eeb9b9ef301574b9e8f` (release v5.1.1):
//! `hqc-1/PQCkemKAT_32.rsp` SHA-256
//! `c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e`,
//! `hqc-3/PQCkemKAT_32.rsp` SHA-256
//! `7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff`,
//! `hqc-5/PQCkemKAT_32.rsp` SHA-256
//! `e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb`
//! (identical to the AVX2 build's files); `kat_full_files` replays them
//! when `HQC_KAT_DIR` names the `kats/ref` directory.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::rand::CtrDrbg;

const ALL: [HqcParams; 3] = [HqcParams::Hqc1, HqcParams::Hqc3, HqcParams::Hqc5];

/// One `.rsp` entry.
struct Kat {
    count: usize,
    seed: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn parse(text: &str) -> Vec<Kat> {
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let mut k = Kat {
            count: usize::MAX,
            seed: vec![],
            pk: vec![],
            sk: vec![],
            ct: vec![],
            ss: vec![],
        };
        for line in block.lines() {
            let Some((name, val)) = line.split_once(" = ") else {
                continue;
            };
            match name {
                "count" => k.count = val.parse().unwrap(),
                "seed" => k.seed = unhex(val),
                "pk" => k.pk = unhex(val),
                "sk" => k.sk = unhex(val),
                "ct" => k.ct = unhex(val),
                "ss" => k.ss = unhex(val),
                _ => {}
            }
        }
        if k.count != usize::MAX {
            out.push(k);
        }
    }
    out
}

/// Replays one vector: key pair, encapsulation, decapsulation, and the
/// implicit-rejection path on a corrupted ciphertext.
fn check(p: HqcParams, k: &Kat) {
    let mut drbg = CtrDrbg::new(32, false, &k.seed, &[], &[]).unwrap();
    let mut seed = [0u8; 32];
    drbg.generate(&mut seed, &[]).unwrap();
    let dk = HqcDecapsKey::from_seed(p, &seed);
    assert_eq!(dk.ek.as_bytes(), &k.pk[..], "pk, count {}", k.count);
    assert_eq!(
        dk.to_bytes().expose_secret(),
        &k.sk[..],
        "sk, count {}",
        k.count
    );

    let mut m = vec![0u8; p.k()];
    drbg.generate(&mut m, &[]).unwrap();
    let mut salt = [0u8; HQC_SALT_LEN];
    drbg.generate(&mut salt, &[]).unwrap();
    let ek = HqcEncapsKey::from_bytes(p, &k.pk).unwrap();
    let (ct, ss) = ek.encaps_internal(&m, &salt);
    assert_eq!(ct, k.ct, "ct, count {}", k.count);
    assert_eq!(ss.expose_secret(), &k.ss[..], "ss, count {}", k.count);
    let back = dk.decaps_internal(&k.ct).unwrap();
    assert_eq!(back.expose_secret(), &k.ss[..], "decaps, count {}", k.count);

    // Implicit rejection: K̄ = J(H(ek) ‖ σ ‖ c).
    let mut bad = k.ct.clone();
    bad[7] ^= 0x10;
    let rej = dk.decaps_internal(&bad).unwrap();
    let mut j = Sha3_256::new();
    j.update(&hash_h(&k.pk));
    j.update(&dk.sigma.expose_secret()[..p.k()]);
    j.update(&bad);
    j.update(&[DOM_J]);
    assert_eq!(rej.expose_secret(), &j.finalize(), "K̄, count {}", k.count);
}

fn run_subset(p: HqcParams, text: &str) {
    let kats = parse(text);
    assert_eq!(kats.len(), 3);
    for k in &kats {
        check(p, k);
    }
}

#[test]
fn kat_hqc1_subset() {
    run_subset(
        HqcParams::Hqc1,
        include_str!("../../../tests/data/hqc/hqc-1-KAT-subset.rsp"),
    );
}

#[test]
fn kat_hqc3_subset() {
    run_subset(
        HqcParams::Hqc3,
        include_str!("../../../tests/data/hqc/hqc-3-KAT-subset.rsp"),
    );
}

#[test]
fn kat_hqc5_subset() {
    run_subset(
        HqcParams::Hqc5,
        include_str!("../../../tests/data/hqc/hqc-5-KAT-subset.rsp"),
    );
}

/// All 3 × 100 vectors of the official files (`HQC_KAT_DIR` = `kats/ref`).
#[test]
#[ignore = "needs HQC_KAT_DIR (full v5.1.1 KAT files)"]
fn kat_full_files() {
    let dir = std::env::var("HQC_KAT_DIR").expect("HQC_KAT_DIR");
    for (p, name) in [
        (HqcParams::Hqc1, "hqc-1"),
        (HqcParams::Hqc3, "hqc-3"),
        (HqcParams::Hqc5, "hqc-5"),
    ] {
        let text = std::fs::read_to_string(format!("{dir}/{name}/PQCkemKAT_32.rsp")).unwrap();
        let kats = parse(&text);
        assert_eq!(kats.len(), 100);
        for k in &kats {
            check(p, k);
        }
    }
}

#[test]
fn sizes_match_table_9() {
    let want = [(2241, 4433), (4514, 8978), (7237, 14421)];
    for (p, (ek, ct)) in ALL.into_iter().zip(want) {
        assert_eq!(p.ek_len(), ek);
        assert_eq!(p.ct_len(), ct);
        assert_eq!(p.dk_len(), 32);
        assert_eq!(p.n1n2() % 128, 0);
    }
    // Table 4.
    assert_eq!(HqcParams::Hqc1.rejection_threshold(), 16_767_881);
    assert_eq!(HqcParams::Hqc3.rejection_threshold(), 16_742_417);
    assert_eq!(HqcParams::Hqc5.rejection_threshold(), 16_772_367);
    assert_eq!(HqcParams::Hqc1.barrett_mu(), 243_079);
    assert_eq!(HqcParams::Hqc3.barrett_mu(), 119_800);
    assert_eq!(HqcParams::Hqc5.barrett_mu(), 74_517);
}

/// Generator polynomials equal the reference's `RS_POLY_COEFS`.
#[test]
fn rs_generators_match_reference() {
    let g1 = [
        74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87, 113,
        104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1,
    ];
    let g3 = [
        56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112, 11, 231, 1,
        144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1,
    ];
    let g5 = [
        35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82,
        164, 117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5,
        142, 213, 238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1,
    ];
    assert_eq!(code::rs_generator(HqcParams::Hqc1), &g1);
    assert_eq!(code::rs_generator(HqcParams::Hqc3), &g3);
    assert_eq!(code::rs_generator(HqcParams::Hqc5), &g5);
}

/// `GF(2^8)`: table values of the reference (`gf_exp`), inverses,
/// and the RS evaluation points of the reference's `eval_alpha_pow`.
#[test]
fn gf_arithmetic() {
    assert_eq!(&gf::EXP[..8], &[1, 3, 5, 15, 17, 51, 85, 255]);
    assert_eq!(gf::EXP[254], 246);
    for a in 1..=255u8 {
        assert_eq!(gf::mul(a, gf::inv(a)), 1, "{a}");
    }
    assert_eq!(gf::inv(0), 0);
    // eval_alpha_pow[0][0]: β = α^225 (HQC-1), α^197 (HQC-5).
    assert_eq!(gf::alpha_pow(225), 0x36);
    assert_eq!(gf::alpha_pow(197), 0xF4);
}

/// The concatenated code corrects random errors up to a generous
/// weight and round-trips without errors.
#[test]
fn code_round_trip_with_errors() {
    let mut r = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        r
    };
    for p in ALL {
        for errors in [0usize, 500, 1500] {
            let m: Vec<u8> = (0..p.k()).map(|_| next() as u8).collect();
            let mut v = vec![0u64; p.n1n2() / 64];
            code::encode(p, &m, &mut v);
            for _ in 0..errors {
                let b = (next() % p.n1n2() as u64) as usize;
                v[b / 64] ^= 1 << (b % 64);
            }
            let mut out = vec![0u8; p.k()];
            code::decode(p, &v, &mut out);
            assert_eq!(out, m, "{} with {errors} flips", p.name());
        }
    }
}

/// Reed–Solomon alone corrects exactly up to δ symbol errors.
#[test]
fn rs_corrects_delta_symbols() {
    for p in ALL {
        let n1 = p.n1();
        let mult = p.mult();
        let m: Vec<u8> = (0..p.k()).map(|i| (i * 37 + 11) as u8).collect();
        let mut v = vec![0u64; p.n1n2() / 64];
        code::encode(p, &m, &mut v);
        // Destroy δ whole RM blocks (symbols), spread over parity and message.
        for s in 0..p.delta() {
            let sym = (s * 7) % n1;
            for w in &mut v[sym * 2 * mult..(sym + 1) * 2 * mult] {
                *w = !*w;
            }
        }
        let mut out = vec![0u8; p.k()];
        code::decode(p, &v, &mut out);
        assert_eq!(out, m, "{}", p.name());
    }
}

/// Sparse product = schoolbook product modulo `X^n − 1`.
#[test]
fn sparse_product_matches_model() {
    let p = HqcParams::Hqc1;
    let n = p.n();
    let wn = p.n_words();
    let mut x = xof(&[b"model"]);
    let mut a = vec![0u64; wn];
    vect::sample_vect(p, &mut x, &mut a);
    let mut supp = vect::support2(p, &mut x, 20);
    // Include the extreme positions 0 and n − 1.
    supp.set_for_test(0, 0);
    supp.set_for_test(1, (n - 1) as u32);
    let mut got = vec![0u64; wn];
    vect::mul_sparse_acc(p, &a, &supp, &mut got);
    let bit = |v: &[u64], i: usize| (v[i / 64] >> (i % 64)) & 1;
    let mut want = vec![0u64; wn];
    for &pos in supp.positions() {
        for i in 0..n {
            if bit(&a, i) == 1 {
                let j = (i + pos as usize) % n;
                want[j / 64] ^= 1 << (j % 64);
            }
        }
    }
    assert_eq!(got, want);
}

/// Supports are distinct and in range; the dense form has the weight.
#[test]
fn supports_are_distinct() {
    for p in ALL {
        let mut x = xof(&[b"supp", p.name().as_bytes()]);
        for s in [
            vect::support1(p, &mut x, p.omega()),
            vect::support2(p, &mut x, p.omega_r()),
        ] {
            let mut v = s.positions().to_vec();
            assert!(v.iter().all(|&q| (q as usize) < p.n()));
            v.sort_unstable();
            v.dedup();
            assert_eq!(v.len(), s.positions().len());
            let mut d = vec![0u64; p.n_words()];
            vect::from_support(&s, &mut d);
            let w: u32 = d.iter().map(|x| x.count_ones()).sum();
            assert_eq!(w as usize, v.len());
        }
    }
}
