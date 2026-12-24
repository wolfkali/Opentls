//! Official Falcon round-3 KAT (`falcon-round3.zip`, directory `KAT/`):
//! keys and signatures reproduced byte for byte.
//!
//! The NIST generator (`PQCgenKAT_sign.c`) seeds `randombytes` (AES-256
//! CTR_DRBG without derivation function, SP 800-90A) with the 48-byte
//! `seed`, then calls `crypto_sign_keypair` (48 bytes → key generation
//! seed) and `crypto_sign` (40 bytes → salt, 48 bytes → sampler seed). The
//! signed message `sm` is `len(esig) (2 bytes BE) ‖ salt ‖ msg ‖ esig` with
//! `esig = 0x20 + logn ‖ compress(s₂)` (specification §3.11.6).
//!
//! Vendored subset: the first three vectors of each file
//! (`tests/data/fndsa/falcon{512,1024}-KAT-subset.rsp`). Full files
//! (100 vectors each): `falcon512-KAT.rsp` SHA-256
//! `dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd`,
//! `falcon1024-KAT.rsp` SHA-256
//! `036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d`
//! (archive `https://falcon-sign.info/falcon-round3.zip`, SHA-256
//! `d625407dbda9e5835f610aaeba1147e029988a6610e0107dfd292033138e1d47`);
//! `kat_full_files` replays them when `FNDSA_KAT_DIR` names their
//! directory.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::rand::CtrDrbg;

/// One `.rsp` entry.
struct Kat {
    count: usize,
    seed: Vec<u8>,
    msg: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    sm: Vec<u8>,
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
            msg: vec![],
            pk: vec![],
            sk: vec![],
            sm: vec![],
        };
        for line in block.lines() {
            let Some((name, val)) = line.split_once(" = ") else {
                continue;
            };
            match name {
                "count" => k.count = val.parse().unwrap(),
                "seed" => k.seed = unhex(val),
                "msg" => k.msg = unhex(val),
                "pk" => k.pk = unhex(val),
                "sk" => k.sk = unhex(val),
                "sm" => k.sm = unhex(val),
                _ => {}
            }
        }
        if k.count != usize::MAX {
            out.push(k);
        }
    }
    out
}

/// Replays one vector: key pair and signed message.
fn check(params: FnDsaParams, k: &Kat) {
    let mut drbg = CtrDrbg::new(32, false, &k.seed, &[], &[]).unwrap();
    let mut seed = [0u8; 48];
    drbg.generate(&mut seed, &[]).unwrap();
    let key = FnDsaPrivateKey::from_seed(params, &seed);
    assert_eq!(
        key.public_key().as_bytes(),
        &k.pk[..],
        "pk, count {}",
        k.count
    );
    assert_eq!(
        key.to_bytes().expose_secret(),
        &k.sk[..],
        "sk, count {}",
        k.count
    );

    let mut nonce = [0u8; NONCE_LEN];
    drbg.generate(&mut nonce, &[]).unwrap();
    let mut sseed = [0u8; 48];
    drbg.generate(&mut sseed, &[]).unwrap();
    let s2 = key.sign_s2(&k.msg, &nonce, &sseed);
    let mut esig = vec![0u8; params.sig_len()];
    esig[0] = 0x20 + params.logn() as u8;
    let len = codec::comp_encode(&mut esig[1..], &s2).unwrap() + 1;
    esig.truncate(len);
    let mut sm = Vec::new();
    sm.extend_from_slice(&(len as u16).to_be_bytes());
    sm.extend_from_slice(&nonce);
    sm.extend_from_slice(&k.msg);
    sm.extend_from_slice(&esig);
    assert_eq!(sm, k.sm, "sm, count {}", k.count);

    // Imports and the padded format.
    let imported = FnDsaPrivateKey::from_bytes(params, &k.sk).unwrap();
    assert_eq!(imported.public_key(), key.public_key());
    assert_eq!(imported.basis.gg, key.basis.gg);
    let pk = FnDsaPublicKey::from_bytes(params, &k.pk).unwrap();
    // The NIST format is unpadded: a rare `s₂` exceeds the padded size
    // (`sign` then draws a new salt).
    if let Some(sig) = encode_sig(params, &nonce, &s2) {
        pk.verify(&k.msg, &sig).unwrap();
    } else {
        assert!(
            len - 1 > params.sig_len() - 1 - NONCE_LEN,
            "count {}",
            k.count
        );
    }
}

#[test]
fn kat_falcon512_subset() {
    let kats = parse(include_str!(
        "../../../tests/data/fndsa/falcon512-KAT-subset.rsp"
    ));
    assert_eq!(kats.len(), 3);
    for k in &kats {
        check(FnDsaParams::FnDsa512, k);
    }
}

#[test]
fn kat_falcon1024_subset() {
    let kats = parse(include_str!(
        "../../../tests/data/fndsa/falcon1024-KAT-subset.rsp"
    ));
    assert_eq!(kats.len(), 3);
    for k in &kats {
        check(FnDsaParams::FnDsa1024, k);
    }
}

/// All 2 × 100 vectors of the official files (`FNDSA_KAT_DIR`).
#[test]
#[ignore = "needs FNDSA_KAT_DIR (full round-3 KAT files)"]
fn kat_full_files() {
    let dir = std::env::var("FNDSA_KAT_DIR").expect("FNDSA_KAT_DIR");
    for (p, name) in [
        (FnDsaParams::FnDsa512, "falcon512-KAT.rsp"),
        (FnDsaParams::FnDsa1024, "falcon1024-KAT.rsp"),
    ] {
        let text = std::fs::read_to_string(format!("{dir}/{name}")).unwrap();
        let kats = parse(&text);
        assert_eq!(kats.len(), 100);
        for k in &kats {
            check(p, k);
        }
    }
}

#[test]
fn sizes() {
    assert_eq!(FnDsaParams::FnDsa512.pk_len(), 897);
    assert_eq!(FnDsaParams::FnDsa512.sk_len(), 1281);
    assert_eq!(FnDsaParams::FnDsa1024.pk_len(), 1793);
    assert_eq!(FnDsaParams::FnDsa1024.sk_len(), 2305);
}

/// Public key encoding round trip.
#[test]
fn codec_round_trip() {
    let orig: Vec<u16> = (0..512u32).map(|i| ((i * 7919 + 3) % Q) as u16).collect();
    let mut enc = vec![0u8; 896];
    codec::modq_encode(&mut enc, &orig).unwrap();
    let mut dec = vec![0u16; 512];
    codec::modq_decode(&mut dec, &enc).unwrap();
    assert_eq!(dec, orig);
}
