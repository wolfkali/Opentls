//! Differential tests of the active-set hash functions against
//! `openssl dgst`. BLAKE2b is now only an internal Argon2 building block
//! (validated by the RFC 9106 vectors, `tests/kdf_oracles.rs`).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{boundary_lengths, hex, openssl, openssl_available, test_bytes, try_openssl, unhex};
use crypto_core::digest::{DigestAlgorithm, Hasher};

/// `openssl dgst` arguments for an algorithm.
fn dgst_args(alg: DigestAlgorithm, xoflen: &str) -> Vec<String> {
    let mut args = vec!["dgst".to_owned(), "-binary".to_owned()];
    args.push(format!("-{}", alg.name()));
    if alg.is_xof() {
        args.extend(["-xoflen".to_owned(), xoflen.to_owned()]);
    }
    args
}

#[test]
fn every_digest_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for &alg in DigestAlgorithm::ALL {
        let args = dgst_args(alg, "200");
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        if try_openssl(&args, b"").is_none() {
            eprintln!("{} absent from this OpenSSL: skipped", alg.name());
            continue;
        }
        for len in boundary_lengths() {
            let data = test_bytes(len, len as u64 + 11);
            let mut h = Hasher::new(alg);
            h.update(&data);
            let mut ours = vec![0u8; 200];
            if alg.is_xof() {
                h.finalize_xof_into(&mut ours).unwrap();
            } else {
                let n = h.finalize_into(&mut ours).unwrap();
                ours.truncate(n);
            }
            assert_eq!(
                hex(&ours),
                hex(&openssl(&args, &data)),
                "{} len={len}",
                alg.name()
            );
        }
    }
}

#[test]
fn unhex_helper_is_sane() {
    assert_eq!(unhex("0A:ff 10"), vec![0x0a, 0xff, 0x10]);
}
