//! Known vectors and properties of the hash functions.
//!
//! Values from the standards (FIPS 180-4, FIPS 202), cross-checked with
//! `openssl dgst` 4.0.3. Retired functions (SM3, SHA-224 and truncated
//! SHA-2, SHA3-224, Keccak, cSHAKE, BLAKE2; `docs/specs/decisions.md`
//! §1.12) are refused by name.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{hex, test_bytes};
use crypto_core::digest::{
    Digest, DigestAlgorithm, Hasher, Sha3_256, Sha3_512, Sha256, Sha384, Sha512, Shake128,
    Shake256, hash,
};

const ABC: &[u8] = b"abc";
const MSG448: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const MSG896: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

fn million_a() -> Vec<u8> {
    vec![b'a'; 1_000_000]
}

#[test]
fn sha2_vectors() {
    assert_eq!(
        hex(&Sha256::digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&Sha256::digest(MSG448)),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        hex(&Sha256::digest(&million_a())),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    assert_eq!(
        hex(&Sha384::digest(MSG896)),
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
    );
    assert_eq!(
        hex(&Sha512::digest(&million_a())),
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
    );
}

#[test]
fn sha3_vectors() {
    assert_eq!(
        hex(&Sha3_256::digest(ABC)),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_eq!(
        hex(&Sha3_512::digest(ABC)),
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    );
    let mut out = [0u8; 64];
    Shake256::digest_xof(ABC, &mut out);
    assert_eq!(
        hex(&out),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
    );
}

/// SHA-1 via the identifier API (§1.11): FIPS 180-4 vectors ("abc",
/// 448-bit message, a million `a`, split into parts).
#[test]
fn sha1_identifier_vectors() {
    use crypto_core::sha1_id::{Sha1Use, sha1_identifier};
    assert_eq!(
        hex(&sha1_identifier(Sha1Use::Fingerprint, &[ABC])),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex(&sha1_identifier(Sha1Use::CapathIndex, &[MSG448])),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    assert_eq!(
        hex(&sha1_identifier(Sha1Use::Ocsp, &[&million_a()])),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );
    let (a, b) = MSG448.split_at(13);
    assert_eq!(
        sha1_identifier(Sha1Use::SubjectKeyId, &[a, b]),
        sha1_identifier(Sha1Use::SubjectKeyId, &[MSG448])
    );
    assert_eq!(
        [
            Sha1Use::CapathIndex,
            Sha1Use::SubjectKeyId,
            Sha1Use::Ocsp,
            Sha1Use::Fingerprint,
            Sha1Use::CAbiDigest
        ]
        .map(Sha1Use::case),
        [1, 2, 3, 4, 5]
    );
}

#[test]
fn sha1_incremental_hasher_matches_one_shot() {
    use crypto_core::sha1_id::{Sha1IdHasher, Sha1Use, sha1_identifier};
    let mut h = Sha1IdHasher::new(Sha1Use::CAbiDigest);
    for chunk in MSG448.chunks(7) {
        h.update(chunk);
    }
    let copy = h.clone();
    assert_eq!(
        h.finalize(),
        sha1_identifier(Sha1Use::CAbiDigest, &[MSG448])
    );
    assert_eq!(
        hex(&copy.finalize()),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    assert_eq!(
        hex(&Sha1IdHasher::new(Sha1Use::CAbiDigest).finalize()),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
}

#[test]
fn xof_reads_are_a_stream() {
    let mut h = Shake128::new();
    h.update(ABC);
    let mut whole = [0u8; 500];
    h.clone().finalize_xof_into(&mut whole);
    let mut reader = h.finalize_xof();
    let mut pieces = Vec::new();
    for n in [1usize, 7, 160, 168, 3, 161] {
        let mut buf = vec![0u8; n];
        reader.read(&mut buf);
        pieces.extend(buf);
    }
    assert_eq!(pieces, whole);
}

/// Any split into two `update` calls gives the same result.
#[test]
fn incremental_matches_one_shot_for_every_split() {
    for &alg in DigestAlgorithm::ALL {
        for len in (0..=300).step_by(if alg.block_len() > 64 { 1 } else { 3 }) {
            let data = test_bytes(len, len as u64);
            let one_shot = finish(Hasher::new(alg), &data, &[]);
            for split in (0..=len).step_by(7).chain([len]) {
                let got = finish(Hasher::new(alg), &data[..split], &data[split..]);
                assert_eq!(got, one_shot, "{} len={len} split={split}", alg.name());
            }
        }
    }
}

fn finish(mut h: Hasher, a: &[u8], b: &[u8]) -> Vec<u8> {
    h.update(a);
    h.update(b);
    let mut out = vec![0u8; 77];
    if h.algorithm().is_xof() {
        h.finalize_xof_into(&mut out).unwrap();
        out
    } else {
        let n = h.finalize_into(&mut out).unwrap();
        out.truncate(n);
        out
    }
}

#[test]
fn byte_by_byte_matches_one_shot() {
    let data = test_bytes(1000, 42);
    for &alg in DigestAlgorithm::ALL {
        let mut h = Hasher::new(alg);
        for b in &data {
            h.update(core::slice::from_ref(b));
        }
        assert_eq!(
            finish(h, &[], &[]),
            finish(Hasher::new(alg), &data, &[]),
            "{}",
            alg.name()
        );
    }
}

#[test]
fn xof_has_no_default_length_like_openssl4() {
    let mut out = [0u8; 64];
    assert!(hash(DigestAlgorithm::Shake128, b"", &mut out).is_err());
    assert!(
        Hasher::new(DigestAlgorithm::Sha256)
            .finalize_xof_into(&mut out)
            .is_err()
    );
}

#[test]
fn finalize_into_rejects_short_buffer() {
    let mut out = [0u8; 31];
    let err = hash(DigestAlgorithm::Sha256, b"", &mut out).unwrap_err();
    assert_eq!(
        err,
        crypto_core::Error::OutputTooSmall {
            needed: 32,
            got: 31
        }
    );
}

#[test]
fn names_follow_openssl() {
    for (name, alg) in [
        ("sha256", DigestAlgorithm::Sha256),
        ("SHA2-256", DigestAlgorithm::Sha256),
        ("2.16.840.1.101.3.4.2.2", DigestAlgorithm::Sha384),
        ("shake128", DigestAlgorithm::Shake128),
    ] {
        assert_eq!(DigestAlgorithm::from_name(name).unwrap(), alg, "{name}");
    }
    // Prohibited (§1.9) or retired (§1.12) functions: explicit refusal, not
    // "unknown algorithm".
    for name in [
        "md2",
        "MD4",
        "md5",
        "ssl3-md5",
        "md5-sha1",
        "sha0",
        "ripemd128",
        "rmd160",
        "RIPEMD-160",
        // Retired (§1.12).
        "SM3",
        "sha224",
        "SHA2-512/224",
        "sha-512/256",
        "sha256-192",
        "SHA3-224",
        "keccak-256",
        "blake2b512",
        "BLAKE2s256",
        // SHA-1: identifiers only, via `crypto_core::sha1_id` (§1.11).
        "sha1",
        "SHA-1",
        "1.3.14.3.2.26",
    ] {
        assert!(
            matches!(
                DigestAlgorithm::from_name(name),
                Err(crypto_core::Error::Prohibited { .. })
            ),
            "{name}"
        );
    }
    assert_eq!(
        DigestAlgorithm::from_name("no-such-hash"),
        Err(crypto_core::Error::UnknownAlgorithm)
    );
    assert_eq!(DigestAlgorithm::Sha384.name(), "SHA2-384");
}

#[test]
fn debug_does_not_leak_state() {
    let mut h = Sha256::new();
    h.update(b"secret");
    assert_eq!(format!("{h:?}"), "Sha256 { .. }");
}

#[test]
fn trait_output_len_is_consistent() {
    fn check<D: Digest>() {
        assert_eq!(D::digest(b"x").as_ref().len(), D::ALGORITHM.output_len());
    }
    check::<Sha384>();
    check::<Sha3_256>();
}
