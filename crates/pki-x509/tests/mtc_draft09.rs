//! Merkle Tree Certificates (experimental, decisions.md §1.35): the test
//! vectors of `draft-ietf-plants-merkle-tree-certs-09` Appendix C.
//!
//! - C.1: "accumulated" vectors (rolling SHA-256 over every subtree hash,
//!   inclusion proof, consistency proof and covering pair for trees of up to
//!   130 entries `d[i] = i`), plus the robustness checks the draft asks for
//!   (truncated, extended and bit-flipped proofs and hashes refused).
//! - C.2.1, C.2.4: large subtree validity and covering subtrees (up to
//!   2^64 - 1), copied from the draft text.
//! - C.2.2, C.2.3: large inclusion and consistency proofs from the files the
//!   draft references (`tests/data/mtc/SOURCE`).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use crypto_core::digest::Sha256;
use pki_x509::experimental::mtc::tree::{
    Hash, MerkleTree, covering_subtrees, evaluate_inclusion_proof, is_valid_subtree,
    verify_consistency_proof,
};

/// Lower-case hex.
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Hex decoding.
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Tree `D_n` with `d[i] = i` (one byte), `n = 131`.
fn tree() -> MerkleTree {
    let mut t = MerkleTree::new();
    for i in 0..131u8 {
        t.push(&[i]).unwrap();
    }
    t
}

/// C.1.1 Subtree hashes.
#[test]
fn c11_subtree_hashes() {
    let t = tree();
    let mut h = Sha256::new();
    for end in 0..=130u64 {
        for start in 0..=end {
            if is_valid_subtree(start, end) {
                let st = t.hash(start, end).unwrap();
                h.update(format!("[{start}, {end}) {}\n", hex(&st)).as_bytes());
            }
        }
    }
    assert_eq!(
        hex(&h.finalize()),
        "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"
    );
}

/// C.1.2 Subtree inclusion proofs, then evaluation of each one, truncated
/// and extended variants refused.
#[test]
fn c12_inclusion_proofs() {
    let t = tree();
    let mut h = Sha256::new();
    let extra = [0x5Au8; 32];
    for end in 0..=130u64 {
        for start in 0..=end {
            if !is_valid_subtree(start, end) {
                continue;
            }
            let subtree_hash = t.hash(start, end).unwrap();
            for index in start..end {
                let proof = t.inclusion_proof(index, start, end).unwrap();
                let mut line = format!("{index} [{start}, {end})");
                for p in proof.chunks(32) {
                    line.push(' ');
                    line.push_str(&hex(p));
                }
                h.update(format!("{line}\n").as_bytes());

                let leaf = t.hash(index, index + 1).unwrap();
                let got = evaluate_inclusion_proof(index, &leaf, start, end, &proof).unwrap();
                assert_eq!(got, subtree_hash);
                if !proof.is_empty() {
                    let n = proof.len();
                    for cut in [&proof[..n - 1], &proof[..n - 32]] {
                        assert!(evaluate_inclusion_proof(index, &leaf, start, end, cut).is_err());
                    }
                }
                let mut one_byte = proof.clone();
                one_byte.push(0);
                let mut one_hash = proof.clone();
                one_hash.extend_from_slice(&extra);
                for long in [&one_byte, &one_hash] {
                    assert!(evaluate_inclusion_proof(index, &leaf, start, end, long).is_err());
                }
            }
        }
    }
    assert_eq!(
        hex(&h.finalize()),
        "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"
    );
}

/// Flips the low bit of the first byte.
fn flip(h: &Hash) -> Hash {
    let mut x = *h;
    x[0] ^= 1;
    x
}

/// C.1.3 Subtree consistency proofs, then verification of each one and the
/// five negative checks of the draft.
#[test]
fn c13_consistency_proofs() {
    let t = tree();
    let mut h = Sha256::new();
    let extra = [0xA5u8; 32];
    for n in 0..=130u64 {
        let root = t.hash(0, n).unwrap();
        for end in 0..=n {
            for start in 0..=end {
                if !is_valid_subtree(start, end) {
                    continue;
                }
                let proof = t.consistency_proof(start, end, n).unwrap();
                let mut line = format!("[{start}, {end}) {n}");
                for p in proof.chunks(32) {
                    line.push(' ');
                    line.push_str(&hex(p));
                }
                h.update(format!("{line}\n").as_bytes());

                let node = t.hash(start, end).unwrap();
                verify_consistency_proof(n, start, end, &proof, &node, &root).unwrap();
                if !proof.is_empty() {
                    let l = proof.len();
                    for cut in [&proof[..l - 1], &proof[..l - 32]] {
                        assert!(
                            verify_consistency_proof(n, start, end, cut, &node, &root).is_err()
                        );
                    }
                }
                let mut one_byte = proof.clone();
                one_byte.push(0);
                let mut one_hash = proof.clone();
                one_hash.extend_from_slice(&extra);
                for long in [&one_byte, &one_hash] {
                    assert!(verify_consistency_proof(n, start, end, long, &node, &root).is_err());
                }
                assert!(
                    verify_consistency_proof(n, start, end, &proof, &flip(&node), &root).is_err()
                );
                if start != end {
                    assert!(
                        verify_consistency_proof(n, start, end, &proof, &node, &flip(&root))
                            .is_err()
                    );
                }
            }
        }
    }
    assert_eq!(
        hex(&h.finalize()),
        "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74"
    );
}

/// C.1.4 Efficient covering subtrees.
#[test]
fn c14_covering_subtrees() {
    let mut h = Sha256::new();
    for end in 0..=130u64 {
        for start in 0..=end {
            let [(a, b), (c, d)] = covering_subtrees(start, end).unwrap();
            assert!(is_valid_subtree(a, b) && is_valid_subtree(c, d));
            assert!(a <= start && b == c && d == end);
            h.update(format!("[{a}, {b}) [{c}, {d})\n").as_bytes());
        }
    }
    assert_eq!(
        hex(&h.finalize()),
        "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"
    );
    assert!(covering_subtrees(2, 1).is_err());
}

/// C.2.1 Subtree validity.
#[test]
fn c21_large_validity() {
    let valid = [
        (0, (1u64 << 47) + 1),
        (0, (1 << 48) - 1),
        (0, (1 << 62) + 1),
        (0, (1 << 63) - 1),
        (0, (1 << 63) + 1),
        (0, u64::MAX),
    ];
    let invalid = [
        (1u64 << 46, (1u64 << 47) + 1),
        (1 << 46, (1 << 48) - 1),
        (1 << 61, (1 << 62) + 1),
        (1 << 61, (1 << 63) - 1),
        (1 << 62, (1 << 63) + 1),
        (1 << 62, u64::MAX),
    ];
    for (s, e) in valid {
        assert!(is_valid_subtree(s, e), "[{s:#x}, {e:#x})");
    }
    for (s, e) in invalid {
        assert!(!is_valid_subtree(s, e), "[{s:#x}, {e:#x})");
    }
}

/// `(range, left, right)` case of C.2.4.
type CoverCase = ((u64, u64), (u64, u64), (u64, u64));

/// C.2.4 Efficient covering subtrees on large ranges.
#[test]
fn c24_large_covering() {
    let cases: [CoverCase; 14] = [
        (
            (0x0, 0x8000_0000_0000),
            (0x0, 0x4000_0000_0000),
            (0x4000_0000_0000, 0x8000_0000_0000),
        ),
        (
            (0x5000_0000_0000, 0xd000_0000_0000),
            (0x4000_0000_0000, 0x8000_0000_0000),
            (0x8000_0000_0000, 0xd000_0000_0000),
        ),
        (
            (0x7fff_ffff_ffff, 0x8000_0000_0001),
            (0x7fff_ffff_ffff, 0x8000_0000_0000),
            (0x8000_0000_0000, 0x8000_0000_0001),
        ),
        (
            (0xffff_ffff_fffe, 0xffff_ffff_ffff),
            (0xffff_ffff_fffe, 0xffff_ffff_ffff),
            (0xffff_ffff_ffff, 0xffff_ffff_ffff),
        ),
        (
            (0xffff_ffff_ffff, 0xffff_ffff_ffff),
            (0xffff_ffff_ffff, 0xffff_ffff_ffff),
            (0xffff_ffff_ffff, 0xffff_ffff_ffff),
        ),
        (
            (0x0, 0x4000_0000_0000_0000),
            (0x0, 0x2000_0000_0000_0000),
            (0x2000_0000_0000_0000, 0x4000_0000_0000_0000),
        ),
        (
            (0x2800_0000_0000_0000, 0x6800_0000_0000_0000),
            (0x2000_0000_0000_0000, 0x4000_0000_0000_0000),
            (0x4000_0000_0000_0000, 0x6800_0000_0000_0000),
        ),
        (
            (0x3fff_ffff_ffff_ffff, 0x4000_0000_0000_0001),
            (0x3fff_ffff_ffff_ffff, 0x4000_0000_0000_0000),
            (0x4000_0000_0000_0000, 0x4000_0000_0000_0001),
        ),
        (
            (0x7fff_ffff_ffff_fffe, 0x7fff_ffff_ffff_ffff),
            (0x7fff_ffff_ffff_fffe, 0x7fff_ffff_ffff_ffff),
            (0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff),
        ),
        (
            (0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff),
            (0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff),
            (0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff),
        ),
        (
            (0x0, 0x8000_0000_0000_0000),
            (0x0, 0x4000_0000_0000_0000),
            (0x4000_0000_0000_0000, 0x8000_0000_0000_0000),
        ),
        (
            (0x5000_0000_0000_0000, 0xd000_0000_0000_0000),
            (0x4000_0000_0000_0000, 0x8000_0000_0000_0000),
            (0x8000_0000_0000_0000, 0xd000_0000_0000_0000),
        ),
        (
            (0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0001),
            (0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000),
            (0x8000_0000_0000_0000, 0x8000_0000_0000_0001),
        ),
        (
            (0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff),
            (0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff),
            (0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff),
        ),
    ];
    for ((s, e), left, right) in cases {
        assert_eq!(
            covering_subtrees(s, e).unwrap(),
            [left, right],
            "[{s:#x}, {e:#x})"
        );
    }
    let m = u64::MAX;
    assert_eq!(covering_subtrees(m, m).unwrap(), [(m, m), (m, m)]);
}

/// Text of `tests/data/mtc/<name>`.
fn data(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/mtc")
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

/// `0x…` number.
fn num(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// `[0xA, 0xB)` → (A, B).
fn range(s: &str) -> (u64, u64) {
    let inner = s.trim_start_matches('[').trim_end_matches(')');
    let (a, b) = inner.split_once(", ").unwrap();
    (num(a), num(b))
}

/// Hash after "with hash ".
fn hash_of(line: &str) -> Hash {
    unhex(line.rsplit(' ').next().unwrap()).try_into().unwrap()
}

/// Indented proof lines following line `i`, concatenated.
fn proof_after(lines: &[&str], mut i: usize) -> (Vec<u8>, usize) {
    let mut proof = Vec::new();
    while i < lines.len() && lines[i].starts_with("  ") {
        proof.extend(unhex(lines[i].trim()));
        i += 1;
    }
    (proof, i)
}

/// C.2.2 Large subtree inclusion proofs (trees of 2^48 - 1, 2^63 - 1 and
/// 2^64 - 1 entries).
#[test]
fn c22_large_inclusion_proofs() {
    let text = data("large_inclusion_proofs.txt");
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    let mut count = 0;
    while i < lines.len() {
        let Some(rest) = lines[i].strip_prefix("Entry index ") else {
            i += 1;
            continue;
        };
        let index = num(rest.split(' ').next().unwrap());
        let entry_hash = hash_of(lines[i]);
        let sub_line = lines[i + 1].strip_prefix("Subtree ").unwrap();
        let (start, end) = range(&sub_line[..sub_line.find(" with").unwrap()]);
        let subtree_hash = hash_of(lines[i + 1]);
        assert_eq!(lines[i + 2], "Inclusion Proof:");
        let (proof, next) = proof_after(&lines, i + 3);
        let got = evaluate_inclusion_proof(index, &entry_hash, start, end, &proof).unwrap();
        assert_eq!(got, subtree_hash, "index {index:#x} [{start:#x}, {end:#x})");
        assert!(
            evaluate_inclusion_proof(index, &flip(&entry_hash), start, end, &proof)
                .is_ok_and(|h| h != subtree_hash)
        );
        count += 1;
        i = next;
    }
    assert_eq!(count, 24);
}

/// C.2.3 Large subtree consistency proofs.
#[test]
fn c23_large_consistency_proofs() {
    let text = data("large_consistency_proofs.txt");
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    let mut count = 0;
    while i < lines.len() {
        let Some(rest) = lines[i].strip_prefix("Subtree ") else {
            i += 1;
            continue;
        };
        let (start, end) = range(&rest[..rest.find(" with").unwrap()]);
        let node = hash_of(lines[i]);
        let tree_line = lines[i + 1].strip_prefix("Tree size ").unwrap();
        let n = num(tree_line.split(' ').next().unwrap());
        let root = hash_of(lines[i + 1]);
        assert_eq!(lines[i + 2], "Consistency Proof:");
        let (proof, next) = proof_after(&lines, i + 3);
        verify_consistency_proof(n, start, end, &proof, &node, &root)
            .unwrap_or_else(|e| panic!("[{start:#x}, {end:#x}) {n:#x}: {e:?}"));
        assert!(verify_consistency_proof(n, start, end, &proof, &flip(&node), &root).is_err());
        count += 1;
        i = next;
    }
    assert_eq!(count, 21);
}
