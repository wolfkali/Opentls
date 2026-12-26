//! Keccak-f\[1600\] permutation (FIPS 202 §3), fully unrolled with constant
//! indices. Basis of SHA-3, SHAKE, ML-KEM, ML-DSA and SLH-DSA.
//!
//! Implementation choice (§1.7): XKCP opt64 "row-wise" form (θ, ρ, π fused
//! into each row computation, then χ), two rounds per iteration between two
//! alternating states; the second state is wiped on `Drop`. Rejected: the
//! in-place form following the π cycle (memory moves every round, slower:
//! `examples/speed_all`); *lane complementing* (XKCP `lcu6`, ≈ 10 % fewer
//! NOTs), marginal gain.
//!
//! Tests: `tests/digest_kat.rs` (`sha3_vectors`), `tests/digest_oracles.rs`
//! (`every_digest_matches_openssl`).

/// Round constants ι.
pub(crate) const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// One output row: θ (adding `d`), ρ (rotation) and π (lane selection) on
/// five lanes of input state `s`, then χ, written to `a`.
macro_rules! row {
    ($s:ident, $a:ident, $o:literal, $( ($i:literal, $d:ident, $r:literal) ),+ $(,)?) => {
        let [b0, b1, b2, b3, b4] = [$( ($s[$i] ^ $d).rotate_left($r) ),+];
        $a[$o] = b0 ^ (!b1 & b2);
        $a[$o + 1] = b1 ^ (!b2 & b3);
        $a[$o + 2] = b2 ^ (!b3 & b4);
        $a[$o + 3] = b3 ^ (!b4 & b0);
        $a[$o + 4] = b4 ^ (!b0 & b1);
    };
}

/// Applies Keccak-f\[1600\] (24 rounds) to state `a` (lane (x, y) at index
/// `x + 5y`), via the implementation chosen at run time
/// (`arch::keccak_f1600`). XKCP opt64 "row-wise" form: each output row is
/// computed directly from the lanes π sends to it (θ and ρ applied on the
/// way), then χ; two rounds per iteration between two alternating states,
/// with no ρ/π memory moves.
pub(crate) fn f1600(a: &mut [u64; 25]) {
    crate::arch::keccak_f1600(a);
}

/// Body of [`f1600`] (portable), inlined into each compiled variant
/// (portable, or BMI1/BMI2 in `arch`): same source, only the instructions
/// the compiler picks differ.
#[inline(always)]
pub(crate) fn f1600_body(a: &mut [u64; 25]) {
    // Second state (may hold a secret, e.g. SHAKE of a seed): wiped on `Drop`.
    let mut e = crate::secret::Wiped::new([0u64; 25]);
    for rcs in RC.as_chunks::<2>().0 {
        round(a, &mut e.0, rcs[0]);
        round(&e.0, a, rcs[1]);
    }
}

/// One full round from `s` to `a` (two alternating states: no copy).
#[inline(always)]
fn round(s: &[u64; 25], a: &mut [u64; 25], rc: u64) {
    let c0 = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20];
    let c1 = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21];
    let c2 = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
    let c3 = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23];
    let c4 = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];
    let d0 = c4 ^ c1.rotate_left(1);
    let d1 = c0 ^ c2.rotate_left(1);
    let d2 = c1 ^ c3.rotate_left(1);
    let d3 = c2 ^ c4.rotate_left(1);
    let d4 = c3 ^ c0.rotate_left(1);
    row!(
        s,
        a,
        0,
        (0, d0, 0),
        (6, d1, 44),
        (12, d2, 43),
        (18, d3, 21),
        (24, d4, 14)
    );
    row!(
        s,
        a,
        5,
        (3, d3, 28),
        (9, d4, 20),
        (10, d0, 3),
        (16, d1, 45),
        (22, d2, 61)
    );
    row!(
        s,
        a,
        10,
        (1, d1, 1),
        (7, d2, 6),
        (13, d3, 25),
        (19, d4, 8),
        (20, d0, 18)
    );
    row!(
        s,
        a,
        15,
        (4, d4, 27),
        (5, d0, 36),
        (11, d1, 10),
        (17, d2, 15),
        (23, d3, 56)
    );
    row!(
        s,
        a,
        20,
        (2, d2, 62),
        (8, d3, 55),
        (14, d4, 39),
        (15, d0, 41),
        (21, d1, 2)
    );
    a[0] ^= rc;
}
