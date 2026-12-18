//! Primality tests (Miller–Rabin, FIPS 186-5 appendix B.3) and random prime
//! generation.
//!
//! Validation: tests `groups_cover_all_small_primes`, `small_primes_table`,
//! `known_primes_and_composites`, `random_prime_has_requested_shape`;
//! generated keys accepted by `openssl pkey -check` (`tests/rsa_oracles.rs`,
//! `generated_keys_pass_openssl_check`).

use super::{Monty, bit_len_vartime, eq_mask, from_be_bytes, limbs_for_bits, sub_assign};
use crate::Error;
use crate::rand;
use crate::secret::{SecretBuf, SecretLimbs};
use crate::util::SliceExt;

/// Number of small odd primes used for sieving.
const SMALL_COUNT: usize = 1024;

/// The first `SMALL_COUNT` odd primes (3, 5, 7, …), computed at compile time:
/// an out-of-bounds index there would be a compile error, never a runtime
/// panic.
#[allow(clippy::indexing_slicing)]
const SMALL_PRIMES: [u32; SMALL_COUNT] = {
    let mut out = [0u32; SMALL_COUNT];
    let mut count = 0;
    let mut cand = 3u32;
    while count < SMALL_COUNT {
        let mut is_p = true;
        let mut i = 0;
        while i < count {
            let p = out[i];
            if p * p > cand {
                break;
            }
            if cand.is_multiple_of(p) {
                is_p = false;
                break;
            }
            i += 1;
        }
        if is_p {
            out[count] = cand;
            count += 1;
        }
        cand += 2;
    }
    out
};

/// OpenSSL's Miller–Rabin round count: 64 up to 2048 bits, 128 beyond
/// (128-bit security).
#[must_use]
pub(crate) fn mr_rounds(bits: usize) -> usize {
    if bits > 2048 { 128 } else { 64 }
}

/// Group of consecutive small primes whose product fits in 64 bits.
#[derive(Clone, Copy)]
struct Group {
    /// Product of the group's small primes (< 2⁶⁴).
    product: u64,
    /// Index of the group's first small prime in the table.
    start: usize,
    /// Number of small primes in the group.
    count: usize,
}

/// Number of groups (computed at compile time).
#[allow(clippy::indexing_slicing)]
const NGROUPS: usize = {
    let mut groups = 0;
    let mut i = 0;
    while i < SMALL_COUNT {
        let mut prod: u64 = 1;
        while i < SMALL_COUNT {
            let p = SMALL_PRIMES[i] as u64;
            match prod.checked_mul(p) {
                Some(x) => {
                    prod = x;
                    i += 1;
                }
                None => break,
            }
        }
        groups += 1;
    }
    groups
};

/// Groups: one multi-limb reduction per group, then 64-bit remainders
/// (≈ 10× fewer 128-bit divisions than prime by prime).
#[allow(clippy::indexing_slicing)]
const GROUPS: [Group; NGROUPS] = {
    let mut out = [Group {
        product: 1,
        start: 0,
        count: 0,
    }; NGROUPS];
    let mut g = 0;
    let mut i = 0;
    while i < SMALL_COUNT {
        let start = i;
        let mut prod: u64 = 1;
        while i < SMALL_COUNT {
            let p = SMALL_PRIMES[i] as u64;
            match prod.checked_mul(p) {
                Some(x) => {
                    prod = x;
                    i += 1;
                }
                None => break,
            }
        }
        out[g] = Group {
            product: prod,
            start,
            count: i - start,
        };
        g += 1;
    }
    out
};

/// `n mod m`, `m` being a public product of small primes (trial division).
/// Iteration count fixed by the length of `n`, but the 128/64-bit division
/// (`__umodti3`, `div` instruction) is **not** guaranteed constant time with
/// respect to the candidate `n`, which is secret. Same behaviour as OpenSSL
/// (`BN_mod_word`); to be hardened (Barrett or Montgomery reduction by the
/// fixed `m`).
fn mod_u64(n: &[u64], m: u64) -> u64 {
    let m = u128::from(m);
    let mut r = 0u128;
    for &w in n.iter().rev() {
        r = ((r << 64) | u128::from(w)) % m;
    }
    r as u64
}

/// True if `n` has a small prime factor (and is not that prime). Variable
/// time: applied to candidates, of which only rejected ones affect the
/// duration (like OpenSSL/BoringSSL).
fn has_small_factor(n: &[u64]) -> bool {
    let small_n = bit_len_vartime(n) <= 32;
    let n0 = n.first().copied().unwrap_or(0);
    GROUPS.iter().any(|g| {
        let r = mod_u64(n, g.product);
        SMALL_PRIMES
            .iter()
            .skip(g.start)
            .take(g.count)
            .any(|&p| r.is_multiple_of(u64::from(p)) && !(small_n && n0 == u64::from(p)))
    })
}

/// Probabilistic primality test: sieve then `rounds` Miller–Rabin rounds with
/// random bases.
///
/// # Errors
///
/// [`Error::EntropySource`] if the random generator fails.
pub(crate) fn is_probable_prime(n: &[u64], rounds: usize) -> Result<bool, Error> {
    let bits = bit_len_vartime(n);
    let n0 = n.first().copied().unwrap_or(0);
    if bits <= 1 {
        return Ok(false);
    }
    if bits <= 2 {
        return Ok(n0 == 2 || n0 == 3);
    }
    if n0 & 1 == 0 {
        return Ok(false);
    }
    if has_small_factor(n) {
        return Ok(false);
    }
    if bits <= 26 {
        // Smaller than the square of the sieve's largest prime.
        return Ok(true);
    }
    let m = Monty::new(n)?;
    let len = m.len();
    // n − 1 = 2^s · d
    let mut nm1 = super::resized(n, len);
    sub_assign(&mut nm1, &[1]);
    let s = (0..bits).find(|&i| super::bit(&nm1, i) == 1).unwrap_or(0);
    let mut d = nm1.clone();
    for _ in 0..s {
        super::shr1(&mut d, 0);
    }
    let one = m.one();
    let mut minus_one = SecretLimbs::zeroed(len);
    m.to_mont(&nm1, &mut minus_one);
    let mut x = SecretLimbs::zeroed(len);
    let mut xm = SecretLimbs::zeroed(len);
    let mut tmp = SecretLimbs::zeroed(len);
    let mut bytes = SecretBuf::zeroed(len * 8);
    let mut base = SecretLimbs::zeroed(len);
    let mut result = true;
    'rounds: for _ in 0..rounds {
        // Random base in [2, n − 2].
        loop {
            rand::bytes(&mut bytes)?;
            from_be_bytes(&bytes, &mut base)?;
            mask_to_bits(&mut base, bits);
            let mut t = base.clone();
            let lo = sub_assign(&mut t, &[2]);
            let mut u = nm1.clone();
            let hi = sub_assign(&mut u, &base); // n−1−base
            if lo == 0 && hi == 0 && super::zero_mask(&u) == 0 {
                break;
            }
        }
        m.pow(&base, &d, &mut x);
        m.to_mont(&x, &mut xm);
        if eq_mask(&xm, &one) != 0 || eq_mask(&xm, &minus_one) != 0 {
            continue;
        }
        for _ in 1..s {
            m.mul(&xm, &xm, &mut tmp);
            xm.copy_clamped(&tmp);
            if eq_mask(&xm, &minus_one) != 0 {
                continue 'rounds;
            }
        }
        result = false;
        break;
    }
    Ok(result)
}

/// Clears the bits beyond `bits`.
pub(crate) fn mask_to_bits(a: &mut [u64], bits: usize) {
    for (i, w) in a.iter_mut().enumerate() {
        let lo = 64 * i;
        if lo >= bits {
            *w = 0;
        } else if bits - lo < 64 {
            *w &= (1u64 << (bits - lo)) - 1;
        }
    }
}

/// Generates a random prime of exactly `bits` bits whose two top bits are 1
/// (so `p·q` has exactly `2·bits` bits, FIPS 186-5 B.3.3), odd, and accepted
/// by `accept` (extra constraint, e.g. `gcd(p − 1, e) = 1`).
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `bits < 16`; random generator errors.
pub(crate) fn random_prime(
    bits: usize,
    mut accept: impl FnMut(&[u64]) -> bool,
) -> Result<SecretLimbs, Error> {
    if bits < 16 {
        return Err(Error::InvalidParameter);
    }
    let len = limbs_for_bits(bits);
    let mut bytes = SecretBuf::zeroed(len * 8);
    let mut p = SecretLimbs::zeroed(len);
    let rounds = mr_rounds(bits);
    loop {
        rand::priv_bytes(&mut bytes)?;
        from_be_bytes(&bytes, &mut p)?;
        mask_to_bits(&mut p, bits);
        for b in [bits - 1, bits - 2] {
            if let Some(w) = p.get_mut(b / 64) {
                *w |= 1 << (b % 64);
            }
        }
        if let Some(w) = p.first_mut() {
            *w |= 1;
        }
        if has_small_factor(&p) || !accept(&p) {
            continue;
        }
        if is_probable_prime(&p, rounds)? {
            return Ok(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_cover_all_small_primes() {
        assert_eq!(GROUPS.iter().map(|g| g.count).sum::<usize>(), SMALL_COUNT);
        for g in &GROUPS {
            let prod = SMALL_PRIMES[g.start..g.start + g.count]
                .iter()
                .fold(1u128, |a, &p| a * u128::from(p));
            assert_eq!(prod, u128::from(g.product));
        }
    }

    #[test]
    fn small_primes_table() {
        assert_eq!(&SMALL_PRIMES[..5], &[3, 5, 7, 11, 13]);
        assert_eq!(SMALL_PRIMES[SMALL_COUNT - 1], 8167);
    }

    #[test]
    fn known_primes_and_composites() {
        for p in [
            2u64,
            3,
            5,
            8167,
            1_000_000_007,
            (1 << 61) - 1,
            18446744073709551557,
        ] {
            assert!(is_probable_prime(&[p], 20).unwrap(), "{p}");
        }
        // Carmichael 561, 3215031751 (strong pseudoprime to bases 2,3,5,7).
        for c in [0u64, 1, 4, 561, 3_215_031_751, 1_000_000_007 * 998_244_353] {
            assert!(!is_probable_prime(&[c], 20).unwrap(), "{c}");
        }
        // 2^127 − 1 prime, 2^128 + 1 composite.
        assert!(is_probable_prime(&[u64::MAX, (1 << 63) - 1], 20).unwrap());
        assert!(!is_probable_prime(&[1, 0, 1], 20).unwrap());
    }

    #[test]
    fn random_prime_has_requested_shape() {
        let p = random_prime(256, |_| true).unwrap();
        assert_eq!(bit_len_vartime(&p), 256);
        assert_eq!(p[3] >> 62, 3);
        assert!(is_probable_prime(&p, 10).unwrap());
    }
}
