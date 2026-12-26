//! Ed25519 batch verification (`docs/specs/decisions.md` §1.38), never
//! weaker than one-by-one verification. Two methods, same verdicts:
//!
//! - **shared one-by-one verification** (the default of
//!   [`ed25519_verify_batch`]): each item verified with the single rule,
//!   each distinct key decoded once for the batch, and the final
//!   inversions of `ENC([S]B − [k]A)` merged into one (Montgomery's
//!   trick). Exact by construction;
//! - **random linear combination** ([`ed25519_verify_batch_with`]`(…,
//!   true)`), described below. Made exact by per-item checks whose cost
//!   (a torsion check `[L]R`, about 250 doublings, for every item) leaves
//!   it slower than the shared method on this hardware (measured in
//!   `docs/performance-x86_64.md`, "Batch signature verification"), so it
//!   is not the default; it stays for comparison and differential tests.
//!
//! Single verification ([`super::Ed25519PublicKey::verify`]) is OpenSSL's
//! strict, **cofactorless** rule: `S < L`, then `ENC([S]B − [k]A) == R`
//! byte for byte. A batch equation `Σ zᵢ([Sᵢ]B − [kᵢ]Aᵢ − Rᵢ) = O` with
//! random `zᵢ` is only equivalent to it when every `Dᵢ = [Sᵢ]B − [kᵢ]Aᵢ − Rᵢ`
//! lies in the prime-order subgroup: a small-torsion component of `A` or
//! `R` would pass with probability up to 1/2, and two signatures could
//! cancel out. So each item first goes through checks that make the
//! equation exact:
//!
//! - `S < L` (single verification refuses otherwise: the verdict is
//!   *invalid*);
//! - `R` decodes and its encoding is **canonical** (single verification
//!   compares with a canonical encoding, so a non-canonical `R` is
//!   *invalid*);
//! - `A` (once per distinct key in the batch) and `R` are **torsion-free**:
//!   `[L]P = O`, computed in variable time. A key or an `R` with a torsion
//!   component is not *invalid* per se (single verification can still
//!   accept it): such an item is verified alone, with the single rule.
//!
//! The remaining items are checked together:
//! `[Σ zᵢSᵢ]B + Σ [zᵢ](−Rᵢ) + Σ_keys [Σ zᵢkᵢ](−A) = O`, `zᵢ` uniform
//! 128-bit integers from the public CSPRNG ([`crate::rand::bytes`]), drawn
//! after the items are fixed. Since every `Dᵢ` is then in the subgroup of
//! prime order `L`, a batch holding an invalid item passes with probability
//! at most `2⁻¹²⁸`; a batch of valid items always passes. The terms of one
//! key are merged (one scalar per key), so batches signed by few keys
//! cost little in the `A` part. The multi-scalar multiplication is Straus's
//! (shared doublings, width-5 NAF per point, width-8 NAF for `B`) up to
//! [`PIPPENGER_FROM`] points, Pippenger's (signed buckets) beyond.
//!
//! When the equation fails, the set is split in two and each half is
//! checked again (bisection), down to [`LEAF`] items verified one by one:
//! the per-item verdicts are exactly those of single verification.
//! Everything here handles **public data** (keys, messages, signatures,
//! coefficients drawn for this call only) and runs in variable time.
//!
//! With the combination, a key that signs fewer than [`KEY_MIN_ITEMS`]
//! items of the batch, and a batch of fewer than [`MIN_BATCH`] items, take
//! the shared one-by-one verification: the torsion check of a key costs
//! about as much as the savings on a few items.

use super::{
    Arith, Cached, Consts, Ed25519PublicKey, Ed25519Variant, Fe, Ge, L, Port, Tables, consts,
    hash_with_dom, lift_ge, sc_from_bytes, sc_reduce64, straus_ifma,
};
use crate::Error;
use crate::ec::recode::wnaf;
use crate::util::SliceExt;
use std::collections::HashMap;

/// Below this many items, every item takes single verification.
pub(crate) const MIN_BATCH: usize = 4;
/// A key must sign at least this many items of the batch for them to join
/// the batch equation (one torsion check per key).
pub(crate) const KEY_MIN_ITEMS: usize = 4;
/// Bisection leaves: sets of at most this many items are verified one by
/// one.
pub(crate) const LEAF: usize = 2;
/// From this many points, Pippenger's method instead of Straus's.
pub(crate) const PIPPENGER_FROM: usize = 512;
/// Does [`ed25519_verify_batch`] use the random linear combination?
const COMBINATION_BY_DEFAULT: bool = false;

/// One item: public key, message, signature.
pub type Ed25519BatchItem<'a> = (&'a Ed25519PublicKey, &'a [u8], &'a [u8; 64]);

/// A distinct key of the batch.
struct Key {
    /// Encoding.
    pk: [u8; 32],
    /// Decoded point (`None`: every item of the key is invalid).
    point: Option<Ge<Fe>>,
    /// Number of items signed by this key.
    count: usize,
    /// Torsion-free (`None`: not checked yet).
    torsion_free: Option<bool>,
}

/// An item that joins the batch equation.
#[derive(Clone, Copy)]
struct Pending {
    /// Index in the caller's slice.
    idx: usize,
    /// Index in the distinct keys.
    key: usize,
    /// Decoded `R`.
    r: Ge<Fe>,
    /// `S` (`< L`).
    s: [u64; 4],
    /// `k = H(R ‖ A ‖ M) mod L`.
    k: [u64; 4],
    /// Random coefficient (`< 2¹²⁸`).
    z: [u64; 4],
}

/// Verifies a batch of pure Ed25519 signatures (RFC 8032, OpenSSL's strict
/// rules) and returns one verdict per item, in order: `true` exactly when
/// [`Ed25519PublicKey::verify`] accepts the item (same computation, with
/// the work shared across items: see the module documentation). An
/// empty batch gives an empty vector.
///
/// ```
/// use crypto_core::curve25519::{Ed25519PrivateKey, Ed25519Variant, ed25519_verify_batch};
///
/// let k = Ed25519PrivateKey::from_seed(&[7; 32]);
/// let pk = k.public_key();
/// let msgs: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 10]).collect();
/// let sigs: Vec<[u8; 64]> = msgs
///     .iter()
///     .map(|m| k.sign(m, Ed25519Variant::Pure))
///     .collect::<Result<_, _>>()?;
/// let mut items: Vec<_> = msgs.iter().zip(&sigs).map(|(m, s)| (&pk, m.as_slice(), s)).collect();
/// assert!(ed25519_verify_batch(&items)?.iter().all(|&ok| ok));
/// items[3].1 = b"forged";
/// let verdicts = ed25519_verify_batch(&items)?;
/// assert_eq!(verdicts.iter().filter(|&&ok| !ok).count(), 1);
/// assert!(!verdicts[3]);
/// # Ok::<(), crypto_core::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::SelfTestFailed`] if the EdDSA self-test failed (no verdict).
pub fn ed25519_verify_batch(items: &[Ed25519BatchItem<'_>]) -> Result<Vec<bool>, Error> {
    verify_batch(items, Method::Auto)
}

/// Batch method (benchmarks and tests: [`ed25519_verify_batch_with`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Method {
    /// The faster method for this batch.
    Auto,
    /// One-by-one verification with shared work ([`verify_shared`]).
    Shared,
    /// Random linear combination ([`resolve`]) for the items that pass the
    /// exactness checks, shared one-by-one verification for the others.
    Combination,
}

/// [`ed25519_verify_batch`] with a forced method: `combination` selects
/// the random linear combination for every eligible item, otherwise
/// one-by-one verification with shared work. For benchmarks and
/// differential tests; same verdicts either way.
///
/// # Errors
///
/// As [`ed25519_verify_batch`].
#[doc(hidden)]
pub fn ed25519_verify_batch_with(
    items: &[Ed25519BatchItem<'_>],
    combination: bool,
) -> Result<Vec<bool>, Error> {
    verify_batch(
        items,
        if combination {
            Method::Combination
        } else {
            Method::Shared
        },
    )
}

/// Batch verification with `method`.
fn verify_batch(items: &[Ed25519BatchItem<'_>], method: Method) -> Result<Vec<bool>, Error> {
    crate::selftest::gate(crate::selftest::Family::EdDsa)?;
    let c = consts();
    let n = items.len();
    let mut out = vec![false; n];
    // Distinct keys, each decoded once.
    let mut keys: Vec<Key> = Vec::new();
    let mut index: HashMap<[u8; 32], usize> = HashMap::new();
    let mut key_of = Vec::with_capacity(n);
    for (pk, _, _) in items {
        let b = pk.to_bytes();
        let j = *index.entry(b).or_insert_with(|| {
            keys.push(Key {
                pk: b,
                point: Ge::decode(&b, c),
                count: 0,
                torsion_free: None,
            });
            keys.len() - 1
        });
        if let Some(k) = keys.get_mut(j) {
            k.count += 1;
        }
        key_of.push(j);
    }
    let combination = match method {
        Method::Shared => false,
        Method::Combination => true,
        Method::Auto => COMBINATION_BY_DEFAULT,
    };
    // Coefficients: 16 random bytes per item. Without the generator, every
    // item takes one-by-one verification.
    let mut zbytes = vec![0u8; 16 * n];
    let rng_ok = combination && n >= MIN_BATCH && crate::rand::bytes(&mut zbytes).is_ok();
    let mut shared = Vec::with_capacity(n);
    let mut pending = Vec::with_capacity(n);
    for (i, (&(_, msg, sig), &kj)) in items.iter().zip(&key_of).enumerate() {
        let Some(key) = keys.get_mut(kj) else {
            continue;
        };
        let Some(a) = key.point else {
            // Undecodable key: single verification refuses.
            continue;
        };
        if !rng_ok || key.count < KEY_MIN_ITEMS {
            shared.push(i);
            continue;
        }
        let tf = *key.torsion_free.get_or_insert_with(|| torsion_free(c, &a));
        if !tf {
            shared.push(i);
            continue;
        }
        let (r, s) = sig.split_at_clamped(32);
        let (Ok(r), Ok(s)) = (<[u8; 32]>::try_from(r), <[u8; 32]>::try_from(s)) else {
            continue;
        };
        let s_w = sc_from_bytes(&s);
        if crate::bigint::lt_mask(&s_w, &L) == 0 {
            continue;
        }
        let Some(rp) = Ge::decode(&r, c) else {
            continue;
        };
        if encode_affine(&rp) != r {
            continue;
        }
        if !torsion_free(c, &rp) {
            shared.push(i);
            continue;
        }
        let Ok(h) = hash_with_dom(Ed25519Variant::Pure, &[&r, &key.pk, msg]) else {
            continue;
        };
        let mut z = [0u64; 4];
        if let Some(zb) = zbytes.get(16 * i..16 * i + 16) {
            for (w, ch) in z.iter_mut().zip(zb.as_chunks::<8>().0) {
                *w = u64::from_le_bytes(*ch);
            }
        }
        pending.push(Pending {
            idx: i,
            key: kj,
            r: rp,
            s: s_w,
            k: sc_reduce64(c, &h),
            z,
        });
    }
    verify_shared(c, &keys, items, &key_of, &shared, &mut out);
    resolve(c, &keys, items, &key_of, &pending, &mut out);
    Ok(out)
}

/// One-by-one verification of the items `idx`, with the work shared
/// across items: each distinct key decoded once (by the caller), and the
/// final inversions of `ENC([S]B − [k]A)` merged into one (Montgomery's
/// trick). Same computation and verdicts as single verification.
fn verify_shared(
    c: &Consts,
    keys: &[Key],
    items: &[Ed25519BatchItem<'_>],
    key_of: &[usize],
    idx: &[usize],
    out: &mut [bool],
) {
    // (index, R, projective [S]B − [k]A in portable representation)
    let mut todo: Vec<(usize, [u8; 32], Ge<Fe>)> = Vec::with_capacity(idx.len());
    for &i in idx {
        let (Some(&(_, msg, sig)), Some(key)) =
            (items.get(i), key_of.get(i).and_then(|&j| keys.get(j)))
        else {
            continue;
        };
        let Some(a) = key.point else {
            continue;
        };
        let (r, s) = sig.split_at_clamped(32);
        let (Ok(r), Ok(s)) = (<[u8; 32]>::try_from(r), <[u8; 32]>::try_from(s)) else {
            continue;
        };
        let s_w = sc_from_bytes(&s);
        if crate::bigint::lt_mask(&s_w, &L) == 0 {
            continue;
        }
        let Ok(h) = hash_with_dom(Ed25519Variant::Pure, &[&r, &key.pk, msg]) else {
            continue;
        };
        let k = sc_reduce64(c, &h);
        let p = match straus_ifma(c, &a, &k, &s_w) {
            Some(p) => p,
            None => with_arith!(c, |f, t| {
                let q = lift_ge(&a, f).straus_vartime(&k, &s_w, f, t);
                let back = |e: &_| Fe::from_bytes(&f.to_bytes(e));
                Ge {
                    x: back(&q.x),
                    y: back(&q.y),
                    z: back(&q.z),
                    t: Fe::ZERO,
                }
            }),
        };
        todo.push((i, r, p));
    }
    // Montgomery's trick: one inversion for all the Z.
    let mut prefix = Vec::with_capacity(todo.len());
    let mut acc = Fe::ONE;
    for (_, _, p) in &todo {
        prefix.push(acc);
        acc = acc.mul(&p.z);
    }
    let mut inv = acc.invert();
    for ((i, r, p), pre) in todo.iter().zip(&prefix).rev() {
        let zi = inv.mul(pre);
        inv = inv.mul(&p.z);
        let mut enc = p.y.mul(&zi).to_bytes();
        enc[31] |= (p.x.mul(&zi).to_bytes()[0] & 1) << 7;
        if let Some(o) = out.get_mut(*i) {
            *o = crate::ct::eq(&enc, r);
        }
    }
}

/// Checks `set` with the batch equation, by bisection on failure (leaves
/// verified one by one), and writes the verdicts.
fn resolve(
    c: &Consts,
    keys: &[Key],
    items: &[Ed25519BatchItem<'_>],
    key_of: &[usize],
    set: &[Pending],
    out: &mut [bool],
) {
    if set.is_empty() {
        return;
    }
    if set.len() > LEAF {
        if equation_holds(c, keys, set) {
            for p in set {
                if let Some(o) = out.get_mut(p.idx) {
                    *o = true;
                }
            }
            return;
        }
        let (lo, hi) = set.split_at_clamped(set.len() / 2);
        resolve(c, keys, items, key_of, lo, out);
        resolve(c, keys, items, key_of, hi, out);
        return;
    }
    let idx: Vec<usize> = set.iter().map(|p| p.idx).collect();
    verify_shared(c, keys, items, key_of, &idx, out);
}

/// `[Σ zᵢSᵢ]B + Σ [zᵢ](−Rᵢ) + Σ_keys [Σ zᵢkᵢ](−A) = O` over `set`.
fn equation_holds(c: &Consts, keys: &[Key], set: &[Pending]) -> bool {
    let f = &c.sc;
    let mut sb = f.enter(&[0; 4]);
    let mut per_key: HashMap<usize, _> = HashMap::new();
    let mut terms: Vec<(Ge<Fe>, [u64; 4])> = Vec::with_capacity(set.len() + 8);
    for p in set {
        let z = f.enter(&p.z);
        sb = f.add(&sb, &f.mul(&z, &f.enter(&p.s)));
        let zk = f.mul(&z, &f.enter(&p.k));
        let e = per_key.entry(p.key).or_insert_with(|| f.enter(&[0; 4]));
        *e = f.add(e, &zk);
        terms.push((p.r.neg(Port), p.z));
    }
    for (kj, acc) in per_key {
        if let Some(a) = keys.get(kj).and_then(|k| k.point) {
            terms.push((a.neg(Port), f.leave(&acc)));
        }
    }
    let sb = f.leave(&sb);
    with_arith!(c, |a, t| {
        let q = if terms.len() >= PIPPENGER_FROM {
            msm_pippenger(a, t, c, &sb, &terms)
        } else {
            msm_straus(a, t, &sb, &terms)
        };
        is_identity(a, &q)
    })
}

/// Canonical encoding of a decoded point (`Z = 1`).
fn encode_affine(p: &Ge<Fe>) -> [u8; 32] {
    let mut out = p.y.to_bytes();
    out[31] |= (p.x.to_bytes()[0] & 1) << 7;
    out
}

/// `X = 0` and `Y = Z`.
fn is_identity<A: Arith>(f: A, q: &Ge<A::E>) -> bool {
    f.to_bytes(&q.x) == [0; 32] && f.to_bytes(&q.y) == f.to_bytes(&q.z)
}

/// Is `p` in the prime-order subgroup (`[L]p = O`)? Variable time (public
/// point): the verification kernels with `S = 0`, `k = L`.
pub(crate) fn torsion_free(c: &Consts, p: &Ge<Fe>) -> bool {
    let zero = [0u64; 4];
    if let Some(q) = straus_ifma(c, p, &L, &zero) {
        return is_identity(Port, &q);
    }
    with_arith!(c, |f, t| {
        let q = lift_ge(p, f).straus_vartime(&L, &zero, f, t);
        is_identity(f, &q)
    })
}

/// Width-5 NAF digit buffer length (256-bit scalars).
const NAF_LEN: usize = 64 * 4 + 1;

/// `[sb]B + Σ [kⱼ]Pⱼ` by Straus's method (variable time): shared doublings,
/// width-8 NAF of `sb` on the fixed table of `B`, width-5 NAF of each `kⱼ`
/// on the odd multiples of `Pⱼ` (cached form).
fn msm_straus<A: Arith>(
    f: A,
    tb: &Tables<A::E>,
    sb: &[u64; 4],
    terms: &[(Ge<Fe>, [u64; 4])],
) -> Ge<A::E>
where
    A::E: Copy + Default,
{
    let d2 = &tb.d2;
    let mut tabs: Vec<[Cached<A::E>; 8]> = Vec::with_capacity(terms.len());
    let mut digits: Vec<[i8; NAF_LEN]> = Vec::with_capacity(terms.len());
    let mut lens: Vec<usize> = Vec::with_capacity(terms.len());
    let mut active = [false; NAF_LEN];
    for (p, k) in terms {
        let p = lift_ge(p, f);
        let p2 = p.double(f).to_cached(f, d2);
        let mut tab = [Cached::default(); 8];
        let mut cur = p;
        for slot in &mut tab {
            *slot = cur.to_cached(f, d2);
            cur = cur.add_cached(&p2, f);
        }
        tabs.push(tab);
        let mut d = [0i8; NAF_LEN];
        let n = wnaf::<5>(k, &mut d);
        for (a, &x) in active.iter_mut().zip(&d) {
            *a |= x != 0;
        }
        digits.push(d);
        lens.push(n);
    }
    let mut ds = [0i8; NAF_LEN];
    let ns = wnaf::<8>(sb, &mut ds);
    for (a, &x) in active.iter_mut().zip(&ds) {
        *a |= x != 0;
    }
    let top = lens.iter().copied().fold(ns, usize::max);
    let mut acc = Ge::identity(f);
    for i in (0..top).rev() {
        let with_t = i == 0 || active.get(i).copied().unwrap_or(true);
        acc = acc.double_t(f, with_t);
        let u = ds.get(i).copied().unwrap_or(0);
        if u != 0
            && let Some(t) = tb.vtab.get(usize::from(u.unsigned_abs() / 2))
        {
            acc = acc.add_niels(&if u < 0 { t.neg(f) } else { *t }, f);
        }
        for (d, tab) in digits.iter().zip(&tabs) {
            let v = d.get(i).copied().unwrap_or(0);
            if v != 0
                && let Some(t) = tab.get(usize::from(v.unsigned_abs() / 2))
            {
                acc = acc.add_cached(&if v < 0 { t.neg(f) } else { *t }, f);
            }
        }
    }
    acc
}

/// Signed radix-`2ʷ` digits of a scalar `< 2²⁵⁶`, in
/// `[−2ʷ⁻¹, 2ʷ⁻¹]`, least significant first.
fn signed_digits(k: &[u64; 4], w: u32, out: &mut Vec<i32>) {
    out.clear();
    let windows = 256usize.div_ceil(w as usize) + 1;
    let bit = |i: usize| -> u32 {
        k.get(i / 64)
            .map_or(0, |x| u32::try_from((x >> (i % 64)) & 1).unwrap_or(0))
    };
    let half = 1i32 << (w - 1);
    let mut carry = 0i32;
    for j in 0..windows {
        let mut v = 0i32;
        for b in 0..w as usize {
            v |= i32::try_from(bit(j * w as usize + b)).unwrap_or(0) << b;
        }
        v += carry;
        if v > half {
            v -= 1 << w;
            carry = 1;
        } else {
            carry = 0;
        }
        out.push(v);
    }
}

/// Window width of Pippenger's method for `n` points.
fn pippenger_width(n: usize) -> u32 {
    match n {
        0..1024 => 7,
        1024..4096 => 8,
        4096..16384 => 9,
        _ => 10,
    }
}

/// `[sb]B + Σ [kⱼ]Pⱼ` by Pippenger's method (variable time): signed
/// radix-`2ʷ` digits, `2ʷ⁻¹` buckets per window, buckets summed by running
/// sums.
fn msm_pippenger<A: Arith>(
    f: A,
    tb: &Tables<A::E>,
    c: &Consts,
    sb: &[u64; 4],
    terms: &[(Ge<Fe>, [u64; 4])],
) -> Ge<A::E>
where
    A::E: Copy + Default,
{
    let d2 = &tb.d2;
    let w = pippenger_width(terms.len() + 1);
    let mut pts: Vec<Cached<A::E>> = Vec::with_capacity(terms.len() + 1);
    let mut digs: Vec<Vec<i32>> = Vec::with_capacity(terms.len() + 1);
    let mut buf = Vec::new();
    for (p, k) in core::iter::once((&c.base, sb)).chain(terms.iter().map(|(p, k)| (p, k))) {
        pts.push(lift_ge(p, f).to_cached(f, d2));
        signed_digits(k, w, &mut buf);
        digs.push(buf.clone());
    }
    let windows = 256usize.div_ceil(w as usize) + 1;
    let nb = 1usize << (w - 1);
    let mut acc = Ge::identity(f);
    let mut buckets: Vec<Option<Ge<A::E>>> = vec![None; nb];
    for j in (0..windows).rev() {
        for _ in 0..w {
            acc = acc.double(f);
        }
        buckets.iter_mut().for_each(|b| *b = None);
        for (p, d) in pts.iter().zip(&digs) {
            let v = d.get(j).copied().unwrap_or(0);
            if v == 0 {
                continue;
            }
            let q = if v < 0 { p.neg(f) } else { *p };
            if let Some(slot) = usize::try_from(v.unsigned_abs())
                .ok()
                .and_then(|m| buckets.get_mut(m - 1))
            {
                let base = slot.unwrap_or_else(|| Ge::identity(f));
                *slot = Some(base.add_cached(&q, f));
            }
        }
        let mut running: Option<Ge<A::E>> = None;
        let mut sum: Option<Ge<A::E>> = None;
        for b in buckets.iter().rev() {
            running = match (running, b) {
                (None, None) => None,
                (Some(r), None) => Some(r),
                (None, Some(x)) => Some(*x),
                (Some(r), Some(x)) => Some(r.add(x, f, d2)),
            };
            if let Some(r) = running {
                sum = Some(match sum {
                    None => r,
                    Some(s) => s.add(&r, f, d2),
                });
            }
        }
        if let Some(s) = sum {
            acc = acc.add(&s, f, d2);
        }
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Straus and Pippenger agree with each other and with the single
    /// verification kernel on random scalars and points.
    #[test]
    fn msm_methods_agree() {
        let c = consts();
        let mut seed = [0u8; 32];
        let mut terms = Vec::new();
        for i in 0..40u8 {
            seed[0] = i;
            let k = super::super::Ed25519PrivateKey::from_seed(&seed);
            let p = Ge::decode(&k.public_key().to_bytes(), c).unwrap();
            let mut s = [0u8; 64];
            s[0] = i.wrapping_mul(37);
            s[9] = i;
            s[40] = 0xa5 ^ i;
            terms.push((p, sc_reduce64(c, &s)));
        }
        let mut sbb = [0u8; 64];
        sbb[3] = 99;
        sbb[31] = 7;
        let sb = sc_reduce64(c, &sbb);
        let a = msm_straus(Port, &c.port, &sb, &terms);
        let b = msm_pippenger(Port, &c.port, c, &sb, &terms);
        assert_eq!(a.encode(Port), b.encode(Port));
        // One term: compare with the verification kernel ([S]B − [k]P).
        let (p, k) = terms[0];
        let single = lift_ge(&p, Port).straus_vartime(&k, &sb, Port, &c.port);
        let one = msm_straus(Port, &c.port, &sb, &[(p.neg(Port), k)]);
        assert_eq!(single.encode(Port), one.encode(Port));
        let one_p = msm_pippenger(Port, &c.port, c, &sb, &[(p.neg(Port), k)]);
        assert_eq!(single.encode(Port), one_p.encode(Port));
    }

    /// `[s]B` (variable time, tests).
    fn mul_b(c: &Consts, s: &[u64; 4]) -> Ge<Fe> {
        lift_ge(&c.base, Port).straus_vartime(&[0; 4], s, Port, &c.port)
    }

    /// `[k]P` (variable time, tests).
    fn mul_p(c: &Consts, p: &Ge<Fe>, k: &[u64; 4]) -> Ge<Fe> {
        lift_ge(p, Port)
            .straus_vartime(k, &[0; 4], Port, &c.port)
            .neg(Port)
    }

    /// A point of order 8 (torsion component of a decoded point).
    fn order8(c: &Consts) -> Ge<Fe> {
        for y in 2u8..=255 {
            let mut b = [0u8; 32];
            b[0] = y;
            let Some(p) = Ge::decode(&b, c) else { continue };
            let t = mul_p(c, &p, &L);
            let t4 = t.double(Port).double(Port);
            if !is_identity(Port, &t4) {
                return t;
            }
        }
        panic!("no point of order 8 found")
    }

    /// Deterministic test scalar `< L`.
    fn scalar(c: &Consts, tag: u64) -> [u64; 4] {
        let mut b = [0u8; 64];
        b[..8].copy_from_slice(&tag.to_le_bytes());
        b[8..16].copy_from_slice(&tag.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
        b[40] = 0x5a;
        sc_reduce64(c, &b)
    }

    /// `r + k·a mod L`.
    fn s_of(c: &Consts, r: &[u64; 4], k: &[u64; 4], a: &[u64; 4]) -> [u64; 4] {
        let f = &c.sc;
        f.leave(&f.add(&f.enter(r), &f.mul(&f.enter(k), &f.enter(a))))
    }

    /// Signature `(R, S)` of `msg` with nonce point `rp` (encoded as is) and
    /// `S = r + k·a`, for the public key encoding `pk`.
    fn craft(
        c: &Consts,
        pk: &[u8; 32],
        a: &[u64; 4],
        r: &[u64; 4],
        rp: &Ge<Fe>,
        msg: &[u8],
    ) -> [u8; 64] {
        let renc = rp.encode(Port);
        let h = hash_with_dom(Ed25519Variant::Pure, &[&renc, pk, msg]).unwrap();
        let k = sc_reduce64(c, &h);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&renc);
        sig[32..].copy_from_slice(&super::super::sc_to_bytes(&s_of(c, r, &k, a)));
        sig
    }

    /// Verdicts of both batch methods equal single verification, item by
    /// item, for `items` (repeated so that every key passes
    /// [`KEY_MIN_ITEMS`]).
    fn differential(items: &[Ed25519BatchItem<'_>]) {
        let mut all = Vec::new();
        for _ in 0..KEY_MIN_ITEMS {
            all.extend_from_slice(items);
        }
        let single: Vec<bool> = all
            .iter()
            .map(|(k, m, s)| k.verify(m, s, Ed25519Variant::Pure).is_ok())
            .collect();
        for comb in [false, true] {
            assert_eq!(
                ed25519_verify_batch_with(&all, comb).unwrap(),
                single,
                "combination = {comb}"
            );
        }
        assert_eq!(ed25519_verify_batch(&all).unwrap(), single);
    }

    /// Keys and nonces with small-torsion components: a key `A + T₈` whose
    /// signature single verification accepts (`k ≡ 0 mod 8`) is accepted, a
    /// nonce `R + T` (single verification refuses) is refused, mixed with
    /// valid items so that the batch equation itself is exercised.
    #[test]
    fn torsion_components_match_single_verification() {
        let c = consts();
        let t8 = order8(c);
        let a = scalar(c, 1);
        let a_pt = mul_b(c, &a);
        let pk = Ed25519PublicKey::from_bytes(&a_pt.encode(Port));
        // Key with an order-8 component.
        let a_tor = a_pt.add(&t8, Port, &c.port.d2);
        let pk_tor = Ed25519PublicKey::from_bytes(&a_tor.encode(Port));
        let mut sigs = Vec::new();
        let mut msgs = Vec::new();
        let mut accepted_tor = 0;
        for i in 0..64u64 {
            let msg = i.to_le_bytes().to_vec();
            let r = scalar(c, 100 + i);
            let rp = mul_b(c, &r);
            match i % 4 {
                // Valid, plain key.
                0 => sigs.push((pk, craft(c, &pk.to_bytes(), &a, &r, &rp, &msg))),
                // Key with torsion: valid for single iff k ≡ 0 mod 8.
                1 => {
                    let sig = craft(c, &pk_tor.to_bytes(), &a, &r, &rp, &msg);
                    if pk_tor.verify(&msg, &sig, Ed25519Variant::Pure).is_ok() {
                        accepted_tor += 1;
                    }
                    sigs.push((pk_tor, sig));
                }
                // Nonce with an order-8 (or order-2) component: refused.
                2 => {
                    let t = if i % 8 == 2 {
                        t8
                    } else {
                        t8.double(Port).double(Port)
                    };
                    let rt = rp.add(&t, Port, &c.port.d2);
                    sigs.push((pk, craft(c, &pk.to_bytes(), &a, &r, &rt, &msg)));
                }
                // Small-order nonce alone, S = k·a: refused.
                _ => sigs.push((pk, craft(c, &pk.to_bytes(), &a, &[0; 4], &t8, &msg))),
            }
            msgs.push(msg);
        }
        assert!(
            accepted_tor > 0,
            "no torsion-key signature accepted by single verification"
        );
        let items: Vec<Ed25519BatchItem<'_>> = sigs
            .iter()
            .zip(&msgs)
            .map(|((k, s), m)| (k, m.as_slice(), s))
            .collect();
        differential(&items);
        // Only the valid ones and the torsion-key ones.
        let valid: Vec<_> = items
            .iter()
            .copied()
            .filter(|(k, m, s)| k.verify(m, s, Ed25519Variant::Pure).is_ok())
            .collect();
        assert!(valid.len() > 16);
        differential(&valid);
    }

    /// Small-order keys (all eight torsion points, including the identity)
    /// with signatures that single verification accepts or refuses.
    #[test]
    fn small_order_keys_match_single_verification() {
        let c = consts();
        let t8 = order8(c);
        let mut keys = Vec::new();
        let mut p = Ge::identity(Port);
        for _ in 0..8 {
            keys.push(Ed25519PublicKey::from_bytes(&p.encode(Port)));
            p = p.add(&t8, Port, &c.port.d2);
        }
        let mut sigs = Vec::new();
        for (j, k) in keys.iter().enumerate() {
            for i in 0..4u64 {
                let r = scalar(c, 7 + i);
                let rp = mul_b(c, &r);
                // S = r: [S]B − [k]T = R iff [k]T = O.
                let sig = craft(c, &k.to_bytes(), &[0; 4], &r, &rp, &[j as u8, i as u8]);
                sigs.push((k, vec![j as u8, i as u8], sig));
            }
        }
        let items: Vec<Ed25519BatchItem<'_>> =
            sigs.iter().map(|(k, m, s)| (*k, m.as_slice(), s)).collect();
        differential(&items);
    }

    /// Non-canonical `R` (y + p, "negative zero") and `S + L` are refused by
    /// both, valid items around them accepted.
    #[test]
    fn non_canonical_encodings_match_single_verification() {
        let c = consts();
        let a = scalar(c, 3);
        let pk = Ed25519PublicKey::from_bytes(&mul_b(c, &a).encode(Port));
        let mut sigs = Vec::new();
        for i in 0..32u64 {
            let msg = vec![i as u8; 3];
            let r = scalar(c, 50 + i);
            let rp = mul_b(c, &r);
            let mut sig = craft(c, &pk.to_bytes(), &a, &r, &rp, &msg);
            match i % 4 {
                1 => {
                    // S + L (malleated, ≥ L).
                    let mut s = sc_from_bytes(&sig[32..].try_into().unwrap());
                    let mut carry = 0u128;
                    for (w, l) in s.iter_mut().zip(&L) {
                        let v = u128::from(*w) + u128::from(*l) + carry;
                        *w = v as u64;
                        carry = v >> 64;
                    }
                    sig[32..].copy_from_slice(&super::super::sc_to_bytes(&s));
                }
                2 => {
                    // R = 1 + p (y = 1 non-canonical, the identity) with S = k·a.
                    let mut renc = [0xffu8; 32];
                    renc[0] = 0xee;
                    renc[31] = 0x7f;
                    let h = hash_with_dom(Ed25519Variant::Pure, &[&renc, &pk.to_bytes(), &msg])
                        .unwrap();
                    let k = sc_reduce64(c, &h);
                    sig[..32].copy_from_slice(&renc);
                    sig[32..]
                        .copy_from_slice(&super::super::sc_to_bytes(&s_of(c, &[0; 4], &k, &a)));
                }
                3 => {
                    // "Negative zero": x = 0 with the sign bit set.
                    let mut renc = Ge::<Fe>::identity(Port).encode(Port);
                    renc[31] |= 0x80;
                    sig[..32].copy_from_slice(&renc);
                }
                _ => {}
            }
            sigs.push((msg, sig));
        }
        let items: Vec<Ed25519BatchItem<'_>> =
            sigs.iter().map(|(m, s)| (&pk, m.as_slice(), s)).collect();
        differential(&items);
    }

    /// The base point and public keys are torsion-free; their sums with a
    /// point of order 2, 4 or 8 are not.
    #[test]
    fn torsion_check() {
        let c = consts();
        assert!(torsion_free(c, &c.base));
        // (0, −1): order 2.
        let t2 = Ge {
            x: Fe::ZERO,
            y: Fe::ONE.neg(),
            z: Fe::ONE,
            t: Fe::ZERO,
        };
        assert!(!torsion_free(c, &t2));
        let mixed = c.base.add(&t2, Port, &c.port.d2);
        assert!(!torsion_free(c, &mixed));
        // Order 4: (√−1·…) via the encoding 0x00…00 (y = 0).
        let t4 = Ge::decode(&[0; 32], c).unwrap();
        assert!(!torsion_free(c, &t4));
        assert!(!torsion_free(c, &c.base.add(&t4, Port, &c.port.d2)));
    }
}
