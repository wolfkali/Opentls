//! aarch64 side of the elliptic-curve field dispatch (`ec::field`): the token
//! with the same interface as the x86_64 MULX/ADX one, forwarding to the A64
//! kernels of `p256_a64` and `p384_a64`. Those only use base instructions, so
//! detection always succeeds and every operation is a safe function.

use super::{p256_a64, p384_a64};

/// Token selecting the assembly field kernels (name shared with x86_64, where
/// it proves that BMI2 and ADX are present).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct EcAdx(());

impl EcAdx {
    /// Always `Some`: base A64 instructions.
    #[allow(clippy::unnecessary_wraps)] // same signature as on x86_64
    pub(crate) fn detect() -> Option<Self> {
        Some(Self(()))
    }

    /// P-256 Montgomery product modulo `p`.
    #[inline(always)]
    pub(crate) fn p256_mul(self, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        p256_a64::mul(a, b)
    }

    /// P-256 Montgomery square modulo `p`.
    #[inline(always)]
    pub(crate) fn p256_sqr(self, a: &[u64; 4]) -> [u64; 4] {
        p256_a64::sqr(a)
    }

    /// Montgomery product for an arbitrary odd 4-word modulus;
    /// `nn = [−m⁻¹ mod 2⁶⁴, m₀, m₁, m₂, m₃]`.
    #[inline(always)]
    pub(crate) fn mont4_mul(self, a: &[u64; 4], b: &[u64; 4], nn: &[u64; 5]) -> [u64; 4] {
        p256_a64::mul_any(a, b, nn)
    }

    /// Montgomery product for an arbitrary odd 6-word modulus;
    /// `nn = [−m⁻¹ mod 2⁶⁴, m₀, …, m₅]`.
    #[inline(always)]
    pub(crate) fn mont6_mul(self, a: &[u64; 6], b: &[u64; 6], nn: &[u64; 7]) -> [u64; 6] {
        p384_a64::mul_any(a, b, nn)
    }

    /// P-384 Montgomery product modulo `p`.
    #[inline(always)]
    pub(crate) fn p384_mul(self, a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
        p384_a64::mul(a, b)
    }

    /// P-384 Montgomery square modulo `p`.
    #[inline(always)]
    pub(crate) fn p384_sqr(self, a: &[u64; 6]) -> [u64; 6] {
        p384_a64::sqr(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bigint::{adc, inv_mod_2_64, sbb};
    use crate::ec::field::mont_mul;

    /// `p` of P-256.
    const P256_P: [u64; 4] = [u64::MAX, 0xffff_ffff, 0, 0xffff_ffff_0000_0001];
    /// Order `n` of P-256.
    const P256_N: [u64; 4] = [
        0xf3b9_cac2_fc63_2551,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
    ];
    /// `p` of P-384.
    const P384_P: [u64; 6] = [
        0xffff_ffff,
        0xffff_ffff_0000_0000,
        u64::MAX - 1,
        u64::MAX,
        u64::MAX,
        u64::MAX,
    ];
    /// Order `n` of P-384.
    const P384_N: [u64; 6] = [
        0xecec_196a_ccc5_2973,
        0x581a_0db2_48b0_a77a,
        0xc763_4d81_f437_2ddf,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ];

    /// `a < m`.
    fn lt<const L: usize>(a: &[u64; L], m: &[u64; L]) -> bool {
        a.iter().rev().lt(m.iter().rev())
    }

    /// `a − b` over `L` words, and the borrow.
    fn sub_raw<const L: usize>(a: &[u64; L], b: &[u64; L]) -> ([u64; L], u64) {
        let (mut r, mut bw) = ([0; L], 0);
        for i in 0..L {
            (r[i], bw) = sbb(a[i], b[i], bw);
        }
        (r, bw)
    }

    /// `a + b` over `L` words, and the carry.
    fn add_raw<const L: usize>(a: &[u64; L], b: &[u64; L]) -> ([u64; L], u64) {
        let (mut r, mut c) = ([0; L], 0);
        for i in 0..L {
            (r[i], c) = adc(a[i], b[i], c);
        }
        (r, c)
    }

    /// Reference `a + b mod m`.
    fn add_ref<const L: usize>(a: &[u64; L], b: &[u64; L], m: &[u64; L]) -> [u64; L] {
        let (s, c) = add_raw(a, b);
        if c == 1 || !lt(&s, m) {
            sub_raw(&s, m).0
        } else {
            s
        }
    }

    /// Reference `a − b mod m`.
    fn sub_ref<const L: usize>(a: &[u64; L], b: &[u64; L], m: &[u64; L]) -> [u64; L] {
        let (d, bw) = sub_raw(a, b);
        if bw == 1 { add_raw(&d, m).0 } else { d }
    }

    /// Operands over the whole range `[0, 2^(64·L))`: 0, 1, `m − 2 … m + 1`,
    /// every pattern of limbs all ones or zero, then random values (some with
    /// limbs forced to 0 or `2⁶⁴ − 1`).
    fn values<const L: usize>(m: &[u64; L], random: usize) -> Vec<[u64; L]> {
        let small = |v: u64| {
            let mut x = [0u64; L];
            x[0] = v;
            x
        };
        let mut out = vec![small(0), small(1), small(2), *m];
        out.push(sub_raw(m, &small(1)).0);
        out.push(sub_raw(m, &small(2)).0);
        let (p1, carry) = add_raw(m, &small(1));
        if carry == 0 {
            out.push(p1);
        }
        for bits in 0..1u32 << L {
            out.push(core::array::from_fn(|i| {
                0u64.wrapping_sub(u64::from(bits >> i & 1))
            }));
        }
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for n in 0..random {
            let mut v = [0u64; L];
            for w in &mut v {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *w = x;
            }
            if n % 4 == 0 {
                v[(x >> 32) as usize % L] = 0u64.wrapping_sub(x >> 63);
            }
            out.push(v);
        }
        out
    }

    /// Runs `f(a, b)` on every pair of edge values and on random pairs, `b`
    /// (and `a` unless `any_a`) being `< m`.
    fn pairs<const L: usize>(m: &[u64; L], any_a: bool, f: impl Fn(&[u64; L], &[u64; L])) {
        let v = values(m, 40_000);
        let edge = 11 + (1 << L) + 40;
        for a in &v[..edge] {
            for b in &v[..edge] {
                if lt(b, m) && (any_a || lt(a, m)) {
                    f(a, b);
                }
            }
        }
        for w in v.windows(2) {
            if lt(&w[1], m) && (any_a || lt(&w[0], m)) {
                f(&w[0], &w[1]);
            }
        }
    }

    /// `−m⁻¹ mod 2⁶⁴`.
    fn n0(m0: u64) -> u64 {
        inv_mod_2_64(m0).wrapping_neg()
    }

    /// P-256 `p`: product (first factor over the whole `[0, 2²⁵⁶)`), square,
    /// addition, subtraction, halving.
    #[test]
    fn p256_kernels_match_portable() {
        let p = &P256_P;
        let k = n0(p[0]);
        pairs(p, true, |a, b| {
            assert_eq!(p256_a64::mul(a, b), mont_mul(a, b, p, k), "{a:x?} {b:x?}");
        });
        pairs(p, false, |a, b| {
            assert_eq!(p256_a64::sqr(a), mont_mul(a, a, p, k), "{a:x?}");
            assert_eq!(p256_a64::add(a, b), add_ref(a, b, p), "{a:x?} {b:x?}");
            assert_eq!(p256_a64::sub(a, b), sub_ref(a, b, p), "{a:x?} {b:x?}");
            let h = p256_a64::half(a);
            assert!(lt(&h, p), "{a:x?}");
            assert_eq!(add_ref(&h, &h, p), *a, "{a:x?}");
        });
    }

    /// Products for any modulus: orders of P-256, Ed25519 and P-384, and
    /// moduli next to `2^(64·L)` (largest partial values of the reduction)
    /// and very small ones.
    #[test]
    fn any_modulus_products_match_portable() {
        let mut m4 = vec![P256_N, P256_P, crate::curve25519::scalar_order()];
        m4.extend([[u64::MAX; 4], [u64::MAX - 2, u64::MAX, u64::MAX, u64::MAX]]);
        m4.extend([[3, 0, 0, 0], [1, 0, 0, 1 << 63]]);
        for m in &m4 {
            let k = n0(m[0]);
            let nn = [k, m[0], m[1], m[2], m[3]];
            pairs(m, true, |a, b| {
                let want = mont_mul(a, b, m, k);
                assert_eq!(p256_a64::mul_any(a, b, &nn), want, "{m:x?} {a:x?} {b:x?}");
            });
        }
        let mut m6 = vec![P384_N, P384_P, [u64::MAX; 6]];
        m6.extend([[3, 0, 0, 0, 0, 0], [1, 0, 0, 0, 0, 1 << 63]]);
        for m in &m6 {
            let k = n0(m[0]);
            let nn = [k, m[0], m[1], m[2], m[3], m[4], m[5]];
            pairs(m, true, |a, b| {
                let want = mont_mul(a, b, m, k);
                assert_eq!(p384_a64::mul_any(a, b, &nn), want, "{m:x?} {a:x?} {b:x?}");
            });
        }
    }

    /// P-384 `p`: dedicated product (first factor over the whole
    /// `[0, 2³⁸⁴)`) and square; addition and subtraction modulo `p` and `n`.
    #[test]
    fn p384_kernels_match_portable() {
        let p = &P384_P;
        let k = n0(p[0]);
        pairs(p, true, |a, b| {
            assert_eq!(p384_a64::mul(a, b), mont_mul(a, b, p, k), "{a:x?} {b:x?}");
        });
        pairs(p, false, |a, _| {
            assert_eq!(p384_a64::sqr(a), mont_mul(a, a, p, k), "{a:x?}");
        });
        for m in [p, &P384_N] {
            pairs(m, false, |a, b| {
                assert_eq!(p384_a64::add(a, b, m), add_ref(a, b, m), "{a:x?} {b:x?}");
                assert_eq!(p384_a64::sub(a, b, m), sub_ref(a, b, m), "{a:x?} {b:x?}");
            });
        }
    }
}
