//! Prime field `GF(m)` with constant length `L` (64-bit words), in
//! Montgomery form, constant time.
//!
//! Used for the base field `GF(p)` of the curves and for the scalar field
//! `GF(n)` (ECDSA, and `L` of Ed25519/Ed448). Constant-length CIOS Montgomery
//! product (Koç–Acar–Kaliski 1996), with a constant-modulus kernel
//! for each recognised curve prime (dispatch through an `enum`,
//! §1.5). Every mask derived from a secret value goes through an
//! optimisation barrier (`black_box` or the register-only
//! `arch::opaque_u64`); no branch or memory access
//! depends on the values, except the exponent of public exponentiations.
//!
//! On x86_64 with BMI2 and ADX, selected once in [`Field::new`]:
//! P-256 product, square, addition and subtraction, and product for an
//! arbitrary 4-word modulus (P-256 order) in inlinable MULX/ADCX/ADOX
//! assembly (`arch::x86_64::p256_adx`). Inversion modulo any 4-word modulus
//! (`p` and `n` of P-256): Bernstein–Yang *safegcd* on 62-bit signed limbs
//! (`ec::modinv`), constant time, on every architecture.
//!
//! On x86_64 with BMI2 and ADX, P-384 (`p` and `n`) uses a 6-word
//! MULX/ADX Montgomery product (`arch::x86_64::mont6_adx`).
//!
//! On aarch64 (little-endian): the same dispatch, without detection, to A64
//! assembly (`MUL` / `UMULH` / `ADCS`, `arch::aarch64::ec_a64`), plus a
//! dedicated P-384 product and square and 6-word addition / subtraction.
//!
//! Validation: test `specialised_kernels_match_generic` (specialised kernels
//! against generic Montgomery), `adx_kernels_match_portable` (MULX/ADX
//! kernels against the portable kernel, edge values included); constant time:
//! `examples/ct_audit` (section `ec`).

use crate::arch::EcAdx;
use crate::bigint::{adc, inv_mod_2_64, mac, mask_bit, mask_nonzero, sbb};

/// Element in Montgomery form (`a·R mod m`, `R = 2^(64·L)`).
pub(crate) type Fe<const L: usize> = [u64; L];

/// Recognised modulus: specialised product kernel, the modulus being a
/// compile-time constant (the zero or `2⁶⁴ − 1` words of the
/// NIST/SECG primes simplify; gain measured by `examples/ec_speed`). Chosen
/// once at construction, then plain data dispatch (§1.5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// Arbitrary modulus: generic kernel.
    Generic,
    /// `p` of P-256.
    P256,
    /// `p` of P-256, MULX/ADX kernels (the token proves BMI2 + ADX).
    P256Adx(EcAdx),
    /// `p` of P-384.
    P384,
    /// `p` of P-384, dedicated aarch64 kernels.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    P384A64(EcAdx),
    /// Arbitrary 4-word modulus, generic MULX/ADX kernel (BMI2 + ADX
    /// detected at construction, proved by the token): scalar field of P-256.
    Any4Adx(EcAdx),
    /// Arbitrary 6-word modulus (`p` and `n` of P-384), MULX/ADX kernel
    /// (BMI2 + ADX detected at construction, proved by the token).
    Any6Adx(EcAdx),
}

/// `−m⁻¹ mod 2⁶⁴` (Newton), evaluable at compile time.
const fn neg_inv64(m0: u64) -> u64 {
    let mut x = m0;
    let mut i = 0;
    while i < 5 {
        x = x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)));
        i += 1;
    }
    x.wrapping_neg()
}

/// Generates the recognition of known moduli and the dispatch of the product
/// to a constant-modulus kernel.
macro_rules! kernels {
    ($($kind:ident : $l:literal = $params:path),* $(,)?) => {
        /// Recognises a known curve modulus (public comparison).
        fn kind_of<const L: usize>(m: &[u64; L]) -> Kind {
            $(if m.as_slice() == $params.p.as_slice() {
                return Kind::$kind;
            })*
            Kind::Generic
        }

        /// Montgomery product, constant-modulus kernel if recognised.
        #[inline(always)]
        fn mul_dispatch<const L: usize>(
            kind: Kind,
            a: &[u64; L],
            b: &[u64; L],
            m: &[u64; L],
            n0: u64,
        ) -> [u64; L] {
            // P-256: prime-specific reduction (see `p256_mul`), with
            // MULX/ADX if detected.
            if matches!(kind, Kind::P256 | Kind::P256Adx(_))
                && let (Ok(a4), Ok(b4)) = (
                    <&[u64; 4]>::try_from(a.as_slice()),
                    <&[u64; 4]>::try_from(b.as_slice()),
                )
            {
                let r = p256_mul_kind(kind, a4, b4);
                let mut o = [0u64; L];
                for (o, r) in o.iter_mut().zip(r) {
                    *o = r;
                }
                return o;
            }
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            if let Kind::P384A64(hw) = kind
                && let Some(r) = p384_hw(a, b, |a, b| hw.p384_mul(a, b))
            {
                return r;
            }
            match kind {
                $(Kind::$kind => {
                    if let (Ok(a4), Ok(b4)) = (
                        <&[u64; $l]>::try_from(a.as_slice()),
                        <&[u64; $l]>::try_from(b.as_slice()),
                    ) {
                        const N0: u64 = neg_inv64($params.p[0]);
                        let r = mont_mul(a4, b4, &$params.p, N0);
                        let mut o = [0u64; L];
                        for (o, r) in o.iter_mut().zip(r) {
                            *o = r;
                        }
                        return o;
                    }
                })*
                Kind::Generic | Kind::P256Adx(_) | Kind::Any4Adx(_) | Kind::Any6Adx(_) => {}
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                Kind::P384A64(_) => {}
            }
            if let Kind::Any4Adx(adx) = kind
                && let (Ok(a4), Ok(b4), Ok(m4)) = (
                    <&[u64; 4]>::try_from(a.as_slice()),
                    <&[u64; 4]>::try_from(b.as_slice()),
                    <&[u64; 4]>::try_from(m.as_slice()),
                )
            {
                let nn = [n0, m4[0], m4[1], m4[2], m4[3]];
                let r = adx.mont4_mul(a4, b4, &nn);
                let mut o = [0u64; L];
                for (o, r) in o.iter_mut().zip(r) {
                    *o = r;
                }
                return o;
            }
            if let Kind::Any6Adx(adx) = kind
                && let (Ok(a6), Ok(b6), Ok(m6)) = (
                    <&[u64; 6]>::try_from(a.as_slice()),
                    <&[u64; 6]>::try_from(b.as_slice()),
                    <&[u64; 6]>::try_from(m.as_slice()),
                )
            {
                let [m0, m1, m2, m3, m4, m5] = *m6;
                let nn = [n0, m0, m1, m2, m3, m4, m5];
                let r = adx.mont6_mul(a6, b6, &nn);
                let mut o = [0u64; L];
                for (o, r) in o.iter_mut().zip(r) {
                    *o = r;
                }
                return o;
            }
            mont_mul(a, b, m, n0)
        }
    };
}

kernels! {
    P256: 4 = super::curves::P256,
    P384: 6 = super::curves::P384,
}

/// Prime field context.
#[derive(Clone, Copy)]
pub(crate) struct Field<const L: usize> {
    /// Modulus `m` (odd).
    pub(crate) m: [u64; L],
    /// Product kernel chosen at construction.
    kind: Kind,
    /// `−m⁻¹ mod 2⁶⁴` (Montgomery).
    n0: u64,
    /// R² mod m.
    rr: [u64; L],
    /// 1 in Montgomery form (R mod m).
    pub(crate) one: [u64; L],
    /// R³ mod m (back to Montgomery form after inversion).
    rrr: [u64; L],
}

/// P-256 product: MULX/ADX kernel if `kind` says so, otherwise portable.
#[inline(always)]
fn p256_mul_kind(kind: Kind, a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    if let Kind::P256Adx(adx) = kind {
        return adx.p256_mul(a, b);
    }
    p256_mul(a, b)
}

/// P-256 square: MULX/ADX kernel if `kind` says so, otherwise portable product.
#[inline(always)]
fn p256_sqr_kind(kind: Kind, a: &[u64; 4]) -> [u64; 4] {
    if let Kind::P256Adx(adx) = kind {
        return adx.p256_sqr(a);
    }
    p256_mul(a, a)
}

/// Applies a 4-word P-256 kernel (`a`, `b` of length `L = 4`).
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_endian = "little")
))]
#[inline(always)]
fn p256_hw<const L: usize>(
    a: &[u64; L],
    b: &[u64; L],
    f: fn(&[u64; 4], &[u64; 4]) -> [u64; 4],
) -> Option<[u64; L]> {
    let a4 = <&[u64; 4]>::try_from(a.as_slice()).ok()?;
    let b4 = <&[u64; 4]>::try_from(b.as_slice()).ok()?;
    let r = f(a4, b4);
    let mut o = [0u64; L];
    for (o, r) in o.iter_mut().zip(r) {
        *o = r;
    }
    Some(o)
}

/// Applies a 6-word kernel (`a`, `b` of length `L = 6`).
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
fn p384_hw<const L: usize>(
    a: &[u64; L],
    b: &[u64; L],
    f: impl Fn(&[u64; 6], &[u64; 6]) -> [u64; 6],
) -> Option<[u64; L]> {
    let a6 = <&[u64; 6]>::try_from(a.as_slice()).ok()?;
    let b6 = <&[u64; 6]>::try_from(b.as_slice()).ok()?;
    let r = f(a6, b6);
    let mut o = [0u64; L];
    for (o, r) in o.iter_mut().zip(r) {
        *o = r;
    }
    Some(o)
}

/// Selection by opaque mask (`mask ? b : a`), branch-free.
#[inline(always)]
fn select<const L: usize>(a: &[u64; L], b: &[u64; L], mask: u64) -> [u64; L] {
    // Mask opaque to the optimiser (no conversion into a branch), kept in a
    // register.
    let mask = crate::arch::opaque_u64(mask);
    let mut out = *a;
    for (o, &y) in out.iter_mut().zip(b) {
        *o ^= (*o ^ y) & mask;
    }
    out
}

impl<const L: usize> Field<L> {
    /// Builds the context (m odd, public). One-off computation.
    pub(crate) fn new(m: [u64; L]) -> Self {
        let n0 = inv_mod_2_64(m.first().copied().unwrap_or(1)).wrapping_neg();
        // R mod m then R² mod m by doublings (m public: variable time
        // allowed, but the computation is regular anyway).
        let mut x = [0u64; L];
        if let Some(w) = x.first_mut() {
            *w = 1;
        }
        let mut f = Self {
            m,
            kind: Kind::Generic,
            n0,
            rr: [0; L],
            one: [0; L],
            rrr: [0; L],
        };
        for _ in 0..64 * L {
            x = f.add(&x, &x);
        }
        f.one = x;
        for _ in 0..64 * L {
            x = f.add(&x, &x);
        }
        f.rr = x;
        f.kind = kind_of(&m);
        if let Some(adx) = EcAdx::detect() {
            if f.kind == Kind::P256 {
                f.kind = Kind::P256Adx(adx);
            } else if f.kind == Kind::Generic && L == 4 {
                f.kind = Kind::Any4Adx(adx);
            } else if matches!(f.kind, Kind::Generic | Kind::P384) && L == 6 {
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                let any6 = f.kind == Kind::Generic;
                f.kind = Kind::Any6Adx(adx);
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                if !any6 {
                    f.kind = Kind::P384A64(adx);
                }
            }
        }
        f.rrr = f.mul(&f.rr, &f.rr);
        f
    }

    /// R² mod m.
    pub(crate) fn rr(&self) -> [u64; L] {
        self.rr
    }

    /// `a + b mod m` (a, b < m).
    #[inline(always)]
    pub(crate) fn add(&self, a: &Fe<L>, b: &Fe<L>) -> Fe<L> {
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        if matches!(self.kind, Kind::P256 | Kind::P256Adx(_))
            && let Some(r) = p256_hw(a, b, crate::arch::p256_add)
        {
            return r;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if matches!(self.kind, Kind::P384A64(_) | Kind::Any6Adx(_))
            && let Ok(m) = <&[u64; 6]>::try_from(self.m.as_slice())
            && let Some(r) = p384_hw(a, b, |a, b| crate::arch::mont6_add(a, b, m))
        {
            return r;
        }
        let mut s = [0u64; L];
        let mut c = 0;
        for ((o, &x), &y) in s.iter_mut().zip(a).zip(b) {
            (*o, c) = adc(x, y, c);
        }
        let mut t = [0u64; L];
        let mut bw = 0;
        for ((o, &x), &y) in t.iter_mut().zip(&s).zip(&self.m) {
            (*o, bw) = sbb(x, y, bw);
        }
        select(&s, &t, mask_nonzero(c) | !mask_bit(bw))
    }

    /// `a − b mod m`.
    #[inline(always)]
    pub(crate) fn sub(&self, a: &Fe<L>, b: &Fe<L>) -> Fe<L> {
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        if matches!(self.kind, Kind::P256 | Kind::P256Adx(_))
            && let Some(r) = p256_hw(a, b, crate::arch::p256_sub)
        {
            return r;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if matches!(self.kind, Kind::P384A64(_) | Kind::Any6Adx(_))
            && let Ok(m) = <&[u64; 6]>::try_from(self.m.as_slice())
            && let Some(r) = p384_hw(a, b, |a, b| crate::arch::mont6_sub(a, b, m))
        {
            return r;
        }
        let mut d = [0u64; L];
        let mut bw = 0;
        for ((o, &x), &y) in d.iter_mut().zip(a).zip(b) {
            (*o, bw) = sbb(x, y, bw);
        }
        let mask = mask_bit(bw);
        let mut c = 0;
        for (o, &y) in d.iter_mut().zip(&self.m) {
            (*o, c) = adc(*o, y & mask, c);
        }
        d
    }

    /// `a/2 mod m` (`a < m`): `(a + m)/2` if `a` is odd, `a/2` otherwise,
    /// over `64·L + 1` bits; the parity mask is opaque to the optimiser.
    #[inline(always)]
    pub(crate) fn half(&self, a: &Fe<L>) -> Fe<L> {
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_endian = "little")
        ))]
        if matches!(self.kind, Kind::P256 | Kind::P256Adx(_))
            && let Some(r) = p256_hw(a, a, |a, _| crate::arch::p256_half(a))
        {
            return r;
        }
        let mask = crate::arch::opaque_u64((a.first().copied().unwrap_or(0) & 1).wrapping_neg());
        let mut s = [0u64; L];
        let mut c = 0;
        for ((o, &x), &y) in s.iter_mut().zip(a).zip(&self.m) {
            (*o, c) = adc(x, y & mask, c);
        }
        let mut out = [0u64; L];
        let mut hi = c;
        for (o, &w) in out.iter_mut().zip(s.iter()).rev() {
            *o = (w >> 1) | (hi << 63);
            hi = w & 1;
        }
        out
    }

    /// `−a mod m`.
    #[inline(always)]
    pub(crate) fn neg(&self, a: &Fe<L>) -> Fe<L> {
        self.sub(&[0; L], a)
    }

    /// Montgomery product.
    #[inline(always)]
    pub(crate) fn mul(&self, a: &Fe<L>, b: &Fe<L>) -> Fe<L> {
        mul_dispatch(self.kind, a, b, &self.m, self.n0)
    }

    /// Square. The choice of square kernel depends on the call site, never on a
    /// comparison of values (which would be a branch on the secret).
    #[inline(always)]
    pub(crate) fn sqr(&self, a: &Fe<L>) -> Fe<L> {
        if matches!(self.kind, Kind::P256 | Kind::P256Adx(_))
            && let Ok(a4) = <&[u64; 4]>::try_from(a.as_slice())
        {
            let r = p256_sqr_kind(self.kind, a4);
            let mut o = [0u64; L];
            for (o, r) in o.iter_mut().zip(r) {
                *o = r;
            }
            return o;
        }
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if let Kind::P384A64(hw) = self.kind
            && let Some(r) = p384_hw(a, a, |a, _| hw.p384_sqr(a))
        {
            return r;
        }
        self.mul(a, a)
    }

    /// Normal form → Montgomery (`a < 2^(64L)` allowed).
    pub(crate) fn enter(&self, a: &[u64; L]) -> Fe<L> {
        self.mul(a, &self.rr)
    }

    /// Montgomery → normal form.
    pub(crate) fn leave(&self, a: &Fe<L>) -> [u64; L] {
        let mut one = [0u64; L];
        if let Some(w) = one.first_mut() {
            *w = 1;
        }
        self.mul(a, &one)
    }

    /// `a^e` for a **public** exponent `e` (normal form, little-endian
    /// words); constant time with respect to `a`: the sequence of
    /// operations depends only on `e`. 5-bit sliding window
    /// (odd powers `a, a³, …, a³¹`): `|e|` squarings and about
    /// `|e|/6` products, versus `|e|/2` in binary (maximal gain for
    /// exponents that are almost all ones, like `p − 2`).
    pub(crate) fn pow_public(&self, a: &Fe<L>, e: &[u64]) -> Fe<L> {
        use crate::bigint::bit;
        let bits = crate::bigint::bit_len_vartime(e);
        let a2 = self.sqr(a);
        let mut tbl = [*a; 16];
        for i in 1..16 {
            let next = tbl.get(i - 1).map(|t| self.mul(t, &a2));
            if let (Some(v), Some(t)) = (next, tbl.get_mut(i)) {
                *t = v;
            }
        }
        let mut acc = self.one;
        let mut i = bits;
        while i > 0 {
            let top = i - 1;
            if bit(e, top) == 0 {
                acc = self.sqr(&acc);
                i -= 1;
                continue;
            }
            // Window [j, top] of at most 5 bits, ending with a 1.
            let mut j = top.saturating_sub(4);
            while bit(e, j) == 0 {
                j += 1;
            }
            let mut val = 0usize;
            for k in (j..=top).rev() {
                acc = self.sqr(&acc);
                val = (val << 1) | bit(e, k) as usize;
            }
            if let Some(t) = tbl.get(val >> 1) {
                acc = self.mul(&acc, t);
            }
            i = j;
        }
        for t in &mut tbl {
            crate::sys::zeroize(t);
        }
        acc
    }

    /// Constant-time modular inverse; 0 ↦ 0 (like Fermat).
    ///
    /// 4-word moduli (`p` and `n` of P-256): Bernstein–Yang *safegcd* on
    /// 62-bit signed limbs ([`super::modinv::inv256`]), faster than the
    /// Fermat addition chain for `p` (latency-bound sequence of 255
    /// squarings) and than the generic binary GCD for `n` (wave 1,
    /// `docs/performance-x86_64.md`). Other sizes: Pornin's optimised
    /// binary GCD (*safegcd*, [`crate::bigint::inv_odd`]), 2.4 times faster
    /// than Fermat for P-384 (measured). On the Montgomery form `aR`, the
    /// GCD yields `a⁻¹R⁻¹`; a product by `R³` gives `a⁻¹R`.
    pub(crate) fn inv(&self, a: &Fe<L>) -> Fe<L> {
        if let (Ok(a4), Ok(m4)) = (
            <&[u64; 4]>::try_from(a.as_slice()),
            <&[u64; 4]>::try_from(self.m.as_slice()),
        ) {
            let mut g4 = super::modinv::inv256(a4, m4);
            let mut g = [0u64; L];
            for (o, x) in g.iter_mut().zip(g4) {
                *o = x;
            }
            // 0 ↦ 0 without selection: the GCD already returns 0.
            let r = self.mul(&g, &self.rrr);
            crate::sys::zeroize(&mut g4);
            crate::sys::zeroize(&mut g);
            return r;
        }
        let mut g = [0u64; L];
        let zero = self.is_zero(a);
        crate::bigint::inv_odd(a, &self.m, &mut g);
        let r = self.mul(&g, &self.rrr);
        crate::sys::zeroize(&mut g);
        self.select(&r, &[0; L], zero)
    }

    /// Modular inverse in **variable time**, for public values only
    /// (ECDSA verification); same result as [`Field::inv`]. 4-word moduli:
    /// [`super::modinv::inv256_vartime`] (stops once the GCD is reached);
    /// other sizes: [`Field::inv`].
    pub(crate) fn inv_vartime(&self, a: &Fe<L>) -> Fe<L> {
        if let (Ok(a4), Ok(m4)) = (
            <&[u64; 4]>::try_from(a.as_slice()),
            <&[u64; 4]>::try_from(self.m.as_slice()),
        ) {
            let g4 = super::modinv::inv256_vartime(a4, m4);
            let mut g = [0u64; L];
            for (o, x) in g.iter_mut().zip(g4) {
                *o = x;
            }
            return self.mul(&g, &self.rrr);
        }
        self.inv(a)
    }

    /// Inverse by Fermat (`a^(m−2)`), reference for the tests.
    #[cfg(test)]
    pub(crate) fn inv_fermat(&self, a: &Fe<L>) -> Fe<L> {
        let mut e = self.m;
        let mut bw = 0;
        let mut two = 2u64;
        for w in e.iter_mut() {
            (*w, bw) = sbb(*w, two, bw);
            two = 0;
        }
        self.pow_public(a, &e)
    }

    /// Mask "a == 0".
    #[inline]
    pub(crate) fn is_zero(&self, a: &Fe<L>) -> u64 {
        !mask_nonzero(a.iter().fold(0, |acc, &x| acc | x))
    }

    /// Mask "a == b".
    #[inline]
    pub(crate) fn eq(&self, a: &Fe<L>, b: &Fe<L>) -> u64 {
        !mask_nonzero(a.iter().zip(b).fold(0, |acc, (&x, &y)| acc | (x ^ y)))
    }

    /// Constant-time selection (`mask ? b : a`).
    #[inline]
    pub(crate) fn select(&self, a: &Fe<L>, b: &Fe<L>, mask: u64) -> Fe<L> {
        select(a, b, mask)
    }

    /// Mask "x < m" for a value in normal form.
    pub(crate) fn lt_modulus(&self, x: &[u64; L]) -> u64 {
        let mut bw = 0;
        for (&a, &b) in x.iter().zip(&self.m) {
            (_, bw) = sbb(a, b, bw);
        }
        mask_bit(bw)
    }

    /// Square root (success mask, root). For `m ≡ 3 (mod 4)`:
    /// `a^((m+1)/4)`; otherwise Tonelli–Shanks with a fixed number of iterations.
    pub(crate) fn sqrt(&self, a: &Fe<L>) -> (u64, Fe<L>) {
        let m0 = self.m.first().copied().unwrap_or(0);
        let r = if m0 & 3 == 3 {
            // (m + 1) / 4
            let mut e = self.m;
            let mut c = 1u64;
            for w in e.iter_mut() {
                (*w, c) = adc(*w, 0, c);
            }
            shr(&mut e, 2);
            self.pow_public(a, &e)
        } else {
            self.tonelli_shanks(a)
        };
        let ok = self.eq(&self.sqr(&r), a);
        (ok, r)
    }

    /// Constant-time Tonelli–Shanks (`m − 1 = 2^s · q`, `q` odd).
    fn tonelli_shanks(&self, a: &Fe<L>) -> Fe<L> {
        let mut q = self.m;
        if let Some(w) = q.first_mut() {
            *w &= !1;
        }
        let mut s = 0;
        while q.first().is_some_and(|w| w & 1 == 0) {
            shr(&mut q, 1);
            s += 1;
        }
        // Smallest quadratic non-residue (public computation).
        let mut half = self.m;
        shr(&mut half, 1);
        let z;
        let mut cand = 2u64;
        loop {
            let mut c = [0u64; L];
            if let Some(w) = c.first_mut() {
                *w = cand;
            }
            let cm = self.enter(&c);
            let leg = self.pow_public(&cm, &half);
            if self.eq(&leg, &self.one) == 0 {
                z = cm;
                break;
            }
            cand += 1;
        }
        let mut c = self.pow_public(&z, &q);
        let mut q1 = q;
        let mut carry = 1;
        for w in q1.iter_mut() {
            (*w, carry) = adc(*w, 0, carry);
        }
        shr(&mut q1, 1);
        let mut x = self.pow_public(a, &q1);
        let mut b = self.pow_public(a, &q);
        for k in (2..=s).rev() {
            let mut t = b;
            for _ in 0..k - 2 {
                t = self.sqr(&t);
            }
            let not_one = !self.eq(&t, &self.one);
            x = self.select(&x, &self.mul(&x, &c), not_one);
            let c2 = self.sqr(&c);
            b = self.select(&b, &self.mul(&b, &c2), not_one);
            c = c2;
        }
        x
    }
}

/// Constant-length CIOS Montgomery product (Koç–Acar–Kaliski),
/// without wiping the temporaries: they contain nothing more than the
/// result, and wiping is done at the operation level (scalar,
/// accumulators), not on every product: a `compiler_fence` barrier
/// per product prevented interleaving the independent products of
/// the point formulas.
#[inline(always)]
pub(crate) fn mont_mul<const L: usize>(
    a: &[u64; L],
    b: &[u64; L],
    n: &[u64; L],
    n0: u64,
) -> [u64; L] {
    let mut t = [0u64; L];
    let mut hi = 0u64;
    let n_first = n.first().copied().unwrap_or(0);
    for &bi in b {
        let mut c = 0;
        for (tj, &aj) in t.iter_mut().zip(a) {
            (*tj, c) = mac(*tj, aj, bi, c);
        }
        let (h0, h1) = adc(hi, c, 0);
        let t0 = t.first().copied().unwrap_or(0);
        let m = t0.wrapping_mul(n0);
        let (_, mut c) = mac(t0, m, n_first, 0);
        let mut u = [0u64; L];
        for ((uj, &tj), &nj) in u.iter_mut().zip(t.iter().skip(1)).zip(n.iter().skip(1)) {
            (*uj, c) = mac(tj, m, nj, c);
        }
        let (last, c2) = adc(h0, c, 0);
        if let Some(ul) = u.last_mut() {
            *ul = last;
        }
        hi = h1 + c2;
        t = u;
    }
    let mut r = t;
    let mut borrow = 0;
    for (ri, &ni) in r.iter_mut().zip(n) {
        (*ri, borrow) = sbb(*ri, ni, borrow);
    }
    select(&t, &r, mask_nonzero(hi) | !mask_bit(borrow))
}

/// Montgomery product for `p = 2²⁵⁶ − 2²²⁴ + 2¹⁹² + 2⁹⁶ − 1` (P-256),
/// CIOS with specialised reduction (Gueron and Krasnov, "Fast prime field
/// elliptic curve cryptography with 256-bit primes", J. Cryptogr. Eng.
/// 2015; OpenSSL's `ecp_nistz256`): `−p⁻¹ ≡ 1 mod 2⁶⁴`, so `m = T₀`, and
/// `m·p = m·2⁹⁶ + m·p₃·2¹⁹² − m` — the `−m` cancels `T₀`, `m·2⁹⁶` reduces to
/// two 32-bit shifts, and a single product (`m·p₃`) remains instead of
/// four. Same guarantees as [`mont_mul`] (constant time, output < p).
#[inline(always)]
fn p256_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    const P: [u64; 4] = super::curves::P256.p;
    const P3: u64 = P[3];
    let [a0, a1, a2, a3] = *a;
    let (mut t0, mut t1, mut t2, mut t3, mut t4) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for &bi in b {
        // T += a·bᵢ.
        let (r0, c) = mac(t0, a0, bi, 0);
        let (r1, c) = mac(t1, a1, bi, c);
        let (r2, c) = mac(t2, a2, bi, c);
        let (r3, c) = mac(t3, a3, bi, c);
        let (r4, c5) = adc(t4, c, 0);
        // T += m·p with m = r0, then shift by one word.
        let m = r0;
        let (u1, c) = adc(r1, m << 32, 0);
        let (u2, c) = adc(r2, m >> 32, c);
        let (lo, hi) = mac(0, m, P3, 0);
        let (u3, c) = adc(r3, lo, c);
        let (u4, c) = adc(r4, hi, c);
        (t0, t1, t2, t3, t4) = (u1, u2, u3, u4, c5 + c);
    }
    let t = [t0, t1, t2, t3];
    let mut r = t;
    let mut borrow = 0;
    for (ri, &ni) in r.iter_mut().zip(&P) {
        (*ri, borrow) = sbb(*ri, ni, borrow);
    }
    select(&t, &r, mask_nonzero(t4) | !mask_bit(borrow))
}

/// `x ← x >> k` (`0 < k < 64`, public values).
fn shr<const L: usize>(x: &mut [u64; L], k: u32) {
    let mut carry = 0u64;
    for w in x.iter_mut().rev() {
        let next = *w << (64 - k);
        *w = (*w >> k) | carry;
        carry = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Specialised kernels ≡ generic kernel, and recognition of the moduli.
    #[test]
    fn specialised_kernels_match_generic() {
        fn check<const L: usize>(p: &[u64; L], kind: Kind) {
            let f = Field::new(*p);
            assert!(
                f.kind == kind
                    || (kind == Kind::P256 && matches!(f.kind, Kind::P256Adx(_)))
                    || (kind == Kind::Generic && matches!(f.kind, Kind::Any4Adx(_)))
                    || (matches!(kind, Kind::Generic | Kind::P384)
                        && matches!(f.kind, Kind::Any6Adx(_)))
                    || (cfg!(target_arch = "aarch64")
                        && kind == Kind::P384
                        && !matches!(f.kind, Kind::Generic | Kind::Any6Adx(_)))
            );
            // Reference: generic Montgomery (R = 2^(64L)).
            let g = {
                let mut x = [0u64; L];
                x[0] = 1;
                let mut h = Field {
                    m: *p,
                    kind: Kind::Generic,
                    n0: f.n0,
                    rr: [0; L],
                    one: [0; L],
                    rrr: [0; L],
                };
                for _ in 0..64 * L {
                    x = h.add(&x, &x);
                }
                h.one = x;
                for _ in 0..64 * L {
                    x = h.add(&x, &x);
                }
                h.rr = x;
                h.rrr = h.mul(&h.rr, &h.rr);
                h
            };
            assert_eq!(neg_inv64(p[0]), f.n0);
            let (mut xf, mut xg) = (f.enter(&[7; L]), g.enter(&[7; L]));
            let big = [0x1357_9bdf_2468_ace0; L];
            let (yf, yg) = (f.enter(&big), g.enter(&big));
            for _ in 0..200 {
                let a = f.mul(&xf, &yf);
                let b = g.mul(&xg, &yg);
                assert_eq!(f.leave(&a), g.leave(&b));
                xf = f.add(&a, &f.sqr(&xf));
                xg = g.add(&b, &g.sqr(&xg));
                assert_eq!(f.leave(&f.sqr(&xf)), g.leave(&g.sqr(&xg)));
            }
            assert_eq!(f.leave(&f.inv(&xf)), g.leave(&g.inv(&xg)));
            assert_eq!(f.inv(&xf), f.inv_fermat(&xf));
            assert_eq!(g.inv(&xg), g.inv_fermat(&xg));
            assert_eq!(f.inv(&[0; L]), [0; L]);
        }
        use super::super::curves as c;
        check(&c::P256.p, Kind::P256);
        check(&c::P384.p, Kind::P384);
        check(&c::P256.n, Kind::Generic);
        check(&c::P384.n, Kind::Generic);
    }

    /// MULX/ADX kernels (chosen by `Field::new` if the CPU allows it) ≡
    /// portable kernel, bit for bit, including edge values (0, 1, m − 1,
    /// saturated words): `p` and `n` of P-256 and P-384.
    #[test]
    fn adx_kernels_match_portable() {
        fn check<const L: usize>(m: &[u64; L]) {
            let f = Field::new(*m);
            let mut g = f;
            g.kind = Kind::Generic;
            let mut mm1 = *m;
            mm1[0] -= 1;
            let mut edge = vec![[0u64; L], mm1, [u64::MAX >> 8; L]];
            let mut one = [0u64; L];
            one[0] = 1;
            edge.push(one);
            edge.push(f.one);
            // Pseudo-random sequence (xorshift), reduced modulo m.
            let mut x = 0x9e37_79b9_7f4a_7c15u64;
            for _ in 0..300 {
                let mut v = [0u64; L];
                for w in &mut v {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    *w = x;
                }
                edge.push(f.enter(&v));
            }
            for a in &edge {
                for b in edge.iter().take(40) {
                    assert_eq!(f.mul(a, b), g.mul(a, b));
                    assert_eq!(f.sqr(a), g.sqr(a));
                    assert_eq!(f.add(a, b), g.add(a, b));
                    assert_eq!(f.sub(a, b), g.sub(a, b));
                    if f.lt_modulus(a) != 0 {
                        let h = f.half(a);
                        assert_eq!(f.add(&h, &h), *a);
                    }
                }
            }
        }
        use super::super::curves as c;
        check(&c::P256.p);
        check(&c::P256.n);
        check(&c::P384.p);
        check(&c::P384.n);
    }

    /// P-256 MULX/ADX product and square (operand scanning then reduction),
    /// and assembly halving, against the generic kernels on 200 000 random operands, the
    /// first factor of the product ranging over all of `[0, 2²⁵⁶)` (as in
    /// [`Field::enter`]), plus words saturated at `0` and `2⁶⁴ − 1`.
    #[test]
    fn p256_adx_kernels_match_reference() {
        let m = super::super::curves::P256.p;
        let f = Field::new(m);
        if !matches!(f.kind, Kind::P256Adx(_)) {
            return;
        }
        let mut g = f;
        g.kind = Kind::Generic;
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut mm1 = m;
        mm1[0] -= 1;
        let edges = [
            [0u64; 4],
            [1, 0, 0, 0],
            mm1,
            [u64::MAX; 4],
            [0, 0, 0, u64::MAX],
        ];
        for i in 0..200_000usize {
            let mut a = [next(), next(), next(), next()];
            let mut b = [next(), next(), next(), next()];
            if i < 25 {
                a = edges[i % 5];
                b = edges[i / 5];
            }
            if f.lt_modulus(&b) == 0 {
                b = mm1;
            }
            assert_eq!(f.mul(&a, &b), g.mul(&a, &b));
            if f.lt_modulus(&a) != 0 {
                assert_eq!(f.sqr(&a), g.mul(&a, &a));
                assert_eq!(f.half(&a), g.half(&a));
            }
        }
    }
}

/// Check of the Montgomery field against Python's exact integers,
/// for every modulus in use (p and n of P-256 and P-384, orders
/// of Ed25519 and Ed448) and random odd moduli of 4, 6 and 7
/// words: product (`a·b·R⁻¹`), conversion into and out of Montgomery form,
/// addition, subtraction, negation, halving, inverse (`0 ↦ 0`), public
/// exponentiation, square root (flag = quadratic character), comparison
/// with the modulus; extreme values (`0`, `1`, `m − 1`, `m − 2`, words `2⁶⁴ − 1`)
/// and random ones. The kernel selected at run time (ADX, IFMA or portable) is
/// the one checked; the specialised kernels are also compared with the
/// generic one (`tests::specialised_kernels_match_generic`). The prime moduli
/// are checked by Miller–Rabin (64 bases, error < 2⁻¹²⁸).
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod proofs {
    use super::*;
    use crate::testkit::{Rng, norm_hex, python, words_hex};

    const SCRIPT: &str = r"
import sys, random
def is_prime(n):
    if n < 2: return False
    d, s = n - 1, 0
    while d % 2 == 0: d //= 2; s += 1
    rnd = random.Random(1)
    for _ in range(64):
        a = rnd.randrange(2, n - 1); x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1: break
        else: return False
    return True
for line in sys.stdin:
    op, m, L, *v = line.split()
    m = int(m, 16); R = 1 << (64 * int(L)); Ri = pow(R, -1, m)
    v = [int(x, 16) for x in v]
    if op == 'mul': r = v[0] * v[1] * Ri % m
    elif op == 'enter': r = v[0] * R % m
    elif op == 'leave': r = v[0] * Ri % m
    elif op == 'add': r = (v[0] + v[1]) % m
    elif op == 'sub': r = (v[0] - v[1]) % m
    elif op == 'neg': r = -v[0] % m
    elif op == 'half': r = v[0] * pow(2, -1, m) % m
    elif op == 'inv': r = pow(v[0], -1, m) if v[0] % m else 0
    elif op == 'pow': r = pow(v[0], v[1], m)
    elif op == 'qr': r = 1 if v[0] % m == 0 or pow(v[0], (m - 1) // 2, m) == 1 else 0
    elif op == 'prime': r = 1 if is_prime(m) else 0
    print(hex(r))
";

    /// Test values `< m`: extreme and random.
    fn values<const L: usize>(m: &[u64; L], rng: &mut Rng) -> Vec<[u64; L]> {
        let mut one = [0u64; L];
        one[0] = 1;
        let mut two = one;
        two[0] = 2;
        let mut m1 = *m;
        m1[0] -= 1;
        let mut m2 = *m;
        m2[0] -= 2;
        let mut v = vec![[0u64; L], one, two, m1, m2];
        let top = 64 - m[L - 1].leading_zeros();
        let mut n = 0;
        while n < 24 {
            let mut x: [u64; L] = core::array::from_fn(|_| rng.next());
            x[L - 1] &= if top == 64 { u64::MAX } else { (1 << top) - 1 };
            if n % 6 == 0 {
                for w in &mut x[..L - 1] {
                    *w = u64::MAX;
                }
            }
            let mut bw = 0;
            for (&a, &b) in x.iter().zip(m) {
                (_, bw) = sbb(a, b, bw);
            }
            if bw == 1 {
                v.push(x);
                n += 1;
            }
        }
        v
    }

    /// Runs all checks for the modulus `m`; `prime`: `m` is prime
    /// (inverse and square root checked).
    fn check<const L: usize>(m: [u64; L], prime: bool, rng: &mut Rng) {
        let f = Field::new(m);
        let mh = words_hex(&m);
        let vals = values(&m, rng);
        let mut input = String::new();
        let mut got: Vec<(String, String)> = Vec::new();
        let mut q = |op: &str, args: &[&[u64]], r: String| {
            input.push_str(&format!("{op} {mh} {L}"));
            for a in args {
                input.push_str(&format!(" {}", words_hex(a)));
            }
            input.push('\n');
            got.push((
                format!(
                    "{op} {}",
                    args.iter()
                        .map(|a| words_hex(a))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
                r,
            ));
        };
        q("prime", &[], if prime { "0x1".into() } else { "?".into() });
        for (i, a) in vals.iter().enumerate() {
            let b = &vals[(i * 7 + 3) % vals.len()];
            q("mul", &[a, b], words_hex(&f.mul(a, b)));
            q("mul", &[a, a], words_hex(&f.sqr(a)));
            q("add", &[a, b], words_hex(&f.add(a, b)));
            q("sub", &[a, b], words_hex(&f.sub(a, b)));
            q("neg", &[a], words_hex(&f.neg(a)));
            q("half", &[a], words_hex(&f.half(a)));
            q("enter", &[a], words_hex(&f.enter(a)));
            q("leave", &[a], words_hex(&f.leave(a)));
            let e = [b[0], b[L - 1]];
            q(
                "pow",
                &[a, &e],
                words_hex(&f.leave(&f.pow_public(&f.enter(a), &e))),
            );
            if prime {
                q("inv", &[a], words_hex(&f.leave(&f.inv(&f.enter(a)))));
                let (ok, r) = f.sqrt(&f.enter(a));
                q("qr", &[a], format!("0x{}", ok & 1));
                if ok != 0 {
                    assert_eq!(f.leave(&f.sqr(&r)), *a, "root of {}", words_hex(a));
                }
            }
            assert_eq!(f.lt_modulus(a), u64::MAX);
        }
        assert_eq!(f.lt_modulus(&m), 0);
        assert_eq!(
            f.leave(&f.rr()),
            f.enter(&{
                let mut one = [0u64; L];
                one[0] = 1;
                one
            })
        );
        assert_eq!(m[0].wrapping_mul(f.n0), u64::MAX, "n0 = −m⁻¹ mod 2⁶⁴");
        let want = python(SCRIPT, &input);
        assert_eq!(want.len(), got.len());
        for ((what, g), w) in got.iter().zip(&want) {
            if g != "?" {
                assert_eq!(g, &norm_hex(w), "{mh}: {what}");
            } else {
                assert_eq!(w, "0x0", "{mh} declared non-prime");
            }
        }
    }

    #[test]
    fn proof_curve_fields() {
        let mut rng = Rng(0x0123_4567_89ab_cdef);
        check(crate::ec::curves::P256.p, true, &mut rng);
        check(crate::ec::curves::P256.n, true, &mut rng);
        check(crate::ec::curves::P384.p, true, &mut rng);
        check(crate::ec::curves::P384.n, true, &mut rng);
        check(crate::curve25519::scalar_order(), true, &mut rng);
        check(crate::curve448::scalar_order(), true, &mut rng);
    }

    #[test]
    fn proof_generic_odd_moduli() {
        let mut rng = Rng(0xfeed_beef_dead_cafe);
        for _ in 0..4 {
            let mut m4: [u64; 4] = core::array::from_fn(|_| rng.next());
            m4[0] |= 1;
            m4[3] |= 1 << 63;
            check(m4, false, &mut rng);
            let mut m6: [u64; 6] = core::array::from_fn(|_| rng.next());
            m6[0] |= 1;
            m6[5] |= 1 << 62;
            check(m6, false, &mut rng);
            let mut m7: [u64; 7] = core::array::from_fn(|_| rng.next());
            m7[0] |= 1;
            m7[6] >>= 2;
            check(m7, false, &mut rng);
        }
    }
}

/// Parameters of P-256 and P-384 (`a = −3`): `p` and `n` prime, `G` on the
/// curve and of exact order `n`, cofactor 1 (Hasse bound), non-singular
/// curve; `p ≡ 3 mod 4` (square root by exponentiation).
#[cfg(test)]
mod parameter_proofs {
    use crate::testkit::{CURVE_SCRIPT, python, words_hex};

    #[test]
    fn proof_nist_curve_parameters() {
        let mut input = String::new();
        let line = |p: &[u64], b: &[u64], gx: &[u64], gy: &[u64], n: &[u64], h: u32| {
            format!(
                "w {} -0x3 {} {} {} {} {h:#x}\n",
                words_hex(p),
                words_hex(b),
                words_hex(gx),
                words_hex(gy),
                words_hex(n)
            )
        };
        let (c1, c2) = (&crate::ec::curves::P256, &crate::ec::curves::P384);
        // Cofactor 1 is assumed by the code (no cofactor multiplication in
        // ECDH or point validation): the proof checks it.
        input.push_str(&line(&c1.p, &c1.b, &c1.gx, &c1.gy, &c1.n, 1));
        input.push_str(&line(&c2.p, &c2.b, &c2.gx, &c2.gy, &c2.n, 1));
        assert_eq!(python(CURVE_SCRIPT, &input), ["ok", "ok"]);
        assert_eq!(c1.p.first().map(|w| w & 3), Some(3));
        assert_eq!(c2.p.first().map(|w| w & 3), Some(3));
    }
}
