//! `BIGNUM` arithmetic used by OpenSSH (`ssh-keygen`, `ssh`): `BN_add`,
//! `BN_add_word`, `BN_mod_word`, `BN_lshift`, `BN_rshift`, `BN_set_bit`,
//! `BN_is_negative`, `BN_rand`, `BN_is_prime_ex`, `BN_print_fp`.
//!
//! All of it is `crypto_core::bignum`: constant time with respect to the
//! values (shift counts, bit indexes and divisor sizes are public;
//! decisions.md §1.28), except `BN_is_prime_ex`, variable-time like every
//! primality test, and `BN_print_fp`, whose output reveals the value.
//!
//! Bound (anti-DoS): operands and results of at most
//! `crypto_core::bignum::MAX_BYTES` (32768 bits), as the rest of the
//! module; OpenSSL has no such limit.

use core::ffi::{CStr, c_int, c_ulong, c_void};

use crypto_core::bignum::{self, CtInt, Operand, TopBits};

use super::{Bignum, BnCtx, LIB_BN, bn, put};
use crate::err::raise;
use crate::ffi;

/// `BN_R_BIGNUM_TOO_LONG`.
const BN_R_BIGNUM_TOO_LONG: c_int = 114;
/// `BN_R_BITS_TOO_SMALL`.
const BN_R_BITS_TOO_SMALL: c_int = 118;
/// `BN_R_INVALID_SHIFT`.
const BN_R_INVALID_SHIFT: c_int = 119;

/// Stores a result of `crypto_core::bignum` into `r`: 1, or 0 with
/// "bignum too long" if the core refused the size.
///
/// # Safety
///
/// `r`: null or a valid, exclusive `BIGNUM`, not borrowed elsewhere.
unsafe fn finish(r: *mut Bignum, v: Result<CtInt, crypto_core::Error>, func: &CStr) -> c_int {
    let Ok(v) = v else {
        raise!(LIB_BN, BN_R_BIGNUM_TOO_LONG, func);
        return 0;
    };
    // SAFETY: contract forwarded.
    c_int::from(unsafe { put(r, Bignum::from_ct(&v)) })
}

/// `BN_is_negative`.
///
/// # Safety
///
/// `b`: null or a valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_is_negative(b: *const Bignum) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || c_int::from(unsafe { super::is_negative(b) }))
}

/// `BN_add`: `r = a + b` (constant time; `r` may alias `a` or `b`).
///
/// # Safety
///
/// `r`, `a`, `b`: valid `BIGNUM`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_add(r: *mut Bignum, a: *const Bignum, b: *const Bignum) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or live objects handed
        // out by this library (C contract); (b) valid for the whole object;
        // (c) shared borrows, released before `r` is written.
        let v = match (unsafe { bn(a) }, unsafe { bn(b) }) {
            (Some(x), Some(y)) => bignum::add(x.operand(), y.operand()),
            _ => return 0,
        };
        // SAFETY: `r` valid and exclusive (contract); `a` / `b` no longer
        // borrowed.
        unsafe { finish(r, v, c"BN_add") }
    })
}

/// `BN_add_word`: `a += w` (signed `a`, constant time).
///
/// # Safety
///
/// `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_add_word(a: *mut Bignum, w: c_ulong) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) null (gives `None`) or a live object (C contract); (b)
        // valid; (c) shared borrow, released before `a` is written.
        let Some(x) = (unsafe { bn(a) }) else {
            return 0;
        };
        let v = bignum::add(
            x.operand(),
            Operand {
                magnitude: &w.to_be_bytes(),
                negative: false,
            },
        );
        // SAFETY: `a` valid and exclusive (contract), no longer borrowed.
        unsafe { finish(a, v, c"BN_add_word") }
    })
}

/// `BN_mod_word`: `|a| mod w`; `(BN_ULONG)-1` if `w` is 0 (constant time
/// with respect to `a` and `w`).
///
/// # Safety
///
/// `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_mod_word(a: *const Bignum, w: c_ulong) -> c_ulong {
    ffi::guard(c_ulong::MAX, || {
        // SAFETY: (a) null (gives `None`) or a live object (C contract); (b)
        // valid; (c) shared borrow during the call.
        let Some(x) = (unsafe { bn(a) }) else {
            return c_ulong::MAX;
        };
        let positive = |magnitude| Operand {
            magnitude,
            negative: false,
        };
        match bignum::div_rem(positive(&x.mag), positive(&w.to_be_bytes())) {
            // The remainder is below `w`: it fits in one word.
            Ok((_, r)) => r
                .magnitude()
                .iter()
                .fold(0, |acc, &b| (acc << 8) | c_ulong::from(b)),
            Err(_) => c_ulong::MAX,
        }
    })
}

/// Declares the shifts.
macro_rules! shifts {
    ($($(#[$d:meta])* $name:ident, $func:expr => $op:path;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `r`, `a`: valid `BIGNUM`s (possibly the same).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(r: *mut Bignum, a: *const Bignum, n: c_int) -> c_int {
            ffi::guard(0, || {
                let Ok(n) = usize::try_from(n) else {
                    raise!(LIB_BN, BN_R_INVALID_SHIFT, $func);
                    return 0;
                };
                // SAFETY: (a) null (gives `None`) or a live object (C
                // contract); (b) valid; (c) shared borrow, released before
                // `r` is written.
                let Some(x) = (unsafe { bn(a) }) else {
                    return 0;
                };
                let v = $op(x.operand(), n);
                // SAFETY: `r` valid and exclusive (contract), `a` no longer
                // borrowed.
                unsafe { finish(r, v, $func) }
            })
        }
    )+};
}

shifts! {
    /// `BN_lshift`: `r = a·2^n` (negative `n`: "invalid shift").
    BN_lshift, c"BN_lshift" => bignum::shl;
    /// `BN_rshift`: `r = trunc(a / 2^n)` (negative `n`: "invalid shift").
    BN_rshift, c"BN_rshift" => bignum::shr;
}

/// `BN_set_bit`: sets bit `n` of the absolute value.
///
/// # Safety
///
/// `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_set_bit(a: *mut Bignum, n: c_int) -> c_int {
    ffi::guard(0, || {
        let Ok(n) = usize::try_from(n) else {
            return 0;
        };
        // SAFETY: (a) null (gives `None`) or a live object (C contract); (b)
        // valid; (c) shared borrow, released before `a` is written.
        let Some(x) = (unsafe { bn(a) }) else {
            return 0;
        };
        let v = bignum::set_bit(x.operand(), n);
        // SAFETY: `a` valid and exclusive (contract), no longer borrowed.
        unsafe { finish(a, v, c"BN_set_bit") }
    })
}

/// `BN_rand`: random integer of `bits` bits (`top` -1: any top bits, 0:
/// top bit set, 1: two top bits set; `bottom` non-zero: odd), from the
/// private generator of `crypto-core`.
///
/// # Safety
///
/// `rnd`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_rand(
    rnd: *mut Bignum,
    bits: c_int,
    top: c_int,
    bottom: c_int,
) -> c_int {
    ffi::guard(0, || {
        // OpenSSL reads any `top` above 0 as "two top bits", any negative
        // value as "any".
        let top = match top {
            ..0 => TopBits::Any,
            0 => TopBits::One,
            _ => TopBits::Two,
        };
        let v = match usize::try_from(bits) {
            Ok(n) => bignum::random(n, top, bottom != 0),
            Err(_) => Err(crypto_core::Error::InvalidParameter),
        };
        if matches!(v, Err(crypto_core::Error::InvalidParameter)) {
            raise!(LIB_BN, BN_R_BITS_TOO_SMALL, c"bnrand");
            return 0;
        }
        // SAFETY: `rnd` valid and exclusive (contract).
        unsafe { finish(rnd, v, c"BN_rand") }
    })
}

/// `BN_is_prime_ex`: 1 (probably prime), 0 (composite, or at most 1), -1
/// on error. At least 64 Miller–Rabin rounds (128 above 2048 bits),
/// whatever `nchecks`, as OpenSSL. `ctx` is not needed; `cb` is not called
/// (no `BN_GENCB` can be created with this library).
///
/// # Safety
///
/// `p`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_is_prime_ex(
    p: *const Bignum,
    nchecks: c_int,
    _ctx: *mut BnCtx,
    _cb: *mut c_void,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) null (gives `None`) or a live object (C contract); (b)
        // valid; (c) shared borrow during the call.
        let Some(x) = (unsafe { bn(p) }) else {
            return -1;
        };
        if x.neg {
            return 0;
        }
        // The core caps nothing: a caller-chosen count is bounded here.
        let rounds = usize::try_from(nchecks).unwrap_or(0).min(256);
        match bignum::is_probable_prime(&x.mag, rounds) {
            Ok(r) => c_int::from(r),
            Err(_) => {
                raise!(LIB_BN, BN_R_BIGNUM_TOO_LONG, c"BN_is_prime_ex");
                -1
            }
        }
    })
}

/// `BN_print_fp`: [`BN_print`](super::BN_print) to a `FILE *`.
///
/// # Safety
///
/// `fp`: null or an open `FILE *`; `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_print_fp(fp: *mut crate::bio::CFile, a: *const Bignum) -> c_int {
    ffi::guard(0, || {
        let print = |b| {
            // SAFETY: `b`: live BIO given by `with_fp`; `a` valid (contract).
            unsafe { super::BN_print(b, a) }
        };
        // SAFETY: `fp` null or open (contract).
        unsafe { crate::bio::with_fp(fp, print) }.unwrap_or(0)
    })
}
