//! `BIGNUM`: integer container for exchanges with `EVP_PKEY_get_bn_param`,
//! `OSSL_PARAM` and callers (binary, hexadecimal, decimal conversion),
//! and the arithmetic used by libssh / libfido2 (`BN_sub`, `BN_div`,
//! `BN_cmp`, `BN_is_bit_set`, `BN_CTX_*`; decisions.md §1.28) and OpenSSH
//! ([`arith`]).
//!
//! The arithmetic and the comparisons are those of
//! `crypto_core::bignum`, in constant time with respect to the values
//! (only the byte lengths, which are public, matter); this module only
//! translates. Results are stored without leading zero bytes (like
//! OpenSSL's `bn_correct_top`): the trimming reveals the byte length of
//! the result, which `BN_num_bytes` exposes anyway. Conversions and
//! printing (`BN_bn2hex`, `BN_bn2dec`, `BN_print`) are variable-time:
//! their output reveals the value. `BN_FLG_CONSTTIME` is accepted and
//! changes nothing (everything is constant-time already).
//!
//! The content (often secret: private scalar) is wiped on free and on
//! every replacement.

use core::ffi::{c_char, c_int, c_uchar, c_ulong, c_void};

use crate::ffi;

pub mod arith;

/// Integer (`BIGNUM`): minimal big-endian absolute value (empty for 0) and
/// sign.
#[derive(Clone, Default)]
pub struct Bignum {
    /// Absolute value, without leading zeros.
    mag: Vec<u8>,
    /// Negative.
    neg: bool,
}

impl Bignum {
    /// Positive integer with big-endian value `be`.
    fn from_be(be: &[u8]) -> Self {
        let start = be.iter().position(|&b| b != 0).unwrap_or(be.len());
        Self {
            mag: be.get(start..).unwrap_or(&[]).to_vec(),
            neg: false,
        }
    }

    /// Replaces the value (the old one is wiped).
    fn assign(&mut self, other: Self) {
        wipe(&mut self.mag);
        *self = other;
    }

    /// Number of significant bits.
    fn bits(&self) -> usize {
        match self.mag.first() {
            Some(&top) => self.mag.len() * 8 - top.leading_zeros() as usize,
            None => 0,
        }
    }

    /// Operand of `crypto_core::bignum`.
    fn operand(&self) -> crypto_core::bignum::Operand<'_> {
        crypto_core::bignum::Operand {
            magnitude: &self.mag,
            negative: self.neg,
        }
    }

    /// Result of `crypto_core::bignum` (leading zeros trimmed).
    fn from_ct(v: &crypto_core::bignum::CtInt) -> Self {
        let mut b = Self::from_be(v.magnitude());
        b.neg = v.is_negative() && !b.mag.is_empty();
        b
    }
}

impl Drop for Bignum {
    fn drop(&mut self) {
        wipe(&mut self.mag);
    }
}

/// Wipes a buffer.
fn wipe(v: &mut [u8]) {
    // SAFETY: local slice valid over `v.len()` bytes.
    unsafe { crate::mem::cleanse(v.as_mut_ptr(), v.len()) };
}

/// Wipes a byte vector (copies of secret values).
pub(crate) fn wipe_vec(v: &mut Vec<u8>) {
    wipe(v.as_mut_slice());
}

/// Integer from a C pointer.
///
/// # Safety
///
/// `p`: null or a `BIGNUM` valid for `'a`.
unsafe fn bn<'a>(p: *const Bignum) -> Option<&'a Bignum> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// Big-endian absolute value of a `BIGNUM` (`None` if null).
///
/// # Safety
///
/// `p`: null or a valid `BIGNUM`.
pub(crate) unsafe fn magnitude(p: *const Bignum) -> Option<Vec<u8>> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { bn(p) }.map(|b| b.mag.clone())
}

/// Negative sign of a `BIGNUM` (`BN_to_ASN1_INTEGER`).
///
/// # Safety
///
/// `p`: null or a valid `BIGNUM`.
pub(crate) unsafe fn is_negative(p: *const Bignum) -> bool {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { bn(p) }.is_some_and(|b| b.neg)
}

/// Stores the big-endian value `be` into `*out` (allocated if null).
///
/// # Safety
///
/// `out`: writable; `*out` null or a valid `BIGNUM`.
pub(crate) unsafe fn store(out: *mut *mut Bignum, be: &[u8]) -> bool {
    if out.is_null() {
        return false;
    }
    // SAFETY: `out` non-null, readable (contract).
    let cur = unsafe { out.read_unaligned() };
    // SAFETY: `*out` null or a valid, exclusive `BIGNUM` (contract).
    match unsafe { ffi::handle_mut(cur) } {
        Some(b) => b.assign(Bignum::from_be(be)),
        // SAFETY: `out` writable (contract).
        None => unsafe { ffi::set(out, ffi::into_raw(Bignum::from_be(be))) },
    }
    true
}

/// Makes `p` negative (non-zero only), for `ASN1_INTEGER_to_BN`.
///
/// # Safety
///
/// `p`: null or a valid, exclusive `BIGNUM`.
pub(crate) unsafe fn set_negative(p: *mut Bignum) {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    if let Some(b) = unsafe { ffi::handle_mut(p) } {
        b.neg = !b.mag.is_empty();
    }
}

/// `BN_new`.
#[unsafe(no_mangle)]
pub extern "C" fn BN_new() -> *mut Bignum {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(Bignum::default()))
}

/// `BN_free` (the value is wiped).
///
/// # Safety
///
/// `a`: null or a `BIGNUM` from [`BN_new`], not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_free(a: *mut Bignum) {
    // SAFETY: (a)–(b) `a`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// `BN_clear_free`.
///
/// # Safety
///
/// See [`BN_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_clear_free(a: *mut Bignum) {
    crate::ffi::guard((), || {
        // SAFETY: (a)–(b) `a`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { BN_free(a) }
    })
}

/// `BN_clear`: zero value (the old one is wiped).
///
/// # Safety
///
/// `a`: null or a valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_clear(a: *mut Bignum) {
    ffi::guard((), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(b) = unsafe { ffi::handle_mut(a) } {
            b.assign(Bignum::default());
        }
    });
}

/// `BN_zero_ex` (`BN_zero` macro): zero value.
///
/// # Safety
///
/// `a`: null or a valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_zero_ex(a: *mut Bignum) {
    crate::ffi::guard((), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `BN_clear`.
        unsafe { BN_clear(a) }
    })
}

/// `BN_dup`.
///
/// # Safety
///
/// `a`: null or a valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_dup(a: *const Bignum) -> *mut Bignum {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { bn(a) }.map_or(core::ptr::null_mut(), |b| ffi::into_raw(b.clone()))
    })
}

/// `BN_copy`: `a` receives the value of `b`; returns `a`.
///
/// # Safety
///
/// `a`, `b`: valid `BIGNUM`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_copy(a: *mut Bignum, b: *const Bignum) -> *mut Bignum {
    ffi::guard(core::ptr::null_mut(), || {
        if core::ptr::eq(a, b) {
            return a;
        }
        // SAFETY: (a) `b`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(v) = (unsafe { bn(b) }).cloned() else {
            return core::ptr::null_mut();
        };
        // SAFETY: contract forwarded; `a` distinct from `b`.
        match unsafe { ffi::handle_mut(a) } {
            Some(dst) => {
                dst.assign(v);
                a
            }
            None => core::ptr::null_mut(),
        }
    })
}

/// `BN_num_bits`.
///
/// # Safety
///
/// `a`: null or a valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_num_bits(a: *const Bignum) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { bn(a) }.map_or(0, |b| c_int::try_from(b.bits()).unwrap_or(c_int::MAX))
    })
}

/// `BN_is_zero`.
///
/// # Safety
///
/// `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_is_zero(a: *const Bignum) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(unsafe { bn(a) }.is_some_and(|b| b.mag.is_empty()))
    })
}

/// `BN_is_one`.
///
/// # Safety
///
/// `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_is_one(a: *const Bignum) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(unsafe { bn(a) }.is_some_and(|b| !b.neg && b.mag == [1]))
    })
}

/// `BN_cmp`: -1, 0 or 1.
///
/// # Safety
///
/// `a`, `b`: valid `BIGNUM`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_cmp(a: *const Bignum, b: *const Bignum) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let (Some(x), Some(y)) = (unsafe { bn(a) }, unsafe { bn(b) }) else {
            return 0;
        };
        let o = crypto_core::bignum::cmp(x.operand(), y.operand());
        o as c_int
    })
}

/// `BN_ucmp`: comparison of absolute values.
///
/// # Safety
///
/// `a`, `b`: valid `BIGNUM`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_ucmp(a: *const Bignum, b: *const Bignum) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match (unsafe { bn(a) }, unsafe { bn(b) }) {
            // OpenSSL returns the difference of the word counts (public
            // lengths) when they differ, otherwise -1 / 0 / 1.
            (Some(x), Some(y)) => {
                let wx = c_int::try_from(x.mag.len().div_ceil(8)).unwrap_or(c_int::MAX);
                let wy = c_int::try_from(y.mag.len().div_ceil(8)).unwrap_or(c_int::MAX);
                if wx != wy {
                    wx - wy
                } else {
                    crypto_core::bignum::cmp_magnitude(&x.mag, &y.mag) as c_int
                }
            }
            _ => 0,
        }
    })
}

/// `BN_set_word`.
///
/// # Safety
///
/// `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_set_word(a: *mut Bignum, w: c_ulong) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        match unsafe { ffi::handle_mut(a) } {
            Some(b) => {
                b.assign(Bignum::from_be(&w.to_be_bytes()));
                1
            }
            None => 0,
        }
    })
}

/// `BN_get_word` (`ULONG_MAX` if the value does not fit).
///
/// # Safety
///
/// `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_get_word(a: *const Bignum) -> c_ulong {
    ffi::guard(c_ulong::MAX, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(b) = (unsafe { bn(a) }) else {
            return c_ulong::MAX;
        };
        if b.mag.len() > size_of::<c_ulong>() {
            return c_ulong::MAX;
        }
        b.mag
            .iter()
            .fold(0, |acc, &x| (acc << 8) | c_ulong::from(x))
    })
}

/// `BN_bn2bin`: minimal big-endian absolute value; returns its length.
///
/// # Safety
///
/// `a`: valid `BIGNUM`; `to`: `BN_num_bytes(a)` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_bn2bin(a: *const Bignum, to: *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(b) = (unsafe { bn(a) }) else {
            return -1;
        };
        // SAFETY: `to`: `mag.len()` writable bytes (contract).
        if !unsafe { ffi::write(to, &b.mag) } {
            return -1;
        }
        c_int::try_from(b.mag.len()).unwrap_or(-1)
    })
}

/// Writes `b` over `tolen` bytes (big- or little-endian).
///
/// # Safety
///
/// `to`: `tolen` writable bytes.
unsafe fn pad(b: &Bignum, to: *mut c_uchar, tolen: c_int, little: bool) -> c_int {
    let Ok(n) = usize::try_from(tolen) else {
        return -1;
    };
    if b.mag.len() > n {
        return -1;
    }
    let mut out = vec![0u8; n];
    if let Some(dst) = out.get_mut(n - b.mag.len()..) {
        dst.copy_from_slice(&b.mag);
    }
    if little {
        out.reverse();
    }
    // SAFETY: `to`: `n` writable bytes (contract).
    let ok = unsafe { ffi::write(to, &out) };
    wipe(&mut out);
    if ok { tolen } else { -1 }
}

/// Declares the conversions to a fixed-size buffer.
macro_rules! pad_fns {
    ($($(#[$d:meta])* $name:ident => $little:expr;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `a`: valid `BIGNUM`; `to`: `tolen` writable bytes.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(a: *const Bignum, to: *mut c_uchar, tolen: c_int) -> c_int {
            ffi::guard(-1, || {
                // SAFETY: (a) `a`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to it
                // during the call.
                match unsafe { bn(a) } {
                    // SAFETY: (a)–(c) the pointer arguments come unchanged from
                    // this function's caller: its `# Safety` contract (pointers
                    // null or valid for their lengths, exclusive access for the
                    // call) covers that of `pad`.
                    Some(b) => unsafe { pad(b, to, tolen, $little) },
                    None => -1,
                }
            })
        }
    )+};
}

pad_fns! {
    /// `BN_bn2binpad`: big-endian over `tolen` bytes (-1 if too short).
    BN_bn2binpad => false;
    /// `BN_bn2lebinpad`: little-endian.
    BN_bn2lebinpad => true;
    /// `BN_bn2nativepad`: native order.
    BN_bn2nativepad => cfg!(target_endian = "little");
}

/// Reads `len` bytes as a positive integer into `ret` (allocated if null).
///
/// # Safety
///
/// `s`: `len` readable bytes; `ret`: null or a valid `BIGNUM`.
unsafe fn from_bytes(s: *const c_uchar, len: c_int, ret: *mut Bignum, little: bool) -> *mut Bignum {
    let Ok(n) = usize::try_from(len) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `n` readable bytes (contract).
    let Some(bytes) = (unsafe { ffi::bytes(s, n) }) else {
        return core::ptr::null_mut();
    };
    let mut be = bytes.to_vec();
    if little {
        be.reverse();
    }
    let v = Bignum::from_be(&be);
    wipe(&mut be);
    // SAFETY: `ret` null or a valid, exclusive `BIGNUM` (contract).
    match unsafe { ffi::handle_mut(ret) } {
        Some(b) => {
            b.assign(v);
            ret
        }
        None => ffi::into_raw(v),
    }
}

/// Declares the conversions from a buffer.
macro_rules! from_fns {
    ($($(#[$d:meta])* $name:ident => $little:expr;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `s`: `len` readable bytes; `ret`: null or a valid `BIGNUM`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(s: *const c_uchar, len: c_int, ret: *mut Bignum) -> *mut Bignum {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `from_bytes`.
            ffi::guard(core::ptr::null_mut(), || unsafe { from_bytes(s, len, ret, $little) })
        }
    )+};
}

from_fns! {
    /// `BN_bin2bn`: big-endian.
    BN_bin2bn => false;
    /// `BN_lebin2bn`: little-endian.
    BN_lebin2bn => true;
    /// `BN_native2bn`: native order.
    BN_native2bn => cfg!(target_endian = "little");
}

/// C string allocated by `CRYPTO_malloc` (to be freed by `OPENSSL_free`).
fn c_string(s: &str) -> *mut c_char {
    let bytes = s.as_bytes();
    // SAFETY: C allocation without precondition.
    let p =
        unsafe { crate::mem::CRYPTO_malloc(bytes.len() + 1, core::ptr::null(), 0) }.cast::<u8>();
    if p.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `p`: `len + 1` writable bytes, allocated above.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()) };
    let end = p.wrapping_add(bytes.len());
    // SAFETY: likewise, last byte of the allocation.
    unsafe { end.write(0) };
    p.cast()
}

/// `BN_bn2hex`: uppercase hexadecimal ("0" for zero, "-" for a negative),
/// to be freed by `OPENSSL_free`.
///
/// # Safety
///
/// `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_bn2hex(a: *const Bignum) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(b) = (unsafe { bn(a) }) else {
            return core::ptr::null_mut();
        };
        if b.mag.is_empty() {
            return c_string("0");
        }
        let mut s = String::with_capacity(b.mag.len() * 2 + 1);
        if b.neg {
            s.push('-');
        }
        for x in &b.mag {
            s.push_str(&format!("{x:02X}"));
        }
        c_string(&s)
    })
}

/// `BN_bn2dec`: decimal, to be freed by `OPENSSL_free`.
///
/// # Safety
///
/// `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_bn2dec(a: *const Bignum) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(b) = (unsafe { bn(a) }) else {
            return core::ptr::null_mut();
        };
        // Repeated division by 10 of the big-endian value.
        let mut n = b.mag.clone();
        let mut digits = Vec::new();
        while n.iter().any(|&x| x != 0) {
            let mut rem = 0u32;
            for x in &mut n {
                let cur = (rem << 8) | u32::from(*x);
                *x = u8::try_from(cur / 10).unwrap_or(0);
                rem = cur % 10;
            }
            digits.push(b'0' + u8::try_from(rem).unwrap_or(0));
        }
        wipe(&mut n);
        if digits.is_empty() {
            digits.push(b'0');
        } else if b.neg {
            digits.push(b'-');
        }
        digits.reverse();
        c_string(core::str::from_utf8(&digits).unwrap_or("0"))
    })
}

/// `BN_hex2bn`: reads the leading hexadecimal of `str_` ("-" sign
/// allowed); returns the number of characters read (0 on failure).
///
/// # Safety
///
/// `a`: null or writable (`*a` null or a valid `BIGNUM`); `str_`: valid C
/// string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_hex2bn(a: *mut *mut Bignum, str_: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: valid C string (contract).
        let Some(s) = (unsafe { ffi::cstr(str_) }) else {
            return 0;
        };
        let (neg, rest) = match s.split_first() {
            Some((b'-', r)) => (true, r),
            _ => (false, s),
        };
        let nd = rest.iter().take_while(|c| c.is_ascii_hexdigit()).count();
        if nd == 0 {
            return 0;
        }
        let digits = rest.get(..nd).unwrap_or(&[]);
        let mut be = Vec::with_capacity(nd.div_ceil(2));
        let odd = nd % 2 == 1;
        let val = |c: u8| {
            (c as char)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
                .unwrap_or(0)
        };
        let mut it = digits.iter().copied();
        if odd {
            be.push(it.next().map_or(0, val));
        }
        while let (Some(h), Some(l)) = (it.next(), it.next()) {
            be.push((val(h) << 4) | val(l));
        }
        let mut v = Bignum::from_be(&be);
        wipe(&mut be);
        v.neg = neg && !v.mag.is_empty();
        if !a.is_null() {
            // SAFETY: `a` non-null, readable (contract).
            let cur = unsafe { a.read_unaligned() };
            // SAFETY: `*a` null or a valid `BIGNUM` (contract).
            match unsafe { ffi::handle_mut(cur) } {
                Some(b) => b.assign(v),
                // SAFETY: `a` writable (contract).
                None => unsafe { ffi::set(a, ffi::into_raw(v)) },
            }
        }
        c_int::try_from(nd + usize::from(neg)).unwrap_or(0)
    })
}

// ---------------------------------------------------------------------------
// Helpers for the other modules (EC, RSA, ECDSA_SIG objects)
// ---------------------------------------------------------------------------

/// New positive `BIGNUM` of big-endian value `be` (one owner).
pub(crate) fn new_from_be(be: &[u8]) -> *mut Bignum {
    ffi::into_raw(Bignum::from_be(be))
}

/// Value of a `BIGNUM`: (big-endian magnitude, negative); `None` if null.
///
/// # Safety
///
/// `p`: null or a valid `BIGNUM`.
pub(crate) unsafe fn value(p: *const Bignum) -> Option<(Vec<u8>, bool)> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { bn(p) }.map(|b| (b.mag.clone(), b.neg && !b.mag.is_empty()))
}

/// Sets the value of an existing `BIGNUM` (positive, big-endian `be`);
/// `false` if `p` is null.
///
/// # Safety
///
/// `p`: null or a valid, exclusive `BIGNUM`.
pub(crate) unsafe fn set_be(p: *mut Bignum, be: &[u8]) -> bool {
    // SAFETY: contract forwarded.
    unsafe { put(p, Bignum::from_be(be)) }
}

/// Owned `BIGNUM` pointer (freed, value wiped, on drop): members of `RSA`,
/// `EC_KEY` and `ECDSA_SIG` objects handed out by `get0` accessors.
pub(crate) struct OwnedBn(*mut Bignum);

// SAFETY: the pointed object is only read through shared accessors after
// construction (`get0`) or mutated under the C API's exclusive-use rule;
// `Bignum` itself is `Send + Sync`.
unsafe impl Send for OwnedBn {}
// SAFETY: see `Send`.
unsafe impl Sync for OwnedBn {}

impl OwnedBn {
    /// Takes ownership of `p` (null: `None`).
    pub(crate) fn adopt(p: *mut Bignum) -> Option<Self> {
        (!p.is_null()).then_some(Self(p))
    }

    /// New positive value.
    pub(crate) fn from_be(be: &[u8]) -> Self {
        Self(new_from_be(be))
    }

    /// New value with big-endian magnitude `be` and sign `neg` (zero is
    /// never negative).
    pub(crate) fn from_signed_be(be: &[u8], neg: bool) -> Self {
        let mut b = Bignum::from_be(be);
        b.neg = neg && !b.mag.is_empty();
        Self(ffi::into_raw(b))
    }

    /// C pointer (still owned).
    pub(crate) fn as_ptr(&self) -> *mut Bignum {
        self.0
    }

    /// Big-endian magnitude and sign.
    pub(crate) fn value(&self) -> (Vec<u8>, bool) {
        // SAFETY: owned, live object (type invariant).
        unsafe { value(self.0) }.unwrap_or_default()
    }
}

impl Drop for OwnedBn {
    fn drop(&mut self) {
        // SAFETY: (a)–(b) allocated by this library, owned (type invariant);
        // (c) not used afterwards.
        unsafe { ffi::free(self.0) };
    }
}

// ---------------------------------------------------------------------------
// Arithmetic (constant time, decisions.md §1.28)
// ---------------------------------------------------------------------------

/// `ERR_LIB_BN`.
const LIB_BN: c_int = 3;
/// `BN_R_DIV_BY_ZERO`.
const BN_R_DIV_BY_ZERO: c_int = 103;

/// Stores `v` into the `BIGNUM` `p` (no-op if null).
///
/// # Safety
///
/// `p`: null or a valid, exclusive `BIGNUM`, not borrowed elsewhere.
unsafe fn put(p: *mut Bignum, v: Bignum) -> bool {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call: inputs were copied before.
    match unsafe { ffi::handle_mut(p) } {
        Some(b) => {
            b.assign(v);
            true
        }
        None => false,
    }
}

/// `BN_sub`: `r = a − b` (constant time; `r` may alias `a` or `b`).
///
/// # Safety
///
/// `r`, `a`, `b`: valid `BIGNUM`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_sub(r: *mut Bignum, a: *const Bignum, b: *const Bignum) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or live objects handed
        // out by this library (C contract); (b) valid for the whole object;
        // (c) shared borrows, released before `r` is written.
        let res = match (unsafe { bn(a) }, unsafe { bn(b) }) {
            (Some(x), Some(y)) => crypto_core::bignum::sub(x.operand(), y.operand()),
            _ => return 0,
        };
        let Ok(v) = res else {
            return 0;
        };
        // SAFETY: `r` valid and exclusive (contract); `a` / `b` no longer
        // borrowed.
        c_int::from(unsafe { put(r, Bignum::from_ct(&v)) })
    })
}

/// `BN_div`: `dv = trunc(m / d)`, `rem = m − dv·d` (each optional; constant
/// time). Division by zero: 0 with `BN_R_DIV_BY_ZERO`.
///
/// # Safety
///
/// `dv`, `rem`: null or valid `BIGNUM`s; `m`, `d`: valid `BIGNUM`s;
/// `ctx`: ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_div(
    dv: *mut Bignum,
    rem: *mut Bignum,
    m: *const Bignum,
    d: *const Bignum,
    _ctx: *mut BnCtx,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `m`, `d`: null (gives `None`) or live objects handed
        // out by this library (C contract); (b) valid for the whole object;
        // (c) shared borrows, released before the outputs are written.
        let res = match (unsafe { bn(m) }, unsafe { bn(d) }) {
            (Some(x), Some(y)) => crypto_core::bignum::div_rem(x.operand(), y.operand()),
            _ => return 0,
        };
        let Ok((q, r)) = res else {
            crate::err::raise!(LIB_BN, BN_R_DIV_BY_ZERO, c"BN_div");
            return 0;
        };
        if !dv.is_null() && core::ptr::eq(dv, rem) {
            crate::err::raise!(
                LIB_BN,
                crate::err::reason::PASSED_INVALID_ARGUMENT,
                c"BN_div"
            );
            return 0;
        }
        // SAFETY: `dv` / `rem` null or valid and exclusive (contract); the
        // inputs are no longer borrowed.
        unsafe {
            put(dv, Bignum::from_ct(&q));
        }
        // SAFETY: as above.
        unsafe {
            put(rem, Bignum::from_ct(&r));
        }
        1
    })
}

/// `BN_is_bit_set`: bit `n` of the absolute value (0 for `n < 0` or beyond
/// the value).
///
/// # Safety
///
/// `a`: null or a valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_is_bit_set(a: *const Bignum, n: c_int) -> c_int {
    ffi::guard(0, || {
        let Ok(n) = usize::try_from(n) else {
            return 0;
        };
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract); (b) valid for the whole object; (c)
        // shared borrow during the call.
        c_int::from(unsafe { bn(a) }.is_some_and(|b| crypto_core::bignum::bit(&b.mag, n)))
    })
}

/// Constant one of `BN_value_one` (never freed).
static ONE: std::sync::OnceLock<Bignum> = std::sync::OnceLock::new();

/// `BN_value_one`: constant `BIGNUM` 1 (read-only, never to be freed).
#[unsafe(no_mangle)]
pub extern "C" fn BN_value_one() -> *const Bignum {
    ffi::guard(core::ptr::null(), || {
        core::ptr::from_ref(ONE.get_or_init(|| Bignum::from_be(&[1])))
    })
}

/// `BN_set_flags`: accepted and ignored (`BN_FLG_CONSTTIME`: every
/// operation is constant-time already).
#[unsafe(no_mangle)]
pub extern "C" fn BN_set_flags(_b: *mut Bignum, _n: c_int) {
    ffi::guard((), || ());
}

/// `BN_print`: uppercase hexadecimal without leading zero digit ("0" for
/// zero, "-" for a negative) written to a `BIO`; 1 on success. Variable
/// time: the output reveals the value.
///
/// # Safety
///
/// `bp`: valid `BIO`; `a`: valid `BIGNUM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_print(bp: *mut crate::bio::Bio, a: *const Bignum) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract); (b) valid for the whole object; (c)
        // shared borrow during the call.
        let Some(b) = (unsafe { bn(a) }) else {
            return 0;
        };
        let mut s = String::new();
        if b.neg && !b.mag.is_empty() {
            s.push('-');
        }
        let hex: String = b.mag.iter().map(|x| format!("{x:02X}")).collect();
        let t = hex.trim_start_matches('0');
        s.push_str(if t.is_empty() { "0" } else { t });
        let Ok(n) = c_int::try_from(s.len()) else {
            return 0;
        };
        // SAFETY: `bp` valid (contract); `s`: `n` readable bytes.
        let w = unsafe { crate::bio::BIO_write(bp, s.as_ptr().cast::<c_void>(), n) };
        c_int::from(w == n)
    })
}

// ---------------------------------------------------------------------------
// BN_CTX
// ---------------------------------------------------------------------------

/// `BN_CTX`: pool of temporaries handed out by `BN_CTX_get` and released
/// (values wiped) by `BN_CTX_end`.
#[derive(Default)]
pub struct BnCtx {
    /// Temporaries, in allocation order.
    pool: Vec<OwnedBn>,
    /// Pool size at each open `BN_CTX_start`.
    frames: Vec<usize>,
}

/// Maximum number of temporaries of one context (anti-DoS).
const BN_CTX_MAX: usize = 1 << 16;

/// `BN_CTX_new`.
#[unsafe(no_mangle)]
pub extern "C" fn BN_CTX_new() -> *mut BnCtx {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(BnCtx::default()))
}

/// `BN_CTX_free`: frees the context and its temporaries (wiped).
///
/// # Safety
///
/// `ctx`: null or a context from [`BN_CTX_new`], not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_CTX_free(ctx: *mut BnCtx) {
    // SAFETY: (a)–(b) `ctx`: null or allocated by `BN_CTX_new` and not yet
    // freed (C contract); (c) ownership handed over.
    ffi::guard((), || unsafe { ffi::free(ctx) });
}

/// `BN_CTX_start`: opens a frame.
///
/// # Safety
///
/// `ctx`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_CTX_start(ctx: *mut BnCtx) {
    ffi::guard((), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live context (C
        // contract); (b) valid; (c) exclusive borrow for the call.
        if let Some(c) = unsafe { ffi::handle_mut(ctx) } {
            c.frames.push(c.pool.len());
        }
    });
}

/// `BN_CTX_get`: zero temporary, valid until the matching `BN_CTX_end`.
///
/// # Safety
///
/// `ctx`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_CTX_get(ctx: *mut BnCtx) -> *mut Bignum {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live context (C
        // contract); (b) valid; (c) exclusive borrow for the call.
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            return core::ptr::null_mut();
        };
        if c.pool.len() >= BN_CTX_MAX {
            crate::err::raise!(LIB_BN, 109, c"BN_CTX_get");
            return core::ptr::null_mut();
        }
        let b = OwnedBn::from_be(&[]);
        let p = b.as_ptr();
        c.pool.push(b);
        p
    })
}

/// `BN_CTX_end`: releases (wipes) the temporaries of the last frame.
///
/// # Safety
///
/// `ctx`: null or a valid context; the temporaries of the frame are no
/// longer used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_CTX_end(ctx: *mut BnCtx) {
    ffi::guard((), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live context (C
        // contract); (b) valid; (c) exclusive borrow for the call.
        if let Some(c) = unsafe { ffi::handle_mut(ctx) } {
            let base = c.frames.pop().unwrap_or(0);
            c.pool.truncate(base);
        }
    });
}

#[cfg(test)]
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    unsafe fn hex(p: *const Bignum) -> String {
        let s = unsafe { BN_bn2hex(p) };
        let out = unsafe { core::ffi::CStr::from_ptr(s) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::mem::CRYPTO_free(s.cast(), core::ptr::null(), 0) };
        out
    }

    unsafe fn from_hex(h: &core::ffi::CStr) -> *mut Bignum {
        let mut p = core::ptr::null_mut();
        assert!(unsafe { BN_hex2bn(&mut p, h.as_ptr()) } > 0);
        p
    }

    #[test]
    fn known_answer_arithmetic() {
        unsafe {
            // 2^128 + 5 divided by 0x1_0000_0001 (2^32 ≡ −1: remainder 6).
            let m = from_hex(c"100000000000000000000000000000005");
            let d = from_hex(c"100000001");
            let q = BN_new();
            let r = BN_new();
            assert_eq!(BN_div(q, r, m, d, core::ptr::null_mut()), 1);
            assert_eq!(hex(q), "FFFFFFFF00000000FFFFFFFF");
            assert_eq!(hex(r), "06");
            // −7 / 2 = −3 remainder −1 (truncation, like OpenSSL).
            let a = from_hex(c"-7");
            let two = from_hex(c"2");
            assert_eq!(BN_div(q, r, a, two, core::ptr::null_mut()), 1);
            assert_eq!(hex(q), "-03");
            assert_eq!(hex(r), "-01");
            // Division by zero.
            let z = BN_new();
            assert_eq!(BN_div(q, r, a, z, core::ptr::null_mut()), 0);
            crate::err::clear();
            // BN_sub, aliasing the output.
            assert_eq!(BN_sub(a, a, two), 1);
            assert_eq!(hex(a), "-09");
            assert_eq!(BN_sub(a, two, a), 1);
            assert_eq!(hex(a), "0B");
            assert_eq!(BN_cmp(a, two), 1);
            assert_eq!(BN_cmp(two, a), -1);
            assert_eq!(BN_cmp(BN_value_one(), BN_value_one()), 0);
            assert_eq!(BN_is_bit_set(a, 0), 1);
            assert_eq!(BN_is_bit_set(a, 2), 0);
            assert_eq!(BN_is_bit_set(a, 3), 1);
            assert_eq!(BN_is_bit_set(a, 64), 0);
            assert_eq!(BN_is_bit_set(a, -1), 0);
            for p in [m, d, q, r, a, two, z] {
                BN_free(p);
            }
        }
    }

    #[test]
    fn ctx_frames() {
        unsafe {
            let c = BN_CTX_new();
            BN_CTX_start(c);
            let a = BN_CTX_get(c);
            assert_eq!(BN_is_zero(a), 1);
            BN_CTX_start(c);
            let b = BN_CTX_get(c);
            assert!(!b.is_null());
            BN_CTX_end(c);
            assert_eq!((*c).pool.len(), 1);
            BN_CTX_end(c);
            assert!((*c).pool.is_empty());
            BN_CTX_free(c);
        }
    }
}
