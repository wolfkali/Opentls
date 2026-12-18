//! Minimal `BIGNUM`: integer container for exchanges with
//! `EVP_PKEY_get_bn_param`, `OSSL_PARAM` and callers (binary, hexadecimal,
//! decimal conversion, comparison).
//!
//! No arithmetic is exposed: key arithmetic stays in `crypto-core`, in
//! constant time. The content (often secret: private scalar) is wiped on
//! free and on every replacement.

use core::cmp::Ordering;
use core::ffi::{c_char, c_int, c_uchar, c_ulong};

use crate::ffi;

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

    /// Comparison of absolute values.
    fn ucmp(&self, other: &Self) -> Ordering {
        self.mag
            .len()
            .cmp(&other.mag.len())
            .then_with(|| self.mag.cmp(&other.mag))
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
        let o = match (x.neg && !x.mag.is_empty(), y.neg && !y.mag.is_empty()) {
            (false, false) => x.ucmp(y),
            (true, true) => y.ucmp(x),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
        };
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
            (Some(x), Some(y)) => x.ucmp(y) as c_int,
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
