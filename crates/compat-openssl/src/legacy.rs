//! Legacy low-level digest and cipher entry points imported by the v1
//! target programs (decisions.md §1.28):
//!
//! - `SHA256`, `SHA256_Init` / `SHA256_Update` / `SHA256_Final`
//!   (coreutils `sha256sum`, libfido2): the state lives in the caller's
//!   `SHA256_CTX`, exported and resumed through
//!   `crypto_core::digest::Sha256State`;
//! - one-shot `SHA384` (libunbound, loaded by wget2);
//! - **exported and refused** (the program loads, the call fails with the
//!   policy text): `MD5_Init` / `MD5_Update` / `MD5_Final`,
//!   `DES_ecb_encrypt`, `DES_set_key_unchecked`, `DES_set_odd_parity`,
//!   one-shot `SHA1` (decisions.md §1.11: no exception applies to an
//!   anonymous one-shot hash). Functions returning `void` leave their
//!   outputs zeroed (digest, schedule, output block) or untouched
//!   (`DES_set_odd_parity`) and raise the error;
//! - raw AES blocks and finite-field DH objects ([`refused`]);
//! - `DH_free` (finite-field DH objects never exist: accepts anything,
//!   frees nothing) and `DH_check` (refused);
//! - `EVP_default_properties_enable_fips`: 0 succeeds, 1 fails (no FIPS
//!   provider).

use core::ffi::{CStr, c_int, c_uchar, c_void};

use crypto_core::digest::{Sha256, Sha256State, Sha384};

use crate::err::{self, lib, raise, reason};
use crate::ffi;

pub mod refused;

/// Records the policy refusal of `name`.
fn refuse(func: &CStr, name: &str) {
    let e = crypto_core::policy::check_name(name)
        .err()
        .unwrap_or(crypto_core::Error::Unsupported);
    err::prohibited(func, name, &e);
}

/// Zeroes `len` bytes at `p` (null: nothing).
///
/// # Safety
///
/// `p`: null or `len` writable bytes.
unsafe fn zero(p: *mut c_void, len: usize) {
    if !p.is_null() {
        // SAFETY: `len` writable bytes (contract).
        unsafe { crate::mem::cleanse(p.cast(), len) };
    }
}

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

/// `SHA256_CTX` (OpenSSL C layout: 112 bytes).
#[repr(C)]
pub struct Sha256Ctx {
    /// Chaining value.
    h: [u32; 8],
    /// Low 32 bits of the length in bits.
    nl: u32,
    /// High 32 bits of the length in bits.
    nh: u32,
    /// Partial block (raw bytes).
    data: [u8; 64],
    /// Bytes in `data`.
    num: u32,
    /// Digest size (32).
    md_len: u32,
}

impl Sha256Ctx {
    /// Hasher resumed from the C structure.
    fn load(&self) -> Sha256 {
        let bits = (u64::from(self.nh) << 32) | u64::from(self.nl);
        let st = Sha256State {
            h: self.h,
            total: bits >> 3,
            buffer: self.data,
            buffered: usize::try_from(self.num).unwrap_or(0),
        };
        Sha256::from_state(&st)
    }

    /// Stores the state of `h`.
    fn store(&mut self, h: &Sha256) {
        let st = h.export_state();
        let bits = st.total.wrapping_shl(3);
        self.h = st.h;
        self.nl = bits as u32;
        self.nh = (bits >> 32) as u32;
        self.data = st.buffer;
        self.num = u32::try_from(st.buffered).unwrap_or(0);
        self.md_len = 32;
    }
}

/// `SHA256_Init`.
///
/// # Safety
///
/// `c`: null or a writable `SHA256_CTX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SHA256_Init(c: *mut Sha256Ctx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) null (gives `None`) or a caller-owned structure of the
        // C layout, aligned for `u32`; (b) writable over its size; (c)
        // exclusive for the call.
        let Some(ctx) = (unsafe { c.as_mut() }) else {
            return 0;
        };
        ctx.store(&Sha256::new());
        1
    })
}

/// `SHA256_Update`.
///
/// # Safety
///
/// `c`: a `SHA256_CTX` initialized by `SHA256_Init`; `data`: `len`
/// readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SHA256_Update(
    c: *mut Sha256Ctx,
    data: *const c_void,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: as `SHA256_Init`.
        let Some(ctx) = (unsafe { c.as_mut() }) else {
            return 0;
        };
        if len == 0 {
            return 1;
        }
        // SAFETY: `len` readable bytes (contract).
        let Some(d) = (unsafe { ffi::bytes(data.cast(), len) }) else {
            return 0;
        };
        let mut h = ctx.load();
        h.update(d);
        ctx.store(&h);
        1
    })
}

/// `SHA256_Final`: writes the 32-byte digest; the partial block is wiped.
///
/// # Safety
///
/// `md`: 32 writable bytes; `c`: an initialized `SHA256_CTX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SHA256_Final(md: *mut c_uchar, c: *mut Sha256Ctx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: as `SHA256_Init`.
        let Some(ctx) = (unsafe { c.as_mut() }) else {
            return 0;
        };
        let out = ctx.load().finalize();
        ctx.data = [0; 64];
        ctx.num = 0;
        // SAFETY: `md`: 32 writable bytes (contract).
        c_int::from(unsafe { ffi::write(md, &out) })
    })
}

std::thread_local! {
    /// Output of `SHA256(…, NULL)` (OpenSSL uses a static buffer; here one
    /// per thread).
    static SHA256_STATIC: core::cell::UnsafeCell<[u8; 32]> =
        const { core::cell::UnsafeCell::new([0; 32]) };
}

/// `SHA256`: one-shot digest; `md` null: per-thread buffer.
///
/// # Safety
///
/// `d`: `n` readable bytes; `md`: null or 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SHA256(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar {
    ffi::guard(core::ptr::null_mut(), || {
        // Null with `n == 0`: empty message.
        let data = if n == 0 {
            Some(&[][..])
        } else {
            // SAFETY: `n` readable bytes (contract).
            unsafe { ffi::bytes(d, n) }
        };
        let Some(data) = data else {
            return core::ptr::null_mut();
        };
        let out = Sha256::digest(data);
        let dst = if md.is_null() {
            SHA256_STATIC.with(|b| b.get().cast::<u8>())
        } else {
            md
        };
        // SAFETY: `dst`: 32 writable bytes (caller's buffer or the
        // per-thread buffer, which lives as long as the thread).
        if unsafe { ffi::write(dst, &out) } {
            dst
        } else {
            core::ptr::null_mut()
        }
    })
}

std::thread_local! {
    /// Output of `SHA384(…, NULL)` (OpenSSL uses a static buffer; here one
    /// per thread).
    static SHA384_STATIC: core::cell::UnsafeCell<[u8; 48]> =
        const { core::cell::UnsafeCell::new([0; 48]) };
}

/// `SHA384`: one-shot digest; `md` null: per-thread buffer (like
/// OpenSSL 4.0.4, which returns its static buffer).
///
/// # Safety
///
/// `d`: `n` readable bytes; `md`: null or 48 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SHA384(d: *const c_uchar, n: usize, md: *mut c_uchar) -> *mut c_uchar {
    ffi::guard(core::ptr::null_mut(), || {
        // Null with `n == 0`: empty message.
        let data = if n == 0 {
            Some(&[][..])
        } else {
            // SAFETY: (a)–(c) `n` readable bytes (contract), read only during
            // the call.
            unsafe { ffi::bytes(d, n) }
        };
        let Some(data) = data else {
            return core::ptr::null_mut();
        };
        let out = Sha384::digest(data);
        let dst = if md.is_null() {
            SHA384_STATIC.with(|b| b.get().cast::<u8>())
        } else {
            md
        };
        // SAFETY: (a)–(c) `dst`: 48 writable bytes (caller's buffer or the
        // per-thread buffer, which lives as long as the thread).
        if unsafe { ffi::write(dst, &out) } {
            dst
        } else {
            core::ptr::null_mut()
        }
    })
}

// ---------------------------------------------------------------------------
// Refused: MD5, DES, one-shot SHA-1
// ---------------------------------------------------------------------------

/// Size of `MD5_CTX`.
const MD5_CTX_LEN: usize = 92;

/// `MD5_Init`: refused (MD5, CLAUDE.md §0.2); the context is zeroed.
///
/// # Safety
///
/// `c`: null or a writable `MD5_CTX`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn MD5_Init(c: *mut c_void) -> c_int {
    ffi::guard(0, || {
        // SAFETY: `c`: null or `MD5_CTX_LEN` writable bytes (contract).
        unsafe { zero(c, MD5_CTX_LEN) };
        refuse(c"MD5_Init", "MD5");
        0
    })
}

/// `MD5_Update`: refused.
#[unsafe(no_mangle)]
pub extern "C" fn MD5_Update(_c: *mut c_void, _data: *const c_void, _len: usize) -> c_int {
    ffi::guard(0, || {
        refuse(c"MD5_Update", "MD5");
        0
    })
}

/// `MD5_Final`: refused; the 16-byte output is zeroed.
///
/// # Safety
///
/// `md`: null or 16 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn MD5_Final(md: *mut c_uchar, _c: *mut c_void) -> c_int {
    ffi::guard(0, || {
        // SAFETY: `md`: null or 16 writable bytes (contract).
        unsafe { zero(md.cast(), 16) };
        refuse(c"MD5_Final", "MD5");
        0
    })
}

/// `SHA1`: refused (no anonymous one-shot SHA-1, decisions.md §1.11);
/// returns `NULL`, the 20-byte output (if any) is zeroed.
///
/// # Safety
///
/// `md`: null or 20 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn SHA1(_d: *const c_uchar, _n: usize, md: *mut c_uchar) -> *mut c_uchar {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `md`: null or 20 writable bytes (contract).
        unsafe { zero(md.cast(), 20) };
        refuse(c"SHA1", "SHA1");
        core::ptr::null_mut()
    })
}

/// Size of `DES_key_schedule`.
const DES_KS_LEN: usize = 128;

/// `DES_ecb_encrypt`: refused; the 8-byte output block is zeroed.
///
/// # Safety
///
/// `output`: null or 8 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn DES_ecb_encrypt(
    _input: *const c_void,
    output: *mut c_void,
    _ks: *const c_void,
    _enc: c_int,
) {
    ffi::guard((), || {
        // SAFETY: `output`: null or 8 writable bytes (contract).
        unsafe { zero(output, 8) };
        refuse(c"DES_ecb_encrypt", "DES");
    });
}

/// `DES_set_key_unchecked`: refused; the schedule is zeroed.
///
/// # Safety
///
/// `schedule`: null or a writable `DES_key_schedule` (128 bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn DES_set_key_unchecked(_key: *const c_void, schedule: *mut c_void) {
    ffi::guard((), || {
        // SAFETY: `schedule`: null or 128 writable bytes (contract).
        unsafe { zero(schedule, DES_KS_LEN) };
        refuse(c"DES_set_key_unchecked", "DES");
    });
}

/// `DES_set_odd_parity`: refused; the key is left unchanged.
#[unsafe(no_mangle)]
pub extern "C" fn DES_set_odd_parity(_key: *mut c_void) {
    ffi::guard((), || refuse(c"DES_set_odd_parity", "DES"));
}

/// `DH_CHECK_P_NOT_PRIME`.
const DH_CHECK_P_NOT_PRIME: c_int = 0x01;

/// `DH_check`: refused (finite-field DH removed, decisions.md §1.12, §1.28).
/// `*codes` reports an unusable prime, for callers that read it without
/// testing the result.
///
/// # Safety
///
/// `codes`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn DH_check(_dh: *const c_void, codes: *mut c_int) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a writable `int` of the caller (contract).
        unsafe { ffi::set(codes, DH_CHECK_P_NOT_PRIME) };
        refuse(c"DH_check", "DH");
        0
    })
}

/// `DH_free`: no finite-field DH object can exist (decisions.md §1.12,
/// §1.28): nothing to free.
#[unsafe(no_mangle)]
pub extern "C" fn DH_free(_dh: *mut c_void) {
    ffi::guard((), || ());
}

/// `EVP_default_properties_enable_fips`: disabling succeeds; enabling
/// fails (no FIPS provider in OpenTLS).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_default_properties_enable_fips(_libctx: *mut c_void, enable: c_int) -> c_int {
    ffi::guard(0, || {
        if enable == 0 {
            return 1;
        }
        raise!(
            lib::EVP,
            reason::UNSUPPORTED,
            c"EVP_default_properties_enable_fips",
            "FIPS mode (fips=yes) is not provided by OpenTLS"
        );
        0
    })
}

#[cfg(test)]
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used
)]
mod tests {
    use super::*;

    #[test]
    fn sha256_ctx_layout_and_streaming() {
        assert_eq!(size_of::<Sha256Ctx>(), 112);
        let msg: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        let want = Sha256::digest(&msg);
        unsafe {
            let mut c = core::mem::MaybeUninit::<Sha256Ctx>::zeroed().assume_init();
            assert_eq!(SHA256_Init(&mut c), 1);
            for chunk in msg.chunks(37) {
                assert_eq!(SHA256_Update(&mut c, chunk.as_ptr().cast(), chunk.len()), 1);
            }
            let mut out = [0u8; 32];
            assert_eq!(SHA256_Final(out.as_mut_ptr(), &mut c), 1);
            assert_eq!(out, want);
            let p = SHA256(msg.as_ptr(), msg.len(), core::ptr::null_mut());
            assert_eq!(core::slice::from_raw_parts(p, 32), &want);
        }
    }

    #[test]
    fn sha384_one_shot() {
        let want = Sha384::digest(b"abc");
        assert_eq!(want.first(), Some(&0xcb));
        unsafe {
            let mut md = [0u8; 48];
            let p = SHA384(b"abc".as_ptr(), 3, md.as_mut_ptr());
            assert_eq!(p, md.as_mut_ptr());
            assert_eq!(md, want);
            let p = SHA384(b"abc".as_ptr(), 3, core::ptr::null_mut());
            assert_eq!(core::slice::from_raw_parts(p, 48), &want);
            let q = SHA384(core::ptr::null(), 0, core::ptr::null_mut());
            assert_eq!(p, q);
            assert_eq!(core::slice::from_raw_parts(q, 48), &Sha384::digest(b""));
        }
    }

    #[test]
    fn refusals_zero_outputs() {
        unsafe {
            let mut md = [0xAAu8; 20];
            assert!(SHA1(b"abc".as_ptr(), 3, md.as_mut_ptr()).is_null());
            assert_eq!(md, [0; 20]);
            let mut out = [0xAAu8; 8];
            DES_ecb_encrypt(
                core::ptr::null(),
                out.as_mut_ptr().cast(),
                core::ptr::null(),
                1,
            );
            assert_eq!(out, [0; 8]);
            assert!(crate::err::peek_code().is_some());
            crate::err::clear();
            assert_eq!(
                EVP_default_properties_enable_fips(core::ptr::null_mut(), 0),
                1
            );
            assert_eq!(
                EVP_default_properties_enable_fips(core::ptr::null_mut(), 1),
                0
            );
            crate::err::clear();
        }
    }
}
