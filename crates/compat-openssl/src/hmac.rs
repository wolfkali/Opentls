//! HMAC: one-shot `HMAC()` and the `HMAC_CTX` API (deprecated since
//! OpenSSL 3.0, still exported and widely used).
//!
//! Behaviours reproduced: HMAC over SHAKE refused without error (`NULL` /
//! 0); `HMAC_Init_ex(ctx, NULL, 0, NULL, NULL)` restarts with the previous
//! key; changing algorithm without a key fails; update or finalization
//! after finalization: `update error` / `final error`. Derived keys
//! (internal blocks) are wiped by `crypto-core`.

use core::cell::RefCell;
use core::ffi::{c_int, c_uint, c_void};

use crypto_core::digest::{DigestAlgorithm, MAX_OUTPUT_LEN};
use crypto_core::mac::HmacAny;

use crate::digest::{self, EvpMd};
use crate::err::{lib, raise, reason};
use crate::ffi;

thread_local! {
    /// Buffer of `HMAC(…, md = NULL, …)` (static in OpenSSL, thread-local
    /// here).
    static STATIC_MD: RefCell<[u8; MAX_OUTPUT_LEN]> = const { RefCell::new([0; MAX_OUTPUT_LEN]) };
}

/// Full MAC of a key and a message.
fn compute(alg: DigestAlgorithm, key: &[u8], data: &[u8]) -> Option<([u8; MAX_OUTPUT_LEN], usize)> {
    let mut mac = HmacAny::new(alg, key).ok()?;
    mac.update(data);
    let mut out = [0u8; MAX_OUTPUT_LEN];
    let n = mac.finalize_into(&mut out).ok()?;
    Some((out, n))
}

/// `HMAC`: one-shot MAC. `md` null: internal (thread-local) buffer, valid
/// until the next call. Returns `md` (or the buffer), `NULL` on failure.
///
/// # Safety
///
/// `key` valid over `key_len` bytes; `d` over `n` bytes; `md` null or
/// writable over the digest size; `md_len` null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC(
    evp_md: *const EvpMd,
    key: *const c_void,
    key_len: c_int,
    d: *const u8,
    n: usize,
    md: *mut u8,
    md_len: *mut c_uint,
) -> *mut u8 {
    ffi::guard(core::ptr::null_mut(), || {
        let Some(alg) = digest::algorithm_refusing_sha1(evp_md, c"HMAC", "HMAC-SHA1", "HMAC-SHA1")
        else {
            raise!(lib::EVP, reason::EVP_NO_DIGEST_SET, c"HMAC");
            return core::ptr::null_mut();
        };
        if alg.is_xof() {
            return core::ptr::null_mut();
        }
        if key_len < 0 {
            // What OpenSSL 4.0 reports for a negative key length.
            raise!(lib::CRYPTO, reason::MALLOC_FAILURE, c"HMAC");
            return core::ptr::null_mut();
        }
        // SAFETY: valid caller buffers (contract).
        let (Some(k), Some(data)) = (unsafe { ffi::bytes_int(key.cast(), key_len) }, unsafe {
            ffi::bytes(d, n)
        }) else {
            return core::ptr::null_mut();
        };
        let Some((mut out, len)) = compute(alg, k, data) else {
            return core::ptr::null_mut();
        };
        let tag = out.get(..len).unwrap_or_default();
        let dst = if md.is_null() {
            STATIC_MD
                .try_with(|c| c.try_borrow_mut().map(|mut b| b.as_mut_ptr()).ok())
                .ok()
                .flatten()
                .unwrap_or(core::ptr::null_mut())
        } else {
            md
        };
        // SAFETY: `dst`: caller buffer (contract) or internal buffer of
        // `MAX_OUTPUT_LEN ≥ len` bytes.
        let ok = unsafe { ffi::write(dst, tag) };
        // SAFETY: local buffer.
        unsafe { crate::mem::OPENSSL_cleanse(out.as_mut_ptr().cast(), out.len()) };
        if !ok {
            return core::ptr::null_mut();
        }
        // SAFETY: `md_len` null or valid (contract).
        unsafe { ffi::set(md_len, c_uint::try_from(len).unwrap_or(0)) };
        dst
    })
}

/// HMAC context (`HMAC_CTX`). No `Clone`: copies go through
/// `HmacCtx::duplicate` (decisions.md §1.1).
#[derive(Default)]
pub struct HmacCtx {
    /// Chosen algorithm.
    md: Option<DigestAlgorithm>,
    /// State after the key (to restart without supplying it again).
    keyed: Option<HmacAny>,
    /// Computation in progress.
    cur: Option<HmacAny>,
    /// Finalized.
    finalized: bool,
}

impl HmacCtx {
    /// Explicit copy of the whole context (key-dependent states included).
    fn duplicate(&self) -> Self {
        Self {
            md: self.md,
            keyed: self.keyed.as_ref().map(HmacAny::duplicate),
            cur: self.cur.as_ref().map(HmacAny::duplicate),
            finalized: self.finalized,
        }
    }
}

/// `HMAC_CTX_new`.
#[unsafe(no_mangle)]
pub extern "C" fn HMAC_CTX_new() -> *mut HmacCtx {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(HmacCtx::default()))
}

/// `HMAC_CTX_free`: frees and wipes.
///
/// # Safety
///
/// `ctx` must be null or come from `HMAC_CTX_new`, not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC_CTX_free(ctx: *mut HmacCtx) {
    // SAFETY: (a)–(b) `ctx`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(ctx) });
}

/// `HMAC_CTX_reset`: 1.
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC_CTX_reset(ctx: *mut HmacCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ffi::handle_mut(ctx) } {
            *c = HmacCtx::default();
        }
        1
    })
}

/// `HMAC_Init_ex`: null `md` keeps the current algorithm, null `key` the
/// current key (the computation restarts); changing algorithm requires a
/// key.
///
/// # Safety
///
/// `ctx` must be null or a valid context; `key` null or valid over `len`
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC_Init_ex(
    ctx: *mut HmacCtx,
    key: *const c_void,
    len: c_int,
    md: *const EvpMd,
    _impl: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        let new_md = if md.is_null() {
            None
        } else {
            let Some(a) =
                digest::algorithm_refusing_sha1(md, c"HMAC_Init_ex", "HMAC-SHA1", "HMAC-SHA1")
            else {
                return 0;
            };
            Some(a)
        };
        if new_md.is_some() && new_md != c.md && (key.is_null() || len < 0) {
            return 0;
        }
        let Some(alg) = new_md.or(c.md) else { return 0 };
        if alg.is_xof() {
            return 0;
        }
        c.md = Some(alg);
        if key.is_null() {
            let Some(k) = c.keyed.as_ref().map(HmacAny::duplicate) else {
                return 0;
            };
            c.cur = Some(k);
        } else {
            // SAFETY: `key` valid over `len` bytes (contract).
            let Some(k) = (unsafe { ffi::bytes_int(key.cast(), len) }) else {
                return 0;
            };
            let Ok(m) = HmacAny::new(alg, k) else {
                return 0;
            };
            c.keyed = Some(m.duplicate());
            c.cur = Some(m);
        }
        c.finalized = false;
        1
    })
}

/// `HMAC_Init` (1.1.0): with key and algorithm, resets the context first;
/// then `HMAC_Init_ex`.
///
/// # Safety
///
/// See `HMAC_Init_ex`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC_Init(
    ctx: *mut HmacCtx,
    key: *const c_void,
    len: c_int,
    md: *const EvpMd,
) -> c_int {
    crate::ffi::guard(0, || {
        if !key.is_null() && !md.is_null() {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `HMAC_CTX_reset`.
            unsafe {
                HMAC_CTX_reset(ctx);
            }
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `HMAC_Init_ex`.
        unsafe { HMAC_Init_ex(ctx, key, len, md, core::ptr::null_mut()) }
    })
}

/// `HMAC_Update`.
///
/// # Safety
///
/// `ctx` must be null or a valid context; `data` valid over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC_Update(ctx: *mut HmacCtx, data: *const u8, len: usize) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        if c.md.is_none() {
            return 0;
        }
        let Some(m) = c.cur.as_mut() else {
            raise!(lib::EVP, reason::EVP_UPDATE_ERROR, c"EVP_DigestUpdate");
            return 0;
        };
        // SAFETY: `data` valid over `len` bytes (contract).
        let Some(d) = (unsafe { ffi::bytes(data, len) }) else {
            return 0;
        };
        m.update(d);
        1
    })
}

/// `HMAC_Final`: writes the MAC to `md` and its size to `*len`.
///
/// # Safety
///
/// `ctx` must be null or a valid context; `md` writable over the digest
/// size; `len` null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC_Final(ctx: *mut HmacCtx, md: *mut u8, len: *mut c_uint) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        if c.md.is_none() {
            return 0;
        }
        let Some(m) = c.cur.take() else {
            raise!(lib::EVP, reason::EVP_FINAL_ERROR, c"EVP_DigestFinal_ex");
            return 0;
        };
        c.finalized = true;
        let mut out = [0u8; MAX_OUTPUT_LEN];
        let Ok(n) = m.finalize_into(&mut out) else {
            return 0;
        };
        // SAFETY: `md` valid over `n` bytes (contract).
        let ok = unsafe { ffi::write(md, out.get(..n).unwrap_or_default()) };
        // SAFETY: local buffer.
        unsafe { crate::mem::OPENSSL_cleanse(out.as_mut_ptr().cast(), out.len()) };
        if !ok {
            return 0;
        }
        // SAFETY: `len` null or valid (contract).
        unsafe { ffi::set(len, c_uint::try_from(n).unwrap_or(0)) };
        1
    })
}

/// `HMAC_size`: MAC size; 0 and an error without algorithm.
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC_size(ctx: *const HmacCtx) -> usize {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { ffi::handle(ctx) }.and_then(|c| c.md) {
            Some(a) => a.output_len(),
            None => {
                raise!(
                    lib::EVP,
                    reason::EVP_MESSAGE_DIGEST_IS_NULL,
                    c"EVP_MD_get_size"
                );
                0
            }
        }
    })
}

/// `HMAC_CTX_get_md`.
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC_CTX_get_md(ctx: *const HmacCtx) -> *const EvpMd {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ffi::handle(ctx) }
            .and_then(|c| c.md)
            .map_or(core::ptr::null(), digest::legacy_ptr)
    })
}

/// `HMAC_CTX_copy`: `dctx` becomes a copy of `sctx`.
///
/// # Safety
///
/// `dctx` and `sctx` must be valid contexts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn HMAC_CTX_copy(dctx: *mut HmacCtx, sctx: *mut HmacCtx) -> c_int {
    ffi::guard(0, || {
        if core::ptr::eq(dctx, sctx) {
            return c_int::from(!dctx.is_null());
        }
        // SAFETY: valid, distinct contexts (tested above).
        let (Some(d), Some(s)) = (unsafe { ffi::handle_mut(dctx) }, unsafe {
            ffi::handle(sctx)
        }) else {
            return 0;
        };
        *d = s.duplicate();
        1
    })
}

/// `HMAC_CTX_set_flags`: no effect (`EVP_MD_CTX` flags do not change the
/// computation).
#[unsafe(no_mangle)]
pub extern "C" fn HMAC_CTX_set_flags(_ctx: *mut HmacCtx, _flags: core::ffi::c_ulong) {
    crate::ffi::guard((), || {})
}

#[cfg(test)]
// Tests: sequences of C API calls under one contract (valid local
// buffers), documented per block rather than per call.
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks
)]
mod tests {
    use super::*;
    use crate::digest::{EVP_sha256, EVP_shake128};

    #[test]
    fn rfc4231_case2_and_restart() {
        let expect = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        let mut out = [0u8; 32];
        let mut n: c_uint = 0;
        // SAFETY: valid buffers.
        unsafe {
            let p = HMAC(
                EVP_sha256(),
                b"Jefe".as_ptr().cast(),
                4,
                b"what do ya want for nothing?".as_ptr(),
                28,
                out.as_mut_ptr(),
                &mut n,
            );
            assert!(!p.is_null());
            let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, expect);
            assert!(
                HMAC(
                    EVP_shake128(),
                    b"k".as_ptr().cast(),
                    1,
                    b"a".as_ptr(),
                    1,
                    out.as_mut_ptr(),
                    &mut n
                )
                .is_null()
            );

            let ctx = HMAC_CTX_new();
            assert_eq!(
                HMAC_Init_ex(
                    ctx,
                    b"k".as_ptr().cast(),
                    1,
                    core::ptr::null(),
                    core::ptr::null_mut()
                ),
                0
            );
            assert_eq!(
                HMAC_Init_ex(
                    ctx,
                    b"Jefe".as_ptr().cast(),
                    4,
                    EVP_sha256(),
                    core::ptr::null_mut()
                ),
                1
            );
            for _ in 0..2 {
                assert_eq!(
                    HMAC_Update(ctx, b"what do ya want for nothing?".as_ptr(), 28),
                    1
                );
                let mut o2 = [0u8; 32];
                assert_eq!(HMAC_Final(ctx, o2.as_mut_ptr(), &mut n), 1);
                assert_eq!(o2, out_of(expect));
                assert_eq!(
                    HMAC_Init_ex(
                        ctx,
                        core::ptr::null(),
                        0,
                        core::ptr::null(),
                        core::ptr::null_mut()
                    ),
                    1
                );
            }
            HMAC_CTX_free(ctx);
        }
    }

    /// Bytes of a hex string.
    fn out_of(h: &str) -> [u8; 32] {
        let mut o = [0u8; 32];
        for (i, b) in o.iter_mut().enumerate() {
            *b = u8::from_str_radix(h.get(2 * i..2 * i + 2).unwrap_or("00"), 16).unwrap_or(0);
        }
        o
    }
}
