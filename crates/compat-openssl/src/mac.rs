//! Authentication codes: `EVP_MAC`, `EVP_MAC_CTX`, `EVP_Q_mac`.
//!
//! Only HMAC is in the core set (`docs/specs/socle-actif.md`); CMAC, GMAC,
//! KMAC, SipHash, standalone Poly1305 and BLAKE2-MAC are refused with
//! OpenSSL's code for an unavailable algorithm and the policy text
//! (decisions.md §1.12).
//!
//! OpenSSL 4.0 behaviours reproduced: the MAC size is known only after
//! `EVP_MAC_init` (before: 0 and `message digest is null`); `EVP_MAC_init`
//! without algorithm or key fails without error; a null key reuses the
//! previous one; update or finalization after finalization: `update error`
//! / `final error`.
//!
//! Intended deviation: a prohibited digest (`MD5`, `SHA1`…) or an XOF is
//! refused as early as `EVP_MAC_CTX_set_params`, with an explicit text
//! (OpenSSL accepts HMAC-MD5 and HMAC-SHA1).

use core::ffi::{CStr, c_char, c_int, c_uchar, c_void};

use crypto_core::digest::{DigestAlgorithm, MAX_OUTPUT_LEN};
use crypto_core::mac::HmacAny;
use crypto_core::secret::SecretBytes;

use crate::err::{lib, raise, reason};
use crate::ffi;
use crate::params::{self, OsslParam};

/// The `EVP_MAC` algorithm (single static object: HMAC).
pub struct EvpMac {
    /// Name.
    name: &'static CStr,
}

/// HMAC.
static HMAC: EvpMac = EvpMac { name: c"HMAC" };

/// Recognizes the HMAC object by its address, without reading it.
fn known(p: *const EvpMac) -> Option<&'static EvpMac> {
    core::ptr::eq(p, &HMAC).then_some(&HMAC)
}

/// Resolves a MAC name, recording OpenSSL's error or the refusal.
fn resolve(name: &str) -> Option<&'static EvpMac> {
    const FUNC: &CStr = c"inner_evp_generic_fetch";
    if name.eq_ignore_ascii_case("HMAC") {
        return Some(&HMAC);
    }
    match crypto_core::policy::check_name(name) {
        Err(e) => crate::err::prohibited(FUNC, name, &e),
        Ok(()) => crate::err::fetch_unknown(FUNC, name),
    }
    None
}

/// `EVP_MAC_fetch`.
///
/// # Safety
///
/// `algorithm` and `properties`: null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_fetch(
    _libctx: *mut c_void,
    algorithm: *const c_char,
    _properties: *const c_char,
) -> *mut EvpMac {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid C string or null (contract).
        let Some(n) = (unsafe { ffi::cstr_utf8(algorithm) }) else {
            return core::ptr::null_mut();
        };
        resolve(n).map_or(core::ptr::null_mut(), |m| core::ptr::from_ref(m).cast_mut())
    })
}

/// `EVP_MAC_free`: no effect (static object).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MAC_free(_mac: *mut EvpMac) {
    crate::ffi::guard((), || {})
}

/// `EVP_MAC_up_ref`: no effect (static object).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MAC_up_ref(mac: *mut EvpMac) -> c_int {
    crate::ffi::guard(0, || c_int::from(known(mac).is_some()))
}

/// `EVP_MAC_get0_name`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MAC_get0_name(mac: *const EvpMac) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        known(mac).map_or(core::ptr::null(), |m| m.name.as_ptr())
    })
}

/// `EVP_MAC_get0_description`: no description (like OpenSSL).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MAC_get0_description(_mac: *const EvpMac) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), core::ptr::null)
}

/// `EVP_MAC_is_a`.
///
/// # Safety
///
/// `name`: null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_is_a(mac: *const EvpMac, name: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: valid C string or null (contract).
        let n = unsafe { ffi::cstr(name) };
        match (known(mac), n) {
            (Some(m), Some(n)) => c_int::from(m.name.to_bytes().eq_ignore_ascii_case(n)),
            _ => 0,
        }
    })
}

/// `EVP_MAC_names_do_all`.
///
/// # Safety
///
/// `f`: null or a function with the expected signature.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_names_do_all(
    mac: *const EvpMac,
    f: Option<unsafe extern "C" fn(*const c_char, *mut c_void)>,
    data: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        let Some(m) = known(mac) else { return 0 };
        if let Some(f) = f {
            // SAFETY: callback supplied by the caller, static string.
            unsafe { f(m.name.as_ptr(), data) };
        }
        1
    })
}

/// MAC context (`EVP_MAC_CTX`); key and state wiped on free.
pub struct EvpMacCtx {
    /// Chosen digest (`digest`).
    digest: Option<DigestAlgorithm>,
    /// Current key.
    key: Option<SecretBytes>,
    /// Computation in progress (after `EVP_MAC_init`).
    cur: Option<HmacAny>,
    /// Digest of the last successful `EVP_MAC_init` (MAC size).
    inited: Option<DigestAlgorithm>,
    /// Finalized.
    finished: bool,
}

/// Resolves the `digest` parameter (digest name), recording OpenSSL's error
/// or the policy refusal.
pub(crate) fn digest_param(name: &str, func: &CStr, allow_xof: bool) -> Option<DigestAlgorithm> {
    match DigestAlgorithm::from_name(name) {
        Ok(alg) if alg.is_xof() && !allow_xof => {
            raise!(
                lib::PROV,
                reason::PROV_XOF_DIGESTS_NOT_ALLOWED,
                func,
                &format!(
                    "{name} is an extendable-output function: a fixed-length hash is required"
                )
            );
            None
        }
        Ok(alg) => Some(alg),
        Err(e @ crypto_core::Error::Prohibited { .. }) => {
            crate::err::prohibited(c"inner_evp_generic_fetch", name, &e);
            None
        }
        Err(_) => {
            crate::err::fetch_unknown(c"inner_evp_generic_fetch", name);
            None
        }
    }
}

/// Applies parameters (`digest`, `key`; others are ignored).
///
/// # Safety
///
/// `p`: terminated `OSSL_PARAM` array, or null.
unsafe fn apply(c: &mut EvpMacCtx, p: *const OsslParam) -> bool {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `parse`.
    let Some(list) = (unsafe { params::parse(p) }) else {
        return false;
    };
    for prm in &list {
        match prm.key {
            b"digest" => {
                let Some(name) = prm.utf8() else { return false };
                let Some(alg) = digest_param(name, c"hmac_set_ctx_params", false) else {
                    return false;
                };
                c.digest = Some(alg);
            }
            b"key" => {
                let Some(Some(k)) = prm.octets() else {
                    return false;
                };
                c.key = Some(SecretBytes::from_slice(k));
                if !start(c) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

/// Starts a computation with the current key and digest (`false` if either
/// is missing).
fn start(c: &mut EvpMacCtx) -> bool {
    let (Some(alg), Some(key)) = (c.digest, c.key.as_ref()) else {
        return false;
    };
    match HmacAny::new(alg, key.expose_secret()) {
        Ok(m) => {
            c.cur = Some(m);
            c.inited = Some(alg);
            c.finished = false;
            true
        }
        Err(_) => false,
    }
}

/// `EVP_MAC_CTX_new`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MAC_CTX_new(mac: *mut EvpMac) -> *mut EvpMacCtx {
    ffi::guard(core::ptr::null_mut(), || {
        if known(mac).is_none() {
            return core::ptr::null_mut();
        }
        ffi::into_raw(EvpMacCtx {
            digest: None,
            key: None,
            cur: None,
            inited: None,
            finished: false,
        })
    })
}

/// `EVP_MAC_CTX_free`.
///
/// # Safety
///
/// `ctx`: null or a context from [`EVP_MAC_CTX_new`], not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_CTX_free(ctx: *mut EvpMacCtx) {
    ffi::guard((), || {
        // SAFETY: (a)–(b) `ctx`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { ffi::free(ctx) }
    });
}

/// `EVP_MAC_CTX_dup`.
///
/// # Safety
///
/// See [`EVP_MAC_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_CTX_dup(ctx: *const EvpMacCtx) -> *mut EvpMacCtx {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ffi::handle(ctx) }.map_or(core::ptr::null_mut(), |c| {
            ffi::into_raw(EvpMacCtx {
                digest: c.digest,
                key: c.key.as_ref().map(SecretBytes::duplicate),
                cur: c.cur.as_ref().map(HmacAny::duplicate),
                inited: c.inited,
                finished: c.finished,
            })
        })
    })
}

/// `EVP_MAC_CTX_get0_mac`.
///
/// # Safety
///
/// See [`EVP_MAC_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_CTX_get0_mac(ctx: *mut EvpMacCtx) -> *mut EvpMac {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx.cast_const()`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        match unsafe { ffi::handle(ctx.cast_const()) } {
            Some(_) => core::ptr::from_ref(&HMAC).cast_mut(),
            None => core::ptr::null_mut(),
        }
    })
}

/// MAC size: known only after `EVP_MAC_init` (OpenSSL).
fn mac_size(c: &EvpMacCtx) -> usize {
    match c.inited {
        Some(alg) => alg.output_len(),
        None => {
            raise!(
                lib::EVP,
                reason::EVP_MESSAGE_DIGEST_IS_NULL,
                c"EVP_MD_get_size"
            );
            0
        }
    }
}

/// `EVP_MAC_CTX_get_mac_size`.
///
/// # Safety
///
/// See [`EVP_MAC_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_CTX_get_mac_size(ctx: *mut EvpMacCtx) -> usize {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx.cast_const()`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        unsafe { ffi::handle(ctx.cast_const()) }.map_or(0, mac_size)
    })
}

/// `EVP_MAC_CTX_get_block_size`.
///
/// # Safety
///
/// See [`EVP_MAC_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_CTX_get_block_size(ctx: *mut EvpMacCtx) -> usize {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx.cast_const()`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        unsafe { ffi::handle(ctx.cast_const()) }
            .and_then(|c| c.digest)
            .map_or(0, DigestAlgorithm::block_len)
    })
}

/// `EVP_MAC_CTX_set_params`.
///
/// # Safety
///
/// `ctx`: see [`EVP_MAC_CTX_free`]; `params`: terminated array or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_CTX_set_params(
    ctx: *mut EvpMacCtx,
    params: *const OsslParam,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `apply`.
        c_int::from(unsafe { apply(c, params) })
    })
}

/// `EVP_MAC_CTX_get_params`: `size`, `block-size`.
///
/// # Safety
///
/// `ctx`: see [`EVP_MAC_CTX_free`]; `params`: terminated, mutable array, or
/// null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_CTX_get_params(
    ctx: *mut EvpMacCtx,
    params: *mut OsslParam,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx.cast_const()`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        let Some(c) = (unsafe { ffi::handle(ctx.cast_const()) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `parse_mut`.
        let Some(list) = (unsafe { params::parse_mut(params) }) else {
            return 0;
        };
        for prm in &list {
            let ok = match prm.key.as_slice() {
                b"size" => prm.set_usize(c.inited.map_or(0, DigestAlgorithm::output_len)),
                b"block-size" => prm.set_usize(c.digest.map_or(0, DigestAlgorithm::block_len)),
                _ => true,
            };
            if !ok {
                return 0;
            }
        }
        1
    })
}

/// `EVP_MAC_init`: null `key` reuses the previous key.
///
/// # Safety
///
/// `ctx`: see [`EVP_MAC_CTX_free`]; `key`: `keylen` readable bytes or null;
/// `params`: terminated array or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_init(
    ctx: *mut EvpMacCtx,
    key: *const c_uchar,
    keylen: usize,
    params: *const OsslParam,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `apply`.
        if !unsafe { apply(c, params) } {
            return 0;
        }
        if !key.is_null() {
            // SAFETY: `keylen` readable bytes (contract).
            let Some(k) = (unsafe { ffi::bytes(key, keylen) }) else {
                return 0;
            };
            c.key = Some(SecretBytes::from_slice(k));
        }
        c_int::from(start(c))
    })
}

/// `EVP_MAC_update`.
///
/// # Safety
///
/// `ctx`: see [`EVP_MAC_CTX_free`]; `data`: `datalen` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_update(
    ctx: *mut EvpMacCtx,
    data: *const c_uchar,
    datalen: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        if c.finished {
            raise!(lib::EVP, reason::EVP_UPDATE_ERROR, c"EVP_DigestUpdate");
            return 0;
        }
        let Some(m) = c.cur.as_mut() else {
            return 0;
        };
        // SAFETY: `datalen` readable bytes (contract).
        let Some(d) = (unsafe { ffi::bytes(data, datalen) }) else {
            return 0;
        };
        m.update(d);
        1
    })
}

/// Finishes the computation into `out` (`outsize` bytes); `out` null: size.
///
/// # Safety
///
/// `out`: null or `outsize` writable bytes; `outl`: null or writable.
unsafe fn finish(c: &mut EvpMacCtx, out: *mut c_uchar, outl: *mut usize, outsize: usize) -> bool {
    // OpenSSL's order: size, size query, buffer, state.
    let size = mac_size(c);
    if size == 0 {
        // SAFETY: `outl` null or writable (contract).
        unsafe { ffi::set(outl, 0) };
        return false;
    }
    if out.is_null() {
        // SAFETY: (a) `outl`: nullness tested by `ffi::set`, unaligned write;
        // (b) writable for one value (C contract); (c) exclusive during the
        // call.
        unsafe { ffi::set(outl, size) };
        return true;
    }
    if outsize < size {
        raise!(lib::EVP, reason::EVP_BUFFER_TOO_SMALL, c"evp_mac_final");
        return false;
    }
    if c.finished {
        raise!(lib::EVP, reason::EVP_FINAL_ERROR, c"EVP_DigestFinal_ex");
        // SAFETY: (a) `outl`: nullness tested by `ffi::set`, unaligned write;
        // (b) writable for one value (C contract); (c) exclusive during the
        // call.
        unsafe { ffi::set(outl, 0) };
        return false;
    }
    // SAFETY: (a) `outl`: nullness tested by `ffi::set`, unaligned write; (b)
    // writable for one value (C contract); (c) exclusive during the call.
    unsafe { ffi::set(outl, size) };
    let Some(m) = c.cur.take() else { return false };
    let mut t = [0u8; MAX_OUTPUT_LEN];
    let ok = m.finalize_into(&mut t).is_ok()
        // SAFETY: `out`: `outsize ≥ size` writable bytes (contract).
        && unsafe { ffi::write(out, t.get(..size).unwrap_or(&[])) };
    // SAFETY: local array of `t.len()` bytes.
    unsafe { crate::mem::cleanse(t.as_mut_ptr(), t.len()) };
    c.finished = true;
    ok
}

/// `EVP_MAC_final`.
///
/// # Safety
///
/// `ctx`: see [`EVP_MAC_CTX_free`]; `out`: null or `outsize` writable
/// bytes; `outl`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MAC_final(
    ctx: *mut EvpMacCtx,
    out: *mut c_uchar,
    outl: *mut usize,
    outsize: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `finish`.
        c_int::from(unsafe { finish(c, out, outl, outsize) })
    })
}

/// `EVP_MAC_finalXOF`: HMAC is not an XOF (`final error`).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MAC_finalXOF(
    _ctx: *mut EvpMacCtx,
    _out: *mut c_uchar,
    _outsize: usize,
) -> c_int {
    crate::ffi::guard(0, || {
        raise!(lib::EVP, reason::EVP_FINAL_ERROR, c"EVP_DigestFinal_ex");
        0
    })
}

/// `EVP_Q_mac`: one-shot MAC; `out` null: buffer allocated by
/// `CRYPTO_malloc` (to be freed by `OPENSSL_free`).
///
/// # Safety
///
/// Valid C strings or null; `key` / `data`: `keylen` / `datalen` readable
/// bytes; `out`: null or `outsize` writable bytes; `outlen`: null or
/// writable; `params`: terminated array or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_Q_mac(
    _libctx: *mut c_void,
    name: *const c_char,
    _propq: *const c_char,
    subalg: *const c_char,
    params: *const OsslParam,
    key: *const c_void,
    keylen: usize,
    data: *const c_uchar,
    datalen: usize,
    out: *mut c_uchar,
    outsize: usize,
    outlen: *mut usize,
) -> *mut c_uchar {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid C string or null (contract).
        let Some(n) = (unsafe { ffi::cstr_utf8(name) }) else {
            return core::ptr::null_mut();
        };
        if resolve(n).is_none() {
            return core::ptr::null_mut();
        }
        let mut c = EvpMacCtx {
            digest: None,
            key: None,
            cur: None,
            inited: None,
            finished: false,
        };
        // SAFETY: valid C string or null (contract).
        if let Some(sub) = unsafe { ffi::cstr_utf8(subalg) } {
            match digest_param(sub, c"hmac_set_ctx_params", false) {
                Some(alg) => c.digest = Some(alg),
                None => return core::ptr::null_mut(),
            }
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `apply`.
        if !unsafe { apply(&mut c, params) } {
            return core::ptr::null_mut();
        }
        // SAFETY: `keylen` readable bytes (contract).
        let Some(k) = (unsafe { ffi::bytes(key.cast::<u8>(), keylen) }) else {
            return core::ptr::null_mut();
        };
        c.key = Some(SecretBytes::from_slice(k));
        if !start(&mut c) {
            return core::ptr::null_mut();
        }
        // SAFETY: `datalen` readable bytes (contract).
        let Some(d) = (unsafe { ffi::bytes(data, datalen) }) else {
            return core::ptr::null_mut();
        };
        if let Some(m) = c.cur.as_mut() {
            m.update(d);
        }
        let size = c.inited.map_or(0, DigestAlgorithm::output_len);
        let (dst, cap) = if out.is_null() {
            // SAFETY: C allocation without precondition.
            let p = unsafe { crate::mem::CRYPTO_malloc(size, core::ptr::null(), 0) }.cast::<u8>();
            if p.is_null() {
                return core::ptr::null_mut();
            }
            (p, size)
        } else {
            (out, outsize)
        };
        let mut len = 0usize;
        // SAFETY: `dst`: `cap` writable bytes; `len` local.
        if !unsafe { finish(&mut c, dst, &mut len, cap) } {
            if out.is_null() {
                // SAFETY: `dst` comes from `CRYPTO_malloc` above.
                unsafe { crate::mem::CRYPTO_free(dst.cast(), core::ptr::null(), 0) };
            }
            return core::ptr::null_mut();
        }
        // SAFETY: `outlen` null or writable (contract).
        unsafe { ffi::set(outlen, len) };
        dst
    })
}
