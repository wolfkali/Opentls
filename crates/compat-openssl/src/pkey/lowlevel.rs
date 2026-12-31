//! `EVP_PKEY` bridges to the low-level objects and legacy entry points
//! (decisions.md §1.28): `EVP_PKEY_assign`, `EVP_PKEY_set1_RSA` /
//! `set1_EC_KEY`, `EVP_PKEY_get0_RSA` / `get1_RSA` / `get0_EC_KEY` /
//! `get1_EC_KEY`, `EVP_PKEY_todata`,
//! `EVP_PKEY_copy_parameters`, `EVP_PKEY_get_group_name`,
//! `EVP_PKEY_paramgen*`, `EVP_PKEY_new_mac_key` (HMAC through
//! `EVP_DigestSign*`), HKDF through `EVP_PKEY_derive`
//! (`EVP_PKEY_CTX_set_hkdf_*`), `EVP_KEM_fetch` / `EVP_KEM_free`.
//!
//! Child module of `pkey`: it reads the key material directly; the
//! cryptography stays in `crypto-core` (HKDF through the `EVP_KDF`
//! implementation of [`crate::evp_kdf`], HMAC through
//! `crypto_core::mac::HmacAny`).
//!
//! Low-level views: `EVP_PKEY_get0_RSA` / `get0_EC_KEY` return an object
//! built once from the key and cached in the `EVP_PKEY` (as OpenSSL 3+:
//! changes made to it are not reflected back into the key);
//! `EVP_PKEY_assign` takes over the caller's reference and keeps the very
//! same object as the cached view. `EVP_PKEY_assign` and
//! `EVP_PKEY_copy_parameters` modify the key in place even when it is
//! shared, as OpenSSL (decisions.md §1.29): every holder of a reference
//! sees the new material. Threading contract (OpenSSL's): the key must not
//! be used by anyone during the modification; see `InPlace` (parent module).
//! Objects that copied the material earlier (an `SSL_CTX` certificate and
//! key pair) keep their copy; an `EVP_PKEY_CTX` created before reads the
//! new material but keeps the key type it was created for.

use core::ffi::{CStr, c_char, c_int, c_uchar, c_void};
use std::sync::OnceLock;

use crypto_core::digest::DigestAlgorithm;
use crypto_core::ec::{EcPoint, EcPrivateKey};
use crypto_core::mac::HmacAny;
use crypto_core::secret::SecretBytes;

use super::{
    EvpPkey, EvpPkeyCtx, Key, Kind, Op, RsaParts, SigState, ctx_mut, hand_out, not_initialized,
    pkey,
};
use crate::ec_key::{self, EcKey};
use crate::err::{self, lib, raise, reason};
use crate::ffi;
use crate::params::OsslParam;
use crate::rsa_key::{self, Rsa};

/// `EVP_PKEY_HMAC`.
pub(super) const NID_HMAC: c_int = 855;
/// `EVP_PKEY_HKDF`.
pub(super) const NID_HKDF: c_int = 1036;
/// `EVP_PKEY_RSA`.
const NID_RSA: c_int = 6;
/// `EVP_PKEY_EC`.
const NID_EC: c_int = 408;
/// `EVP_R_EXPECTING_AN_RSA_KEY`.
const EVP_R_EXPECTING_AN_RSA_KEY: c_int = 127;
/// `EVP_R_EXPECTING_A_EC_KEY`.
const EVP_R_EXPECTING_A_EC_KEY: c_int = 142;
/// `EVP_R_MISSING_PARAMETERS`.
const EVP_R_MISSING_PARAMETERS: c_int = 103;
/// `EVP_R_DIFFERENT_PARAMETERS`.
const EVP_R_DIFFERENT_PARAMETERS: c_int = 153;
/// `EC_R_MISSING_PARAMETERS`.
const EC_R_MISSING_PARAMETERS: c_int = 124;
/// Maximum HKDF `info` accumulated by `EVP_PKEY_CTX_add1_hkdf_info`
/// (OpenSSL's `HKDF_MAXINFO`).
const HKDF_MAXINFO: usize = 32 * 1024;

// ---------------------------------------------------------------------------
// Cached low-level views
// ---------------------------------------------------------------------------

/// Owned reference to an `RSA` object.
struct RsaHandle(*mut Rsa);
// SAFETY: the object is reference-counted atomically and only read through
// shared accessors once cached.
unsafe impl Send for RsaHandle {}
// SAFETY: see `Send`.
unsafe impl Sync for RsaHandle {}
impl Drop for RsaHandle {
    fn drop(&mut self) {
        // SAFETY: one reference held by the handle.
        unsafe { rsa_key::RSA_free(self.0) };
    }
}

/// Owned reference to an `EC_KEY` object.
struct EcHandle(*mut EcKey);
// SAFETY: as `RsaHandle`.
unsafe impl Send for EcHandle {}
// SAFETY: see `Send`.
unsafe impl Sync for EcHandle {}
impl Drop for EcHandle {
    fn drop(&mut self) {
        // SAFETY: one reference held by the handle.
        unsafe { ec_key::eckey_release(self.0) };
    }
}

/// Low-level views of an `EVP_PKEY` (built on first request).
#[derive(Default)]
pub(super) struct Legacy {
    /// `RSA` view.
    rsa: OnceLock<RsaHandle>,
    /// `EC_KEY` view.
    ec: OnceLock<EcHandle>,
}

/// `RSA` view of a key (`None` if it is not an RSA key).
fn rsa_view(k: &EvpPkey) -> Option<*mut Rsa> {
    let Key::Rsa { sk, pk, .. } = &*k.key else {
        return None;
    };
    let h = k.legacy.rsa.get_or_init(|| {
        let (n, e) = (pk.n(), pk.e());
        let d = sk.as_ref().map(|s| s.d());
        let crt = sk.as_ref().and_then(|s| s.crt_components());
        let crt_ref = crt
            .as_ref()
            .map(|c| c.each_ref().map(SecretBytes::expose_secret));
        let obj = Rsa::from_parts(&n, &e, d.as_ref().map(SecretBytes::expose_secret), crt_ref);
        RsaHandle(ffi::into_raw(obj))
    });
    Some(h.0)
}

/// `EC_KEY` view of a key (`None` if it is not an EC key).
fn ec_view(k: &EvpPkey) -> Option<*mut EcKey> {
    let obj = || match &*k.key {
        Key::Ec { sk, pk } => {
            let d = sk.as_ref().map(EcPrivateKey::d);
            Some(EcKey::from_parts(
                pk.curve(),
                d.as_ref().map(SecretBytes::expose_secret),
                Some(EcPoint::from_public_key(pk)),
            ))
        }
        Key::EcParams(c) => Some(EcKey::from_parts(*c, None, None)),
        _ => None,
    };
    if let Some(h) = k.legacy.ec.get() {
        return Some(h.0);
    }
    let o = obj()?;
    Some(k.legacy.ec.get_or_init(|| EcHandle(ffi::into_raw(o))).0)
}

/// `EVP_PKEY_get0_RSA`: cached `RSA` view (owned by the key).
///
/// # Safety
///
/// `p`: null or a valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get0_RSA(p: *const EvpPkey) -> *const Rsa {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: contract forwarded.
        match unsafe { pkey(p) }.and_then(rsa_view) {
            Some(r) => r.cast_const(),
            None => {
                raise!(lib::EVP, EVP_R_EXPECTING_AN_RSA_KEY, c"EVP_PKEY_get0_RSA");
                core::ptr::null()
            }
        }
    })
}

/// `EVP_PKEY_get1_RSA`: same object, one more reference (to be freed by
/// `RSA_free`).
///
/// # Safety
///
/// `p`: null or a valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get1_RSA(p: *mut EvpPkey) -> *mut Rsa {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        match unsafe { pkey(p) }.and_then(rsa_view) {
            Some(r) => {
                // SAFETY: live object held by the key's cache.
                unsafe { rsa_key::rsa_up_ref(r) };
                r
            }
            None => {
                raise!(lib::EVP, EVP_R_EXPECTING_AN_RSA_KEY, c"EVP_PKEY_get1_RSA");
                core::ptr::null_mut()
            }
        }
    })
}

/// `EVP_PKEY_get0_EC_KEY`: cached `EC_KEY` view (owned by the key).
///
/// # Safety
///
/// `p`: null or a valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get0_EC_KEY(p: *const EvpPkey) -> *const EcKey {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: contract forwarded.
        match unsafe { pkey(p) }.and_then(ec_view) {
            Some(r) => r.cast_const(),
            None => {
                raise!(lib::EVP, EVP_R_EXPECTING_A_EC_KEY, c"EVP_PKEY_get0_EC_KEY");
                core::ptr::null()
            }
        }
    })
}

/// `EVP_PKEY_get1_EC_KEY`: same object, one more reference (to be freed by
/// `EC_KEY_free`).
///
/// # Safety
///
/// `p`: null or a valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get1_EC_KEY(p: *mut EvpPkey) -> *mut EcKey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        match unsafe { pkey(p) }.and_then(ec_view) {
            Some(k) => {
                // SAFETY: live object held by the key's cache.
                unsafe { ec_key::eckey_up_ref(k) };
                k
            }
            None => {
                raise!(lib::EVP, EVP_R_EXPECTING_A_EC_KEY, c"EVP_PKEY_get0_EC_KEY");
                core::ptr::null_mut()
            }
        }
    })
}

/// `EVP_PKEY_set1_RSA`: `EVP_PKEY_assign` with one more reference to
/// `key`, given back on failure (RSA below 2048 bits: refused).
///
/// # Safety
///
/// `p`: as [`EVP_PKEY_assign`]; `key`: null or a valid `RSA` (possibly the
/// cached view of `p`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_set1_RSA(p: *mut EvpPkey, key: *mut Rsa) -> c_int {
    ffi::guard(0, || {
        // SAFETY: null (nothing) or live object (contract).
        unsafe { rsa_key::rsa_up_ref(key) };
        // SAFETY: contract forwarded; the reference just taken is handed
        // over on success.
        let r = unsafe { EVP_PKEY_assign(p, NID_RSA, key.cast()) };
        if r != 1 {
            // SAFETY: reference taken above, not handed over.
            unsafe { rsa_key::RSA_free(key) };
        }
        r
    })
}

/// `EVP_PKEY_set1_EC_KEY`: `EVP_PKEY_assign` with one more reference to
/// `key`, given back on failure.
///
/// # Safety
///
/// `p`: as [`EVP_PKEY_assign`]; `key`: null or a valid `EC_KEY` (possibly
/// the cached view of `p`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_set1_EC_KEY(p: *mut EvpPkey, key: *mut EcKey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: null (nothing) or live object (contract).
        unsafe { ec_key::eckey_up_ref(key) };
        // SAFETY: contract forwarded; the reference just taken is handed
        // over on success.
        let r = unsafe { EVP_PKEY_assign(p, NID_EC, key.cast()) };
        if r != 1 {
            // SAFETY: reference taken above, not handed over.
            unsafe { ec_key::eckey_release(key) };
        }
        r
    })
}

/// Replaces the material of a key in place, shared or not (as OpenSSL:
/// decisions.md §1.29); the old material is dropped (its secrets wiped,
/// its `RSA` / `EC_KEY` views given back) after the replacement.
///
/// # Safety
///
/// `k`: a valid key that no one uses during the call, in this thread or
/// another (C API rule, see [`InPlace`](super::InPlace)); no reference to
/// its material is alive.
pub(super) unsafe fn replace_material(k: &EvpPkey, key: Key, legacy: Legacy) {
    // SAFETY: no reference to the material is alive and no concurrent use
    // (contract forwarded).
    let old_key = unsafe { k.key.replace(key) };
    // SAFETY: as above.
    let old_legacy = unsafe { k.legacy.replace(legacy) };
    k.restamp();
    drop(old_legacy);
    drop(old_key);
}

/// Key material of an `RSA` object (refusal recorded).
fn key_of_rsa(r: &Rsa, func: &CStr) -> Option<Key> {
    let Some(p) = r.parts() else {
        raise!(lib::RSA, reason::PASSED_NULL_PARAMETER, func);
        return None;
    };
    let get = |i: usize| p.crt.get(i)?.as_ref().map(SecretBytes::expose_secret);
    let parts = RsaParts {
        n: Some(&p.n),
        e: Some(&p.e),
        d: p.d.as_ref().map(SecretBytes::expose_secret),
        p: get(0),
        q: get(1),
        dp: get(2),
        dq: get(3),
        qinv: get(4),
    };
    match Key::from_rsa(&parts) {
        Ok(k) => Some(k),
        Err(e @ crypto_core::Error::Prohibited { .. }) => {
            err::prohibited(func, "RSA < 2048 bits", &e);
            None
        }
        Err(_) => {
            raise!(lib::EVP, reason::EVP_KEY_SETUP_FAILED, func);
            None
        }
    }
}

/// Key material of an `EC_KEY` object (refusal recorded).
///
/// A private scalar outside `[1, n − 1]` (or not matching the public
/// point) is accepted by `EC_KEY_set_private_key`, as OpenSSL
/// (decisions.md §1.29), but never becomes key material: the `EVP_PKEY`
/// keeps the public point (or the curve only), so signing and ECDH fail
/// with "not a private key" instead of using an invalid scalar. The
/// `EC_KEY` itself, with its scalar, stays reachable through
/// `EVP_PKEY_get0_EC_KEY`.
fn key_of_ec(k: &EcKey, func: &CStr) -> Option<Key> {
    let Some((curve, d, q)) = k.parts() else {
        raise!(lib::EC, EC_R_MISSING_PARAMETERS, func);
        return None;
    };
    let pk = match q {
        Some(q) => match q.to_public_key() {
            Ok(pk) => Some(pk),
            Err(_) => {
                raise!(lib::EC, reason::EC_POINT_IS_NOT_ON_CURVE, func);
                return None;
            }
        },
        None => None,
    };
    let sk = d.and_then(|d| {
        match &pk {
            Some(pk) => EcPrivateKey::from_parts(curve, d.expose_secret(), pk),
            None => EcPrivateKey::from_bytes(curve, d.expose_secret()),
        }
        .ok()
    });
    let key = match (sk, pk) {
        (Some(sk), _) => {
            let pk = sk.public_key().clone();
            Key::Ec { sk: Some(sk), pk }
        }
        (None, Some(pk)) => Key::Ec { sk: None, pk },
        (None, None) => Key::EcParams(curve),
    };
    Some(key)
}

/// `EVP_PKEY_assign`: `EVP_PKEY_RSA` (`RSA *`) or `EVP_PKEY_EC`
/// (`EC_KEY *`); the caller's reference is taken over on success only.
/// RSA below 2048 bits, DH, DSA and other types are refused.
///
/// # Safety
///
/// `p`: valid key, not used elsewhere during the call (it may be shared:
/// every holder sees the new material); `key`: object of the type `type_`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_assign(p: *mut EvpPkey, type_: c_int, key: *mut c_void) -> c_int {
    const FUNC: &CStr = c"EVP_PKEY_assign";
    ffi::guard(0, || {
        if key.is_null() {
            return 0;
        }
        let legacy = Legacy::default();
        let material = match type_ {
            NID_RSA => {
                // SAFETY: `key` is an `RSA` (contract).
                let Some(r) = (unsafe { rsa_key::rsa(key.cast::<Rsa>()) }) else {
                    return 0;
                };
                let Some(m) = key_of_rsa(r, FUNC) else {
                    return 0;
                };
                if legacy.rsa.set(RsaHandle(key.cast())).is_err() {
                    return 0;
                }
                m
            }
            NID_EC => {
                // SAFETY: `key` is an `EC_KEY` (contract).
                let Some(k) = (unsafe { ec_key::eckey(key.cast::<EcKey>()) }) else {
                    return 0;
                };
                let Some(m) = key_of_ec(k, FUNC) else {
                    return 0;
                };
                if legacy.ec.set(EcHandle(key.cast())).is_err() {
                    return 0;
                }
                m
            }
            other => {
                let name = match other {
                    28 | 920 => "DH",
                    116 => "DSA",
                    _ => "",
                };
                match crypto_core::policy::check_name(name) {
                    Err(e) if !name.is_empty() => err::prohibited(FUNC, name, &e),
                    _ => raise!(lib::EVP, reason::EVP_UNSUPPORTED_ALGORITHM, FUNC),
                }
                return 0;
            }
        };
        // SAFETY: (a) null (gives `None`) or a live key (C contract); (b)
        // valid; (c) shared borrow, dropped before the call returns.
        let Some(target) = (unsafe { pkey(p) }) else {
            // The handle in `legacy` must not release the caller's reference.
            core::mem::forget(legacy);
            return 0;
        };
        // SAFETY: the key is not used elsewhere during the call (C API rule,
        // as OpenSSL); no reference to its material is alive here.
        unsafe { replace_material(target, material, legacy) };
        1
    })
}

/// `EVP_PKEY_copy_parameters`: curve of `from` into `to` (empty `to`, or
/// EC key of the same curve).
///
/// # Safety
///
/// `to`, `from`: valid keys.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_copy_parameters(to: *mut EvpPkey, from: *const EvpPkey) -> c_int {
    const FUNC: &CStr = c"EVP_PKEY_copy_parameters";
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let (Some(t), Some(f)) = (unsafe { pkey(to) }, unsafe { pkey(from) }) else {
            return 0;
        };
        let Some(curve) = f.key.curve() else {
            raise!(lib::EVP, EVP_R_MISSING_PARAMETERS, FUNC);
            return 0;
        };
        match (&*t.key, t.key.curve()) {
            (_, Some(c)) if c == curve => 1,
            (_, Some(_)) => {
                raise!(lib::EVP, EVP_R_DIFFERENT_PARAMETERS, FUNC);
                0
            }
            (Key::Empty, None) => {
                // SAFETY: `to` is not used elsewhere during the call (C API
                // rule, as OpenSSL); the borrow of its material taken by
                // the `match` is no longer used, and `from` is another key
                // (an empty key has no curve).
                unsafe { replace_material(t, Key::EcParams(curve), Legacy::default()) };
                1
            }
            _ => {
                raise!(lib::EVP, reason::EVP_DIFFERENT_KEY_TYPES, FUNC);
                0
            }
        }
    })
}

/// `EVP_PKEY_get_group_name` (`group` parameter of EC keys).
///
/// # Safety
///
/// `p`: valid key; `name`: null or `size` writable bytes; `len`: null or
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_get_group_name(
    p: *const EvpPkey,
    name: *mut c_char,
    size: usize,
    len: *mut usize,
) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe {
        super::EVP_PKEY_get_utf8_string_param(p, c"group".as_ptr(), name, size, len)
    })
}

// ---------------------------------------------------------------------------
// Parameter generation
// ---------------------------------------------------------------------------

/// `EVP_PKEY_paramgen_init`: EC only (DH parameters are refused at
/// context creation).
///
/// # Safety
///
/// `ctx`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_paramgen_init(ctx: *mut EvpPkeyCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return 0;
        };
        if c.kind != Kind::Ec {
            raise!(
                lib::EVP,
                reason::EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE,
                c"EVP_PKEY_paramgen_init"
            );
            return -2;
        }
        c.op = Op::Paramgen;
        1
    })
}

/// `EVP_PKEY_paramgen`: key holding only the context's curve.
///
/// # Safety
///
/// `ctx`: valid context; `ppkey`: writable, `*ppkey` null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_paramgen(
    ctx: *mut EvpPkeyCtx,
    ppkey: *mut *mut EvpPkey,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return -1;
        };
        if c.op != Op::Paramgen {
            return not_initialized(c"EVP_PKEY_paramgen");
        }
        let Some(curve) = c.group else {
            raise!(
                lib::EVP,
                reason::EVP_PROVIDER_KEYMGMT_FAILURE,
                c"evp_keymgmt_gen",
                "EC key generation:OpenSSL EC implementation"
            );
            return 0;
        };
        // SAFETY: contract forwarded.
        unsafe { hand_out(ppkey, Key::EcParams(curve), c"EVP_PKEY_paramgen") }
    })
}

// ---------------------------------------------------------------------------
// HMAC keys (EVP_DigestSign*)
// ---------------------------------------------------------------------------

/// `EVP_PKEY_new_mac_key`: `EVP_PKEY_HMAC` only (CMAC and others are
/// removed, decisions.md §1.12).
///
/// # Safety
///
/// `key`: `keylen` readable bytes (null if `keylen` is 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_new_mac_key(
    type_: c_int,
    _e: *mut c_void,
    key: *const c_uchar,
    keylen: c_int,
) -> *mut EvpPkey {
    const FUNC: &CStr = c"EVP_PKEY_new_mac_key";
    ffi::guard(core::ptr::null_mut(), || {
        if type_ != NID_HMAC {
            let name = match type_ {
                894 => "CMAC",
                1062 => "SipHash",
                1061 => "Poly1305",
                _ => "",
            };
            match crypto_core::policy::check_name(name) {
                Err(e) if !name.is_empty() => err::prohibited(FUNC, name, &e),
                _ => raise!(lib::EVP, reason::EVP_UNSUPPORTED_ALGORITHM, FUNC),
            }
            return core::ptr::null_mut();
        }
        let Ok(n) = usize::try_from(keylen) else {
            return core::ptr::null_mut();
        };
        // An empty HMAC key is refused, as OpenSSL does.
        if n == 0 || key.is_null() {
            raise!(lib::EVP, reason::EVP_UNSUPPORTED_ALGORITHM, c"int_ctx_new");
            return core::ptr::null_mut();
        }
        // SAFETY: `n` readable bytes (contract).
        match unsafe { ffi::bytes(key, n) } {
            Some(k) => super::new_pkey(Key::Hmac(SecretBytes::from_slice(k))),
            None => core::ptr::null_mut(),
        }
    })
}

/// Running HMAC of an `EVP_DigestSign*` context (copyable).
pub(crate) struct MacState(HmacAny);

impl Clone for MacState {
    fn clone(&self) -> Self {
        Self(self.0.duplicate())
    }
}

impl MacState {
    /// Feeds data.
    pub(super) fn update(&mut self, d: &[u8]) {
        self.0.update(d);
    }

    /// Tag size.
    pub(super) fn len(&self) -> usize {
        self.0.output_len()
    }

    /// Tag of the data so far (the state is kept: replayable, like
    /// OpenSSL's `EVP_DigestSignFinal`).
    pub(super) fn tag(&self, extra: Option<&[u8]>) -> Option<Vec<u8>> {
        let mut h = self.0.duplicate();
        if let Some(x) = extra {
            h.update(x);
        }
        let mut out = vec![0u8; h.output_len()];
        h.finalize_into(&mut out).ok()?;
        Some(out)
    }
}

/// `EVP_DigestSignInit*` for an HMAC key: running MAC with `md` (SHA-256
/// by default). `None` (error recorded) for a refused digest.
pub(super) fn hmac_state(c: &EvpPkeyCtx, md: Option<DigestAlgorithm>) -> Option<MacState> {
    let Some(Key::Hmac(k)) = c.pkey.as_ref().map(|r| &*r.get().key) else {
        raise!(lib::EVP, reason::EVP_NO_KEY_SET, c"do_sigver_init");
        return None;
    };
    let alg = md.unwrap_or(DigestAlgorithm::Sha256);
    match HmacAny::new(alg, k.expose_secret()) {
        Ok(h) => Some(MacState(h)),
        Err(_) => {
            raise!(lib::EVP, reason::EVP_INVALID_DIGEST, c"do_sigver_init");
            None
        }
    }
}

/// HMAC of the signature state, if any (`EVP_DigestSign*`).
pub(super) fn mac_of(st: &mut SigState) -> Option<&mut MacState> {
    st.mac.as_mut()
}

// ---------------------------------------------------------------------------
// HKDF through EVP_PKEY_derive
// ---------------------------------------------------------------------------

/// HKDF parameters of an `EVP_PKEY_CTX` (`EVP_PKEY_HKDF`).
#[derive(Default)]
pub(super) struct HkdfParams {
    /// Digest.
    md: Option<DigestAlgorithm>,
    /// Mode (0 extract and expand, 1 extract only, 2 expand only).
    mode: c_int,
    /// Salt.
    salt: Option<Vec<u8>>,
    /// Input key.
    key: Option<SecretBytes>,
    /// Accumulated `info`.
    info: Vec<u8>,
}

impl Clone for HkdfParams {
    fn clone(&self) -> Self {
        Self {
            md: self.md,
            mode: self.mode,
            salt: self.salt.clone(),
            key: self.key.as_ref().map(SecretBytes::duplicate),
            info: self.info.clone(),
        }
    }
}

/// HKDF derivation context of a call (`-2` with OpenSSL's error
/// otherwise).
///
/// # Safety
///
/// `ctx`: null or valid context.
unsafe fn hkdf_ctx<'a>(ctx: *mut EvpPkeyCtx) -> Result<&'a mut EvpPkeyCtx, c_int> {
    // SAFETY: contract forwarded.
    match unsafe { ctx_mut(ctx) } {
        Some(c) if c.kind == Kind::Hkdf && c.op == Op::Derive => Ok(c),
        _ => {
            raise!(
                lib::EVP,
                reason::EVP_COMMAND_NOT_SUPPORTED,
                c"evp_pkey_ctx_set_md"
            );
            Err(-2)
        }
    }
}

/// `EVP_PKEY_CTX_set_hkdf_md`.
///
/// # Safety
///
/// `ctx`: null or valid context; `md`: null or valid `EVP_MD`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_hkdf_md(
    ctx: *mut EvpPkeyCtx,
    md: *const crate::digest::EvpMd,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let c = match unsafe { hkdf_ctx(ctx) } {
            Ok(c) => c,
            Err(r) => return r,
        };
        match crate::digest::algorithm(md).filter(|a| !a.is_xof()) {
            Some(a) => {
                c.hkdf.md = Some(a);
                1
            }
            None => {
                raise!(
                    lib::PROV,
                    reason::PROV_INVALID_DIGEST,
                    c"hkdf_common_set_ctx_params"
                );
                0
            }
        }
    })
}

/// `EVP_PKEY_CTX_set_hkdf_mode` (0, 1 or 2).
///
/// # Safety
///
/// `ctx`: null or valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_CTX_set_hkdf_mode(ctx: *mut EvpPkeyCtx, mode: c_int) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let c = match unsafe { hkdf_ctx(ctx) } {
            Ok(c) => c,
            Err(r) => return r,
        };
        if !(0..=2).contains(&mode) {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_MODE,
                c"hkdf_common_set_ctx_params"
            );
            return 0;
        }
        c.hkdf.mode = mode;
        1
    })
}

/// Bytes of a `set1` / `add1` call (`len` < 0 refused).
///
/// # Safety
///
/// `p`: `len` readable bytes (null if 0).
unsafe fn input<'a>(p: *const c_uchar, len: c_int) -> Option<&'a [u8]> {
    let n = usize::try_from(len).ok()?;
    if n == 0 {
        return Some(&[]);
    }
    // SAFETY: `n` readable bytes (contract).
    unsafe { ffi::bytes(p, n) }
}

/// Declares the HKDF byte setters.
macro_rules! hkdf_setters {
    ($($(#[$d:meta])* $name:ident => |$c:ident, $v:ident| $body:expr;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `ctx`: null or valid context; data: `len` readable bytes.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: *mut EvpPkeyCtx, data: *const c_uchar, len: c_int) -> c_int {
            ffi::guard(0, || {
                // SAFETY: contract forwarded.
                let $c = match unsafe { hkdf_ctx(ctx) } {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                // SAFETY: contract forwarded.
                let Some($v) = (unsafe { input(data, len) }) else {
                    return 0;
                };
                $body
            })
        }
    )+};
}

hkdf_setters! {
    /// `EVP_PKEY_CTX_set1_hkdf_salt`.
    EVP_PKEY_CTX_set1_hkdf_salt => |c, v| {
        c.hkdf.salt = Some(v.to_vec());
        1
    };
    /// `EVP_PKEY_CTX_set1_hkdf_key`.
    EVP_PKEY_CTX_set1_hkdf_key => |c, v| {
        c.hkdf.key = Some(SecretBytes::from_slice(v));
        1
    };
    /// `EVP_PKEY_CTX_add1_hkdf_info`: appends to `info`.
    EVP_PKEY_CTX_add1_hkdf_info => |c, v| {
        if c.hkdf.info.len().saturating_add(v.len()) > HKDF_MAXINFO {
            raise!(lib::PROV, reason::PROV_INVALID_INPUT_LENGTH, c"hkdf_common_set_ctx_params");
            return 0;
        }
        c.hkdf.info.extend_from_slice(v);
        1
    };
}

/// `EVP_PKEY_derive` of an HKDF context: delegated to the `EVP_KDF` HKDF
/// implementation (same checks and errors as OpenSSL's `kdf_exch` bridge:
/// extract-only gives the digest size, other modes the requested length).
///
/// # Safety
///
/// `key`: null or `*keylen` writable bytes; `keylen`: non-null, writable.
pub(super) unsafe fn hkdf_derive(c: &EvpPkeyCtx, key: *mut c_uchar, keylen: *mut usize) -> c_int {
    use crate::evp_kdf::{
        EVP_KDF_CTX_free, EVP_KDF_CTX_new, EVP_KDF_CTX_set_params, EVP_KDF_derive, EVP_KDF_fetch,
    };
    use crate::params::{
        OSSL_PARAM_construct_end, OSSL_PARAM_construct_int, OSSL_PARAM_construct_octet_string,
        OSSL_PARAM_construct_utf8_string,
    };
    let h = &c.hkdf;
    let size = match (h.mode, h.md) {
        (1, Some(d)) => Some(d.output_len()),
        _ => None,
    };
    if key.is_null() {
        // SAFETY: `keylen` writable (contract).
        unsafe { ffi::set(keylen, size.unwrap_or(usize::MAX)) };
        return 1;
    }
    // SAFETY: `keylen` readable (contract).
    let cap = unsafe { keylen.read_unaligned() };
    let out_len = match size {
        Some(s) if cap < s => {
            raise!(
                lib::PROV,
                reason::PROV_OUTPUT_BUFFER_TOO_SMALL,
                c"kdf_derive"
            );
            return 0;
        }
        Some(s) => s,
        None => cap,
    };
    // SAFETY: static C string.
    let kdf = unsafe { EVP_KDF_fetch(core::ptr::null_mut(), c"HKDF".as_ptr(), core::ptr::null()) };
    let kctx = EVP_KDF_CTX_new(kdf);
    if kctx.is_null() {
        return 0;
    }
    let mut mode = h.mode;
    let mut ps: Vec<OsslParam> = Vec::with_capacity(6);
    if let Some(d) = h.md {
        let name = crate::digest::fetched_name(d);
        // SAFETY: `name`: static C string, read only.
        ps.push(unsafe {
            OSSL_PARAM_construct_utf8_string(c"digest".as_ptr(), name.as_ptr().cast_mut(), 0)
        });
    }
    ps.push(OSSL_PARAM_construct_int(c"mode".as_ptr(), &raw mut mode));
    let oct = |k: &CStr, v: &[u8]| {
        OSSL_PARAM_construct_octet_string(k.as_ptr(), v.as_ptr().cast_mut().cast(), v.len())
    };
    if let Some(s) = h.salt.as_deref() {
        ps.push(oct(c"salt", s));
    }
    if let Some(k) = h.key.as_ref() {
        ps.push(oct(c"key", k.expose_secret()));
    }
    if !h.info.is_empty() {
        ps.push(oct(c"info", &h.info));
    }
    ps.push(OSSL_PARAM_construct_end());
    let mut buf = SecretBytes::zeroed(out_len);
    // SAFETY: (a) `kctx` live; (b) `ps` terminated, pointing into data that
    // outlives the call and is only read.
    let set = unsafe { EVP_KDF_CTX_set_params(kctx, ps.as_ptr()) } == 1;
    let ok = set && {
        let out = buf.expose_secret_mut().as_mut_ptr();
        // SAFETY: (a) `kctx` live; (b) `out`: `out_len` writable bytes owned
        // by `buf`; (c) exclusive for the call.
        (unsafe { EVP_KDF_derive(kctx, out, out_len, core::ptr::null()) }) == 1
    };
    // SAFETY: context created above, not used afterwards.
    unsafe { EVP_KDF_CTX_free(kctx) };
    if !ok {
        return 0;
    }
    // SAFETY: `keylen` writable; `key`: `cap ≥ out_len` writable bytes.
    unsafe { ffi::set(keylen, out_len) };
    // SAFETY: as above; internal source buffer: no overlap.
    c_int::from(unsafe { ffi::write(key, buf.expose_secret()) })
}

// ---------------------------------------------------------------------------
// EVP_PKEY_todata
// ---------------------------------------------------------------------------

/// `OSSL_PARAM_UNSIGNED_INTEGER`.
const T_UINT: u32 = 2;
/// `OSSL_PARAM_UTF8_STRING`.
const T_UTF8: u32 = 4;
/// `OSSL_PARAM_OCTET_STRING`.
const T_OCTETS: u32 = 5;

/// One exported parameter: name, type, value (big-endian for integers).
struct Exported {
    /// Name.
    key: &'static CStr,
    /// `OSSL_PARAM_*` type.
    ty: u32,
    /// Value (secret values wiped on drop).
    value: SecretBytes,
}

/// Parameters of a key for a selection (`EVP_PKEY_KEYPAIR`…).
fn export(k: &Key, selection: c_int) -> Option<Vec<Exported>> {
    let want_priv = selection & 1 != 0;
    let want_pub = selection & 2 != 0;
    let want_dom = selection & 4 != 0;
    let mut v = Vec::new();
    let mut put = |key: &'static CStr, ty: u32, val: &[u8]| {
        v.push(Exported {
            key,
            ty,
            value: SecretBytes::from_slice(val),
        });
    };
    match k {
        Key::Empty | Key::Hmac(_) => return None,
        Key::EcParams(c) => put(c"group", T_UTF8, c.name().as_bytes()),
        Key::Ec { sk, pk } => {
            if want_dom || want_pub || want_priv {
                put(c"group", T_UTF8, pk.curve().name().as_bytes());
            }
            if want_pub {
                put(c"pub", T_OCTETS, &pk.to_sec1(false));
            }
            if let (true, Some(sk)) = (want_priv, sk) {
                put(c"priv", T_UINT, sk.d().expose_secret());
            }
        }
        Key::Rsa { sk, pk, .. } => {
            if want_pub || want_priv {
                put(c"n", T_UINT, &pk.n());
                put(c"e", T_UINT, &pk.e());
            }
            if let (true, Some(sk)) = (want_priv, sk) {
                put(c"d", T_UINT, sk.d().expose_secret());
                if let Some([p, q, dp, dq, qi]) = sk.crt_components() {
                    put(c"rsa-factor1", T_UINT, p.expose_secret());
                    put(c"rsa-factor2", T_UINT, q.expose_secret());
                    put(c"rsa-exponent1", T_UINT, dp.expose_secret());
                    put(c"rsa-exponent2", T_UINT, dq.expose_secret());
                    put(c"rsa-coefficient1", T_UINT, qi.expose_secret());
                }
            }
        }
        _ => {
            if want_pub && let Some(p) = k.public() {
                put(c"pub", T_OCTETS, &p);
            }
            if want_priv && let Some(s) = k.private() {
                put(c"priv", T_OCTETS, s.expose_secret());
            }
        }
    }
    Some(v)
}

/// `EVP_PKEY_todata`: key parameters in a single block allocated by
/// `CRYPTO_zalloc` (array of `OSSL_PARAM`, then names and values), to be
/// freed (and wiped) by `OSSL_PARAM_free`. Integers are native-endian unsigned
/// (`OSSL_PARAM_UNSIGNED_INTEGER`), as OpenSSL.
///
/// # Safety
///
/// `p`: valid key; `params`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_todata(
    p: *const EvpPkey,
    selection: c_int,
    params: *mut *mut OsslParam,
) -> c_int {
    ffi::guard(0, || {
        if params.is_null() {
            return 0;
        }
        // SAFETY: contract forwarded.
        let Some(k) = (unsafe { pkey(p) }) else {
            return 0;
        };
        let Some(list) = export(&k.key, selection) else {
            raise!(
                lib::EVP,
                reason::EVP_OPERATION_NOT_SUPPORTED_FOR_KEYTYPE,
                c"EVP_PKEY_todata"
            );
            return 0;
        };
        let head = (list.len() + 1) * size_of::<OsslParam>();
        let body: usize = list
            .iter()
            .map(|e| e.key.to_bytes_with_nul().len() + e.value.expose_secret().len() + 1)
            .sum();
        let total = head + body;
        // SAFETY: C allocation without precondition (zeroed).
        let block = unsafe { crate::mem::CRYPTO_zalloc(total, core::ptr::null(), 0) }.cast::<u8>();
        if block.is_null() {
            return 0;
        }
        let mut off = head;
        let arr = block.cast::<OsslParam>();
        for (i, e) in list.iter().enumerate() {
            let kb = e.key.to_bytes_with_nul();
            let kp = block.wrapping_add(off);
            // SAFETY: inside the block (sizes summed above); internal source.
            unsafe { ffi::write(kp, kb) };
            off += kb.len();
            let mut val = e.value.expose_secret().to_vec();
            if e.ty == T_UINT && cfg!(target_endian = "little") {
                val.reverse();
            }
            if val.is_empty() && e.ty == T_UINT {
                val.push(0);
            }
            let dp = block.wrapping_add(off);
            // SAFETY: inside the block (one spare byte per value).
            unsafe { ffi::write(dp, &val) };
            off += val.len();
            if e.ty == T_UTF8 {
                // Room for the terminating zero (block zeroed).
                off += 1;
            }
            let prm = match e.ty {
                T_UTF8 => {
                    // SAFETY: `dp`: `val.len()` bytes followed by a zero.
                    unsafe {
                        crate::params::OSSL_PARAM_construct_utf8_string(
                            kp.cast(),
                            dp.cast(),
                            val.len(),
                        )
                    }
                }
                T_OCTETS => crate::params::OSSL_PARAM_construct_octet_string(
                    kp.cast(),
                    dp.cast(),
                    val.len(),
                ),
                _ => crate::params::OSSL_PARAM_construct_BN(kp.cast(), dp, val.len()),
            };
            crate::bn::wipe_vec(&mut val);
            // SAFETY: slot `i` of the array at the start of the block
            // (aligned allocation, `head` bytes reserved).
            unsafe { arr.wrapping_add(i).write(prm) };
        }
        // SAFETY: last slot of the array.
        unsafe {
            arr.wrapping_add(list.len())
                .write(crate::params::bld::allocated_end(total))
        };
        // SAFETY: `params` writable (contract).
        unsafe { params.write(arr) };
        1
    })
}

// ---------------------------------------------------------------------------
// EVP_KEM
// ---------------------------------------------------------------------------

/// `EVP_KEM` algorithm object (static).
pub struct EvpKem {
    /// Canonical name.
    name: &'static CStr,
}

/// KEMs provided: ML-KEM and the TLS hybrids.
static KEMS: [EvpKem; 7] = [
    EvpKem {
        name: c"ML-KEM-512",
    },
    EvpKem {
        name: c"ML-KEM-768",
    },
    EvpKem {
        name: c"ML-KEM-1024",
    },
    EvpKem {
        name: c"X25519MLKEM768",
    },
    EvpKem {
        name: c"X448MLKEM1024",
    },
    EvpKem {
        name: c"SecP256r1MLKEM768",
    },
    EvpKem {
        name: c"SecP384r1MLKEM1024",
    },
];

/// `EVP_KEM_fetch`: ML-KEM (`ML-KEM-768`, `MLKEM768`, OID) and the hybrid
/// KEMs; RSA (RSASVE) is refused, DHKEM (`EC`, `X25519`, `X448`: HPKE
/// outside ECH) is not provided.
///
/// # Safety
///
/// `algorithm`: null or valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KEM_fetch(
    _libctx: *mut c_void,
    algorithm: *const c_char,
    _properties: *const c_char,
) -> *mut EvpKem {
    const FUNC: &CStr = c"inner_evp_generic_fetch";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid C string or null (contract).
        let Some(n) = (unsafe { ffi::cstr_utf8(algorithm) }) else {
            return core::ptr::null_mut();
        };
        if let Some(Kind::MlKem(_) | Kind::Hybrid(_)) = Kind::from_name(n) {
            let canon = Kind::from_name(n).map(Kind::name);
            if let Some(k) = KEMS.iter().find(|k| Some(k.name) == canon) {
                return core::ptr::from_ref(k).cast_mut();
            }
        }
        if n.eq_ignore_ascii_case("RSA") {
            let e = crypto_core::Error::Prohibited {
                algorithm: "RSA KEM (RSASVE)",
                reason: "RSASVE removed from OpenTLS (decisions.md §1.12); use ML-KEM or a hybrid KEM",
            };
            err::prohibited(FUNC, "RSA KEM (RSASVE)", &e);
        } else if let Err(e) = crypto_core::policy::check_name(n) {
            err::prohibited(FUNC, n, &e);
        } else if ["EC", "X25519", "X448"]
            .iter()
            .any(|x| x.eq_ignore_ascii_case(n))
        {
            err::not_provided(FUNC, &format!("{n} (DHKEM)"));
        } else {
            err::fetch_unknown(FUNC, n);
        }
        core::ptr::null_mut()
    })
}

/// `EVP_KEM_free`: no effect (static objects).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_KEM_free(_kem: *mut EvpKem) {
    ffi::guard((), || ());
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

    #[test]
    fn hkdf_rfc5869_case1() {
        // RFC 5869 A.1.
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0..=0x0cu8).collect();
        let info: Vec<u8> = (0xf0..=0xf9u8).collect();
        unsafe {
            let c = super::super::EVP_PKEY_CTX_new_id(NID_HKDF, core::ptr::null_mut());
            assert!(!c.is_null());
            assert_eq!(super::super::EVP_PKEY_derive_init(c), 1);
            assert_eq!(EVP_PKEY_CTX_set_hkdf_md(c, crate::digest::EVP_sha256()), 1);
            assert_eq!(EVP_PKEY_CTX_set1_hkdf_salt(c, salt.as_ptr(), 13), 1);
            assert_eq!(EVP_PKEY_CTX_set1_hkdf_key(c, ikm.as_ptr(), 22), 1);
            assert_eq!(EVP_PKEY_CTX_add1_hkdf_info(c, info.as_ptr(), 4), 1);
            assert_eq!(EVP_PKEY_CTX_add1_hkdf_info(c, info.as_ptr().add(4), 6), 1);
            let mut out = [0u8; 42];
            let mut n = 42usize;
            assert_eq!(
                super::super::EVP_PKEY_derive(c, out.as_mut_ptr(), &mut n),
                1
            );
            assert_eq!(n, 42);
            assert_eq!(&out[..8], &[0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a]);
            super::super::EVP_PKEY_CTX_free(c);
        }
    }

    #[test]
    fn kem_fetch() {
        unsafe {
            assert!(
                !EVP_KEM_fetch(
                    core::ptr::null_mut(),
                    c"MLKEM768".as_ptr(),
                    core::ptr::null()
                )
                .is_null()
            );
            assert!(
                !EVP_KEM_fetch(
                    core::ptr::null_mut(),
                    c"X25519MLKEM768".as_ptr(),
                    core::ptr::null()
                )
                .is_null()
            );
            assert!(
                EVP_KEM_fetch(core::ptr::null_mut(), c"RSA".as_ptr(), core::ptr::null()).is_null()
            );
            assert!(
                EVP_KEM_fetch(core::ptr::null_mut(), c"foo".as_ptr(), core::ptr::null()).is_null()
            );
            crate::err::clear();
        }
    }
}
