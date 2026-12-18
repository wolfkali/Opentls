//! Key derivation: `EVP_KDF`, `EVP_KDF_CTX`, `EVP_KDF_derive`.
//!
//! Algorithms provided (core set): `HKDF`, `HKDF-SHA256/384/512`,
//! `TLS13-KDF`, `PBKDF2`, `ARGON2ID`, and `ARGON2I` / `ARGON2D`
//! (decisions.md §1.17). Refused: `TLS1-PRF` (TLS 1.2), `SCRYPT` and the
//! specialized KDFs (`SSHKDF`, `KBKDF`, `X963KDF`, `X942KDF`, `SSKDF`,
//! `KRB5KDF`, `SRTPKDF`, `SNMPKDF`, `PKCS12KDF`, `HMAC-DRBG-KDF`) with the
//! policy text.
//!
//! OpenSSL 4.0 behaviours reproduced (found by probing, checked by
//! `tests/diff/libcrypto_lot3.c`): errors `missing key` / `missing message
//! digest` / `missing pass` / `missing salt`, size `SIZE_MAX` except in
//! extract mode, imposed extract length (`wrong output buffer size`),
//! concatenated `info` parameters, imposed digest of `HKDF-SHAxxx`, Argon2
//! checks (`invalid salt length`, `invalid memory size`, `invalid output
//! length`, `invalid thread pool size`).
//!
//! Intended deviations: a prohibited digest (`MD5`, `SHA1`…) is refused as
//! early as `EVP_KDF_CTX_set_params`; PBKDF2 without `digest` (SHA-1 by
//! default in OpenSSL) is refused at derivation with an explicit text.

use core::ffi::{CStr, c_char, c_int, c_uchar, c_void};

use crypto_core::digest::{DigestAlgorithm, MAX_OUTPUT_LEN};
use crypto_core::kdf::{
    Argon2Params, Argon2Variant, argon2, hkdf_expand, hkdf_extract, pbkdf2_hmac,
    tls13_expand_label, tls13_extract,
};
use crypto_core::secret::SecretBytes;

use crate::err::{lib, raise, reason};
use crate::ffi;
use crate::mac::digest_param;
use crate::params::{self, OsslParam};

/// Longest output derived at once (anti-DoS): 256 MiB.
const MAX_DERIVE: usize = 1 << 28;

/// KDF family.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// HKDF (chosen or imposed digest).
    Hkdf,
    /// TLS 1.3 (RFC 8446 §7.1).
    Tls13,
    /// PBKDF2.
    Pbkdf2,
    /// Argon2 (id, i or d).
    Argon2(Argon2Variant),
}

/// An `EVP_KDF` algorithm (static object).
pub struct EvpKdf {
    /// Family.
    kind: Kind,
    /// Imposed digest (`HKDF-SHA256`…).
    fixed: Option<DigestAlgorithm>,
    /// Name.
    name: &'static CStr,
    /// Listed names (OpenSSL order).
    names: &'static [&'static CStr],
}

/// Algorithms provided.
static KDFS: [EvpKdf; 9] = [
    EvpKdf {
        kind: Kind::Hkdf,
        fixed: None,
        name: c"HKDF",
        names: &[c"HKDF"],
    },
    EvpKdf {
        kind: Kind::Hkdf,
        fixed: Some(DigestAlgorithm::Sha256),
        name: c"HKDF-SHA256",
        names: &[
            c"HKDF-SHA256",
            c"id-alg-hkdf-with-sha256",
            c"1.2.840.113549.1.9.16.3.28",
        ],
    },
    EvpKdf {
        kind: Kind::Hkdf,
        fixed: Some(DigestAlgorithm::Sha384),
        name: c"HKDF-SHA384",
        names: &[
            c"HKDF-SHA384",
            c"id-alg-hkdf-with-sha384",
            c"1.2.840.113549.1.9.16.3.29",
        ],
    },
    EvpKdf {
        kind: Kind::Hkdf,
        fixed: Some(DigestAlgorithm::Sha512),
        name: c"HKDF-SHA512",
        names: &[
            c"HKDF-SHA512",
            c"id-alg-hkdf-with-sha512",
            c"1.2.840.113549.1.9.16.3.30",
        ],
    },
    EvpKdf {
        kind: Kind::Tls13,
        fixed: None,
        name: c"TLS13-KDF",
        names: &[c"TLS13-KDF"],
    },
    EvpKdf {
        kind: Kind::Pbkdf2,
        fixed: None,
        name: c"PBKDF2",
        names: &[c"PBKDF2", c"1.2.840.113549.1.5.12"],
    },
    EvpKdf {
        kind: Kind::Argon2(Argon2Variant::Argon2id),
        fixed: None,
        name: c"ARGON2ID",
        names: &[c"ARGON2ID"],
    },
    EvpKdf {
        kind: Kind::Argon2(Argon2Variant::Argon2i),
        fixed: None,
        name: c"ARGON2I",
        names: &[c"ARGON2I"],
    },
    EvpKdf {
        kind: Kind::Argon2(Argon2Variant::Argon2d),
        fixed: None,
        name: c"ARGON2D",
        names: &[c"ARGON2D"],
    },
];

/// Recognizes an OpenTLS `EVP_KDF` by its address, without reading it.
fn known(p: *const EvpKdf) -> Option<&'static EvpKdf> {
    KDFS.iter().find(|k| core::ptr::eq(*k, p))
}

impl EvpKdf {
    /// Does name `n` designate this algorithm?
    fn matches(&self, n: &[u8]) -> bool {
        self.names
            .iter()
            .any(|c| c.to_bytes().eq_ignore_ascii_case(n))
    }
}

/// Names known to OpenSSL, neither proscribed nor provided (none since
/// decisions.md §1.17; kept for future refusals).
const NOT_PROVIDED: &[&str] = &[];

/// `EVP_KDF_fetch`.
///
/// # Safety
///
/// `algorithm` and `properties`: null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_fetch(
    _libctx: *mut c_void,
    algorithm: *const c_char,
    _properties: *const c_char,
) -> *mut EvpKdf {
    const FUNC: &CStr = c"inner_evp_generic_fetch";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid C string or null (contract).
        let Some(n) = (unsafe { ffi::cstr_utf8(algorithm) }) else {
            return core::ptr::null_mut();
        };
        if let Some(k) = KDFS.iter().find(|k| k.matches(n.as_bytes())) {
            return core::ptr::from_ref(k).cast_mut();
        }
        if let Err(e) = crypto_core::policy::check_name(n) {
            crate::err::prohibited(FUNC, n, &e);
        } else if NOT_PROVIDED.iter().any(|x| x.eq_ignore_ascii_case(n)) {
            crate::err::not_provided(FUNC, n);
        } else {
            crate::err::fetch_unknown(FUNC, n);
        }
        core::ptr::null_mut()
    })
}

/// `EVP_KDF_free`: no effect (static objects).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_KDF_free(_kdf: *mut EvpKdf) {
    crate::ffi::guard((), || {})
}

/// `EVP_KDF_up_ref`: no effect (static objects).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_KDF_up_ref(kdf: *mut EvpKdf) -> c_int {
    crate::ffi::guard(0, || c_int::from(known(kdf).is_some()))
}

/// `EVP_KDF_get0_name`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_KDF_get0_name(kdf: *const EvpKdf) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        known(kdf).map_or(core::ptr::null(), |k| k.name.as_ptr())
    })
}

/// `EVP_KDF_get0_description`: no description (like OpenSSL).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_KDF_get0_description(_kdf: *const EvpKdf) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), core::ptr::null)
}

/// `EVP_KDF_is_a`.
///
/// # Safety
///
/// `name`: null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_is_a(kdf: *const EvpKdf, name: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: valid C string or null (contract).
        let n = unsafe { ffi::cstr(name) };
        match (known(kdf), n) {
            (Some(k), Some(n)) => c_int::from(k.matches(n)),
            _ => 0,
        }
    })
}

/// `EVP_KDF_names_do_all`.
///
/// # Safety
///
/// `f`: null or a function with the expected signature.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_names_do_all(
    kdf: *const EvpKdf,
    f: Option<unsafe extern "C" fn(*const c_char, *mut c_void)>,
    data: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        let Some(k) = known(kdf) else { return 0 };
        if let Some(f) = f {
            for n in k.names {
                // SAFETY: callback supplied by the caller, static string.
                unsafe { f(n.as_ptr(), data) };
            }
        }
        1
    })
}

/// Mode HKDF / TLS13-KDF (`mode`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// `EXTRACT_AND_EXPAND` (0).
    Both,
    /// `EXTRACT_ONLY` (1).
    Extract,
    /// `EXPAND_ONLY` (2).
    Expand,
}

/// Derivation context (`EVP_KDF_CTX`); secrets wiped on free.
pub struct EvpKdfCtx {
    /// Algorithm.
    kdf: &'static EvpKdf,
    /// Digest.
    digest: Option<DigestAlgorithm>,
    /// Mode (HKDF, TLS13-KDF).
    mode: Mode,
    /// Input key (HKDF, TLS13-KDF) or password (PBKDF2, Argon2id).
    key: Option<SecretBytes>,
    /// Salt.
    salt: Option<Vec<u8>>,
    /// `info` (HKDF, concatenated).
    info: Vec<u8>,
    /// `prefix`, `label`, `data` (TLS13-KDF).
    prefix: Vec<u8>,
    /// Label.
    label: Vec<u8>,
    /// `Expand-Label` context.
    data: Vec<u8>,
    /// Iterations (PBKDF2: 2048 by default; Argon2: 3).
    iter: u32,
    /// Argon2: secret.
    secret: Option<SecretBytes>,
    /// Argon2: associated data.
    ad: Vec<u8>,
    /// Argon2: memory (KiB).
    memcost: u32,
    /// Argon2: lanes.
    lanes: u32,
    /// Argon2: requested threads.
    threads: u32,
    /// Argon2: version.
    version: u32,
}

impl EvpKdfCtx {
    /// New context for `kdf` (OpenSSL defaults).
    fn new(kdf: &'static EvpKdf) -> Self {
        Self {
            kdf,
            digest: kdf.fixed,
            mode: Mode::Both,
            key: None,
            salt: None,
            info: Vec::new(),
            prefix: Vec::new(),
            label: Vec::new(),
            data: Vec::new(),
            iter: if kdf.kind == Kind::Pbkdf2 { 2048 } else { 3 },
            secret: None,
            ad: Vec::new(),
            memcost: 8,
            lanes: 1,
            threads: 1,
            version: 0x13,
        }
    }

    /// Copy (`EVP_KDF_CTX_dup`).
    fn duplicate(&self) -> Self {
        Self {
            kdf: self.kdf,
            digest: self.digest,
            mode: self.mode,
            key: self.key.as_ref().map(SecretBytes::duplicate),
            salt: self.salt.clone(),
            info: self.info.clone(),
            prefix: self.prefix.clone(),
            label: self.label.clone(),
            data: self.data.clone(),
            iter: self.iter,
            secret: self.secret.as_ref().map(SecretBytes::duplicate),
            ad: self.ad.clone(),
            memcost: self.memcost,
            lanes: self.lanes,
            threads: self.threads,
            version: self.version,
        }
    }

    /// Output size (`EVP_KDF_CTX_get_kdf_size`).
    fn size(&self) -> usize {
        match (self.kdf.kind, self.mode, self.digest) {
            (Kind::Hkdf | Kind::Tls13, Mode::Extract, Some(d)) => d.output_len(),
            (Kind::Hkdf | Kind::Tls13, Mode::Extract, None) => 0,
            _ => usize::MAX,
        }
    }
}

/// OpenSSL internal function name for `set_params`.
const fn set_func(kind: Kind) -> &'static CStr {
    match kind {
        Kind::Hkdf => c"hkdf_common_set_ctx_params",
        Kind::Tls13 => c"kdf_tls1_3_set_ctx_params",
        Kind::Pbkdf2 => c"kdf_pbkdf2_set_ctx_params",
        Kind::Argon2(_) => c"kdf_argon2_set_ctx_params",
    }
}

/// Reads the mode (`EXTRACT_AND_EXPAND`, … or integer 0 / 1 / 2).
fn parse_mode(prm: &params::Param<'_>) -> Option<Mode> {
    let n = match prm.utf8() {
        Some(s) => match s.to_ascii_uppercase().as_str() {
            "EXTRACT_AND_EXPAND" => 0,
            "EXTRACT_ONLY" => 1,
            "EXPAND_ONLY" => 2,
            _ => return None,
        },
        None => prm.as_usize()?,
    };
    match n {
        0 => Some(Mode::Both),
        1 => Some(Mode::Extract),
        2 => Some(Mode::Expand),
        _ => None,
    }
}

/// Byte value of a parameter (absent: empty).
fn octets(prm: &params::Param<'_>) -> Option<Vec<u8>> {
    prm.octets().map(|o| o.unwrap_or(&[]).to_vec())
}

/// 32-bit integer of a parameter.
fn u32_of(prm: &params::Param<'_>) -> Option<u32> {
    prm.as_usize().and_then(|v| u32::try_from(v).ok())
}

/// Applies parameters; `false` (with OpenSSL's error) at the first refused
/// parameter.
///
/// # Safety
///
/// `p`: terminated `OSSL_PARAM` array, or null.
unsafe fn apply(c: &mut EvpKdfCtx, p: *const OsslParam) -> bool {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `parse`.
    let Some(list) = (unsafe { params::parse(p) }) else {
        return false;
    };
    let kind = c.kdf.kind;
    let func = set_func(kind);
    let mut info_reset = false;
    for prm in &list {
        let ok = match (kind, prm.key) {
            (_, b"properties") => true,
            (Kind::Hkdf | Kind::Tls13 | Kind::Pbkdf2, b"digest") => {
                if c.kdf.fixed.is_some() {
                    raise!(
                        lib::PROV,
                        reason::UNSUPPORTED,
                        c"hkdf_fixed_digest_set_ctx_params_decoder",
                        "param digest is unsupported"
                    );
                    false
                } else if let Some(x) = prm
                    .utf8()
                    .and_then(|n| DigestAlgorithm::from_name(n).ok())
                    .filter(|d| d.is_xof())
                {
                    // OpenSSL keeps the digest then refuses the XOF.
                    c.digest = Some(x);
                    raise!(lib::PROV, reason::PROV_XOF_DIGESTS_NOT_ALLOWED, func);
                    false
                } else {
                    match prm.utf8().and_then(|n| digest_param(n, func, false)) {
                        Some(d) => {
                            c.digest = Some(d);
                            true
                        }
                        None => false,
                    }
                }
            }
            (Kind::Hkdf | Kind::Tls13, b"mode") => match parse_mode(prm) {
                Some(Mode::Both) if kind == Kind::Tls13 => {
                    // OpenSSL raises the error twice (decoding then check).
                    raise!(lib::PROV, reason::PROV_INVALID_MODE, func);
                    raise!(lib::PROV, reason::PROV_INVALID_MODE, func);
                    false
                }
                Some(m) => {
                    c.mode = m;
                    true
                }
                None => {
                    raise!(lib::PROV, reason::PROV_INVALID_MODE, func);
                    false
                }
            },
            (Kind::Hkdf | Kind::Tls13, b"key") | (Kind::Pbkdf2 | Kind::Argon2(_), b"pass") => {
                match prm.octets() {
                    Some(k) => {
                        c.key = Some(SecretBytes::from_slice(k.unwrap_or(&[])));
                        true
                    }
                    None => false,
                }
            }
            (Kind::Argon2(_), b"salt") => match octets(prm) {
                Some(s) if s.len() < 8 => {
                    raise!(
                        lib::PROV,
                        reason::PROV_INVALID_SALT_LENGTH,
                        c"kdf_argon2_ctx_set_salt",
                        "min: 8"
                    );
                    false
                }
                Some(s) => {
                    c.salt = Some(s);
                    true
                }
                None => false,
            },
            (_, b"salt") => octets(prm).map(|s| c.salt = Some(s)).is_some(),
            (Kind::Hkdf, b"info") => match octets(prm) {
                Some(i) => {
                    if !info_reset {
                        c.info.clear();
                        info_reset = true;
                    }
                    c.info.extend_from_slice(&i);
                    true
                }
                None => false,
            },
            (Kind::Tls13, b"prefix") => octets(prm).map(|v| c.prefix = v).is_some(),
            (Kind::Tls13, b"label") => octets(prm).map(|v| c.label = v).is_some(),
            (Kind::Tls13, b"data") => octets(prm).map(|v| c.data = v).is_some(),
            (Kind::Pbkdf2, b"iter") => match prm.as_usize() {
                Some(0) => {
                    raise!(
                        lib::PROV,
                        reason::PROV_INVALID_ITERATION_COUNT,
                        c"lower_bound_check_passed"
                    );
                    false
                }
                Some(v) => match u32::try_from(v) {
                    Ok(v) => {
                        c.iter = v;
                        true
                    }
                    Err(_) => false,
                },
                None => false,
            },
            (Kind::Pbkdf2, b"pkcs5") => prm.as_usize().is_some(),
            (Kind::Argon2(_), b"iter") => u32_of(prm).map(|v| c.iter = v).is_some(),
            (Kind::Argon2(_), b"memcost") => match u32_of(prm) {
                Some(v) if v < 8 => {
                    raise!(
                        lib::PROV,
                        reason::PROV_INVALID_MEMORY_SIZE,
                        c"kdf_argon2_ctx_set_m_cost",
                        "min: 8"
                    );
                    false
                }
                Some(v) => {
                    c.memcost = v;
                    true
                }
                None => false,
            },
            (Kind::Argon2(_), b"lanes") => u32_of(prm).map(|v| c.lanes = v).is_some(),
            (Kind::Argon2(_), b"threads") => u32_of(prm).map(|v| c.threads = v).is_some(),
            (Kind::Argon2(_), b"version") => u32_of(prm).map(|v| c.version = v).is_some(),
            (Kind::Argon2(_), b"secret") => match prm.octets() {
                Some(s) => {
                    c.secret = Some(SecretBytes::from_slice(s.unwrap_or(&[])));
                    true
                }
                None => false,
            },
            (Kind::Argon2(_), b"ad") => octets(prm).map(|v| c.ad = v).is_some(),
            _ => true,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// `EVP_KDF_CTX_new`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_KDF_CTX_new(kdf: *mut EvpKdf) -> *mut EvpKdfCtx {
    ffi::guard(core::ptr::null_mut(), || {
        known(kdf).map_or(core::ptr::null_mut(), |k| ffi::into_raw(EvpKdfCtx::new(k)))
    })
}

/// `EVP_KDF_CTX_free`.
///
/// # Safety
///
/// `ctx`: null or a context from [`EVP_KDF_CTX_new`], not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_CTX_free(ctx: *mut EvpKdfCtx) {
    ffi::guard((), || {
        // SAFETY: (a)–(b) `ctx`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { ffi::free(ctx) }
    });
}

/// `EVP_KDF_CTX_dup`.
///
/// # Safety
///
/// See [`EVP_KDF_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_CTX_dup(ctx: *const EvpKdfCtx) -> *mut EvpKdfCtx {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ffi::handle(ctx) }.map_or(core::ptr::null_mut(), |c| ffi::into_raw(c.duplicate()))
    })
}

/// `EVP_KDF_CTX_reset`: parameters reset to their defaults.
///
/// # Safety
///
/// See [`EVP_KDF_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_CTX_reset(ctx: *mut EvpKdfCtx) {
    ffi::guard((), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ffi::handle_mut(ctx) } {
            *c = EvpKdfCtx::new(c.kdf);
        }
    });
}

/// `EVP_KDF_CTX_kdf`.
///
/// # Safety
///
/// See [`EVP_KDF_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_CTX_kdf(ctx: *mut EvpKdfCtx) -> *const EvpKdf {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `ctx.cast_const()`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        unsafe { ffi::handle(ctx.cast_const()) }
            .map_or(core::ptr::null(), |c| core::ptr::from_ref(c.kdf))
    })
}

/// `EVP_KDF_CTX_get_kdf_size` (`SIZE_MAX` except in extraction).
///
/// # Safety
///
/// See [`EVP_KDF_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_CTX_get_kdf_size(ctx: *mut EvpKdfCtx) -> usize {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx.cast_const()`: null (gives `None`) or a live object
        // handed out by this library (C contract), aligned by its `Box`; (b)
        // valid for the whole object; (c) shared borrow, no write to it during
        // the call.
        unsafe { ffi::handle(ctx.cast_const()) }.map_or(0, EvpKdfCtx::size)
    })
}

/// `EVP_KDF_CTX_set_params`.
///
/// # Safety
///
/// `ctx`: see [`EVP_KDF_CTX_free`]; `params`: terminated array or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_CTX_set_params(
    ctx: *mut EvpKdfCtx,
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

/// `EVP_KDF_CTX_get_params`: `size`, `digest`.
///
/// # Safety
///
/// `ctx`: see [`EVP_KDF_CTX_free`]; `params`: terminated, mutable array, or
/// null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_CTX_get_params(
    ctx: *mut EvpKdfCtx,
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
                b"size" => prm.set_usize(c.size()),
                b"digest" => match c.digest {
                    Some(d) => prm.set_utf8(crate::digest::fetched_name(d)),
                    None => true,
                },
                _ => true,
            };
            if !ok {
                return 0;
            }
        }
        1
    })
}

/// Derivation per algorithm; `false` with OpenSSL's error.
fn derive(c: &EvpKdfCtx, out: &mut [u8]) -> bool {
    let prov = |r: c_int, func: &CStr| {
        raise!(lib::PROV, r, func);
        false
    };
    match c.kdf.kind {
        Kind::Hkdf | Kind::Tls13 => {
            const FUNC: &CStr = c"kdf_hkdf_derive";
            let Some(alg) = c.digest else {
                return prov(reason::PROV_MISSING_MESSAGE_DIGEST, FUNC);
            };
            if c.kdf.kind == Kind::Tls13 {
                return derive_tls13(c, alg, out);
            }
            let Some(key) = c.key.as_ref() else {
                return prov(reason::PROV_MISSING_KEY, FUNC);
            };
            if out.is_empty() {
                return prov(reason::PROV_INVALID_KEY_LENGTH, FUNC);
            }
            let salt = c.salt.as_deref().unwrap_or(&[]);
            match c.mode {
                Mode::Extract => {
                    if out.len() != alg.output_len() {
                        return prov(reason::PROV_WRONG_OUTPUT_BUFFER_SIZE, c"HKDF_Extract");
                    }
                    hkdf_extract(alg, salt, key.expose_secret(), out).is_ok()
                }
                Mode::Expand => hkdf_expand(alg, key.expose_secret(), &c.info, out).is_ok(),
                Mode::Both => {
                    let mut prk = SecretBytes::zeroed(MAX_OUTPUT_LEN);
                    let Ok(n) =
                        hkdf_extract(alg, salt, key.expose_secret(), prk.expose_secret_mut())
                    else {
                        return false;
                    };
                    prk.expose_secret()
                        .get(..n)
                        .is_some_and(|p| hkdf_expand(alg, p, &c.info, out).is_ok())
                }
            }
        }
        Kind::Pbkdf2 => {
            const FUNC: &CStr = c"kdf_pbkdf2_derive";
            let Some(pass) = c.key.as_ref() else {
                return prov(reason::PROV_MISSING_PASS, FUNC);
            };
            let Some(salt) = c.salt.as_deref() else {
                return prov(reason::PROV_MISSING_SALT, FUNC);
            };
            let Some(alg) = c.digest else {
                // OpenSSL defaults to SHA-1: prohibited (§1.11).
                raise!(
                    lib::EVP,
                    reason::UNSUPPORTED,
                    FUNC,
                    "PBKDF2 without a digest parameter defaults to HMAC-SHA1 in OpenSSL, which is \
                     prohibited by the OpenTLS security policy; set digest=SHA256 (or stronger)"
                );
                return false;
            };
            pbkdf2_hmac(alg, pass.expose_secret(), salt, u64::from(c.iter), out).is_ok()
        }
        Kind::Argon2(variant) => {
            const FUNC: &CStr = c"kdf_argon2_derive";
            let Some(salt) = c.salt.as_deref() else {
                return prov(reason::PROV_MISSING_SALT, FUNC);
            };
            if out.len() < 4 {
                raise!(
                    lib::PROV,
                    reason::PROV_INVALID_OUTPUT_LENGTH,
                    c"kdf_argon2_ctx_set_out_length",
                    "min: 4"
                );
                return false;
            }
            if c.threads > 1 {
                raise!(
                    lib::PROV,
                    reason::PROV_INVALID_THREAD_POOL_SIZE,
                    FUNC,
                    &format!("requested {} threads, available: 0", c.threads)
                );
                return false;
            }
            let pass = c.key.as_ref().map_or(&[][..], SecretBytes::expose_secret);
            let mut p = Argon2Params::new(variant, pass, salt);
            p.secret = c
                .secret
                .as_ref()
                .map_or(&[][..], SecretBytes::expose_secret);
            p.ad = &c.ad;
            p.iterations = c.iter;
            p.memory_kib = c.memcost;
            p.lanes = c.lanes;
            p.threads = c.threads;
            p.version = c.version;
            if argon2(&p, out).is_ok() {
                true
            } else {
                prov(reason::PROV_CIPHER_OPERATION_FAILED, FUNC)
            }
        }
    }
}

/// TLS13-KDF: extract ("derived" if `salt`) or `Expand-Label`.
fn derive_tls13(c: &EvpKdfCtx, alg: DigestAlgorithm, out: &mut [u8]) -> bool {
    const FUNC: &CStr = c"kdf_tls1_3_derive";
    match c.mode {
        Mode::Extract => {
            if out.len() != alg.output_len() {
                raise!(lib::PROV, reason::PROV_WRONG_OUTPUT_BUFFER_SIZE, FUNC);
                return false;
            }
            let key = c.key.as_ref().map(SecretBytes::expose_secret);
            tls13_extract(alg, c.salt.as_deref(), key, &c.prefix, &c.label, out).is_ok()
        }
        Mode::Expand => {
            // No key: silent failure, as OpenSSL.
            let Some(key) = c.key.as_ref() else {
                return false;
            };
            tls13_expand_label(alg, key.expose_secret(), &c.prefix, &c.label, &c.data, out).is_ok()
        }
        // Default mode (refused by TLS13-KDF): silent failure.
        Mode::Both => false,
    }
}

/// `EVP_KDF_derive`: applies `params` then derives `keylen` bytes.
///
/// # Safety
///
/// `ctx`: see [`EVP_KDF_CTX_free`]; `key`: `keylen` writable bytes;
/// `params`: terminated array or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_KDF_derive(
    ctx: *mut EvpKdfCtx,
    key: *mut c_uchar,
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
        if key.is_null() {
            return 0;
        }
        if keylen > MAX_DERIVE {
            raise!(lib::PROV, reason::PROV_INVALID_KEY_LENGTH, c"kdf_derive");
            return 0;
        }
        // Result in a wiped buffer, copied only on success.
        let mut buf = SecretBytes::zeroed(keylen);
        if !derive(c, buf.expose_secret_mut()) {
            return 0;
        }
        // SAFETY: `keylen` writable bytes (contract); distinct internal
        // buffer.
        c_int::from(unsafe { ffi::write(key, buf.expose_secret()) })
    })
}
