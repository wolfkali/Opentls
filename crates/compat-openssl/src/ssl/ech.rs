//! ECH through the OpenSSL 4.0 C ABI (`<openssl/ech.h>`): `OSSL_ECHSTORE`
//! store (published configurations, server private keys) and its attachment
//! to contexts. Built on `tls-proto`'s ECH (decisions.md §1.20: bounded HPKE,
//! X25519 or P-256 KEM, HKDF-SHA256/384/512, AES-128/256-GCM or
//! ChaCha20-Poly1305). Per-connection functions (`SSL_set1_ech_config_list`,
//! `SSL_ech_get1_status`...) are in `conn/ech.rs`.
//!
//! The store is copied on each attachment and each `get1`, as in OpenSSL;
//! private keys are shared (`Arc`, wiped on the last reference).
//!
//! Intentional differences: P-384, P-521 and X448 KEMs refused with an
//! explicit text (OpenSSL accepts them); `OSSL_ECHSTORE_LAST` /
//! `OSSL_ECHSTORE_ALL` accepted wherever an index is expected (last / all).

use super::ctx::{SslCtx, ctx_ref, ctx_settings};
use super::raise_ssl;
use crate::bio::{Bio, bio_mut};
use crate::ffi;
use crate::pkey::{EvpPkey, pkey_ref};
use core::ffi::{CStr, c_char, c_int, c_void};
use crypto_core::hpke::{Aead, Kdf, Kem};
use crypto_core::secret::SecretBytes;
use std::sync::Arc;
use tls_proto::ech::{ECH_VERSION, EchConfig, EchConfigList, EchKey};

/// `OSSL_ECHSTORE_LAST`.
const LAST: c_int = -1;
/// `OSSL_ECHSTORE_ALL`.
const ALL: c_int = -2;
/// Largest input read (configuration list, PEM).
const MAX_INPUT: usize = 64 * 1024;

/// `OSSL_HPKE_SUITE` (passed by value).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OsslHpkeSuite {
    /// KEM identifier.
    pub kem_id: u16,
    /// KDF identifier.
    pub kdf_id: u16,
    /// AEAD identifier.
    pub aead_id: u16,
}

/// One store configuration, with its optional private key.
#[derive(Clone)]
pub(crate) struct Entry {
    /// Published configuration.
    pub(crate) config: EchConfig,
    /// Private key (server); carries the "send back to the client on rejection"
    /// flag.
    pub(crate) key: Option<Arc<EchKey>>,
    /// Load time (seconds since the Unix epoch).
    loaded: u64,
}

/// `OSSL_ECHSTORE`.
#[derive(Clone, Default)]
pub struct EchStore {
    /// Configurations, in load order.
    pub(crate) entries: Vec<Entry>,
}

impl EchStore {
    /// `ECHConfigList` of all configurations (client).
    pub(crate) fn config_list(&self) -> Option<Vec<u8>> {
        EchConfigList {
            configs: self.entries.iter().map(|e| e.config.clone()).collect(),
        }
        .encode()
        .ok()
    }

    /// Private keys (server).
    pub(crate) fn keys(&self) -> Vec<Arc<EchKey>> {
        self.entries.iter().filter_map(|e| e.key.clone()).collect()
    }

    /// Indices targeted by `index` (`LAST`, `ALL` or an index), empty if out of
    /// range.
    fn select(&self, index: c_int) -> core::ops::Range<usize> {
        let n = self.entries.len();
        match index {
            ALL => 0..n,
            LAST if n > 0 => n - 1..n,
            i => match usize::try_from(i) {
                Ok(i) if i < n => i..i + 1,
                _ => 0..0,
            },
        }
    }

    /// Adds the supported configurations of a list (binary or Base64 without
    /// whitespace, like OpenSSL); `false` if none.
    pub(crate) fn add_config_list(&mut self, input: &[u8]) -> bool {
        let decoded = EchConfigList::decode(input).ok().or_else(|| {
            // Base64: no whitespace or line endings, like OpenSSL.
            if input.iter().any(u8::is_ascii_whitespace) {
                return None;
            }
            formats_store::base64::decode_to_vec(input)
                .ok()
                .and_then(|b| EchConfigList::decode(&b).ok())
        });
        let Some(list) = decoded.filter(|l| !l.configs.is_empty()) else {
            return false;
        };
        let loaded = now();
        self.entries
            .extend(list.configs.into_iter().map(|config| Entry {
                config,
                key: None,
                loaded,
            }));
        true
    }

    /// Adds a server key.
    fn add_key(&mut self, mut key: EchKey, for_retry: bool) {
        key.retry = for_retry;
        self.entries.push(Entry {
            config: key.config.clone(),
            key: Some(Arc::new(key)),
            loaded: now(),
        });
    }
}

/// Seconds since the Unix epoch.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Argument rejected (`ERR_R_PASSED_INVALID_ARGUMENT`), optional text.
#[track_caller]
fn invalid(func: &CStr, why: Option<&str>) -> c_int {
    raise_ssl(crate::err::reason::PASSED_INVALID_ARGUMENT, func, why);
    0
}

/// Null argument (`ERR_R_PASSED_NULL_PARAMETER`).
#[track_caller]
fn null_param(func: &CStr) -> c_int {
    raise_ssl(crate::err::reason::PASSED_NULL_PARAMETER, func, None);
    0
}

/// `OSSL_ECHSTORE *` → `&mut EchStore`.
///
/// # Safety
///
/// `p`: null or a valid store, with no other access during `'a`.
pub(crate) unsafe fn store_mut<'a>(p: *mut EchStore) -> Option<&'a mut EchStore> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// `OSSL_ECHSTORE *` → `&EchStore`.
///
/// # Safety
///
/// `p`: null or a valid store.
pub(crate) unsafe fn store_ref<'a>(p: *const EchStore) -> Option<&'a EchStore> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// Reads the whole BIO (bounded) and passes it to `f`.
///
/// # Safety
///
/// `b`: null or a valid BIO.
unsafe fn read_all<R>(b: *mut Bio, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    // SAFETY: (a) `b`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let bio = unsafe { bio_mut(b) }?;
    bio.with_input(|input| {
        if input.len() > MAX_INPUT {
            return (0, None);
        }
        (input.len(), Some(f(input)))
    })
    .flatten()
}

/// `OSSL_ECHSTORE_new`: empty store (library context ignored).
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_new")]
pub extern "C" fn OSSL_ECHSTORE_new(_libctx: *mut c_void, _propq: *const c_char) -> *mut EchStore {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(EchStore::default()))
}

/// `OSSL_ECHSTORE_free` (keys wiped on their last reference).
///
/// # Safety
///
/// `es`: null or a valid store, not used afterwards.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_free")]
pub unsafe extern "C" fn OSSL_ECHSTORE_free(es: *mut EchStore) {
    ffi::guard((), || {
        // SAFETY: (a)–(b) `es`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { ffi::free(es) };
    });
}

/// `OSSL_ECHSTORE_new_config`: new server key (single-suite configuration,
/// random identifier, not sent back to the client on rejection).
///
/// # Safety
///
/// `es`: null or a valid store; `public_name`: null or a C string.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_new_config")]
pub unsafe extern "C" fn OSSL_ECHSTORE_new_config(
    es: *mut EchStore,
    version: u16,
    max_name_length: u8,
    public_name: *const c_char,
    suite: OsslHpkeSuite,
) -> c_int {
    ffi::guard(0, || {
        let func = c"OSSL_ECHSTORE_new_config";
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(store) = (unsafe { store_mut(es) }) else {
            return null_param(func);
        };
        // SAFETY: bounded C string.
        let name = unsafe { ffi::cstr_bounded(public_name, 255) };
        let Some(name) = name.and_then(|n| core::str::from_utf8(n).ok()) else {
            return invalid(func, None);
        };
        if version != ECH_VERSION {
            return invalid(func, None);
        }
        let Some(kem) = Kem::from_id(suite.kem_id) else {
            let known = matches!(suite.kem_id, 0x11 | 0x12 | 0x21);
            return invalid(
                func,
                known.then_some("OpenTLS: HPKE KEM not supported for ECH (X25519 or P-256 only)"),
            );
        };
        let (Some(kdf), Some(aead)) = (Kdf::from_id(suite.kdf_id), Aead::from_id(suite.aead_id))
        else {
            return invalid(func, None);
        };
        let mut id = [0u8; 1];
        if crypto_core::rand::bytes(&mut id).is_err() {
            raise_ssl(crate::err::reason::INTERNAL_ERROR, func, None);
            return 0;
        }
        match EchKey::generate_with(id[0], name, kem, (kdf, aead), max_name_length) {
            Ok(k) => {
                store.add_key(k, false);
                1
            }
            Err(_) => 0,
        }
    })
}

/// `OSSL_ECHSTORE_write_pem`: private key (`PRIVATE KEY`) and list
/// (`ECHCONFIG`) of an entry with a key; otherwise the configuration alone
/// (`ECHCONFIG`, without list prefix, like OpenSSL).
///
/// # Safety
///
/// `es`: null or a valid store; `out`: null or a valid BIO.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_write_pem")]
pub unsafe extern "C" fn OSSL_ECHSTORE_write_pem(
    es: *mut EchStore,
    index: c_int,
    out: *mut Bio,
) -> c_int {
    ffi::guard(0, || {
        let func = c"OSSL_ECHSTORE_write_pem";
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `store_ref`, `bio_mut`.
        let (Some(store), Some(bio)) = (unsafe { store_ref(es) }, unsafe { bio_mut(out) }) else {
            return null_param(func);
        };
        let range = store.select(index);
        if range.is_empty() {
            return invalid(func, None);
        }
        for e in store.entries.get(range).unwrap_or_default() {
            let pem: Option<SecretBytes> = match &e.key {
                Some(k) => k.to_pem().ok(),
                None => formats_store::pem::encode_secret("ECHCONFIG", &e.config.raw).ok(),
            };
            let Some(pem) = pem else {
                raise_ssl(crate::err::reason::INTERNAL_ERROR, func, None);
                return 0;
            };
            if !bio.write_all(pem.expose_secret()) {
                return 0;
            }
        }
        1
    })
}

/// `OSSL_ECHSTORE_read_echconfiglist`: published configurations (client),
/// binary or Base64 without whitespace.
///
/// # Safety
///
/// `es`: null or a valid store; `in_`: null or a valid BIO.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_read_echconfiglist")]
pub unsafe extern "C" fn OSSL_ECHSTORE_read_echconfiglist(
    es: *mut EchStore,
    in_: *mut Bio,
) -> c_int {
    ffi::guard(0, || {
        let func = c"ech_read_priv_echconfiglist";
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(store) = (unsafe { store_mut(es) }) else {
            return null_param(func);
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `read_all`.
        match unsafe { read_all(in_, |d| store.add_config_list(d)) } {
            Some(true) => 1,
            Some(false) | None => invalid(func, None),
        }
    })
}

/// C string allocated by `OPENSSL_malloc` (to be freed with `OPENSSL_free`).
fn c_string(s: &str) -> *mut c_char {
    crate::asn1::malloc_copy(s.as_bytes()).cast()
}

/// Description of a configuration in OpenSSL's format:
/// `[version,id,public name,[kem,kdf,aead,…],public key,max length,extensions]`.
fn describe(c: &EchConfig) -> String {
    use core::fmt::Write;
    let (suites, exts) = c.published_suites_and_extensions();
    let mut s = format!("[{ECH_VERSION:04x},{:02x},{},[", c.config_id, c.public_name);
    let kem = c.kem.id();
    let parts: Vec<String> = suites
        .iter()
        .map(|(k, a)| format!("{kem:04x},{k:04x},{a:04x}"))
        .collect();
    s.push_str(&parts.join(","));
    s.push_str("],");
    for b in &c.public_key {
        let _ = write!(s, "{b:02x}");
    }
    let _ = write!(s, ",{:02x},{exts:02x}]", c.maximum_name_length);
    s
}

/// `OSSL_ECHSTORE_get1_info`: age since loading (seconds), public name and
/// description (allocated), private key present, sent back to the client.
///
/// # Safety
///
/// `es`: null or a valid store; outputs null or writable.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_get1_info")]
pub unsafe extern "C" fn OSSL_ECHSTORE_get1_info(
    es: *mut EchStore,
    index: c_int,
    loaded_secs: *mut i64,
    public_name: *mut *mut c_char,
    echconfig: *mut *mut c_char,
    has_private: *mut c_int,
    for_retry: *mut c_int,
) -> c_int {
    ffi::guard(0, || {
        let func = c"OSSL_ECHSTORE_get1_info";
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(store) = (unsafe { store_ref(es) }) else {
            return null_param(func);
        };
        // Explicit index only (like OpenSSL: neither LAST nor ALL).
        let Some(e) = usize::try_from(index)
            .ok()
            .and_then(|i| store.entries.get(i))
        else {
            return invalid(func, None);
        };
        let age = i64::try_from(now().saturating_sub(e.loaded)).unwrap_or(i64::MAX);
        let retry = c_int::from(e.key.as_ref().is_some_and(|k| k.retry));
        // SAFETY: output null or writable (contract).
        unsafe { ffi::set(loaded_secs, age) };
        // SAFETY: (a) `has_private`: nullness tested by `ffi::set`, unaligned
        // write; (b) writable for one value (C contract); (c) exclusive during
        // the call.
        unsafe { ffi::set(has_private, c_int::from(e.key.is_some())) };
        // SAFETY: (a) `for_retry`: nullness tested by `ffi::set`, unaligned
        // write; (b) writable for one value (C contract); (c) exclusive during
        // the call.
        unsafe { ffi::set(for_retry, retry) };
        if !public_name.is_null() {
            // SAFETY: likewise (non-null).
            unsafe { ffi::set(public_name, c_string(&e.config.public_name)) };
        }
        if !echconfig.is_null() {
            // SAFETY: likewise (non-null).
            unsafe { ffi::set(echconfig, c_string(&describe(&e.config))) };
        }
        1
    })
}

/// `OSSL_ECHSTORE_downselect`: keeps only entry `index`.
///
/// # Safety
///
/// `es`: null or a valid store.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_downselect")]
pub unsafe extern "C" fn OSSL_ECHSTORE_downselect(es: *mut EchStore, index: c_int) -> c_int {
    ffi::guard(0, || {
        let func = c"OSSL_ECHSTORE_downselect";
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(store) = (unsafe { store_mut(es) }) else {
            return null_param(func);
        };
        let r = store.select(index);
        if r.is_empty() {
            return invalid(func, None);
        }
        store.entries = store.entries.drain(r).collect();
        1
    })
}

/// HPKE private key (X25519 or P-256) of an `EVP_PKEY`, serialized.
fn raw_private(k: &EvpPkey) -> Option<SecretBytes> {
    use formats_store::key::PrivateKey as P;
    match k.store_private()? {
        P::X25519(x) => Some(SecretBytes::from_slice(x.to_bytes().expose_secret())),
        P::Ec(e) if e.public_key().curve() == crypto_core::ec::EcCurve::P256 => Some(e.d()),
        _ => None,
    }
}

/// Configuration alone from an `ECHCONFIG` PEM (list or configuration).
fn pem_config_list(pem: &[u8]) -> Option<Vec<u8>> {
    formats_store::pem::iter(pem).find_map(|b| {
        let b = b.ok()?;
        (b.label().as_str() == "ECHCONFIG")
            .then(|| b.decode_secret().ok())
            .flatten()
            .map(|d| d.expose_secret().to_vec())
    })
}

/// `OSSL_ECHSTORE_set1_key_and_read_pem`: private key `priv` (X25519 or
/// P-256) and its configuration (`ECHCONFIG` PEM).
///
/// # Safety
///
/// `es`: null or a valid store; `priv_`: null or a valid key; `in_`: null or
/// a valid BIO.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_set1_key_and_read_pem")]
pub unsafe extern "C" fn OSSL_ECHSTORE_set1_key_and_read_pem(
    es: *mut EchStore,
    priv_: *mut EvpPkey,
    in_: *mut Bio,
    for_retry: c_int,
) -> c_int {
    ffi::guard(0, || {
        let func = c"OSSL_ECHSTORE_set1_key_and_read_pem";
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `store_mut`, `pkey_ref`.
        let (Some(store), Some(k)) = (unsafe { store_mut(es) }, unsafe { pkey_ref(priv_) }) else {
            return null_param(func);
        };
        let Some(sk) = raw_private(k) else {
            return invalid(func, Some("OpenTLS: ECH key X25519 or P-256 only"));
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `read_all`.
        let key = unsafe { read_all(in_, pem_config_list) }
            .flatten()
            .and_then(|list| {
                // List, or configuration alone (list prefix added).
                EchKey::from_parts(sk.expose_secret(), &list)
                    .ok()
                    .or_else(|| {
                        let mut l = u16::try_from(list.len()).ok()?.to_be_bytes().to_vec();
                        l.extend_from_slice(&list);
                        EchKey::from_parts(sk.expose_secret(), &l).ok()
                    })
            });
        match key {
            Some(key) => {
                store.add_key(key, for_retry != 0);
                1
            }
            None => invalid(func, None),
        }
    })
}

/// `OSSL_ECHSTORE_read_pem`: key and configuration in `openssl ech` format
/// (`PRIVATE KEY` then `ECHCONFIG`).
///
/// # Safety
///
/// `es`: null or a valid store; `in_`: null or a valid BIO.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_read_pem")]
pub unsafe extern "C" fn OSSL_ECHSTORE_read_pem(
    es: *mut EchStore,
    in_: *mut Bio,
    for_retry: c_int,
) -> c_int {
    ffi::guard(0, || {
        let func = c"OSSL_ECHSTORE_read_pem";
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(store) = (unsafe { store_mut(es) }) else {
            return null_param(func);
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `read_all`.
        match unsafe { read_all(in_, EchKey::from_pem) } {
            Some(Ok(key)) => {
                store.add_key(key, for_retry != 0);
                1
            }
            Some(Err(tls_proto::Error::InvalidConfig(why))) => invalid(func, Some(why)),
            _ => invalid(func, None),
        }
    })
}

/// `OSSL_ECHSTORE_num_entries`.
///
/// # Safety
///
/// `es`: null or a valid store; `n`: null or writable.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_num_entries")]
pub unsafe extern "C" fn OSSL_ECHSTORE_num_entries(es: *const EchStore, n: *mut c_int) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(store) = (unsafe { store_ref(es) }).filter(|_| !n.is_null()) else {
            return null_param(c"OSSL_ECHSTORE_num_entries");
        };
        // SAFETY: `n` non-null, writable (contract).
        unsafe {
            ffi::set(
                n,
                c_int::try_from(store.entries.len()).unwrap_or(c_int::MAX),
            )
        };
        1
    })
}

/// `OSSL_ECHSTORE_num_keys`.
///
/// # Safety
///
/// `es`: null or a valid store; `n`: null or writable.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_num_keys")]
pub unsafe extern "C" fn OSSL_ECHSTORE_num_keys(es: *mut EchStore, n: *mut c_int) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(store) = (unsafe { store_ref(es) }).filter(|_| !n.is_null()) else {
            return null_param(c"OSSL_ECHSTORE_num_keys");
        };
        let keys = store.entries.iter().filter(|e| e.key.is_some()).count();
        // SAFETY: `n` non-null, writable (contract).
        unsafe { ffi::set(n, c_int::try_from(keys).unwrap_or(c_int::MAX)) };
        1
    })
}

/// `OSSL_ECHSTORE_flush_keys`: removes keyed entries loaded at least `age`
/// seconds ago.
///
/// # Safety
///
/// `es`: null or a valid store.
#[unsafe(export_name = "opentls_libssl_OSSL_ECHSTORE_flush_keys")]
pub unsafe extern "C" fn OSSL_ECHSTORE_flush_keys(es: *mut EchStore, age: i64) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(store) = (unsafe { store_mut(es) }) else {
            return null_param(c"OSSL_ECHSTORE_flush_keys");
        };
        let now = now();
        let age = u64::try_from(age).unwrap_or(0);
        store
            .entries
            .retain(|e| e.key.is_none() || now.saturating_sub(e.loaded) < age);
        1
    })
}

/// `SSL_CTX_set1_echstore`: copy of the store (`NULL`: removed).
///
/// # Safety
///
/// `ctx`: null or a valid context; `es`: null or a valid store.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set1_echstore")]
pub unsafe extern "C" fn SSL_CTX_set1_echstore(ctx: *mut SslCtx, es: *mut EchStore) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { ctx_settings(ctx) }) else {
            return 0;
        };
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        s.ech = unsafe { store_ref(es) }.cloned();
        1
    })
}

/// `SSL_CTX_get1_echstore`: copy of the context's store (`NULL` if none).
///
/// # Safety
///
/// `ctx`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get1_echstore")]
pub unsafe extern "C" fn SSL_CTX_get1_echstore(ctx: *const SslCtx) -> *mut EchStore {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(ctx) }
            .and_then(|c| c.s.ech.clone())
            .map_or(core::ptr::null_mut(), ffi::into_raw)
    })
}

/// `SSL_CTX_ech_set1_outer_alpn_protos`: a distinct ALPN in the
/// `ClientHelloOuter` is not supported (the outer hello carries the
/// connection's ALPN); an empty list is accepted.
///
/// # Safety
///
/// `ctx`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_ech_set1_outer_alpn_protos")]
pub unsafe extern "C" fn SSL_CTX_ech_set1_outer_alpn_protos(
    ctx: *mut SslCtx,
    _protos: *const u8,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if unsafe { ctx_ref(ctx) }.is_none() {
            return 0;
        }
        if len == 0 {
            return 1;
        }
        outer_alpn_refused(c"SSL_CTX_ech_set1_outer_alpn_protos")
    })
}

/// Rejection of a distinct outer ALPN.
pub(crate) fn outer_alpn_refused(func: &CStr) -> c_int {
    invalid(
        func,
        Some("OpenTLS: no distinct ALPN in the ECH ClientHelloOuter"),
    )
}
