//! ECH, per-connection functions (`<openssl/ech.h>`): client configurations
//! (`SSL_set1_ech_config_list`, `SSL_set1_echstore`), names, status
//! (`SSL_ech_get1_status`), retry configurations. The store and the context
//! are in `ssl/ech.rs`.
//!
//! Client: ECH offered as soon as a configuration is set (the
//! `SSL_set_tlsext_host_name` name is sent encrypted, the configuration's
//! public name in plaintext); otherwise a dummy extension if
//! `SSL_OP_ECH_GREASE`. Server: store keys (those marked "retry" are sent
//! back to the client on rejection).
//!
//! Security: retry configurations from a rejection are returned only if the
//! public name's certificate was verified (`X509_V_OK`); otherwise the status
//! is `SSL_ECH_STATUS_FAILED_ECH_BAD_NAME` and the list empty, like OpenSSL.
//!
//! Intentional differences: an imposed outer name
//! (`SSL_ech_set1_outer_server_name`, or absent) and a distinct outer ALPN
//! are refused with an explicit text (the `ClientHelloOuter` carries the
//! configuration's public name and the connection's ALPN); GREASE suite and
//! type accepted with no effect (`tls-proto`'s fixed GREASE); no
//! `SSL_ech_set_callback` callback; a GREASE client ignores the server's
//! retry configurations (RFC, §6.2: status `SSL_ECH_STATUS_GREASE`, empty
//! list; OpenSSL keeps them and returns `SSL_ECH_STATUS_GREASE_ECH`).

use super::{Conn, Inner, Ssl, outer, ssl_mut, ssl_ref, ssl_settings};
use crate::ffi;
use crate::ssl::ech::{EchStore, outer_alpn_refused, store_ref};
use crate::ssl::raise_ssl;
use core::ffi::{c_char, c_int};
use std::ffi::CString;
use tls_proto::ech::EchStatus;

/// `SSL_OP_ECH_GREASE`.
pub(crate) const OP_ECH_GREASE: u64 = 1 << 37;

/// `SSL_ECH_STATUS_BACKEND`… (`<openssl/ech.h>`).
mod status {
    use core::ffi::c_int;
    /// `SSL_ECH_STATUS_GREASE_ECH`: GREASE sent, configurations received back.
    pub(super) const GREASE_ECH: c_int = 3;
    /// `SSL_ECH_STATUS_GREASE`: GREASE sent.
    pub(super) const GREASE: c_int = 2;
    /// `SSL_ECH_STATUS_SUCCESS`: ECH accepted.
    pub(super) const SUCCESS: c_int = 1;
    /// `SSL_ECH_STATUS_FAILED`: failure or invalid call.
    pub(super) const FAILED: c_int = 0;
    /// `SSL_ECH_STATUS_NOT_TRIED`: ECH configured, not tried yet.
    pub(super) const NOT_TRIED: c_int = -101;
    /// `SSL_ECH_STATUS_BAD_NAME`: ECH accepted, certificate not verified.
    pub(super) const BAD_NAME: c_int = -102;
    /// `SSL_ECH_STATUS_NOT_CONFIGURED`: ECH not configured.
    pub(super) const NOT_CONFIGURED: c_int = -103;
    /// `SSL_ECH_STATUS_FAILED_ECH`: rejected, public name verified.
    pub(super) const FAILED_ECH: c_int = -105;
    /// `SSL_ECH_STATUS_FAILED_ECH_BAD_NAME`: rejected, public name not verified.
    pub(super) const FAILED_ECH_BAD_NAME: c_int = -106;
}

impl Inner {
    /// ECH configurations set (client), as an `ECHConfigList`.
    pub(super) fn ech_config_list(&self) -> Option<Vec<u8>> {
        self.s
            .ech
            .as_ref()
            .filter(|e| !e.entries.is_empty())
            .and_then(EchStore::config_list)
    }

    /// Server ECH keys.
    pub(super) fn ech_keys(&self) -> Vec<std::sync::Arc<tls_proto::ech::EchKey>> {
        self.s.ech.as_ref().map(EchStore::keys).unwrap_or_default()
    }

    /// Status and inner / outer names (`SSL_ech_get1_status`).
    fn ech_status(&self) -> (c_int, Option<String>, Option<String>) {
        let verified = self.verify_result == 0;
        match &self.conn {
            Some(Conn::Client(c)) => {
                let inner = self
                    .host
                    .as_ref()
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned);
                let public = self
                    .s
                    .ech
                    .as_ref()
                    .and_then(|e| e.entries.first())
                    .map(|e| e.config.public_name.clone());
                match c.ech_status() {
                    EchStatus::Accepted if !c.is_handshaking() => {
                        let st = if verified {
                            status::SUCCESS
                        } else {
                            status::BAD_NAME
                        };
                        (st, inner, public)
                    }
                    EchStatus::Rejected => {
                        let st = if verified {
                            status::FAILED_ECH
                        } else {
                            status::FAILED_ECH_BAD_NAME
                        };
                        (st, inner, public)
                    }
                    EchStatus::Grease if c.ech_retry_configs().is_some() => {
                        (status::GREASE_ECH, None, None)
                    }
                    EchStatus::Grease => (status::GREASE, None, None),
                    _ => self.ech_unstarted(),
                }
            }
            Some(Conn::Server(s)) => match s.ech_status() {
                EchStatus::Accepted => (
                    status::SUCCESS,
                    s.server_name().map(str::to_owned),
                    s.ech_outer_server_name().map(str::to_owned),
                ),
                EchStatus::Rejected => (status::GREASE, None, None),
                _ if !self.ech_keys().is_empty() => (status::NOT_TRIED, None, None),
                _ => (status::NOT_CONFIGURED, None, None),
            },
            None => self.ech_unstarted(),
        }
    }

    /// Status before any response: GREASE requested, ECH configured or not.
    fn ech_unstarted(&self) -> (c_int, Option<String>, Option<String>) {
        let st = if self.ech_config_list().is_some() || !self.ech_keys().is_empty() {
            status::NOT_TRIED
        } else if self.s.options & OP_ECH_GREASE != 0
            && self.sh().role.get() != crate::ssl::Role::Server
        {
            status::GREASE
        } else {
            status::NOT_CONFIGURED
        };
        (st, None, None)
    }
}

/// C string allocated by `OPENSSL_malloc` (`NULL` if no value).
fn c_string(s: Option<String>) -> *mut c_char {
    s.map_or(core::ptr::null_mut(), |s| {
        crate::asn1::malloc_copy(s.as_bytes()).cast()
    })
}

/// `SSL_set1_echstore`: copy of the store for this connection.
///
/// # Safety
///
/// `s`: null or a valid connection; `es`: null or a valid store.
#[unsafe(export_name = "opentls_libssl_SSL_set1_echstore")]
pub unsafe extern "C" fn SSL_set1_echstore(s: *mut Ssl, es: *mut EchStore) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_settings(s) }) else {
            return 0;
        };
        // SAFETY: (a) `es`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        x.ech = unsafe { store_ref(es) }.cloned();
        1
    })
}

/// `SSL_get1_echstore`: copy of the connection's store (`NULL` if none).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get1_echstore")]
pub unsafe extern "C" fn SSL_get1_echstore(s: *const Ssl) -> *mut EchStore {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }
            .and_then(|x| x.s.ech.clone())
            .map_or(core::ptr::null_mut(), ffi::into_raw)
    })
}

/// `SSL_set1_ech_config_list`: configurations published by the server
/// (binary or Base64 without whitespace), replacing the connection's.
///
/// # Safety
///
/// `s`: null or a valid connection; `ecl` readable for `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_set1_ech_config_list")]
pub unsafe extern "C" fn SSL_set1_ech_config_list(
    s: *mut Ssl,
    ecl: *const u8,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        let func = c"SSL_set1_ech_config_list";
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ssl_settings`, `bytes`.
        let (Some(mut x), Some(data)) =
            (unsafe { ssl_settings(s) }, unsafe { ffi::bytes(ecl, len) })
        else {
            raise_ssl(crate::err::reason::PASSED_NULL_PARAMETER, func, None);
            return 0;
        };
        let mut store = EchStore::default();
        if data.len() > 64 * 1024 || !store.add_config_list(data) {
            raise_ssl(crate::err::reason::PASSED_INVALID_ARGUMENT, func, None);
            return 0;
        }
        x.ech = Some(store);
        1
    })
}

/// Rejection of an imposed outer name.
fn outer_name_refused(func: &core::ffi::CStr) -> c_int {
    raise_ssl(
        crate::err::reason::PASSED_INVALID_ARGUMENT,
        func,
        Some("OpenTLS: the ClientHelloOuter carries the public name of the ECH configuration"),
    );
    0
}

/// `SSL_ech_set1_server_names`: inner name (encrypted SNI); the outer name
/// must remain the configuration's (`outer_name` null, `no_outer` zero).
///
/// # Safety
///
/// `s`: null or a valid connection; names null or C strings.
#[unsafe(export_name = "opentls_libssl_SSL_ech_set1_server_names")]
pub unsafe extern "C" fn SSL_ech_set1_server_names(
    s: *mut Ssl,
    inner_name: *const c_char,
    outer_name: *const c_char,
    no_outer: c_int,
) -> c_int {
    ffi::guard(0, || {
        let func = c"SSL_ech_set1_server_names";
        if !outer_name.is_null() || no_outer != 0 {
            return outer_name_refused(func);
        }
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return 0;
        };
        // SAFETY: bounded C string (DNS name).
        match unsafe { ffi::cstr_bounded(inner_name, 255) } {
            Some(n) if !n.is_empty() && n.len() <= 255 => {
                x.host = CString::new(n).ok();
                1
            }
            _ => {
                raise_ssl(crate::err::reason::PASSED_INVALID_ARGUMENT, func, None);
                0
            }
        }
    })
}

/// `SSL_ech_set1_outer_server_name`: only the configuration's public name is
/// allowed (`outer_name` null, `no_outer` zero).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_ech_set1_outer_server_name")]
pub unsafe extern "C" fn SSL_ech_set1_outer_server_name(
    s: *mut Ssl,
    outer_name: *const c_char,
    no_outer: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if unsafe { outer(s) }.is_none() {
            return 0;
        }
        if !outer_name.is_null() || no_outer != 0 {
            return outer_name_refused(c"SSL_ech_set1_outer_server_name");
        }
        1
    })
}

/// `SSL_ech_set1_outer_alpn_protos`: empty list only.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_ech_set1_outer_alpn_protos")]
pub unsafe extern "C" fn SSL_ech_set1_outer_alpn_protos(
    s: *mut Ssl,
    _protos: *const u8,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if unsafe { outer(s) }.is_none() {
            return 0;
        }
        if len == 0 {
            return 1;
        }
        outer_alpn_refused(c"SSL_ech_set1_outer_alpn_protos")
    })
}

/// `SSL_ech_get1_status`: `SSL_ECH_STATUS_*`, inner and outer names
/// allocated (`OPENSSL_free`) or null.
///
/// # Safety
///
/// `s`: null or a valid connection; outputs null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_ech_get1_status")]
pub unsafe extern "C" fn SSL_ech_get1_status(
    s: *mut Ssl,
    inner_sni: *mut *mut c_char,
    outer_sni: *mut *mut c_char,
) -> c_int {
    ffi::guard(status::FAILED, || {
        // SAFETY: output null or writable (contract).
        unsafe { ffi::set(inner_sni, core::ptr::null_mut()) };
        // SAFETY: (a) `outer_sni`: nullness tested by `ffi::set`, unaligned
        // write; (b) writable for one value (C contract); (c) exclusive during
        // the call.
        unsafe { ffi::set(outer_sni, core::ptr::null_mut()) };
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { ssl_ref(s) }) else {
            return status::FAILED;
        };
        let (st, inner, outer_name) = x.ech_status();
        if !inner_sni.is_null() {
            // SAFETY: writable output (contract).
            unsafe { ffi::set(inner_sni, c_string(inner)) };
        }
        if !outer_sni.is_null() {
            // SAFETY: (a) `outer_sni`: nullness tested by `ffi::set`, unaligned
            // write; (b) writable for one value (C contract); (c) exclusive
            // during the call.
            unsafe { ffi::set(outer_sni, c_string(outer_name)) };
        }
        st
    })
}

/// `SSL_ech_set1_grease_suite`: accepted with no effect (fixed GREASE).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_ech_set1_grease_suite")]
pub unsafe extern "C" fn SSL_ech_set1_grease_suite(s: *mut Ssl, _suite: *const c_char) -> c_int {
    // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    ffi::guard(0, || c_int::from(unsafe { outer(s) }.is_some()))
}

/// `SSL_ech_set_grease_type`: accepted with no effect (fixed GREASE).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_ech_set_grease_type")]
pub unsafe extern "C" fn SSL_ech_set_grease_type(s: *mut Ssl, _typ: u16) -> c_int {
    // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    ffi::guard(0, || c_int::from(unsafe { outer(s) }.is_some()))
}

/// `SSL_ech_get1_retry_config`: configurations sent back by a server that
/// rejected ECH (allocated copy), only if its certificate was verified;
/// zero length otherwise.
///
/// # Safety
///
/// `s`: null or a valid connection; outputs null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_ech_get1_retry_config")]
pub unsafe extern "C" fn SSL_ech_get1_retry_config(
    s: *mut Ssl,
    ec: *mut *mut u8,
    eclen: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        if ec.is_null() || eclen.is_null() {
            raise_ssl(
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"SSL_ech_get1_retry_config",
                None,
            );
            return 0;
        }
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { ssl_ref(s) }) else {
            return 0;
        };
        let retry = match &x.conn {
            Some(Conn::Client(c)) if x.verify_result == 0 => c.ech_retry_configs(),
            _ => None,
        };
        let (p, n) = retry.map_or((core::ptr::null_mut(), 0), |r| {
            (crate::asn1::malloc_copy(r), r.len())
        });
        // SAFETY: non-null, writable output (contract).
        unsafe { ffi::set(ec, p) };
        // SAFETY: (a) `eclen`: nullness tested by `ffi::set`, unaligned write;
        // (b) writable for one value (C contract); (c) exclusive during the
        // call.
        unsafe { ffi::set(eclen, n) };
        1
    })
}
