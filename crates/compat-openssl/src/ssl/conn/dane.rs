//! DANE TLSA (RFC 6698, RFC 7671) through the C ABI, with OpenSSL 4.0's
//! names and semantics (`docs/specs/decisions.md` §1.32):
//! `SSL_CTX_dane_enable`, `SSL_CTX_dane_mtype_set`,
//! `SSL_CTX_dane_set_flags` / `_clear_flags`, `SSL_dane_enable`,
//! `SSL_dane_tlsa_add`, `SSL_dane_set_flags` / `_clear_flags`,
//! `SSL_get0_dane`, `SSL_get0_dane_authority`, `SSL_get0_dane_tlsa`,
//! `SSL_add1_host` and the DANE side of `SSL_add_expected_rpk`.
//!
//! The application supplies the records (no DNS); matching and the effect
//! on chain building live in `pki-x509` (module `dane`, `verify`), which
//! follows OpenSSL's `x509_vfy.c`. This layer keeps the per-connection set
//! (ordered at insertion with the context's matching types, as OpenSSL's
//! `dane_tlsa_add`), hands it to `X509_verify_cert` (OpenSSL's
//! `X509_STORE_CTX_set0_dane`) and reports the match. Unlike OpenSSL,
//! `SSL_CTX_dane_mtype_set` refuses SHA-1 (blacklist, CLAUDE.md §0.2:
//! policy error queued, 0) and extendable-output digests (0).

use super::{Inner, Ssl, ssl_mut, ssl_ref};
use crate::ffi;
use crate::pkey::EvpPkey;
use crate::ssl::ctx::{SslCtx, ctx_mut, ctx_ref};
use crate::ssl::raise_ssl;
use crate::x509::X509;
use crate::x509_vfy::StoreCtx;
use core::ffi::{c_char, c_int, c_uchar, c_ulong, c_void};
use pki_x509::dane::{Dane, DaneMatch, MatchingTypes, TlsaError, Usage};
use std::ffi::CString;
use std::sync::Arc;

/// `DANE_FLAG_NO_DANE_EE_NAMECHECKS`.
const FLAG_NO_DANE_EE_NAMECHECKS: c_ulong = 1;

/// `SSL_R_*` reasons of this module.
mod reason {
    use core::ffi::c_int;
    /// `SSL_R_CONTEXT_NOT_DANE_ENABLED`.
    pub(super) const CONTEXT_NOT_DANE_ENABLED: c_int = 167;
    /// `SSL_R_DANE_ALREADY_ENABLED`.
    pub(super) const DANE_ALREADY_ENABLED: c_int = 172;
    /// `SSL_R_DANE_CANNOT_OVERRIDE_MTYPE_FULL`.
    pub(super) const DANE_CANNOT_OVERRIDE_MTYPE_FULL: c_int = 173;
    /// `SSL_R_DANE_NOT_ENABLED`.
    pub(super) const DANE_NOT_ENABLED: c_int = 175;
    /// `SSL_R_DANE_TLSA_BAD_CERTIFICATE`.
    pub(super) const BAD_CERTIFICATE: c_int = 180;
    /// `SSL_R_DANE_TLSA_BAD_CERTIFICATE_USAGE`.
    pub(super) const BAD_CERTIFICATE_USAGE: c_int = 184;
    /// `SSL_R_DANE_TLSA_BAD_DATA_LENGTH`.
    pub(super) const BAD_DATA_LENGTH: c_int = 189;
    /// `SSL_R_DANE_TLSA_BAD_DIGEST_LENGTH`.
    pub(super) const BAD_DIGEST_LENGTH: c_int = 192;
    /// `SSL_R_DANE_TLSA_BAD_MATCHING_TYPE`.
    pub(super) const BAD_MATCHING_TYPE: c_int = 200;
    /// `SSL_R_DANE_TLSA_BAD_PUBLIC_KEY`.
    pub(super) const BAD_PUBLIC_KEY: c_int = 201;
    /// `SSL_R_DANE_TLSA_BAD_SELECTOR`.
    pub(super) const BAD_SELECTOR: c_int = 202;
    /// `SSL_R_DANE_TLSA_NULL_DATA`.
    pub(super) const NULL_DATA: c_int = 203;
    /// `SSL_R_ERROR_SETTING_TLSA_BASE_DOMAIN`.
    pub(super) const ERROR_SETTING_TLSA_BASE_DOMAIN: c_int = 204;
    /// `SSL_R_SSL3_EXT_INVALID_SERVERNAME`.
    pub(super) const SSL3_EXT_INVALID_SERVERNAME: c_int = 319;
}

/// DANE settings of a context (`struct dane_ctx_st`).
#[derive(Default)]
pub(crate) struct CtxDane {
    /// Matching types (`mdevp`, `mdord`); `None`: never enabled.
    table: Option<MatchingTypes>,
    /// `DANE_FLAG_*` copied by `SSL_new`.
    pub(crate) flags: c_ulong,
}

impl CtxDane {
    /// `SSL_dane_enable` accepted (OpenSSL: `mdmax != 0`)?
    fn enabled(&self) -> Option<&MatchingTypes> {
        self.table.as_ref().filter(|t| t.max() != 0)
    }
}

/// DANE state of a connection (`SSL_DANE`).
pub(crate) struct ConnDane {
    /// `DANE_FLAG_*`.
    flags: c_ulong,
    /// Records (`trecs`); `Some` after `SSL_dane_enable`.
    set: Option<Dane>,
    /// Further reference identifiers (`SSL_add1_host`), after the expected
    /// host; cleared by `SSL_set1_host`.
    pub(super) hosts: Vec<Vec<u8>>,
    /// Match of the last verification (`mdpth`, `mtlsa`, `mcert`).
    result: Option<DaneMatch>,
    /// `mcert` as an object (one reference, built on demand).
    mcert: *mut X509,
    /// `mtlsa->spki` as an object (one reference, built on demand).
    mspki: *mut EvpPkey,
}

impl ConnDane {
    /// Did the last verification match a DANE-TA(2) or DANE-EE(3) record?
    /// (OpenSSL's `ssl_validate_ct` then skips Certificate Transparency.)
    pub(super) fn matched_dane_usage(&self) -> bool {
        self.set.is_some()
            && self
                .result
                .as_ref()
                .is_some_and(|m| matches!(m.record.usage(), Usage::DaneTa | Usage::DaneEe))
    }

    /// State of a new connection, with the context's flags.
    pub(super) const fn new(flags: c_ulong) -> Self {
        Self {
            flags,
            set: None,
            hosts: Vec::new(),
            result: None,
            mcert: core::ptr::null_mut(),
            mspki: core::ptr::null_mut(),
        }
    }

    /// `DANETLS_ENABLED`: at least one record.
    fn enabled(&self) -> bool {
        self.set.as_ref().is_some_and(|s| !s.is_empty())
    }

    /// Forgets the last match (`dane_reset`).
    fn reset(&mut self) {
        self.result = None;
        // SAFETY: (a)–(c) references held by this state (or null), not used
        // afterwards.
        unsafe {
            crate::x509::X509_free(core::mem::replace(&mut self.mcert, core::ptr::null_mut()))
        };
        // SAFETY: as above.
        unsafe {
            crate::pkey::EVP_PKEY_free(core::mem::replace(&mut self.mspki, core::ptr::null_mut()));
        };
    }
}

impl Drop for ConnDane {
    fn drop(&mut self) {
        self.reset();
    }
}

impl Inner {
    /// Before `X509_verify_cert`: extra reference identifiers and, when
    /// DANE is enabled, the records (with the context's current matching
    /// types, as OpenSSL's `dctx` pointer).
    ///
    /// # Safety
    ///
    /// `sc`: initialised store context, no other live reference.
    pub(super) unsafe fn dane_prepare(&mut self, sc: *mut StoreCtx) {
        // SAFETY: (a)–(c) initialised context (contract).
        let param = unsafe { crate::x509_vfy::X509_STORE_CTX_get0_param(sc) };
        for h in &self.dane.hosts {
            // SAFETY: (a)–(c) the context's parameters; `h` readable over its
            // length.
            unsafe {
                crate::x509_vfy::X509_VERIFY_PARAM_add1_host(param, h.as_ptr().cast(), h.len())
            };
        }
        self.dane.reset();
        if !self.dane.enabled() {
            return;
        }
        // SAFETY: (a)–(c) context held by the connection, read only.
        let table = unsafe { ctx_ref(self.sh().ctx.get()) }.and_then(|c| c.dane.table.clone());
        let Some(mut set) = self.dane.set.clone() else {
            return;
        };
        if let Some(t) = table {
            set.set_matching_types(t);
        }
        set.set_ee_name_checks(self.dane.flags & FLAG_NO_DANE_EE_NAMECHECKS == 0);
        // SAFETY: (a)–(c) initialised context (contract), exclusive borrow.
        if let Some(cx) = unsafe { crate::x509_vfy::ctx(sc) } {
            cx.dane = Some(Arc::new(set));
        }
    }

    /// After `X509_verify_cert`: keeps the DANE match.
    ///
    /// # Safety
    ///
    /// `sc`: store context after verification, no other live reference.
    pub(super) unsafe fn dane_finish(&mut self, sc: *mut StoreCtx) {
        // SAFETY: (a)–(c) contract.
        if let Some(cx) = unsafe { crate::x509_vfy::ctx(sc) } {
            self.dane.result = cx.dane_match.take();
        }
    }

    /// `dane_tlsa_add` on this connection.
    fn tlsa_add(
        &mut self,
        usage: u8,
        selector: u8,
        mtype: u8,
        data: Option<&[u8]>,
        len: usize,
    ) -> c_int {
        const F: &core::ffi::CStr = c"dane_tlsa_add";
        // SAFETY: (a)–(c) context held by the connection, read only.
        let table = unsafe { ctx_ref(self.sh().ctx.get()) }.and_then(|c| c.dane.table.clone());
        let Some(set) = self.dane.set.as_mut() else {
            raise_ssl(reason::DANE_NOT_ENABLED, F, None);
            return -1;
        };
        if i32::try_from(len).is_err() {
            raise_ssl(reason::BAD_DATA_LENGTH, F, None);
            return 0;
        }
        if let Some(t) = table {
            set.set_matching_types(t);
        }
        let r = match data {
            // Null data, refused after the parameter checks.
            None => Err(set.check_parameters(usage, selector, mtype, len).err()),
            Some(d) => set.add(usage, selector, mtype, d).map_err(Some),
        };
        match r {
            Ok(()) => 1,
            Err(e) => {
                let code = match e {
                    None => reason::NULL_DATA,
                    Some(TlsaError::UnusableUsage) => reason::BAD_CERTIFICATE_USAGE,
                    Some(TlsaError::UnusableSelector) => reason::BAD_SELECTOR,
                    Some(TlsaError::UnusableMatchingType) => reason::BAD_MATCHING_TYPE,
                    Some(TlsaError::BadDigestLength) => reason::BAD_DIGEST_LENGTH,
                    Some(TlsaError::BadPublicKey) => reason::BAD_PUBLIC_KEY,
                    Some(_) => reason::BAD_CERTIFICATE,
                };
                raise_ssl(code, F, None);
                0
            }
        }
    }
}

/// `SSL_CTX_dane_enable`: default matching types (SHA2-256, SHA2-512);
/// 1 (also when already enabled), 0 for a null context.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_dane_enable")]
pub unsafe extern "C" fn SSL_CTX_dane_enable(c: *mut SslCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call.
        let Some(c) = (unsafe { ctx_mut(c) }) else {
            return 0;
        };
        if c.dane.table.is_none() {
            c.dane.table = Some(MatchingTypes::default());
        }
        1
    })
}

/// `SSL_CTX_dane_mtype_set`: digest `md` (null: disabled) and ordinal of
/// matching type `mtype`; 1, or 0 (Full(0) with a digest, refused digest).
///
/// # Safety
///
/// `c`: null or a valid context; `md`: null or a digest object.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_dane_mtype_set")]
pub unsafe extern "C" fn SSL_CTX_dane_mtype_set(
    c: *mut SslCtx,
    md: *const crate::digest::EvpMd,
    mtype: u8,
    ord: u8,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call.
        let Some(c) = (unsafe { ctx_mut(c) }) else {
            return 0;
        };
        if mtype == pki_x509::dane::MATCHING_FULL && !md.is_null() {
            raise_ssl(
                reason::DANE_CANNOT_OVERRIDE_MTYPE_FULL,
                c"dane_mtype_set",
                None,
            );
            return 0;
        }
        let digest = if md.is_null() {
            None
        } else {
            // SHA-1: refused with the policy error (§1.11).
            match crate::digest::algorithm(md) {
                Some(d) => Some(d),
                None => return 0,
            }
        };
        let table = c.dane.table.get_or_insert_with(MatchingTypes::empty);
        c_int::from(table.set(mtype, digest, ord).is_ok())
    })
}

/// Shared body of the four flag functions: previous flags.
fn flags(f: &mut c_ulong, bits: c_ulong, set: bool) -> c_ulong {
    let orig = *f;
    if set {
        *f |= bits;
    } else {
        *f &= !bits;
    }
    orig
}

/// `SSL_CTX_dane_set_flags`: previous flags.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_dane_set_flags")]
pub unsafe extern "C" fn SSL_CTX_dane_set_flags(c: *mut SslCtx, f: c_ulong) -> c_ulong {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) as in `SSL_CTX_dane_enable`.
        unsafe { ctx_mut(c) }.map_or(0, |c| flags(&mut c.dane.flags, f, true))
    })
}

/// `SSL_CTX_dane_clear_flags`: previous flags.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_dane_clear_flags")]
pub unsafe extern "C" fn SSL_CTX_dane_clear_flags(c: *mut SslCtx, f: c_ulong) -> c_ulong {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) as in `SSL_CTX_dane_enable`.
        unsafe { ctx_mut(c) }.map_or(0, |c| flags(&mut c.dane.flags, f, false))
    })
}

/// `SSL_dane_set_flags`: previous flags (0 for a null connection).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_dane_set_flags")]
pub unsafe extern "C" fn SSL_dane_set_flags(s: *mut Ssl, f: c_ulong) -> c_ulong {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call.
        unsafe { ssl_mut(s) }.map_or(0, |mut x| flags(&mut x.dane.flags, f, true))
    })
}

/// `SSL_dane_clear_flags`: previous flags (0 for a null connection).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_dane_clear_flags")]
pub unsafe extern "C" fn SSL_dane_clear_flags(s: *mut Ssl, f: c_ulong) -> c_ulong {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) as in `SSL_dane_set_flags`.
        unsafe { ssl_mut(s) }.map_or(0, |mut x| flags(&mut x.dane.flags, f, false))
    })
}

/// `SSL_dane_enable`: enables DANE on the connection with `basedomain` as
/// SNI name (when none is set) and as the expected host (replacing the
/// host list); 1, 0 (context not enabled, already enabled), -1 (invalid
/// base domain).
///
/// # Safety
///
/// `s`: null or a valid connection; `basedomain`: null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_dane_enable")]
pub unsafe extern "C" fn SSL_dane_enable(s: *mut Ssl, basedomain: *const c_char) -> c_int {
    ffi::guard(0, || {
        const F: &core::ffi::CStr = c"SSL_dane_enable";
        // SAFETY: (a)–(c) as in `SSL_dane_set_flags`.
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) context held by the connection, read only.
        let table = unsafe { ctx_ref(x.sh().ctx.get()) }.and_then(|c| c.dane.enabled().cloned());
        let Some(table) = table else {
            raise_ssl(reason::CONTEXT_NOT_DANE_ENABLED, F, None);
            return 0;
        };
        if x.dane.set.is_some() {
            raise_ssl(reason::DANE_ALREADY_ENABLED, F, None);
            return 0;
        }
        // SAFETY: (a)–(b) null or a NUL-terminated C string (contract), read
        // up to the `ffi` bound; (c) read only during the call.
        let name = unsafe { ffi::cstr(basedomain) };
        if !basedomain.is_null() && name.is_none() {
            raise_ssl(reason::ERROR_SETTING_TLSA_BASE_DOMAIN, F, None);
            return -1;
        }
        // Default SNI name (`SSL_set_tlsext_host_name`, which refuses an
        // empty name), set first.
        if x.host.is_none()
            && let Some(n) = name
        {
            if n.is_empty() || n.len() > 255 {
                raise_ssl(reason::SSL3_EXT_INVALID_SERVERNAME, c"ssl3_ctrl", None);
                raise_ssl(reason::ERROR_SETTING_TLSA_BASE_DOMAIN, F, None);
                return -1;
            }
            x.host = CString::new(n).ok();
        }
        // Primary reference identifier (`X509_VERIFY_PARAM_set1_host`).
        x.verify_host = name.filter(|n| !n.is_empty()).map(|n| (n.to_vec(), false));
        x.dane.hosts.clear();
        x.dane.set = Some(Dane::with_matching_types(table));
        x.dane.reset();
        1
    })
}

/// `SSL_add1_host`: one more accepted host name, or the IP address when
/// `host` is one (only one IP address: a second is refused, 0); 1.
///
/// # Safety
///
/// `s`: null or a valid connection; `host`: null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_add1_host")]
pub unsafe extern "C" fn SSL_add1_host(s: *mut Ssl, host: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) as in `SSL_dane_set_flags`.
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return 0;
        };
        if host.is_null() {
            return 1;
        }
        // SAFETY: (a)–(b) NUL-terminated C string (contract), bounded read;
        // (c) read only during the call.
        let Some(n) = (unsafe { ffi::cstr(host) }) else {
            return 0;
        };
        if pki_x509::hostname::parse_ip(n).is_some() {
            match x.verify_host.take() {
                Some(ip @ (_, true)) => {
                    x.verify_host = Some(ip);
                    raise_ssl(
                        crate::err::reason::PASSED_INVALID_ARGUMENT,
                        c"SSL_add1_host",
                        Some("IP address was already set"),
                    );
                    return 0;
                }
                // OpenSSL's `X509_VERIFY_PARAM_get1_ip_asc` probe leaves
                // this error queued when no IP address is set yet.
                Some((dns, false)) => {
                    no_ip_yet();
                    x.dane.hosts.insert(0, dns);
                }
                None => no_ip_yet(),
            }
            x.verify_host = Some((n.to_vec(), true));
            return 1;
        }
        if n.is_empty() {
            return 1;
        }
        match x.verify_host {
            None => x.verify_host = Some((n.to_vec(), false)),
            Some(_) => x.dane.hosts.push(n.to_vec()),
        }
        1
    })
}

/// The error OpenSSL's `SSL_add1_host` leaves behind for a first IP address.
fn no_ip_yet() {
    crate::err::raise!(
        crate::err::lib::X509,
        crate::err::reason::PASSED_NULL_PARAMETER,
        c"X509_VERIFY_PARAM_get1_ip_asc"
    );
}

/// `SSL_dane_tlsa_add`: adds a TLSA record (OpenSSL's checks and order);
/// 1, 0 for an unusable or malformed record (error queued), -1 when DANE
/// is not enabled on the connection.
///
/// # Safety
///
/// `s`: null or a valid connection; `data`: null or readable over `dlen`
/// bytes.
#[unsafe(export_name = "opentls_libssl_SSL_dane_tlsa_add")]
pub unsafe extern "C" fn SSL_dane_tlsa_add(
    s: *mut Ssl,
    usage: u8,
    selector: u8,
    mtype: u8,
    data: *const c_uchar,
    dlen: usize,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) as in `SSL_dane_set_flags`.
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return 0;
        };
        let bytes = if data.is_null() {
            None
        } else {
            // SAFETY: (a)–(c) `data` readable over `dlen` bytes (contract).
            Some(unsafe { ffi::bytes(data, dlen) }.unwrap_or_default())
        };
        x.tlsa_add(usage, selector, mtype, bytes, dlen)
    })
}

/// `SSL_add_expected_rpk`: `SSL_dane_tlsa_add(s, 3, 1, 0, SPKI of rpk)`;
/// 1, or 0 (DANE not enabled, unreadable key, refused record).
///
/// # Safety
///
/// `s`: null or a valid connection; `rpk`: null or a valid key.
pub(super) unsafe fn add_expected_rpk(s: *mut Ssl, rpk: *mut EvpPkey) -> c_int {
    // SAFETY: (a)–(c) as in `SSL_dane_set_flags`.
    let Some(mut x) = (unsafe { ssl_mut(s) }) else {
        return 0;
    };
    if x.dane.set.is_none() {
        return 0;
    }
    // SAFETY: (a)–(c) null or a valid key (contract), shared borrow.
    let Some(der) = unsafe { rpk.as_ref() }
        .and_then(EvpPkey::store_public)
        .and_then(|k| k.to_der().ok())
    else {
        return 0;
    };
    c_int::from(x.tlsa_add(Usage::DaneEe.to_u8(), 1, 0, Some(&der), der.len()) > 0)
}

/// `SSL_get0_dane`: the connection's DANE state (opaque `SSL_DANE *`, owned
/// by the connection), null for a null connection.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get0_dane")]
pub unsafe extern "C" fn SSL_get0_dane(s: *mut Ssl) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(core::ptr::null_mut(), |x| {
            core::ptr::from_ref(&x.dane).cast_mut().cast()
        })
    })
}

/// The DANE match when it is reportable (`DANETLS_ENABLED` and a verified
/// peer), as `Some(match)`; `None`: -1 to return.
fn reportable(x: &Inner) -> Option<Option<&DaneMatch>> {
    (x.dane.enabled() && x.verify_result == 0).then_some(x.dane.result.as_ref())
}

/// `SSL_get0_dane_authority`: depth of the matched certificate (or of the
/// certificate signed by a bare trust anchor key); `*mcert` the matched
/// certificate, `*mspki` the bare key (`2 1 0` record) when no certificate
/// matched; both owned by the connection. -1 when DANE is not enabled, the
/// peer is not verified or nothing matched.
///
/// # Safety
///
/// `s`: null or a valid connection; `mcert`, `mspki`: null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_get0_dane_authority")]
pub unsafe extern "C" fn SSL_get0_dane_authority(
    s: *mut Ssl,
    mcert: *mut *mut X509,
    mspki: *mut *mut EvpPkey,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) as in `SSL_dane_set_flags`.
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return -1;
        };
        let Some(m) = reportable(&x).map(|m| m.cloned()) else {
            return -1;
        };
        let Some(m) = m else {
            return -1;
        };
        if x.dane.mcert.is_null()
            && let Some(c) = &m.certificate
        {
            x.dane.mcert = crate::x509::from_pki(c);
        }
        let bare = m.certificate.is_none()
            && m.record.usage() == Usage::DaneTa
            && m.record.selector() == pki_x509::dane::Selector::SubjectPublicKeyInfo
            && m.record.matching_type() == pki_x509::dane::MATCHING_FULL;
        if bare && x.dane.mspki.is_null() {
            x.dane.mspki = formats_store::key::PublicKey::from_der(m.record.data())
                .ok()
                .and_then(|k| crate::pkey::from_store_public(k, c"SSL_get0_dane_authority"))
                .unwrap_or(core::ptr::null_mut());
        }
        if !mcert.is_null() {
            // SAFETY: (a)–(c) non-null writable output (contract).
            unsafe { ffi::set(mcert, x.dane.mcert) };
        }
        if !mspki.is_null() {
            let k = if m.certificate.is_none() {
                x.dane.mspki
            } else {
                core::ptr::null_mut()
            };
            // SAFETY: (a)–(c) non-null writable output (contract).
            unsafe { ffi::set(mspki, k) };
        }
        c_int::try_from(m.depth).unwrap_or(c_int::MAX)
    })
}

/// `SSL_get0_dane_tlsa`: depth and fields of the matched record (`*data`
/// owned by the connection); -1 as [`SSL_get0_dane_authority`].
///
/// # Safety
///
/// `s`: null or a valid connection; outputs: null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_get0_dane_tlsa")]
pub unsafe extern "C" fn SSL_get0_dane_tlsa(
    s: *mut Ssl,
    usage: *mut u8,
    selector: *mut u8,
    mtype: *mut u8,
    data: *mut *const c_uchar,
    dlen: *mut usize,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { ssl_ref(s) }) else {
            return -1;
        };
        let Some(Some(m)) = reportable(&x) else {
            return -1;
        };
        let r = &m.record;
        if !usage.is_null() {
            // SAFETY: (a)–(c) non-null writable output (contract).
            unsafe { ffi::set(usage, r.usage().to_u8()) };
        }
        if !selector.is_null() {
            // SAFETY: as above.
            unsafe { ffi::set(selector, r.selector().to_u8()) };
        }
        if !mtype.is_null() {
            // SAFETY: as above.
            unsafe { ffi::set(mtype, r.matching_type()) };
        }
        if !data.is_null() {
            // SAFETY: as above; the data lives in the connection.
            unsafe { ffi::set(data, r.data().as_ptr()) };
        }
        if !dlen.is_null() {
            // SAFETY: as above.
            unsafe { ffi::set(dlen, r.data().len()) };
        }
        c_int::try_from(m.depth).unwrap_or(c_int::MAX)
    })
}
