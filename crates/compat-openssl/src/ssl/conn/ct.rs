//! Certificate Transparency in libssl (RFC 6962, decisions.md §1.32),
//! OpenSSL 4.0 semantics.
//!
//! - Client: `SSL_CTX_enable_ct` / `SSL_enable_ct` (built-in permissive or
//!   strict callback) or `SSL_CTX_set_ct_validation_callback` /
//!   `SSL_set_ct_validation_callback` (application callback; the `SSL`
//!   variant also requests OCSP stapling, as OpenSSL does). With a callback,
//!   the client requests SCTs (empty `signed_certificate_timestamp`
//!   extension). Once the chain is verified (and after the OCSP status
//!   callback), the peer's SCTs (`SSL_get0_peer_scts`: TLS extension, then
//!   stapled OCSP response, then certificate extension, each in OpenSSL's
//!   order) are validated against the context's log store
//!   (`SSL_CTX_set_ctlog_list_file`...), with the leaf and its issuer from
//!   the verified chain, and handed to the callback with the state
//!   released. Skipped (as OpenSSL) when the chain did not verify, has a
//!   single certificate, or was authenticated by a DANE-TA / DANE-EE
//!   record. Refusal (0 or negative): `X509_V_ERR_NO_VALID_SCTS`
//!   recorded for `SSL_get_verify_result`, and with `SSL_VERIFY_PEER` the
//!   handshake fails (`handshake_failure`, `SSL_R_CALLBACK_FAILED`).
//! - Server: `SSL_CTX_use_serverinfo` / `SSL_CTX_use_serverinfo_ex` with a
//!   `signed_certificate_timestamp` entry: the SCT list is sent to clients
//!   that request it, in the leaf `CertificateEntry` (TLS 1.3, v2 context
//!   `SSL_EXT_TLS1_3_CERTIFICATE`) or the `ServerHello` (TLS 1.2, v1 or v2
//!   context `SSL_EXT_TLS1_2_SERVER_HELLO`).
//!
//! Deviations (documented in `docs/compat-openssl-abi.md`): serverinfo
//! carries only extension 18 with a well-formed SCT list (other types:
//! `SSL_R_INVALID_SERVERINFO_DATA`); with `SSL_VERIFY_NONE`, a refusal
//! records `X509_V_ERR_NO_VALID_SCTS` and the handshake completes (OpenSSL
//! sends a `handshake_failure` alert yet completes on its side); not applied
//! to DTLS; one serverinfo per context (not per certificate slot).

use super::{Conn, Inner, Ssl, ssl_mut, ssl_settings_pub, x509_der};
use crate::ct::{CtLogStore, CtPolicyEvalCtx, Sct};
use crate::ffi;
use crate::ssl::ctx::{SslCtx, ctx_mut, ctx_ref, ctx_settings};
use crate::ssl::{raise_ssl, reason};
use crate::stack::Stack;
use core::ffi::{c_char, c_int, c_uint, c_void};
use pki_x509::ct::{self as core_ct, SctSource};
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::step::Completion;

/// `SSL_R_NO_VALID_SCTS`.
const R_NO_VALID_SCTS: c_int = 216;
/// `SSL_R_INVALID_CT_VALIDATION_TYPE`.
const R_INVALID_CT_VALIDATION_TYPE: c_int = 212;
/// `SSL_R_INVALID_SERVERINFO_DATA`.
const R_INVALID_SERVERINFO_DATA: c_int = 388;
/// `X509_V_ERR_NO_VALID_SCTS`.
const V_ERR_NO_VALID_SCTS: core::ffi::c_long = 71;
/// `SSL_CT_VALIDATION_PERMISSIVE`.
const VALIDATION_PERMISSIVE: c_int = 0;
/// `SSL_CT_VALIDATION_STRICT`.
const VALIDATION_STRICT: c_int = 1;
/// `SSL_SERVERINFOV1`.
const SERVERINFOV1: c_uint = 1;
/// `SSL_EXT_TLS1_2_SERVER_HELLO`.
const EXT_TLS1_2_SERVER_HELLO: u32 = 0x0100;
/// `SSL_EXT_TLS1_3_CERTIFICATE`.
const EXT_TLS1_3_CERTIFICATE: u32 = 0x1000;
/// `TLSEXT_TYPE_signed_certificate_timestamp`.
const TYPE_SCT: u16 = 18;
/// Largest serverinfo block accepted.
const MAX_SERVERINFO: usize = 1 << 16;

/// `ssl_ct_validation_cb`.
pub type CtCb =
    Option<unsafe extern "C" fn(*const CtPolicyEvalCtx, *const Stack, *mut c_void) -> c_int>;

/// CT settings of a context or connection.
#[derive(Clone, Default)]
pub(crate) struct CtSettings {
    /// Validation callback (`None`: CT disabled).
    cb: CtCb,
    /// Its argument (address).
    arg: usize,
    /// Serverinfo SCT list: (list, TLS 1.3 certificate, TLS 1.2
    /// `ServerHello`).
    serverinfo: Option<(Vec<u8>, bool, bool)>,
}

impl CtSettings {
    /// Client: request SCTs?
    pub(crate) const fn enabled(&self) -> bool {
        self.cb.is_some()
    }

    /// Server: serverinfo SCT list and its deliveries (TLS 1.3
    /// certificate, TLS 1.2 `ServerHello`), if any.
    pub(crate) fn serverinfo(&self) -> Option<(&[u8], bool, bool)> {
        self.serverinfo
            .as_ref()
            .map(|(l, a, b)| (l.as_slice(), *a, *b))
    }

    /// Server: `ck` with the serverinfo SCT list, if any.
    pub(crate) fn attach(
        &self,
        ck: std::sync::Arc<tls_proto::sign::CertifiedKey>,
    ) -> std::sync::Arc<tls_proto::sign::CertifiedKey> {
        let Some((list, tls13, tls12)) = &self.serverinfo else {
            return ck;
        };
        let delivery = tls_proto::sign::SctDelivery {
            tls13_certificate: *tls13,
            tls12_server_hello: *tls12,
        };
        match (*ck).clone().with_sct_list(list.clone(), delivery) {
            Ok(c) => std::sync::Arc::new(c),
            Err(_) => ck,
        }
    }
}

/// Connection state: `SSL_get0_peer_scts` stack.
pub(super) struct ConnCt {
    /// Owned `STACK_OF(SCT)` (null: none).
    scts: *mut Stack,
    /// Sources already read.
    parsed: bool,
}

impl Default for ConnCt {
    fn default() -> Self {
        Self {
            scts: core::ptr::null_mut(),
            parsed: false,
        }
    }
}

impl Drop for ConnCt {
    fn drop(&mut self) {
        // SAFETY: stack owned by the connection (null accepted).
        unsafe { crate::ct::SCT_LIST_free(self.scts) };
    }
}

/// Validation waiting for the application callback.
struct Job {
    /// Callback.
    cb: unsafe extern "C" fn(*const CtPolicyEvalCtx, *const Stack, *mut c_void) -> c_int,
    /// Its argument.
    arg: usize,
    /// Policy context (certificate, issuer, store, time).
    ctx: Box<CtPolicyEvalCtx>,
    /// Peer SCTs (owned by the connection).
    scts: *mut Stack,
}

impl Inner {
    /// Client TLS connection with a CT callback: the verification waits
    /// for it.
    pub(super) fn ct_wanted(&self) -> bool {
        self.s.ct.enabled() && matches!(self.conn, Some(Conn::Client(_)))
    }

    /// Leaf certificate of the peer (DER).
    fn ct_leaf(&self) -> Option<Vec<u8>> {
        // SAFETY: (a)–(c) null or the verified chain owned by the connection,
        // read only.
        let chain = unsafe { crate::stack::stack(self.v1.verified) };
        if let Some(&x) = chain.and_then(|s| s.items().first()) {
            // SAFETY: certificate owned by the verified chain.
            return unsafe { x509_der(x.cast()) };
        }
        self.conn
            .as_ref()
            .and_then(|c| on_conn!(c, |x| x.peer_certificates().first().cloned()))
    }

    /// `SSL_get0_peer_scts`: built once from the TLS extension, the stapled
    /// OCSP response and the certificate extension.
    fn peer_scts(&mut self) -> *mut Stack {
        if self.ct.parsed {
            return self.ct.scts;
        }
        let mut st: *mut Stack = core::ptr::null_mut();
        let mut add = |scts: Vec<core_ct::Sct>, source: SctSource| {
            if st.is_null() {
                st = crate::stack::new_stack();
            }
            crate::ct::push_scts(st, scts, source);
        };
        let tls = self
            .conn
            .as_ref()
            .and_then(|c| on_conn!(c, |x| x.peer_sct_list().map(<[u8]>::to_vec)));
        if let Some(l) = tls {
            add(
                core_ct::parse_sct_list(&l).unwrap_or_default(),
                SctSource::TlsExtension,
            );
        }
        let ocsp = self.sh().ocsp_resp.borrow().clone();
        if let Some(Ok(v)) = ocsp
            .filter(|r| !r.is_empty())
            .map(|r| core_ct::ocsp_response_scts(&r))
        {
            add(v, SctSource::OcspResponse);
        }
        if let Some(der) = self.ct_leaf() {
            let v = pki_x509::Certificate::parse(&der)
                .ok()
                .and_then(|c| core_ct::certificate_scts(&c).ok())
                .unwrap_or_default();
            add(v, SctSource::X509Extension);
        }
        self.ct.scts = st;
        self.ct.parsed = true;
        st
    }

    /// `ssl_validate_ct` up to the callback: `None` when skipped.
    fn ct_prepare(&mut self) -> Option<Job> {
        let cb = self.s.ct.cb?;
        let arg = self.s.ct.arg;
        if self.verify_result != 0 || self.dane.matched_dane_usage() {
            return None;
        }
        // SAFETY: (a)–(c) null or the verified chain owned by the connection,
        // read only.
        let chain = unsafe { crate::stack::stack(self.v1.verified) }?;
        let (&leaf, &issuer) = (chain.items().first()?, chain.items().get(1)?);
        let scts = self.peer_scts();
        let mut ctx = Box::new(CtPolicyEvalCtx::new());
        // SAFETY: certificates owned by the verified chain (references taken).
        unsafe { ctx.set_certs(leaf.cast(), issuer.cast()) };
        // SAFETY: (a)–(c) current context held by the connection.
        ctx.store = unsafe { ctx_ref(self.sh().ctx.get()) }
            .map_or(core::ptr::null(), |c| c.ctlog_store.cast_const());
        ctx.time_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            .saturating_mul(1000);
        // SAFETY: (a)–(c) null or the stack owned by the connection.
        let items: Vec<*mut Sct> = unsafe { crate::stack::stack(scts) }
            .map(|s| s.items().iter().map(|p| p.cast::<Sct>()).collect())
            .unwrap_or_default();
        // SAFETY: live SCTs owned by the connection; context certificates held.
        unsafe { crate::ct::validate(&items, &ctx) };
        Some(Job { cb, arg, ctx, scts })
    }

    /// Applies the callback's verdict `ret` to `completion`.
    fn ct_finish(&mut self, completion: Completion, ret: c_int) -> Completion {
        if ret > 0 {
            return completion;
        }
        self.verify_result = V_ERR_NO_VALID_SCTS;
        if self.s.verify_mode & super::VERIFY_PEER == 0 {
            return completion;
        }
        raise_ssl(reason::CALLBACK_FAILED, c"ssl_validate_ct", None);
        self.verify_reported = true;
        Completion::Verified(Err(Error::protocol(
            AlertDescription::HandshakeFailure,
            "Certificate Transparency validation refused by the callback",
        )))
    }
}

/// Runs the CT validation of the connection `p` for the set-aside
/// verification `completion` (callback called with the state released).
///
/// # Safety
///
/// `p`: null or a valid connection.
pub(super) unsafe fn run(p: *const Ssl, completion: Completion) -> Option<Completion> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let job = unsafe { ssl_mut(p) }?.ct_prepare();
    let Some(job) = job else {
        return Some(completion);
    };
    let ctx: *const CtPolicyEvalCtx = &raw const *job.ctx;
    crate::err::ERR_set_mark();
    // SAFETY: application callback, state released; context and stack live
    // for the call; argument supplied by the application.
    let ret = unsafe { (job.cb)(ctx, job.scts, job.arg as *mut c_void) };
    drop(job);
    // SAFETY: as above.
    let mut x = unsafe { ssl_mut(p) }?;
    // A refusal tolerated by `SSL_VERIFY_NONE` leaves no error queued (as
    // OpenSSL).
    if ret <= 0 && x.s.verify_mode & super::VERIFY_PEER == 0 {
        crate::err::ERR_pop_to_mark();
    } else {
        crate::err::ERR_clear_last_mark();
    }
    Some(x.ct_finish(completion, ret))
}

/// `ct_permissive`.
unsafe extern "C" fn ct_permissive(
    _: *const CtPolicyEvalCtx,
    _: *const Stack,
    _: *mut c_void,
) -> c_int {
    ffi::guard(1, || 1)
}

/// `ct_strict`: at least one valid SCT.
unsafe extern "C" fn ct_strict(
    _: *const CtPolicyEvalCtx,
    scts: *const Stack,
    _: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or the `STACK_OF(SCT)` handed by the library.
        if unsafe { crate::ct::any_valid(scts) } {
            1
        } else {
            raise_ssl(R_NO_VALID_SCTS, c"ct_strict", None);
            0
        }
    })
}

/// Callback of a validation type, or `None` (error recorded).
fn mode_cb(mode: c_int, func: &core::ffi::CStr) -> Option<CtCb> {
    match mode {
        VALIDATION_PERMISSIVE => Some(Some(ct_permissive)),
        VALIDATION_STRICT => Some(Some(ct_strict)),
        _ => {
            raise_ssl(R_INVALID_CT_VALIDATION_TYPE, func, None);
            None
        }
    }
}

/// `SSL_CTX_set_ct_validation_callback`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_ct_validation_callback")]
pub unsafe extern "C" fn SSL_CTX_set_ct_validation_callback(
    c: *mut SslCtx,
    cb: CtCb,
    arg: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call.
        let Some(s) = (unsafe { ctx_settings(c) }) else {
            return 0;
        };
        s.ct.cb = cb;
        s.ct.arg = arg as usize;
        1
    })
}

/// `SSL_set_ct_validation_callback`: a non-null callback also requests
/// OCSP stapling (`SSL_set_tlsext_status_type`).
///
/// # Safety
///
/// `p`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_ct_validation_callback")]
pub unsafe extern "C" fn SSL_set_ct_validation_callback(
    p: *mut Ssl,
    cb: CtCb,
    arg: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call.
        let Some(mut s) = (unsafe { ssl_settings_pub(p) }) else {
            return 0;
        };
        s.ct.cb = cb;
        s.ct.arg = arg as usize;
        if cb.is_some() {
            s.status_type = super::ocsp::STATUSTYPE_OCSP;
        }
        1
    })
}

/// `SSL_CTX_enable_ct`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_enable_ct")]
pub unsafe extern "C" fn SSL_CTX_enable_ct(c: *mut SslCtx, mode: c_int) -> c_int {
    ffi::guard(0, || {
        let Some(cb) = mode_cb(mode, c"SSL_CTX_enable_ct") else {
            return 0;
        };
        // SAFETY: forwarded contract.
        unsafe { SSL_CTX_set_ct_validation_callback(c, cb, core::ptr::null_mut()) }
    })
}

/// `SSL_enable_ct`.
///
/// # Safety
///
/// `p`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_enable_ct")]
pub unsafe extern "C" fn SSL_enable_ct(p: *mut Ssl, mode: c_int) -> c_int {
    ffi::guard(0, || {
        let Some(cb) = mode_cb(mode, c"SSL_enable_ct") else {
            return 0;
        };
        // SAFETY: forwarded contract.
        unsafe { SSL_set_ct_validation_callback(p, cb, core::ptr::null_mut()) }
    })
}

/// `SSL_CTX_ct_is_enabled`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_ct_is_enabled")]
pub unsafe extern "C" fn SSL_CTX_ct_is_enabled(c: *const SslCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a live context, read only.
        c_int::from(unsafe { ctx_ref(c.cast_mut()) }.is_some_and(|c| c.s.ct.enabled()))
    })
}

/// `SSL_ct_is_enabled`.
///
/// # Safety
///
/// `p`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_ct_is_enabled")]
pub unsafe extern "C" fn SSL_ct_is_enabled(p: *const Ssl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a live connection, borrowed for the call.
        c_int::from(unsafe { ssl_settings_pub(p.cast_mut()) }.is_some_and(|s| s.ct.enabled()))
    })
}

/// `SSL_get0_peer_scts`: the peer's SCTs (owned by the connection), null
/// before any source is available.
///
/// # Safety
///
/// `p`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get0_peer_scts")]
pub unsafe extern "C" fn SSL_get0_peer_scts(p: *mut Ssl) -> *const Stack {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call.
        unsafe { ssl_mut(p) }.map_or(core::ptr::null(), |mut x| x.peer_scts().cast_const())
    })
}

/// `SSL_CTX_set0_ctlog_store`: takes ownership of `st`.
///
/// # Safety
///
/// `c`: null or a valid context; `st`: null or a store handed over.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set0_ctlog_store")]
pub unsafe extern "C" fn SSL_CTX_set0_ctlog_store(c: *mut SslCtx, st: *mut CtLogStore) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a live context, borrowed exclusively.
        if let Some(c) = unsafe { ctx_mut(c) } {
            let old = core::mem::replace(&mut c.ctlog_store, st);
            // SAFETY: store owned by the context until now.
            unsafe { crate::ct::CTLOG_STORE_free(old) };
        }
    });
}

/// `SSL_CTX_get0_ctlog_store`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get0_ctlog_store")]
pub unsafe extern "C" fn SSL_CTX_get0_ctlog_store(c: *const SslCtx) -> *const CtLogStore {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) null or a live context, read only.
        unsafe { ctx_ref(c.cast_mut()) }.map_or(core::ptr::null(), |c| c.ctlog_store.cast_const())
    })
}

/// `SSL_CTX_set_default_ctlog_list_file`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_default_ctlog_list_file")]
pub unsafe extern "C" fn SSL_CTX_set_default_ctlog_list_file(c: *mut SslCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a live context, read only.
        let Some(st) = (unsafe { ctx_ref(c) }).map(|c| c.ctlog_store) else {
            return 0;
        };
        // SAFETY: store owned by the context, not used elsewhere meanwhile.
        unsafe { crate::ct::load_into(st, None) }
    })
}

/// `SSL_CTX_set_ctlog_list_file`.
///
/// # Safety
///
/// `c`: null or a valid context; `path`: C string.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_ctlog_list_file")]
pub unsafe extern "C" fn SSL_CTX_set_ctlog_list_file(c: *mut SslCtx, path: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a live context, read only; bounded C string.
        let (Some(st), Some(path)) = (unsafe { ctx_ref(c) }.map(|c| c.ctlog_store), unsafe {
            ffi::cstr(path)
        }) else {
            return 0;
        };
        // SAFETY: store owned by the context, not used elsewhere meanwhile.
        unsafe { crate::ct::load_into(st, Some(path)) }
    })
}

/// `SSL_CTX_use_serverinfo_ex`: serverinfo block of version `version`
/// (`SSL_SERVERINFOV1` / `V2`); only `signed_certificate_timestamp` entries
/// with a well-formed SCT list are accepted.
///
/// # Safety
///
/// `c`: null or a valid context; `data`: readable over `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_use_serverinfo_ex")]
pub unsafe extern "C" fn SSL_CTX_use_serverinfo_ex(
    c: *mut SslCtx,
    version: c_uint,
    data: *const u8,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        const FUNC: &core::ffi::CStr = c"SSL_CTX_use_serverinfo_ex";
        // SAFETY: (a)–(c) null or a live context, borrowed exclusively;
        // `data` readable over `len` bytes (contract), read only.
        let (Some(s), Some(d)) = (unsafe { ctx_settings(c) }, unsafe { ffi::bytes(data, len) })
        else {
            raise_ssl(crate::err::reason::PASSED_NULL_PARAMETER, FUNC, None);
            return 0;
        };
        if d.is_empty() {
            raise_ssl(crate::err::reason::PASSED_NULL_PARAMETER, FUNC, None);
            return 0;
        }
        let parsed = if d.len() > MAX_SERVERINFO {
            None
        } else {
            tls_proto::sign::parse_serverinfo(version, d).ok()
        };
        let mut found = None;
        for e in parsed.iter().flatten() {
            let ok = e.extension_type == TYPE_SCT
                && core_ct::parse_sct_list(e.data).is_ok_and(|l| !l.is_empty());
            if !ok {
                found = None;
                break;
            }
            found = Some((
                e.data.to_vec(),
                e.context & EXT_TLS1_3_CERTIFICATE != 0,
                e.context & EXT_TLS1_2_SERVER_HELLO != 0,
            ));
        }
        let Some(f) = found else {
            raise_ssl(R_INVALID_SERVERINFO_DATA, FUNC, None);
            return 0;
        };
        s.ct.serverinfo = Some(f);
        1
    })
}

/// `SSL_CTX_use_serverinfo`: version 1 block.
///
/// # Safety
///
/// `c`: null or a valid context; `data`: readable over `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_use_serverinfo")]
pub unsafe extern "C" fn SSL_CTX_use_serverinfo(
    c: *mut SslCtx,
    data: *const u8,
    len: usize,
) -> c_int {
    // SAFETY: forwarded contract.
    ffi::guard(0, || unsafe {
        SSL_CTX_use_serverinfo_ex(c, SERVERINFOV1, data, len)
    })
}
