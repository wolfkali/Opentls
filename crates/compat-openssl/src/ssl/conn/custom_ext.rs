//! `SSL_CTX_add_custom_ext`, for the one extension a server program delivers
//! itself: `signed_certificate_timestamp` (18, RFC 6962), from HAProxy's
//! `.sctl` files.
//!
//! Server only. The callbacks run when the certificate is chosen (after the
//! `ClientHello`, server name and certificate callbacks), with those of the
//! context current at that time (`SSL_set_SSL_CTX`), and only when the client
//! asked for SCTs: `parse_cb` with the content of the client's extension,
//! then `add_cb` for the leaf certificate (`chainidx` 0), then `free_cb`. The
//! list goes through `tls-proto`'s SCT delivery (`CertifiedKey`): leaf
//! `CertificateEntry` in TLS 1.3, `ServerHello` in TLS 1.2, each if the
//! matching context was registered.
//!
//! Refused, as OpenSSL does (0): `free_cb` without `add_cb`, an extension
//! registered twice, extension 18 in the `ClientHello` context while the
//! built-in CT validation is enabled.
//!
//! Deviations (documented in `docs/compat-openssl-abi.md`): any other
//! extension type, any context other than `ClientHello`, TLS 1.2
//! `ServerHello` and TLS 1.3 `Certificate`, and a client-only context are
//! refused with an explicit error; a client connection of a context holding
//! such an extension does not start; a callback returning a malformed SCT
//! list fails the handshake (OpenSSL sends it as is); `add_cb` is not called
//! for the intermediate certificates and no callback is called on a
//! resumption.

use super::{Ssl, outer, x509_from_der};
use crate::ffi;
use crate::ssl::ctx::{SslCtx, ctx_mut, ctx_ref};
use crate::ssl::{raise_ssl, reason};
use crate::x509::{X509, X509_free};
use core::ffi::{CStr, c_int, c_uchar, c_uint, c_void};
use std::sync::Arc;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::sign::{CertifiedKey, SctDelivery};

/// `TLSEXT_TYPE_signed_certificate_timestamp`.
const TYPE_SCT: u16 = 18;
/// `SSL_EXT_TLS_ONLY`: accepted, without effect on this extension.
const EXT_TLS_ONLY: c_uint = 0x0001;
/// `SSL_EXT_IGNORE_ON_RESUMPTION`: always the case here.
const EXT_IGNORE_ON_RESUMPTION: c_uint = 0x0040;
/// `SSL_EXT_CLIENT_HELLO`.
const EXT_CLIENT_HELLO: c_uint = 0x0080;
/// `SSL_EXT_TLS1_2_SERVER_HELLO`.
const EXT_TLS1_2_SERVER_HELLO: c_uint = 0x0100;
/// `SSL_EXT_TLS1_3_CERTIFICATE`.
const EXT_TLS1_3_CERTIFICATE: c_uint = 0x1000;
/// `SSL_AD_INTERNAL_ERROR`.
const AD_INTERNAL_ERROR: c_int = 80;

/// `SSL_custom_ext_add_cb_ex`.
pub type AddCb = unsafe extern "C" fn(
    *mut Ssl,
    c_uint,
    c_uint,
    *mut *const c_uchar,
    *mut usize,
    *mut X509,
    usize,
    *mut c_int,
    *mut c_void,
) -> c_int;
/// `SSL_custom_ext_free_cb_ex`.
pub type FreeCb = unsafe extern "C" fn(*mut Ssl, c_uint, c_uint, *const c_uchar, *mut c_void);
/// `SSL_custom_ext_parse_cb_ex`.
pub type ParseCb = unsafe extern "C" fn(
    *mut Ssl,
    c_uint,
    c_uint,
    *const c_uchar,
    usize,
    *mut X509,
    usize,
    *mut c_int,
    *mut c_void,
) -> c_int;

/// Extension 18 registered on a context.
#[derive(Clone, Copy)]
pub(crate) struct CustomSct {
    /// Contexts registered (`SSL_EXT_*`).
    context: c_uint,
    /// Produces the list.
    add: Option<AddCb>,
    /// Releases it.
    free: Option<FreeCb>,
    /// Argument of both (address).
    add_arg: usize,
    /// Receives the client's extension.
    parse: Option<ParseCb>,
    /// Its argument (address).
    parse_arg: usize,
}

/// Fatal alert chosen by a callback (`internal_error` if out of range).
fn refused(al: c_int, what: &'static str) -> Error {
    let code = u8::try_from(al).unwrap_or(80);
    Error::protocol(AlertDescription::from_u8(code), what)
}

/// `ck` with the SCT list of the extension registered on `ctx`, if the
/// client of `ssl` asked for one; `ck` otherwise.
///
/// # Errors
///
/// Refusal by a callback (its alert); malformed SCT list.
pub(super) fn attach(
    ssl: *mut Ssl,
    ctx: *const SslCtx,
    tls13: bool,
    ck: Arc<CertifiedKey>,
) -> Result<Arc<CertifiedKey>, Error> {
    // SAFETY: (a)–(c) null or the current context, held by the connection.
    let Some(e) = (unsafe { ctx_ref(ctx) }).and_then(|c| c.v1.custom_sct) else {
        return Ok(ck);
    };
    // SAFETY: (a)–(c) live connection (its own handshake), shared access.
    let Some(offered) =
        (unsafe { outer(ssl) }).and_then(|o| o.sh.v1.hello_info.borrow().sct.clone())
    else {
        return Ok(ck);
    };
    let ty = c_uint::from(TYPE_SCT);
    let mut al = AD_INTERNAL_ERROR;
    if let Some(parse) = e.parse
        && e.context & EXT_CLIENT_HELLO != 0
    {
        // SAFETY: application callback (registration contract): connection,
        // content readable over its length during the call, no certificate,
        // `al` local and writable, its own argument.
        let r = unsafe {
            parse(
                ssl,
                ty,
                EXT_CLIENT_HELLO,
                offered.as_ptr(),
                offered.len(),
                core::ptr::null_mut(),
                0,
                &raw mut al,
                e.parse_arg as *mut c_void,
            )
        };
        if r <= 0 {
            return Err(refused(al, "custom extension callback: refusal"));
        }
    }
    let context = if tls13 {
        EXT_TLS1_3_CERTIFICATE
    } else {
        EXT_TLS1_2_SERVER_HELLO
    };
    let Some(add) = e.add.filter(|_| e.context & context != 0) else {
        return Ok(ck);
    };
    // The certificate is given in the `Certificate` message only.
    let leaf = match ck.chain().first() {
        Some(der) if tls13 => x509_from_der(der),
        _ => core::ptr::null_mut(),
    };
    let mut out: *const c_uchar = core::ptr::null();
    let mut len = 0usize;
    // SAFETY: application callback (registration contract): connection,
    // `out`, `len`, `al` local and writable, live certificate (or null), its
    // own argument.
    let r = unsafe {
        add(
            ssl,
            ty,
            context,
            &raw mut out,
            &raw mut len,
            leaf,
            0,
            &raw mut al,
            e.add_arg as *mut c_void,
        )
    };
    // SAFETY: (a)–(c) certificate created above (null accepted), not used
    // afterwards.
    unsafe { X509_free(leaf) };
    if r < 0 {
        return Err(refused(al, "custom extension callback failed"));
    }
    if r == 0 {
        return Ok(ck);
    }
    // SAFETY: (a)–(c) `out` readable over `len` bytes until `free_cb` (the
    // callback's contract), copied at once; null refused if `len` != 0.
    let list = unsafe { ffi::bytes(out, len) }.map(<[u8]>::to_vec);
    if let Some(free) = e.free {
        // SAFETY: application callback releasing what `add_cb` returned.
        unsafe { free(ssl, ty, context, out, e.add_arg as *mut c_void) };
    }
    let delivery = SctDelivery {
        tls13_certificate: tls13,
        tls12_server_hello: !tls13,
    };
    list.and_then(|l| (*ck).clone().with_sct_list(l, delivery).ok())
        .map(Arc::new)
        .ok_or(Error::internal(
            "custom extension signed_certificate_timestamp: malformed SCT list",
        ))
}

/// Refuses a client connection of a context with a custom extension, which
/// would not be sent; `true` if refused.
pub(super) fn refuse_client(ctx: *const SslCtx) -> bool {
    // SAFETY: (a)–(c) null or the original context, held by the connection.
    let set = unsafe { ctx_ref(ctx) }.is_some_and(|c| c.v1.custom_sct.is_some());
    if set {
        raise_ssl(
            reason::BAD_EXTENSION,
            c"custom_ext_add",
            Some("custom extensions are not provided by OpenTLS on the client side"),
        );
    }
    set
}

/// `SSL_CTX_add_custom_ext`: 1 for `signed_certificate_timestamp` delivered
/// by a server, 0 otherwise (see the module documentation).
///
/// # Safety
///
/// `ctx`: null or a valid context; the callbacks have the declared types and
/// stay callable, with their argument, as long as the context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_add_custom_ext")]
pub unsafe extern "C" fn SSL_CTX_add_custom_ext(
    ctx: *mut SslCtx,
    ext_type: c_uint,
    context: c_uint,
    add_cb: Option<AddCb>,
    free_cb: Option<FreeCb>,
    add_arg: *mut c_void,
    parse_cb: Option<ParseCb>,
    parse_arg: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        const FUNC: &CStr = c"SSL_CTX_add_custom_ext";
        // SAFETY: (a)–(c) null or a live context, borrowed exclusively for
        // the call (C contract).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            raise_ssl(crate::err::reason::PASSED_NULL_PARAMETER, FUNC, None);
            return 0;
        };
        // Refusals of OpenSSL, silent as there.
        if (add_cb.is_none() && free_cb.is_some()) || c.v1.custom_sct.is_some() {
            return 0;
        }
        if ext_type != c_uint::from(TYPE_SCT) {
            raise_ssl(
                reason::BAD_EXTENSION,
                FUNC,
                Some(&format!(
                    "custom extension {ext_type} refused: OpenTLS only carries \
                     signed_certificate_timestamp (18)"
                )),
            );
            return 0;
        }
        if context & EXT_CLIENT_HELLO != 0 && c.s.ct.enabled() {
            return 0;
        }
        let known = EXT_TLS_ONLY
            | EXT_IGNORE_ON_RESUMPTION
            | EXT_CLIENT_HELLO
            | EXT_TLS1_2_SERVER_HELLO
            | EXT_TLS1_3_CERTIFICATE;
        if context & !known != 0 {
            raise_ssl(
                reason::BAD_EXTENSION,
                FUNC,
                Some(&format!(
                    "custom extension context {context:#x} refused: ClientHello, TLS 1.2 \
                     ServerHello and TLS 1.3 Certificate only"
                )),
            );
            return 0;
        }
        c.v1.custom_sct = Some(CustomSct {
            context,
            add: add_cb,
            free: free_cb,
            add_arg: add_arg as usize,
            parse: parse_cb,
            parse_arg: parse_arg as usize,
        });
        1
    })
}
