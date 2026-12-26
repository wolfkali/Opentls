//! Raw public keys (RFC 7250) through the C ABI, with OpenSSL 3.2+'s names
//! and semantics: `SSL_CTX_set1_client_cert_type`,
//! `SSL_CTX_set1_server_cert_type`, `SSL_set1_client_cert_type`,
//! `SSL_set1_server_cert_type` and their `get0` readers,
//! `SSL_get_negotiated_client_cert_type`,
//! `SSL_get_negotiated_server_cert_type`, `SSL_get0_peer_rpk`,
//! `SSL_SESSION_get0_peer_rpk`, `SSL_add_expected_rpk`.
//!
//! The negotiation lives in `tls-proto` (module `rpk`); this layer maps the
//! settings and the verification:
//!
//! - a list (`TLSEXT_cert_type_x509` = 0, `TLSEXT_cert_type_rpk` = 2, each
//!   at most once, as OpenSSL's `validate_cert_type`) makes the endpoint
//!   send (client) or answer (server) the extension; `NULL` / 0 turns it
//!   off (the default: X.509 only);
//! - local identity: the certificate's key, or, without a certificate, the
//!   key of `SSL_use_PrivateKey` / `SSL_CTX_use_PrivateKey` when the list
//!   of the role (server: `server_cert_type`, client: `client_cert_type`)
//!   contains RPK;
//! - a received raw key is checked like OpenSSL without DANE
//!   (`ssl_verify_rpk`, `verify_rpk`): the verify callback is called once
//!   with `X509_V_ERR_RPK_UNTRUSTED` (95), `X509_STORE_CTX_get0_rpk` giving
//!   the key; its answer decides under `SSL_VERIFY_PEER`, and
//!   `SSL_get_verify_result` keeps 95 (alert `certificate_unknown` on
//!   refusal). The client keeps the server key even when it is refused
//!   (`SSL_get0_peer_rpk`).
//! - `SSL_add_expected_rpk` is OpenSSL's wrapper around `SSL_dane_tlsa_add`
//!   (DANE-EE, SPKI, full; module `dane`): it fails (0, no error queued)
//!   while DANE is not enabled on the connection; with DANE, a raw key
//!   matching a DANE-EE(3) SPKI(1) record is verified with `X509_V_OK`
//!   (the callback sees `ok = 1`), any other with
//!   `X509_V_ERR_DANE_NO_MATCH`.
//!
//! TLS 1.3 and hardened TLS 1.2 (DTLS 1.3 and 1.2 included), as OpenSSL:
//! in TLS 1.2 the types are answered in the `ServerHello` and the
//! `Certificate` message carries the `SubjectPublicKeyInfo` alone (RFC 7250
//! §3).

use super::{Conn, Inner, Role, Ssl, ssl_ref, ssl_settings};
use crate::ffi;
use crate::pkey::EvpPkey;
use crate::ssl::ctx::{SslCtx, ctx_ref, ctx_settings};
use crate::ssl::session::{SslSession, session};
use core::cell::RefCell;
use core::ffi::{c_int, c_uchar};
use std::sync::{Arc, Mutex, PoisonError};
use tls_proto::rpk::CertificateType;
use tls_proto::sign::{CertifiedKey, SigningKey};

/// `TLSEXT_cert_type_x509`.
const CERT_TYPE_X509: u8 = 0;
/// `TLSEXT_cert_type_rpk`.
const CERT_TYPE_RPK: u8 = 2;

/// Kind of a suspended peer verification.
pub(super) enum Job {
    /// Certificate chain.
    Chain,
    /// Raw public key (DER `SubjectPublicKeyInfo`).
    Rpk(Vec<u8>),
}

/// Certificate type lists of a context or connection (`None`: extension
/// off, X.509 only).
#[derive(Clone, Default)]
pub(crate) struct RpkSettings {
    /// `client_cert_type`.
    client: Option<Vec<u8>>,
    /// `server_cert_type`.
    server: Option<Vec<u8>>,
}

impl RpkSettings {
    /// `tls-proto` types of a validated list.
    fn types(list: Option<&[u8]>) -> Option<Vec<CertificateType>> {
        list.map(|l| {
            l.iter()
                .filter_map(|t| CertificateType::from_u8(*t))
                .collect()
        })
    }

    /// Client certificate types (`client_cert_type`).
    pub(crate) fn client_types(&self) -> Option<Vec<CertificateType>> {
        Self::types(self.client.as_deref())
    }

    /// Server certificate types (`server_cert_type`).
    pub(crate) fn server_types(&self) -> Option<Vec<CertificateType>> {
        Self::types(self.server.as_deref())
    }

    /// May the local identity of `role` be a raw key alone?
    fn local_rpk(&self, role: Role) -> bool {
        let list = match role {
            Role::Server => self.server.as_deref(),
            _ => self.client.as_deref(),
        };
        list.is_some_and(|l| l.contains(&CERT_TYPE_RPK))
    }
}

/// OpenSSL's `validate_cert_type`: `Some(None)` to turn the extension off
/// (`NULL`, 0), `Some(Some(list))` for a valid list, `None` otherwise.
///
/// # Safety
///
/// `val`: null or readable over `len` bytes.
unsafe fn validate(val: *const c_uchar, len: usize) -> Option<Option<Vec<u8>>> {
    if val.is_null() && len == 0 {
        return Some(None);
    }
    if val.is_null() || len == 0 {
        return None;
    }
    // SAFETY: (a)–(c) this function's contract (`val` readable over `len`).
    let list = unsafe { ffi::bytes(val, len) }?;
    let (mut x509, mut rpk) = (false, false);
    for t in list {
        let seen = match *t {
            CERT_TYPE_X509 => &mut x509,
            CERT_TYPE_RPK => &mut rpk,
            _ => return None,
        };
        if core::mem::replace(seen, true) {
            return None;
        }
    }
    Some(Some(list.to_vec()))
}

/// Which list a setter or reader addresses.
#[derive(Clone, Copy)]
enum Which {
    /// `client_cert_type`.
    Client,
    /// `server_cert_type`.
    Server,
}

impl Which {
    /// The list of `s`.
    const fn of(self, s: &RpkSettings) -> &Option<Vec<u8>> {
        match self {
            Self::Client => &s.client,
            Self::Server => &s.server,
        }
    }

    /// The list of `s`, mutable.
    const fn of_mut(self, s: &mut RpkSettings) -> &mut Option<Vec<u8>> {
        match self {
            Self::Client => &mut s.client,
            Self::Server => &mut s.server,
        }
    }
}

/// Sets a list after validation: 1, or 0 (no error queued, as OpenSSL).
///
/// # Safety
///
/// `val`: null or readable over `len` bytes.
unsafe fn set_list(
    s: Option<&mut RpkSettings>,
    which: Which,
    val: *const c_uchar,
    len: usize,
) -> c_int {
    let Some(s) = s else {
        return 0;
    };
    // SAFETY: (a)–(c) this function's contract.
    match unsafe { validate(val, len) } {
        Some(list) => {
            *which.of_mut(s) = list;
            1
        }
        None => 0,
    }
}

/// Writes a list to the `get0` outputs (`NULL`, 0 when off): 1, or 0 for a
/// null output.
///
/// # Safety
///
/// `t`, `len`: null or writable.
unsafe fn get_list(list: Option<&Option<Vec<u8>>>, t: *mut *mut c_uchar, len: *mut usize) -> c_int {
    let Some(list) = list else {
        return 0;
    };
    if t.is_null() || len.is_null() {
        return 0;
    }
    let (p, n) = list.as_ref().map_or((core::ptr::null_mut(), 0), |l| {
        (l.as_ptr().cast_mut(), l.len())
    });
    // SAFETY: (a)–(c) non-null outputs, writable (contract).
    unsafe { ffi::set(t, p) };
    // SAFETY: as above.
    unsafe { ffi::set(len, n) };
    1
}

/// Peer key of a connection or session, as an `EVP_PKEY` built on first use
/// (one reference, freed with its holder).
#[derive(Default)]
pub(crate) struct PeerRpk {
    /// DER `SubjectPublicKeyInfo` and address of the key built from it.
    cache: Mutex<(Vec<u8>, usize)>,
}

impl PeerRpk {
    /// `EVP_PKEY` for `der` (borrowed from the holder), null if absent or
    /// unreadable.
    fn get0(&self, der: Option<&[u8]>) -> *mut EvpPkey {
        let Some(der) = der else {
            return core::ptr::null_mut();
        };
        let mut c = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if c.1 != 0 && c.0 == der {
            return c.1 as *mut EvpPkey;
        }
        let Some(p) = formats_store::key::PublicKey::from_der(der)
            .ok()
            .and_then(|k| crate::pkey::from_store_public(k, c"SSL_get0_peer_rpk"))
        else {
            return core::ptr::null_mut();
        };
        let old = core::mem::replace(&mut *c, (der.to_vec(), p as usize));
        // SAFETY: (a)–(c) reference held by this cache until now (or null).
        unsafe { crate::pkey::EVP_PKEY_free(old.1 as *mut EvpPkey) };
        p
    }
}

impl Drop for PeerRpk {
    fn drop(&mut self) {
        let c = self.cache.get_mut().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: (a)–(c) reference held by this cache (or null), not used
        // afterwards.
        unsafe { crate::pkey::EVP_PKEY_free(c.1 as *mut EvpPkey) };
    }
}

/// Peer key recorded on a session (server side, where the session state
/// carries none), next to the one of its ticket (client side).
#[derive(Default)]
pub(crate) struct SessionRpk {
    /// DER key noted by the connection.
    der: Mutex<Option<Vec<u8>>>,
    /// `EVP_PKEY` built on demand.
    key: PeerRpk,
}

impl SessionRpk {
    /// Notes `der` if the session has none yet.
    fn note(&self, der: &[u8]) {
        let mut d = self.der.lock().unwrap_or_else(PoisonError::into_inner);
        if d.is_none() {
            *d = Some(der.to_vec());
        }
    }

    /// `SSL_SESSION_get0_peer_rpk` of `s`.
    fn get0(&self, s: &SslSession) -> *mut EvpPkey {
        let noted = self
            .der
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let der = noted.or_else(|| {
            s.inner
                .as_ref()
                .and_then(|i| i.peer_raw_public_key().map(<[u8]>::to_vec))
        });
        self.key.get0(der.as_deref())
    }
}

/// Connection state: the peer key as an `EVP_PKEY`.
#[derive(Default)]
pub(super) struct ConnRpk {
    /// Cache of `SSL_get0_peer_rpk`.
    peer: PeerRpk,
    /// Server key received by a client (kept even if refused, as OpenSSL).
    seen: RefCell<Option<Vec<u8>>>,
}

impl Inner {
    /// The peer's raw key (DER), if it presented one.
    fn peer_rpk_der(&self) -> Option<Vec<u8>> {
        let from_conn = match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => on_conn!(c, |x| x.peer_raw_public_key().map(<[u8]>::to_vec)),
            (None, Some(d)) => d.peer_raw_public_key().map(<[u8]>::to_vec),
            (None, None) => None,
        };
        from_conn.or_else(|| self.rpk.seen.borrow().clone())
    }

    /// Negotiated certificate types `(client, server)`.
    fn negotiated_types(&self) -> (CertificateType, CertificateType) {
        match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => on_conn!(c, |x| (
                x.client_certificate_type(),
                x.server_certificate_type()
            )),
            (None, Some(d)) => (d.client_certificate_type(), d.server_certificate_type()),
            (None, None) => (CertificateType::X509, CertificateType::X509),
        }
    }

    /// Local identity as a raw key alone (no certificate set, key set, and
    /// RPK in the list of the role), restricted to the configured
    /// signature schemes.
    pub(super) fn raw_key_identity(&self) -> Option<Arc<CertifiedKey>> {
        if !self.s.cert.is_null()
            || self.s.key.is_null()
            || !self.s.rpk.local_rpk(self.sh().role.get())
        {
            return None;
        }
        // SAFETY: (a)–(c) key held by the settings (live), read only.
        let signer: Arc<dyn SigningKey> =
            unsafe { super::signer_for(self.s.key, self.s.sigalgs.as_deref()) }?;
        CertifiedKey::raw_public_key(signer).ok().map(Arc::new)
    }

    /// Verifies the peer's raw key like OpenSSL's `ssl_verify_rpk` without
    /// DANE (module documentation); the result is kept for
    /// `SSL_get_verify_result`.
    pub(super) fn verify_peer_rpk(
        &mut self,
        spki: &[u8],
        purpose: c_int,
    ) -> tls_proto::step::Completion {
        use tls_proto::step::Completion;
        if purpose == super::PURPOSE_SSL_SERVER {
            *self.rpk.seen.borrow_mut() = Some(spki.to_vec());
        }
        let pkey = formats_store::key::PublicKey::from_der(spki)
            .ok()
            .and_then(|k| crate::pkey::from_store_public(k, c"tls_process_rpk"));
        let Some(pkey) = pkey else {
            return Completion::Verified(Err(tls_proto::Error::protocol(
                tls_proto::alert::AlertDescription::BadCertificate,
                "unreadable raw public key",
            )));
        };
        // SAFETY: context held by the connection.
        let store =
            unsafe { ctx_ref(self.sh().ctx.get()) }.map_or(core::ptr::null_mut(), |c| c.store);
        let sc = crate::x509_vfy::X509_STORE_CTX_new();
        // SAFETY: fresh context, valid store and key (alive until freed below).
        let init = unsafe { crate::x509_vfy::X509_STORE_CTX_init_rpk(sc, store, pkey) };
        let (ok, err) = if init == 1 {
            // SAFETY: initialised context; the callback finds the `SSL *`
            // through `SSL_get_ex_data_X509_STORE_CTX_idx`.
            unsafe {
                crate::x509_vfy::X509_STORE_CTX_set_ex_data(
                    sc,
                    super::store_ctx_idx(),
                    self.owner.cast_mut().cast(),
                )
            };
            if self.s.verify_cb.is_some() {
                // SAFETY: initialised context; application callback.
                unsafe { crate::x509_vfy::X509_STORE_CTX_set_verify_cb(sc, self.s.verify_cb) };
            }
            // SAFETY: initialised context, owned by this function.
            unsafe { self.dane_prepare(sc) };
            // SAFETY: initialised context.
            let ok = unsafe { crate::x509_vfy::X509_verify_cert(sc) };
            // SAFETY: context after verification, owned by this function.
            unsafe { self.dane_finish(sc) };
            // SAFETY: initialised context.
            (ok, unsafe { crate::x509_vfy::X509_STORE_CTX_get_error(sc) })
        } else {
            (0, 1)
        };
        // SAFETY: owned context.
        unsafe { crate::x509_vfy::X509_STORE_CTX_free(sc) };
        // SAFETY: local reference.
        unsafe { crate::pkey::EVP_PKEY_free(pkey) };
        self.verify_result = core::ffi::c_long::from(err);
        if ok > 0 || self.s.verify_mode & crate::ssl::ctx::VERIFY_PEER == 0 {
            return Completion::Verified(Ok(()));
        }
        self.verify_failed(err, purpose)
    }
}

/// Notes the connection's peer key on the session it hands out
/// (`SSL_get_session`), for `SSL_SESSION_get0_peer_rpk`.
pub(super) fn note_session(o: &Ssl, sess: *mut SslSession) {
    let der = o.inner.try_borrow().ok().and_then(|x| x.peer_rpk_der());
    // SAFETY: (a)–(c) null or a session held by the connection, shared
    // borrow for the call.
    if let (Some(der), Some(s)) = (der, unsafe { session(sess) }) {
        s.peer_rpk.note(&der);
    }
}

/// `SSL_CTX_set1_*_cert_type` entry point for one list.
macro_rules! ctx_setter {
    ($name:ident, $export:literal, $which:expr) => {
        /// `SSL_CTX_set1_*_cert_type`: list of certificate types (module
        /// documentation); 1, or 0 for an invalid list.
        ///
        /// # Safety
        ///
        /// `c`: null or a valid context; `val`: null or readable over `len`
        /// bytes.
        #[unsafe(export_name = $export)]
        pub unsafe extern "C" fn $name(c: *mut SslCtx, val: *const c_uchar, len: usize) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `c`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) exclusive borrow for the
                // call (the C API forbids concurrent use of one object).
                let s = unsafe { ctx_settings(c) }.map(|s| &mut s.rpk);
                // SAFETY: (a)–(c) `val` readable over `len` (contract).
                unsafe { set_list(s, $which, val, len) }
            })
        }
    };
}

/// `SSL_set1_*_cert_type` entry point for one list.
macro_rules! ssl_setter {
    ($name:ident, $export:literal, $which:expr) => {
        /// `SSL_set1_*_cert_type`: like the `SSL_CTX` setter, for one
        /// connection.
        ///
        /// # Safety
        ///
        /// `s`: null or a valid connection; `val`: null or readable over
        /// `len` bytes.
        #[unsafe(export_name = $export)]
        pub unsafe extern "C" fn $name(s: *mut Ssl, val: *const c_uchar, len: usize) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `s`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) exclusive borrow for the
                // call (the C API forbids concurrent use of one object).
                let mut st = unsafe { ssl_settings(s) };
                // SAFETY: (a)–(c) `val` readable over `len` (contract).
                unsafe { set_list(st.as_deref_mut().map(|s| &mut s.rpk), $which, val, len) }
            })
        }
    };
}

/// `SSL_CTX_get0_*_cert_type` entry point for one list.
macro_rules! ctx_getter {
    ($name:ident, $export:literal, $which:expr) => {
        /// `SSL_CTX_get0_*_cert_type`: the list (owned by the context, `NULL`
        /// and 0 when off); 1, or 0 for a null argument.
        ///
        /// # Safety
        ///
        /// `c`: null or a valid context; `t`, `len`: null or writable.
        #[unsafe(export_name = $export)]
        pub unsafe extern "C" fn $name(
            c: *const SslCtx,
            t: *mut *mut c_uchar,
            len: *mut usize,
        ) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `c`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to
                // it during the call.
                let list = unsafe { ctx_ref(c) }.map(|c| $which.of(&c.s.rpk));
                // SAFETY: (a)–(c) outputs null or writable (contract).
                unsafe { get_list(list, t, len) }
            })
        }
    };
}

/// `SSL_get0_*_cert_type` entry point for one list.
macro_rules! ssl_getter {
    ($name:ident, $export:literal, $which:expr) => {
        /// `SSL_get0_*_cert_type`: like the `SSL_CTX` reader, for one
        /// connection (list owned by the connection).
        ///
        /// # Safety
        ///
        /// `s`: null or a valid connection; `t`, `len`: null or writable.
        #[unsafe(export_name = $export)]
        pub unsafe extern "C" fn $name(
            s: *const Ssl,
            t: *mut *mut c_uchar,
            len: *mut usize,
        ) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `s`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to
                // it during the call.
                let x = unsafe { ssl_ref(s) };
                let list = x.as_ref().map(|x| $which.of(&x.s.rpk));
                // SAFETY: (a)–(c) outputs null or writable (contract).
                unsafe { get_list(list, t, len) }
            })
        }
    };
}

ctx_setter!(
    SSL_CTX_set1_client_cert_type,
    "opentls_libssl_SSL_CTX_set1_client_cert_type",
    Which::Client
);
ctx_setter!(
    SSL_CTX_set1_server_cert_type,
    "opentls_libssl_SSL_CTX_set1_server_cert_type",
    Which::Server
);
ssl_setter!(
    SSL_set1_client_cert_type,
    "opentls_libssl_SSL_set1_client_cert_type",
    Which::Client
);
ssl_setter!(
    SSL_set1_server_cert_type,
    "opentls_libssl_SSL_set1_server_cert_type",
    Which::Server
);
ctx_getter!(
    SSL_CTX_get0_client_cert_type,
    "opentls_libssl_SSL_CTX_get0_client_cert_type",
    Which::Client
);
ctx_getter!(
    SSL_CTX_get0_server_cert_type,
    "opentls_libssl_SSL_CTX_get0_server_cert_type",
    Which::Server
);
ssl_getter!(
    SSL_get0_client_cert_type,
    "opentls_libssl_SSL_get0_client_cert_type",
    Which::Client
);
ssl_getter!(
    SSL_get0_server_cert_type,
    "opentls_libssl_SSL_get0_server_cert_type",
    Which::Server
);

/// `SSL_get_negotiated_client_cert_type`: `TLSEXT_cert_type_x509` (0)
/// unless a raw key was negotiated for the client (2).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_negotiated_client_cert_type")]
pub unsafe extern "C" fn SSL_get_negotiated_client_cert_type(s: *const Ssl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(0, |x| c_int::from(x.negotiated_types().0.to_u8()))
    })
}

/// `SSL_get_negotiated_server_cert_type`: like
/// [`SSL_get_negotiated_client_cert_type`] for the server.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_negotiated_server_cert_type")]
pub unsafe extern "C" fn SSL_get_negotiated_server_cert_type(s: *const Ssl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(0, |x| c_int::from(x.negotiated_types().1.to_u8()))
    })
}

/// `SSL_get0_peer_rpk`: the peer's raw public key (owned by the connection),
/// null if it presented none.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get0_peer_rpk")]
pub unsafe extern "C" fn SSL_get0_peer_rpk(s: *const Ssl) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(core::ptr::null_mut(), |x| {
            let der = x.peer_rpk_der();
            x.rpk.peer.get0(der.as_deref())
        })
    })
}

/// `SSL_SESSION_get0_peer_rpk`: the peer's raw public key of the session
/// (owned by the session), null if none.
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get0_peer_rpk")]
pub unsafe extern "C" fn SSL_SESSION_get0_peer_rpk(s: *mut SslSession) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { session(s) }.map_or(core::ptr::null_mut(), |x| x.peer_rpk.get0(x))
    })
}

/// `SSL_add_expected_rpk`: OpenSSL's wrapper around `SSL_dane_tlsa_add`
/// (DANE-EE, SPKI, full match, module `dane`): 0 without an error queued
/// while DANE is not enabled (`SSL_dane_enable`), otherwise 1 when the
/// record is added; a raw key matching it is then verified with
/// `X509_V_OK`.
///
/// # Safety
///
/// `s`: null or a valid connection; `rpk`: null or a valid key.
#[unsafe(export_name = "opentls_libssl_SSL_add_expected_rpk")]
pub unsafe extern "C" fn SSL_add_expected_rpk(s: *mut Ssl, rpk: *mut EvpPkey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller (`s` null or a valid connection, `rpk` null or a
        // valid key).
        unsafe { super::dane::add_expected_rpk(s, rpk) }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn lists_follow_openssl_validation() {
        let v = |b: &[u8]| {
            // SAFETY: local buffer.
            unsafe { validate(b.as_ptr(), b.len()) }
        };
        assert_eq!(v(&[2, 0]), Some(Some(vec![2, 0])));
        assert_eq!(v(&[0]), Some(Some(vec![0])));
        assert_eq!(v(&[1]), None);
        assert_eq!(v(&[2, 2]), None);
        assert_eq!(v(&[0, 2, 0]), None);
        // SAFETY: null with a zero length is never read.
        assert_eq!(unsafe { validate(core::ptr::null(), 0) }, Some(None));
        // SAFETY: as above, refused before reading.
        assert_eq!(unsafe { validate(core::ptr::null(), 1) }, None);
        assert_eq!(v(&[]), None);
        let s = RpkSettings {
            client: Some(vec![2, 0]),
            server: None,
        };
        assert_eq!(
            s.client_types(),
            Some(vec![CertificateType::RawPublicKey, CertificateType::X509])
        );
        assert_eq!(s.server_types(), None);
        assert!(s.local_rpk(Role::Client));
        assert!(!s.local_rpk(Role::Server));
    }
}
