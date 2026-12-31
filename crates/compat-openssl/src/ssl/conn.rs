//! `SSL`: TLS connection (`tls-proto`) attached to a descriptor
//! (`SSL_set_fd`) or to `BIO`s (`SSL_set_bio`).
//!
//! ## Engine
//!
//! Each call (`SSL_connect`, `SSL_read`...) advances the I/O-free
//! `tls-proto` connection: flushing the bytes to send, any suspended
//! operation (peer certificate verification against the context's
//! `X509_STORE`, see `Ssl::verify_peer`), reading the transport, processing.
//! A non-blocking transport that cannot make progress gives
//! `SSL_ERROR_WANT_READ` / `SSL_ERROR_WANT_WRITE`; the call must then be
//! repeated, as with OpenSSL.
//!
//! `SSL_write`: data is encrypted once; if the transport does not accept all
//! of it, the call returns `WANT_WRITE` and the repeated call (at least the
//! same length, otherwise `bad write retry`) just finishes flushing.
//!
//! ## Callbacks and reentrancy
//!
//! Application callbacks (server name, ALPN, verification) receive the
//! `SSL *` while a message is being processed and may call back into the
//! API. The state is therefore split in two:
//!
//! - `Inner` (connection, transports, buffers) in a `RefCell`, borrowed by
//!   the operations; never a `&mut Ssl`;
//! - `Shared` (current context, role, received server name, application
//!   data), in cells, readable and writable during a callback
//!   (`SSL_get_servername`, `SSL_get_ex_data`, `SSL_set_SSL_CTX`...).
//!
//! During a callback, accessors that read `Inner` return the default value
//! (the state is borrowed), and operations (`SSL_read`...) fail with no
//! effect. The info callback (`SSL_CTX_set_info_callback`) is called after
//! the operation, with the state released.

use super::ctx::{
    CTRL_SET_GROUPS_LIST, OP_IGNORE_UNEXPECTED_EOF, OP_NO_TICKET, Settings, SslCtx,
    VERIFY_FAIL_IF_NO_PEER_CERT, VERIFY_PEER, check_key, ctx_ref, options_api, parse_cipher_list,
    parse_ciphersuites, set_alpn, settings_ctrl,
};
use super::session::{SslSession, new_session, session};
use super::{Role, SslCipher, cipher_of, group_name, raise_ssl, raise_tls, reason};
use crate::bio::Bio;
use crate::ffi;
use crate::pkey::EvpPkey;
use crate::stack::Stack;
use crate::x509::{X509, X509_free, X509_up_ref};
use core::cell::{Cell, Ref, RefCell, RefMut};
use core::ffi::{CStr, c_char, c_int, c_long, c_uchar, c_uint, c_void};
use crypto_core::secret::SecretBytes;
use std::ffi::CString;
use std::sync::Arc;
use tls_proto::Error;
use tls_proto::client::ClientConnection;
use tls_proto::config::{AlpnChoice, AlpnSelector, ClientConfig, ServerConfig};
use tls_proto::dtls::DtlsConnection;
use tls_proto::server::ServerConnection;
use tls_proto::sign::{CertifiedKey, LocalSigningKey, ResolvesServerCert, SigningKey};
use tls_proto::sigs::SignatureScheme;
use tls_proto::step::{Completion, PendingOperation, Step};
use tls_proto::stream::Connection;
use tls_proto::suites::{CipherSuite, ProtocolVersion};
use tls_proto::verify::{ClientCertVerifier, ServerCertVerifier};

/// `SSL_ERROR_NONE`.
const ERROR_NONE: c_int = 0;
/// `SSL_ERROR_SSL`.
const ERROR_SSL: c_int = 1;
/// `SSL_ERROR_WANT_READ`.
const ERROR_WANT_READ: c_int = 2;
/// `SSL_ERROR_WANT_WRITE`.
const ERROR_WANT_WRITE: c_int = 3;
/// `SSL_ERROR_SYSCALL`.
const ERROR_SYSCALL: c_int = 5;
/// `SSL_ERROR_ZERO_RETURN`.
const ERROR_ZERO_RETURN: c_int = 6;

/// `SSL_SENT_SHUTDOWN`.
const SENT_SHUTDOWN: c_int = 1;
/// `SSL_RECEIVED_SHUTDOWN`.
const RECEIVED_SHUTDOWN: c_int = 2;

/// `SSL_CTRL_SET_TLSEXT_HOSTNAME`.
const CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
/// `SSL_CTRL_GET_NEGOTIATED_GROUP`.
const CTRL_GET_NEGOTIATED_GROUP: c_int = 134;

/// `X509_PURPOSE_SSL_CLIENT`.
const PURPOSE_SSL_CLIENT: c_int = 1;
/// `X509_PURPOSE_SSL_SERVER`.
const PURPOSE_SSL_SERVER: c_int = 2;

/// Size of transport reads.
const READ_CHUNK: usize = 16 * 1024 + 512;

/// Transport for one direction.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Io {
    /// None (`SSL_ERROR_SYSCALL` on use, like OpenSSL without a BIO).
    None,
    /// `BIO` (one reference; `SSL_set_fd` sets a socket BIO).
    Bio(*mut Bio),
}

/// Result of an I/O operation on the transport.
enum IoOutcome {
    /// Bytes transferred (0 on read: end of stream).
    Done(usize),
    /// Retry later.
    WouldBlock,
    /// System error (`errno`).
    Failed(i32),
}

impl Io {
    /// Reads into `buf`.
    fn read(self, buf: &mut [u8]) -> IoOutcome {
        match self {
            Self::None => IoOutcome::Failed(0),
            Self::Bio(b) => {
                let len = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
                // SAFETY: BIO held by the connection; `buf` writable for `len`
                // bytes.
                let n = unsafe { crate::bio::BIO_read(b, buf.as_mut_ptr().cast(), len) };
                let errno = last_errno();
                match usize::try_from(n) {
                    Ok(n) if n > 0 => IoOutcome::Done(n),
                    // SAFETY: BIO held by the connection.
                    _ if unsafe { crate::bio::BIO_test_flags(b, 8) } != 0 => IoOutcome::WouldBlock,
                    Ok(_) => IoOutcome::Done(0),
                    Err(_) => IoOutcome::Failed(errno),
                }
            }
        }
    }

    /// Writes `buf`.
    fn write(self, buf: &[u8]) -> IoOutcome {
        match self {
            Self::None => IoOutcome::Failed(0),
            Self::Bio(b) => {
                let len = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
                // SAFETY: BIO held by the connection; `buf` readable for `len`
                // bytes.
                let n = unsafe { crate::bio::BIO_write(b, buf.as_ptr().cast(), len) };
                let errno = last_errno();
                match usize::try_from(n) {
                    Ok(n) if n > 0 => IoOutcome::Done(n),
                    // SAFETY: BIO held by the connection.
                    _ if unsafe { crate::bio::BIO_test_flags(b, 8) } != 0 => IoOutcome::WouldBlock,
                    _ => IoOutcome::Failed(errno),
                }
            }
        }
    }

    /// Descriptor of the BIO (-1 if it has none).
    fn fd(self) -> c_int {
        match self {
            // SAFETY: BIO held by the connection.
            Self::Bio(b) => unsafe { crate::bio::bio_mut(b) }
                .and_then(|b| b.fd())
                .unwrap_or(-1),
            Self::None => -1,
        }
    }
}

/// `errno` courant.
fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `tls-proto` connection, either side.
enum Conn {
    /// Client.
    Client(Box<ClientConnection>),
    /// Server.
    Server(Box<ServerConnection>),
}

impl Conn {
    /// Interface commune.
    fn c(&mut self) -> &mut dyn Connection {
        match self {
            Self::Client(c) => &mut **c,
            Self::Server(s) => &mut **s,
        }
    }

    /// Common interface, for reading.
    fn r(&self) -> &dyn Connection {
        match self {
            Self::Client(c) => &**c,
            Self::Server(s) => &**s,
        }
    }
}

/// Applies `$e` to the concrete connection (type-specific methods).
macro_rules! on_conn {
    ($conn:expr, |$c:ident| $e:expr) => {
        match $conn {
            Conn::Client($c) => $e,
            Conn::Server($c) => $e,
        }
    };
}

mod ktls;
pub use ktls::SSL_sendfile;
mod hooks_v1;
pub use hooks_v1::{
    SSL_client_hello_get0_ext, SSL_get_ciphers, SSL_get_client_ciphers, SSL_get_finished,
    SSL_get_peer_finished, SSL_get_read_ahead, SSL_get_verify_callback, SSL_get_verify_depth,
    SSL_get0_param, SSL_get0_verified_chain, SSL_set_client_CA_list, SSL_set_msg_callback,
    SSL_set_quiet_shutdown, SSL_set_read_ahead, SSL_set_session_id_context, SSL_set0_rbio,
    SSL_set0_wbio, SSL_state_string_long, SSL_use_cert_and_key,
};
pub(crate) use hooks_v1::{v1_adopt_session, v1_sid_ctx};

mod dtls;
pub use dtls::{
    DTLS_get_data_mtu, DTLS_set_timer_cb, DTLSv1_listen, SSL_CTX_set_cookie_generate_cb,
    SSL_CTX_set_cookie_verify_cb, SSL_is_dtls,
};
pub(crate) use dtls::{DTLS1_2_VERSION, DTLS1_3_VERSION};
mod ech;
pub use ech::{
    SSL_ech_get1_retry_config, SSL_ech_get1_status, SSL_ech_set_grease_type,
    SSL_ech_set1_grease_suite, SSL_ech_set1_outer_alpn_protos, SSL_ech_set1_outer_server_name,
    SSL_ech_set1_server_names, SSL_get1_echstore, SSL_set1_ech_config_list, SSL_set1_echstore,
};
mod ocsp;
pub(crate) use ocsp::StatusCb;
pub use ocsp::{SSL_get_peer_signature_type_nid, SSL_get_signature_type_nid};
mod ct;
pub(crate) use ct::CtSettings;
pub use ct::{
    CtCb, SSL_CTX_ct_is_enabled, SSL_CTX_enable_ct, SSL_CTX_get0_ctlog_store,
    SSL_CTX_set_ct_validation_callback, SSL_CTX_set_ctlog_list_file,
    SSL_CTX_set_default_ctlog_list_file, SSL_CTX_set0_ctlog_store, SSL_CTX_use_serverinfo,
    SSL_CTX_use_serverinfo_ex, SSL_ct_is_enabled, SSL_enable_ct, SSL_get0_peer_scts,
    SSL_set_ct_validation_callback,
};
mod psk;
pub use psk::{
    SSL_CTX_set_psk_client_callback, SSL_CTX_set_psk_find_session_callback,
    SSL_CTX_set_psk_server_callback, SSL_CTX_set_psk_use_session_callback,
    SSL_CTX_use_psk_identity_hint, SSL_get_psk_identity, SSL_get_psk_identity_hint,
    SSL_set_psk_client_callback, SSL_set_psk_find_session_callback, SSL_set_psk_server_callback,
    SSL_set_psk_use_session_callback, SSL_use_psk_identity_hint,
};
mod early;
pub use early::{
    AllowEarlyDataCb, SSL_CTX_set_allow_early_data_cb, SSL_get_max_early_data,
    SSL_get_recv_max_early_data, SSL_read_early_data, SSL_set_allow_early_data_cb,
    SSL_set_max_early_data, SSL_set_recv_max_early_data, SSL_write_early_data,
};
mod pha;
pub use pha::{
    SSL_CTX_set_post_handshake_auth, SSL_set_post_handshake_auth, SSL_verify_client_post_handshake,
};
/// DANE TLSA (RFC 6698, RFC 7671): `SSL_dane_*`, `SSL_add1_host`.
pub(crate) mod dane;
pub use dane::{
    SSL_CTX_dane_clear_flags, SSL_CTX_dane_enable, SSL_CTX_dane_mtype_set, SSL_CTX_dane_set_flags,
    SSL_add1_host, SSL_dane_clear_flags, SSL_dane_enable, SSL_dane_set_flags, SSL_dane_tlsa_add,
    SSL_get0_dane, SSL_get0_dane_authority, SSL_get0_dane_tlsa,
};
mod rpk;
pub(crate) use rpk::{RpkSettings, SessionRpk};
pub use rpk::{
    SSL_CTX_get0_client_cert_type, SSL_CTX_get0_server_cert_type, SSL_CTX_set1_client_cert_type,
    SSL_CTX_set1_server_cert_type, SSL_SESSION_get0_peer_rpk, SSL_add_expected_rpk,
    SSL_get_negotiated_client_cert_type, SSL_get_negotiated_server_cert_type,
    SSL_get0_client_cert_type, SSL_get0_peer_rpk, SSL_get0_server_cert_type,
    SSL_set1_client_cert_type, SSL_set1_server_cert_type,
};
mod quic_tls;
pub use quic_tls::{
    SSL_get_early_data_status, SSL_set_quic_tls_cbs, SSL_set_quic_tls_early_data_enabled,
    SSL_set_quic_tls_transport_params,
};

/// `tls-proto` verifier that always suspends: verification is done by the
/// C connection (`Ssl::verify_peer`).
struct Defer {
    /// Client certificate required.
    mandatory: bool,
    /// Trust generation of the context's `X509_STORE` when the
    /// configuration was built: a session verified under another one is
    /// not resumed (decisions.md §1.22).
    generation: u64,
}

impl ServerCertVerifier for Defer {
    fn verify_server_cert(
        &self,
        _: &[u8],
        _: &[&[u8]],
        _: &str,
        _: Option<&[u8]>,
    ) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }

    fn verify_server_raw_public_key(&self, _: &[u8], _: &str) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }

    fn trust_generation(&self) -> u64 {
        self.generation
    }
}

impl ClientCertVerifier for Defer {
    fn mandatory(&self) -> bool {
        self.mandatory
    }

    fn verify_client_cert(&self, _: &[u8], _: &[&[u8]]) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }

    fn verify_client_raw_public_key(&self, _: &[u8]) -> Result<Step<()>, Error> {
        Ok(Step::Deferred)
    }

    fn trust_generation(&self) -> u64 {
        self.generation
    }
}

/// `SSL_CTX_set_client_cert_cb` callback.
type ClientCertCb = unsafe extern "C" fn(*mut Ssl, *mut *mut X509, *mut *mut EvpPkey) -> c_int;

/// Certificate kept alive by one reference (address; 0: none).
struct HeldCert(usize);

impl HeldCert {
    /// Takes a reference to `x`.
    ///
    /// # Safety
    ///
    /// `x`: null or a live certificate.
    unsafe fn new(x: *mut X509) -> Self {
        if !x.is_null() {
            // SAFETY: (a)–(c) live certificate (contract); the reference is
            // released by `drop`.
            unsafe { crate::x509::X509_up_ref(x) };
        }
        Self(x as usize)
    }
}

impl Drop for HeldCert {
    fn drop(&mut self) {
        // SAFETY: (a)–(c) null or the reference taken by `new`.
        unsafe { X509_free(self.0 as *mut X509) };
    }
}

/// Application certificate callbacks of a client, called by `tls-proto` on
/// receipt of the server's `CertificateRequest`, in OpenSSL's order
/// (`tls_prepare_client_certificate`): `SSL_CTX_set_cert_cb` at every
/// request, then the certificate it has set or the one of the connection;
/// without any, `SSL_CTX_set_client_cert_cb`. The names received are
/// readable from both (`SSL_get_client_CA_list`).
struct CbClientCert {
    /// `SSL *` (address).
    ssl: usize,
    /// Certificate callback of the connection and its argument.
    cert_cb: (super::v1::CertCb, usize),
    /// Certificate of the connection when it was started.
    configured: Option<Arc<CertifiedKey>>,
    /// The same, for `SSL_get_certificate` during the certificate callback
    /// (libpq tests it to know whether a certificate will be sent).
    configured_x509: HeldCert,
    /// Client certificate callback.
    cb: Option<ClientCertCb>,
    /// `SSL_CTX_set1_sigalgs_list` restriction of the local signatures.
    sigalgs: Option<Vec<SignatureScheme>>,
    /// Certificate supplied by the client certificate callback: OpenSSL
    /// installs it in the connection, later requests (post-handshake
    /// authentication) reuse it without calling that callback again.
    chosen: std::sync::OnceLock<Arc<CertifiedKey>>,
}

impl CbClientCert {
    /// Certificate from the client certificate callback.
    fn ask(&self, cb: ClientCertCb) -> Option<Arc<CertifiedKey>> {
        let mut x: *mut X509 = core::ptr::null_mut();
        let mut k: *mut EvpPkey = core::ptr::null_mut();
        // SAFETY: application callback (`SSL_CTX_set_client_cert_cb`
        // contract); the two outputs are writable locals.
        let r = unsafe { cb(self.ssl as *mut Ssl, &raw mut x, &raw mut k) };
        let chosen = if r == 1 {
            // SAFETY: (a)–(c) `x` and `k` null or handed over by the callback,
            // live until freed below.
            unsafe { certified_parts(x, &[], k, self.sigalgs.as_deref()) }
        } else {
            None
        };
        // The callback's references are consumed, as OpenSSL does.
        // SAFETY: null or a reference handed over by the callback.
        unsafe { X509_free(x) };
        // SAFETY: (a)–(b) `k`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { crate::pkey::EVP_PKEY_free(k) };
        if let Some(c) = &chosen {
            let _ = self.chosen.set(Arc::clone(c));
        }
        chosen
    }
}

impl tls_proto::sign::ResolvesClientCert for CbClientCert {
    fn resolve(
        &self,
        authorities: &[&[u8]],
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.resolve_checked(authorities, schemes).ok().flatten()
    }

    fn resolve_checked(
        &self,
        authorities: &[&[u8]],
        _: &[SignatureScheme],
    ) -> Result<Option<Arc<CertifiedKey>>, Error> {
        let ssl = self.ssl as *mut Ssl;
        // SAFETY: (a)–(c) the connection is live while `tls-proto` processes
        // its messages (it owns the configuration holding this resolver);
        // shared borrow of its callback-visible state.
        if let Some(o) = unsafe { outer(ssl) } {
            set_peer_ca(&o.sh, authorities.iter().copied());
            if self.cert_cb.0.is_some() {
                let before = o.sh.cb_cert.replace(self.configured_x509.0 as *mut X509);
                let set = hooks_v1::run_cert_cb(ssl, &o.sh, self.cert_cb, self.sigalgs.as_deref());
                o.sh.cb_cert.set(before);
                if let Some(c) = set? {
                    return Ok(Some(c));
                }
            }
        }
        if let Some(c) = self.configured.as_ref().or_else(|| self.chosen.get()) {
            return Ok(Some(Arc::clone(c)));
        }
        Ok(self.cb.and_then(|cb| self.ask(cb)))
    }
}

/// Replaces the client-side list of received CA names with `names`.
fn set_peer_ca<'a>(sh: &Shared, names: impl Iterator<Item = &'a [u8]>) {
    let st = crate::stack::new_stack();
    for n in names {
        let p = crate::x509::X509Name::from_der_raw(n);
        if !p.is_null() {
            // SAFETY: (a)–(c) fresh stack and fresh name, owned by the stack
            // from now on.
            unsafe { crate::stack::OPENSSL_sk_push(st, p.cast()) };
        }
    }
    let old = core::mem::replace(&mut *sh.peer_ca.borrow_mut(), st);
    // SAFETY: (a)–(c) previous owned names stack, replaced.
    unsafe { super::ctx::free_name_stack(old) };
}

/// Application ALPN callback.
struct CbSelector {
    /// `SSL *` (address).
    ssl: usize,
    /// Callback.
    cb: unsafe extern "C" fn(
        *mut Ssl,
        *mut *const c_uchar,
        *mut c_uchar,
        *const c_uchar,
        c_uint,
        *mut c_void,
    ) -> c_int,
    /// Argument (address).
    arg: usize,
}

impl AlpnSelector for CbSelector {
    fn select(&self, offered: &[&[u8]]) -> AlpnChoice {
        let mut wire = Vec::new();
        for p in offered {
            let Ok(n) = u8::try_from(p.len()) else {
                return AlpnChoice::Refuse;
            };
            wire.push(n);
            wire.extend_from_slice(p);
        }
        let Ok(len) = c_uint::try_from(wire.len()) else {
            return AlpnChoice::Refuse;
        };
        let mut out: *const c_uchar = core::ptr::null();
        let mut outlen: c_uchar = 0;
        // SAFETY: callback supplied by the application with its argument
        // (`SSL_CTX_set_alpn_select_cb` contract); `wire` readable for `len`
        // bytes; `out` / `outlen` local and writable.
        let r = unsafe {
            (self.cb)(
                self.ssl as *mut Ssl,
                &raw mut out,
                &raw mut outlen,
                wire.as_ptr(),
                len,
                self.arg as *mut c_void,
            )
        };
        match r {
            0 => {
                // SAFETY: the callback points to `outlen` bytes of `wire` or of its
                // own memory (OpenSSL contract).
                match unsafe { ffi::bytes(out, usize::from(outlen)) } {
                    Some(p) if !p.is_empty() => AlpnChoice::Selected(p.to_vec()),
                    _ => AlpnChoice::Refuse,
                }
            }
            3 => AlpnChoice::NoAck,
            _ => AlpnChoice::Refuse,
        }
    }
}

/// Engine stop.
enum Stop {
    /// Cannot read for now.
    WantRead,
    /// Cannot write for now.
    WantWrite,
    /// End of transport.
    Eof,
    /// System error (`errno`, 0 if unknown).
    Syscall(i32),
    /// Fatal error (recorded).
    Fatal,
    /// Verification waiting for the client's OCSP callback (called outside the
    /// borrow, then the operation resumes).
    Status,
}

/// Goal of an engine advance.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Goal {
    /// End of the handshake.
    Handshake,
    /// Application data (or `close_notify`).
    Read,
    /// Peer's `close_notify`.
    Shutdown,
}

/// `SSL_CB_HANDSHAKE_START`.
const CB_HANDSHAKE_START: c_int = 0x10;
/// `SSL_CB_HANDSHAKE_DONE`.
const CB_HANDSHAKE_DONE: c_int = 0x20;

/// `SSL`.
pub struct Ssl {
    /// Operations state.
    inner: RefCell<Inner>,
    /// State visible to callbacks.
    sh: Shared,
}

/// State of an `SSL` readable and writable during a callback.
pub(crate) struct Shared {
    /// Current context (one reference; `SSL_set_SSL_CTX`).
    ctx: Cell<*mut SslCtx>,
    /// Original context (one reference; server name callback).
    orig_ctx: *mut SslCtx,
    /// Role (fixed at the latest at the handshake).
    role: Cell<Role>,
    /// Name received in SNI (server), as soon as it is processed.
    servername: RefCell<Option<CString>>,
    /// Application data.
    ex: RefCell<crate::ex_data::Attached>,
    /// QUIC: local transport parameters (settable during the
    /// `got_transport_params` callback).
    quic_params: RefCell<Option<Vec<u8>>>,
    /// OCSP response: received (client) or set by the callback (server).
    ocsp_resp: RefCell<Option<Vec<u8>>>,
    /// Served certificate, during the server's OCSP callback
    /// (`SSL_get_certificate`).
    cb_cert: Cell<*mut X509>,
    /// Client side: CA names received in the `CertificateRequest`
    /// (`SSL_get_client_CA_list`, readable from `client_cert_cb`; owned
    /// names), built on demand.
    peer_ca: RefCell<*mut Stack>,
    /// v1 target programs state (`hooks_v1.rs`).
    v1: hooks_v1::SharedV1,
}

impl Drop for Ssl {
    fn drop(&mut self) {
        let me: *mut Self = self;
        self.sh.ex.borrow_mut().release(me.cast());
        // SAFETY: (a)–(c) names stack owned by the connection (null
        // accepted), not used afterwards.
        unsafe { super::ctx::free_name_stack(*self.sh.peer_ca.get_mut()) };
        // SAFETY: references held by the connection.
        unsafe { super::ctx::SSL_CTX_free(self.sh.ctx.get()) };
        // SAFETY: (a)–(b) `self.sh.orig_ctx`: null or allocated by the matching
        // constructor and not yet freed (C contract); (c) ownership handed
        // over, not used afterwards.
        unsafe { super::ctx::SSL_CTX_free(self.sh.orig_ctx) };
    }
}

/// Operations state of an `SSL`.
pub(crate) struct Inner {
    /// Owning `SSL` (for callbacks and the shared state).
    owner: *const Ssl,
    /// Settings (copy of the context's).
    s: Settings,
    /// Name sent in SNI (client).
    host: Option<CString>,
    /// Identity expected in the certificate (`SSL_set1_dnsname`,
    /// `SSL_set1_ipaddr`, `SSL_set1_host`): text, and is it an IP address?
    verify_host: Option<(Vec<u8>, bool)>,
    /// Certificate DNS name that matched the expected host during the last
    /// peer verification (`SSL_get0_peername`).
    peername: Option<CString>,
    /// Session to resume (client) and verification result of the original
    /// session.
    session_in: Option<(tls_proto::ticket::StoredSession, c_long)>,
    /// Verification result restored if the resumption succeeds.
    resume_verify: c_long,
    /// Copy of the offered session: current session after a resumption without
    /// a new ticket (like OpenSSL).
    resume_offer: Option<tls_proto::ticket::StoredSession>,
    /// Secret log waiting for the callback (`SSL_CTX_set_keylog_callback`).
    key_log: Option<Arc<KeyLines>>,
    /// `tls-proto` connection, created on the first operation.
    conn: Option<Conn>,
    /// Read transport.
    rio: Io,
    /// Write transport.
    wio: Io,
    /// Bytes read from the transport not yet taken by the connection.
    inbuf: Vec<u8>,
    /// Bytes to write to the transport (records, already protected); the
    /// first `out_pos` were written. Swapped with the connection's own
    /// buffer when empty (`append_tls`), so neither side reallocates.
    out: Vec<u8>,
    /// Bytes of `out` already written (partial writes).
    out_pos: usize,
    /// Transport read buffer, allocated on the first read and reused (it
    /// only ever holds bytes as received: records, protected or not).
    rbuf: Vec<u8>,
    /// Application data read by `SSL_peek`.
    peeked: Vec<u8>,
    /// `SSL_ERROR_*` of the last call.
    last_error: c_int,
    /// `X509_V_*` of the last verification.
    verify_result: c_long,
    /// Verification error already recorded (no duplicate).
    verify_reported: bool,
    /// Peer certificates (one reference each), built on demand.
    peer_certs: RefCell<Vec<*mut X509>>,
    /// `SSL_get_peer_cert_chain` stack (borrowed elements).
    peer_stack: RefCell<*mut Stack>,
    /// Last session (one reference).
    session: *mut SslSession,
    /// Events for the info callback (`where`, `ret`).
    events: Vec<(c_int, c_int)>,
    /// Client sessions received (one reference each) for the new-session
    /// callback (`SSL_SESS_CACHE_CLIENT`), handed over by `fire_events`.
    new_sessions: Vec<*mut SslSession>,
    /// `close_notify` sent.
    sent_shutdown: bool,
    /// `SSL_set_shutdown` flags.
    forced_shutdown: c_int,
    /// Interrupted `SSL_write`: length already encrypted.
    write_retry: Option<usize>,
    /// End of handshake reported to the info callback.
    handshake_done: bool,
    /// Pile QUIC externe (`SSL_set_quic_tls_cbs`).
    quic: Option<Box<quic_tls::QuicState>>,
    /// Early data (`SSL_write_early_data`, `SSL_read_early_data`).
    early: early::Early,
    /// PSK identity returned by `SSL_get_psk_identity` (stable C string).
    psk_identity: RefCell<Option<CString>>,
    /// DTLS (`DTLS_method`...): its own state; `conn` stays empty.
    dtls: Option<Box<dtls::Dtls>>,
    /// Server verification waiting for the OCSP callback.
    status_wait: Option<tls_proto::step::Completion>,
    /// v1 target programs state (`hooks_v1.rs`).
    v1: hooks_v1::ConnV1,
    /// Raw public keys (RFC 7250): the peer key as an `EVP_PKEY`.
    rpk: rpk::ConnRpk,
    /// Peer SCTs (`SSL_get0_peer_scts`).
    ct: ct::ConnCt,
    /// DANE TLSA records and match (`SSL_DANE`).
    dane: dane::ConnDane,
    /// Kernel TLS (`SSL_OP_ENABLE_KTLS`).
    ktls: ktls::ConnKtls,
}

impl Drop for Inner {
    fn drop(&mut self) {
        for s in core::mem::take(&mut self.new_sessions) {
            // SAFETY: reference held for the new-session callback, not handed.
            unsafe { super::session::SSL_SESSION_free(s) };
        }
        // `ssl_clear_bad_session`: established connection freed without sending
        // `close_notify` (possible truncation): its session is no longer offered
        // for resumption.
        let established = self.conn.as_ref().is_some_and(|c| !c.r().is_handshaking());
        let shut = self.sent_shutdown || self.forced_shutdown & 1 != 0;
        // SAFETY: reference held by the connection (null accepted).
        let sess = unsafe { super::session::session(self.session) };
        if established
            && !shut
            && let Some(r) = sess
        {
            r.not_resumable
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.release_io();
        self.clear_peer_certs();
        // SAFETY: reference held by the connection.
        unsafe { super::session::SSL_SESSION_free(self.session) };
    }
}

/// `SSL *` → `&Ssl` (never an exclusive reference: see the module docs).
///
/// # Safety
///
/// `p`: null or a valid connection.
unsafe fn outer<'a>(p: *const Ssl) -> Option<&'a Ssl> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// Operations state, borrowed exclusively (`None` during a callback that
/// calls back into the API).
///
/// # Safety
///
/// `p`: null or a valid connection.
unsafe fn ssl_mut<'a>(p: *const Ssl) -> Option<RefMut<'a, Inner>> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { outer(p) }.and_then(|o| o.inner.try_borrow_mut().ok())
}

/// Operations state, read-only (`None` during a callback).
///
/// # Safety
///
/// `p`: null or a valid connection.
unsafe fn ssl_ref<'a>(p: *const Ssl) -> Option<Ref<'a, Inner>> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { outer(p) }.and_then(|o| o.inner.try_borrow().ok())
}

/// Creates the `tls-proto` connection if needed, and reports the start of
/// the handshake to the info callback before any processing (like OpenSSL).
/// `false` after a recorded error.
///
/// # Safety
///
/// `p`: null or a valid connection.
unsafe fn ensure_started(p: *const Ssl) -> bool {
    // Role not set: the operation itself will report the error.
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    if unsafe { outer(p) }.is_none_or(|o| o.sh.role.get() == Role::Any) {
        return true;
    }
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let ok = unsafe { ssl_mut(p) }.is_some_and(|mut x| x.conn.is_some() || x.start());
    // SAFETY: same (state released).
    unsafe { fire_events(p) };
    ok
}

/// Secret log lines of a connection, waiting for the application callback
/// (handed over outside any state borrow).
#[derive(Default)]
pub(crate) struct KeyLines(std::sync::Mutex<Vec<SecretBytes>>);

impl tls_proto::keylog::KeyLog for KeyLines {
    fn log(&self, label: &'static str, client_random: &[u8; 32], secret: &[u8]) {
        let line = tls_proto::keylog::format_line(label, client_random, secret);
        // C string: line followed by a NUL.
        let mut c = SecretBytes::zeroed(line.len() + 1);
        if let Some(d) = c.expose_secret_mut().get_mut(..line.len()) {
            d.copy_from_slice(line.expose_secret());
        }
        if let Ok(mut v) = self.0.lock() {
            v.push(c);
        }
    }
}

impl KeyLines {
    /// Accumulated lines.
    fn take(&self) -> Vec<SecretBytes> {
        self.0
            .lock()
            .map(|mut v| core::mem::take(&mut *v))
            .unwrap_or_default()
    }
}

/// Calls the secret log callback, then the current context's info callback
/// for the events of the last operation (state released).
///
/// # Safety
///
/// `p`: null or a valid connection.
unsafe fn fire_events(p: *const Ssl) {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let (events, lines, sessions) = match unsafe { ssl_mut(p) } {
        Some(mut x) => (
            core::mem::take(&mut x.events),
            x.key_log.as_ref().map(|k| k.take()).unwrap_or_default(),
            core::mem::take(&mut x.new_sessions),
        ),
        None => return,
    };
    if events.is_empty() && lines.is_empty() && sessions.is_empty() {
        return;
    }
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    let Some(o) = (unsafe { outer(p) }) else {
        return;
    };
    // SAFETY: context held by the connection.
    let kcb = unsafe { ctx_ref(o.sh.ctx.get()) }.and_then(|c| c.keylog_cb);
    if let Some(cb) = kcb {
        for l in &lines {
            // SAFETY: application callback; NUL-terminated string, valid during
            // the call (wiped afterwards).
            unsafe { cb(p, l.expose_secret().as_ptr().cast()) };
        }
    }
    // SAFETY: context held by the connection.
    let cb = unsafe { ctx_ref(o.sh.ctx.get()) }.and_then(|c| c.info_cb);
    if let Some(cb) = cb {
        for (w, r) in events {
            // SAFETY: application callback, with the connection.
            unsafe { cb(p, w, r) };
        }
    }
    // Client new-session callback, one call per received session (as
    // OpenSSL for each NewSessionTicket): the callback keeps the reference
    // if it returns 1 (curl's session cache).
    // SAFETY: context held by the connection.
    let ncb = unsafe { ctx_ref(o.sh.ctx.get()) }.and_then(|c| c.v1.new_cb);
    for s in sessions {
        let kept = match ncb {
            // SAFETY: application callback with the connection and a session
            // reference it owns (`SSL_CTX_sess_set_new_cb` contract).
            Some(cb) => (unsafe { cb(p.cast_mut(), s) }) != 0,
            None => false,
        };
        if !kept {
            // SAFETY: reference not kept by the callback.
            unsafe { super::session::SSL_SESSION_free(s) };
        }
    }
}

/// DER of an `X509`.
///
/// # Safety
///
/// `x`: valid certificate.
unsafe fn x509_der(x: *mut X509) -> Option<Vec<u8>> {
    // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { x.as_ref() }.and_then(X509::encode)
}

/// `X509` (one reference) from a DER.
fn x509_from_der(der: &[u8]) -> *mut X509 {
    pki_x509::X509::from_der(der.to_vec())
        .map_or(core::ptr::null_mut(), |x| crate::x509::from_pki(&x))
}

/// Certificate and key of `s`, if both are set; built once and then taken
/// from the settings' cache while they are unchanged (`cert_cache.rs`).
fn certified_from(s: &Settings) -> Option<Arc<CertifiedKey>> {
    if s.cert.is_null() || s.key.is_null() {
        return None;
    }
    let mut chain = Vec::with_capacity(1 + s.chain.len());
    for &x in core::iter::once(&s.cert).chain(&s.chain) {
        // SAFETY: (a)–(c) certificates held by the settings (null or live),
        // read only.
        chain.push(unsafe { x509_der(x) }?);
    }
    // SAFETY: (a) `s.key` non-null (checked above), a live key held by the
    // settings, aligned by its `Box`; (b) valid for the whole object; (c)
    // shared borrow, the key is not modified during the call (C API rule).
    let key = unsafe { s.key.as_ref() }?;
    let inputs = super::cert_cache::Inputs {
        chain: &chain,
        key,
        key_addr: s.key as usize,
        sigalgs: s.sigalgs.as_deref(),
        sct: s.ct.serverinfo(),
    };
    if let Some(c) = s.certified_cache.get(&inputs) {
        return Some(c);
    }
    // SAFETY: (a)–(c) live key held by the settings, read only.
    let signer = unsafe { signer_for(s.key, s.sigalgs.as_deref()) }?;
    let certified = Arc::new(CertifiedKey::new(chain.clone(), signer).ok()?);
    // Serverinfo SCT list (Certificate Transparency), part of the cache key.
    let certified = s.ct.attach(certified);
    s.certified_cache.put(&inputs, &certified);
    Some(certified)
}

/// Certificate (with its chain) and key ready for `tls-proto`, the key
/// restricted to `sigalgs` if given.
///
/// # Safety
///
/// `cert`, the elements of `chain` and `key`: null or live objects of this
/// library, not freed during the call.
unsafe fn certified_parts(
    cert: *mut X509,
    chain_x: &[*mut X509],
    key: *mut EvpPkey,
    sigalgs: Option<&[SignatureScheme]>,
) -> Option<Arc<CertifiedKey>> {
    if cert.is_null() || key.is_null() {
        return None;
    }
    let mut chain = Vec::new();
    for &x in core::iter::once(&cert).chain(chain_x) {
        // SAFETY: (a)–(c) live certificates (this function's contract).
        chain.push(unsafe { x509_der(x) }?);
    }
    // SAFETY: (a)–(c) live key (this function's contract), read only.
    let signer = unsafe { signer_for(key, sigalgs) }?;
    CertifiedKey::new(chain, signer).ok().map(Arc::new)
}

/// Signing key for the private key `key`, restricted to `sigalgs` if set;
/// `None` without a usable private part or common scheme.
///
/// # Safety
///
/// `key`: null or a live key, not written during the call.
unsafe fn signer_for(
    key: *mut EvpPkey,
    sigalgs: Option<&[SignatureScheme]>,
) -> Option<Arc<dyn SigningKey>> {
    // SAFETY: (a)–(c) null or live key (this function's contract), read
    // only.
    let key = unsafe { key.as_ref() }?.store_private()?;
    let signer = LocalSigningKey::new(key).ok()?;
    Some(match sigalgs {
        // `SSL_CTX_set1_sigalgs_list`: the local signatures (server
        // `CertificateVerify`, client authentication) use only the listed
        // schemes; none in common with the key: no usable certificate.
        Some(list) => {
            let schemes: Vec<SignatureScheme> = signer
                .schemes()
                .iter()
                .copied()
                .filter(|x| list.contains(x))
                .collect();
            if schemes.is_empty() {
                return None;
            }
            Arc::new(RestrictedKey {
                inner: signer,
                schemes,
            })
        }
        None => Arc::new(signer),
    })
}

/// Signing key limited to the schemes of `SSL_CTX_set1_sigalgs_list`.
struct RestrictedKey {
    /// Key (its own schemes are a superset of `schemes`).
    inner: LocalSigningKey,
    /// Allowed schemes, in the key's order of preference.
    schemes: Vec<SignatureScheme>,
}

impl SigningKey for RestrictedKey {
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }

    fn sign(&self, scheme: SignatureScheme, message: &[u8]) -> Result<Step<Vec<u8>>, Error> {
        if !self.schemes.contains(&scheme) {
            return Err(Error::internal(
                "signature scheme outside the configured list",
            ));
        }
        self.inner.sign(scheme, message)
    }

    fn public_key(&self) -> Option<formats_store::key::PublicKey> {
        self.inner.public_key()
    }
}

/// `X509_STORE_CTX` application data index where libssl stores the verified
/// `SSL *` (`SSL_get_ex_data_X509_STORE_CTX_idx`).
fn store_ctx_idx() -> c_int {
    static IDX: std::sync::OnceLock<c_int> = std::sync::OnceLock::new();
    *IDX.get_or_init(|| {
        crate::ex_data::CRYPTO_get_ex_new_index(
            crate::ex_data::CLASS_X509_STORE_CTX,
            0,
            core::ptr::null_mut(),
            None,
            None,
            None,
        )
    })
}

/// `SSL_get_ex_data_X509_STORE_CTX_idx`.
#[unsafe(export_name = "opentls_libssl_SSL_get_ex_data_X509_STORE_CTX_idx")]
pub extern "C" fn SSL_get_ex_data_X509_STORE_CTX_idx() -> c_int {
    crate::ffi::guard(0, store_ctx_idx)
}

/// Server certificate selection, with the original context's server name
/// callback (`SSL_CTX_set_tlsext_servername_callback`): the received name is
/// published (`SSL_get_servername`), the callback may switch context
/// (`SSL_set_SSL_CTX`, virtual hosting) or refuse (alert set by the
/// callback, `unrecognized_name` by default).
struct SniResolver {
    /// `SSL *` (address).
    ssl: usize,
    /// Originating context (address).
    orig_ctx: usize,
    /// Connection certificate at creation (none: external PSKs only).
    orig: Option<Arc<CertifiedKey>>,
    /// Certificate callback of the connection (`SSL_CTX_set_cert_cb`).
    cert_cb: (super::v1::CertCb, usize),
    /// Signature schemes the certificate key is restricted to.
    sigalgs: Option<Vec<SignatureScheme>>,
}

impl ResolvesServerCert for SniResolver {
    fn resolve(
        &self,
        server_name: Option<&str>,
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.resolve_checked(server_name, schemes).ok()
    }

    fn resolve_checked(
        &self,
        server_name: Option<&str>,
        schemes: &[SignatureScheme],
    ) -> Result<Arc<CertifiedKey>, Error> {
        let ssl = self.ssl as *mut Ssl;
        // SAFETY: the `SSL` lives during its handshake (it owns the
        // connection that calls this resolver); shared access only.
        let Some(o) = (unsafe { outer(ssl) }) else {
            return Err(Error::internal("missing connection"));
        };
        *o.sh.servername.borrow_mut() = server_name.and_then(|n| CString::new(n).ok());
        // SAFETY: original context held by the connection.
        let cb = unsafe { ctx_ref(self.orig_ctx as *const SslCtx) }.map(|c| c.servername_cb);
        if let Some((Some(cb), arg)) = cb {
            let mut al: c_int = 112; // SSL_AD_UNRECOGNIZED_NAME
            // SAFETY: application callback with its argument; `al` local and
            // writable.
            let r = unsafe { cb(ssl, &raw mut al, arg as *mut c_void) };
            if r == 2 {
                // SSL_TLSEXT_ERR_ALERT_FATAL
                let d = u8::try_from(al).unwrap_or(112);
                return Err(Error::protocol(
                    tls_proto::alert::AlertDescription::from_u8(d),
                    "server name callback: refusal",
                ));
            }
        }
        let current = o.sh.ctx.get();
        let switched = current as usize != self.orig_ctx;
        // Certificate callback: the one of the context switched to, if any
        // (OpenSSL copies it with the certificates in `SSL_set_SSL_CTX`).
        let cert_cb = if switched {
            // SAFETY: current context held by the connection.
            unsafe { ctx_ref(current) }.map_or((None, 0), |c| c.s.v1.cert_cb)
        } else {
            self.cert_cb
        };
        let from_cb = hooks_v1::run_cert_cb(ssl, &o.sh, cert_cb, self.sigalgs.as_deref())?;
        let certified = if let Some(c) = from_cb {
            Some(c)
        } else if !switched {
            self.orig.clone()
        } else {
            // SAFETY: current context held by the connection.
            unsafe { ctx_ref(current) }.and_then(|c| certified_from(&c.s))
        };
        certified
            .filter(|c| c.choose_scheme(schemes).is_some())
            .ok_or(Error::protocol(
                tls_proto::alert::AlertDescription::HandshakeFailure,
                "no certificate for this client",
            ))
    }
}

impl Inner {
    /// Shared state.
    fn sh(&self) -> &Shared {
        // SAFETY: `owner` is the `SSL` containing this state (set at
        // creation, stable address); `Shared` is only accessed through `&`.
        unsafe { &(*self.owner).sh }
    }

    /// Releases the transports.
    fn release_io(&mut self) {
        let (r, w) = (self.rio, self.wio);
        if let Io::Bio(b) = r {
            // SAFETY: reference held by the connection.
            unsafe { crate::bio::BIO_free_all(b) };
        }
        if let Io::Bio(b) = w
            && r != w
        {
            // SAFETY: same (distinct reference).
            unsafe { crate::bio::BIO_free_all(b) };
        }
        self.rio = Io::None;
        self.wio = Io::None;
    }

    /// Releases the cached peer certificates.
    fn clear_peer_certs(&self) {
        for &x in self.peer_certs.borrow().iter() {
            // SAFETY: references held by the connection.
            unsafe { X509_free(x) };
        }
        self.peer_certs.borrow_mut().clear();
        let st = core::mem::replace(&mut *self.peer_stack.borrow_mut(), core::ptr::null_mut());
        // SAFETY: owned stack (elements borrowed, not freed).
        unsafe { crate::stack::OPENSSL_sk_free(st) };
    }

    /// Peer certificates (DER → `X509`, cached).
    fn peer_x509(&self) -> core::cell::Ref<'_, Vec<*mut X509>> {
        let ders: Vec<Vec<u8>> = match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => on_conn!(c, |x| x.peer_certificates().to_vec()),
            (None, Some(d)) => d.peer_certificates().to_vec(),
            (None, None) => Vec::new(),
        };
        if self.peer_certs.borrow().len() != ders.len() {
            self.clear_peer_certs();
            let v: Vec<*mut X509> = ders
                .iter()
                .map(|d| x509_from_der(d))
                .filter(|p| !p.is_null())
                .collect();
            *self.peer_certs.borrow_mut() = v;
        }
        self.peer_certs.borrow()
    }

    /// Creates the `tls-proto` connection (role set); `false` after a recorded
    /// error.
    fn start(&mut self) -> bool {
        if self.dtls.is_some() {
            return self.dtls_start();
        }
        if self.conn.is_some() {
            return true;
        }
        let mut versions = self.s.versions();
        // Only post-quantum groups configured, hybrid or pure ML-KEM
        // (`--curves X25519MLKEM768`, `-groups MLKEM768`): TLS 1.2
        // has no usable key exchange, so it is dropped when TLS 1.3 remains,
        // as OpenSSL ends up negotiating TLS 1.3 (instead of refusing).
        if versions.contains(&ProtocolVersion::Tls13)
            && !self.s.groups.is_empty()
            && self.s.groups.iter().all(|g| g.is_hybrid())
        {
            versions.retain(|v| *v != ProtocolVersion::Tls12);
        }
        if versions.is_empty() {
            raise_ssl(
                reason::NO_PROTOCOLS_AVAILABLE,
                c"ssl_choose_client_version",
                None,
            );
            return false;
        }
        let suites = self.suites_for(&versions);
        let role = self.sh().role.get();
        let certified = self.certified();
        // Server without a certificate: only with external PSKs or a
        // callback that can set one (certificate, `ClientHello`).
        if role == Role::Server
            && certified.is_none()
            && !self.s.psk.server_side()
            && !self.cert_from_callback()
        {
            raise_ssl(reason::NO_CERTIFICATE_ASSIGNED, c"tls_choose_sigalg", None);
            return false;
        }
        let psk = if role == Role::Client {
            match self.client_psk() {
                Ok(p) => p,
                Err(()) => return false,
            }
        } else {
            None
        };
        self.events.push((CB_HANDSHAKE_START, 1));
        let r = match role {
            Role::Client => self.start_client(&versions, &suites, certified, psk),
            Role::Server => self.start_server(&versions, &suites, certified),
            Role::Any => {
                raise_ssl(reason::CONNECTION_TYPE_NOT_SET, c"SSL_do_handshake", None);
                return false;
            }
        };
        match r {
            Ok(c) => {
                self.conn = Some(c);
                true
            }
            Err(Error::InvalidConfig(why)) => {
                raise_ssl(reason::NO_CIPHERS_AVAILABLE, c"SSL_do_handshake", Some(why));
                false
            }
            Err(e) => {
                raise_tls(&e, c"SSL_do_handshake");
                false
            }
        }
    }

    /// Suites of versions `versions`.
    fn suites_for(&self, versions: &[ProtocolVersion]) -> Vec<CipherSuite> {
        let mut suites: Vec<CipherSuite> = Vec::new();
        if versions.contains(&ProtocolVersion::Tls13) {
            suites.extend(&self.s.suites13);
        }
        if versions.contains(&ProtocolVersion::Tls12) {
            suites.extend(&self.s.suites12);
        }
        suites
    }

    /// Local certificate and key, if both are set; otherwise the key alone
    /// when raw public keys are enabled for this role (RFC 7250).
    fn certified(&self) -> Option<Arc<CertifiedKey>> {
        certified_from(&self.s).or_else(|| self.raw_key_identity())
    }

    /// The connection's secret log if the context has a callback
    /// (`SSL_CTX_set_keylog_callback`).
    fn key_log_sink(&mut self) -> Option<Arc<KeyLines>> {
        // SAFETY: context held by the connection.
        unsafe { ctx_ref(self.sh().ctx.get()) }.and_then(|c| c.keylog_cb)?;
        let k = Arc::new(KeyLines::default());
        self.key_log = Some(Arc::clone(&k));
        Some(k)
    }

    /// Connexion client.
    fn start_client(
        &mut self,
        versions: &[ProtocolVersion],
        suites: &[CipherSuite],
        certified: Option<Arc<CertifiedKey>>,
        psk: Option<tls_proto::psk::ExternalPsk>,
    ) -> Result<Conn, Error> {
        let cfg = Arc::new(self.client_config(versions, suites, certified, psk)?);
        let host = self
            .host
            .as_ref()
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned);
        let host = host.as_deref();
        let session = self.session_to_resume();
        if self.quic.is_some() {
            let params = self
                .quic_params()
                .ok_or(Error::InvalidConfig("QUIC: transport parameters missing"))?;
            let h = host.ok_or(Error::InvalidConfig("QUIC: server name missing"))?;
            let c = ClientConnection::new_quic(cfg, h, params, session)?;
            return Ok(Conn::Client(Box::new(c)));
        }
        let c = match host {
            // A name unusable in SNI (e.g. with `_`): no SNI, as OpenSSL
            // does not check it either.
            Some(h) if ClientConnection::is_valid_server_name(h) => {
                ClientConnection::with_session(cfg, h, session)?
            }
            Some(_) => ClientConnection::without_server_name(cfg, session)?,
            None => ClientConnection::without_server_name(cfg, session)?,
        };
        Ok(Conn::Client(Box::new(c)))
    }

    /// Session set for resumption (client), bound to the target server.
    fn session_to_resume(&mut self) -> Option<tls_proto::ticket::StoredSession> {
        let host = self
            .host
            .as_ref()
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned);
        self.session_in.take().map(|(mut s, v)| {
            // Session decoded without a name (OpenSSL file): bound to the server
            // targeted by this connection.
            s.adopt_server_name(host.as_deref().unwrap_or(""));
            self.resume_verify = v;
            self.resume_offer = Some(s.duplicate());
            s
        })
    }

    /// DER names of the context's client CA list
    /// (`SSL_CTX_set_client_CA_list`), sent in the `CertificateRequest`.
    fn client_ca_names(&self) -> Vec<Vec<u8>> {
        // SAFETY: (a)–(c) context held by the connection, null or live,
        // shared borrow for the call.
        let ctx = unsafe { ctx_ref(self.sh().ctx.get()) };
        let Some(c) = ctx else {
            return Vec::new();
        };
        // `SSL_set_client_CA_list` first.
        let own = self.sh().v1.client_ca();
        let list = if own.is_null() { c.client_ca } else { own };
        // SAFETY: (a)–(c) the list is null or a live stack owned by the
        // connection or the context, which outlive this call; shared borrow.
        let Some(list) = (unsafe { crate::stack::stack(list) }) else {
            return Vec::new();
        };
        list.items()
            .iter()
            .filter_map(|&p| {
                // SAFETY: (a)–(c) the list holds `X509_NAME *` owned by the
                // context (set by `SSL_CTX_set_client_CA_list`), live while it
                // lives; shared borrow.
                unsafe { p.cast::<crate::x509::X509Name>().as_ref() }.map(|n| n.der().to_vec())
            })
            .collect()
    }

    /// Trust generation of the context's `X509_STORE` (see [`Defer`]).
    fn trust_generation(&self) -> u64 {
        // SAFETY: (a)–(c) context held by the connection, null or live,
        // shared borrow for the call.
        let ctx = unsafe { ctx_ref(self.sh().ctx.get()) };
        ctx.map_or(0, |c| {
            // SAFETY: (a)–(c) the context's store is null or valid while the
            // context lives; only its atomic generation is read.
            unsafe { crate::x509_vfy::store_generation(c.store) }
        })
    }

    /// Client configuration from the connection settings.
    fn client_config(
        &mut self,
        versions: &[ProtocolVersion],
        suites: &[CipherSuite],
        certified: Option<Arc<CertifiedKey>>,
        psk: Option<tls_proto::psk::ExternalPsk>,
    ) -> Result<ClientConfig, Error> {
        let protos: Vec<&[u8]> = self.s.alpn.iter().map(Vec::as_slice).collect();
        let generation = self.trust_generation();
        let mut cfg = ClientConfig::new(Arc::new(Defer {
            mandatory: false,
            generation,
        }))
        .with_protocol_versions(versions)?
        .with_cipher_suites(suites)?
        .with_groups(&self.s.groups, &self.s.shares)?
        .with_alpn(&protos)?
        // No OpenSSL setting: sequential, as OpenSSL (decisions.md §1.37).
        .with_parallelism(tls_proto::kx::Parallelism::Sequential);
        let cert_cb = self.s.v1.cert_cb;
        if cert_cb.0.is_some() || (certified.is_none() && self.s.client_cert_cb.is_some()) {
            cfg = cfg.with_client_cert_resolver(Arc::new(CbClientCert {
                ssl: self.owner as usize,
                cert_cb,
                configured: certified,
                // SAFETY: (a)–(c) null or the certificate referenced by the
                // settings of the connection.
                configured_x509: unsafe { HeldCert::new(self.s.cert) },
                cb: self.s.client_cert_cb,
                sigalgs: self.s.sigalgs.clone(),
                chosen: std::sync::OnceLock::new(),
            }));
        } else if let Some(c) = certified {
            cfg = cfg.with_client_auth(c);
        }
        if let Some(p) = psk {
            cfg = cfg.with_external_psk(p);
        }
        if let Some(list) = self.ech_config_list() {
            cfg = cfg.with_ech(&list)?;
        } else if self.s.options & ech::OP_ECH_GREASE != 0 {
            cfg = cfg.with_ech_grease();
        }
        if let Some(k) = self.key_log_sink() {
            cfg = cfg.with_key_log(k);
        }
        if self.s.status_type == ocsp::STATUSTYPE_OCSP {
            cfg = cfg.with_ocsp_stapling();
        }
        if self.s.ct.enabled() {
            cfg = cfg.with_sct_request();
        }
        if let Some(sigalgs) = &self.s.sigalgs {
            cfg = cfg.with_signature_schemes(sigalgs)?;
        }
        if self.quic_early() || self.early.writing() {
            cfg = cfg.with_early_data();
        }
        if let Some(o) = self.msg_observer(versions) {
            cfg = cfg.with_message_observer(o);
        }
        if self.s.post_handshake_auth {
            cfg = cfg.with_post_handshake_auth();
        }
        if let Some(t) = self.s.rpk.server_types() {
            cfg = cfg.with_server_certificate_types(&t)?;
        }
        if let Some(t) = self.s.rpk.client_types() {
            cfg = cfg.with_client_certificate_types(&t)?;
        }
        if let Some(l) = super::mfl::requested(self.s.max_fragment_len) {
            cfg = cfg.with_max_fragment_length(l);
        }
        Ok(cfg)
    }

    /// `max_fragment_length` negotiated by the connection (TLS or DTLS).
    pub(super) fn negotiated_mfl(&self) -> Option<tls_proto::config::MaxFragmentLength> {
        match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => on_conn!(c, |x| x.max_fragment_length()),
            (None, Some(d)) => d.max_fragment_length(),
            (None, None) => None,
        }
    }

    /// Server connection.
    fn start_server(
        &mut self,
        versions: &[ProtocolVersion],
        suites: &[CipherSuite],
        certified: Option<Arc<CertifiedKey>>,
    ) -> Result<Conn, Error> {
        let cfg = self.server_config(versions, suites, certified)?;
        if let Some(r) = quic_tls::responder(self) {
            let c = ServerConnection::new_quic_responder(Arc::new(cfg), r)?;
            return Ok(Conn::Server(Box::new(c)));
        }
        Ok(Conn::Server(Box::new(ServerConnection::new(Arc::new(cfg)))))
    }

    /// Server configuration from the connection settings.
    fn server_config(
        &mut self,
        versions: &[ProtocolVersion],
        suites: &[CipherSuite],
        certified: Option<Arc<CertifiedKey>>,
    ) -> Result<ServerConfig, Error> {
        let resolver = SniResolver {
            ssl: self.owner as usize,
            orig_ctx: self.sh().orig_ctx as usize,
            orig: certified,
            cert_cb: self.s.v1.cert_cb,
            sigalgs: self.s.sigalgs.clone(),
        };
        let mut cfg = ServerConfig::new(Arc::new(resolver))
            .with_protocol_versions(versions)?
            .with_cipher_suites(suites)?
            .with_groups(&self.s.groups)?
            // No OpenSSL setting: sequential, as OpenSSL (decisions.md §1.37).
            .with_parallelism(tls_proto::kx::Parallelism::Sequential);
        // Like OpenSSL: client order, unless SSL_OP_CIPHER_SERVER_PREFERENCE.
        if self.s.options & super::ctx::OP_CIPHER_SERVER_PREFERENCE == 0 {
            cfg = cfg.with_client_suite_order();
        }
        // Tickets, session cache, `ClientHello` and message callbacks.
        cfg = self.server_v1(cfg, versions)?;
        if self.s.verify_mode & VERIFY_PEER != 0 {
            cfg = cfg.with_client_auth(Arc::new(Defer {
                mandatory: self.s.verify_mode & VERIFY_FAIL_IF_NO_PEER_CERT != 0,
                generation: self.trust_generation(),
            }));
            let names = self.client_ca_names();
            let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
            cfg = cfg.with_client_ca_names(&refs)?;
            if self.s.verify_mode & pha::VERIFY_POST_HANDSHAKE != 0 {
                // TLS 1.3: certificate requested only by
                // SSL_verify_client_post_handshake.
                cfg = cfg.with_post_handshake_client_auth_only();
            }
        }
        // Schemes of a CertificateRequest (also after the handshake): the
        // client list, failing that the general one (OpenSSL's
        // `tls12_get_psigalgs`).
        if let Some(list) = self.s.client_sigalgs.as_ref().or(self.s.sigalgs.as_ref()) {
            cfg = cfg.with_client_signature_schemes(list)?;
        }
        if let (Some(cb), arg) = self.s.alpn_cb {
            cfg = cfg.with_alpn_selector(Arc::new(CbSelector {
                ssl: self.owner as usize,
                cb,
                arg,
            }));
        } else if !self.s.alpn.is_empty() {
            let protos: Vec<&[u8]> = self.s.alpn.iter().map(Vec::as_slice).collect();
            cfg = cfg.with_alpn(&protos)?;
        }
        if let Some(store) = self.psk_store() {
            cfg = cfg.with_external_psks(store);
        }
        let ech_keys = self.ech_keys();
        if !ech_keys.is_empty() {
            cfg = cfg.with_shared_ech_keys(ech_keys);
        }
        // SAFETY: context held by the connection.
        if unsafe { ctx_ref(self.sh().ctx.get()) }.is_some_and(|c| c.status_cb.0.is_some()) {
            cfg = cfg.with_ocsp_responder(Arc::new(ocsp::CbResponder {
                ssl: self.owner as usize,
                orig_ctx: self.sh().orig_ctx as usize,
                cert: self.s.cert as usize,
            }));
        }
        if let Some(k) = self.key_log_sink() {
            cfg = cfg.with_key_log(k);
        }
        // SAFETY: context held by the connection.
        let ar = unsafe { ctx_ref(self.sh().ctx.get()) }.map(|c| Arc::clone(&c.anti_replay));
        if self.quic_early() {
            if let Some(ar) = ar {
                // RFC 9001 §4.6.1: 0xffffffff in QUIC.
                cfg = cfg.with_early_data(u32::MAX, ar)?;
            }
        } else if self.quic.is_none() {
            cfg = self
                .early
                .server_config(cfg, &self.s, ar, self.owner as usize)?;
        }
        if let Some(t) = self.s.rpk.server_types() {
            cfg = cfg.with_server_certificate_types(&t)?;
        }
        if let Some(t) = self.s.rpk.client_types() {
            cfg = cfg.with_client_certificate_types(&t)?;
        }
        Ok(cfg)
    }

    /// Flushes the bytes to send to the transport, then `BIO_flush`.
    fn flush(&mut self) -> Result<(), Stop> {
        self.send(true)
    }

    /// Sends the bytes waiting for the transport; `bio_flush`: then
    /// `BIO_flush` the write BIO (handshake flights and alerts, as
    /// OpenSSL; application data records are not flushed).
    fn send(&mut self, bio_flush: bool) -> Result<(), Stop> {
        if let Some(c) = &mut self.conn {
            let out = &mut self.out;
            on_conn!(c, |x| x.append_tls(out));
        }
        let wrote = self.out_pos < self.out.len();
        loop {
            let pending = self.out.get(self.out_pos..).unwrap_or_default();
            if pending.is_empty() {
                break;
            }
            match self.wio.write(pending) {
                IoOutcome::Done(0) => return Err(Stop::Syscall(0)),
                IoOutcome::Failed(e) => return Err(Stop::Syscall(e)),
                IoOutcome::Done(n) => self.out_pos += n.min(pending.len()),
                IoOutcome::WouldBlock => return Err(Stop::WantWrite),
            }
        }
        // All written: empty again (capacity kept, handed to the connection
        // by the next `append_tls`).
        self.out.clear();
        self.out_pos = 0;
        // Kernel TLS: alerts and handshake messages after the data before
        // them.
        self.ktls_flush_control(c"ssl3_write_bytes")?;
        if bio_flush
            && wrote
            && let Io::Bio(b) = self.wio
        {
            // `BIO_flush` after the records are written, as OpenSSL's
            // `statem_flush`: application BIOs (Apache `mod_ssl`) buffer
            // until then. A flush asking for a retry is a `WANT_WRITE`.
            // SAFETY: BIO held by the connection.
            let r = unsafe { crate::bio::BIO_ctrl(b, 11, 0, core::ptr::null_mut()) };
            // SAFETY: BIO held by the connection.
            if r <= 0 && unsafe { crate::bio::BIO_test_flags(b, 8) } != 0 {
                return Err(Stop::WantWrite);
            }
        }
        Ok(())
    }

    /// Longest transport read allowed now. During the handshake, never past
    /// the current record, as OpenSSL without read-ahead: application data
    /// that follows the peer's `Finished` stays in the socket, where an
    /// event loop waiting for it (Valkey) sees it. Afterwards, whole chunks:
    /// the data read is given by the same `SSL_read` or counted by
    /// `SSL_pending`.
    fn read_limit(&self) -> usize {
        match &self.conn {
            Some(c) if !self.s.v1.read_ahead && c.r().is_handshaking() => {
                match on_conn!(c, |x| x.ktls_record_boundary_gap()) {
                    0 => tls_proto::record::HEADER_LEN,
                    gap => gap.min(READ_CHUNK),
                }
            }
            _ => READ_CHUNK,
        }
    }

    /// Reads the transport.
    fn fill(&mut self) -> Result<(), Stop> {
        if self.rbuf.len() != READ_CHUNK {
            self.rbuf = vec![0u8; READ_CHUNK];
        }
        let limit = self.read_limit();
        match self
            .rio
            .read(self.rbuf.get_mut(..limit).unwrap_or_default())
        {
            IoOutcome::Done(0) => Err(Stop::Eof),
            IoOutcome::Done(n) => {
                self.inbuf
                    .extend_from_slice(self.rbuf.get(..n).unwrap_or_default());
                Ok(())
            }
            IoOutcome::WouldBlock => Err(Stop::WantRead),
            IoOutcome::Failed(e) => Err(Stop::Syscall(e)),
        }
    }

    /// Fatal `tls-proto` error: recorded (unless verification already reported
    /// it), alert sent best effort.
    fn fatal(&mut self, e: &Error, func: &CStr) -> Stop {
        if !core::mem::take(&mut self.verify_reported) {
            raise_tls(e, func);
        }
        let _ = self.flush();
        Stop::Fatal
    }

    /// Passes the bytes read to the connection.
    fn feed(&mut self, func: &CStr) -> Result<(), Stop> {
        let Some(c) = &mut self.conn else {
            return Ok(());
        };
        let answers = pha::answers(c);
        let mut result = Ok(());
        loop {
            let n = c.c().read_tls(&self.inbuf);
            self.inbuf.drain(..n.min(self.inbuf.len()));
            if let Err(e) = c.c().process() {
                result = Err(e);
                break;
            }
            if n == 0 || self.inbuf.is_empty() {
                break;
            }
        }
        if pha::answers(c) != answers {
            // Peer chain replaced by a post-handshake authentication.
            self.clear_peer_certs();
        }
        self.collect_sessions();
        match result {
            Ok(()) => Ok(()),
            Err(e) => Err(self.fatal(&e, func)),
        }
    }

    /// Received sessions (client): the most recent becomes the connection's
    /// session.
    ///
    /// With a client session cache (`SSL_SESS_CACHE_CLIENT`) and a
    /// new-session callback, every received session is queued for that
    /// callback (`fire_events`).
    fn collect_sessions(&mut self) {
        let suite = self.cipher_suite();
        let mfl = self.negotiated_mfl();
        let Some(Conn::Client(c)) = &mut self.conn else {
            return;
        };
        let taken = c.take_sessions();
        // SAFETY: (a)–(c) context held by the connection.
        let notify = unsafe { ctx_ref(self.sh().ctx.get()) }
            .is_some_and(|x| x.sess_cache_mode & 1 != 0 && x.v1.new_cb.is_some());
        let count = taken.len();
        for (i, st) in taken.into_iter().enumerate() {
            let sess = new_session(Some(st), suite, self.verify_result);
            super::mfl::stamp(sess, mfl);
            if notify {
                // SAFETY: (a)–(c) fresh session; one more reference for the
                // callback.
                unsafe { super::session::SSL_SESSION_up_ref(sess) };
                self.new_sessions.push(sess);
            }
            if i + 1 == count {
                let old = core::mem::replace(&mut self.session, sess);
                // SAFETY: reference held by the connection until now.
                unsafe { super::session::SSL_SESSION_free(old) };
            } else {
                // SAFETY: local reference (the callback holds its own).
                unsafe { super::session::SSL_SESSION_free(sess) };
            }
        }
    }

    /// Negotiated suite.
    fn cipher_suite(&self) -> Option<CipherSuite> {
        match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => on_conn!(c, |x| x.cipher_suite()),
            (None, Some(d)) => d.cipher_suite(),
            (None, None) => None,
        }
    }

    /// Negotiated key exchange group.
    fn group(&self) -> Option<tls_proto::kx::NamedGroup> {
        match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => on_conn!(c, |x| x.key_exchange_group()),
            (None, Some(d)) => d.key_exchange_group(),
            (None, None) => None,
        }
    }

    /// Selected ALPN protocol.
    fn alpn(&self) -> Option<&[u8]> {
        match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => on_conn!(c, |x| x.alpn_protocol()),
            (None, Some(d)) => d.alpn_protocol(),
            (None, None) => None,
        }
    }

    /// Session resumption?
    fn resumed(&self) -> bool {
        match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => on_conn!(c, |x| x.is_resumed()),
            (None, Some(d)) => d.is_resumed(),
            (None, None) => false,
        }
    }

    /// Handshake in progress (or not started)?
    fn handshaking(&self) -> bool {
        match (&self.conn, self.dtls_conn()) {
            (Some(c), _) => c.r().is_handshaking(),
            (None, Some(d)) => !d.is_established() && !d.peer_has_closed(),
            (None, None) => true,
        }
    }

    /// Completes a suspended operation.
    fn run_pending(&mut self, func: &CStr) -> Result<bool, Stop> {
        let Some(c) = &self.conn else {
            return Ok(false);
        };
        let job = match c.r().pending_operation() {
            None => return Ok(false),
            Some(PendingOperation::VerifyServerRawPublicKey { spki, .. }) => (
                rpk::Job::Rpk(spki.to_vec()),
                Vec::new(),
                Vec::new(),
                PURPOSE_SSL_SERVER,
            ),
            Some(PendingOperation::VerifyClientRawPublicKey { spki }) => (
                rpk::Job::Rpk(spki.to_vec()),
                Vec::new(),
                Vec::new(),
                PURPOSE_SSL_CLIENT,
            ),
            Some(PendingOperation::VerifyServerCertificate {
                end_entity,
                intermediates,
                ocsp_response,
                ..
            }) => {
                self.keep_stapled(ocsp_response);
                (
                    rpk::Job::Chain,
                    end_entity.to_vec(),
                    intermediates.iter().map(|d| d.to_vec()).collect::<Vec<_>>(),
                    PURPOSE_SSL_SERVER,
                )
            }
            Some(PendingOperation::VerifyClientCertificate {
                end_entity,
                intermediates,
            }) => (
                rpk::Job::Chain,
                end_entity.to_vec(),
                intermediates.iter().map(|d| d.to_vec()).collect::<Vec<_>>(),
                PURPOSE_SSL_CLIENT,
            ),
            // Local keys sign immediately.
            Some(_) => {
                let e = Error::internal("unexpected suspended operation");
                return Err(self.fatal(&e, func));
            }
        };
        let completion = match &job.0 {
            rpk::Job::Rpk(spki) => self.verify_peer_rpk(spki, job.3),
            rpk::Job::Chain => self.verify_peer(&job.1, &job.2, job.3),
        };
        let completion = self.defer_for_status(completion)?;
        let answers = self.conn.as_ref().map(pha::answers);
        let r = self
            .conn
            .as_mut()
            .map_or(Ok(()), |c| c.c().complete_operation(completion));
        if self.conn.as_ref().map(pha::answers) != answers {
            // Post-handshake answer completed after its verification.
            self.clear_peer_certs();
        }
        match r {
            Ok(()) => Ok(true),
            Err(e) => Err(self.fatal(&e, func)),
        }
    }

    /// Verifies the peer's chain with the context's store, the callback and
    /// the expected name, like OpenSSL's `ssl_verify_cert_chain`; the result
    /// is kept for `SSL_get_verify_result`. Failure only stops the handshake
    /// in `SSL_VERIFY_PEER` mode.
    fn verify_peer(
        &mut self,
        leaf: &[u8],
        intermediates: &[Vec<u8>],
        purpose: c_int,
    ) -> Completion {
        let leaf_x = x509_from_der(leaf);
        if leaf_x.is_null() {
            return Completion::Verified(Err(Error::protocol(
                tls_proto::alert::AlertDescription::BadCertificate,
                "unreadable peer certificate",
            )));
        }
        let untrusted = crate::stack::new_stack();
        let inter: Vec<*mut X509> = intermediates
            .iter()
            .map(|d| x509_from_der(d))
            .filter(|p| !p.is_null())
            .collect();
        for &x in &inter {
            // SAFETY: fresh stack; valid certificate.
            unsafe { crate::stack::OPENSSL_sk_push(untrusted, x.cast()) };
        }
        // SAFETY: context held by the connection.
        let store =
            unsafe { ctx_ref(self.sh().ctx.get()) }.map_or(core::ptr::null_mut(), |c| c.store);
        let sc = crate::x509_vfy::X509_STORE_CTX_new();
        // SAFETY: fresh context, valid store and certificates.
        let init = unsafe { crate::x509_vfy::X509_STORE_CTX_init(sc, store, leaf_x, untrusted) };
        let (ok, err) = if init == 1 {
            // Like OpenSSL: the callback finds the `SSL *` through
            // `SSL_get_ex_data_X509_STORE_CTX_idx`.
            // SAFETY: initialized context.
            unsafe {
                crate::x509_vfy::X509_STORE_CTX_set_ex_data(
                    sc,
                    store_ctx_idx(),
                    self.owner.cast_mut().cast(),
                )
            };
            // SAFETY: initialized context.
            unsafe { crate::x509_vfy::X509_STORE_CTX_set_purpose(sc, purpose) };
            if let Some((h, ip)) = &self.verify_host {
                // SAFETY: initialized context.
                let param = unsafe { crate::x509_vfy::X509_STORE_CTX_get0_param(sc) };
                if *ip {
                    let c = CString::new(h.as_slice()).unwrap_or_default();
                    // SAFETY: context parameters; local C string.
                    unsafe { crate::x509_vfy::X509_VERIFY_PARAM_set1_ip_asc(param, c.as_ptr()) };
                } else {
                    // SAFETY: context parameters; `h` readable over its length.
                    unsafe {
                        crate::x509_vfy::X509_VERIFY_PARAM_set1_host(
                            param,
                            h.as_ptr().cast(),
                            h.len(),
                        )
                    };
                }
            }
            // Hosts of `SSL_add1_host`, DANE records (`X509_STORE_CTX_set0_dane`).
            // SAFETY: initialized context, owned by this function.
            unsafe { self.dane_prepare(sc) };
            // `SSL_get0_param` / `SSL_CTX_get0_param` (Python sets the host
            // and flags there).
            // SAFETY: initialized context.
            unsafe { self.v1.apply_param(sc) };
            if self.s.verify_depth >= 0 {
                // SAFETY: initialized context.
                unsafe { crate::x509_vfy::X509_STORE_CTX_set_depth(sc, self.s.verify_depth) };
            }
            if self.s.verify_cb.is_some() {
                // SAFETY: initialized context; application callback.
                unsafe { crate::x509_vfy::X509_STORE_CTX_set_verify_cb(sc, self.s.verify_cb) };
            }
            // SAFETY: initialized context.
            let ok = unsafe { crate::x509_vfy::X509_verify_cert(sc) };
            // SAFETY: context after verification, owned by this function.
            unsafe { self.dane_finish(sc) };
            // SAFETY: (a)–(c) initialized context owned by this function;
            // the parameters it returns live as long as the context and are
            // only read here.
            let vp = unsafe { crate::x509_vfy::X509_STORE_CTX_get0_param(sc) };
            // SAFETY: (a)–(c) `vp`: null or the context's parameters (above),
            // shared borrow while the context is alive.
            self.peername = unsafe { vp.as_ref() }
                .and_then(crate::x509_vfy::Param::peername)
                .and_then(|n| CString::new(n).ok());
            // SAFETY: context after verification (`SSL_get0_verified_chain`).
            unsafe { self.v1.keep_chain(sc) };
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `X509_STORE_CTX_get_error`.
            (ok, unsafe { crate::x509_vfy::X509_STORE_CTX_get_error(sc) })
        } else {
            (0, 1)
        };
        // SAFETY: owned context.
        unsafe { crate::x509_vfy::X509_STORE_CTX_free(sc) };
        // SAFETY: owned stack (elements freed below).
        unsafe { crate::stack::OPENSSL_sk_free(untrusted) };
        for x in inter.into_iter().chain([leaf_x]) {
            // SAFETY: local references.
            unsafe { X509_free(x) };
        }
        self.verify_result = c_long::from(err);
        if ok > 0 || self.s.verify_mode & VERIFY_PEER == 0 {
            return Completion::Verified(Ok(()));
        }
        self.verify_failed(err, purpose)
    }

    /// Refused peer verification under `SSL_VERIFY_PEER`: error queued like
    /// OpenSSL's, alert chosen from the verification error.
    fn verify_failed(&mut self, err: c_int, purpose: c_int) -> Completion {
        let text = crate::x509_vfy::X509_verify_cert_error_string(c_long::from(err));
        // SAFETY: static string from `X509_verify_cert_error_string`.
        let text = unsafe { CStr::from_ptr(text) }.to_string_lossy();
        let func = if purpose == PURPOSE_SSL_SERVER {
            c"tls_post_process_server_certificate"
        } else {
            c"tls_process_client_certificate"
        };
        raise_ssl(
            reason::CERTIFICATE_VERIFY_FAILED,
            func,
            Some(&format!("Verify error:{text}")),
        );
        self.verify_reported = true;
        Completion::Verified(Err(Error::protocol(
            x509_alert(err),
            "certificate verify failed",
        )))
    }

    /// Advances the connection up to `goal`.
    fn drive(&mut self, goal: Goal, func: &CStr) -> Result<(), Stop> {
        loop {
            self.flush()?;
            if self.run_pending(func)? {
                continue;
            }
            let Some(c) = &mut self.conn else {
                return Err(Stop::Fatal);
            };
            let done = match goal {
                Goal::Handshake => !c.r().is_handshaking(),
                Goal::Read => {
                    on_conn!(c, |x| x.pending_plaintext()) > 0
                        || !self.peeked.is_empty()
                        || c.r().peer_has_closed()
                }
                Goal::Shutdown => {
                    // Data received while waiting for close_notify: ignored.
                    let mut sink = [0u8; 4096];
                    while c.c().recv(&mut sink) > 0 {}
                    c.r().peer_has_closed()
                }
            };
            if done {
                if goal == Goal::Read {
                    // Best effort: answers produced while reading (post-
                    // handshake authentication, KeyUpdate) leave now; a
                    // transport that cannot take them is retried at the
                    // next call.
                    let _ = self.flush();
                }
                return Ok(());
            }
            if self.ktls.rx {
                self.ktls_fill(goal, func)?;
                continue;
            }
            if self.inbuf.is_empty() {
                self.fill()?;
            }
            self.feed(func)?;
        }
    }

    /// Translates an engine stop into a C return code (and
    /// `SSL_get_error`).
    fn stop(&mut self, s: Stop, func: &CStr) -> c_int {
        self.last_error = match s {
            Stop::WantRead => ERROR_WANT_READ,
            Stop::WantWrite => ERROR_WANT_WRITE,
            Stop::Syscall(errno) => {
                if errno != 0 {
                    // Like OpenSSL: `errno` on the stack (`ERR_LIB_SYS`).
                    crate::err::raise_at(crate::err::lib::SYS, errno, func, file!(), line!(), None);
                }
                ERROR_SYSCALL
            }
            Stop::Fatal => ERROR_SSL,
            Stop::Status => ERROR_WANT_READ,
            Stop::Eof => {
                if self.s.options & OP_IGNORE_UNEXPECTED_EOF != 0 {
                    ERROR_ZERO_RETURN
                } else {
                    raise_ssl(reason::UNEXPECTED_EOF_WHILE_READING, func, None);
                    ERROR_SSL
                }
            }
        };
        -1
    }

    /// Handshake (`SSL_do_handshake`).
    fn handshake(&mut self, func: &CStr) -> c_int {
        if self.dtls.is_some() {
            return self.dtls_handshake(func);
        }
        if !self.start() {
            self.last_error = ERROR_SSL;
            return -1;
        }
        match self.drive(Goal::Handshake, func) {
            Ok(()) => {
                self.last_error = ERROR_NONE;
                if !core::mem::replace(&mut self.handshake_done, true) {
                    let resumed = self
                        .conn
                        .as_ref()
                        .is_some_and(|c| on_conn!(c, |x| x.is_resumed()));
                    if resumed && self.sh().role.get() == Role::Client {
                        // Like OpenSSL with a client session cache
                        // (`SSL_SESS_CACHE_CLIENT`, the session leaves it):
                        // TLS 1.3 tickets are single use; in TLS 1.2 a
                        // renewed ticket replaces the offered one.
                        // SAFETY: (a)–(c) context held by the connection.
                        let client_cache = unsafe { ctx_ref(self.sh().ctx.get()) }
                            .is_some_and(|c| c.sess_cache_mode & 1 != 0);
                        if client_cache
                            && (version_of(self) == Some(ProtocolVersion::Tls13)
                                || !self.session.is_null())
                        {
                            self.v1.consume_offer();
                        }
                        self.verify_result = self.resume_verify;
                        if self.session.is_null()
                            && let Some(offer) = self.resume_offer.take()
                        {
                            self.session =
                                new_session(Some(offer), self.cipher_suite(), self.verify_result);
                        }
                    }
                    // Negotiated max_fragment_length (the server session
                    // was made by its ticket / cache callbacks).
                    let mfl = self.negotiated_mfl();
                    super::mfl::stamp(self.session, mfl);
                    super::mfl::stamp(self.sh().v1.session(), mfl);
                    self.resume_offer = None;
                    self.events.push((CB_HANDSHAKE_DONE, 1));
                    self.ktls_after_handshake(func);
                }
                1
            }
            Err(s) => self.stop(s, func),
        }
    }

    /// Application data available (`SSL_pending`).
    fn pending(&self) -> usize {
        self.dtls_pending_bytes()
            + self.peeked.len()
            + self
                .conn
                .as_ref()
                .map_or(0, |c| on_conn!(c, |x| x.pending_plaintext()))
    }

    /// `SSL_read` / `SSL_peek`: number of bytes, or C code ≤ 0.
    fn read(&mut self, buf: &mut [u8], peek: bool) -> Result<usize, c_int> {
        if self.dtls.is_some() {
            return self.dtls_read(buf, peek);
        }
        let func = c"ssl3_read_bytes";
        if self.conn.as_ref().is_none_or(|c| c.r().is_handshaking()) {
            let r = self.handshake(func);
            if r <= 0 {
                return Err(r);
            }
        }
        loop {
            if self.peeked.is_empty()
                && let Some(c) = &mut self.conn
            {
                if !peek {
                    // Straight into the caller's buffer: no intermediate copy.
                    let n = c.c().recv(buf);
                    if n > 0 {
                        self.last_error = ERROR_NONE;
                        return Ok(n);
                    }
                } else {
                    let mut tmp = vec![0u8; buf.len().max(1)];
                    let n = c.c().recv(&mut tmp);
                    self.peeked
                        .extend_from_slice(tmp.get(..n).unwrap_or_default());
                }
            }
            if !self.peeked.is_empty() {
                let n = buf.len().min(self.peeked.len());
                if let (Some(d), Some(s)) = (buf.get_mut(..n), self.peeked.get(..n)) {
                    d.copy_from_slice(s);
                }
                if !peek {
                    self.peeked.drain(..n);
                }
                self.last_error = ERROR_NONE;
                return Ok(n);
            }
            if self.conn.as_ref().is_some_and(|c| c.r().peer_has_closed()) {
                self.last_error = ERROR_ZERO_RETURN;
                return Err(0);
            }
            if let Err(s) = self.drive(Goal::Read, func) {
                return Err(self.stop(s, func));
            }
        }
    }

    /// `SSL_write`: length written, or C code ≤ 0.
    fn write(&mut self, data: &[u8]) -> Result<usize, c_int> {
        if self.dtls.is_some() {
            return self.dtls_write(data);
        }
        let func = c"ssl3_write_bytes";
        if self.conn.as_ref().is_none_or(|c| c.r().is_handshaking()) {
            let r = self.handshake(func);
            if r <= 0 {
                return Err(r);
            }
        }
        if self.sent_shutdown {
            raise_ssl(reason::PROTOCOL_IS_SHUTDOWN, func, None);
            self.last_error = ERROR_SSL;
            return Err(-1);
        }
        if let Some(n) = self.write_retry {
            if data.len() < n {
                raise_ssl(reason::BAD_WRITE_RETRY, func, None);
                self.last_error = ERROR_SSL;
                return Err(-1);
            }
            return match self.send(false) {
                Ok(()) => {
                    self.write_retry = None;
                    self.last_error = ERROR_NONE;
                    Ok(n)
                }
                Err(s) => Err(self.stop(s, func)),
            };
        }
        let sent = if self.ktls.tx {
            // Kernel TLS: the plaintext goes to the socket as is (same
            // partial-write rules as records).
            self.out.extend_from_slice(data);
            self.ktls_sent(data.len())
        } else {
            self.conn
                .as_mut()
                .map_or(Err(Error::internal("missing connection")), |c| {
                    c.c().send(data)
                })
        };
        if let Err(e) = sent {
            let s = self.fatal(&e, func);
            return Err(self.stop(s, func));
        }
        match self.send(false) {
            Ok(()) => {
                self.last_error = ERROR_NONE;
                Ok(data.len())
            }
            Err(Stop::WantWrite) => {
                self.write_retry = Some(data.len());
                self.last_error = ERROR_WANT_WRITE;
                Err(-1)
            }
            Err(s) => Err(self.stop(s, func)),
        }
    }

    /// `SSL_shutdown`.
    fn shutdown(&mut self) -> c_int {
        if self.dtls.is_some() {
            return self.dtls_shutdown();
        }
        let func = c"SSL_shutdown";
        let Some(c) = &mut self.conn else {
            return 1;
        };
        if c.r().is_handshaking() {
            raise_ssl(reason::SHUTDOWN_WHILE_IN_INIT, func, None);
            self.last_error = ERROR_SSL;
            return -1;
        }
        if !self.sent_shutdown {
            if let Err(e) = c.c().close() {
                let s = self.fatal(&e, func);
                return self.stop(s, func);
            }
            self.sent_shutdown = true;
            if let Err(s) = self.flush() {
                return self.stop(s, func);
            }
            self.last_error = ERROR_NONE;
            return c_int::from(self.received_shutdown());
        }
        if let Err(s) = self.flush() {
            return self.stop(s, func);
        }
        match self.drive(Goal::Shutdown, func) {
            Ok(()) => {
                self.last_error = ERROR_NONE;
                1
            }
            Err(Stop::Eof) => {
                self.last_error = ERROR_SYSCALL;
                -1
            }
            Err(s) => self.stop(s, func),
        }
    }

    /// `close_notify` received (or flag forced)?
    fn received_shutdown(&self) -> bool {
        self.forced_shutdown & RECEIVED_SHUTDOWN != 0
            || self.conn.as_ref().is_some_and(|c| c.r().peer_has_closed())
            || self
                .dtls_conn()
                .is_some_and(DtlsConnection::peer_has_closed)
    }
}

/// Alert for an `X509_V_ERR_*` code (OpenSSL's `x509table`,
/// `ssl/statem/statem_lib.c`).
fn x509_alert(err: c_int) -> tls_proto::alert::AlertDescription {
    use tls_proto::alert::AlertDescription as A;
    match err {
        50 => A::HandshakeFailure, // APPLICATION_VERIFICATION
        22 | 24 | 25 | 2 | 3 | 20 | 21 | 18 | 19 => A::UnknownCa, // chain, CA, issuer
        33 | 35 => A::UnknownCa,   // CRL not found / issuer
        10 | 12 => A::CertificateExpired, // certificate or CRL expired
        23 => A::CertificateRevoked,
        7 | 8 => A::DecryptError,        // certificate / CRL signature
        26 => A::UnsupportedCertificate, // INVALID_PURPOSE
        17 | 69 | 1 => A::InternalError, // OUT_OF_MEM, INVALID_CALL, UNSPECIFIED
        66 => A::InternalError,          // STORE_LOOKUP
        9 | 11 | 13 | 14 | 15 | 16 | 27 | 28 | 4 | 5 | 6 | 62 | 63 | 64 | 65 | 67 | 68 | 94 => {
            A::BadCertificate
        }
        _ => A::CertificateUnknown,
    }
}

// ---------------------------------------------------------------------------
// Creation and transport
// ---------------------------------------------------------------------------

/// `SSL_new`.
///
/// # Safety
///
/// `ctx`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_new")]
pub unsafe extern "C" fn SSL_new(ctx: *mut SslCtx) -> *mut Ssl {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { ctx_ref(ctx) }) else {
            raise_ssl(crate::err::reason::PASSED_NULL_PARAMETER, c"SSL_new", None);
            return core::ptr::null_mut();
        };
        let s = c.s.clone();
        let role = c.role;
        // Two references: current context and original context.
        // SAFETY: valid context.
        unsafe { super::ctx::up_ref(ctx) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `up_ref`.
        unsafe { super::ctx::up_ref(ctx) };
        let p = ffi::into_raw(Ssl {
            inner: RefCell::new(Inner {
                owner: core::ptr::null(),
                s,
                host: None,
                verify_host: None,
                peername: None,
                session_in: None,
                resume_verify: 0,
                resume_offer: None,
                key_log: None,
                conn: None,
                rio: Io::None,
                wio: Io::None,
                inbuf: Vec::new(),
                out: Vec::new(),
                out_pos: 0,
                rbuf: Vec::new(),
                peeked: Vec::new(),
                last_error: ERROR_NONE,
                verify_result: 0,
                verify_reported: false,
                peer_certs: RefCell::new(Vec::new()),
                peer_stack: RefCell::new(core::ptr::null_mut()),
                session: core::ptr::null_mut(),
                events: Vec::new(),
                new_sessions: Vec::new(),
                sent_shutdown: false,
                forced_shutdown: 0,
                write_retry: None,
                handshake_done: false,
                quic: None,
                early: early::Early::default(),
                psk_identity: RefCell::new(None),
                dtls: c.s.dtls.then(|| Box::new(dtls::Dtls::new())),
                status_wait: None,
                v1: hooks_v1::ConnV1::new(c),
                rpk: rpk::ConnRpk::default(),
                ct: ct::ConnCt::default(),
                dane: dane::ConnDane::new(c.dane.flags),
                ktls: ktls::ConnKtls::default(),
            }),
            sh: Shared {
                ctx: Cell::new(ctx),
                orig_ctx: ctx,
                role: Cell::new(role),
                servername: RefCell::new(None),
                ex: RefCell::new(crate::ex_data::Attached::empty(crate::ex_data::CLASS_SSL)),
                quic_params: RefCell::new(None),
                ocsp_resp: RefCell::new(None),
                cb_cert: Cell::new(core::ptr::null_mut()),
                peer_ca: RefCell::new(core::ptr::null_mut()),
                v1: hooks_v1::SharedV1::new(&c.s),
            },
        });
        // SAFETY: fresh connection, final address.
        if let Some(o) = unsafe { outer(p) } {
            o.inner.borrow_mut().owner = p;
            o.sh.ex.borrow_mut().created(p.cast());
        }
        p
    })
}

/// `SSL_free`.
///
/// # Safety
///
/// `s`: null or a valid connection, not used afterwards.
#[unsafe(export_name = "opentls_libssl_SSL_free")]
pub unsafe extern "C" fn SSL_free(s: *mut Ssl) {
    // SAFETY: (a)–(b) `s`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(s) });
}

/// `SSL_get_SSL_CTX` (borrowed reference).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_SSL_CTX")]
pub unsafe extern "C" fn SSL_get_SSL_CTX(s: *const Ssl) -> *mut SslCtx {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { outer(s) }.map_or(core::ptr::null_mut(), |o| o.sh.ctx.get())
    })
}

/// `SSL_get_client_CA_list`: server: the context's list
/// (`SSL_CTX_set_client_CA_list`); client: the names received in the
/// server's `CertificateRequest` (null if none), owned by the connection.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_client_CA_list")]
pub unsafe extern "C" fn SSL_get_client_CA_list(s: *const Ssl) -> *mut Stack {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid connection, read only.
        let Some(o) = (unsafe { outer(s) }) else {
            return core::ptr::null_mut();
        };
        if o.sh.role.get() != Role::Server {
            // During `client_cert_cb`, the list set by `CbClientCert`; after
            // the handshake, the names kept by `tls-proto`.
            if let Ok(x) = o.inner.try_borrow() {
                let names: Vec<Vec<u8>> = x
                    .conn
                    .as_ref()
                    .map_or_else(Vec::new, |c| on_conn!(c, |y| y.peer_ca_names().to_vec()));
                // SAFETY: (a)–(c) owned stack of the connection, null or live.
                let have = unsafe { crate::stack::stack(*o.sh.peer_ca.borrow()) }
                    .map_or(0, |st| st.items().len());
                if !names.is_empty() && have != names.len() {
                    set_peer_ca(&o.sh, names.iter().map(Vec::as_slice));
                }
            }
            let cur = *o.sh.peer_ca.borrow();
            // SAFETY: (a)–(c) owned stack of the connection, null or live.
            let empty = unsafe { crate::stack::stack(cur) }.is_none_or(|st| st.items().is_empty());
            return if empty { core::ptr::null_mut() } else { cur };
        }
        let own = o.sh.v1.client_ca();
        if !own.is_null() {
            return own;
        }
        // SAFETY: (a)–(c) context held by the connection, read only.
        unsafe { ctx_ref(o.sh.ctx.get()) }.map_or(core::ptr::null_mut(), |c| c.client_ca)
    })
}

/// `SSL_set_SSL_CTX`: switches context (server certificate; virtual hosting
/// from the server name callback). Null: original context.
///
/// # Safety
///
/// `s`: null or a valid connection; `ctx`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_set_SSL_CTX")]
pub unsafe extern "C" fn SSL_set_SSL_CTX(s: *mut Ssl, ctx: *mut SslCtx) -> *mut SslCtx {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(o) = (unsafe { outer(s) }) else {
            return core::ptr::null_mut();
        };
        let ctx = if ctx.is_null() { o.sh.orig_ctx } else { ctx };
        if ctx != o.sh.ctx.get() {
            // Like OpenSSL: the session context follows the new context's
            // if it was the old one's.
            // SAFETY: (a)–(c) current context held by the connection, read
            // only.
            let old = unsafe { ctx_ref(o.sh.ctx.get()) };
            // SAFETY: (a)–(c) valid context (contract), read only.
            let new = unsafe { ctx_ref(ctx) };
            if let (Some(old), Some(new)) = (old, new) {
                let mut sid = o.sh.v1.sid_ctx.borrow_mut();
                if *sid == old.s.v1.sid_ctx {
                    sid.clone_from(&new.s.v1.sid_ctx);
                }
            }
            // SAFETY: valid context (contract).
            unsafe { super::ctx::up_ref(ctx) };
            let old = o.sh.ctx.replace(ctx);
            // SAFETY: reference held by the connection until now.
            unsafe { super::ctx::SSL_CTX_free(old) };
        }
        ctx
    })
}

/// `SSL_set_ex_data`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_ex_data")]
pub unsafe extern "C" fn SSL_set_ex_data(s: *mut Ssl, idx: c_int, v: *mut c_void) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { outer(s) }.map_or(0, |o| {
            o.sh.ex.try_borrow_mut().map_or(0, |mut e| e.set(idx, v))
        })
    })
}

/// `SSL_get_ex_data`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_ex_data")]
pub unsafe extern "C" fn SSL_get_ex_data(s: *const Ssl, idx: c_int) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { outer(s) }.map_or(core::ptr::null_mut(), |o| {
            o.sh.ex
                .try_borrow()
                .map_or(core::ptr::null_mut(), |e| e.get(idx))
        })
    })
}

/// Sets the transports (the old ones are released).
fn set_io(s: &mut Inner, r: Io, w: Io) {
    if s.rio == r && s.wio == w {
        return;
    }
    s.release_io();
    s.rio = r;
    s.wio = w;
}

/// Socket BIO on `fd`, not owned (`BIO_NOCLOSE`), like OpenSSL.
fn socket_io(fd: c_int) -> Io {
    let b = crate::bio::BIO_new_socket(fd, 0);
    if b.is_null() { Io::None } else { Io::Bio(b) }
}

/// `SSL_set_fd`: socket BIO (`BIO_NOCLOSE`) for reading and writing.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_fd")]
pub unsafe extern "C" fn SSL_set_fd(s: *mut Ssl, fd: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { ssl_mut(s) }.map_or(0, |mut s| {
            let io = socket_io(fd);
            if io == Io::None {
                return 0;
            }
            set_io(&mut s, io, io);
            1
        })
    })
}

/// Replaces one transport direction (`SSL_set0_rbio` / `SSL_set0_wbio`);
/// the old BIO is released unless it serves the other direction.
fn set_one(s: &mut Inner, read: bool, io: Io) {
    let (old, other) = if read { (s.rio, s.wio) } else { (s.wio, s.rio) };
    if let Io::Bio(b) = old
        && old != other
    {
        // SAFETY: reference held by the connection.
        unsafe { crate::bio::BIO_free_all(b) };
    }
    if read {
        s.rio = io;
    } else {
        s.wio = io;
    }
}

/// `SSL_set_rfd` / `SSL_set_wfd`: reuses the other direction's socket BIO
/// if it already carries `fd`.
fn set_side_fd(s: &mut Inner, read: bool, fd: c_int) -> c_int {
    let other = if read { s.wio } else { s.rio };
    let reuse = match other {
        // SAFETY: BIO held by the connection.
        Io::Bio(b) => (unsafe { crate::bio::BIO_method_type(b) }) == 0x0505 && other.fd() == fd,
        Io::None => false,
    };
    let io = if reuse { other } else { socket_io(fd) };
    if io == Io::None {
        return 0;
    }
    set_one(s, read, io);
    1
}

/// `SSL_set_rfd`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_rfd")]
pub unsafe extern "C" fn SSL_set_rfd(s: *mut Ssl, fd: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { ssl_mut(s) }.map_or(0, |mut s| set_side_fd(&mut s, true, fd))
    })
}

/// `SSL_set_wfd`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_wfd")]
pub unsafe extern "C" fn SSL_set_wfd(s: *mut Ssl, fd: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { ssl_mut(s) }.map_or(0, |mut s| set_side_fd(&mut s, false, fd))
    })
}

/// `SSL_get_fd` (the read one).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_fd")]
pub unsafe extern "C" fn SSL_get_fd(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(-1, |s| s.rio.fd())
    })
}

/// `SSL_get_rfd`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_rfd")]
pub unsafe extern "C" fn SSL_get_rfd(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(-1, |s| s.rio.fd())
    })
}

/// `SSL_get_wfd`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_wfd")]
pub unsafe extern "C" fn SSL_get_wfd(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(-1, |s| s.wio.fd())
    })
}

/// `SSL_set_bio`: references handed over (only one if `rbio == wbio`).
///
/// # Safety
///
/// `s`: null or a valid connection; BIOs null or valid.
#[unsafe(export_name = "opentls_libssl_SSL_set_bio")]
pub unsafe extern "C" fn SSL_set_bio(s: *mut Ssl, rbio: *mut Bio, wbio: *mut Bio) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(mut s) = unsafe { ssl_mut(s) } {
            let io = |b: *mut Bio| if b.is_null() { Io::None } else { Io::Bio(b) };
            set_io(&mut s, io(rbio), io(wbio));
        }
    })
}

/// `SSL_get_rbio` (borrowed reference).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_rbio")]
pub unsafe extern "C" fn SSL_get_rbio(s: *const Ssl) -> *mut Bio {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { ssl_ref(s) }.map(|s| s.rio) {
            Some(Io::Bio(b)) => b,
            _ => core::ptr::null_mut(),
        }
    })
}

/// `SSL_get_wbio` (borrowed reference).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_wbio")]
pub unsafe extern "C" fn SSL_get_wbio(s: *const Ssl) -> *mut Bio {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { ssl_ref(s) }.map(|s| s.wio) {
            Some(Io::Bio(b)) => b,
            _ => core::ptr::null_mut(),
        }
    })
}

/// `SSL_set_connect_state`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_connect_state")]
pub unsafe extern "C" fn SSL_set_connect_state(s: *mut Ssl) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if let Some(o) = unsafe { outer(s) }
            && o.inner.try_borrow().is_ok_and(|x| x.conn.is_none())
        {
            o.sh.role.set(Role::Client);
        }
    })
}

/// `SSL_set_accept_state`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_accept_state")]
pub unsafe extern "C" fn SSL_set_accept_state(s: *mut Ssl) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if let Some(o) = unsafe { outer(s) }
            && o.inner.try_borrow().is_ok_and(|x| x.conn.is_none())
        {
            o.sh.role.set(Role::Server);
        }
    })
}

/// `SSL_is_server`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_is_server")]
pub unsafe extern "C" fn SSL_is_server(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        // As OpenSSL: a generic method (`TLS_method`, `DTLS_method`) counts
        // as a server until `SSL_set_connect_state` / `SSL_connect`.
        c_int::from(
            unsafe { outer(s) }
                .is_some_and(|o| matches!(o.sh.role.get(), Role::Server | Role::Any)),
        )
    })
}

// ---------------------------------------------------------------------------
// Handshake, read, write, shutdown
// ---------------------------------------------------------------------------

/// `SSL_do_handshake`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_do_handshake")]
pub unsafe extern "C" fn SSL_do_handshake(s: *mut Ssl) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ensure_started`.
        if !unsafe { ensure_started(s) } {
            // SAFETY: (a) `s`: null (gives `None`) or a live object handed out
            // by this library (C contract), aligned by its `Box`; (b) valid for
            // the whole object; (c) exclusive borrow for the call (the C API
            // forbids concurrent use of one object).
            if let Some(mut x) = unsafe { ssl_mut(s) } {
                x.last_error = ERROR_SSL;
            }
            return -1;
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `is_quic`.
        if unsafe { quic_tls::is_quic(s) } {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `run`.
            return unsafe { quic_tls::run(s, quic_tls::Want::Handshake, c"SSL_do_handshake") };
        }
        // SAFETY: same (client OCSP callback called with the state released).
        let r =
            unsafe { ocsp::with_status(s, |x| x.handshake(c"SSL_do_handshake"), -1) }.unwrap_or(-1);
        // SAFETY: same (state released).
        unsafe { fire_events(s) };
        r
    })
}

/// `SSL_connect`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_connect")]
pub unsafe extern "C" fn SSL_connect(s: *mut Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_set_connect_state`.
        unsafe { SSL_set_connect_state(s) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_do_handshake`.
        unsafe { SSL_do_handshake(s) }
    })
}

/// `SSL_accept`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_accept")]
pub unsafe extern "C" fn SSL_accept(s: *mut Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_set_accept_state`.
        unsafe { SSL_set_accept_state(s) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_do_handshake`.
        unsafe { SSL_do_handshake(s) }
    })
}

/// Shared read (`SSL_read`, `SSL_peek`): bytes, or code ≤ 0.
///
/// # Safety
///
/// `s`: null or a valid connection; `buf` writable for `num` bytes.
unsafe fn read_common(
    s: *mut Ssl,
    buf: *mut c_void,
    num: usize,
    peek: bool,
) -> Result<usize, c_int> {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `ensure_started`.
    unsafe { ensure_started(s) };
    // QUIC: post-handshake messages (tickets), never application data (it
    // goes through the QUIC stack).
    // SAFETY: same.
    if unsafe { quic_tls::is_quic(s) } {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `run`.
        let r = unsafe { quic_tls::run(s, quic_tls::Want::Read, c"SSL_read") };
        if r == 1
            // SAFETY: (a) `s`: null (gives `None`) or a live object handed out
            // by this library (C contract), aligned by its `Box`; (b) valid for
            // the whole object; (c) exclusive borrow for the call (the C API
            // forbids concurrent use of one object).
            && let Some(mut x) = unsafe { ssl_mut(s) }
        {
            x.last_error = ERROR_WANT_READ;
        }
        return Err(-1);
    }
    // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(x) = (unsafe { ssl_mut(s) }) else {
        return Err(-1);
    };
    if num == 0 {
        // A pending post-handshake authentication answer is processed first
        // (`SSL_peek(s, buf, 0)` of mod_ssl).
        return pha::read_nothing(x);
    }
    if buf.is_null() {
        raise_ssl(crate::err::reason::PASSED_NULL_PARAMETER, c"SSL_read", None);
        return Err(-1);
    }
    drop(x);
    // Read straight into the caller's buffer (at most 1 MiB per call),
    // initialised first so that it can be seen as a Rust slice.
    let len = num.min(1 << 20);
    let out = buf.cast::<u8>();
    // SAFETY: (a) `buf` non-null (tested above), alignment 1; (b) writable
    // over `num ≥ len` bytes (C contract); (c) the caller's buffer, not
    // aliased by any OpenTLS object; exclusive to this call.
    unsafe { core::ptr::write_bytes(out, 0, len) };
    // SAFETY: as above; the `len` bytes are now initialised.
    let dst = unsafe { core::slice::from_raw_parts_mut(out, len) };
    // SAFETY: (a)–(c) `s` comes unchanged from the caller (null or a live
    // connection, used by this thread only); the client OCSP callback is
    // called with the connection state released.
    let r = unsafe { ocsp::with_status(s, |x| x.read(dst, peek), Err(-1)) }.unwrap_or(Err(-1));
    // SAFETY: (a)–(c) as above (state released).
    unsafe { fire_events(s) };
    r
}

/// `SSL_read`.
///
/// # Safety
///
/// `s`: null or a valid connection; `buf` writable for `num` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_read")]
pub unsafe extern "C" fn SSL_read(s: *mut Ssl, buf: *mut c_void, num: c_int) -> c_int {
    ffi::guard(-1, || {
        let Ok(n) = usize::try_from(num) else {
            return -1;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `read_common`.
        match unsafe { read_common(s, buf, n, false) } {
            Ok(n) => c_int::try_from(n).unwrap_or(c_int::MAX),
            Err(r) => r,
        }
    })
}

/// `SSL_peek`.
///
/// # Safety
///
/// See [`SSL_read`].
#[unsafe(export_name = "opentls_libssl_SSL_peek")]
pub unsafe extern "C" fn SSL_peek(s: *mut Ssl, buf: *mut c_void, num: c_int) -> c_int {
    ffi::guard(-1, || {
        let Ok(n) = usize::try_from(num) else {
            return -1;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `read_common`.
        match unsafe { read_common(s, buf, n, true) } {
            Ok(n) => c_int::try_from(n).unwrap_or(c_int::MAX),
            Err(r) => r,
        }
    })
}

/// `SSL_read_ex`.
///
/// # Safety
///
/// See [`SSL_read`]; `readbytes` null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_read_ex")]
pub unsafe extern "C" fn SSL_read_ex(
    s: *mut Ssl,
    buf: *mut c_void,
    num: usize,
    readbytes: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `read_common`.
        match unsafe { read_common(s, buf, num, false) } {
            Ok(n) => {
                // SAFETY: (a) `readbytes`: nullness tested by `ffi::set`,
                // unaligned write; (b) writable for one value (C contract); (c)
                // exclusive during the call.
                unsafe { ffi::set(readbytes, n) };
                c_int::from(n > 0 || num == 0)
            }
            Err(_) => 0,
        }
    })
}

/// `SSL_peek_ex`.
///
/// # Safety
///
/// See [`SSL_read_ex`].
#[unsafe(export_name = "opentls_libssl_SSL_peek_ex")]
pub unsafe extern "C" fn SSL_peek_ex(
    s: *mut Ssl,
    buf: *mut c_void,
    num: usize,
    readbytes: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `read_common`.
        match unsafe { read_common(s, buf, num, true) } {
            Ok(n) => {
                // SAFETY: (a) `readbytes`: nullness tested by `ffi::set`,
                // unaligned write; (b) writable for one value (C contract); (c)
                // exclusive during the call.
                unsafe { ffi::set(readbytes, n) };
                c_int::from(n > 0 || num == 0)
            }
            Err(_) => 0,
        }
    })
}

/// Shared write: bytes written, or code ≤ 0.
///
/// # Safety
///
/// `s`: null or a valid connection; `buf` readable for `num` bytes.
unsafe fn write_common(s: *mut Ssl, buf: *const c_void, num: usize) -> Result<usize, c_int> {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `is_quic`.
    if unsafe { quic_tls::is_quic(s) } {
        raise_ssl(
            crate::err::reason::PASSED_INVALID_ARGUMENT,
            c"SSL_write",
            Some("QUIC: application data carried by the QUIC stack"),
        );
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(mut x) = unsafe { ssl_mut(s) } {
            x.last_error = ERROR_SSL;
        }
        return Err(-1);
    }
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `ensure_started`.
    unsafe { ensure_started(s) };
    // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(x) = (unsafe { ssl_mut(s) }) else {
        return Err(-1);
    };
    // SAFETY: (a) `ffi::bytes` refuses a null `buf.cast()` with a non-zero
    // length, alignment 1; (b) `buf.cast()` readable over `num` bytes (C
    // contract); (c) read only, not modified during the call.
    let Some(data) = (unsafe { ffi::bytes(buf.cast(), num) }) else {
        raise_ssl(
            crate::err::reason::PASSED_NULL_PARAMETER,
            c"SSL_write",
            None,
        );
        return Err(-1);
    };
    if data.is_empty() {
        return Ok(0);
    }
    drop(x);
    // SAFETY: contract forwarded (client OCSP callback called with the
    // state released).
    let r = unsafe { ocsp::with_status(s, |x| x.write(data), Err(-1)) }.unwrap_or(Err(-1));
    // SAFETY: contract forwarded (state released).
    unsafe { fire_events(s) };
    r
}

/// `SSL_write`.
///
/// # Safety
///
/// `s`: null or a valid connection; `buf` readable for `num` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_write")]
pub unsafe extern "C" fn SSL_write(s: *mut Ssl, buf: *const c_void, num: c_int) -> c_int {
    ffi::guard(-1, || {
        let Ok(n) = usize::try_from(num) else {
            return -1;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `write_common`.
        match unsafe { write_common(s, buf, n) } {
            Ok(n) => c_int::try_from(n).unwrap_or(c_int::MAX),
            Err(r) => r,
        }
    })
}

/// `SSL_write_ex`.
///
/// # Safety
///
/// See [`SSL_write`]; `written` null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_write_ex")]
pub unsafe extern "C" fn SSL_write_ex(
    s: *mut Ssl,
    buf: *const c_void,
    num: usize,
    written: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `write_common`.
        match unsafe { write_common(s, buf, num) } {
            Ok(n) => {
                // SAFETY: (a) `written`: nullness tested by `ffi::set`,
                // unaligned write; (b) writable for one value (C contract); (c)
                // exclusive during the call.
                unsafe { ffi::set(written, n) };
                1
            }
            Err(_) => 0,
        }
    })
}

/// `SSL_pending`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_pending")]
pub unsafe extern "C" fn SSL_pending(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(0, |s| c_int::try_from(s.pending()).unwrap_or(c_int::MAX))
    })
}

/// `SSL_has_pending`: decrypted data or received bytes not yet processed.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_has_pending")]
pub unsafe extern "C" fn SSL_has_pending(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(unsafe { ssl_ref(s) }.is_some_and(|s| s.pending() > 0 || !s.inbuf.is_empty()))
    })
}

/// `SSL_shutdown`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_shutdown")]
pub unsafe extern "C" fn SSL_shutdown(s: *mut Ssl) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let r = unsafe { ssl_mut(s) }.map_or(-1, |mut x| {
            if x.s.v1.quiet_shutdown {
                // `SSL_set_quiet_shutdown`: closed without `close_notify`.
                x.forced_shutdown |= SENT_SHUTDOWN | RECEIVED_SHUTDOWN;
                return 1;
            }
            x.shutdown()
        });
        // SAFETY: same (state released).
        unsafe { fire_events(s) };
        r
    })
}

/// `SSL_get_shutdown`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_shutdown")]
pub unsafe extern "C" fn SSL_get_shutdown(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(0, |s| {
            let mut f = s.forced_shutdown;
            if s.sent_shutdown {
                f |= SENT_SHUTDOWN;
            }
            if s.received_shutdown() {
                f |= RECEIVED_SHUTDOWN;
            }
            f
        })
    })
}

/// `SSL_set_shutdown`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_shutdown")]
pub unsafe extern "C" fn SSL_set_shutdown(s: *mut Ssl, mode: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(mut s) = unsafe { ssl_mut(s) } {
            s.forced_shutdown = mode;
            if mode & SENT_SHUTDOWN != 0 {
                s.sent_shutdown = true;
            }
        }
    })
}

/// `SSL_get_error`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_error")]
pub unsafe extern "C" fn SSL_get_error(s: *const Ssl, ret: c_int) -> c_int {
    crate::ffi::guard(0, || {
        if ret > 0 {
            return ERROR_NONE;
        }
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(ERROR_SSL, |s| match s.last_error {
            ERROR_NONE => ERROR_SYSCALL,
            e => e,
        })
    })
}

/// `SSL_want`: `SSL_NOTHING` (1), `SSL_WRITING` (2), `SSL_READING` (3).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_want")]
pub unsafe extern "C" fn SSL_want(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { ssl_ref(s) }.map(|s| s.last_error) {
            Some(ERROR_WANT_WRITE) => 2,
            Some(ERROR_WANT_READ) => 3,
            _ => 1,
        }
    })
}

/// `SSL_in_init`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_in_init")]
pub unsafe extern "C" fn SSL_in_init(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(unsafe { ssl_ref(s) }.is_none_or(|s| s.handshaking()))
    })
}

/// `SSL_is_init_finished`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_is_init_finished")]
pub unsafe extern "C" fn SSL_is_init_finished(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_in_init`.
        1 - unsafe { SSL_in_init(s) }
    })
}

/// `SSL_in_before`: no handshake started.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_in_before")]
pub unsafe extern "C" fn SSL_in_before(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(unsafe { ssl_ref(s) }.is_none_or(|s| s.conn.is_none()))
    })
}

/// `SSL_key_update` (TLS 1.3): `type` 0 = no request to the peer, 1 =
/// with request.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_key_update")]
pub unsafe extern "C" fn SSL_key_update(s: *mut Ssl, typ: c_int) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return 0;
        };
        let Some(c) = &mut x.conn else {
            return 0;
        };
        // `SSL_KEY_UPDATE_NOT_REQUESTED` (0) or `SSL_KEY_UPDATE_REQUESTED`
        // (1); anything else is refused, as OpenSSL does.
        if typ != 0 && typ != 1 {
            raise_ssl(reason::INVALID_KEY_UPDATE_TYPE, c"SSL_key_update", None);
            return 0;
        }
        match on_conn!(c, |y| y.key_update(typ == 1)) {
            Ok(()) => {
                // The KeyUpdate goes out on the next flush if it cannot be sent now
                // (non-blocking transport).
                let _ = x.flush();
                1
            }
            Err(e) => {
                raise_tls(&e, c"SSL_key_update");
                0
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Per-connection settings
// ---------------------------------------------------------------------------

/// Settings of a connection.
///
/// # Safety
///
/// See [`ssl_mut`].
unsafe fn ssl_settings<'a>(p: *mut Ssl) -> Option<RefMut<'a, Settings>> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ssl_settings_pub(p) }
}

/// Settings of a connection (outside callbacks), for `SSL_CONF`.
///
/// # Safety
///
/// `p`: null or a valid connection.
pub(crate) unsafe fn ssl_settings_pub<'a>(p: *mut Ssl) -> Option<RefMut<'a, Settings>> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ssl_mut(p) }.map(|s| RefMut::map(s, |s| &mut s.s))
}

options_api!(
    SSL_set_options,
    SSL_clear_options,
    SSL_get_options,
    Ssl,
    ssl_settings
);

/// `SSL_ctrl`.
///
/// # Safety
///
/// `s`: null or a valid connection; `parg` depends on `cmd`.
#[unsafe(export_name = "opentls_libssl_SSL_ctrl")]
pub unsafe extern "C" fn SSL_ctrl(
    s: *mut Ssl,
    cmd: c_int,
    larg: c_long,
    parg: *mut c_void,
) -> c_long {
    ffi::guard(0, || {
        // OCSP responses: also during a callback (shared state).
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ocsp_ctrl`.
        if let Some(r) = unsafe { ocsp::ocsp_ctrl(s, cmd, larg, parg) } {
            return r;
        }
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            // During a callback: chain commands go to the stash.
            // SAFETY: (a)–(c) contract forwarded.
            return unsafe { hooks_v1::callback_ctrl(s, cmd, larg, parg) }.unwrap_or(0);
        };
        match cmd {
            // SAFETY: writable `int *` (macro contract).
            ocsp::CTRL_GET_PEER_SIGNATURE_NID | ocsp::CTRL_GET_SIGNATURE_NID => unsafe {
                x.sig_ctrl(cmd, parg)
            },
            CTRL_SET_TLSEXT_HOSTNAME => {
                if larg != 0 {
                    return 0;
                }
                if parg.is_null() {
                    x.host = None;
                    return 1;
                }
                // SAFETY: C string (`SSL_set_tlsext_host_name` contract).
                match unsafe { ffi::cstr(parg.cast()) } {
                    Some(n) if !n.is_empty() && n.len() <= 255 => {
                        x.host = CString::new(n).ok();
                        1
                    }
                    _ => 0,
                }
            }
            // Like OpenSSL: the group's NID.
            CTRL_GET_NEGOTIATED_GROUP => x.group().map_or(0, super::v1_info::group_nid),
            // SAFETY: contract forwarded (`parg` depends on the command).
            c if x.dtls.is_some() && dtls::is_dtls_ctrl(c) => unsafe { x.dtls_ctrl(c, larg, parg) },
            CTRL_SET_GROUPS_LIST if x.conn.is_some() => 0,
            super::ctx::CTRL_BUILD_CERT_CHAIN => {
                // SAFETY: (a)–(c) context held by the connection.
                let store =
                    unsafe { ctx_ref(x.sh().ctx.get()) }.map_or(core::ptr::null_mut(), |c| c.store);
                // SAFETY: store held by the context.
                unsafe { super::ctx::build_cert_chain(&mut x.s, store, larg) }
            }
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `settings_ctrl`.
            _ => unsafe { settings_ctrl(&mut x.s, cmd, larg, parg, c"SSL_ctrl") }.unwrap_or(0),
        }
    })
}

/// `SSL_set_verify`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_verify")]
pub unsafe extern "C" fn SSL_set_verify(s: *mut Ssl, mode: c_int, cb: crate::x509_vfy::VerifyCb) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(mut st) = unsafe { ssl_settings(s) } {
            st.verify_mode = mode;
            st.verify_cb = cb;
        }
    })
}

/// `SSL_set_verify_depth`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_verify_depth")]
pub unsafe extern "C" fn SSL_set_verify_depth(s: *mut Ssl, depth: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(mut st) = unsafe { ssl_settings(s) } {
            st.verify_depth = depth;
        }
    })
}

/// `SSL_get_verify_mode`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_verify_mode")]
pub unsafe extern "C" fn SSL_get_verify_mode(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(0, |s| s.s.verify_mode)
    })
}

/// `SSL_get_verify_result` (`X509_V_OK` = 0 as long as nothing failed).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_verify_result")]
pub unsafe extern "C" fn SSL_get_verify_result(s: *const Ssl) -> c_long {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(0, |s| s.verify_result)
    })
}

/// `SSL_set_verify_result`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_set_verify_result")]
pub unsafe extern "C" fn SSL_set_verify_result(s: *mut Ssl, v: c_long) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(mut s) = unsafe { ssl_mut(s) } {
            s.verify_result = v;
        }
    })
}

/// Sets the expected identity (`ip`: textual IP address).
///
/// # Safety
///
/// `s`: null or a valid connection; `name` null or a C string.
unsafe fn set_expected(s: *mut Ssl, name: *const c_char, ip: Option<bool>) -> c_int {
    // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(mut x) = (unsafe { ssl_mut(s) }) else {
        return 0;
    };
    // SAFETY: (a)–(b) `name`: null (refused) or a NUL-terminated C string (C
    // contract), read at most up to the `ffi` bound; (c) read only during the
    // call.
    let n = unsafe { ffi::cstr(name) };
    x.dane.hosts.clear();
    let Some(n) = n else {
        x.verify_host = None;
        return 1;
    };
    let is_ip = pki_x509::hostname::parse_ip(n).is_some();
    match ip {
        Some(want) if want != is_ip => return 0,
        _ => {}
    }
    x.verify_host = Some((n.to_vec(), is_ip));
    1
}

/// `SSL_set1_host` (deprecated in 4.0): DNS name or IP address expected in
/// the peer certificate (null: none).
///
/// # Safety
///
/// `s`: null or a valid connection; `name` null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_set1_host")]
pub unsafe extern "C" fn SSL_set1_host(s: *mut Ssl, name: *const c_char) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `set_expected`.
        unsafe { set_expected(s, name, None) }
    })
}

/// `SSL_get0_peername`: DNS name of the peer certificate that matched the
/// expected host (`SSL_set1_host`, `SSL_set1_dnsname`, `SSL_get0_param`)
/// during the last verification; null if none matched or no host was set.
/// The string belongs to the connection.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get0_peername")]
pub unsafe extern "C" fn SSL_get0_peername(s: *mut Ssl) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(core::ptr::null(), |s| {
            s.peername
                .as_ref()
                .map_or(core::ptr::null(), |n| n.as_ptr())
        })
    })
}

/// `SSL_set1_dnsname`: expected DNS name (an IP address is refused).
///
/// # Safety
///
/// See [`SSL_set1_host`].
#[unsafe(export_name = "opentls_libssl_SSL_set1_dnsname")]
pub unsafe extern "C" fn SSL_set1_dnsname(s: *mut Ssl, name: *const c_char) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `set_expected`.
        unsafe { set_expected(s, name, Some(false)) }
    })
}

/// `SSL_set1_ipaddr`: expected IP address (textual).
///
/// # Safety
///
/// See [`SSL_set1_host`].
#[unsafe(export_name = "opentls_libssl_SSL_set1_ipaddr")]
pub unsafe extern "C" fn SSL_set1_ipaddr(s: *mut Ssl, name: *const c_char) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `set_expected`.
        unsafe { set_expected(s, name, Some(true)) }
    })
}

/// `SSL_set_hostflags`: `X509_check_host` flags (no effect: partial
/// wildcards are always refused, RFC 9525).
#[unsafe(export_name = "opentls_libssl_SSL_set_hostflags")]
pub extern "C" fn SSL_set_hostflags(_s: *mut Ssl, _flags: c_uint) {
    crate::ffi::guard((), || {})
}

/// `SSL_set_alpn_protos` (0 on success).
///
/// # Safety
///
/// `s`: null or a valid connection; `p` readable for `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_set_alpn_protos")]
pub unsafe extern "C" fn SSL_set_alpn_protos(s: *mut Ssl, p: *const c_uchar, len: c_uint) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        match unsafe { ssl_settings(s) } {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `set_alpn`.
            Some(mut st) => unsafe { set_alpn(&mut st, p, len) },
            None => 1,
        }
    })
}

/// `SSL_set_ciphersuites`.
///
/// # Safety
///
/// `s`: null or a valid connection; `list`: C string.
#[unsafe(export_name = "opentls_libssl_SSL_set_ciphersuites")]
pub unsafe extern "C" fn SSL_set_ciphersuites(s: *mut Ssl, list: *const c_char) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ssl_settings`, `cstr_utf8`.
        let (Some(mut st), Some(l)) = (unsafe { ssl_settings(s) }, unsafe { ffi::cstr_utf8(list) })
        else {
            return 0;
        };
        let v = parse_ciphersuites(l);
        if v.is_empty() && !l.is_empty() {
            raise_ssl(reason::NO_CIPHER_MATCH, c"SSL_set_ciphersuites", None);
            return 0;
        }
        st.suites13 = v;
        1
    })
}

/// `SSL_set_cipher_list`.
///
/// # Safety
///
/// `s`: null or a valid connection; `list`: C string.
#[unsafe(export_name = "opentls_libssl_SSL_set_cipher_list")]
pub unsafe extern "C" fn SSL_set_cipher_list(s: *mut Ssl, list: *const c_char) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ssl_settings`, `cstr_utf8`.
        let (Some(mut st), Some(l)) = (unsafe { ssl_settings(s) }, unsafe { ffi::cstr_utf8(list) })
        else {
            return 0;
        };
        let v = parse_cipher_list(l);
        if v.is_empty() {
            raise_ssl(reason::NO_CIPHER_MATCH, c"SSL_set_cipher_list", None);
            return 0;
        }
        st.suites12 = v;
        1
    })
}

/// `SSL_use_certificate`.
///
/// # Safety
///
/// `s`: null or a valid connection; `x`: null or a valid certificate.
#[unsafe(export_name = "opentls_libssl_SSL_use_certificate")]
pub unsafe extern "C" fn SSL_use_certificate(s: *mut Ssl, x: *mut X509) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        match unsafe { ssl_settings(s) } {
            Some(mut st) if !x.is_null() => {
                // SAFETY: valid certificate (contract).
                unsafe { super::cert_slots::use_certificate(&mut st, x, c"SSL_use_certificate") }
            }
            // During a callback (certificate or `ClientHello` callback).
            // SAFETY: (a)–(c) contract forwarded.
            None if !x.is_null() => unsafe { hooks_v1::stash(s, x, core::ptr::null_mut(), None) },
            _ => 0,
        }
    })
}

/// `SSL_use_PrivateKey`.
///
/// # Safety
///
/// `s`: null or a valid connection; `k`: null or a valid key.
#[unsafe(export_name = "opentls_libssl_SSL_use_PrivateKey")]
pub unsafe extern "C" fn SSL_use_PrivateKey(s: *mut Ssl, k: *mut EvpPkey) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        match unsafe { ssl_settings(s) } {
            Some(mut st) if !k.is_null() => {
                // SAFETY: valid key (contract).
                unsafe { super::cert_slots::use_private_key(&mut st, k) }
            }
            // During a callback (certificate or `ClientHello` callback).
            // SAFETY: (a)–(c) contract forwarded.
            None if !k.is_null() => unsafe { hooks_v1::stash(s, core::ptr::null_mut(), k, None) },
            _ => 0,
        }
    })
}

/// `SSL_use_PrivateKey_file` (`typ`: `SSL_FILETYPE_PEM` or
/// `SSL_FILETYPE_ASN1`). The password callback is the one the connection
/// took from its context; no borrow is held while it runs.
///
/// # Safety
///
/// `s`: null or a valid connection; `file`: null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_use_PrivateKey_file")]
pub unsafe extern "C" fn SSL_use_PrivateKey_file(
    s: *mut Ssl,
    file: *const c_char,
    typ: c_int,
) -> c_int {
    crate::ffi::guard(0, || {
        if s.is_null() {
            return 0;
        }
        // SAFETY: (a)–(c) valid connection (contract), short borrow.
        let own = unsafe { ssl_settings(s) }.map(|st| st.passwd_cb);
        // During a callback the settings are borrowed: those of the context.
        let passwd = own.or_else(|| {
            // SAFETY: (a)–(c) valid connection (contract).
            let c = unsafe { SSL_get_SSL_CTX(s) };
            // SAFETY: (a)–(c) context referenced by the connection.
            unsafe { ctx_ref(c) }.map(|c| c.s.passwd_cb)
        });
        // SAFETY: (a)–(c) `file`: contract forwarded.
        let key = unsafe { super::ctx::read_key_file(passwd.unwrap_or((None, 0)), file, typ) };
        let Some(k) = key else {
            return 0;
        };
        // SAFETY: valid connection (contract) and key just read.
        let set = unsafe { SSL_use_PrivateKey(s, k) };
        // SAFETY: local reference released (the connection holds its own).
        unsafe { crate::pkey::EVP_PKEY_free(k) };
        set
    })
}

/// `SSL_check_private_key`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_check_private_key")]
pub unsafe extern "C" fn SSL_check_private_key(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(0, |s| check_key(&s.s, c"SSL_check_private_key"))
    })
}

/// `SSL_get_certificate` (borrowed reference).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_certificate")]
pub unsafe extern "C" fn SSL_get_certificate(s: *const Ssl) -> *mut X509 {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`, `s`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        // During the server's OCSP callback: the served certificate; during
        // the certificate callback of a client: the one it has set, or the
        // connection's.
        unsafe { ssl_ref(s) }.map_or_else(
            || {
                // SAFETY: (a) `s`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to it
                // during the call.
                unsafe { outer(s) }.map_or(core::ptr::null_mut(), |o| {
                    o.sh.v1.stashed_cert().unwrap_or_else(|| o.sh.cb_cert.get())
                })
            },
            |s| s.s.cert,
        )
    })
}

/// `SSL_get_privatekey` (borrowed reference).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_privatekey")]
pub unsafe extern "C" fn SSL_get_privatekey(s: *const Ssl) -> *mut EvpPkey {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(core::ptr::null_mut(), |s| s.s.key)
    })
}

// ---------------------------------------------------------------------------
// Negotiated information
// ---------------------------------------------------------------------------

/// Negotiated version (or the highest allowed before the handshake).
fn version_of(s: &Inner) -> Option<ProtocolVersion> {
    if s.dtls.is_some() {
        return s.dtls_tls_version();
    }
    s.conn
        .as_ref()
        .and_then(|c| on_conn!(c, |x| x.protocol_version()))
        .or_else(|| s.s.versions().first().copied())
}

/// `SSL_get_version`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_version")]
pub unsafe extern "C" fn SSL_get_version(s: *const Ssl) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { ssl_ref(s) }) else {
            return c"unknown".as_ptr();
        };
        match (version_of(&x), x.dtls.is_some()) {
            (Some(ProtocolVersion::Tls13), false) => c"TLSv1.3".as_ptr(),
            (Some(ProtocolVersion::Tls12), false) => c"TLSv1.2".as_ptr(),
            (Some(ProtocolVersion::Tls13), true) => c"DTLSv1.3".as_ptr(),
            (Some(ProtocolVersion::Tls12), true) => c"DTLSv1.2".as_ptr(),
            (None, _) => c"unknown".as_ptr(),
        }
    })
}

/// `SSL_version`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_version")]
pub unsafe extern "C" fn SSL_version(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(0, |x| match (version_of(&x), x.dtls.is_some()) {
            (Some(v), false) => c_int::from(v.to_u16()),
            (Some(ProtocolVersion::Tls13), true) => 0xfefc,
            (Some(ProtocolVersion::Tls12), true) => 0xfefd,
            (None, _) => 0,
        })
    })
}

/// `SSL_get_current_cipher`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_current_cipher")]
pub unsafe extern "C" fn SSL_get_current_cipher(s: *const Ssl) -> *const SslCipher {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }
            .and_then(|x| x.cipher_suite())
            .map_or(core::ptr::null(), cipher_of)
    })
}

/// `SSL_get0_group_name`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get0_group_name")]
pub unsafe extern "C" fn SSL_get0_group_name(s: *mut Ssl) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }
            .and_then(|s| s.group())
            .map_or(core::ptr::null(), |g| group_name(g).as_ptr())
    })
}

/// `SSL_get0_alpn_selected` (data lives with the connection).
///
/// # Safety
///
/// `s`: null or a valid connection; `data`, `len` writable.
#[unsafe(export_name = "opentls_libssl_SSL_get0_alpn_selected")]
pub unsafe extern "C" fn SSL_get0_alpn_selected(
    s: *const Ssl,
    data: *mut *const c_uchar,
    len: *mut c_uint,
) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        // Pointer to the connection's data (lives with it).
        let (ptr, n) = unsafe { ssl_ref(s) }
            .and_then(|s| {
                s.alpn()
                    .map(|p| (p.as_ptr(), c_uint::try_from(p.len()).unwrap_or(0)))
            })
            .unwrap_or((core::ptr::null(), 0));
        // SAFETY: (a) `data`: nullness tested by `ffi::set`, unaligned write;
        // (b) writable for one value (C contract); (c) exclusive during the
        // call.
        unsafe { ffi::set(data, ptr) };
        // SAFETY: (a) `len`: nullness tested by `ffi::set`, unaligned write;
        // (b) writable for one value (C contract); (c) exclusive during the
        // call.
        unsafe { ffi::set(len, n) };
    })
}

/// `SSL_get_servername`: name sent (client) or received (server).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_servername")]
pub unsafe extern "C" fn SSL_get_servername(s: *const Ssl, typ: c_int) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(o) = (unsafe { outer(s) }) else {
            return core::ptr::null();
        };
        if typ != 0 {
            return core::ptr::null();
        }
        if o.sh.role.get() == Role::Server {
            // Published by the resolver as soon as the ClientHello is processed; the
            // string lives until the end of the connection.
            if o.sh.servername.try_borrow().is_ok_and(|n| n.is_none())
                && let Ok(x) = o.inner.try_borrow()
                && let Some(Conn::Server(srv)) = &x.conn
                && let Some(n) = srv.server_name()
            {
                // Resumption: the resolver was not called.
                *o.sh.servername.borrow_mut() = CString::new(n).ok();
            }
            return o
                .sh
                .servername
                .try_borrow()
                .ok()
                .and_then(|n| n.as_ref().map(|c| c.as_ptr()))
                .unwrap_or(core::ptr::null());
        }
        o.inner
            .try_borrow()
            .ok()
            .and_then(|x| x.host.as_ref().map(|h| h.as_ptr()))
            .unwrap_or(core::ptr::null())
    })
}

/// `SSL_get_servername_type` (0 = `host_name`, -1 without a name).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_servername_type")]
pub unsafe extern "C" fn SSL_get_servername_type(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_get_servername`.
        if unsafe { SSL_get_servername(s, 0) }.is_null() {
            -1
        } else {
            0
        }
    })
}

/// `SSL_session_reused`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_session_reused")]
pub unsafe extern "C" fn SSL_session_reused(s: *const Ssl) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(unsafe { ssl_ref(s) }.is_some_and(|s| s.resumed()))
    })
}

/// `SSL_get0_peer_certificate` (borrowed reference).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get0_peer_certificate")]
pub unsafe extern "C" fn SSL_get0_peer_certificate(s: *const Ssl) -> *mut X509 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }.map_or(core::ptr::null_mut(), |s| {
            s.peer_x509()
                .first()
                .copied()
                .unwrap_or(core::ptr::null_mut())
        })
    })
}

/// `SSL_get1_peer_certificate` (reference taken).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get1_peer_certificate")]
pub unsafe extern "C" fn SSL_get1_peer_certificate(s: *const Ssl) -> *mut X509 {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_get0_peer_certificate`.
        let x = unsafe { SSL_get0_peer_certificate(s) };
        // SAFETY: certificate held by the connection (null accepted).
        unsafe { X509_up_ref(x) };
        x
    })
}

/// `SSL_get_peer_cert_chain`: received chain (server side, without the
/// client certificate, like OpenSSL); borrowed stack.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_peer_cert_chain")]
pub unsafe extern "C" fn SSL_get_peer_cert_chain(s: *const Ssl) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { ssl_ref(s) }) else {
            return core::ptr::null_mut();
        };
        let certs = x.peer_x509().clone();
        if certs.is_empty() {
            return core::ptr::null_mut();
        }
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let server = unsafe { outer(s) }.is_some_and(|o| o.sh.role.get() == Role::Server);
        let skip = usize::from(server);
        let st = crate::stack::new_stack();
        for &c in certs.iter().skip(skip) {
            // SAFETY: fresh stack; certificate held by the connection.
            unsafe { crate::stack::OPENSSL_sk_push(st, c.cast()) };
        }
        let old = core::mem::replace(&mut *x.peer_stack.borrow_mut(), st);
        // SAFETY: old owned stack (borrowed elements).
        unsafe { crate::stack::OPENSSL_sk_free(old) };
        st
    })
}

/// `SSL_get1_session` (reference taken; session without ticket if none was
/// received).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get1_session")]
pub unsafe extern "C" fn SSL_get1_session(s: *mut Ssl) -> *mut SslSession {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_get_session`.
        let p = unsafe { SSL_get_session(s) };
        // SAFETY: session held by the connection (null accepted).
        unsafe { super::session::SSL_SESSION_up_ref(p) };
        p
    })
}

/// `SSL_get_session` (borrowed reference).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_session")]
pub unsafe extern "C" fn SSL_get_session(s: *mut Ssl) -> *mut SslSession {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        // Server: the session created or resumed by the cache
        // (`session_cache.rs`), also during a callback.
        // SAFETY: (a)–(c) null or a valid connection, shared access.
        let Some(o) = (unsafe { outer(s) }) else {
            return core::ptr::null_mut();
        };
        let sess = hooks_v1::server_session(o);
        let sess = if sess.is_null() {
            // SAFETY: as above, exclusive borrow for the call.
            let Some(mut x) = (unsafe { ssl_mut(s) }) else {
                return core::ptr::null_mut();
            };
            let connected = x.conn.as_ref().is_some_and(|c| !c.r().is_handshaking());
            if x.session.is_null() && connected {
                x.session = new_session(None, x.cipher_suite(), x.verify_result);
                super::mfl::stamp(x.session, x.negotiated_mfl());
            }
            x.session
        } else {
            sess
        };
        // The peer's raw key, for `SSL_SESSION_get0_peer_rpk`.
        rpk::note_session(o, sess);
        sess
    })
}

/// `SSL_set_session`: session to resume (copy of its ticket).
///
/// # Safety
///
/// `s`: null or a valid connection; `sess`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_set_session")]
pub unsafe extern "C" fn SSL_set_session(s: *mut Ssl, sess: *mut SslSession) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { ssl_mut(s) }) else {
            return 0;
        };
        // SAFETY: (a) `sess`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        x.session_in = unsafe { session(sess) }
            .filter(|r| r.resumable())
            .and_then(|r| r.inner.as_ref().map(|i| (i.duplicate(), r.verify_result)));
        // SAFETY: (a)–(c) null or a valid session (contract).
        unsafe { x.v1.offer(sess) };
        1
    })
}

/// Largest exporter output: `255 × 48` (HKDF-Expand bound for SHA-384, the
/// largest TLS 1.3 hash).
const MAX_EXPORT_LEN: usize = 255 * 48;

/// `SSL_export_keying_material` (RFC 8446 §7.5, RFC 5705).
///
/// # Safety
///
/// `s`: null or a valid connection; buffers valid over their lengths.
#[unsafe(export_name = "opentls_libssl_SSL_export_keying_material")]
pub unsafe extern "C" fn SSL_export_keying_material(
    s: *mut Ssl,
    out: *mut c_uchar,
    olen: usize,
    label: *const c_char,
    llen: usize,
    context: *const c_uchar,
    contextlen: usize,
    use_context: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = (unsafe { ssl_ref(s) }) else {
            return 0;
        };
        // SAFETY: (a) `ffi::bytes` refuses a null `label.cast()` with a
        // non-zero length, alignment 1; (b) `label.cast()` readable over `llen`
        // bytes (C contract); (c) read only, not modified during the call.
        let Some(label) = (unsafe { ffi::bytes(label.cast(), llen) }) else {
            return 0;
        };
        // SAFETY: (a) `ffi::bytes` refuses a null `context` with a non-zero
        // length, alignment 1; (b) `context` readable over `contextlen` bytes
        // (C contract); (c) read only, not modified during the call.
        let Some(ctx) = (unsafe { ffi::bytes(context, contextlen) }) else {
            return 0;
        };
        let Some(c) = &x.conn else {
            return 0;
        };
        // Anti-DoS cap before allocating: beyond the TLS 1.3 HKDF bound
        // (255 × the largest hash, SHA-384), OpenSSL's HKDF fails with
        // `ERR_R_INTERNAL_ERROR`; the same bound applies to hardened TLS 1.2.
        if olen > MAX_EXPORT_LEN {
            raise_ssl(
                crate::err::reason::INTERNAL_ERROR,
                c"SSL_export_keying_material",
                Some("exporter output length too large"),
            );
            return 0;
        }
        // Keying material is secret: wiped when dropped.
        let mut buf = SecretBytes::zeroed(olen);
        let r = on_conn!(c, |y| y.export_keying_material(
            label,
            (use_context != 0).then_some(ctx),
            buf.expose_secret_mut()
        ));
        match r {
            Ok(()) => {
                // SAFETY: (a) `out` nullness checked by `ffi::write`,
                // alignment 1; (b) writable over `olen` bytes (C contract),
                // `buf.len() == olen`; (c) `buf` is an internal buffer, no
                // overlap with `out`.
                c_int::from(unsafe { ffi::write(out, buf.expose_secret()) })
            }
            Err(e) => {
                raise_tls(&e, c"SSL_export_keying_material");
                0
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tls_proto::alert::AlertDescription as A;

    #[test]
    fn verification_error_alerts() {
        // As OpenSSL's ssl_x509err2alert.
        assert_eq!(x509_alert(20), A::UnknownCa); // unable to get local issuer
        assert_eq!(x509_alert(10), A::CertificateExpired);
        assert_eq!(x509_alert(23), A::CertificateRevoked);
        assert_eq!(x509_alert(7), A::DecryptError);
        assert_eq!(x509_alert(26), A::UnsupportedCertificate);
        assert_eq!(x509_alert(62), A::BadCertificate); // hostname mismatch
        assert_eq!(x509_alert(50), A::HandshakeFailure);
        assert_eq!(x509_alert(1000), A::CertificateUnknown);
    }

    #[test]
    fn export_cap_matches_hkdf_limit() {
        // TLS 1.3 exporter: HKDF-Expand-Label output ≤ 255 · hash length,
        // SHA-384 being the largest.
        assert_eq!(MAX_EXPORT_LEN, 255 * 48);
    }
}
