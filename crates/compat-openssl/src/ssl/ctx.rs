//! `SSL_CTX`: settings shared by connections (≈ `tls-proto` configurations,
//! built when each `SSL` is created).
//!
//! Settings are copied by `SSL_new` (like OpenSSL); an `SSL` keeps a
//! reference to its context for the trust store and the ticket key.

use super::{
    Role, SslMethod, TLS1_2_VERSION, TLS1_3_VERSION, default_groups, default_suites,
    parse_alpn_wire, parse_groups, prohibited_version, raise_ssl, reason, suite_by_name,
};
use crate::bio::Bio;
use crate::ffi;
use crate::pkey::{EVP_PKEY_free, EVP_PKEY_up_ref, EvpPkey};
use crate::stack::Stack;
use crate::x509::{
    X509, X509_NAME_dup, X509_NAME_free, X509_free, X509_get_subject_name, X509_up_ref,
};
use crate::x509_vfy::{Store, VerifyCb, X509_STORE_free, X509_STORE_new};
use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use tls_proto::kx::NamedGroup;
use tls_proto::suites::{CipherSuite, ProtocolVersion};
use tls_proto::ticket::AeadTicketer;

/// `SSL_CTRL_EXTRA_CHAIN_CERT`.
const CTRL_EXTRA_CHAIN_CERT: c_int = 14;
/// `SSL_CTRL_CHAIN`.
pub(crate) const CTRL_CHAIN: c_int = 88;
/// `SSL_CTRL_CHAIN_CERT`.
pub(crate) const CTRL_CHAIN_CERT: c_int = 89;
/// `SSL_CTRL_SET_CHAIN_CERT_STORE`.
pub(crate) const CTRL_SET_CHAIN_CERT_STORE: c_int = 107;
/// `SSL_CTRL_GET_CHAIN_CERT_STORE`.
const CTRL_GET_CHAIN_CERT_STORE: c_int = 138;
/// `SSL_CTRL_MODE`.
pub(crate) const CTRL_MODE: c_int = 33;
/// `SSL_CTRL_SET_SESS_CACHE_MODE`.
const CTRL_SET_SESS_CACHE_MODE: c_int = 44;
/// `SSL_CTRL_GET_SESS_CACHE_MODE`.
const CTRL_GET_SESS_CACHE_MODE: c_int = 45;
/// `SSL_CTRL_CLEAR_MODE`.
pub(crate) const CTRL_CLEAR_MODE: c_int = 78;
/// `SSL_CTRL_SET_GROUPS_LIST`.
pub(crate) const CTRL_SET_GROUPS_LIST: c_int = 92;
/// `SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB`.
const CTRL_SET_TLSEXT_STATUS_REQ_CB: c_int = 63;
/// `SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG`.
const CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG: c_int = 64;
/// `SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE`.
const CTRL_SET_TLSEXT_STATUS_REQ_TYPE: c_int = 65;
/// `SSL_CTRL_GET_TLSEXT_STATUS_REQ_TYPE`.
const CTRL_GET_TLSEXT_STATUS_REQ_TYPE: c_int = 127;
/// `SSL_CTRL_GET_TLSEXT_STATUS_REQ_CB`.
const CTRL_GET_TLSEXT_STATUS_REQ_CB: c_int = 128;
/// `SSL_CTRL_GET_TLSEXT_STATUS_REQ_CB_ARG`.
const CTRL_GET_TLSEXT_STATUS_REQ_CB_ARG: c_int = 129;
/// `SSL_OP_CIPHER_SERVER_PREFERENCE`.
pub(crate) const OP_CIPHER_SERVER_PREFERENCE: u64 = 1 << 22;
/// `SSL_CTRL_SET_MIN_PROTO_VERSION`.
pub(crate) const CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
/// `SSL_CTRL_SET_MAX_PROTO_VERSION`.
pub(crate) const CTRL_SET_MAX_PROTO_VERSION: c_int = 124;
/// `SSL_CTRL_GET_MIN_PROTO_VERSION`.
pub(crate) const CTRL_GET_MIN_PROTO_VERSION: c_int = 130;
/// `SSL_CTRL_GET_MAX_PROTO_VERSION`.
pub(crate) const CTRL_GET_MAX_PROTO_VERSION: c_int = 131;

/// `SSL_OP_NO_TICKET`.
pub(crate) const OP_NO_TICKET: u64 = 1 << 14;
/// `SSL_OP_NO_TLSv1_2`.
pub(crate) const OP_NO_TLSV1_2: u64 = 1 << 27;
/// `SSL_OP_NO_TLSv1_3`.
pub(crate) const OP_NO_TLSV1_3: u64 = 1 << 29;
/// `SSL_OP_IGNORE_UNEXPECTED_EOF`.
pub(crate) const OP_IGNORE_UNEXPECTED_EOF: u64 = 1 << 7;
/// Options set by default by OpenSSL 4.0 (`SSL_OP_ENABLE_MIDDLEBOX_COMPAT`,
/// `SSL_OP_NO_COMPRESSION`).
const DEFAULT_OPTIONS: u64 = (1 << 20) | (1 << 17);

/// `SSL_VERIFY_PEER`.
pub(crate) const VERIFY_PEER: c_int = 1;
/// `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`.
pub(crate) const VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 2;

/// `SSL_FILETYPE_PEM`.
const FILETYPE_PEM: c_int = 1;
/// `SSL_FILETYPE_ASN1`.
const FILETYPE_ASN1: c_int = 2;

/// Server ALPN callback (`SSL_CTX_set_alpn_select_cb`).
pub type AlpnSelectCb = Option<
    unsafe extern "C" fn(
        *mut super::conn::Ssl,
        *mut *const c_uchar,
        *mut c_uchar,
        *const c_uchar,
        c_uint,
        *mut c_void,
    ) -> c_int,
>;

/// Settings copied from the context into each connection.
pub(crate) struct Settings {
    /// Requested minimum version (0: default).
    pub(crate) min: c_long,
    /// Requested maximum version (0: default).
    pub(crate) max: c_long,
    /// `SSL_OP_*`.
    pub(crate) options: u64,
    /// `SSL_MODE_*`.
    pub(crate) mode: c_long,
    /// Suites TLS 1.3 (`SSL_CTX_set_ciphersuites`).
    pub(crate) suites13: Vec<CipherSuite>,
    /// Suites TLS 1.2 (`SSL_CTX_set_cipher_list`).
    pub(crate) suites12: Vec<CipherSuite>,
    /// Groups.
    pub(crate) groups: Vec<NamedGroup>,
    /// Initial key shares (TLS 1.3 client).
    pub(crate) shares: Vec<NamedGroup>,
    /// `SSL_VERIFY_*`.
    pub(crate) verify_mode: c_int,
    /// Verification callback.
    pub(crate) verify_cb: VerifyCb,
    /// Maximum depth (-1: default).
    pub(crate) verify_depth: c_int,
    /// Offered ALPN (client).
    pub(crate) alpn: Vec<Vec<u8>>,
    /// ALPN callback (server) and its argument.
    pub(crate) alpn_cb: (AlpnSelectCb, usize),
    /// Certificate (one reference).
    pub(crate) cert: *mut X509,
    /// Intermediate certificates (one reference each).
    pub(crate) chain: Vec<*mut X509>,
    /// Store used to build the chain (`SSL_CTX_set1_chain_cert_store`;
    /// one reference, null: the context's trust store).
    pub(crate) chain_store: *mut Store,
    /// Private key (one reference).
    pub(crate) key: *mut EvpPkey,
    /// Tickets issued per connection (server).
    pub(crate) num_tickets: usize,
    /// Early data advertised in tickets (server; 0: no 0-RTT, OpenSSL's
    /// default).
    pub(crate) max_early_data: u32,
    /// Early data accepted per connection (server).
    pub(crate) recv_max_early_data: u32,
    /// External PSK callbacks (TLS 1.3).
    pub(crate) psk: PskCallbacks,
    /// ECH store (`SSL_CTX_set1_echstore`, `SSL_set1_ech_config_list`).
    pub(crate) ech: Option<super::ech::EchStore>,
    /// DTLS (`DTLS_*` method): DTLS versions.
    pub(crate) dtls: bool,
    /// OCSP stapling requested (`TLSEXT_STATUSTYPE_ocsp`, -1: no).
    pub(crate) status_type: c_long,
    /// Offered signature schemes (`SSL_CTX_set1_sigalgs_list`).
    pub(crate) sigalgs: Option<Vec<tls_proto::sigs::SignatureScheme>>,
    /// Schemes requested from the client in the server's
    /// `CertificateRequest` (`SSL_CTX_set1_client_sigalgs_list`; failing
    /// that, `sigalgs`, as OpenSSL does).
    pub(crate) client_sigalgs: Option<Vec<tls_proto::sigs::SignatureScheme>>,
    /// Client certificate callback (`SSL_CTX_set_client_cert_cb`).
    pub(crate) client_cert_cb: ClientCertCb,
    /// PEM password callback and its argument (address), for encrypted
    /// private key files (`SSL_CTX_set_default_passwd_cb(_userdata)`).
    pub(crate) passwd_cb: (crate::pem::PemPasswordCb, usize),
    /// Server 0-RTT veto (`SSL_CTX_set_allow_early_data_cb`) and its
    /// argument (address).
    pub(crate) allow_early_data_cb: (super::conn::AllowEarlyDataCb, usize),
    /// v1 target programs settings (`v1.rs`).
    pub(crate) v1: super::v1::SettingsV1,
    /// Client: offer post-handshake authentication
    /// (`SSL_CTX_set_post_handshake_auth`).
    pub(crate) post_handshake_auth: bool,
    /// Certificate type lists (RFC 7250, `SSL_CTX_set1_*_cert_type`).
    pub(crate) rpk: super::conn::RpkSettings,
    /// Client: `max_fragment_length` code requested
    /// (`SSL_CTX_set_tlsext_max_fragment_length`; 0: disabled).
    pub(crate) max_fragment_len: u8,
    /// Certificate Transparency (`SSL_CTX_enable_ct`, serverinfo SCTs).
    pub(crate) ct: super::conn::CtSettings,
    /// Certificate / key pairs of the other key types (OpenSSL's
    /// per-type slots; `cert` / `key` hold the current one).
    pub(crate) slots: super::cert_slots::Parked,
    /// Certified key built from `cert`, `chain`, `key` and `sigalgs`
    /// (shared with the clones: the context and its connections).
    pub(crate) certified_cache: super::cert_cache::CertCache,
}

/// `client_cert_cb` of `SSL_CTX_set_client_cert_cb`.
pub type ClientCertCb =
    Option<unsafe extern "C" fn(*mut super::conn::Ssl, *mut *mut X509, *mut *mut EvpPkey) -> c_int>;

/// External PSK callbacks (`SSL_CTX_set_psk_*_callback`).
#[derive(Clone, Copy, Default)]
pub(crate) struct PskCallbacks {
    /// Client: PSK session to offer.
    pub(crate) use_session: PskUseSessionCb,
    /// Server: PSK session for a received identity.
    pub(crate) find_session: PskFindSessionCb,
    /// Client, legacy interface (raw identity and key).
    pub(crate) client: PskClientCb,
    /// Server, legacy interface.
    pub(crate) server: PskServerCb,
}

impl PskCallbacks {
    /// At least one server callback set (certificate then optional).
    pub(crate) const fn server_side(&self) -> bool {
        self.find_session.is_some() || self.server.is_some()
    }
}

/// `SSL_psk_use_session_cb_func`.
pub type PskUseSessionCb = Option<
    unsafe extern "C" fn(
        *mut super::conn::Ssl,
        *const c_void,
        *mut *const c_uchar,
        *mut usize,
        *mut *mut super::session::SslSession,
    ) -> c_int,
>;
/// `SSL_psk_find_session_cb_func`.
pub type PskFindSessionCb = Option<
    unsafe extern "C" fn(
        *mut super::conn::Ssl,
        *const c_uchar,
        usize,
        *mut *mut super::session::SslSession,
    ) -> c_int,
>;
/// `SSL_psk_client_cb_func`.
pub type PskClientCb = Option<
    unsafe extern "C" fn(
        *mut super::conn::Ssl,
        *const c_char,
        *mut c_char,
        c_uint,
        *mut c_uchar,
        c_uint,
    ) -> c_uint,
>;
/// `SSL_psk_server_cb_func`.
pub type PskServerCb = Option<
    unsafe extern "C" fn(*mut super::conn::Ssl, *const c_char, *mut c_uchar, c_uint) -> c_uint,
>;

impl Settings {
    /// OpenSSL 4.0 default settings, restricted to the active core.
    fn new() -> Self {
        let suites = default_suites();
        let (groups, shares) = default_groups();
        Self {
            min: 0,
            max: 0,
            options: DEFAULT_OPTIONS,
            mode: 4, // SSL_MODE_AUTO_RETRY
            suites13: suites
                .iter()
                .copied()
                .filter(|s| s.version() == ProtocolVersion::Tls13)
                .collect(),
            suites12: suites
                .into_iter()
                .filter(|s| s.version() == ProtocolVersion::Tls12)
                .collect(),
            groups,
            shares,
            verify_mode: 0,
            verify_cb: None,
            verify_depth: -1,
            alpn: Vec::new(),
            alpn_cb: (None, 0),
            cert: core::ptr::null_mut(),
            chain: Vec::new(),
            chain_store: core::ptr::null_mut(),
            key: core::ptr::null_mut(),
            num_tickets: 2,
            max_early_data: 0,
            recv_max_early_data: RECV_MAX_EARLY_DATA,
            psk: PskCallbacks::default(),
            ech: None,
            dtls: false,
            status_type: -1,
            sigalgs: None,
            client_sigalgs: None,
            client_cert_cb: None,
            passwd_cb: (None, 0),
            allow_early_data_cb: (None, 0),
            v1: super::v1::SettingsV1::default(),
            post_handshake_auth: false,
            rpk: super::conn::RpkSettings::default(),
            max_fragment_len: 0,
            ct: super::conn::CtSettings::default(),
            slots: super::cert_slots::Parked::default(),
            certified_cache: super::cert_cache::CertCache::default(),
        }
    }

    /// Versions actually allowed (policy: TLS 1.2 only on explicit request,
    /// decisions.md §1.18).
    pub(crate) fn versions(&self) -> Vec<ProtocolVersion> {
        let min = match (self.min, self.max) {
            (0, m) if m == TLS1_2_VERSION => TLS1_2_VERSION,
            (0, _) => TLS1_3_VERSION,
            (m, _) => m,
        };
        let max = match self.max {
            0 => TLS1_3_VERSION,
            m => m,
        };
        let mut v = Vec::new();
        if (min..=max).contains(&TLS1_3_VERSION) && self.options & OP_NO_TLSV1_3 == 0 {
            v.push(ProtocolVersion::Tls13);
        }
        if (min..=max).contains(&TLS1_2_VERSION) && self.options & OP_NO_TLSV1_2 == 0 {
            v.push(ProtocolVersion::Tls12);
        }
        v
    }

    /// What a connection takes from the context `new` it is switched to
    /// from `old` (`SSL_set_SSL_CTX`): OpenSSL's `CERT` (certificates, keys,
    /// chains, certificate callback, signature algorithms), the ALPN
    /// callback, and the suites when the connection has none of its own.
    pub(crate) fn adopt(&mut self, old: &Self, new: &Self) {
        use core::mem::swap;
        let mut n = new.clone();
        if self.suites13 == old.suites13 {
            swap(&mut self.suites13, &mut n.suites13);
        }
        if self.suites12 == old.suites12 {
            swap(&mut self.suites12, &mut n.suites12);
        }
        self.alpn_cb = n.alpn_cb;
        self.v1.cert_cb = n.v1.cert_cb;
        swap(&mut self.sigalgs, &mut n.sigalgs);
        swap(&mut self.client_sigalgs, &mut n.client_sigalgs);
        // References exchanged: those replaced are released with `n`.
        swap(&mut self.cert, &mut n.cert);
        swap(&mut self.chain, &mut n.chain);
        swap(&mut self.chain_store, &mut n.chain_store);
        swap(&mut self.key, &mut n.key);
        swap(&mut self.slots, &mut n.slots);
        swap(&mut self.certified_cache, &mut n.certified_cache);
    }

    /// Replaces the certificate (reference taken).
    ///
    /// # Safety
    ///
    /// `x`: valid certificate.
    pub(crate) unsafe fn set_cert(&mut self, x: *mut X509) {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_up_ref`.
        unsafe { X509_up_ref(x) };
        // SAFETY: reference held by the settings.
        unsafe { X509_free(self.cert) };
        self.cert = x;
    }

    /// Replaces the key (reference taken).
    ///
    /// # Safety
    ///
    /// `k`: valid key.
    pub(crate) unsafe fn set_key(&mut self, k: *mut EvpPkey) {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_PKEY_up_ref`.
        unsafe { EVP_PKEY_up_ref(k) };
        // SAFETY: reference held by the settings.
        unsafe { EVP_PKEY_free(self.key) };
        self.key = k;
    }
}

impl Clone for Settings {
    fn clone(&self) -> Self {
        for &c in core::iter::once(&self.cert).chain(&self.chain) {
            // SAFETY: references held by `self` (null accepted).
            unsafe { X509_up_ref(c) };
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_PKEY_up_ref`.
        unsafe { EVP_PKEY_up_ref(self.key) };
        Self {
            min: self.min,
            max: self.max,
            options: self.options,
            mode: self.mode,
            suites13: self.suites13.clone(),
            suites12: self.suites12.clone(),
            groups: self.groups.clone(),
            shares: self.shares.clone(),
            verify_mode: self.verify_mode,
            verify_cb: self.verify_cb,
            verify_depth: self.verify_depth,
            alpn: self.alpn.clone(),
            alpn_cb: self.alpn_cb,
            cert: self.cert,
            chain: self.chain.clone(),
            chain_store: {
                // SAFETY: store held by `self` (null accepted).
                unsafe { crate::x509_vfy::X509_STORE_up_ref(self.chain_store) };
                self.chain_store
            },
            key: self.key,
            num_tickets: self.num_tickets,
            max_early_data: self.max_early_data,
            recv_max_early_data: self.recv_max_early_data,
            psk: self.psk,
            ech: self.ech.clone(),
            dtls: self.dtls,
            status_type: self.status_type,
            sigalgs: self.sigalgs.clone(),
            client_sigalgs: self.client_sigalgs.clone(),
            client_cert_cb: self.client_cert_cb,
            passwd_cb: self.passwd_cb,
            allow_early_data_cb: self.allow_early_data_cb,
            v1: self.v1.clone(),
            post_handshake_auth: self.post_handshake_auth,
            rpk: self.rpk.clone(),
            max_fragment_len: self.max_fragment_len,
            ct: self.ct.clone(),
            slots: self.slots.clone(),
            certified_cache: self.certified_cache.clone(),
        }
    }
}

impl Drop for Settings {
    fn drop(&mut self) {
        // SAFETY: reference held by the settings (null accepted).
        unsafe { X509_STORE_free(self.chain_store) };
        for &c in core::iter::once(&self.cert).chain(&self.chain) {
            // SAFETY: references held by the settings.
            unsafe { X509_free(c) };
        }
        // SAFETY: (a)–(b) `self.key`: null or allocated by the matching
        // constructor and not yet freed (C contract); (c) ownership handed
        // over, not used afterwards.
        unsafe { EVP_PKEY_free(self.key) };
    }
}

/// Server name callback (`SSL_CTX_set_tlsext_servername_callback`).
pub type ServernameCb =
    Option<unsafe extern "C" fn(*mut super::conn::Ssl, *mut c_int, *mut c_void) -> c_int>;

/// Info callback (`SSL_CTX_set_info_callback`).
pub type InfoCb = Option<unsafe extern "C" fn(*const super::conn::Ssl, c_int, c_int)>;

/// Secret log callback (`SSL_CTX_keylog_cb_func`).
pub type KeylogCb = Option<unsafe extern "C" fn(*const super::conn::Ssl, *const core::ffi::c_char)>;

/// `SSL_CTRL_SET_TLSEXT_SERVERNAME_CB` (`SSL_CTX_callback_ctrl`).
const CTRL_SET_TLSEXT_SERVERNAME_CB: c_int = 53;
/// `SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG`.
const CTRL_SET_TLSEXT_SERVERNAME_ARG: c_int = 54;

/// `SSL_CTX`.
pub struct SslCtx {
    /// References.
    refs: AtomicU32,
    /// Application data.
    ex: crate::ex_data::Attached,
    /// Server name callback and its argument (address).
    pub(crate) servername_cb: (ServernameCb, usize),
    /// Info callback.
    pub(crate) info_cb: InfoCb,
    /// Secret log (debugging; none by default).
    pub(crate) keylog_cb: KeylogCb,
    /// Role imposed by the method.
    pub(crate) role: Role,
    /// Settings.
    pub(crate) s: Settings,
    /// Trust store (one reference).
    pub(crate) store: *mut Store,
    /// Server ticket key (per context).
    pub(crate) ticketer: Option<Arc<AeadTicketer>>,
    /// 0-RTT anti-replay registry (QUIC, `SSL_set_quic_tls_early_data_enabled`):
    /// a ticket serves for 0-RTT only once (RFC 8446 §8.1).
    pub(crate) anti_replay: Arc<tls_proto::ticket::StrikeRegister>,
    /// `SSL_SESS_CACHE_*`.
    pub(crate) sess_cache_mode: c_long,
    /// OCSP callback (`SSL_CTX_set_tlsext_status_cb`) and its argument.
    pub(crate) status_cb: (super::conn::StatusCb, usize),
    /// Acceptable client CA names (`SSL_CTX_set_client_CA_list`): owned
    /// `STACK_OF(X509_NAME)` (empty when created).
    pub(crate) client_ca: *mut Stack,
    /// v1 target programs state: session cache, callbacks (`v1.rs`).
    pub(crate) v1: super::v1::CtxV1,
    /// Certificate Transparency log store (owned, never null after
    /// `SSL_CTX_new` unless allocation failed).
    pub(crate) ctlog_store: *mut crate::ct::CtLogStore,
    /// DANE matching types and flags (`SSL_CTX_dane_*`).
    pub(crate) dane: super::conn::dane::CtxDane,
}

impl Drop for SslCtx {
    fn drop(&mut self) {
        let me: *mut Self = self;
        // Like `SSL_CTX_flush_sessions(ctx, 0)` in `SSL_CTX_free`: the
        // remove callback sees each cached session.
        super::session_cache::flush(self, me, true);
        self.ex.release(me.cast());
        // SAFETY: reference held by the context.
        unsafe { X509_STORE_free(self.store) };
        // SAFETY: store owned by the context (null accepted).
        unsafe { crate::ct::CTLOG_STORE_free(self.ctlog_store) };
        // SAFETY: stack and names owned by the context, not used afterwards.
        unsafe { free_name_stack(self.client_ca) };
    }
}

/// Frees a `STACK_OF(X509_NAME)` and its names.
///
/// # Safety
///
/// `st`: null or a valid stack of `X509_NAME` owned by the caller, not used
/// afterwards.
pub(crate) unsafe fn free_name_stack(st: *mut Stack) {
    // SAFETY: (a)–(c) contract forwarded: null or valid stack.
    if let Some(list) = unsafe { crate::stack::stack(st) } {
        for &n in list.items() {
            // SAFETY: (a) null accepted; (b) each element is an `X509_NAME`
            // owned by the stack; (c) freed once, the stack is freed next.
            unsafe { X509_NAME_free(n.cast()) };
        }
    }
    // SAFETY: stack created by `OPENSSL_sk_*`, elements already freed.
    unsafe { crate::stack::OPENSSL_sk_free(st) };
}

/// `SSL_CTX *` → `&mut SslCtx`.
///
/// # Safety
///
/// `p`: null or a valid context, with no other access during `'a`.
pub(crate) unsafe fn ctx_mut<'a>(p: *mut SslCtx) -> Option<&'a mut SslCtx> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// `SSL_CTX *` → `&SslCtx`.
///
/// # Safety
///
/// `p`: null or a valid context.
pub(crate) unsafe fn ctx_ref<'a>(p: *const SslCtx) -> Option<&'a SslCtx> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// Takes a reference on a context.
///
/// # Safety
///
/// `p`: valid context.
pub(crate) unsafe fn up_ref(p: *mut SslCtx) {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    if let Some(c) = unsafe { ctx_ref(p) } {
        c.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Rotation period of the internal ticket key of a context (s): the
/// longest ticket lifetime, 7 days.
const TICKET_KEY_ROTATION: u32 = 604_800;

/// `SSL_CTX_new`.
///
/// # Safety
///
/// `meth`: null or a method of this module.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_new")]
pub unsafe extern "C" fn SSL_CTX_new(meth: *const SslMethod) -> *mut SslCtx {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // Like OpenSSL: `SSL_CTX_new` initialises libssl.
        crate::err::load_ssl_strings();
        ffi::guard(core::ptr::null_mut(), || {
            // SAFETY: static methods of this module (contract).
            let Some(m) = (unsafe { meth.as_ref() }) else {
                raise_ssl(
                    crate::err::reason::PASSED_NULL_PARAMETER,
                    c"SSL_CTX_new_ex",
                    None,
                );
                return core::ptr::null_mut();
            };
            // Internal ticket key, rotated automatically by `tls-proto`
            // every 7 days (previous key kept 7 more days): longer than any
            // session timeout (clamped to 7 days), so a ticket stays
            // valid until its own expiry whatever `SSL_CTX_set_timeout`
            // says. Unused once the application installs its ticket key
            // callback (it controls the rotation then).
            let ticketer = AeadTicketer::new(TICKET_KEY_ROTATION).ok().map(Arc::new);
            let p = ffi::into_raw(SslCtx {
                refs: AtomicU32::new(1),
                ex: crate::ex_data::Attached::empty(crate::ex_data::CLASS_SSL_CTX),
                servername_cb: (None, 0),
                info_cb: None,
                keylog_cb: None,
                role: m.role,
                s: {
                    let mut s = Settings::new();
                    s.dtls = m.dtls;
                    s
                },
                store: X509_STORE_new(),
                ticketer,
                anti_replay: Arc::new(tls_proto::ticket::StrikeRegister::new(1 << 16)),
                sess_cache_mode: 2, // SSL_SESS_CACHE_SERVER
                status_cb: (None, 0),
                // Empty list, as OpenSSL (never null before a `set`).
                client_ca: crate::stack::new_stack(),
                v1: super::v1::CtxV1::new(),
                ctlog_store: crate::ct::CTLOG_STORE_new(),
                dane: super::conn::dane::CtxDane::default(),
            });
            // SAFETY: fresh context; application `new_func` callbacks.
            if let Some(c) = unsafe { ctx_mut(p) } {
                c.ex.created(p.cast());
            }
            p
        })
    })
}

/// `SSL_CTX_new_ex` (library context and properties ignored: a single
/// provider).
///
/// # Safety
///
/// See [`SSL_CTX_new`].
#[unsafe(export_name = "opentls_libssl_SSL_CTX_new_ex")]
pub unsafe extern "C" fn SSL_CTX_new_ex(
    _libctx: *mut c_void,
    _propq: *const c_char,
    meth: *const SslMethod,
) -> *mut SslCtx {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_CTX_new`.
        unsafe { SSL_CTX_new(meth) }
    })
}

/// `SSL_CTX_free` (on the last reference).
///
/// # Safety
///
/// `c`: null or a valid context, no longer used by the caller.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_free")]
pub unsafe extern "C" fn SSL_CTX_free(c: *mut SslCtx) {
    ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(r) = (unsafe { ctx_ref(c) }) else {
            return;
        };
        if r.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
            // SAFETY: last reference: ownership taken back.
            unsafe { ffi::free(c) };
        }
    });
}

/// `SSL_CTX_up_ref`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_up_ref")]
pub unsafe extern "C" fn SSL_CTX_up_ref(c: *mut SslCtx) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(unsafe { ctx_ref(c) }.is_some_and(|r| {
            r.refs.fetch_add(1, Ordering::Relaxed);
            true
        }))
    })
}

/// `SSL_CTX_ctrl` / `SSL_ctrl` commands acting on the settings. `None`:
/// command not handled here.
///
/// # Safety
///
/// `parg`: depends on the command (C string for groups, `X509 *` handed
/// over for `EXTRA_CHAIN_CERT`).
pub(crate) unsafe fn settings_ctrl(
    s: &mut Settings,
    cmd: c_int,
    larg: c_long,
    parg: *mut c_void,
    func: &core::ffi::CStr,
) -> Option<c_long> {
    Some(match cmd {
        CTRL_SET_MIN_PROTO_VERSION | CTRL_SET_MAX_PROTO_VERSION => {
            let v = larg;
            let ok = if s.dtls {
                use super::conn::{DTLS1_2_VERSION, DTLS1_3_VERSION};
                matches!(v, 0 | DTLS1_2_VERSION | DTLS1_3_VERSION)
            } else {
                matches!(v, 0 | TLS1_2_VERSION | TLS1_3_VERSION)
            };
            if !ok {
                // Version of the other family (TLS on DTLS, or the reverse).
                let other = if s.dtls {
                    (0x0300..=0x0304).contains(&v)
                } else {
                    v >= 0xfe00 && v != 0xfeff
                };
                if other {
                    let why = if s.dtls {
                        "OpenTLS: TLS version on a DTLS context (DTLS1_2_VERSION, or DTLS 1.3)"
                    } else {
                        "OpenTLS: DTLS version on a TLS context"
                    };
                    raise_ssl(reason::UNSUPPORTED_PROTOCOL, func, Some(why));
                } else {
                    prohibited_version(func, v);
                }
                return Some(0);
            }
            if cmd == CTRL_SET_MIN_PROTO_VERSION {
                s.min = larg;
            } else {
                s.max = larg;
            }
            1
        }
        CTRL_GET_MIN_PROTO_VERSION => s.min,
        // SSL_CTRL_SET_SIGALGS_LIST, SSL_CTRL_SET_CLIENT_SIGALGS_LIST.
        98 | 102 => {
            // SAFETY: C string (`SSL_CTX_set1_sigalgs_list` contract).
            match unsafe { ffi::cstr_utf8(parg.cast()) }.and_then(super::parse_sigalgs) {
                Some(v) => {
                    if cmd == 98 {
                        s.sigalgs = Some(v);
                    } else {
                        s.client_sigalgs = Some(v);
                    }
                    1
                }
                None => 0,
            }
        }
        CTRL_SET_TLSEXT_STATUS_REQ_TYPE => {
            s.status_type = larg;
            1
        }
        CTRL_GET_TLSEXT_STATUS_REQ_TYPE => s.status_type,
        CTRL_GET_MAX_PROTO_VERSION => s.max,
        CTRL_MODE => {
            s.mode |= larg;
            s.mode
        }
        CTRL_CLEAR_MODE => {
            s.mode &= !larg;
            s.mode
        }
        CTRL_SET_GROUPS_LIST => {
            // SAFETY: C string (`SSL_CTX_set1_groups_list` contract).
            let parsed = unsafe { ffi::cstr_utf8(parg.cast()) }.and_then(parse_groups);
            match parsed {
                Some((g, sh)) => {
                    s.groups = g;
                    s.shares = sh;
                    1
                }
                None => 0,
            }
        }
        CTRL_EXTRA_CHAIN_CERT => {
            // Reference handed over by the caller.
            if parg.is_null() {
                return Some(0);
            }
            s.chain.push(parg.cast());
            1
        }
        // SSL_CTRL_CHAIN (`SSL_CTX_set0_chain` / `set1_chain`, larg 0 / 1):
        // replaces the chain; NULL or an empty stack clears it (nginx sets
        // an empty stack for a leaf-only file). OpenSSL keeps this chain per
        // certificate and apart from the extra chain certificates; OpenTLS
        // holds one chain per settings.
        CTRL_CHAIN => {
            let mut new: Vec<*mut X509> = Vec::new();
            // SAFETY: `parg`: null or a `STACK_OF(X509)` (C contract).
            if let Some(st) = unsafe { crate::stack::stack(parg.cast()) } {
                for &x in st.items() {
                    if larg != 0 {
                        // SAFETY: element of the caller's stack, a live X509.
                        unsafe { X509_up_ref(x.cast()) };
                    }
                    new.push(x.cast());
                }
            }
            if larg == 0 && !parg.is_null() {
                // set0: the references now belong to the settings; only
                // the stack container is released.
                // SAFETY: stack handed over by the caller.
                unsafe { crate::stack::OPENSSL_sk_free(parg.cast()) };
            }
            for &x in &s.chain {
                // SAFETY: references held by the settings.
                unsafe { X509_free(x) };
            }
            s.chain = new;
            1
        }
        // SSL_CTRL_SET_CHAIN_CERT_STORE (`SSL_CTX_set0/1_chain_cert_store`,
        // larg 0 / 1): store used by `SSL_build_cert_chain` (lighttpd passes
        // its CA file this way); NULL restores the trust store.
        CTRL_SET_CHAIN_CERT_STORE => {
            if larg != 0 {
                // SAFETY: `parg`: null or a live store (C contract).
                unsafe { crate::x509_vfy::X509_STORE_up_ref(parg.cast()) };
            }
            let old = core::mem::replace(&mut s.chain_store, parg.cast());
            // SAFETY: reference held by the settings until now.
            unsafe { X509_STORE_free(old) };
            1
        }
        // SSL_CTRL_GET_CHAIN_CERT_STORE (borrowed).
        CTRL_GET_CHAIN_CERT_STORE => {
            if !parg.is_null() {
                // SAFETY: writable `X509_STORE **` (macro contract).
                unsafe { *parg.cast::<*mut Store>() = s.chain_store };
            }
            1
        }
        // SSL_CTRL_CHAIN_CERT (`SSL_CTX_add0_chain_cert` / `add1`).
        CTRL_CHAIN_CERT => {
            if parg.is_null() {
                return Some(0);
            }
            if larg != 0 {
                // SAFETY: live X509 from the caller.
                unsafe { X509_up_ref(parg.cast()) };
            }
            s.chain.push(parg.cast());
            1
        }
        _ => return super::v1::settings_ctrl(&mut s.v1, cmd, larg, parg),
    })
}

/// `SSL_CTRL_BUILD_CERT_CHAIN` (`SSL_CTX_build_cert_chain`,
/// `SSL_build_cert_chain`; lighttpd builds the chain of every certificate
/// this way).
pub(crate) const CTRL_BUILD_CERT_CHAIN: c_int = 105;
/// `SSL_BUILD_CHAIN_FLAG_NO_ROOT`.
const BUILD_CHAIN_NO_ROOT: c_long = 0x2;
/// `SSL_BUILD_CHAIN_FLAG_IGNORE_ERROR`.
const BUILD_CHAIN_IGNORE_ERROR: c_long = 0x8;
/// `SSL_BUILD_CHAIN_FLAG_CLEAR_ERROR`.
const BUILD_CHAIN_CLEAR_ERROR: c_long = 0x10;

/// Builds the chain of the current certificate as OpenSSL's
/// `ssl_build_cert_chain`: verification of the certificate against `store`
/// with the current chain as untrusted certificates (path building and
/// checks stay in `X509_verify_cert`), then the end-entity certificate is
/// removed, and the self-signed root with `NO_ROOT`. Returns 1, 2 (error
/// ignored with `IGNORE_ERROR`) or 0.
///
/// # Safety
///
/// `store`: null or a valid store.
pub(crate) unsafe fn build_cert_chain(
    s: &mut Settings,
    store: *mut Store,
    flags: c_long,
) -> c_long {
    let store = if s.chain_store.is_null() {
        store
    } else {
        s.chain_store
    };
    // SAFETY: certificate, chain and store held by the settings / context.
    match unsafe { chain_for(s.cert, &s.chain, store, flags) } {
        Some((new, rv)) => {
            for &x in &s.chain {
                // SAFETY: references held by the settings.
                unsafe { X509_free(x) };
            }
            s.chain = new;
            rv
        }
        None => 0,
    }
}

/// Chain built for `cert` (one reference each) and the return value (1, or
/// 2 when an error was ignored); `None` after a recorded error.
///
/// # Safety
///
/// `cert`: null or valid; `chain`: valid certificates; `store`: null or a
/// valid store.
pub(crate) unsafe fn chain_for(
    cert: *mut X509,
    chain: &[*mut X509],
    store: *mut Store,
    flags: c_long,
) -> Option<(Vec<*mut X509>, c_long)> {
    use crate::stack::{
        OPENSSL_sk_free, OPENSSL_sk_num, OPENSSL_sk_pop, OPENSSL_sk_shift, OPENSSL_sk_value,
    };
    use crate::x509_vfy::{
        X509_STORE_CTX_free, X509_STORE_CTX_get1_chain, X509_STORE_CTX_init, X509_STORE_CTX_new,
        X509_verify_cert,
    };
    if cert.is_null() {
        raise_ssl(
            reason::NO_CERTIFICATE_ASSIGNED,
            c"ssl_build_cert_chain",
            None,
        );
        return None;
    }
    // Untrusted certificates: the current chain. OpenSSL adds it to the
    // trusted store unless `SSL_BUILD_CHAIN_FLAG_UNTRUSTED`; OpenTLS always
    // treats it as untrusted (stricter: a chain certificate is never a
    // trust anchor by itself).
    let untrusted = crate::stack::new_stack();
    // SAFETY: fresh stack.
    if let Some(st) = unsafe { crate::stack::stack_mut(untrusted) } {
        for &x in chain {
            st.push_ptr(x.cast());
        }
    }
    let xs = X509_STORE_CTX_new();
    let mut rv: c_long = 1;
    // SAFETY: fresh context; store, certificate and stack alive for the call.
    let mut ok = unsafe { X509_STORE_CTX_init(xs, store, cert, untrusted) } == 1
        // SAFETY: initialised context.
        && unsafe { X509_verify_cert(xs) } > 0;
    if !ok && flags & BUILD_CHAIN_IGNORE_ERROR != 0 {
        if flags & BUILD_CHAIN_CLEAR_ERROR != 0 {
            crate::err::ERR_clear_error();
        }
        ok = true;
        rv = 2;
    }
    let got = if ok {
        // SAFETY: context after a successful (or ignored) verification.
        unsafe { X509_STORE_CTX_get1_chain(xs) }
    } else {
        core::ptr::null_mut()
    };
    // SAFETY: context owned here, not used afterwards.
    unsafe { X509_STORE_CTX_free(xs) };
    // SAFETY: stack owned here; it holds borrowed pointers only.
    unsafe { OPENSSL_sk_free(untrusted) };
    if !ok {
        raise_ssl(
            reason::CERTIFICATE_VERIFY_FAILED,
            c"ssl_build_cert_chain",
            None,
        );
        return None;
    }
    let mut new: Vec<*mut X509> = Vec::new();
    if !got.is_null() {
        // SAFETY: stack returned by `X509_STORE_CTX_get1_chain`.
        let leaf: *mut X509 = unsafe { OPENSSL_sk_shift(got) }.cast();
        // SAFETY: reference taken from the chain, released.
        unsafe { X509_free(leaf) };
        if flags & BUILD_CHAIN_NO_ROOT != 0 {
            // SAFETY: same stack.
            let n = unsafe { OPENSSL_sk_num(got) };
            if n > 0 {
                // SAFETY: index in range.
                let last: *mut X509 = unsafe { OPENSSL_sk_value(got, n - 1) }.cast();
                // SAFETY: live certificate of the chain.
                if unsafe { crate::x509::X509_self_signed(last, 0) } == 1 {
                    // SAFETY: same stack.
                    let root: *mut X509 = unsafe { OPENSSL_sk_pop(got) }.cast();
                    // SAFETY: reference taken from the chain, released.
                    unsafe { X509_free(root) };
                }
            }
        }
        // SAFETY: same stack.
        let n = unsafe { OPENSSL_sk_num(got) };
        for i in 0..n {
            // SAFETY: index in range; the reference moves to the result.
            new.push(unsafe { OPENSSL_sk_value(got, i) }.cast());
        }
        // SAFETY: container only (references now held by `new`).
        unsafe { OPENSSL_sk_free(got) };
    }
    Some((new, rv))
}

/// `SSL_CTX_ctrl`.
///
/// # Safety
///
/// `c`: null or a valid context; `parg` depends on `cmd`.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_ctrl")]
pub unsafe extern "C" fn SSL_CTX_ctrl(
    c: *mut SslCtx,
    cmd: c_int,
    larg: c_long,
    parg: *mut c_void,
) -> c_long {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(c) }) else {
            return 0;
        };
        if let Some(r) = super::v1::ctx_ctrl(c, cmd, larg) {
            return r;
        }
        if cmd == CTRL_BUILD_CERT_CHAIN {
            let store = c.store;
            // SAFETY: store held by the context.
            return unsafe { build_cert_chain(&mut c.s, store, larg) };
        }
        match cmd {
            CTRL_SET_TLSEXT_SERVERNAME_ARG => {
                c.servername_cb.1 = parg as usize;
                1
            }
            CTRL_SET_SESS_CACHE_MODE => core::mem::replace(&mut c.sess_cache_mode, larg),
            CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG => {
                c.status_cb.1 = parg as usize;
                1
            }
            CTRL_GET_TLSEXT_STATUS_REQ_CB => {
                if !parg.is_null() {
                    // SAFETY: writable `void (**)(void)` (contract of
                    // `SSL_CTX_get_tlsext_status_cb`).
                    unsafe {
                        parg.cast::<super::conn::StatusCb>()
                            .write_unaligned(c.status_cb.0)
                    };
                }
                1
            }
            CTRL_GET_TLSEXT_STATUS_REQ_CB_ARG => {
                if !parg.is_null() {
                    // SAFETY: writable `void **` (contract of
                    // `SSL_CTX_get_tlsext_status_arg`).
                    unsafe {
                        parg.cast::<*mut c_void>()
                            .write_unaligned(c.status_cb.1 as *mut c_void)
                    };
                }
                1
            }
            CTRL_GET_SESS_CACHE_MODE => c.sess_cache_mode,
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `settings_ctrl`.
            _ => unsafe { settings_ctrl(&mut c.s, cmd, larg, parg, c"SSL_CTX_ctrl") }.unwrap_or(0),
        }
    })
}

/// `SSL_CTX_callback_ctrl`: server name callback.
///
/// # Safety
///
/// `c`: null or a valid context; `fp`: callback of the type expected by
/// `cmd`.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_callback_ctrl")]
pub unsafe extern "C" fn SSL_CTX_callback_ctrl(
    c: *mut SslCtx,
    cmd: c_int,
    fp: Option<unsafe extern "C" fn()>,
) -> c_long {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(c) }) else {
            return 0;
        };
        if let Some(r) = super::v1::ctx_callback_ctrl(c, cmd, fp) {
            return r;
        }
        match cmd {
            CTRL_SET_TLSEXT_STATUS_REQ_CB => {
                // SAFETY: the caller passes an OCSP callback
                // (`SSL_CTX_set_tlsext_status_cb` contract): same representation, real
                // signature restored.
                c.status_cb.0 = fp.map(|f| unsafe {
                    core::mem::transmute::<
                        unsafe extern "C" fn(),
                        unsafe extern "C" fn(*mut super::conn::Ssl, *mut c_void) -> c_int,
                    >(f)
                });
                1
            }
            CTRL_SET_TLSEXT_SERVERNAME_CB => {
                // SAFETY: the caller passes a server name callback
                // (`SSL_CTX_set_tlsext_servername_callback` contract): same
                // representation, real signature restored.
                c.servername_cb.0 = fp.map(|f| unsafe {
                    core::mem::transmute::<
                        unsafe extern "C" fn(),
                        unsafe extern "C" fn(
                            *mut super::conn::Ssl,
                            *mut c_int,
                            *mut c_void,
                        ) -> c_int,
                    >(f)
                });
                1
            }
            _ => 0,
        }
    })
}

/// `SSL_CTX_set_info_callback`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_info_callback")]
pub unsafe extern "C" fn SSL_CTX_set_info_callback(c: *mut SslCtx, cb: InfoCb) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx_mut(c) } {
            c.info_cb = cb;
        }
    })
}

/// `SSL_CTX_get_info_callback`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_info_callback")]
pub unsafe extern "C" fn SSL_CTX_get_info_callback(c: *const SslCtx) -> InfoCb {
    crate::ffi::guard(None, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(c) }.and_then(|c| c.info_cb)
    })
}

/// `SSL_CTX_set_keylog_callback`: each connection secret is handed to `cb`
/// as an `SSLKEYLOGFILE` line (debugging only; the line buffer is wiped
/// after the call).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_keylog_callback")]
pub unsafe extern "C" fn SSL_CTX_set_keylog_callback(c: *mut SslCtx, cb: KeylogCb) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx_mut(c) } {
            c.keylog_cb = cb;
        }
    })
}

/// `SSL_CTX_get_keylog_callback`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_keylog_callback")]
pub unsafe extern "C" fn SSL_CTX_get_keylog_callback(c: *const SslCtx) -> KeylogCb {
    crate::ffi::guard(None, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(c) }.and_then(|c| c.keylog_cb)
    })
}

/// `SSL_CTX_set_ex_data`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_ex_data")]
pub unsafe extern "C" fn SSL_CTX_set_ex_data(c: *mut SslCtx, idx: c_int, v: *mut c_void) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { ctx_mut(c) }.map_or(0, |c| c.ex.set(idx, v))
    })
}

/// `SSL_CTX_get_ex_data`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_ex_data")]
pub unsafe extern "C" fn SSL_CTX_get_ex_data(c: *const SslCtx, idx: c_int) -> *mut c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(c) }.map_or(core::ptr::null_mut(), |c| c.ex.get(idx))
    })
}

/// Defines the option accessors on an object carrying settings.
macro_rules! options_api {
    ($set:ident, $clear:ident, $get:ident, $t:ty, $access:path) => {
        /// `*_set_options`: adds options, returns the new set.
        ///
        /// # Safety
        ///
        /// Null or valid object.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($set)))]
        pub unsafe extern "C" fn $set(o: *mut $t, op: u64) -> u64 {
            crate::ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `$access`.
                unsafe { $access(o) }.map_or(0, |mut s| {
                    let s: &mut Settings = &mut s;
                    s.options |= op;
                    s.options
                })
            })
        }

        /// `*_clear_options`.
        ///
        /// # Safety
        ///
        /// Null or valid object.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($clear)))]
        pub unsafe extern "C" fn $clear(o: *mut $t, op: u64) -> u64 {
            crate::ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `$access`.
                unsafe { $access(o) }.map_or(0, |mut s| {
                    let s: &mut Settings = &mut s;
                    s.options &= !op;
                    s.options
                })
            })
        }

        /// `*_get_options`.
        ///
        /// # Safety
        ///
        /// Null or valid object.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($get)))]
        pub unsafe extern "C" fn $get(o: *mut $t) -> u64 {
            crate::ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `$access`.
                unsafe { $access(o) }.map_or(0, |s| s.options)
            })
        }
    };
}
pub(crate) use options_api;

/// Settings of a context.
///
/// # Safety
///
/// See [`ctx_mut`].
pub(crate) unsafe fn ctx_settings<'a>(p: *mut SslCtx) -> Option<&'a mut Settings> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ctx_mut(p) }.map(|c| &mut c.s)
}

options_api!(
    SSL_CTX_set_options,
    SSL_CTX_clear_options,
    SSL_CTX_get_options,
    SslCtx,
    ctx_settings
);

/// `SSL_CTX_set_verify`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_verify")]
pub unsafe extern "C" fn SSL_CTX_set_verify(c: *mut SslCtx, mode: c_int, cb: VerifyCb) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(s) = unsafe { ctx_settings(c) } {
            s.verify_mode = mode;
            s.verify_cb = cb;
        }
    })
}

/// `SSL_CTX_set_verify_depth`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_verify_depth")]
pub unsafe extern "C" fn SSL_CTX_set_verify_depth(c: *mut SslCtx, depth: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(s) = unsafe { ctx_settings(c) } {
            s.verify_depth = depth;
        }
    })
}

/// `SSL_CTX_get_verify_mode`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_verify_mode")]
pub unsafe extern "C" fn SSL_CTX_get_verify_mode(c: *const SslCtx) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(c) }.map_or(0, |c| c.s.verify_mode)
    })
}

/// `SSL_CTX_get_cert_store` (borrowed reference).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_cert_store")]
pub unsafe extern "C" fn SSL_CTX_get_cert_store(c: *const SslCtx) -> *mut Store {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(c) }.map_or(core::ptr::null_mut(), |c| c.store)
    })
}

/// `SSL_CTX_set_cert_store` (reference handed over).
///
/// # Safety
///
/// `c`: null or a valid context; `st`: null or a valid store.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_cert_store")]
pub unsafe extern "C" fn SSL_CTX_set_cert_store(c: *mut SslCtx, st: *mut Store) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx_mut(c) } {
            let old = core::mem::replace(&mut c.store, st);
            // SAFETY: reference held by the context until now.
            unsafe { X509_STORE_free(old) };
        }
    })
}

/// `SSL_CTX_load_verify_locations`.
///
/// # Safety
///
/// `c`: null or a valid context; strings null or valid.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_load_verify_locations")]
pub unsafe extern "C" fn SSL_CTX_load_verify_locations(
    c: *mut SslCtx,
    file: *const c_char,
    path: *const c_char,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_CTX_get_cert_store`.
        let store = unsafe { SSL_CTX_get_cert_store(c) };
        // SAFETY: the context's store; the caller's strings.
        unsafe { crate::x509_vfy::X509_STORE_load_locations(store, file, path) }
    })
}

/// `SSL_CTX_load_verify_file`.
///
/// # Safety
///
/// See [`SSL_CTX_load_verify_locations`].
#[unsafe(export_name = "opentls_libssl_SSL_CTX_load_verify_file")]
pub unsafe extern "C" fn SSL_CTX_load_verify_file(c: *mut SslCtx, file: *const c_char) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_CTX_load_verify_locations`.
        unsafe { SSL_CTX_load_verify_locations(c, file, core::ptr::null()) }
    })
}

/// `SSL_CTX_load_verify_dir`.
///
/// # Safety
///
/// See [`SSL_CTX_load_verify_locations`].
#[unsafe(export_name = "opentls_libssl_SSL_CTX_load_verify_dir")]
pub unsafe extern "C" fn SSL_CTX_load_verify_dir(c: *mut SslCtx, dir: *const c_char) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_CTX_load_verify_locations`.
        unsafe { SSL_CTX_load_verify_locations(c, core::ptr::null(), dir) }
    })
}

/// System anchor files (Fedora/RHEL, Debian).
const SYSTEM_BUNDLES: [&core::ffi::CStr; 2] = [
    c"/etc/pki/tls/certs/ca-bundle.crt",
    c"/etc/ssl/certs/ca-certificates.crt",
];

/// `SSL_CTX_set_default_verify_paths`: system anchors (1 even if no file
/// exists, like OpenSSL).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_default_verify_paths")]
pub unsafe extern "C" fn SSL_CTX_set_default_verify_paths(c: *mut SslCtx) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `SSL_CTX_get_cert_store`.
        let store = unsafe { SSL_CTX_get_cert_store(c) };
        if store.is_null() {
            return 0;
        }
        crate::err::ERR_set_mark();
        for f in SYSTEM_BUNDLES {
            if std::path::Path::new(f.to_str().unwrap_or_default()).exists() {
                // SAFETY: the context's store; static string.
                unsafe { crate::x509_vfy::X509_STORE_load_file(store, f.as_ptr()) };
                break;
            }
        }
        crate::err::ERR_pop_to_mark();
        1
    })
}

/// `SSL_CTX_use_certificate`.
///
/// # Safety
///
/// `c`: null or a valid context; `x`: null or a valid certificate.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_use_certificate")]
pub unsafe extern "C" fn SSL_CTX_use_certificate(c: *mut SslCtx, x: *mut X509) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { ctx_settings(c) }) else {
            return 0;
        };
        if x.is_null() {
            raise_ssl(
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"SSL_CTX_use_certificate",
                None,
            );
            return 0;
        }
        // SAFETY: valid certificate (contract).
        unsafe { super::cert_slots::use_certificate(s, x, c"SSL_CTX_use_certificate") }
    })
}

/// `SSL_CTX_use_PrivateKey`.
///
/// # Safety
///
/// `c`: null or a valid context; `k`: null or a valid key.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_use_PrivateKey")]
pub unsafe extern "C" fn SSL_CTX_use_PrivateKey(c: *mut SslCtx, k: *mut EvpPkey) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { ctx_settings(c) }) else {
            return 0;
        };
        if k.is_null() {
            raise_ssl(
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"SSL_CTX_use_PrivateKey",
                None,
            );
            return 0;
        }
        // SAFETY: valid key (contract).
        unsafe { super::cert_slots::use_private_key(s, k) }
    })
}

/// Opens `file` for reading (`BIO_read_filename`: mode `r`, visible in the
/// error text).
///
/// # Safety
///
/// `file`: valid or null C string.
pub(crate) unsafe fn open(file: *const c_char) -> *mut Bio {
    // SAFETY: contract forwarded; static mode.
    unsafe { crate::bio::BIO_new_file(file, c"r".as_ptr()) }
}

/// First certificate of `file` (PEM or DER); `None` after a recorded error.
///
/// # Safety
///
/// `file`: valid or null C string.
unsafe fn read_cert(bio: *mut Bio, typ: c_int) -> Option<*mut X509> {
    let x = match typ {
        // SAFETY: open BIO; no password callback.
        FILETYPE_PEM => unsafe {
            crate::x509::PEM_read_bio_X509(
                bio,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        },
        // SAFETY: open BIO.
        FILETYPE_ASN1 => unsafe { crate::x509::d2i_X509_bio(bio, core::ptr::null_mut()) },
        _ => {
            raise_ssl(
                reason::BAD_SSL_FILETYPE,
                c"SSL_CTX_use_certificate_file",
                None,
            );
            core::ptr::null_mut()
        }
    };
    (!x.is_null()).then_some(x)
}

/// `SSL_CTX_use_certificate_file`.
///
/// # Safety
///
/// `c`: null or a valid context; `file`: valid C string.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_use_certificate_file")]
pub unsafe extern "C" fn SSL_CTX_use_certificate_file(
    c: *mut SslCtx,
    file: *const c_char,
    typ: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `open`.
        let bio = unsafe { open(file) };
        if bio.is_null() {
            return 0;
        }
        // SAFETY: BIO opened above.
        let x = unsafe { read_cert(bio, typ) };
        // SAFETY: owned BIO.
        unsafe { crate::bio::BIO_free(bio) };
        let Some(x) = x else {
            return 0;
        };
        // SAFETY: context (contract) and certificate read.
        let r = unsafe { SSL_CTX_use_certificate(c, x) };
        // SAFETY: local reference released (the context holds its own).
        unsafe { X509_free(x) };
        r
    })
}

/// `SSL_CTX_use_certificate_chain_file` (PEM: end entity then
/// intermediates).
///
/// # Safety
///
/// See [`SSL_CTX_use_certificate_file`].
#[unsafe(export_name = "opentls_libssl_SSL_CTX_use_certificate_chain_file")]
pub unsafe extern "C" fn SSL_CTX_use_certificate_chain_file(
    c: *mut SslCtx,
    file: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { ctx_settings(c) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `load_chain_file`.
        unsafe { load_chain_file(s, file) }
    })
}

/// Certificate and chain (PEM) from `file` set in `s`.
///
/// # Safety
///
/// `file`: valid or null C string.
pub(crate) unsafe fn load_chain_file(s: &mut Settings, file: *const c_char) -> c_int {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `open`.
    let bio = unsafe { open(file) };
    if bio.is_null() {
        return 0;
    }
    // SAFETY: open BIO.
    let Some(leaf) = (unsafe { read_cert(bio, FILETYPE_PEM) }) else {
        // SAFETY: owned BIO.
        unsafe { crate::bio::BIO_free(bio) };
        return 0;
    };
    // SAFETY: certificate read.
    let set = unsafe { super::cert_slots::use_certificate(s, leaf, c"use_certificate_chain_file") };
    // SAFETY: local reference released.
    unsafe { X509_free(leaf) };
    if set == 0 {
        // SAFETY: owned BIO.
        unsafe { crate::bio::BIO_free(bio) };
        return 0;
    }
    for &x in &s.chain {
        // SAFETY: references held by the settings.
        unsafe { X509_free(x) };
    }
    s.chain.clear();
    // SAFETY: open BIO, returned by the function.
    s.chain = unsafe { read_all_certs(bio) };
    1
}

/// Remaining PEM certificates of a BIO (one reference each); the BIO is
/// freed.
///
/// # Safety
///
/// `bio`: open, owned BIO.
pub(crate) unsafe fn read_all_certs(bio: *mut Bio) -> Vec<*mut X509> {
    let mut v = Vec::new();
    // End of file leaves a "no start line" error: cleared.
    crate::err::ERR_set_mark();
    // SAFETY: open BIO.
    while let Some(x) = unsafe { read_cert(bio, FILETYPE_PEM) } {
        v.push(x);
    }
    crate::err::ERR_pop_to_mark();
    // SAFETY: owned BIO.
    unsafe { crate::bio::BIO_free(bio) };
    v
}

/// `SSL_CTX_use_PrivateKey_file`.
///
/// # Safety
///
/// See [`SSL_CTX_use_certificate_file`].
#[unsafe(export_name = "opentls_libssl_SSL_CTX_use_PrivateKey_file")]
pub unsafe extern "C" fn SSL_CTX_use_PrivateKey_file(
    c: *mut SslCtx,
    file: *const c_char,
    typ: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { ctx_settings(c) }) else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `load_key_file`.
        unsafe { load_key_file(s, file, typ) }
    })
}

/// Private key from `file` (PEM or DER) set in `s`.
///
/// # Safety
///
/// `file`: valid or null C string.
pub(crate) unsafe fn load_key_file(s: &mut Settings, file: *const c_char, typ: c_int) -> c_int {
    // SAFETY: (a)–(c) contract forwarded.
    let Some(k) = (unsafe { read_key_file(s.passwd_cb, file, typ) }) else {
        return 0;
    };
    // SAFETY: key read.
    let set = unsafe { super::cert_slots::use_private_key(s, k) };
    // SAFETY: local reference released.
    unsafe { EVP_PKEY_free(k) };
    set
}

/// Private key from `file` (PEM or DER), one reference; `passwd`: password
/// callback and its argument. `None` after a recorded error.
///
/// # Safety
///
/// `file`: valid or null C string.
pub(crate) unsafe fn read_key_file(
    passwd: (crate::pem::PemPasswordCb, usize),
    file: *const c_char,
    typ: c_int,
) -> Option<*mut EvpPkey> {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this
    // function's caller: its `# Safety` contract (pointers null or valid for
    // their lengths, exclusive access for the call) covers that of `open`.
    let bio = unsafe { open(file) };
    if bio.is_null() {
        return None;
    }
    let (cb, arg) = passwd;
    let k = match typ {
        // SAFETY: open BIO; password callback and argument of the
        // application (`SSL_CTX_set_default_passwd_cb`), or none.
        FILETYPE_PEM => unsafe {
            crate::pem::PEM_read_bio_PrivateKey(bio, core::ptr::null_mut(), cb, arg as *mut c_void)
        },
        // SAFETY: open BIO.
        FILETYPE_ASN1 => unsafe { crate::pem::d2i_PrivateKey_bio(bio, core::ptr::null_mut()) },
        _ => {
            raise_ssl(
                reason::BAD_SSL_FILETYPE,
                c"SSL_CTX_use_PrivateKey_file",
                None,
            );
            core::ptr::null_mut()
        }
    };
    // SAFETY: owned BIO.
    unsafe { crate::bio::BIO_free(bio) };
    (!k.is_null()).then_some(k)
}

/// Shared check of `SSL_CTX_check_private_key` / `SSL_check_private_key`.
pub(crate) fn check_key(s: &Settings, func: &core::ffi::CStr) -> c_int {
    if s.cert.is_null() {
        raise_ssl(reason::NO_CERTIFICATE_ASSIGNED, func, None);
        return 0;
    }
    if s.key.is_null() {
        raise_ssl(reason::NO_PRIVATE_KEY_ASSIGNED, func, None);
        return 0;
    }
    // SAFETY: references held by the settings.
    unsafe { crate::x509::X509_check_private_key(s.cert, s.key) }
}

/// `SSL_CTX_check_private_key`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_check_private_key")]
pub unsafe extern "C" fn SSL_CTX_check_private_key(c: *const SslCtx) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(c) }.map_or(0, |c| check_key(&c.s, c"SSL_CTX_check_private_key"))
    })
}

/// ALPN list in wire format; returns 0 on success (OpenSSL convention), 1
/// otherwise.
///
/// # Safety
///
/// `p` readable for `len` bytes.
pub(crate) unsafe fn set_alpn(s: &mut Settings, p: *const c_uchar, len: c_uint) -> c_int {
    // SAFETY: (a) `ffi::bytes` refuses a null `p` with a non-zero length,
    // alignment 1; (b) `p` readable over `len as usize` bytes (C contract); (c)
    // read only, not modified during the call.
    let Some(b) = (unsafe { ffi::bytes(p, len as usize) }) else {
        return 1;
    };
    if b.is_empty() {
        s.alpn.clear();
        return 0;
    }
    match parse_alpn_wire(b) {
        Some(l) => {
            s.alpn = l;
            0
        }
        None => 1,
    }
}

/// `SSL_CTX_set_alpn_protos`.
///
/// # Safety
///
/// `c`: null or a valid context; `p` readable for `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_alpn_protos")]
pub unsafe extern "C" fn SSL_CTX_set_alpn_protos(
    c: *mut SslCtx,
    p: *const c_uchar,
    len: c_uint,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        match unsafe { ctx_settings(c) } {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `set_alpn`.
            Some(s) => unsafe { set_alpn(s, p, len) },
            None => 1,
        }
    })
}

/// `SSL_CTX_set_alpn_select_cb`.
///
/// # Safety
///
/// `c`: null or a valid context; `cb` callable with `arg` for the lifetime
/// of the connections.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_alpn_select_cb")]
pub unsafe extern "C" fn SSL_CTX_set_alpn_select_cb(
    c: *mut SslCtx,
    cb: AlpnSelectCb,
    arg: *mut c_void,
) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(s) = unsafe { ctx_settings(c) } {
            s.alpn_cb = (cb, arg as usize);
        }
    })
}

/// TLS 1.3 suites of an `a:b:c` list (unknown names ignored).
pub(crate) fn parse_ciphersuites(list: &str) -> Vec<CipherSuite> {
    list.split(':')
        .filter_map(|n| suite_by_name(n.trim()))
        .filter(|s| s.version() == ProtocolVersion::Tls13)
        .fold(Vec::new(), |mut v, s| {
            if !v.contains(&s) {
                v.push(s);
            }
            v
        })
}

/// `SSL_CTX_set_cipher_list` keywords that mean the whole set of active-core
/// TLS 1.2 suites (all ECDHE + AEAD).
const CIPHER_KEYWORDS: [&str; 16] = [
    "DEFAULT", "ALL", "HIGH", "SECURE", "ECDHE", "EECDH", "KECDHE", "AESGCM", "AEAD", "TLSV1.2",
    "AES", "AES256", "AES128", "CHACHA20", "ECDSA", "RSA",
];

/// TLS 1.2 suites of an OpenSSL string: exact names, general keywords
/// (active-core set filtered by the word: `ECDSA`, `RSA`, `AES128`...),
/// `!` / `-` exclusions; everything else is ignored.
pub(crate) fn parse_cipher_list(list: &str) -> Vec<CipherSuite> {
    let all: Vec<CipherSuite> = default_suites()
        .into_iter()
        .filter(|s| s.version() == ProtocolVersion::Tls12)
        .collect();
    let matches = |kw: &str, s: &CipherSuite| -> bool {
        let name = super::SslCipher::name_of(*s);
        match kw {
            "ECDSA" => name.contains("ECDSA"),
            "RSA" => name.contains("-RSA-"),
            "AES256" => name.contains("AES256"),
            "AES128" => name.contains("AES128"),
            "AES" | "AESGCM" => name.contains("GCM"),
            "CHACHA20" => name.contains("CHACHA20"),
            _ => true,
        }
    };
    let mut out: Vec<CipherSuite> = Vec::new();
    for tok in list.split([':', ',', ' ']) {
        let tok = tok.trim();
        if tok.is_empty() || tok.starts_with('@') {
            continue;
        }
        let (remove, name) = match tok.strip_prefix(['!', '-']) {
            Some(n) => (true, n),
            None => (false, tok.strip_prefix('+').unwrap_or(tok)),
        };
        let sel: Vec<CipherSuite> = if let Some(s) = suite_by_name(name) {
            vec![s]
        } else {
            let up = name.to_ascii_uppercase();
            // `A+B` combinations: intersection.
            let parts: Vec<&str> = up.split('+').collect();
            if parts.iter().all(|p| CIPHER_KEYWORDS.contains(p)) {
                all.iter()
                    .copied()
                    .filter(|s| parts.iter().all(|p| matches(p, s)))
                    .collect()
            } else {
                Vec::new()
            }
        };
        if remove {
            out.retain(|s| !sel.contains(s));
        } else {
            for s in sel {
                if !out.contains(&s) && s.version() == ProtocolVersion::Tls12 {
                    out.push(s);
                }
            }
        }
    }
    out
}

/// `SSL_CTX_set_ciphersuites`.
///
/// # Safety
///
/// `c`: null or a valid context; `str`: C string.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_ciphersuites")]
pub unsafe extern "C" fn SSL_CTX_set_ciphersuites(c: *mut SslCtx, list: *const c_char) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ctx_settings`, `cstr_utf8`.
        let (Some(s), Some(l)) = (unsafe { ctx_settings(c) }, unsafe { ffi::cstr_utf8(list) })
        else {
            return 0;
        };
        let v = parse_ciphersuites(l);
        if v.is_empty() && !l.is_empty() {
            raise_ssl(reason::NO_CIPHER_MATCH, c"SSL_CTX_set_ciphersuites", None);
            return 0;
        }
        s.suites13 = v;
        1
    })
}

/// `SSL_CTX_set_cipher_list`.
///
/// # Safety
///
/// `c`: null or a valid context; `str`: C string.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_cipher_list")]
pub unsafe extern "C" fn SSL_CTX_set_cipher_list(c: *mut SslCtx, list: *const c_char) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ctx_settings`, `cstr_utf8`.
        let (Some(s), Some(l)) = (unsafe { ctx_settings(c) }, unsafe { ffi::cstr_utf8(list) })
        else {
            return 0;
        };
        let v = parse_cipher_list(l);
        if v.is_empty() {
            raise_ssl(reason::NO_CIPHER_MATCH, c"SSL_CTX_set_cipher_list", None);
            return 0;
        }
        s.suites12 = v;
        1
    })
}

/// `SSL_CTX_set_num_tickets`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_num_tickets")]
pub unsafe extern "C" fn SSL_CTX_set_num_tickets(c: *mut SslCtx, n: usize) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { ctx_settings(c) }.map_or(0, |s| {
            s.num_tickets = n.min(8);
            1
        })
    })
}

/// `SSL_CTX_get_num_tickets`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_num_tickets")]
pub unsafe extern "C" fn SSL_CTX_get_num_tickets(c: *const SslCtx) -> usize {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(c) }.map_or(0, |c| c.s.num_tickets)
    })
}

/// `SSL3_RT_MAX_PLAIN_LENGTH`: default `recv_max_early_data`.
const RECV_MAX_EARLY_DATA: u32 = 16_384;

/// Defines `SSL_CTX_set_*` / `SSL_CTX_get_*` for a `u32` 0-RTT setting.
macro_rules! early_ctx_api {
    ($set:ident, $get:ident, $field:ident) => {
        #[doc = concat!("`", stringify!($set), "` (0-RTT, server).")]
        ///
        /// # Safety
        ///
        /// `c`: null or a valid context.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($set)))]
        pub unsafe extern "C" fn $set(c: *mut SslCtx, n: u32) -> c_int {
            crate::ffi::guard(0, || {
                // SAFETY: (a) `c`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) exclusive borrow for the call
                // (the C API forbids concurrent use of one object).
                unsafe { ctx_settings(c) }.map_or(0, |s| {
                    s.$field = n;
                    1
                })
            })
        }

        #[doc = concat!("`", stringify!($get), "`.")]
        ///
        /// # Safety
        ///
        /// `c`: null or a valid context.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($get)))]
        pub unsafe extern "C" fn $get(c: *const SslCtx) -> u32 {
            crate::ffi::guard(0, || {
                // SAFETY: (a) `c`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to it
                // during the call.
                unsafe { ctx_ref(c) }.map_or(0, |c| c.s.$field)
            })
        }
    };
}

early_ctx_api!(
    SSL_CTX_set_max_early_data,
    SSL_CTX_get_max_early_data,
    max_early_data
);
early_ctx_api!(
    SSL_CTX_set_recv_max_early_data,
    SSL_CTX_get_recv_max_early_data,
    recv_max_early_data
);

/// `SSL_CTX_set_session_id_context`: context of the sessions created by
/// this context's connections (at most 32 bytes; a cached session is
/// resumed only under the same context).
///
/// # Safety
///
/// `c`: null or a valid context; `sid` readable for `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_session_id_context")]
pub unsafe extern "C" fn SSL_CTX_set_session_id_context(
    c: *mut SslCtx,
    sid: *const c_uchar,
    len: c_uint,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) `sid` readable for `len` bytes (C contract).
        let Some(v) = (unsafe {
            super::session_v1::checked_sid_ctx(sid, len, c"SSL_CTX_set_session_id_context")
        }) else {
            return 0;
        };
        // SAFETY: (a)–(c) null or a valid context with no other access.
        unsafe { ctx_settings(c) }.map_or(0, |s| {
            s.v1.sid_ctx = v;
            1
        })
    })
}

// ---------------------------------------------------------------------------
// Client authentication (mTLS)
// ---------------------------------------------------------------------------

/// `SSL_CTX_set_client_cert_cb`: called when the connection starts if no
/// client certificate is set (OpenTLS cannot defer the call to the
/// server's `CertificateRequest`; the certificate is sent only if the
/// server asks for it).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_client_cert_cb")]
pub unsafe extern "C" fn SSL_CTX_set_client_cert_cb(c: *mut SslCtx, cb: ClientCertCb) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a valid context with no other access
        // during the call (contract forwarded to `ctx_settings`).
        if let Some(s) = unsafe { ctx_settings(c) } {
            s.client_cert_cb = cb;
        }
    });
}

/// `SSL_CTX_get_client_cert_cb`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_client_cert_cb")]
pub unsafe extern "C" fn SSL_CTX_get_client_cert_cb(c: *mut SslCtx) -> ClientCertCb {
    ffi::guard(None, || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.and_then(|c| c.s.client_cert_cb)
    })
}

/// `SSL_CTX_set_default_passwd_cb`: password of encrypted PEM private key
/// files (`SSL_CTX_use_PrivateKey_file`).
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_default_passwd_cb")]
pub unsafe extern "C" fn SSL_CTX_set_default_passwd_cb(
    c: *mut SslCtx,
    cb: crate::pem::PemPasswordCb,
) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a valid context with no other access.
        if let Some(s) = unsafe { ctx_settings(c) } {
            s.passwd_cb.0 = cb;
        }
    });
}

/// `SSL_CTX_set_default_passwd_cb_userdata`.
///
/// # Safety
///
/// `c`: null or a valid context; `u` is only handed back to the callback.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_default_passwd_cb_userdata")]
pub unsafe extern "C" fn SSL_CTX_set_default_passwd_cb_userdata(c: *mut SslCtx, u: *mut c_void) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a valid context with no other access.
        if let Some(s) = unsafe { ctx_settings(c) } {
            s.passwd_cb.1 = u as usize;
        }
    });
}

/// `SSL_CTX_get_default_passwd_cb`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_default_passwd_cb")]
pub unsafe extern "C" fn SSL_CTX_get_default_passwd_cb(
    c: *mut SslCtx,
) -> crate::pem::PemPasswordCb {
    ffi::guard(None, || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.and_then(|c| c.s.passwd_cb.0)
    })
}

/// `SSL_CTX_get_default_passwd_cb_userdata`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_default_passwd_cb_userdata")]
pub unsafe extern "C" fn SSL_CTX_get_default_passwd_cb_userdata(c: *mut SslCtx) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.map_or(core::ptr::null_mut(), |c| c.s.passwd_cb.1 as *mut c_void)
    })
}

/// `SSL_CTX_set_client_CA_list`: takes ownership of `list` (the previous
/// list is freed). Kept and returned by `SSL_CTX_get_client_CA_list` /
/// `SSL_get_client_CA_list`; not yet sent in the `CertificateRequest`
/// (`certificate_authorities` extension: missing from `tls-proto`).
///
/// # Safety
///
/// `c`: null or a valid context; `list`: null or a `STACK_OF(X509_NAME)`
/// handed over by the caller.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_client_CA_list")]
pub unsafe extern "C" fn SSL_CTX_set_client_CA_list(c: *mut SslCtx, list: *mut Stack) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a valid context with no other access.
        match unsafe { ctx_mut(c) } {
            Some(ctx) => {
                let old = core::mem::replace(&mut ctx.client_ca, list);
                // SAFETY: previous list owned by the context, replaced.
                unsafe { free_name_stack(old) };
            }
            // No context: the list handed over is freed (no leak).
            // SAFETY: ownership transferred by the caller.
            None => unsafe { free_name_stack(list) },
        }
    });
}

/// `SSL_CTX_get_client_CA_list`: list owned by the context.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CTX_get_client_CA_list")]
pub unsafe extern "C" fn SSL_CTX_get_client_CA_list(c: *const SslCtx) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid context, read only.
        unsafe { ctx_ref(c) }.map_or(core::ptr::null_mut(), |c| c.client_ca)
    })
}

/// `SSL_load_client_CA_file`: subject names of the certificates of a PEM
/// file (duplicates removed), as a new `STACK_OF(X509_NAME)`; null if the
/// file cannot be read or holds no certificate.
///
/// # Safety
///
/// `file`: null or a valid C string.
#[unsafe(export_name = "opentls_libssl_SSL_load_client_CA_file")]
pub unsafe extern "C" fn SSL_load_client_CA_file(file: *const c_char) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a bounded C string (`BIO_new_file`).
        let bio = unsafe { open(file) };
        if bio.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: open BIO, freed by `read_all_certs`.
        let certs = unsafe { read_all_certs(bio) };
        if certs.is_empty() {
            return core::ptr::null_mut();
        }
        let st = crate::stack::new_stack();
        for x in certs {
            // SAFETY: (a) `x` non-null, read by `read_all_certs`; (b) a
            // valid certificate; (c) local reference, read only here.
            let name = unsafe { X509_get_subject_name(x) };
            // SAFETY: (a) `st` non-null, created above; (b) a valid stack;
            // (c) local, no other access.
            let dup = unsafe { crate::stack::stack(st) }.is_some_and(|list| {
                list.items().iter().any(|&n| {
                    // SAFETY: (a)–(b) every stacked element is a valid
                    // name owned by `st`, `name` is valid while `x` lives;
                    // (c) both read only.
                    unsafe { crate::x509::X509_NAME_cmp(n.cast(), name) == 0 }
                })
            });
            if !dup {
                // SAFETY: `name` valid (above); the copy belongs to `st`.
                let copy = unsafe { X509_NAME_dup(name) };
                // SAFETY: `st` valid stack created above, `copy` handed over.
                unsafe { crate::stack::OPENSSL_sk_push(st, copy.cast()) };
            }
            // SAFETY: local reference released.
            unsafe { X509_free(x) };
        }
        st
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_lists() {
        assert_eq!(
            parse_cipher_list("ECDHE-ECDSA-AES128-GCM-SHA256"),
            [CipherSuite::EcdheEcdsaAes128GcmSha256]
        );
        assert_eq!(parse_cipher_list("HIGH:!aNULL:!MD5").len(), 6);
        assert_eq!(
            parse_cipher_list("ECDHE+AESGCM:!ECDSA"),
            [
                CipherSuite::EcdheRsaAes256GcmSha384,
                CipherSuite::EcdheRsaAes128GcmSha256
            ]
        );
        assert!(parse_cipher_list("PAS-UNE-SUITE").is_empty());
        assert!(parse_cipher_list("RC4-SHA:DES-CBC3-SHA").is_empty());
        assert_eq!(
            parse_ciphersuites("TLS_CHACHA20_POLY1305_SHA256:inconnue"),
            [CipherSuite::Tls13ChaCha20Poly1305Sha256]
        );
    }

    #[test]
    fn versions_policy() {
        let mut s = Settings::new();
        assert_eq!(s.versions(), [ProtocolVersion::Tls13]);
        s.min = 0x0303;
        assert_eq!(
            s.versions(),
            [ProtocolVersion::Tls13, ProtocolVersion::Tls12]
        );
        s.min = 0;
        s.max = 0x0303;
        assert_eq!(s.versions(), [ProtocolVersion::Tls12]);
        s.options |= OP_NO_TLSV1_2;
        assert!(s.versions().is_empty());
    }
}
