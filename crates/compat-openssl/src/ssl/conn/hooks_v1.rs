//! Connection side of the v1 target programs extensions (`ssl/v1.rs`):
//! `ClientHello`, certificate and message callbacks, server sessions,
//! verification parameters and verified chain, `Finished` messages, cipher
//! lists, per-connection client CA list and session context.
//!
//! State a callback may change while `Inner` is borrowed lives in
//! `SharedV1`; the rest in `ConnV1`.

use super::super::session_cache::ServerTicketer;
use super::super::v1::{CertCb, ClientHelloCb, MsgCb};
use super::{
    Arc, CStr, Cell, CertifiedKey, Conn, Error, EvpPkey, Inner, Io, RefCell, Role, Settings,
    SignatureScheme, Ssl, SslCipher, SslCtx, SslSession, Stack, X509, X509_free, X509_up_ref,
    c_char, c_int, c_long, c_uchar, c_uint, c_void, certified_parts, cipher_of, ctx_ref, ffi,
    outer, set_one, ssl_mut, ssl_ref, ssl_settings,
};
use crate::pkey::{EVP_PKEY_free, EVP_PKEY_up_ref};
use crate::x509_vfy::{Param, StoreCtx};
use tls_proto::handshake::msgs::ClientHello;
use tls_proto::hooks::{ClientHelloHook, MessageObserver};
use tls_proto::suites::{CipherSuite, ProtocolVersion};

/// `SSL_AD_INTERNAL_ERROR`.
const AD_INTERNAL_ERROR: c_int = 80;
/// `SSL_CLIENT_HELLO_SUCCESS`.
const CLIENT_HELLO_SUCCESS: c_int = 1;

/// Operations state (`Inner`) of the v1 extensions.
pub(crate) struct ConnV1 {
    /// Verification parameters (`SSL_get0_param`), owned, copied from the
    /// context's.
    pub(super) param: *mut Param,
    /// Verified chain of the peer (`SSL_get0_verified_chain`): owned stack
    /// of owned certificates, null before the verification.
    pub(super) verified: *mut Stack,
    /// Client: session given to `SSL_set_session` (one reference).
    pub(super) offered: *mut SslSession,
}

impl ConnV1 {
    /// State of a new connection of `ctx`.
    pub(super) fn new(ctx: &SslCtx) -> Self {
        Self {
            // SAFETY: (a)–(c) parameters owned by the context, read only.
            param: unsafe { crate::x509_vfy::param_dup(ctx.v1.param) },
            verified: core::ptr::null_mut(),
            offered: core::ptr::null_mut(),
        }
    }

    /// Records the chain built by the verification of `sc`.
    ///
    /// # Safety
    ///
    /// `sc`: initialised store context after `X509_verify_cert`.
    pub(super) unsafe fn keep_chain(&mut self, sc: *mut StoreCtx) {
        // SAFETY: (a)–(c) valid context (contract); new owned stack.
        let chain = unsafe { crate::x509_vfy::X509_STORE_CTX_get1_chain(sc) };
        if !chain.is_null() {
            free_x509_stack(core::mem::replace(&mut self.verified, chain));
        }
    }

    /// Records the session given to `SSL_set_session` (reference taken).
    ///
    /// # Safety
    ///
    /// `sess`: null or a valid session.
    pub(super) unsafe fn offer(&mut self, sess: *mut SslSession) {
        // SAFETY: (a)–(c) null or a valid session (contract).
        unsafe { super::super::session::SSL_SESSION_up_ref(sess) };
        let old = core::mem::replace(&mut self.offered, sess);
        // SAFETY: (a)–(c) reference held until now (null accepted).
        unsafe { super::super::session::SSL_SESSION_free(old) };
    }

    /// Client, TLS 1.3 resumption done: like OpenSSL, the offered session
    /// is single use (no longer resumable).
    pub(super) fn consume_offer(&self) {
        // SAFETY: (a)–(c) reference held by the connection (null accepted).
        if let Some(r) = unsafe { super::super::session::session(self.offered) } {
            r.not_resumable
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Applies the connection's verification parameters to `sc`.
    ///
    /// # Safety
    ///
    /// `sc`: initialised store context.
    pub(super) unsafe fn apply_param(&self, sc: *mut StoreCtx) {
        // SAFETY: (a)–(c) valid context (contract), its own parameters.
        let dst = unsafe { crate::x509_vfy::X509_STORE_CTX_get0_param(sc) };
        // SAFETY: (a)–(c) both parameters valid and distinct.
        unsafe { crate::x509_vfy::param_overlay(dst, self.param) };
    }
}

impl Drop for ConnV1 {
    fn drop(&mut self) {
        // SAFETY: (a)–(c) owned parameters, not used afterwards.
        unsafe { crate::x509_vfy::X509_VERIFY_PARAM_free(self.param) };
        free_x509_stack(self.verified);
        // SAFETY: (a)–(c) reference held by the connection (null accepted).
        unsafe { super::super::session::SSL_SESSION_free(self.offered) };
    }
}

/// Frees an owned stack of owned certificates (null accepted).
fn free_x509_stack(st: *mut Stack) {
    // SAFETY: (a)–(c) null or a stack owned by the caller.
    if let Some(list) = unsafe { crate::stack::stack(st) } {
        for &x in list.items() {
            // SAFETY: (a)–(c) reference held by the stack, freed once.
            unsafe { X509_free(x.cast()) };
        }
    }
    // SAFETY: (a)–(c) elements freed above; stack not used afterwards.
    unsafe { crate::stack::OPENSSL_sk_free(st) };
}

/// Certificate set during a callback (`Inner` borrowed).
#[derive(Default)]
pub(super) struct Stash {
    /// Certificate (one reference).
    cert: Option<*mut X509>,
    /// Key (one reference).
    key: Option<*mut EvpPkey>,
    /// Chain (one reference each), if replaced.
    chain: Option<Vec<*mut X509>>,
    /// Chain building store (`SSL_set1_chain_cert_store`; one reference).
    chain_store: Option<*mut crate::x509_vfy::Store>,
}

impl Stash {
    /// Releases the references.
    fn clear(&mut self) {
        for x in self
            .cert
            .take()
            .into_iter()
            .chain(self.chain.take().unwrap_or_default())
        {
            // SAFETY: (a)–(c) reference held by the stash.
            unsafe { X509_free(x) };
        }
        if let Some(k) = self.key.take() {
            // SAFETY: (a)–(c) reference held by the stash.
            unsafe { EVP_PKEY_free(k) };
        }
        if let Some(st) = self.chain_store.take() {
            // SAFETY: (a)–(c) reference held by the stash.
            unsafe { crate::x509_vfy::X509_STORE_free(st) };
        }
    }
}

/// `SSL_ctrl` chain commands during a callback (operations state borrowed):
/// `SSL_set0/1_chain`, `SSL_add0/1_chain_cert`, `SSL_set0/1_chain_cert_store`
/// and `SSL_build_cert_chain` act on the stash, applied when the callback
/// returns (lighttpd's certificate callback). `None`: not such a command.
///
/// # Safety
///
/// `s`: null or a valid connection; `parg` as the command requires.
pub(super) unsafe fn callback_ctrl(
    s: *mut Ssl,
    cmd: c_int,
    larg: c_long,
    parg: *mut c_void,
) -> Option<c_long> {
    use super::super::ctx::{
        CTRL_BUILD_CERT_CHAIN, CTRL_CHAIN, CTRL_CHAIN_CERT, CTRL_SET_CHAIN_CERT_STORE, chain_for,
    };
    if !matches!(
        cmd,
        CTRL_CHAIN | CTRL_CHAIN_CERT | CTRL_SET_CHAIN_CERT_STORE | CTRL_BUILD_CERT_CHAIN
    ) {
        return None;
    }
    // SAFETY: (a)–(c) null or a valid connection, shared access.
    let o = unsafe { outer(s) }?;
    let Ok(mut st) = o.sh.v1.stash.try_borrow_mut() else {
        return Some(0);
    };
    let release = |list: Vec<*mut X509>| {
        for x in list {
            // SAFETY: (a)–(c) reference held by the stash until now.
            unsafe { X509_free(x) };
        }
    };
    Some(match cmd {
        CTRL_CHAIN => {
            let mut list = Vec::new();
            // SAFETY: `parg`: null or a `STACK_OF(X509)` (C contract).
            if let Some(stk) = unsafe { crate::stack::stack(parg.cast()) } {
                for &x in stk.items() {
                    if larg != 0 {
                        // SAFETY: (a)–(c) live certificate of the caller's stack.
                        unsafe { X509_up_ref(x.cast()) };
                    }
                    list.push(x.cast());
                }
            }
            if larg == 0 && !parg.is_null() {
                // SAFETY: stack handed over; its references now in `list`.
                unsafe { crate::stack::OPENSSL_sk_free(parg.cast()) };
            }
            release(st.chain.replace(list).unwrap_or_default());
            1
        }
        CTRL_CHAIN_CERT => {
            if parg.is_null() {
                return Some(0);
            }
            if larg != 0 {
                // SAFETY: (a)–(c) live certificate from the caller.
                unsafe { X509_up_ref(parg.cast()) };
            }
            st.chain.get_or_insert_with(Vec::new).push(parg.cast());
            1
        }
        CTRL_SET_CHAIN_CERT_STORE => {
            if larg != 0 {
                // SAFETY: `parg`: null or a live store (C contract).
                unsafe { crate::x509_vfy::X509_STORE_up_ref(parg.cast()) };
            }
            let new = (!parg.is_null()).then_some(parg.cast());
            if let Some(old) = core::mem::replace(&mut st.chain_store, new) {
                // SAFETY: (a)–(c) reference held by the stash until now.
                unsafe { crate::x509_vfy::X509_STORE_free(old) };
            }
            1
        }
        _ => {
            // CTRL_BUILD_CERT_CHAIN on the stashed certificate.
            let store = st.chain_store.unwrap_or_else(|| {
                // SAFETY: (a)–(c) context held by the connection.
                unsafe { ctx_ref(o.sh.ctx.get()) }.map_or(core::ptr::null_mut(), |c| c.store)
            });
            let cert = st.cert.unwrap_or(core::ptr::null_mut());
            let chain = st.chain.clone().unwrap_or_default();
            // SAFETY: stashed references and context store, alive for the call.
            match unsafe { chain_for(cert, &chain, store, larg) } {
                Some((new, rv)) => {
                    release(st.chain.replace(new).unwrap_or_default());
                    rv
                }
                None => 0,
            }
        }
    })
}

/// Extensions of a `ClientHello` (type, content), in wire order.
pub(super) type HelloExts = Vec<(u16, Vec<u8>)>;

/// What is kept of the last `ClientHello` received (server).
#[derive(Default)]
pub(super) struct HelloInfo {
    /// Received (`SSL_get_state`).
    pub(super) seen: bool,
    /// Suites, as on the wire (`SSL_client_hello_get0_ciphers`).
    pub(super) suites: Vec<u8>,
    /// TLS 1.3 or DTLS 1.3 offered (`supported_versions`).
    pub(super) tls13: bool,
    /// Content of `signed_certificate_timestamp`, if offered.
    pub(super) sct: Option<Vec<u8>>,
}

impl HelloInfo {
    /// From a decoded `ClientHello`.
    fn new(hello: &ClientHello<'_>) -> Self {
        let versions = hello
            .extensions
            .get(43)
            .and_then(|d| tls_proto::handshake::ext::supported_versions_client(d).ok())
            .unwrap_or_default();
        Self {
            seen: true,
            suites: hello
                .cipher_suites
                .iter()
                .flat_map(|s| s.to_be_bytes())
                .collect(),
            tls13: versions.contains(&ProtocolVersion::TLS13_WIRE)
                || versions.contains(&ProtocolVersion::DTLS13_WIRE),
            sct: hello.extensions.get(18).map(<[u8]>::to_vec),
        }
    }
}

/// Shared state (`Shared`) of the v1 extensions.
pub(crate) struct SharedV1 {
    /// Session context (`SSL_set_session_id_context`).
    pub(super) sid_ctx: RefCell<Vec<u8>>,
    /// Extensions of the `ClientHello` during the callback.
    pub(super) hello: RefCell<Option<HelloExts>>,
    /// Last `ClientHello` received.
    pub(super) hello_info: RefCell<HelloInfo>,
    /// Suites offered by the client (server).
    pub(super) client_suites: RefCell<Vec<u16>>,
    /// `SSL_get_client_ciphers` stack (static elements).
    pub(super) client_ciphers: Cell<*mut Stack>,
    /// `SSL_get_ciphers` stack (static elements).
    pub(super) ciphers: Cell<*mut Stack>,
    /// Server session (one reference): created or resumed.
    pub(super) session: Cell<*mut SslSession>,
    /// Certificate set from a callback.
    pub(super) stash: RefCell<Stash>,
    /// Per-connection client CA list (`SSL_set_client_CA_list`), owned.
    pub(super) client_ca: Cell<*mut Stack>,
    /// Settings changed by the callbacks (`late.rs`).
    pub(super) late: super::late::Late,
}

impl SharedV1 {
    /// State of a new connection with settings `s`.
    pub(super) fn new(s: &Settings) -> Self {
        Self {
            sid_ctx: RefCell::new(s.v1.sid_ctx.clone()),
            hello: RefCell::new(None),
            hello_info: RefCell::new(HelloInfo::default()),
            client_suites: RefCell::new(Vec::new()),
            client_ciphers: Cell::new(core::ptr::null_mut()),
            ciphers: Cell::new(core::ptr::null_mut()),
            session: Cell::new(core::ptr::null_mut()),
            stash: RefCell::new(Stash::default()),
            client_ca: Cell::new(core::ptr::null_mut()),
            late: super::late::Late::default(),
        }
    }

    /// Server session, if any (borrowed).
    pub(super) fn session(&self) -> *mut SslSession {
        self.session.get()
    }

    /// Certificate set by the running callback, if any (borrowed).
    pub(super) fn stashed_cert(&self) -> Option<*mut X509> {
        self.stash.try_borrow().ok().and_then(|st| st.cert)
    }

    /// Client CA list of the connection, if set.
    pub(super) fn client_ca(&self) -> *mut Stack {
        self.client_ca.get()
    }
}

impl Drop for SharedV1 {
    fn drop(&mut self) {
        // SAFETY: (a)–(c) stacks of static elements owned here (null
        // accepted).
        unsafe { crate::stack::OPENSSL_sk_free(self.client_ciphers.get()) };
        // SAFETY: same.
        unsafe { crate::stack::OPENSSL_sk_free(self.ciphers.get()) };
        // SAFETY: (a)–(c) reference held by the connection (null accepted).
        unsafe { super::super::session::SSL_SESSION_free(self.session.get()) };
        // SAFETY: (a)–(c) names stack owned by the connection.
        unsafe { super::super::ctx::free_name_stack(self.client_ca.get()) };
        self.stash.get_mut().clear();
    }
}

/// Session context of the connection `ssl`.
pub(crate) fn v1_sid_ctx(ssl: *const Ssl) -> Vec<u8> {
    // SAFETY: (a)–(c) live connection (caller: its own handshake).
    unsafe { outer(ssl) }.map_or_else(Vec::new, |o| o.sh.v1.sid_ctx.borrow().clone())
}

/// `sess` (reference handed over) becomes the server session of `ssl`.
pub(crate) fn v1_adopt_session(ssl: *mut Ssl, sess: *mut SslSession) {
    // SAFETY: (a)–(c) live connection (caller: its own handshake).
    match unsafe { outer(ssl) } {
        Some(o) => {
            let old = o.sh.v1.session.replace(sess);
            // SAFETY: (a)–(c) reference held by the connection until now.
            unsafe { super::super::session::SSL_SESSION_free(old) };
        }
        // SAFETY: (a)–(c) reference handed over, not kept.
        None => unsafe { super::super::session::SSL_SESSION_free(sess) },
    }
}

/// `ClientHello` hook: records the offered suites, calls the application
/// callback (`SSL_CTX_set_client_hello_cb`).
pub(super) struct HelloHook {
    /// `SSL *` (address).
    pub(super) ssl: usize,
    /// Callback and its argument (address).
    pub(super) cb: (ClientHelloCb, usize),
}

impl ClientHelloHook for HelloHook {
    fn client_hello(&self, hello: &ClientHello<'_>) -> Result<(), Error> {
        let ssl = self.ssl as *mut Ssl;
        // SAFETY: (a)–(c) the `SSL` owns the connection calling this hook.
        let Some(o) = (unsafe { outer(ssl) }) else {
            return Err(Error::internal("missing connection"));
        };
        // Like OpenSSL: the offered suites (`SSL_get_client_ciphers`) are
        // known only after the callback.
        let record = || {
            o.sh.v1
                .client_suites
                .borrow_mut()
                .clone_from(&hello.cipher_suites);
        };
        o.sh.v1.client_suites.borrow_mut().clear();
        *o.sh.v1.hello_info.borrow_mut() = HelloInfo::new(hello);
        let (Some(cb), arg) = self.cb else {
            record();
            return Ok(());
        };
        let exts = hello
            .extensions
            .types()
            .filter_map(|t| hello.extensions.get(t).map(|d| (t, d.to_vec())))
            .collect();
        *o.sh.v1.hello.borrow_mut() = Some(exts);
        let mut al = AD_INTERNAL_ERROR;
        // SAFETY: application callback with its argument; `al` local and
        // writable (`SSL_client_hello_cb_fn` contract).
        let r = unsafe { cb(ssl, &raw mut al, arg as *mut c_void) };
        *o.sh.v1.hello.borrow_mut() = None;
        record();
        if r == CLIENT_HELLO_SUCCESS {
            return Ok(());
        }
        // SSL_CLIENT_HELLO_RETRY (-1) cannot suspend the handshake here:
        // failure, like SSL_CLIENT_HELLO_ERROR.
        let d = u8::try_from(al).unwrap_or(80);
        Err(Error::protocol(
            tls_proto::alert::AlertDescription::from_u8(d),
            "client hello callback: refusal",
        ))
    }

    fn reconfigure(
        &self,
        stage: tls_proto::hooks::ReconfigureStage,
        current: &tls_proto::config::ServerConfig,
    ) -> Result<Option<tls_proto::config::ServerConfig>, Error> {
        super::late::reconfigure(self.ssl as *mut Ssl, stage, current)
    }
}

/// Message callback (`SSL_CTX_set_msg_callback`): handshake messages,
/// alerts and `change_cipher_spec` (no record headers).
pub(super) struct MsgObserver {
    /// `SSL *` (address).
    ssl: usize,
    /// Callback.
    cb: unsafe extern "C" fn(c_int, c_int, c_int, *const c_void, usize, *mut Ssl, *mut c_void),
    /// Argument (address).
    arg: usize,
    /// Protocol version reported.
    version: c_int,
}

impl MessageObserver for MsgObserver {
    fn message(&self, sent: bool, content_type: u8, message: &[u8]) {
        // SAFETY: application callback; `message` readable over its length
        // during the call.
        unsafe {
            (self.cb)(
                c_int::from(sent),
                self.version,
                c_int::from(content_type),
                message.as_ptr().cast(),
                message.len(),
                self.ssl as *mut Ssl,
                self.arg as *mut c_void,
            );
        }
    }
}

impl Inner {
    /// Message observer of the connection, if a callback is set.
    pub(super) fn msg_observer(&self, versions: &[ProtocolVersion]) -> Option<Arc<MsgObserver>> {
        let (Some(cb), arg) = self.s.v1.msg_cb else {
            return None;
        };
        let version = if versions.contains(&ProtocolVersion::Tls13) {
            0x0304
        } else {
            0x0303
        };
        Some(Arc::new(MsgObserver {
            ssl: self.owner as usize,
            cb,
            arg,
            version,
        }))
    }

    /// Server: `ClientHello` hook and session handling.
    pub(super) fn server_v1(
        &self,
        mut cfg: tls_proto::config::ServerConfig,
        versions: &[ProtocolVersion],
    ) -> Result<tls_proto::config::ServerConfig, Error> {
        let orig = self.sh().orig_ctx;
        // SAFETY: (a)–(c) original context held by the connection.
        let Some(c) = (unsafe { ctx_ref(orig) }) else {
            return Ok(cfg);
        };
        cfg = cfg.with_client_hello_hook(Arc::new(HelloHook {
            ssl: self.owner as usize,
            cb: c.v1.client_hello_cb,
        }));
        if let Some(o) = self.msg_observer(versions) {
            cfg = cfg.with_message_observer(o);
        }
        let no_ticket = self.s.options & super::OP_NO_TICKET != 0;
        let cache = c.sess_cache_mode & super::super::session_cache::CACHE_SERVER != 0;
        let lifetime = u32::try_from(c.v1.timeout().clamp(0, 7 * 24 * 3600)).unwrap_or(7200);
        let ticketer = Arc::new(ServerTicketer {
            ssl: self.owner as usize,
            ctx: orig as usize,
            stateful: no_ticket,
            lifetime,
            default: c.ticketer.clone(),
            verify_result: self.verify_result,
            renew: std::sync::atomic::AtomicBool::new(false),
        });
        if (!no_ticket || cache) && self.s.num_tickets > 0 {
            let n = u8::try_from(self.s.num_tickets).unwrap_or(8);
            cfg = cfg.with_session_tickets(ticketer.clone(), n)?;
        }
        if no_ticket {
            cfg = cfg.without_tls12_tickets();
        }
        if cache {
            cfg = cfg.with_session_store(ticketer);
        }
        Ok(cfg)
    }

    /// Can a callback set the server certificate (certificate callback,
    /// `ClientHello` or server name callback switching context)?
    pub(super) fn cert_from_callback(&self) -> bool {
        // SAFETY: (a)–(c) original context held by the connection, read only.
        let ctx = unsafe { ctx_ref(self.sh().orig_ctx) };
        self.s.v1.cert_cb.0.is_some()
            || ctx.is_some_and(|c| c.v1.client_hello_cb.0.is_some() || c.servername_cb.0.is_some())
    }

    /// Server callbacks that can read or change the settings (those of
    /// [`Self::cert_from_callback`], OCSP callback)?
    pub(super) fn server_callbacks(&self) -> bool {
        // SAFETY: (a)–(c) current context held by the connection, read only.
        let ctx = unsafe { ctx_ref(self.sh().ctx.get()) };
        self.cert_from_callback() || ctx.is_some_and(|c| c.status_cb.0.is_some())
    }
}

/// Certificate callback (server, or client asked for a certificate), then
/// the certificate set by it.
///
/// # Errors
///
/// Refusal by the callback (`internal_error`).
pub(super) fn run_cert_cb(
    ssl: *mut Ssl,
    sh: &super::Shared,
    cert_cb: (CertCb, usize),
    sigalgs: Option<&[SignatureScheme]>,
) -> Result<Option<Arc<CertifiedKey>>, Error> {
    if let (Some(cb), arg) = cert_cb {
        // SAFETY: application callback with its argument.
        let r = unsafe { cb(ssl, arg as *mut c_void) };
        if r <= 0 {
            return Err(Error::protocol(
                tls_proto::alert::AlertDescription::InternalError,
                "certificate callback failed",
            ));
        }
    }
    let mut st = sh.v1.stash.borrow_mut();
    let (Some(cert), Some(key)) = (st.cert, st.key) else {
        st.clear();
        return Ok(None);
    };
    let chain = st.chain.clone().unwrap_or_default();
    // SAFETY: (a)–(c) references held by the stash during the call.
    let ck = unsafe { certified_parts(cert, &chain, key, sigalgs) };
    st.clear();
    Ok(ck)
}

/// Stashes a certificate, key or chain set during a callback; 1 if the
/// connection exists.
///
/// # Safety
///
/// `s`: null or a valid connection; the pointers null or valid objects.
pub(super) unsafe fn stash(
    s: *mut Ssl,
    cert: *mut X509,
    key: *mut EvpPkey,
    chain: Option<&[*mut X509]>,
) -> c_int {
    // SAFETY: (a)–(c) null or a valid connection, shared access.
    let Some(o) = (unsafe { outer(s) }) else {
        return 0;
    };
    let Ok(mut st) = o.sh.v1.stash.try_borrow_mut() else {
        return 0;
    };
    if !cert.is_null() {
        // SAFETY: (a)–(c) valid certificate (contract): the stash's reference.
        unsafe { X509_up_ref(cert) };
        if let Some(old) = st.cert.replace(cert) {
            // SAFETY: (a)–(c) reference held by the stash until now.
            unsafe { X509_free(old) };
        }
    }
    if !key.is_null() {
        // SAFETY: (a)–(c) valid key (contract): the stash's reference.
        unsafe { EVP_PKEY_up_ref(key) };
        if let Some(old) = st.key.replace(key) {
            // SAFETY: (a)–(c) reference held by the stash until now.
            unsafe { EVP_PKEY_free(old) };
        }
    }
    if let Some(list) = chain {
        for &x in list {
            // SAFETY: (a)–(c) valid certificates (contract).
            unsafe { X509_up_ref(x) };
        }
        for x in st.chain.replace(list.to_vec()).unwrap_or_default() {
            // SAFETY: (a)–(c) reference held by the stash until now.
            unsafe { X509_free(x) };
        }
    }
    1
}

/// Stack of static `SSL_CIPHER`s for `suites` (null if none known), kept
/// in `slot` (replaced only if its content changes).
fn cipher_stack(slot: &Cell<*mut Stack>, suites: impl Iterator<Item = CipherSuite>) -> *mut Stack {
    let items: Vec<*mut c_void> = suites
        .map(cipher_of)
        .filter(|p| !p.is_null())
        .map(|p| p.cast_mut().cast())
        .collect();
    let cur = slot.get();
    // SAFETY: (a)–(c) stack owned by the connection (null accepted).
    if unsafe { crate::stack::stack(cur) }.is_some_and(|st| st.items() == items.as_slice()) {
        return cur;
    }
    let st = crate::stack::new_stack();
    for p in items {
        // SAFETY: (a)–(c) fresh stack; static element.
        unsafe { crate::stack::OPENSSL_sk_push(st, p) };
    }
    let old = slot.replace(st);
    // SAFETY: (a)–(c) previous stack of static elements, owned.
    unsafe { crate::stack::OPENSSL_sk_free(old) };
    st
}

// ---------------------------------------------------------------------------
// Exported functions
// ---------------------------------------------------------------------------

/// `SSL_set_session_id_context` (at most 32 bytes); usable from the
/// `ClientHello` callback (Apache `mod_ssl`).
///
/// # Safety
///
/// `s`: null or a valid connection; `sid` readable for `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_set_session_id_context")]
pub unsafe extern "C" fn SSL_set_session_id_context(
    s: *mut Ssl,
    sid: *const c_uchar,
    len: c_uint,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `sid` readable for `len` bytes (C contract).
        let Some(v) = (unsafe {
            super::super::session_v1::checked_sid_ctx(sid, len, c"SSL_set_session_id_context")
        }) else {
            return 0;
        };
        // SAFETY: (a)–(c) null or a valid connection, shared access.
        unsafe { outer(s) }.map_or(0, |o| {
            *o.sh.v1.sid_ctx.borrow_mut() = v;
            1
        })
    })
}

/// `SSL_client_hello_get0_ext`: content of extension `t` of the received
/// `ClientHello`, only during the `ClientHello` callback; 1 if present.
///
/// # Safety
///
/// `s`: null or a valid connection; `out`, `outlen`: null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_client_hello_get0_ext")]
pub unsafe extern "C" fn SSL_client_hello_get0_ext(
    s: *mut Ssl,
    t: c_uint,
    out: *mut *const c_uchar,
    outlen: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid connection, shared access.
        let Some(o) = (unsafe { outer(s) }) else {
            return 0;
        };
        let hello = o.sh.v1.hello.borrow();
        let Some(data) = hello
            .as_ref()
            .and_then(|l| l.iter().find(|(k, _)| c_uint::from(*k) == t))
            .map(|(_, d)| d)
        else {
            return 0;
        };
        // The vector lives until the end of the callback (`hello` reset
        // after it), as OpenSSL's pointer into the `ClientHello`.
        if !out.is_null() {
            // SAFETY: (a)–(c) writable pointer (C contract).
            unsafe { out.write(data.as_ptr()) };
        }
        if !outlen.is_null() {
            // SAFETY: (a)–(c) writable pointer (C contract).
            unsafe { outlen.write(data.len()) };
        }
        1
    })
}

/// `SSL_get0_param`: verification parameters of the connection (copy of
/// the context's at `SSL_new`), applied when the peer is verified.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get0_param")]
pub unsafe extern "C" fn SSL_get0_param(s: *mut Ssl) -> *mut Param {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid connection, read only.
        unsafe { ssl_ref(s) }.map_or(core::ptr::null_mut(), |x| x.v1.param)
    })
}

/// `SSL_get0_verified_chain`: chain built by the last verification of the
/// peer (borrowed), null before.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get0_verified_chain")]
pub unsafe extern "C" fn SSL_get0_verified_chain(s: *const Ssl) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid connection, read only.
        unsafe { ssl_ref(s) }.map_or(core::ptr::null_mut(), |x| x.v1.verified)
    })
}

/// Copies `msg` into `buf` (at most `count` bytes); its full length.
///
/// # Safety
///
/// `buf`: null or `count` writable bytes.
unsafe fn copy_finished(msg: &[u8], buf: *mut c_void, count: usize) -> usize {
    let n = msg.len().min(count);
    if !buf.is_null() && n > 0 {
        // SAFETY: (a)–(c) `buf` writable for `count` ≥ `n` bytes (contract),
        // distinct from the connection's buffer.
        unsafe { core::ptr::copy_nonoverlapping(msg.as_ptr(), buf.cast::<u8>(), n) };
    }
    msg.len()
}

/// `SSL_get_finished`: last `Finished` sent (its `verify_data`).
///
/// # Safety
///
/// `s`: null or a valid connection; `buf`: null or `count` writable bytes.
#[unsafe(export_name = "opentls_libssl_SSL_get_finished")]
pub unsafe extern "C" fn SSL_get_finished(s: *const Ssl, buf: *mut c_void, count: usize) -> usize {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid connection, read only.
        let Some(x) = (unsafe { ssl_ref(s) }) else {
            return 0;
        };
        let msg = x
            .conn
            .as_ref()
            .map_or(&[][..], |c| on_conn!(c, |y| y.finished_sent()));
        // SAFETY: contract forwarded.
        unsafe { copy_finished(msg, buf, count) }
    })
}

/// `SSL_get_peer_finished`: last `Finished` received.
///
/// # Safety
///
/// `s`: null or a valid connection; `buf`: null or `count` writable bytes.
#[unsafe(export_name = "opentls_libssl_SSL_get_peer_finished")]
pub unsafe extern "C" fn SSL_get_peer_finished(
    s: *const Ssl,
    buf: *mut c_void,
    count: usize,
) -> usize {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid connection, read only.
        let Some(x) = (unsafe { ssl_ref(s) }) else {
            return 0;
        };
        let msg = x
            .conn
            .as_ref()
            .map_or(&[][..], |c| on_conn!(c, |y| y.finished_received()));
        // SAFETY: contract forwarded.
        unsafe { copy_finished(msg, buf, count) }
    })
}

/// `SSL_get_ciphers`: suites of the connection (TLS 1.3 then TLS 1.2),
/// borrowed stack.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_ciphers")]
pub unsafe extern "C" fn SSL_get_ciphers(s: *const Ssl) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid connection, read only.
        let Some(o) = (unsafe { outer(s) }) else {
            return core::ptr::null_mut();
        };
        // TLS 1.3 then TLS 1.2, as OpenSSL's list.
        let list = |s: &Settings| -> Vec<CipherSuite> {
            s.suites13.iter().chain(&s.suites12).copied().collect()
        };
        // SAFETY: (a)–(c) same.
        match unsafe { super::late::read_settings(s, list) } {
            Some(l) => cipher_stack(&o.sh.v1.ciphers, l.into_iter()),
            None => core::ptr::null_mut(),
        }
    })
}

/// `SSL_get_client_ciphers`: suites offered by the client known to
/// OpenTLS (server, after the `ClientHello`), borrowed stack; null
/// otherwise.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_client_ciphers")]
pub unsafe extern "C" fn SSL_get_client_ciphers(s: *const Ssl) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid connection, shared access.
        let Some(o) = (unsafe { outer(s) }) else {
            return core::ptr::null_mut();
        };
        let offered = o.sh.v1.client_suites.borrow();
        if o.sh.role.get() != Role::Server || offered.is_empty() {
            return core::ptr::null_mut();
        }
        cipher_stack(
            &o.sh.v1.client_ciphers,
            offered.iter().filter_map(|&v| CipherSuite::from_u16(v)),
        )
    })
}

/// `SSL_set0_rbio`: read transport (reference handed over).
///
/// # Safety
///
/// `s`: null or a valid connection; `b`: null or a valid BIO.
#[unsafe(export_name = "opentls_libssl_SSL_set0_rbio")]
pub unsafe extern "C" fn SSL_set0_rbio(s: *mut Ssl, b: *mut crate::bio::Bio) {
    ffi::guard((), || set0_bio(s, b, true));
}

/// `SSL_set0_wbio`: write transport (reference handed over).
///
/// # Safety
///
/// `s`: null or a valid connection; `b`: null or a valid BIO.
#[unsafe(export_name = "opentls_libssl_SSL_set0_wbio")]
pub unsafe extern "C" fn SSL_set0_wbio(s: *mut Ssl, b: *mut crate::bio::Bio) {
    ffi::guard((), || set0_bio(s, b, false));
}

/// Common part of `SSL_set0_rbio` / `SSL_set0_wbio`.
fn set0_bio(s: *mut Ssl, b: *mut crate::bio::Bio, read: bool) {
    // SAFETY: (a)–(c) null or a valid connection, exclusive (C contract).
    match unsafe { ssl_mut(s) } {
        Some(mut x) => {
            let io = if b.is_null() { Io::None } else { Io::Bio(b) };
            set_one(&mut x, read, io);
        }
        // SAFETY: (a)–(c) reference handed over, not kept.
        None => unsafe { crate::bio::BIO_free_all(b) },
    }
}

/// Defines an exported `SSL` setter acting on the connection's settings.
macro_rules! ssl_set {
    ($(#[$doc:meta])* $name:ident, $ty:ty, |$st:ident, $v:ident| $body:expr) => {
        $(#[$doc])*
        ///
        /// # Safety
        ///
        /// `s`: null or a valid connection.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($name)))]
        pub unsafe extern "C" fn $name(s: *mut Ssl, $v: $ty) {
            ffi::guard((), || {
                // SAFETY: (a)–(c) null or a valid connection, exclusive
                // borrow for the call (C contract).
                if let Some(mut $st) = unsafe { ssl_settings(s) } {
                    $body;
                }
            })
        }
    };
}

ssl_set!(
    /// `SSL_set_msg_callback` (argument: `SSL_set_msg_callback_arg`).
    SSL_set_msg_callback, MsgCb, |st, cb| st.v1.msg_cb.0 = cb
);
ssl_set!(
    /// `SSL_set_read_ahead`: recorded only (records are read in chunks).
    SSL_set_read_ahead, c_int, |st, yes| st.v1.read_ahead = yes != 0
);
ssl_set!(
    /// `SSL_set_quiet_shutdown`: `SSL_shutdown` then only marks the
    /// connection closed, without sending `close_notify`.
    SSL_set_quiet_shutdown, c_int, |st, mode| st.v1.quiet_shutdown = mode != 0
);

/// `SSL_get_read_ahead`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_read_ahead")]
pub unsafe extern "C" fn SSL_get_read_ahead(s: *const Ssl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid connection, read only.
        unsafe { ssl_ref(s) }.map_or(0, |x| c_int::from(x.s.v1.read_ahead))
    })
}

/// `SSL_get_verify_callback`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_verify_callback")]
pub unsafe extern "C" fn SSL_get_verify_callback(s: *const Ssl) -> crate::x509_vfy::VerifyCb {
    ffi::guard(None, || {
        // SAFETY: (a)–(c) null or a valid connection, read only.
        unsafe { ssl_ref(s) }.and_then(|x| x.s.verify_cb)
    })
}

/// `SSL_get_verify_depth` (-1: not set).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_get_verify_depth")]
pub unsafe extern "C" fn SSL_get_verify_depth(s: *const Ssl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a valid connection, read only.
        unsafe { ssl_ref(s) }.map_or(0, |x| x.s.verify_depth)
    })
}

/// `SSL_set_client_CA_list`: names sent by this connection in its
/// `CertificateRequest` (list handed over).
///
/// # Safety
///
/// `s`: null or a valid connection; `list`: null or an owned
/// `STACK_OF(X509_NAME)`.
#[unsafe(export_name = "opentls_libssl_SSL_set_client_CA_list")]
pub unsafe extern "C" fn SSL_set_client_CA_list(s: *mut Ssl, list: *mut Stack) {
    ffi::guard((), || {
        // SAFETY: (a)–(c) null or a valid connection, shared access.
        match unsafe { outer(s) } {
            Some(o) => {
                let old = o.sh.v1.client_ca.replace(list);
                o.sh.v1.late.touch();
                // SAFETY: (a)–(c) previous list owned by the connection.
                unsafe { super::super::ctx::free_name_stack(old) };
            }
            // SAFETY: (a)–(c) ownership handed over, freed (no leak).
            None => unsafe { super::super::ctx::free_name_stack(list) },
        }
    });
}

/// `SSL_use_cert_and_key`: certificate, key and (if `chain` is not null)
/// chain of the connection; with `override_` = 0, refused if a certificate
/// is already set. Usable from the certificate callback.
///
/// # Safety
///
/// `s`: null or a valid connection; `x`, `k`: null or valid objects;
/// `chain`: null or a `STACK_OF(X509)`.
#[unsafe(export_name = "opentls_libssl_SSL_use_cert_and_key")]
pub unsafe extern "C" fn SSL_use_cert_and_key(
    s: *mut Ssl,
    x: *mut X509,
    k: *mut EvpPkey,
    chain: *mut Stack,
    override_: c_int,
) -> c_int {
    ffi::guard(0, || {
        if x.is_null() || k.is_null() {
            super::raise_ssl(
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"ssl_set_cert_and_key",
                None,
            );
            return 0;
        }
        // SAFETY: (a)–(c) null or a valid stack (contract), read only.
        let list: Option<Vec<*mut X509>> = unsafe { crate::stack::stack(chain) }
            .map(|st| st.items().iter().map(|p| p.cast::<X509>()).collect());
        // SAFETY: (a)–(c) null or a valid connection, exclusive (contract).
        if let Some(mut st) = unsafe { ssl_settings(s) } {
            // SAFETY: (a)–(c) valid objects (checked above and contract).
            return unsafe {
                crate::ssl::cert_slots::use_cert_and_key(
                    &mut st,
                    x,
                    k,
                    list.as_deref(),
                    override_ != 0,
                )
            };
        }
        // SAFETY: (a)–(c) valid objects (contract), read only.
        if let Err(r) = unsafe { crate::ssl::cert_slots::check_pair(x, k) } {
            super::raise_ssl(r, c"ssl_set_cert_and_key", None);
            return 0;
        }
        // During a callback (operations state borrowed).
        // SAFETY: (a)–(c) contract forwarded.
        unsafe { stash(s, x, k, list.as_deref()) }
    })
}

/// `SSL_state_string_long`: coarse state (OpenTLS has no OpenSSL state
/// machine): before the handshake, during it, or finished.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_state_string_long")]
pub unsafe extern "C" fn SSL_state_string_long(s: *const Ssl) -> *const c_char {
    ffi::guard(c"error".as_ptr(), || {
        // SAFETY: (a)–(c) null or a valid connection, shared access.
        let Some(o) = (unsafe { outer(s) }) else {
            return c"error".as_ptr();
        };
        let Ok(x) = o.inner.try_borrow() else {
            return c"SSLv3/TLS read client hello".as_ptr();
        };
        let text: &CStr = match &x.conn {
            None if x.dtls.is_none() => c"before SSL initialization",
            _ if !x.handshaking() => c"SSL negotiation finished successfully",
            _ if o.sh.role.get() == Role::Server => c"SSLv3/TLS read client hello",
            _ => c"SSLv3/TLS write client hello",
        };
        text.as_ptr()
    })
}

/// `SSL_SESSION` of a server connection (borrowed), if any.
pub(super) fn server_session(o: &Ssl) -> *mut SslSession {
    o.sh.v1.session()
}

/// Unused-type guard for builds where a type is only named in docs.
const _: Option<(c_long, Conn, SslCipher)> = None;
