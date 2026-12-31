//! Settings changed from a server callback.
//!
//! OpenSSL lets the `ClientHello`, server name and certificate callbacks
//! change the connection being negotiated: `SSL_set_verify`,
//! `SSL_set_options`, version bounds, suites, `SSL_set_max_early_data`,
//! `SSL_set_SSL_CTX`. HAProxy applies the options of a `crt-list` line this
//! way, nginx those of a virtual server.
//!
//! During a callback the connection state (`Inner`) is borrowed by the
//! operation in progress. A working copy of its settings is therefore lent
//! to the callbacks for the time `tls-proto` processes messages
//! ([`Inner::lend_settings`]); the functions above read and change that copy
//! ([`cb_settings`]). `tls-proto` asks for the resulting configuration
//! before it negotiates, once the certificate is chosen, then after the ALPN,
//! OCSP and early data callbacks ([`reconfigure`]); the copy then replaces the settings of the connection
//! ([`Inner::take_settings`]), so the later steps (verification of the
//! client's chain) follow it too.
//!
//! A setting that cannot be applied aborts the handshake: it is never
//! dropped, since that could mean a client certificate not requested.
//!
//! Limits: `SSL_OP_NO_TICKET` and the number of tickets, set in a callback,
//! have no effect on the current handshake, nor does
//! `SSL_OP_CIPHER_SERVER_PREFERENCE`; `SSL_set_max_early_data` can lower
//! the limit of the context, not raise it; after the `ClientHello` callback
//! only the client authentication and ALPN can still change, and after the
//! ALPN callback only the client authentication (a resumed session without
//! the certificate then required is refused).
//!
//! Tests: `tests/diff/libssl_haproxy.c`, `scripts/system-integration.sh`
//! (`haproxy_cases`).

use super::{CbSelector, Defer, Inner, Role, Shared, Ssl, outer, ssl_ref, ssl_settings};
use crate::ssl::ctx::{Settings, SslCtx, ctx_ref};
use core::cell::{Cell, RefCell, RefMut};
use core::ffi::{c_int, c_long, c_void};
use std::sync::Arc;
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::config::ServerConfig;
use tls_proto::hooks::ReconfigureStage;
use tls_proto::sigs::SignatureScheme;
use tls_proto::suites::ProtocolVersion;

/// `SSL_CTRL_SET_CLIENT_SIGALGS_LIST`.
const CTRL_SET_CLIENT_SIGALGS_LIST: c_int = 102;

/// Working copy of the settings, lent to the callbacks.
#[derive(Default)]
pub(super) struct Late {
    /// The copy, while `tls-proto` processes messages.
    s: RefCell<Option<Settings>>,
    /// Changed since the last [`reconfigure`].
    changed: Cell<bool>,
}

impl Late {
    /// Reads the copy (`None` outside a callback).
    pub(super) fn read<R>(&self, f: impl FnOnce(&Settings) -> R) -> Option<R> {
        self.s.try_borrow().ok()?.as_ref().map(f)
    }

    /// Marks the copy, if lent, as changed (setting kept elsewhere:
    /// `SSL_set_client_CA_list`).
    pub(super) fn touch(&self) {
        if self.read(|_| ()).is_some() {
            self.changed.set(true);
        }
    }
}

/// Settings of a connection: its own, or during a server callback the
/// working copy. For the settings that [`reconfigure`] applies.
///
/// # Safety
///
/// `p`: null or a valid connection.
pub(crate) unsafe fn cb_settings<'a>(p: *mut Ssl) -> Option<RefMut<'a, Settings>> {
    // SAFETY: (a)–(c) null or a valid connection (contract), exclusive.
    if let Some(s) = unsafe { ssl_settings(p) } {
        return Some(s);
    }
    // SAFETY: (a)–(c) null or a valid connection (contract), shared access.
    let late = &unsafe { outer(p) }?.sh.v1.late;
    let s = RefMut::filter_map(late.s.try_borrow_mut().ok()?, Option::as_mut).ok()?;
    late.changed.set(true);
    Some(s)
}

/// Reads the settings of a connection, also during a server callback.
///
/// # Safety
///
/// `p`: null or a valid connection.
pub(super) unsafe fn read_settings<R>(p: *const Ssl, f: impl FnOnce(&Settings) -> R) -> Option<R> {
    // SAFETY: (a)–(c) null or a valid connection (contract), read only.
    if let Some(x) = unsafe { ssl_ref(p) } {
        return Some(f(&x.s));
    }
    // SAFETY: (a)–(c) null or a valid connection (contract), shared access.
    unsafe { outer(p) }?.sh.v1.late.read(f)
}

/// `SSL_ctrl` during a callback, for the settings applied by
/// [`reconfigure`]; `None`: another command.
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
    use crate::ssl::ctx as c;
    if !matches!(
        cmd,
        c::CTRL_SET_MIN_PROTO_VERSION
            | c::CTRL_SET_MAX_PROTO_VERSION
            | c::CTRL_GET_MIN_PROTO_VERSION
            | c::CTRL_GET_MAX_PROTO_VERSION
            | c::CTRL_MODE
            | c::CTRL_CLEAR_MODE
            | c::CTRL_SET_GROUPS_LIST
            | CTRL_SET_CLIENT_SIGALGS_LIST
    ) {
        return None;
    }
    // SAFETY: (a)–(c) contract forwarded.
    let mut st = unsafe { cb_settings(s) }?;
    // SAFETY: (a)–(c) contract forwarded (`parg` as the command requires).
    unsafe { c::settings_ctrl(&mut st, cmd, larg, parg, c"SSL_ctrl") }
}

/// `SSL_set_SSL_CTX`: what OpenSSL copies from (or reads in) the new
/// context: certificate, chain, key, certificate callback, signature
/// algorithms, ALPN callback, and the suites unless the connection has its
/// own.
///
/// # Safety
///
/// `s`: valid connection; `old`, `new`: valid contexts.
pub(super) unsafe fn adopt_context(s: *mut Ssl, old: &SslCtx, new: &SslCtx) {
    // SAFETY: (a)–(c) valid connection (contract).
    let Some(mut st) = (unsafe { cb_settings(s) }) else {
        return;
    };
    st.adopt(&old.s, &new.s);
}

/// Versions usable with settings `s` (TLS). Only post-quantum groups
/// configured, hybrid or pure ML-KEM (`--curves X25519MLKEM768`, `-groups
/// MLKEM768`): TLS 1.2 has no usable key exchange, so it is dropped when
/// TLS 1.3 remains, as OpenSSL ends up negotiating TLS 1.3 (instead of
/// refusing).
pub(super) fn usable_versions(s: &Settings) -> Vec<ProtocolVersion> {
    let mut v = s.versions();
    if v.contains(&ProtocolVersion::Tls13)
        && !s.groups.is_empty()
        && s.groups.iter().all(|g| g.is_hybrid())
    {
        v.retain(|v| *v != ProtocolVersion::Tls12);
    }
    v
}

/// Suites of `s` for `versions`.
pub(super) fn suites_for(
    s: &Settings,
    versions: &[ProtocolVersion],
) -> Vec<tls_proto::suites::CipherSuite> {
    let mut suites = Vec::new();
    if versions.contains(&ProtocolVersion::Tls13) {
        suites.extend(&s.suites13);
    }
    if versions.contains(&ProtocolVersion::Tls12) {
        suites.extend(&s.suites12);
    }
    suites
}

/// Trust generation of the current context's `X509_STORE` (see [`Defer`]).
pub(super) fn trust_generation(sh: &Shared) -> u64 {
    // SAFETY: (a)–(c) context held by the connection, null or live, shared
    // borrow for the call.
    unsafe { ctx_ref(sh.ctx.get()) }.map_or(0, |c| {
        // SAFETY: (a)–(c) the context's store is null or valid while the
        // context lives; only its atomic generation is read.
        unsafe { crate::x509_vfy::store_generation(c.store) }
    })
}

/// Client authentication and ALPN of `cfg` according to `s` (initial
/// configuration and [`reconfigure`]).
///
/// # Errors
///
/// Setting refused by `tls-proto`.
pub(super) fn auth_and_alpn(
    mut cfg: ServerConfig,
    s: &Settings,
    sh: &Shared,
    owner: usize,
) -> Result<ServerConfig, Error> {
    cfg = cfg.without_client_auth().without_alpn();
    if s.verify_mode & super::VERIFY_PEER != 0 {
        cfg = cfg.with_client_auth(Arc::new(Defer {
            mandatory: s.verify_mode & super::VERIFY_FAIL_IF_NO_PEER_CERT != 0,
            generation: trust_generation(sh),
        }));
        let names = super::client_ca_names(sh);
        let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        cfg = cfg.with_client_ca_names(&refs)?;
        if s.verify_mode & super::pha::VERIFY_POST_HANDSHAKE != 0 {
            // TLS 1.3: certificate requested only by
            // SSL_verify_client_post_handshake.
            cfg = cfg.with_post_handshake_client_auth_only();
        }
    }
    // Schemes of a CertificateRequest (also after the handshake): the client
    // list, failing that the general one (OpenSSL's `tls12_get_psigalgs`).
    let list = s.client_sigalgs.as_deref().or(s.sigalgs.as_deref());
    cfg = cfg.with_client_signature_schemes(list.unwrap_or(&SignatureScheme::DEFAULT))?;
    if let (Some(cb), arg) = s.alpn_cb {
        cfg = cfg.with_alpn_selector(Arc::new(CbSelector {
            ssl: owner,
            cb,
            arg,
        }));
    } else if !s.alpn.is_empty() {
        let protos: Vec<&[u8]> = s.alpn.iter().map(Vec::as_slice).collect();
        cfg = cfg.with_alpn(&protos)?;
    }
    Ok(cfg)
}

/// Configuration after the callbacks run so far; `None` if they changed
/// nothing.
///
/// # Errors
///
/// Setting that cannot be applied (the handshake is aborted).
pub(super) fn reconfigure(
    ssl: *mut Ssl,
    stage: ReconfigureStage,
    current: &ServerConfig,
) -> Result<Option<ServerConfig>, Error> {
    // SAFETY: (a)–(c) the `SSL` owns the connection calling this hook.
    let Some(o) = (unsafe { outer(ssl) }) else {
        return Err(Error::internal("missing connection"));
    };
    let late = &o.sh.v1.late;
    if !late.changed.replace(false) {
        return Ok(None);
    }
    let s = late
        .s
        .try_borrow()
        .map_err(|_| Error::internal("settings in use"))?;
    let s = s.as_ref().ok_or(Error::internal("settings not lent"))?;
    let mut cfg = current.clone();
    if stage == ReconfigureStage::ClientHello {
        // DTLS: version already fixed by the record layer.
        let versions = if s.dtls {
            None
        } else {
            let v = usable_versions(s);
            if v.is_empty() {
                return Err(Error::protocol(
                    AlertDescription::ProtocolVersion,
                    "no protocol version left by the callback",
                ));
            }
            Some(v)
        };
        if let Some(v) = &versions {
            cfg = cfg
                .with_protocol_versions(v)?
                .with_cipher_suites(&suites_for(s, v))?;
        }
        cfg = cfg
            .with_groups(&s.groups)?
            .with_early_data_at_most(s.max_early_data.min(s.recv_max_early_data));
    }
    auth_and_alpn(cfg, s, &o.sh, ssl as usize).map(Some)
}

impl Inner {
    /// Lends a working copy of the settings to the callbacks, for the
    /// processing of received messages by a server. Whatever callbacks it has:
    /// one missing from a list here would have its changes dropped.
    pub(super) fn lend_settings(&self) {
        if self.sh().role.get() != Role::Server {
            return;
        }
        let handshaking = match (&self.conn, self.dtls_conn()) {
            (Some(super::Conn::Server(c)), _) => c.is_handshaking(),
            (_, Some(d)) => !d.is_established() && !d.is_closed(),
            _ => false,
        };
        if handshaking && let Ok(mut s) = self.sh().v1.late.s.try_borrow_mut() {
            *s = Some(self.s.clone());
            self.sh().v1.late.changed.set(false);
        }
    }

    /// Takes the working copy back, with the changes made by the callbacks.
    pub(super) fn take_settings(&mut self) {
        let s = self
            .sh()
            .v1
            .late
            .s
            .try_borrow_mut()
            .ok()
            .and_then(|mut s| s.take());
        if let Some(s) = s {
            self.s = s;
        }
    }
}
