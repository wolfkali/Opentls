//! Client and server configurations (`otls_client_config`,
//! `otls_server_config`) and their builders: thin translations to
//! `opentls::ClientConfigBuilder` / `ServerConfigBuilder`
//! (`docs/specs/opentls-ffi.md` §7).
//!
//! A builder handle keeps the settings made so far; `*_build` does not
//! consume it, so one builder can produce several configurations.

use crate::error::Failure;
use crate::ffi::{self, Out};
use crate::info::OtlsConnectionInfo;
use crate::pki::OtlsSharedTrustStore;
use crate::pki::{OtlsIdentity, OtlsTrustStore};
use core::ffi::c_int;
use core::ffi::c_void;
use opentls::{ClientAuth, ProtocolVersions, SecurityProfile};

/// `OTLS_VERSIONS_TLS13`: TLS 1.3 only (default).
const VERSIONS_TLS13: c_int = 0;
/// `OTLS_VERSIONS_TLS13_AND_HARDENED_TLS12`.
const VERSIONS_TLS13_TLS12: c_int = 1;
/// `OTLS_PROFILE_STANDARD`.
const PROFILE_STANDARD: c_int = 0;
/// `OTLS_PROFILE_POST_QUANTUM_HYBRID`.
const PROFILE_PQ_HYBRID: c_int = 1;
/// `OTLS_PROFILE_SOVEREIGN_PQC`.
const PROFILE_SOVEREIGN: c_int = 2;
/// `OTLS_CLIENT_AUTH_REQUIRED`.
const CLIENT_AUTH_REQUIRED: c_int = 1;
/// `OTLS_CLIENT_AUTH_OPTIONAL`.
const CLIENT_AUTH_OPTIONAL: c_int = 2;
/// Most ALPN protocols accepted on one builder (RFC 7301 lists fit in
/// 2^16 − 1 bytes).
const MAX_ALPN: usize = 64;
/// Longest ALPN protocol name (RFC 7301 §3.1).
const MAX_ALPN_LEN: usize = 255;

/// `OTLS_VERSIONS_*` value to the native type; unknown values refused.
fn versions(v: c_int) -> Result<ProtocolVersions, Failure> {
    match v {
        VERSIONS_TLS13 => Ok(ProtocolVersions::Tls13Only),
        VERSIONS_TLS13_TLS12 => Ok(ProtocolVersions::Tls13AndHardenedTls12),
        _ => Err(Failure::invalid(
            "versions",
            "unknown OTLS_VERSIONS_* value",
        )),
    }
}

/// `OTLS_PROFILE_*` value to the native type; unknown values refused.
pub(crate) fn profile(v: c_int) -> Result<SecurityProfile, Failure> {
    match v {
        PROFILE_STANDARD => Ok(SecurityProfile::Standard),
        PROFILE_PQ_HYBRID => Ok(SecurityProfile::PostQuantumHybrid),
        PROFILE_SOVEREIGN => Ok(SecurityProfile::SovereignPqc),
        _ => Err(Failure::invalid("profile", "unknown OTLS_PROFILE_* value")),
    }
}

/// `OTLS_PROFILE_*` value of a native profile (255 if unknown to this
/// version of the header).
pub(crate) const fn profile_code(p: SecurityProfile) -> c_int {
    match p {
        SecurityProfile::Standard => PROFILE_STANDARD,
        SecurityProfile::PostQuantumHybrid => PROFILE_PQ_HYBRID,
        SecurityProfile::SovereignPqc => PROFILE_SOVEREIGN,
        _ => 255,
    }
}

/// `OTLS_PROFILE_*` value of an optional profile, `OTLS_PROFILE_UNKNOWN`
/// (-1) for none.
pub(crate) const fn opt_profile_code(p: Option<SecurityProfile>) -> c_int {
    match p {
        Some(p) => profile_code(p),
        None => -1,
    }
}

/// C audit callback: `void (*)(void *user, const otls_connection_info *)`.
pub type OtlsAuditCallback =
    Option<unsafe extern "C" fn(user: *mut c_void, info: *const OtlsConnectionInfo)>;

/// C release callback of the audit hook's `user` pointer:
/// `void (*)(void *user)`, optional.
pub type OtlsAuditUserFree = Option<unsafe extern "C" fn(user: *mut c_void)>;

/// An audit hook calling a C function with the application's pointer.
///
/// The native API shares the hook (`Arc`) between the builder, every
/// configuration built from it and every connection made from those
/// configurations, and a connection may outlive its configuration
/// (`docs/specs/opentls-ffi.md` §8). The hook therefore lives until the
/// last of them is freed; `user_free(user)`, if given, is called exactly
/// once at that moment, so that the application knows when `callback` and
/// `user` may be released.
struct CAuditHook {
    /// The C function (non-null).
    callback: unsafe extern "C" fn(*mut c_void, *const OtlsConnectionInfo),
    /// Application pointer, passed back unchanged.
    user: *mut c_void,
    /// Called with `user` when the hook is dropped (last reference gone).
    user_free: OtlsAuditUserFree,
}

impl Drop for CAuditHook {
    fn drop(&mut self) {
        if let Some(user_free) = self.user_free {
            let user = self.user;
            // Nothing unwinds out of a destructor called from a `*_free`
            // entry point (that entry point also runs under the guard).
            let _ = std::panic::catch_unwind(|| {
                // SAFETY: (a) `user_free` is a non-null C function given by
                // the application (contract); (b) `user` is the pointer
                // registered with it, passed back untouched; (c) called
                // once: `drop` runs once, when the last `Arc` reference to
                // the hook goes away.
                unsafe { user_free(user) }
            });
        }
    }
}

// SAFETY: the C contract of `*_set_audit_hook` requires the callback, its
// `user` pointer and `user_free` to be callable from any thread until
// `user_free` has been called (or, without `user_free`, until the builder,
// every configuration and every connection using the hook are freed): the
// library never dereferences `user`, it only passes it back.
unsafe impl Send for CAuditHook {}
// SAFETY: as above; the hook holds no Rust state that could be mutated
// concurrently.
unsafe impl Sync for CAuditHook {}

impl opentls::AuditHook for CAuditHook {
    fn on_handshake(&self, info: &opentls::ConnectionInfo) {
        let callback = self.callback;
        let user = self.user;
        // Nothing unwinds out of the hook (panic guard, as for every entry
        // point); the callback is C code and does not unwind (contract).
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let snapshot = OtlsConnectionInfo::new(info.clone());
            // SAFETY: (a) `callback` is a non-null C function given by the
            // application (contract); (b) `snapshot` lives until the end of
            // this call, so the info pointer is valid during the call only,
            // as documented; (c) `user` is passed back untouched.
            unsafe { callback(user, &raw const snapshot) }
        }));
    }
}

/// Appends one ALPN protocol to `list` after checking its length and the
/// list size.
fn push_alpn(list: &mut Vec<Vec<u8>>, p: &[u8]) -> Result<(), Failure> {
    if p.is_empty() || p.len() > MAX_ALPN_LEN {
        return Err(Failure::invalid(
            "protocol",
            "ALPN name must be 1 to 255 bytes",
        ));
    }
    if list.len() >= MAX_ALPN {
        return Err(Failure::invalid("protocol", "too many ALPN protocols"));
    }
    list.push(p.to_vec());
    Ok(())
}

/// Opaque `otls_client_config_builder`.
#[derive(Debug, Clone, Default)]
pub struct OtlsClientConfigBuilder {
    /// Settings made so far.
    pub(crate) inner: opentls::ClientConfigBuilder,
    /// ALPN protocols, in preference order.
    alpn: Vec<Vec<u8>>,
}

/// Opaque `otls_client_config`: immutable, shareable between threads and
/// connections.
#[derive(Debug, Clone)]
pub struct OtlsClientConfig {
    /// Configuration of the native API.
    pub(crate) inner: opentls::ClientConfig,
}

/// Opaque `otls_server_config_builder`.
#[derive(Debug, Clone)]
pub struct OtlsServerConfigBuilder {
    /// Settings made so far.
    pub(crate) inner: opentls::ServerConfigBuilder,
    /// ALPN protocols, in preference order.
    alpn: Vec<Vec<u8>>,
    /// Imported external PSKs accepted (RFC 9258), one per
    /// `otls_server_config_builder_add_imported_psk` call.
    pub(crate) imported_psks: Vec<opentls::ImportedPsk>,
}

/// Opaque `otls_server_config`: immutable, shareable between threads and
/// connections.
#[derive(Debug, Clone)]
pub struct OtlsServerConfig {
    /// Configuration of the native API.
    pub(crate) inner: opentls::ServerConfig,
}

/// New client configuration builder (TLS 1.3 only, no anchors: set a trust
/// store before building).
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_new(
    out: *mut *mut OtlsClientConfigBuilder,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsClientConfigBuilder::default()) };
        Ok(())
    })
}

/// Runs `f` on the client builder `b` (replacing its settings).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
pub(crate) unsafe fn client_update(
    b: *mut OtlsClientConfigBuilder,
    f: impl FnOnce(&mut OtlsClientConfigBuilder) -> Result<(), Failure>,
) -> Result<(), Failure> {
    // SAFETY: `b` NULL (refused) or live, exclusive (contract).
    let b = unsafe { ffi::handle_mut(b, "builder") }?;
    f(b)
}

/// Trust anchors used to verify the server (copied: `store` may be freed
/// afterwards).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `store` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_trust_store(
    b: *mut OtlsClientConfigBuilder,
    store: *const OtlsTrustStore,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `store` NULL (refused) or live, read only (contract).
        let store = unsafe { ffi::handle(store, "store") }?;
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().trust_anchors(store.inner.clone());
                Ok(())
            })
        }
    })
}

/// Appends an ALPN protocol to offer (for example `"h2"`), in preference
/// order.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `proto` readable over `len`
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_add_alpn(
    b: *mut OtlsClientConfigBuilder,
    proto: *const u8,
    len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `proto` readable over `len` bytes (contract).
        let proto = unsafe { ffi::bytes(proto, len, "protocol") }?;
        // SAFETY: `b` contract passed on.
        unsafe { client_update(b, |b| push_alpn(&mut b.alpn, proto)) }
    })
}

/// Accepted versions: `OTLS_VERSIONS_TLS13` (default) or
/// `OTLS_VERSIONS_TLS13_AND_HARDENED_TLS12`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_versions(
    b: *mut OtlsClientConfigBuilder,
    versions_: c_int,
) -> c_int {
    ffi::call(|| {
        let v = versions(versions_)?;
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().protocol_versions(v);
                Ok(())
            })
        }
    })
}

/// Client certificate presented when the server asks for one (copied).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `identity` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_identity(
    b: *mut OtlsClientConfigBuilder,
    identity: *const OtlsIdentity,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `identity` NULL (refused) or live, read only (contract).
        let id = unsafe { ffi::handle(identity, "identity") }?;
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().client_identity(id.inner.clone());
                Ok(())
            })
        }
    })
}

/// Asks the server for a stapled OCSP response (verified when present).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_request_ocsp_stapling(
    b: *mut OtlsClientConfigBuilder,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().request_ocsp_stapling();
                Ok(())
            })
        }
    })
}

/// Security profile (`OTLS_PROFILE_*`): a profile that the peer cannot
/// meet makes the handshake fail with `OTLS_ERR_POLICY`, never a silent
/// downgrade.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_security_profile(
    b: *mut OtlsClientConfigBuilder,
    profile_: c_int,
) -> c_int {
    ffi::call(|| {
        let p = profile(profile_)?;
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().security_profile(p);
                Ok(())
            })
        }
    })
}

/// Hot-reloadable trust anchors for the server chain (shared: a later
/// `otls_shared_trust_store_replace` applies to new handshakes).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `shared` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_shared_trust_store(
    b: *mut OtlsClientConfigBuilder,
    shared: *const OtlsSharedTrustStore,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `shared` NULL (refused) or live, read only (contract).
        let shared = unsafe { ffi::handle(shared, "shared") }?;
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().shared_trust_anchors(shared.inner.clone());
                Ok(())
            })
        }
    })
}

/// Audit hook: `callback(user, info)` is called once per completed
/// handshake, possibly from any thread using a connection of this
/// configuration; `info` is valid during the call only. The callback must
/// not unwind (C++ exception, `longjmp`) and must not call back into the
/// connection that triggered it. `callback` NULL removes nothing and is
/// refused.
///
/// The hook is shared by the builder, its configurations and their
/// connections, which may outlive the configuration: it lives until the
/// last of them is freed (or until the builder's hook is replaced and no
/// configuration or connection uses it any more). `user_free(user)`, if
/// non-NULL, is then called once, on the thread freeing the last
/// reference. On failure `user_free` is not called.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `callback` (and `user_free`
/// if non-NULL) valid functions; `user` usable from any thread until
/// `user_free` is called (without `user_free`: until the builder, every
/// configuration and every connection built with the hook are freed).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_audit_hook(
    b: *mut OtlsClientConfigBuilder,
    callback: OtlsAuditCallback,
    user: *mut c_void,
    user_free: OtlsAuditUserFree,
) -> c_int {
    ffi::call(|| {
        // Every check comes before the hook exists: on failure `user_free`
        // is not called and `user` stays owned by the caller.
        let callback = callback.ok_or_else(|| Failure::null("callback"))?;
        // SAFETY: `b` NULL (refused) or live, exclusive (contract).
        let b = unsafe { ffi::handle_mut(b, "builder") }?;
        let hook = CAuditHook {
            callback,
            user,
            user_free,
        };
        b.inner = b.inner.clone().audit_hook(hook);
        Ok(())
    })
}

/// Builds a client configuration; the builder stays usable.
///
/// # Safety
///
/// `b` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_build(
    b: *const OtlsClientConfigBuilder,
    out: *mut *mut OtlsClientConfig,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `b` NULL (refused) or live, read only (contract).
        let b = unsafe { ffi::handle(b, "builder") }?;
        let mut inner = b.inner.clone();
        if !b.alpn.is_empty() {
            inner = inner.alpn_protocols(&b.alpn);
        }
        let inner = inner.build()?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsClientConfig { inner }) };
        Ok(())
    })
}

/// Frees `b`; nothing if NULL.
///
/// # Safety
///
/// `b` NULL or a builder of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_free(b: *mut OtlsClientConfigBuilder) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(b) }
    });
}

/// Frees `config` (connections created from it stay valid); nothing if
/// NULL.
///
/// # Safety
///
/// `config` NULL or a configuration of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_free(config: *mut OtlsClientConfig) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(config) }
    });
}

/// New server configuration builder presenting `identity` (copied).
///
/// # Safety
///
/// `identity` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_new(
    identity: *const OtlsIdentity,
    out: *mut *mut OtlsServerConfigBuilder,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `identity` NULL (refused) or live, read only (contract).
        let id = unsafe { ffi::handle(identity, "identity") }?;
        let inner = opentls::ServerConfig::builder(id.inner.clone());
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out.set_handle(OtlsServerConfigBuilder {
                inner,
                alpn: Vec::new(),
                imported_psks: Vec::new(),
            });
        }
        Ok(())
    })
}

/// Runs `f` on the server builder `b`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
pub(crate) unsafe fn server_update(
    b: *mut OtlsServerConfigBuilder,
    f: impl FnOnce(&mut OtlsServerConfigBuilder) -> Result<(), Failure>,
) -> Result<(), Failure> {
    // SAFETY: `b` NULL (refused) or live, exclusive (contract).
    let b = unsafe { ffi::handle_mut(b, "builder") }?;
    f(b)
}

/// Appends an ALPN protocol the server accepts, in preference order.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `proto` readable over `len`
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_add_alpn(
    b: *mut OtlsServerConfigBuilder,
    proto: *const u8,
    len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `proto` readable over `len` bytes (contract).
        let proto = unsafe { ffi::bytes(proto, len, "protocol") }?;
        // SAFETY: `b` contract passed on.
        unsafe { server_update(b, |b| push_alpn(&mut b.alpn, proto)) }
    })
}

/// Accepted versions (`OTLS_VERSIONS_*`).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_versions(
    b: *mut OtlsServerConfigBuilder,
    versions_: c_int,
) -> c_int {
    ffi::call(|| {
        let v = versions(versions_)?;
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().protocol_versions(v);
                Ok(())
            })
        }
    })
}

/// Client authentication: `mode` is `OTLS_CLIENT_AUTH_REQUIRED` or
/// `OTLS_CLIENT_AUTH_OPTIONAL`; client chains are verified against `store`
/// (copied).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `store` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_client_auth(
    b: *mut OtlsServerConfigBuilder,
    mode: c_int,
    store: *const OtlsTrustStore,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `store` NULL (refused) or live, read only (contract).
        let store = unsafe { ffi::handle(store, "store") }?;
        let auth = match mode {
            CLIENT_AUTH_REQUIRED => ClientAuth::Required(store.inner.clone()),
            CLIENT_AUTH_OPTIONAL => ClientAuth::Optional(store.inner.clone()),
            _ => return Err(Failure::invalid("mode", "unknown OTLS_CLIENT_AUTH_* value")),
        };
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().client_auth(auth);
                Ok(())
            })
        }
    })
}

/// Enables (`enabled` ≠ 0, default) or disables session tickets.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_session_tickets(
    b: *mut OtlsServerConfigBuilder,
    enabled: c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().session_tickets(enabled != 0);
                Ok(())
            })
        }
    })
}

/// Security profile (`OTLS_PROFILE_*`): a profile that the peer cannot
/// meet makes the handshake fail with `OTLS_ERR_POLICY`, never a silent
/// downgrade.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_security_profile(
    b: *mut OtlsServerConfigBuilder,
    profile_: c_int,
) -> c_int {
    ffi::call(|| {
        let p = profile(profile_)?;
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().security_profile(p);
                Ok(())
            })
        }
    })
}

/// Client authentication against hot-reloadable anchors: `mode` is
/// `OTLS_CLIENT_AUTH_REQUIRED` or `OTLS_CLIENT_AUTH_OPTIONAL`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `shared` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_client_auth_shared(
    b: *mut OtlsServerConfigBuilder,
    mode: c_int,
    shared: *const OtlsSharedTrustStore,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `shared` NULL (refused) or live, read only (contract).
        let shared = unsafe { ffi::handle(shared, "shared") }?;
        let auth = match mode {
            CLIENT_AUTH_REQUIRED => ClientAuth::RequiredShared(shared.inner.clone()),
            CLIENT_AUTH_OPTIONAL => ClientAuth::OptionalShared(shared.inner.clone()),
            _ => return Err(Failure::invalid("mode", "unknown OTLS_CLIENT_AUTH_* value")),
        };
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().client_auth(auth);
                Ok(())
            })
        }
    })
}

/// Audit hook of the server configuration (same contract as
/// `otls_client_config_builder_set_audit_hook`).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `callback` (and `user_free`
/// if non-NULL) valid functions; `user` usable from any thread until
/// `user_free` is called (see the client function).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_audit_hook(
    b: *mut OtlsServerConfigBuilder,
    callback: OtlsAuditCallback,
    user: *mut c_void,
    user_free: OtlsAuditUserFree,
) -> c_int {
    ffi::call(|| {
        // Every check comes before the hook exists: on failure `user_free`
        // is not called and `user` stays owned by the caller.
        let callback = callback.ok_or_else(|| Failure::null("callback"))?;
        // SAFETY: `b` NULL (refused) or live, exclusive (contract).
        let b = unsafe { ffi::handle_mut(b, "builder") }?;
        let hook = CAuditHook {
            callback,
            user,
            user_free,
        };
        b.inner = b.inner.clone().audit_hook(hook);
        Ok(())
    })
}

/// Builds a server configuration; the builder stays usable.
///
/// # Safety
///
/// `b` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_build(
    b: *const OtlsServerConfigBuilder,
    out: *mut *mut OtlsServerConfig,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `b` NULL (refused) or live, read only (contract).
        let b = unsafe { ffi::handle(b, "builder") }?;
        let mut inner = b.inner.clone();
        if !b.alpn.is_empty() {
            inner = inner.alpn_protocols(&b.alpn);
        }
        if !b.imported_psks.is_empty() {
            inner = inner.imported_psks(b.imported_psks.iter().cloned());
        }
        let inner = inner.build()?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsServerConfig { inner }) };
        Ok(())
    })
}

/// Frees `b`; nothing if NULL.
///
/// # Safety
///
/// `b` NULL or a builder of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_free(b: *mut OtlsServerConfigBuilder) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(b) }
    });
}

/// Frees `config` (connections created from it stay valid); nothing if
/// NULL.
///
/// # Safety
///
/// `config` NULL or a configuration of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_free(config: *mut OtlsServerConfig) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(config) }
    });
}
