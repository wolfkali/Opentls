//! Client and server configurations (`otls_client_config`,
//! `otls_server_config`) and their builders: thin translations to
//! `opentls::ClientConfigBuilder` / `ServerConfigBuilder`
//! (`docs/specs/opentls-ffi.md` §7).
//!
//! A builder handle keeps the settings made so far; `*_build` does not
//! consume it, so one builder can produce several configurations.

use crate::error::Failure;
use crate::ffi::{self, Out};
use crate::pki::{OtlsIdentity, OtlsTrustStore};
use core::ffi::c_int;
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
fn profile(v: c_int) -> Result<SecurityProfile, Failure> {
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
    inner: opentls::ClientConfigBuilder,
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
    inner: opentls::ServerConfigBuilder,
    /// ALPN protocols, in preference order.
    alpn: Vec<Vec<u8>>,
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
unsafe fn client_update(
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
unsafe fn server_update(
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
