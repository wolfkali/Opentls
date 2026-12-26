//! TLS extensions with their own API (decisions.md §1.35, wave D;
//! `docs/specs/opentls-ffi.md` §10.4): Exported Authenticators (RFC 9261,
//! on TLS, DTLS and QUIC-TLS handles),
//! the external PSK importer (RFC 9258), Delegated Credentials (RFC 9345),
//! DTLS connection IDs (RFC 9146, RFC 9147 §9) and the experimental
//! composite ML-DSA signature schemes. Thin translations of the
//! `opentls` items of the same names; OpenSSL 4.0 has none of them, so
//! they exist only in this ABI.

use crate::buffer::OtlsBuffer;
use crate::chain::OtlsCertificateChain;
use crate::config::{
    OtlsClientConfigBuilder, OtlsServerConfigBuilder, client_update, server_update,
};
use crate::conn::OtlsConnection;
use crate::dtls::{OtlsDtlsConnection, Side};
use crate::error::Failure;
use crate::ffi::{self, Out, c_bool, out_value};
use crate::keys::{OtlsKeyPair, OtlsPublicKey};
use crate::pki::{OtlsIdentity, OtlsTrustStore};
use crate::quic::{OtlsQuicTls, Side as QuicSide};
use core::ffi::{c_char, c_int};
use opentls::{
    ClientConnection, Connection, ConnectionIdUsage, DelegatedCredential, DelegationRole,
    DtlsClientConnection, DtlsServerConnection, ExportedAuthenticator,
    ExportedAuthenticatorRequest, Identity, ImportedPsk, PskHash, QuicTlsClient, QuicTlsServer,
    ServerConnection, TrustStore,
};
use std::time::Duration;

/// `OTLS_PSK_HASH_SHA256`.
const PSK_HASH_SHA256: c_int = 1;
/// `OTLS_PSK_HASH_SHA384`.
const PSK_HASH_SHA384: c_int = 2;
/// `OTLS_DELEGATION_SERVER`.
const DELEGATION_SERVER: c_int = 1;
/// `OTLS_DELEGATION_CLIENT`.
const DELEGATION_CLIENT: c_int = 2;
/// `OTLS_CONNECTION_ID_IMMEDIATE`.
const CID_IMMEDIATE: c_int = 0;
/// `OTLS_CONNECTION_ID_SPARE`.
const CID_SPARE: c_int = 1;

/// Forwards a call to the side held by a DTLS [`Side`].
macro_rules! either {
    ($side:expr, $c:ident => $e:expr) => {
        match $side {
            Side::Client($c) => $e,
            Side::Server($c) => $e,
        }
    };
}

// ------------------------------------------------- external PSK importer

/// The imported PSK described by the C arguments.
///
/// # Safety
///
/// `identity` readable over `identity_len` bytes, `key` over `key_len`,
/// `context` NULL (with `context_len` 0) or readable over `context_len`.
unsafe fn imported_psk(
    identity: *const u8,
    identity_len: usize,
    key: *const u8,
    key_len: usize,
    hash: c_int,
    context: *const u8,
    context_len: usize,
) -> Result<ImportedPsk, Failure> {
    let hash = match hash {
        PSK_HASH_SHA256 => PskHash::Sha256,
        PSK_HASH_SHA384 => PskHash::Sha384,
        _ => return Err(Failure::invalid("hash", "unknown OTLS_PSK_HASH_* value")),
    };
    // SAFETY: contract passed on.
    let identity = unsafe { ffi::bytes(identity, identity_len, "identity") }?;
    // SAFETY: contract passed on.
    let key = unsafe { ffi::bytes(key, key_len, "key") }?;
    // SAFETY: contract passed on.
    let context = unsafe { ffi::opt_bytes(context, context_len, "context") }?;
    let psk = ImportedPsk::new(identity, key, hash)?;
    Ok(match context {
        Some(c) => psk.with_context(c)?,
        None => psk,
    })
}

/// Offers an external PSK through the PSK importer (RFC 9258) in TLS 1.3
/// and DTLS 1.3: `identity` (1 to 1024 bytes) and `key` (16 to 256 bytes,
/// copied, wiped when the last configuration using it is freed) known to
/// the server, `hash` `OTLS_PSK_HASH_SHA256` or `_SHA384`, optional
/// `context` (NULL for none, at most 1024 bytes, sent in clear). Replaces
/// any previous PSK. Bad lengths or hash: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently; `identity`, `key` readable
/// over their lengths; `context` NULL or readable over `context_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_imported_psk(
    b: *mut OtlsClientConfigBuilder,
    identity: *const u8,
    identity_len: usize,
    key: *const u8,
    key_len: usize,
    hash: c_int,
    context: *const u8,
    context_len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` NULL (refused) or live, exclusive (contract).
        let b = unsafe { ffi::handle_mut(b, "builder") }?;
        // SAFETY: contract passed on.
        let psk = unsafe {
            imported_psk(
                identity,
                identity_len,
                key,
                key_len,
                hash,
                context,
                context_len,
            )
        }?;
        b.inner = b.inner.clone().imported_psk(psk);
        Ok(())
    })
}

/// Accepts clients offering this external PSK through the importer (same
/// arguments as `otls_client_config_builder_set_imported_psk`); one call
/// per PSK. Clients without a matching PSK authenticate the server's
/// certificate as usual.
///
/// # Safety
///
/// As `otls_client_config_builder_set_imported_psk`, with `b` a live
/// server builder.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_add_imported_psk(
    b: *mut OtlsServerConfigBuilder,
    identity: *const u8,
    identity_len: usize,
    key: *const u8,
    key_len: usize,
    hash: c_int,
    context: *const u8,
    context_len: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` NULL (refused) or live, exclusive (contract).
        let b = unsafe { ffi::handle_mut(b, "builder") }?;
        // SAFETY: contract passed on.
        let psk = unsafe {
            imported_psk(
                identity,
                identity_len,
                key,
                key_len,
                hash,
                context,
                context_len,
            )
        }?;
        b.imported_psks.push(psk);
        Ok(())
    })
}

/// External identity of the imported PSK that authenticated the handshake,
/// or `*out` = NULL when no PSK was selected.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_external_psk_identity(
    c: *const OtlsConnection,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, read only (contract).
        let c = unsafe { ffi::handle(c, "conn") }?;
        let id = match &c.inner {
            Connection::Client(x) => x.external_psk_identity(),
            Connection::Server(x) => x.external_psk_identity(),
        };
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(id.map_or(core::ptr::null_mut(), opt_buffer)) };
        Ok(())
    })
}

/// New buffer handle for `v`.
fn opt_buffer(v: Vec<u8>) -> *mut OtlsBuffer {
    ffi::into_raw(OtlsBuffer::from_vec(v))
}

// --------------------------------------------- delegated credentials

/// Accepts delegated credentials from servers (RFC 9345, TLS 1.3).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_accept_delegated_credentials(
    b: *mut OtlsClientConfigBuilder,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().accept_delegated_credentials();
                Ok(())
            })
        }
    })
}

/// Accepts delegated credentials from authenticating clients (RFC 9345
/// §4.1.2, TLS 1.3).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_accept_client_delegated_credentials(
    b: *mut OtlsServerConfigBuilder,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().accept_client_delegated_credentials();
                Ok(())
            })
        }
    })
}

/// Issues a delegated credential (encoded `DelegatedCredential`, RFC 9345
/// §4) for `credential_key`, signed with the certificate key of
/// `identity`, valid from now for `lifetime_seconds` (1 to 604,800, not
/// past the certificate), for `role` (`OTLS_DELEGATION_SERVER` or
/// `_CLIENT`). The certificate must carry the `DelegationUsage` extension.
/// Refusals: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `identity`, `credential_key` NULL or live; `out` writable for one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_delegated_credential_issue(
    identity: *const OtlsIdentity,
    credential_key: *const OtlsPublicKey,
    role: c_int,
    lifetime_seconds: u32,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `identity` NULL (refused) or live, read only (contract).
        let identity = unsafe { ffi::handle(identity, "identity") }?;
        // SAFETY: `credential_key` NULL (refused) or live, read only.
        let key = unsafe { ffi::handle(credential_key, "credential_key") }?;
        let role = match role {
            DELEGATION_SERVER => DelegationRole::Server,
            DELEGATION_CLIENT => DelegationRole::Client,
            _ => {
                return Err(Failure::invalid("role", "unknown OTLS_DELEGATION_* value"));
            }
        };
        let dc = DelegatedCredential::issue(
            &identity.inner,
            &key.inner,
            role,
            Duration::from_secs(u64::from(lifetime_seconds)),
        )?;
        let bytes = dc.to_bytes()?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsBuffer::from_vec(bytes)) };
        Ok(())
    })
}

/// New identity: `identity` holding the delegated credential `credential`
/// (bytes from `otls_delegated_credential_issue`) and its private key
/// `key`. Peers that accept delegated credentials get the credential and a
/// signature by `key`; others the certificate key's. A credential not
/// signed by this certificate's key, or a `key` that is not the
/// credential's: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `identity`, `key` NULL or live; `credential` readable over
/// `credential_len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_identity_with_delegated_credential(
    identity: *const OtlsIdentity,
    credential: *const u8,
    credential_len: usize,
    key: *const OtlsKeyPair,
    out: *mut *mut OtlsIdentity,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `identity` NULL (refused) or live, read only (contract).
        let identity = unsafe { ffi::handle(identity, "identity") }?;
        // SAFETY: `key` NULL (refused) or live, read only (contract).
        let key = unsafe { ffi::handle(key, "key") }?;
        // SAFETY: contract passed on.
        let bytes = unsafe { ffi::bytes(credential, credential_len, "credential") }?;
        let dc = DelegatedCredential::from_bytes(bytes)?;
        let inner = identity.inner.with_delegated_credential(&dc, &key.inner)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsIdentity { inner }) };
        Ok(())
    })
}

/// The peer's delegated credential (encoded), when it presented one that
/// was verified and signed the handshake; otherwise `*out` = NULL.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_peer_delegated_credential(
    c: *const OtlsConnection,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, read only (contract).
        let c = unsafe { ffi::handle(c, "conn") }?;
        let dc = match &c.inner {
            Connection::Client(x) => x.peer_delegated_credential(),
            Connection::Server(x) => x.peer_delegated_credential(),
        };
        let bytes = dc.map(|d| d.to_bytes()).transpose()?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(bytes.map_or(core::ptr::null_mut(), opt_buffer)) };
        Ok(())
    })
}

/// `*out` = 1 if this side signed the handshake with its delegated
/// credential's key.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_used_delegated_credential(
    c: *const OtlsConnection,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, read only (contract).
        let c = unsafe { ffi::handle(c, "conn") }?;
        let used = match &c.inner {
            Connection::Client(x) => x.used_delegated_credential(),
            Connection::Server(x) => x.used_delegated_credential(),
        };
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(c_bool(used))) }
    })
}

// -------------------------------------------- composite ML-DSA schemes

/// **Experimental.** Offers the composite ML-DSA signature schemes in TLS
/// 1.3 (private-use code points understood only by OpenTLS, subject to
/// change).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_enable_experimental_composite_signatures(
    b: *mut OtlsClientConfigBuilder,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().enable_experimental_composite_signatures();
                Ok(())
            })
        }
    })
}

/// **Experimental.** Requests the composite ML-DSA signature schemes from
/// authenticating clients.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_enable_experimental_composite_signatures(
    b: *mut OtlsServerConfigBuilder,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().enable_experimental_composite_signatures();
                Ok(())
            })
        }
    })
}

// ---------------------------------------------- exported authenticators

/// Client side of the exported authenticator API (TLS, DTLS, QUIC-TLS).
trait EaClient {
    /// `exported_authenticator_request`.
    fn ea_request(&mut self, server_name: Option<&str>) -> opentls::Result<Vec<u8>>;
    /// `exported_authenticator`.
    fn ea_answer(&mut self, request: &[u8], id: Option<&Identity>) -> opentls::Result<Vec<u8>>;
    /// `validate_exported_authenticator`.
    fn ea_validate(
        &mut self,
        request: Option<&[u8]>,
        authenticator: &[u8],
    ) -> opentls::Result<ExportedAuthenticator>;
}

/// Server side of the exported authenticator API (TLS, DTLS, QUIC-TLS).
trait EaServer {
    /// `exported_authenticator_request`.
    fn ea_request(&mut self, authorities: Option<&TrustStore>) -> opentls::Result<Vec<u8>>;
    /// `exported_authenticator`.
    fn ea_answer(
        &mut self,
        request: Option<&[u8]>,
        id: Option<&Identity>,
    ) -> opentls::Result<Vec<u8>>;
    /// `validate_exported_authenticator`.
    fn ea_validate(
        &mut self,
        request: &[u8],
        authenticator: &[u8],
    ) -> opentls::Result<ExportedAuthenticator>;
}

/// Implements [`EaClient`] / [`EaServer`] with the `opentls` methods of
/// the same names.
macro_rules! ea_sides {
    ($($client:ty, $server:ty);*) => {
        $(
            impl EaClient for $client {
                fn ea_request(&mut self, server_name: Option<&str>) -> opentls::Result<Vec<u8>> {
                    self.exported_authenticator_request(server_name)
                }
                fn ea_answer(
                    &mut self,
                    request: &[u8],
                    id: Option<&Identity>,
                ) -> opentls::Result<Vec<u8>> {
                    self.exported_authenticator(request, id)
                }
                fn ea_validate(
                    &mut self,
                    request: Option<&[u8]>,
                    authenticator: &[u8],
                ) -> opentls::Result<ExportedAuthenticator> {
                    self.validate_exported_authenticator(request, authenticator)
                }
            }

            impl EaServer for $server {
                fn ea_request(
                    &mut self,
                    authorities: Option<&TrustStore>,
                ) -> opentls::Result<Vec<u8>> {
                    self.exported_authenticator_request(authorities)
                }
                fn ea_answer(
                    &mut self,
                    request: Option<&[u8]>,
                    id: Option<&Identity>,
                ) -> opentls::Result<Vec<u8>> {
                    self.exported_authenticator(request, id)
                }
                fn ea_validate(
                    &mut self,
                    request: &[u8],
                    authenticator: &[u8],
                ) -> opentls::Result<ExportedAuthenticator> {
                    self.validate_exported_authenticator(request, authenticator)
                }
            }
        )*
    };
}

ea_sides!(
    ClientConnection, ServerConnection;
    DtlsClientConnection, DtlsServerConnection;
    QuicTlsClient, QuicTlsServer
);

/// The side of a connection handle, for the exported authenticator calls.
enum EaSide<'a> {
    /// Client.
    Client(&'a mut dyn EaClient),
    /// Server.
    Server(&'a mut dyn EaServer),
}

impl<'a> From<&'a mut Connection> for EaSide<'a> {
    fn from(c: &'a mut Connection) -> Self {
        match c {
            Connection::Client(x) => Self::Client(x),
            Connection::Server(x) => Self::Server(x),
        }
    }
}

impl<'a> From<&'a mut Side> for EaSide<'a> {
    fn from(c: &'a mut Side) -> Self {
        match c {
            Side::Client(x) => Self::Client(&mut **x),
            Side::Server(x) => Self::Server(&mut **x),
        }
    }
}

impl<'a> From<&'a mut QuicSide> for EaSide<'a> {
    fn from(c: &'a mut QuicSide) -> Self {
        match c {
            QuicSide::Client(x) => Self::Client(x),
            QuicSide::Server(x) => Self::Server(x),
        }
    }
}

/// Body of the `*_exported_authenticator_request` functions.
///
/// # Safety
///
/// `server_name` NULL or a C string; `authorities` NULL or live; `out`
/// writable for one pointer.
unsafe fn ea_request(
    side: EaSide<'_>,
    server_name: *const c_char,
    authorities: *const OtlsTrustStore,
    out: *mut *mut OtlsBuffer,
) -> Result<(), Failure> {
    let out = Out::new(out, "out")?;
    let name = if server_name.is_null() {
        None
    } else {
        // SAFETY: non-null C string, bounded (contract).
        Some(unsafe { ffi::cstr(server_name, "server_name") }?)
    };
    // SAFETY: `authorities` NULL or live, read only (contract).
    let store = unsafe { authorities.as_ref() };
    let request = match side {
        EaSide::Client(x) => {
            if store.is_some() {
                return Err(Failure::invalid("authorities", "server connections only"));
            }
            x.ea_request(name)?
        }
        EaSide::Server(x) => {
            if name.is_some() {
                return Err(Failure::invalid("server_name", "client connections only"));
            }
            x.ea_request(store.map(|s| &s.inner))?
        }
    };
    // SAFETY: `out` writable for one pointer (contract).
    unsafe { out.set_handle(OtlsBuffer::from_vec(request)) };
    Ok(())
}

/// Body of the `*_exported_authenticator` functions.
///
/// # Safety
///
/// `request` NULL (with length 0) or readable over `request_len`;
/// `identity` NULL or live; `out` writable for one pointer.
unsafe fn ea_answer(
    side: EaSide<'_>,
    request: *const u8,
    request_len: usize,
    identity: *const OtlsIdentity,
    out: *mut *mut OtlsBuffer,
) -> Result<(), Failure> {
    let out = Out::new(out, "out")?;
    // SAFETY: contract passed on.
    let request = unsafe { ffi::opt_bytes(request, request_len, "request") }?;
    // SAFETY: `identity` NULL or live, read only (contract).
    let identity = unsafe { identity.as_ref() }.map(|i| &i.inner);
    let auth = match side {
        EaSide::Client(x) => {
            let request = request.ok_or_else(|| Failure::null("request"))?;
            x.ea_answer(request, identity)?
        }
        EaSide::Server(x) => x.ea_answer(request, identity)?,
    };
    // SAFETY: `out` writable for one pointer (contract).
    unsafe { out.set_handle(OtlsBuffer::from_vec(auth)) };
    Ok(())
}

/// Body of the `*_validate_exported_authenticator` functions.
///
/// # Safety
///
/// `request` NULL (with length 0) or readable over `request_len`;
/// `authenticator` readable over `authenticator_len`; `out` writable for
/// one pointer.
unsafe fn ea_validate(
    side: EaSide<'_>,
    request: *const u8,
    request_len: usize,
    authenticator: *const u8,
    authenticator_len: usize,
    out: *mut *mut OtlsCertificateChain,
) -> Result<(), Failure> {
    let out = Out::new(out, "out")?;
    // SAFETY: contract passed on.
    let request = unsafe { ffi::opt_bytes(request, request_len, "request") }?;
    // SAFETY: contract passed on.
    let auth = unsafe { ffi::bytes(authenticator, authenticator_len, "authenticator") }?;
    let v = match side {
        EaSide::Client(x) => x.ea_validate(request, auth)?,
        EaSide::Server(x) => {
            let request = request.ok_or_else(|| Failure::null("request"))?;
            x.ea_validate(request, auth)?
        }
    };
    let chain = match v {
        ExportedAuthenticator::Certificate { chain, .. } => {
            ffi::into_raw(OtlsCertificateChain { inner: chain })
        }
        _ => core::ptr::null_mut(),
    };
    // SAFETY: `out` writable for one pointer (contract).
    unsafe { out.set(chain) };
    Ok(())
}

/// Creates an exported authenticator request (RFC 9261) on an established
/// TLS 1.3 or hardened TLS 1.2 connection. Client: `server_name` (NULL for
/// none) is the host name the server should prove, `authorities` must be
/// NULL. Server: `authorities` (NULL for none) names the subjects of a
/// trust store, `server_name` must be NULL. Before the end of the
/// handshake: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently; `server_name` NULL or a C
/// string; `authorities` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_exported_authenticator_request(
    c: *mut OtlsConnection,
    server_name: *const c_char,
    authorities: *const OtlsTrustStore,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        // SAFETY: contract passed on.
        unsafe { ea_request((&mut c.inner).into(), server_name, authorities, out) }
    })
}

/// Authenticator for `identity` (NULL: decline) answering the peer's
/// `request`. A server may pass `request` NULL (`request_len` 0) for a
/// spontaneous authenticator, which needs an identity; a client always
/// answers a request.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently; `request` NULL (with length
/// 0) or readable over `request_len`; `identity` NULL or live; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_exported_authenticator(
    c: *mut OtlsConnection,
    request: *const u8,
    request_len: usize,
    identity: *const OtlsIdentity,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        // SAFETY: contract passed on.
        unsafe { ea_answer((&mut c.inner).into(), request, request_len, identity, out) }
    })
}

/// Validates the peer's `authenticator` answering our `request` (a client
/// may pass `request` NULL for a spontaneous server authenticator).
/// `*out` receives the presented chain, **not verified yet** (verify it
/// with `otls_certificate_chain_verify` for the identity expected), or
/// NULL when the peer declined. Invalid, replayed or foreign
/// authenticator: `OTLS_ERR_PROTOCOL`; the connection is unaffected.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently; `request` NULL (with length
/// 0) or readable over `request_len`; `authenticator` readable over
/// `authenticator_len`; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_validate_exported_authenticator(
    c: *mut OtlsConnection,
    request: *const u8,
    request_len: usize,
    authenticator: *const u8,
    authenticator_len: usize,
    out: *mut *mut OtlsCertificateChain,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        // SAFETY: contract passed on.
        unsafe {
            ea_validate(
                (&mut c.inner).into(),
                request,
                request_len,
                authenticator,
                authenticator_len,
                out,
            )
        }
    })
}

/// `otls_connection_exported_authenticator_request` on an established
/// DTLS 1.3 or hardened DTLS 1.2 connection (same messages, TLS framing:
/// carry them as application data). Before the end of the handshake:
/// `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently; `server_name` NULL or a C
/// string; `authorities` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_exported_authenticator_request(
    c: *mut OtlsDtlsConnection,
    server_name: *const c_char,
    authorities: *const OtlsTrustStore,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        // SAFETY: contract passed on.
        unsafe { ea_request((&mut c.side).into(), server_name, authorities, out) }
    })
}

/// `otls_connection_exported_authenticator` on a DTLS connection.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently; `request` NULL (with length
/// 0) or readable over `request_len`; `identity` NULL or live; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_exported_authenticator(
    c: *mut OtlsDtlsConnection,
    request: *const u8,
    request_len: usize,
    identity: *const OtlsIdentity,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        // SAFETY: contract passed on.
        unsafe { ea_answer((&mut c.side).into(), request, request_len, identity, out) }
    })
}

/// `otls_connection_validate_exported_authenticator` on a DTLS connection.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently; `request` NULL (with length
/// 0) or readable over `request_len`; `authenticator` readable over
/// `authenticator_len`; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_validate_exported_authenticator(
    c: *mut OtlsDtlsConnection,
    request: *const u8,
    request_len: usize,
    authenticator: *const u8,
    authenticator_len: usize,
    out: *mut *mut OtlsCertificateChain,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        // SAFETY: contract passed on.
        unsafe {
            ea_validate(
                (&mut c.side).into(),
                request,
                request_len,
                authenticator,
                authenticator_len,
                out,
            )
        }
    })
}

/// `otls_connection_exported_authenticator_request` on a QUIC-TLS
/// endpoint whose handshake is complete (the application carries the
/// messages on its QUIC streams).
///
/// # Safety
///
/// `q` NULL or live, not used concurrently; `server_name` NULL or a C
/// string; `authorities` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_exported_authenticator_request(
    q: *mut OtlsQuicTls,
    server_name: *const c_char,
    authorities: *const OtlsTrustStore,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `q` NULL (refused) or live, exclusive (contract).
        let q = unsafe { ffi::handle_mut(q, "quic") }?;
        // SAFETY: contract passed on.
        unsafe { ea_request((&mut q.side).into(), server_name, authorities, out) }
    })
}

/// `otls_connection_exported_authenticator` on a QUIC-TLS endpoint.
///
/// # Safety
///
/// `q` NULL or live, not used concurrently; `request` NULL (with length
/// 0) or readable over `request_len`; `identity` NULL or live; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_exported_authenticator(
    q: *mut OtlsQuicTls,
    request: *const u8,
    request_len: usize,
    identity: *const OtlsIdentity,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `q` NULL (refused) or live, exclusive (contract).
        let q = unsafe { ffi::handle_mut(q, "quic") }?;
        // SAFETY: contract passed on.
        unsafe { ea_answer((&mut q.side).into(), request, request_len, identity, out) }
    })
}

/// `otls_connection_validate_exported_authenticator` on a QUIC-TLS
/// endpoint.
///
/// # Safety
///
/// `q` NULL or live, not used concurrently; `request` NULL (with length
/// 0) or readable over `request_len`; `authenticator` readable over
/// `authenticator_len`; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_validate_exported_authenticator(
    q: *mut OtlsQuicTls,
    request: *const u8,
    request_len: usize,
    authenticator: *const u8,
    authenticator_len: usize,
    out: *mut *mut OtlsCertificateChain,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `q` NULL (refused) or live, exclusive (contract).
        let q = unsafe { ffi::handle_mut(q, "quic") }?;
        // SAFETY: contract passed on.
        unsafe {
            ea_validate(
                (&mut q.side).into(),
                request,
                request_len,
                authenticator,
                authenticator_len,
                out,
            )
        }
    })
}

/// Host name named by an authenticator request (`server_name`), or `*out`
/// = NULL if it names none. Malformed request: `OTLS_ERR_PROTOCOL`.
///
/// # Safety
///
/// `request` readable over `request_len`; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_exported_authenticator_request_server_name(
    request: *const u8,
    request_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: contract passed on.
        let request = unsafe { ffi::bytes(request, request_len, "request") }?;
        let r = ExportedAuthenticatorRequest::parse(request)?;
        let name = r.server_name().map(|n| n.as_bytes().to_vec());
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(name.map_or(core::ptr::null_mut(), opt_buffer)) };
        Ok(())
    })
}

/// `certificate_request_context` of an authenticator, read before
/// validation to find its request (RFC 9261 §7), or `*out` = NULL for an
/// empty (declining) authenticator. Malformed: `OTLS_ERR_PROTOCOL`.
///
/// # Safety
///
/// `authenticator` readable over `authenticator_len`; `out` writable for
/// one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_exported_authenticator_context(
    authenticator: *const u8,
    authenticator_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: contract passed on.
        let auth = unsafe { ffi::bytes(authenticator, authenticator_len, "authenticator") }?;
        let context = ExportedAuthenticator::context_of(auth)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(context.map_or(core::ptr::null_mut(), opt_buffer)) };
        Ok(())
    })
}

// ------------------------------------------------- DTLS connection IDs

/// Uses DTLS connection IDs of `length` bytes (0 to 255) on this
/// configuration's DTLS connections (RFC 9146, RFC 9147 §9); checked by
/// `otls_client_config_builder_build` (`OTLS_ERR_CONFIG`).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_dtls_connection_ids(
    b: *mut OtlsClientConfigBuilder,
    length: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().dtls_connection_ids(length);
                Ok(())
            })
        }
    })
}

/// Server equivalent of `otls_client_config_builder_set_dtls_connection_ids`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_dtls_connection_ids(
    b: *mut OtlsServerConfigBuilder,
    length: usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().dtls_connection_ids(length);
                Ok(())
            })
        }
    })
}

/// Declares a boolean getter of a DTLS connection.
macro_rules! dtls_flag {
    ($(#[$doc:meta])* $name:ident, $method:ident) => {
        $(#[$doc])*
        ///
        /// # Safety
        ///
        /// `c` NULL or live; `out` writable for one `int`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(c: *const OtlsDtlsConnection, out: *mut c_int) -> c_int {
            ffi::call(|| {
                // SAFETY: `c` NULL (refused) or live, read only (contract).
                let c = unsafe { ffi::handle(c, "conn") }?;
                // SAFETY: `out` writable for one `int` (contract).
                unsafe { out_value(out, || Ok(c_bool(either!(&c.side, s => s.$method())))) }
            })
        }
    };
}

dtls_flag!(
    /// `*out` = 1 if connection IDs were negotiated (both sides enabled
    /// them).
    otls_dtls_connection_connection_id_negotiated,
    connection_id_negotiated
);
dtls_flag!(
    /// `*out` = 1 if the last datagram read carried an authenticated record
    /// newer than every earlier one: only then may the application move the
    /// peer's address to the datagram's source (RFC 9146 §6).
    otls_dtls_connection_last_datagram_is_newest,
    last_datagram_is_newest
);

/// Connection ID put in the records sent to the peer (possibly empty), or
/// `*out` = NULL when connection IDs were not negotiated.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_peer_connection_id(
    c: *const OtlsDtlsConnection,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, read only (contract).
        let c = unsafe { ffi::handle(c, "conn") }?;
        let cid = either!(&c.side, s => s.peer_connection_id());
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(cid.map_or(core::ptr::null_mut(), opt_buffer)) };
        Ok(())
    })
}

/// Number of this side's connection IDs accepted in received records (the
/// keys of a routing table); 0 when not negotiated or empty.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_local_connection_id_count(
    c: *const OtlsDtlsConnection,
    out: *mut usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, read only (contract).
        let c = unsafe { ffi::handle(c, "conn") }?;
        let n = either!(&c.side, s => s.local_connection_ids().len());
        // SAFETY: `out` writable for one `size_t` (contract).
        unsafe { out_value(out, || Ok(n)) }
    })
}

/// This side's connection ID number `index` (0 for the first one); index
/// out of range: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_local_connection_id(
    c: *const OtlsDtlsConnection,
    index: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, read only (contract).
        let c = unsafe { ffi::handle(c, "conn") }?;
        let ids = either!(&c.side, s => s.local_connection_ids());
        let cid = ids
            .into_iter()
            .nth(index)
            .ok_or_else(|| Failure::invalid("index", "out of range"))?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsBuffer::from_vec(cid)) };
        Ok(())
    })
}

/// Number of spare connection IDs announced by the peer and not used yet.
///
/// # Safety
///
/// `c` NULL or live; `out` writable for one `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_spare_peer_connection_ids(
    c: *const OtlsDtlsConnection,
    out: *mut usize,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, read only (contract).
        let c = unsafe { ffi::handle(c, "conn") }?;
        let n = either!(&c.side, s => s.spare_peer_connection_ids());
        // SAFETY: `out` writable for one `size_t` (contract).
        unsafe { out_value(out, || Ok(n)) }
    })
}

/// Sends from now on with the peer's next spare connection ID (new
/// path); `*out` = 0 if none was left.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_use_spare_connection_id(
    c: *mut OtlsDtlsConnection,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        let used = either!(&mut c.side, s => s.use_spare_connection_id());
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out.set(c_bool(used)) };
        Ok(())
    })
}

/// Number of connection IDs requested by the peer and not served yet (0:
/// none); reading clears the request. Answer with
/// `otls_dtls_connection_send_new_connection_ids` and
/// `OTLS_CONNECTION_ID_SPARE`.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently; `out` writable for one
/// `size_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_take_connection_id_request(
    c: *mut OtlsDtlsConnection,
    out: *mut usize,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        let n = either!(&mut c.side, s => s.take_connection_id_request());
        // SAFETY: `out` writable for one `size_t` (contract).
        unsafe { out.set(n.map_or(0, usize::from)) };
        Ok(())
    })
}

/// DTLS 1.3: announces `count` (1 to 8) new random connection IDs
/// (`usage` `OTLS_CONNECTION_ID_IMMEDIATE` or `_SPARE`); read them back
/// with `otls_dtls_connection_local_connection_id`, then send with
/// `otls_dtls_connection_take_datagram`. DTLS 1.2, not negotiated,
/// previous message not acknowledged: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_send_new_connection_ids(
    c: *mut OtlsDtlsConnection,
    count: usize,
    usage: c_int,
) -> c_int {
    ffi::call(|| {
        let usage = match usage {
            CID_IMMEDIATE => ConnectionIdUsage::Immediate,
            CID_SPARE => ConnectionIdUsage::Spare,
            _ => {
                return Err(Failure::invalid(
                    "usage",
                    "unknown OTLS_CONNECTION_ID_* value",
                ));
            }
        };
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        either!(&mut c.side, s => s.send_new_connection_ids(count, usage))?;
        Ok(())
    })
}

/// DTLS 1.3: asks the peer for `count` (at most 255) spare connection IDs;
/// then send with `otls_dtls_connection_take_datagram`. DTLS 1.2, not
/// negotiated, request pending: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `c` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_request_connection_ids(
    c: *mut OtlsDtlsConnection,
    count: usize,
) -> c_int {
    ffi::call(|| {
        let count = u8::try_from(count).map_err(|_| Failure::invalid("count", "at most 255"))?;
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        either!(&mut c.side, s => s.request_connection_ids(count))?;
        Ok(())
    })
}

/// Connection ID carried by the first record of `datagram` for a receiver
/// whose connection IDs are `cid_length` bytes long, to route it to its
/// connection; `*out` = NULL for a datagram without one (a `ClientHello`,
/// a connection without IDs) or `cid_length` 0.
///
/// # Safety
///
/// `datagram` readable over `len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_datagram_connection_id(
    datagram: *const u8,
    len: usize,
    cid_length: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: contract passed on.
        let datagram = unsafe { ffi::bytes(datagram, len, "datagram") }?;
        let cid =
            DtlsServerConnection::datagram_connection_id(datagram, cid_length).map(<[u8]>::to_vec);
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(cid.map_or(core::ptr::null_mut(), opt_buffer)) };
        Ok(())
    })
}
