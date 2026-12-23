//! TLS for an external QUIC stack (`otls_quic_tls`, `otls_quic_keys`;
//! RFC 9001 §4, `opentls-api.md` §6.3 item 25, `docs/specs/opentls-ffi.md`
//! §10.2). The QUIC stack carries the handshake bytes in CRYPTO frames and
//! installs the traffic secrets; no QUIC transport here.

use crate::buffer::OtlsBuffer;
use crate::config::{OtlsClientConfig, OtlsServerConfig};
use crate::error::Failure;
use crate::ffi::{self, Out, c_bool, out_buffer, out_handle, out_value};
use crate::info::OtlsConnectionInfo;
use core::ffi::{c_char, c_int};
use opentls::{EncryptionLevel, QuicKeys, QuicTlsClient, QuicTlsServer};

/// `OTLS_LEVEL_INITIAL`.
const LEVEL_INITIAL: c_int = 0;
/// `OTLS_LEVEL_HANDSHAKE`.
const LEVEL_HANDSHAKE: c_int = 1;
/// `OTLS_LEVEL_ONE_RTT`.
const LEVEL_ONE_RTT: c_int = 2;
/// `OTLS_LEVEL_ZERO_RTT` (keys only, never handshake data).
const LEVEL_ZERO_RTT: c_int = 3;

/// `OTLS_LEVEL_*` value to the native type.
fn level(v: c_int) -> Result<EncryptionLevel, Failure> {
    match v {
        LEVEL_INITIAL => Ok(EncryptionLevel::Initial),
        LEVEL_HANDSHAKE => Ok(EncryptionLevel::Handshake),
        LEVEL_ONE_RTT => Ok(EncryptionLevel::OneRtt),
        LEVEL_ZERO_RTT => Ok(EncryptionLevel::ZeroRtt),
        _ => Err(Failure::invalid("level", "unknown OTLS_LEVEL_* value")),
    }
}

/// `OTLS_LEVEL_*` value of a level (255 if unknown to this header).
const fn level_code(l: EncryptionLevel) -> c_int {
    match l {
        EncryptionLevel::Initial => LEVEL_INITIAL,
        EncryptionLevel::Handshake => LEVEL_HANDSHAKE,
        EncryptionLevel::OneRtt => LEVEL_ONE_RTT,
        EncryptionLevel::ZeroRtt => LEVEL_ZERO_RTT,
        _ => 255,
    }
}

/// Either side.
pub(crate) enum Side {
    /// Client side.
    Client(QuicTlsClient),
    /// Server side.
    Server(QuicTlsServer),
}

/// Forwards a call to the side held by a [`Side`].
macro_rules! either {
    ($side:expr, $c:ident => $e:expr) => {
        match $side {
            Side::Client($c) => $e,
            Side::Server($c) => $e,
        }
    };
}

/// Opaque `otls_quic_tls`.
pub struct OtlsQuicTls {
    /// Endpoint of the native API.
    pub(crate) side: Side,
    /// Sessions received and not taken yet (client side).
    pub(crate) sessions: std::collections::VecDeque<opentls::Session>,
}

impl core::fmt::Debug for OtlsQuicTls {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OtlsQuicTls").finish_non_exhaustive()
    }
}

/// Opaque `otls_quic_keys`: traffic secrets of one level (wiped when
/// freed).
#[derive(Debug)]
pub struct OtlsQuicKeys {
    /// Keys of the native API.
    inner: QuicKeys,
}

/// New client endpoint to `server_name`, sending `transport_parameters`
/// (the configuration needs at least one ALPN protocol, RFC 9001 §8.1).
///
/// # Safety
///
/// `config` NULL or live; `server_name` a NUL-terminated string;
/// `transport_parameters` readable over `len` bytes; `out` writable for one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_client_new(
    config: *const OtlsClientConfig,
    server_name: *const c_char,
    transport_parameters: *const u8,
    len: usize,
    out: *mut *mut OtlsQuicTls,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `server_name` NULL (refused) or a C string, bounded.
        let name = unsafe { ffi::cstr(server_name, "server_name") }?;
        // SAFETY: `transport_parameters` readable over `len` bytes.
        let tp = unsafe { ffi::bytes(transport_parameters, len, "transport_parameters") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsQuicTls {
                    side: Side::Client(QuicTlsClient::new(&config.inner, name, tp)?),
                    sessions: std::collections::VecDeque::new(),
                })
            })
        }
    })
}

/// New server endpoint sending `transport_parameters`.
///
/// # Safety
///
/// `config` NULL or live; `transport_parameters` readable over `len`
/// bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_server_new(
    config: *const OtlsServerConfig,
    transport_parameters: *const u8,
    len: usize,
    out: *mut *mut OtlsQuicTls,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `transport_parameters` readable over `len` bytes.
        let tp = unsafe { ffi::bytes(transport_parameters, len, "transport_parameters") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsQuicTls {
                    side: Side::Server(QuicTlsServer::new(&config.inner, tp)?),
                    sessions: std::collections::VecDeque::new(),
                })
            })
        }
    })
}

/// Exclusive access to a QUIC-TLS handle.
///
/// # Safety
///
/// `q` NULL or live, not used concurrently.
unsafe fn quic_mut<'a>(q: *mut OtlsQuicTls) -> Result<&'a mut Side, Failure> {
    // SAFETY: contract passed on.
    Ok(&mut unsafe { ffi::handle_mut(q, "quic") }?.side)
}

/// Shared access to a QUIC-TLS handle.
///
/// # Safety
///
/// `q` NULL or live, not written concurrently.
unsafe fn quic<'a>(q: *const OtlsQuicTls) -> Result<&'a Side, Failure> {
    // SAFETY: contract passed on.
    Ok(&unsafe { ffi::handle(q, "quic") }?.side)
}

/// Passes handshake bytes received at `level` (`OTLS_LEVEL_*`, contents of
/// CRYPTO frames in order) and processes them. On failure, close the QUIC
/// connection with `otls_quic_tls_crypto_error_code`.
///
/// # Safety
///
/// `q` NULL or live, exclusive; `data` readable over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_read_handshake(
    q: *mut OtlsQuicTls,
    level_: c_int,
    data: *const u8,
    len: usize,
) -> c_int {
    ffi::call(|| {
        let l = level(level_)?;
        // SAFETY: contract passed on.
        let q = unsafe { quic_mut(q) }?;
        // SAFETY: `data` readable over `len` bytes (contract).
        let data = unsafe { ffi::bytes(data, len, "data") }?;
        either!(q, s => s.read_handshake(l, data))?;
        Ok(())
    })
}

/// Next handshake bytes to send in CRYPTO frames: `*level` = their
/// `OTLS_LEVEL_*` and `*out` = the bytes, or `*out` = NULL when nothing is
/// pending. Call until NULL.
///
/// # Safety
///
/// `q` NULL or live, exclusive; `level_` writable for one `int`; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_write_handshake(
    q: *mut OtlsQuicTls,
    level_: *mut c_int,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let lvl = Out::new(level_, "level")?;
        let out = Out::new(out, "out")?;
        // SAFETY: contract passed on.
        let q = unsafe { quic_mut(q) }?;
        let (l, d) = match either!(q, s => s.write_handshake()) {
            Some((l, d)) => (level_code(l), ffi::into_raw(OtlsBuffer::from_vec(d))),
            None => (-1, core::ptr::null_mut()),
        };
        // SAFETY: `level_` writable for one `int` (contract).
        unsafe { lvl.set(l) };
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(d) };
        Ok(())
    })
}

/// Traffic secrets of `level` that became available since the previous
/// call for this level, or `*out` = NULL when none.
///
/// # Safety
///
/// `q` NULL or live, exclusive; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_keys(
    q: *mut OtlsQuicTls,
    level_: c_int,
    out: *mut *mut OtlsQuicKeys,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        let l = level(level_)?;
        // SAFETY: contract passed on.
        let q = unsafe { quic_mut(q) }?;
        let k = either!(q, s => s.keys(l)).map_or(core::ptr::null_mut(), |inner| {
            ffi::into_raw(OtlsQuicKeys { inner })
        });
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(k) };
        Ok(())
    })
}

/// Transport parameters this endpoint sends.
///
/// # Safety
///
/// `q` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_local_transport_parameters(
    q: *const OtlsQuicTls,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let q = unsafe { quic(q) }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_buffer(out, || {
                Ok(either!(q, s => s.local_transport_parameters()).to_vec())
            })
        }
    })
}

/// Transport parameters received from the peer, or `*out` = NULL before
/// they arrive.
///
/// # Safety
///
/// `q` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_peer_transport_parameters(
    q: *const OtlsQuicTls,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: contract passed on.
        let q = unsafe { quic(q) }?;
        let p = either!(q, s => s.peer_transport_parameters())
            .map_or(core::ptr::null_mut(), |p| ffi::into_raw(OtlsBuffer::new(p)));
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set(p) };
        Ok(())
    })
}

/// QUIC `CRYPTO_ERROR` code to close the connection with after a failure:
/// `*present` = 1 and `*out`, or `*present` = 0.
///
/// # Safety
///
/// `q` NULL or live; `out` writable for one `uint64_t`; `present` writable
/// for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_crypto_error_code(
    q: *const OtlsQuicTls,
    out: *mut u64,
    present: *mut c_int,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        let present = Out::new(present, "present")?;
        // SAFETY: contract passed on.
        let q = unsafe { quic(q) }?;
        let code = either!(q, s => s.crypto_error_code());
        // SAFETY: `out` writable for one `uint64_t` (contract).
        unsafe { out.set(code.unwrap_or(0)) };
        // SAFETY: `present` writable for one `int` (contract).
        unsafe { present.set(c_bool(code.is_some())) };
        Ok(())
    })
}

/// `*out` = 1 while the handshake is in progress.
///
/// # Safety
///
/// `q` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_is_handshaking(
    q: *const OtlsQuicTls,
    out: *mut c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let q = unsafe { quic(q) }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(c_bool(either!(q, s => s.is_handshaking())))) }
    })
}

/// SNI host name sent by the client (empty if none); server endpoints
/// only.
///
/// # Safety
///
/// `q` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_server_name(
    q: *const OtlsQuicTls,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let q = unsafe { quic(q) }?;
        let Side::Server(s) = q else {
            return Err(Failure::invalid("quic", "server endpoints only"));
        };
        let name = s.server_name().unwrap_or_default().as_bytes();
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out_handle(out, || Ok(OtlsBuffer::new(name))) }
    })
}

/// Snapshot of the negotiated parameters.
///
/// # Safety
///
/// `q` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_get_info(
    q: *const OtlsQuicTls,
    out: *mut *mut OtlsConnectionInfo,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        let q = unsafe { quic(q) }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsConnectionInfo::new(either!(q, s => s.info())))
            })
        }
    })
}

/// Frees `q`; nothing if NULL.
///
/// # Safety
///
/// `q` NULL or an endpoint of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_free(q: *mut OtlsQuicTls) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(q) }
    });
}

/// `*out` = `OTLS_LEVEL_*` of `keys`.
///
/// # Safety
///
/// `keys` NULL or live; `out` writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_keys_level(keys: *const OtlsQuicKeys, out: *mut c_int) -> c_int {
    ffi::call(|| {
        // SAFETY: `keys` NULL (refused) or live, read only (contract).
        let k = unsafe { ffi::handle(keys, "keys") }?;
        // SAFETY: `out` writable for one `int` (contract).
        unsafe { out_value(out, || Ok(level_code(k.inner.level()))) }
    })
}

/// `*out` = IANA code of the cipher suite the secrets are for (AEAD and
/// hash of the packet protection).
///
/// # Safety
///
/// `keys` NULL or live; `out` writable for one `uint16_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_keys_cipher_suite(
    keys: *const OtlsQuicKeys,
    out: *mut u16,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `keys` NULL (refused) or live, read only (contract).
        let k = unsafe { ffi::handle(keys, "keys") }?;
        // SAFETY: `out` writable for one `uint16_t` (contract).
        unsafe { out_value(out, || Ok(k.inner.cipher_suite().code())) }
    })
}

/// Copies an optional secret into a new (wiped) buffer, or NULL.
///
/// # Safety
///
/// `out` writable for one pointer.
unsafe fn secret_out(out: *mut *mut OtlsBuffer, secret: Option<&[u8]>) -> Result<(), Failure> {
    let out = Out::new(out, "out")?;
    let p = secret.map_or(core::ptr::null_mut(), |s| ffi::into_raw(OtlsBuffer::new(s)));
    // SAFETY: `out` writable for one pointer (contract).
    unsafe { out.set(p) };
    Ok(())
}

/// Secret protecting the packets this endpoint sends (a secret buffer,
/// wiped by `otls_buffer_free`), or `*out` = NULL if this level has none
/// in this direction.
///
/// # Safety
///
/// `keys` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_keys_write_secret(
    keys: *const OtlsQuicKeys,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `keys` NULL (refused) or live, read only (contract).
        let k = unsafe { ffi::handle(keys, "keys") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { secret_out(out, k.inner.write_secret()) }
    })
}

/// Secret protecting the packets received from the peer, or NULL.
///
/// # Safety
///
/// `keys` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_keys_read_secret(
    keys: *const OtlsQuicKeys,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `keys` NULL (refused) or live, read only (contract).
        let k = unsafe { ffi::handle(keys, "keys") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { secret_out(out, k.inner.read_secret()) }
    })
}

/// Frees `keys` (secrets wiped); nothing if NULL.
///
/// # Safety
///
/// `keys` NULL or keys of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_keys_free(keys: *mut OtlsQuicKeys) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(keys) }
    });
}
