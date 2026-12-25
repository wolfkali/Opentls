//! Entry points added after the first ABI release
//! (`docs/specs/opentls-ffi.md` §8, §10, §6.3): keying material exporters
//! (RFC 8446 §7.5) and key updates, the DTLS server bound to a peer
//! address, the QUIC server choosing its transport parameters from the
//! client's, and the end entity / anchor of a verified chain.

use crate::buffer::OtlsBuffer;
use crate::chain::OtlsVerifiedChain;
use crate::config::OtlsServerConfig;
use crate::conn::OtlsConnection;
use crate::dtls::{OtlsDtlsConnection, Side as DtlsSide, wrap};
use crate::error::Failure;
use crate::ffi::{self, Out, out_value};
use crate::pki::OtlsCertificate;
use crate::quic::{OtlsQuicTls, Side as QuicSide};
use crate::stream::OtlsStream;
use core::ffi::{c_char, c_int, c_void};
use opentls::{Connection, DtlsServerConnection, QuicTlsServer};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Instant;

/// Longest keying material exported in one call (bytes); the TLS 1.3
/// limit is 255 hash lengths (12,240 bytes with SHA-384).
const MAX_EXPORT: usize = 16_384;

/// Largest transport parameters a C responder may return
/// (`OTLS_QUIC_MAX_TRANSPORT_PARAMETERS`).
const MAX_TRANSPORT_PARAMETERS: usize = 4096;

/// Exporter arguments: label, optional context, zeroed output.
type ExporterArgs<'a> = (&'a [u8], Option<&'a [u8]>, Vec<u8>);

/// Exporter arguments read from the caller: label, optional context,
/// output length.
///
/// # Safety
///
/// `label` readable over `label_len` bytes; `context` NULL (none, then
/// `context_len` = 0) or readable over `context_len` bytes.
unsafe fn exporter_args<'a>(
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out_len: usize,
) -> Result<ExporterArgs<'a>, Failure> {
    // SAFETY: contract passed on.
    let label = unsafe { ffi::bytes(label, label_len, "label") }?;
    // SAFETY: contract passed on.
    let context = unsafe { ffi::opt_bytes(context, context_len, "context") }?;
    if out_len == 0 || out_len > MAX_EXPORT {
        return Err(Failure::invalid("out_len", "must be 1 to 16384 bytes"));
    }
    Ok((label, context, vec![0u8; out_len]))
}

/// Keying material bound to a TLS connection (RFC 8446 §7.5; TLS 1.2:
/// RFC 5705 with the Extended Master Secret): `out_len` bytes (1 to
/// 16,384) in a new buffer, wiped on free. `context` NULL means no
/// context (`context_len` must then be 0). Before the end of the
/// handshake, with a reserved label or a too long output:
/// `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `c` NULL or live; `label` readable over `label_len` bytes; `context`
/// NULL or readable over `context_len` bytes; `out` writable for one
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_export_keying_material(
    c: *const OtlsConnection,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, read only (contract).
        let c = unsafe { ffi::handle(c, "conn") }?;
        // SAFETY: contract passed on.
        let (label, context, mut km) =
            unsafe { exporter_args(label, label_len, context, context_len, out_len) }?;
        c.inner.export_keying_material(label, context, &mut km)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsBuffer::from_vec(km)) };
        Ok(())
    })
}

/// Keying material of a blocking stream, as
/// `otls_connection_export_keying_material`.
///
/// # Safety
///
/// As `otls_connection_export_keying_material`, with `s` a live stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_stream_export_keying_material(
    s: *const OtlsStream,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `s` NULL (refused) or live, read only (contract).
        let s = unsafe { ffi::handle(s, "stream") }?;
        // SAFETY: contract passed on.
        let (label, context, mut km) =
            unsafe { exporter_args(label, label_len, context, context_len, out_len) }?;
        s.inner
            .connection()
            .export_keying_material(label, context, &mut km)?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsBuffer::from_vec(km)) };
        Ok(())
    })
}

/// Keying material of a DTLS connection, as
/// `otls_connection_export_keying_material`.
///
/// # Safety
///
/// As `otls_connection_export_keying_material`, with `c` a live DTLS
/// connection.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_export_keying_material(
    c: *const OtlsDtlsConnection,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `c` NULL (refused) or live, read only (contract).
        let c = unsafe { ffi::handle(c, "conn") }?;
        // SAFETY: contract passed on.
        let (label, context, mut km) =
            unsafe { exporter_args(label, label_len, context, context_len, out_len) }?;
        match &c.side {
            DtlsSide::Client(d) => d.export_keying_material(label, context, &mut km),
            DtlsSide::Server(d) => d.export_keying_material(label, context, &mut km),
        }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsBuffer::from_vec(km)) };
        Ok(())
    })
}

/// Keying material of a QUIC-TLS endpoint, as
/// `otls_connection_export_keying_material`.
///
/// # Safety
///
/// As `otls_connection_export_keying_material`, with `q` a live endpoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_export_keying_material(
    q: *const OtlsQuicTls,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out_len: usize,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `q` NULL (refused) or live, read only (contract).
        let q = unsafe { ffi::handle(q, "quic") }?;
        // SAFETY: contract passed on.
        let (label, context, mut km) =
            unsafe { exporter_args(label, label_len, context, context_len, out_len) }?;
        match &q.side {
            QuicSide::Client(e) => e.export_keying_material(label, context, &mut km),
            QuicSide::Server(e) => e.export_keying_material(label, context, &mut km),
        }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(OtlsBuffer::from_vec(km)) };
        Ok(())
    })
}

/// TLS 1.3 key update: new sending keys and, if `request_peer` is
/// non-zero, a request that the peer update its own (send the result with
/// `otls_connection_take_tls`). TLS 1.2 or before the end of the
/// handshake: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `c` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_key_update(
    c: *mut OtlsConnection,
    request_peer: c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        match &mut c.inner {
            Connection::Client(x) => x.key_update(request_peer != 0),
            Connection::Server(x) => x.key_update(request_peer != 0),
        }?;
        Ok(())
    })
}

/// DTLS 1.3 key update (take the datagrams with
/// `otls_dtls_connection_take_datagram`); the new keys are used once the
/// peer acknowledges it. DTLS 1.2, before the end of the handshake or
/// while an earlier update is not acknowledged: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `c` NULL or live, exclusive.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_connection_key_update(
    c: *mut OtlsDtlsConnection,
    request_peer: c_int,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `c` NULL (refused) or live, exclusive (contract).
        let c = unsafe { ffi::handle_mut(c, "conn") }?;
        match &mut c.side {
            DtlsSide::Client(x) => x.key_update(request_peer != 0),
            DtlsSide::Server(x) => x.key_update(request_peer != 0),
        }?;
        Ok(())
    })
}

/// DTLS server for the client at `peer_address` (text form `192.0.2.1:5684`
/// or `[2001:db8::1]:5684`, the source address of its datagrams): the
/// DTLS 1.2 cookie is bound to it. Route every datagram from that address,
/// and only those, to this connection. Time origin = now.
///
/// # Safety
///
/// `config` NULL or live; `peer_address` a NUL-terminated string; `out`
/// writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_dtls_server_connection_new_for_peer(
    config: *const OtlsServerConfig,
    peer_address: *const c_char,
    out: *mut *mut OtlsDtlsConnection,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `peer_address` NULL (refused) or a C string, bounded.
        let text = unsafe { ffi::cstr(peer_address, "peer_address") }?;
        let peer: SocketAddr = text
            .parse()
            .map_err(|_| Failure::invalid("peer_address", "not an IP address and port"))?;
        let c = DtlsServerConnection::for_peer(&config.inner, peer);
        // SAFETY: `out` writable for one pointer (contract).
        unsafe { out.set_handle(wrap(DtlsSide::Server(Box::new(c)), Instant::now())) };
        Ok(())
    })
}

/// C responder: `int callback(void *user, const uint8_t *client, size_t
/// client_len, uint8_t *out, size_t out_cap, size_t *out_len)`.
pub type OtlsTransportParametersCallback = Option<
    unsafe extern "C" fn(
        user: *mut c_void,
        client: *const u8,
        client_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> c_int,
>;

/// A transport parameters responder calling a C function.
struct CResponder {
    /// The C function (non-null).
    callback:
        unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize, *mut usize) -> c_int,
    /// Application pointer, passed back unchanged.
    user: *mut c_void,
}

// SAFETY: the C contract of `otls_quic_tls_server_new_with_responder`
// requires the callback and `user` to be usable from the thread that
// drives the endpoint, whichever it is; the library never dereferences
// `user`, it only passes it back.
unsafe impl Send for CResponder {}
// SAFETY: as above; the responder holds no Rust state.
unsafe impl Sync for CResponder {}

impl CResponder {
    /// Calls the C function with the client's parameters.
    fn respond(&self, client: &[u8]) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; MAX_TRANSPORT_PARAMETERS];
        let mut len = 0usize;
        // SAFETY: (a) `callback` non-null (checked at creation), `client`
        // and `buf` valid slices; (b) the C function reads at most
        // `client.len()` bytes of `client` and writes at most `buf.len()`
        // bytes into `buf` and one `size_t` into `len` (contract); (c) all
        // three live for the duration of the call, `buf` and `len`
        // exclusively.
        let status = unsafe {
            (self.callback)(
                self.user,
                client.as_ptr(),
                client.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut len,
            )
        };
        if status != 0 || len > buf.len() {
            return None;
        }
        buf.truncate(len);
        Some(buf)
    }
}

/// QUIC server endpoint whose transport parameters are chosen from the
/// client's: `callback(user, client, client_len, out, out_cap, &out_len)`
/// runs during the `otls_quic_tls_read_handshake` call that processes the
/// `ClientHello`, on that thread, at most once; it writes the server's
/// parameters (at most `out_cap` = `OTLS_QUIC_MAX_TRANSPORT_PARAMETERS`
/// bytes) and returns 0, or returns non-zero to refuse (the handshake fails
/// with `illegal_parameter`, `CRYPTO_ERROR` 0x012f). It must not unwind
/// into the library nor use the endpoint. `zero_rtt_context` (at most 4096
/// bytes, may be empty) is what tickets remember for 0-RTT: 0-RTT is
/// accepted only from tickets issued with the same context. `user` must
/// stay valid while the endpoint exists.
///
/// # Safety
///
/// `config` NULL or live; `zero_rtt_context` readable over `len` bytes;
/// `callback` a function following the contract above; `out` writable for
/// one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_quic_tls_server_new_with_responder(
    config: *const OtlsServerConfig,
    zero_rtt_context: *const u8,
    len: usize,
    callback: OtlsTransportParametersCallback,
    user: *mut c_void,
    out: *mut *mut OtlsQuicTls,
) -> c_int {
    ffi::call(|| {
        let out = Out::new(out, "out")?;
        // SAFETY: `config` NULL (refused) or live, read only (contract).
        let config = unsafe { ffi::handle(config, "config") }?;
        // SAFETY: `zero_rtt_context` readable over `len` bytes (contract).
        let context = unsafe { ffi::bytes(zero_rtt_context, len, "zero_rtt_context") }?;
        let callback = callback.ok_or_else(|| Failure::null("callback"))?;
        let responder = CResponder { callback, user };
        let s = QuicTlsServer::with_responder(&config.inner, context, move |client| {
            responder.respond(client)
        })?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out.set_handle(OtlsQuicTls {
                side: QuicSide::Server(s),
                sessions: VecDeque::new(),
            });
        }
        Ok(())
    })
}

/// Copy of the verified chain's end-entity certificate (`*out` = NULL if
/// the chain is empty, which a verified chain never is).
///
/// # Safety
///
/// `chain` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_verified_chain_end_entity(
    chain: *const OtlsVerifiedChain,
    out: *mut *mut OtlsCertificate,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `chain` NULL (refused) or live, read only (contract).
        let chain = unsafe { ffi::handle(chain, "chain") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_value(out, || {
                Ok(chain.inner.end_entity().map_or(core::ptr::null_mut(), |c| {
                    ffi::into_raw(OtlsCertificate { inner: c.clone() })
                }))
            })
        }
    })
}

/// Copy of the trust anchor that ends the verified chain (`*out` = NULL if
/// the chain is empty).
///
/// # Safety
///
/// `chain` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_verified_chain_anchor(
    chain: *const OtlsVerifiedChain,
    out: *mut *mut OtlsCertificate,
) -> c_int {
    ffi::call(|| {
        // SAFETY: `chain` NULL (refused) or live, read only (contract).
        let chain = unsafe { ffi::handle(chain, "chain") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_value(out, || {
                Ok(chain.inner.anchor().map_or(core::ptr::null_mut(), |c| {
                    ffi::into_raw(OtlsCertificate { inner: c.clone() })
                }))
            })
        }
    })
}

#[cfg(test)]
#[allow(
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::unwrap_used
)]
mod tests {
    use super::*;
    use crate::error;

    #[test]
    fn exporter_arguments_are_checked() {
        unsafe {
            assert!(exporter_args(b"l".as_ptr(), 1, core::ptr::null(), 0, 0).is_err());
            assert!(exporter_args(b"l".as_ptr(), 1, core::ptr::null(), 0, MAX_EXPORT + 1).is_err());
            assert!(exporter_args(b"l".as_ptr(), 1, core::ptr::null(), 3, 16).is_err());
            let (l, c, v) = exporter_args(b"l".as_ptr(), 1, core::ptr::null(), 0, 16).unwrap();
            assert_eq!((l, c, v.len()), (&b"l"[..], None, 16));
            let mut b = core::ptr::null_mut();
            assert_eq!(
                otls_connection_export_keying_material(
                    core::ptr::null(),
                    b"l".as_ptr(),
                    1,
                    core::ptr::null(),
                    0,
                    16,
                    &raw mut b
                ),
                error::NULL_POINTER
            );
            assert_eq!(
                otls_connection_key_update(core::ptr::null_mut(), 1),
                error::NULL_POINTER
            );
        }
    }
}
