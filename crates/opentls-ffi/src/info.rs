//! Connection diagnostics (`otls_connection_info`): an immutable snapshot of
//! `opentls::ConnectionInfo`, taken by `otls_connection_get_info` or
//! `otls_stream_get_info` (`docs/specs/opentls-ffi.md` §11). Lets an
//! application audit what was negotiated (for example that a tunnel uses a
//! post-quantum key exchange) without naming algorithms.

use crate::buffer::OtlsBuffer;
use crate::config::profile_code;
use crate::error::Failure;
use crate::ffi::{self, Out, c_bool};
use crate::pki::OtlsCertificate;
use core::ffi::c_int;
use opentls::{ConnectionInfo, EarlyDataStatus, EchStatus, PeerIdentity, ProtocolVersion};

/// `OTLS_PEER_NONE`.
const PEER_NONE: c_int = 0;
/// `OTLS_PEER_CERTIFICATES`.
const PEER_CERTIFICATES: c_int = 1;
/// `OTLS_PEER_RAW_PUBLIC_KEY`.
const PEER_RAW_PUBLIC_KEY: c_int = 2;
/// Value of an enumeration member unknown to this version of the header.
const UNKNOWN: c_int = 255;

/// Opaque `otls_connection_info` (immutable, shareable between threads).
#[derive(Debug, Clone)]
pub struct OtlsConnectionInfo {
    /// Snapshot of the native API.
    inner: ConnectionInfo,
}

impl OtlsConnectionInfo {
    /// Wraps a snapshot.
    pub(crate) const fn new(inner: ConnectionInfo) -> Self {
        Self { inner }
    }
}

/// `OTLS_EARLY_DATA_*` value.
const fn early_data_code(s: EarlyDataStatus) -> c_int {
    match s {
        EarlyDataStatus::NotOffered => 0,
        EarlyDataStatus::Offered => 1,
        EarlyDataStatus::Accepted => 2,
        EarlyDataStatus::Rejected => 3,
        _ => UNKNOWN,
    }
}

/// `OTLS_ECH_*` value.
const fn ech_code(s: EchStatus) -> c_int {
    match s {
        EchStatus::NotOffered => 0,
        EchStatus::Offered => 1,
        EchStatus::Accepted => 2,
        EchStatus::Rejected => 3,
        EchStatus::Grease => 4,
        _ => UNKNOWN,
    }
}

/// `OTLS_PEER_*` value.
const fn peer_code(p: &PeerIdentity) -> c_int {
    match p {
        PeerIdentity::None => PEER_NONE,
        PeerIdentity::Certificates(_) => PEER_CERTIFICATES,
        PeerIdentity::RawPublicKey(_) => PEER_RAW_PUBLIC_KEY,
        _ => UNKNOWN,
    }
}

/// Writes `f(info)` into `*out`.
///
/// # Safety
///
/// `info` NULL or live; `out` writable for one `T`.
unsafe fn get<T>(
    info: *const OtlsConnectionInfo,
    out: *mut T,
    f: impl FnOnce(&ConnectionInfo) -> Result<T, Failure>,
) -> Result<(), Failure> {
    let out = Out::new(out, "out")?;
    // SAFETY: `info` NULL (refused) or live, read only (contract).
    let info = unsafe { ffi::handle(info, "info") }?;
    let v = f(&info.inner)?;
    // SAFETY: `out` writable for one `T` (contract).
    unsafe { out.set(v) };
    Ok(())
}

/// Declares an `otls_connection_info_*` getter writing `$e` (an expression
/// of `$i: &ConnectionInfo`) into `*out` of type `$t`.
macro_rules! getter {
    ($(#[$doc:meta])* $name:ident, $t:ty, $i:ident => $e:expr) => {
        $(#[$doc])*
        ///
        /// # Safety
        ///
        /// `info` NULL or live; `out` writable for one value.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(info: *const OtlsConnectionInfo, out: *mut $t) -> c_int {
            ffi::call(|| {
                // SAFETY: contract passed on.
                unsafe { get(info, out, |$i| Ok($e)) }
            })
        }
    };
}

getter!(
    /// `*out` = 1 once the handshake has finished, else 0.
    otls_connection_info_is_handshake_complete, c_int, i => c_bool(i.is_handshake_complete())
);
getter!(
    /// `*out` = version wire code (`0x0304` TLS 1.3, `0x0303` TLS 1.2), 0
    /// if not negotiated yet.
    otls_connection_info_protocol_version, u16, i => i.protocol_version().map_or(0, ProtocolVersion::code)
);
getter!(
    /// `*out` = IANA cipher suite code (for example `0x1302`), 0 if none.
    otls_connection_info_cipher_suite, u16, i => i.cipher_suite().map_or(0, |s| s.code())
);
getter!(
    /// `*out` = IANA key exchange group code (`0x11EC` = `X25519MLKEM768`),
    /// 0 if none.
    otls_connection_info_key_exchange_group, u16, i => i.key_exchange_group().map_or(0, |g| g.code())
);
getter!(
    /// `*out` = 1 when the key exchange is post-quantum (hybrid or pure
    /// ML-KEM), else 0.
    otls_connection_info_is_post_quantum, c_int, i => c_bool(i.is_post_quantum())
);
getter!(
    /// `*out` = 1 when the peer signed the handshake with a post-quantum
    /// scheme (ML-DSA, SLH-DSA), else 0.
    otls_connection_info_peer_signature_is_post_quantum, c_int,
    i => c_bool(i.peer_signature_is_post_quantum())
);
getter!(
    /// `*out` = 1 when the session was resumed, else 0.
    otls_connection_info_is_resumed, c_int, i => c_bool(i.is_resumed())
);
getter!(
    /// `*out` = `OTLS_EARLY_DATA_*` outcome of 0-RTT.
    otls_connection_info_early_data_status, c_int, i => early_data_code(i.early_data_status())
);
getter!(
    /// `*out` = `OTLS_ECH_*` outcome of Encrypted Client Hello.
    otls_connection_info_ech_status, c_int, i => ech_code(i.ech_status())
);
getter!(
    /// `*out` = `OTLS_PROFILE_*` of the local configuration.
    otls_connection_info_security_profile, c_int, i => profile_code(i.security_profile())
);
getter!(
    /// `*out` = `OTLS_PEER_*`: how the peer authenticated.
    otls_connection_info_peer_identity, c_int, i => peer_code(i.peer_identity())
);
getter!(
    /// `*out` = number of certificates of the verified peer chain (end
    /// entity first), 0 if none.
    otls_connection_info_peer_certificate_count, usize, i => match i.peer_identity() {
        PeerIdentity::Certificates(chain) => chain.len(),
        _ => 0,
    }
);

/// Negotiated ALPN protocol in a new buffer (empty if none).
///
/// # Safety
///
/// `info` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_info_alpn_protocol(
    info: *const OtlsConnectionInfo,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            get(info, out, |i| {
                let p = i.alpn_protocol().unwrap_or_default();
                Ok(ffi::into_raw(OtlsBuffer::new(p)))
            })
        }
    })
}

/// Copy of the peer certificate at `index` (0: end entity). No chain or an
/// index out of range gives `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `info` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_info_peer_certificate(
    info: *const OtlsConnectionInfo,
    index: usize,
    out: *mut *mut OtlsCertificate,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            get(info, out, |i| {
                let cert = match i.peer_identity() {
                    PeerIdentity::Certificates(chain) => chain.get(index),
                    _ => None,
                };
                let inner = cert.cloned().ok_or_else(|| {
                    Failure::invalid("index", "no peer certificate at this index")
                })?;
                Ok(ffi::into_raw(OtlsCertificate { inner }))
            })
        }
    })
}

/// DER SubjectPublicKeyInfo of the peer's raw public key (RFC 7250). A peer
/// that did not authenticate with a raw key gives `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `info` NULL or live; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_info_peer_raw_public_key(
    info: *const OtlsConnectionInfo,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            get(info, out, |i| match i.peer_identity() {
                PeerIdentity::RawPublicKey(k) => Ok(ffi::into_raw(OtlsBuffer::new(k.der()))),
                _ => Err(Failure::invalid("info", "the peer has no raw public key")),
            })
        }
    })
}

/// Frees `info`; nothing if NULL.
///
/// # Safety
///
/// `info` NULL or a snapshot of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_connection_info_free(info: *mut OtlsConnectionInfo) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(info) }
    });
}

/// Writes `name` (static text of a code) into a new buffer, or refuses an
/// unknown code.
///
/// # Safety
///
/// `out` writable for one pointer.
unsafe fn name_out(name: Option<&'static str>, out: *mut *mut OtlsBuffer) -> Result<(), Failure> {
    let name = name.ok_or_else(|| Failure::invalid("code", "unknown code"))?;
    // SAFETY: contract passed on.
    unsafe { ffi::out_buffer(out, || Ok(name.as_bytes().to_vec())) }
}

/// Name of a protocol version wire code (`"TLSv1.3"`, `"DTLSv1.3"`…);
/// unknown code: `OTLS_ERR_INVALID_INPUT`.
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_protocol_version_name(code: u16, out: *mut *mut OtlsBuffer) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            name_out(
                ProtocolVersion::from_code(code).map(ProtocolVersion::name),
                out,
            )
        }
    })
}

/// IANA name of a cipher suite code (`"TLS_AES_256_GCM_SHA384"`…).
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_cipher_suite_name(code: u16, out: *mut *mut OtlsBuffer) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            name_out(
                opentls::CipherSuite::from_code(code).map(opentls::CipherSuite::name),
                out,
            )
        }
    })
}

/// Name of a key exchange group code (`"X25519MLKEM768"`…).
///
/// # Safety
///
/// `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_key_exchange_group_name(
    code: u16,
    out: *mut *mut OtlsBuffer,
) -> c_int {
    ffi::call(|| {
        // SAFETY: contract passed on.
        unsafe {
            name_out(
                opentls::KeyExchangeGroup::from_code(code).map(opentls::KeyExchangeGroup::name),
                out,
            )
        }
    })
}
