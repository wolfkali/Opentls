//! `libssl` ABI (OpenSSL 4.0) on top of `tls-proto` (lot 6 of
//! `docs/specs/tls-proto.md`).
//!
//! ## Build
//!
//! This module's functions live in `libcrypto.so.4`, under private names
//! `opentls_libssl_<name>` (version node `OPENTLS_LIBSSL_PRIVATE`);
//! `libssl.so.4` contains only trampolines `<name>` → `opentls_libssl_<name>`
//! (`scripts/build-libssl.sh`). So there is a single copy of the code and
//! state: the error stack (`ERR_get_error` after a failed `SSL_connect`), the
//! `X509`, `EVP_PKEY` and `BIO` objects are `libcrypto`'s, as with OpenSSL.
//!
//! ## Contract and intentional differences
//!
//! Same calls, same return and error codes as OpenSSL 4.0
//! (decisions.md §1.2), plus the security policy
//! (CLAUDE.md §0.2, decisions.md §1.18):
//!
//! - **TLS 1.3 only by default**; TLS 1.2 (hardened profile) only if the
//!   application asks for it (`SSL_CTX_set_min_proto_version(ctx,
//!   TLS1_2_VERSION)`, or a maximum of TLS 1.2); any older version is
//!   refused with an explicit text;
//! - suites, groups and schemes limited to the active core (OpenSSL names
//!   outside it are ignored in lists, like an unknown suite);
//! - server-side sessions: tickets, TLS 1.3 stateful tickets and TLS 1.2
//!   session identifiers with OpenSSL's cache callbacks (`session_cache.rs`);
//!   application ticket keys derive an AES-256-GCM key (no AES-CBC +
//!   HMAC ticket format, decisions.md §1.12).
//!
//! Peer certificate verification follows OpenSSL: it is always performed
//! (context `X509_STORE`, `SSL_CTX_set_verify` callback, expected name from
//! `SSL_set1_host`) and its result is returned by `SSL_get_verify_result`; it
//! only aborts the handshake in `SSL_VERIFY_PEER` mode, as in OpenSSL
//! (`SSL_VERIFY_NONE` by default on the client: the application's choice,
//! documented).
//!
//! It goes through `tls-proto`'s suspendable steps (`step`): the C
//! connection suspends, `compat-openssl` verifies with its own objects, then
//! completes the operation.
//!
//! Validation: `crates/compat-openssl/tests/diff/libssl_*.c` (same program linked
//! against OpenSSL's `libssl` and OpenTLS's, identical outputs).

pub(crate) mod cert_cache;
pub mod cert_slots;
pub mod conf;
pub mod conn;
pub mod ctx;
pub mod ech;
pub mod mfl;
pub mod session;
pub mod session_cache;
pub mod session_v1;
pub mod v1;
pub mod v1_info;
pub mod v1_refused;

use crate::err::raise_at;
use core::ffi::{CStr, c_char, c_int, c_uchar, c_uint};
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::kx::NamedGroup;
use tls_proto::suites::CipherSuite;

/// `ERR_LIB_SSL`.
pub(crate) const LIB_SSL: c_int = 20;

/// `TLS1_2_VERSION`.
pub(crate) const TLS1_2_VERSION: core::ffi::c_long = 0x0303;
/// `TLS1_3_VERSION`.
pub(crate) const TLS1_3_VERSION: core::ffi::c_long = 0x0304;

/// `SSL_R_*` error reasons used.
pub(crate) mod reason {
    use core::ffi::c_int;
    /// `SSL_R_BAD_EXTENSION`.
    pub(crate) const BAD_EXTENSION: c_int = 110;
    /// `SSL_R_NO_SUITABLE_SIGNATURE_ALGORITHM`.
    pub(crate) const NO_SUITABLE_SIGNATURE_ALGORITHM: c_int = 118;
    /// `SSL_R_BAD_DATA`.
    pub(crate) const BAD_DATA: c_int = 390;
    /// `SSL_R_BAD_PSK`.
    pub(crate) const BAD_PSK: c_int = 219;
    /// `SSL_R_DATA_LENGTH_TOO_LONG`.
    pub(crate) const DATA_LENGTH_TOO_LONG: c_int = 146;
    /// `SSL_R_BAD_SIGNATURE`.
    pub(crate) const BAD_SIGNATURE: c_int = 123;
    /// `SSL_R_BAD_WRITE_RETRY`.
    pub(crate) const BAD_WRITE_RETRY: c_int = 127;
    /// `SSL_R_CERTIFICATE_VERIFY_FAILED`.
    pub(crate) const CERTIFICATE_VERIFY_FAILED: c_int = 134;
    /// `SSL_R_CONNECTION_TYPE_NOT_SET`.
    pub(crate) const CONNECTION_TYPE_NOT_SET: c_int = 144;
    /// `SSL_R_INVALID_KEY_UPDATE_TYPE`.
    pub(crate) const INVALID_KEY_UPDATE_TYPE: c_int = 120;
    /// `SSL_R_LENGTH_MISMATCH`.
    pub(crate) const LENGTH_MISMATCH: c_int = 159;
    /// `SSL_R_NO_CERTIFICATE_ASSIGNED`.
    pub(crate) const NO_CERTIFICATE_ASSIGNED: c_int = 177;
    /// `SSL_R_NO_CIPHERS_AVAILABLE`.
    pub(crate) const NO_CIPHERS_AVAILABLE: c_int = 181;
    /// `SSL_R_NO_CIPHER_MATCH`.
    pub(crate) const NO_CIPHER_MATCH: c_int = 185;
    /// `SSL_R_BAD_SSL_FILETYPE`.
    pub(crate) const BAD_SSL_FILETYPE: c_int = 124;
    /// `SSL_R_NO_PRIVATE_KEY_ASSIGNED`.
    pub(crate) const NO_PRIVATE_KEY_ASSIGNED: c_int = 190;
    /// `SSL_R_NO_PROTOCOLS_AVAILABLE`.
    pub(crate) const NO_PROTOCOLS_AVAILABLE: c_int = 191;
    /// `SSL_R_NO_SHARED_CIPHER`.
    pub(crate) const NO_SHARED_CIPHER: c_int = 193;
    /// `SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE`.
    pub(crate) const PEER_DID_NOT_RETURN_A_CERTIFICATE: c_int = 199;
    /// `SSL_R_PROTOCOL_IS_SHUTDOWN`.
    pub(crate) const PROTOCOL_IS_SHUTDOWN: c_int = 207;
    /// `SSL_R_RECORD_LENGTH_MISMATCH`.
    pub(crate) const RECORD_LENGTH_MISMATCH: c_int = 213;
    /// `SSL_R_NO_APPLICATION_PROTOCOL`.
    pub(crate) const NO_APPLICATION_PROTOCOL: c_int = 235;
    /// `SSL_R_UNEXPECTED_MESSAGE`.
    pub(crate) const UNEXPECTED_MESSAGE: c_int = 244;
    /// `SSL_R_CALLBACK_FAILED`.
    pub(crate) const CALLBACK_FAILED: c_int = 234;
    /// `SSL_R_ECH_REQUIRED`.
    pub(crate) const ECH_REQUIRED: c_int = 424;
    /// `SSL_R_INVALID_STATUS_RESPONSE`.
    pub(crate) const INVALID_STATUS_RESPONSE: c_int = 328;
    /// `SSL_R_TOO_MUCH_EARLY_DATA`.
    pub(crate) const TOO_MUCH_EARLY_DATA: c_int = 164;
    /// `SSL_R_UNSUPPORTED_PROTOCOL`.
    pub(crate) const UNSUPPORTED_PROTOCOL: c_int = 258;
    /// `SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC`.
    pub(crate) const BAD_RECORD_MAC: c_int = 281;
    /// `SSL_R_UNEXPECTED_EOF_WHILE_READING`.
    pub(crate) const UNEXPECTED_EOF_WHILE_READING: c_int = 294;
    /// `SSL_R_INAPPROPRIATE_FALLBACK`.
    pub(crate) const INAPPROPRIATE_FALLBACK: c_int = 373;
    /// `SSL_R_SHUTDOWN_WHILE_IN_INIT`.
    pub(crate) const SHUTDOWN_WHILE_IN_INIT: c_int = 407;
    /// `SSL_AD_REASON_OFFSET`: reason of a received alert = 1000 + code.
    pub(crate) const ALERT_OFFSET: c_int = 1000;
    /// `SSL_R_PRIVATE_KEY_MISMATCH`.
    pub(crate) const PRIVATE_KEY_MISMATCH: c_int = 288;
    /// `SSL_R_NOT_REPLACING_CERTIFICATE`.
    pub(crate) const NOT_REPLACING_CERTIFICATE: c_int = 289;
    /// `SSL_R_TLS_EXT_INVALID_MAX_FRAGMENT_LENGTH`.
    pub(crate) const TLS_EXT_INVALID_MAX_FRAGMENT_LENGTH: c_int = 232;
}

/// Raises an SSL library error.
#[track_caller]
pub(crate) fn raise_ssl(reason: c_int, func: &CStr, data: Option<&str>) {
    let loc = core::panic::Location::caller();
    raise_at(LIB_SSL, reason, func, loc.file(), loc.line(), data);
}

/// Records a `tls-proto` error as OpenSSL would: a received alert gives
/// `SSL_AD_REASON_OFFSET + code` ("tlsv1 alert ..."), a local error the
/// closest reason, always followed by `tls-proto`'s exact text.
#[track_caller]
pub(crate) fn raise_tls(e: &Error, func: &CStr) {
    let text = e.to_string();
    let r = match e {
        Error::AlertReceived(d) => {
            raise_ssl(reason::ALERT_OFFSET + c_int::from(d.to_u8()), func, None);
            return;
        }
        Error::Prohibited { .. } => reason::UNSUPPORTED_PROTOCOL,
        _ => match e.alert() {
            Some(AlertDescription::BadRecordMac) => reason::BAD_RECORD_MAC,
            Some(AlertDescription::UnexpectedMessage) => reason::UNEXPECTED_MESSAGE,
            Some(AlertDescription::RecordOverflow) => reason::RECORD_LENGTH_MISMATCH,
            Some(AlertDescription::DecodeError) => reason::LENGTH_MISMATCH,
            Some(AlertDescription::DecryptError) => reason::BAD_SIGNATURE,
            Some(AlertDescription::ProtocolVersion) => reason::UNSUPPORTED_PROTOCOL,
            Some(AlertDescription::InappropriateFallback) => reason::INAPPROPRIATE_FALLBACK,
            Some(AlertDescription::NoApplicationProtocol) => reason::NO_APPLICATION_PROTOCOL,
            Some(AlertDescription::CertificateRequired) => {
                reason::PEER_DID_NOT_RETURN_A_CERTIFICATE
            }
            // TLS 1.2 server, no client certificate: handshake_failure
            // alert (RFC 5246 §7.4.6), OpenSSL's "peer did not return a
            // certificate" reason (tls-proto text of `tls12::server`).
            Some(AlertDescription::HandshakeFailure)
                if text.contains("client certificate required") =>
            {
                reason::PEER_DID_NOT_RETURN_A_CERTIFICATE
            }
            // Server holding a raw key alone while X.509 was negotiated
            // (RFC 7250; OpenSSL's `tls_choose_sigalg`).
            Some(AlertDescription::HandshakeFailure)
                if text.contains("no certificate for this client") =>
            {
                reason::NO_SUITABLE_SIGNATURE_ALGORITHM
            }
            Some(AlertDescription::HandshakeFailure) => reason::NO_SHARED_CIPHER,
            Some(AlertDescription::EchRequired) => reason::ECH_REQUIRED,
            // Stapled OCSP missing for a must-staple certificate (RFC 7633)
            // or refused by `tls-proto`'s verifier.
            Some(AlertDescription::BadCertificateStatusResponse) => reason::INVALID_STATUS_RESPONSE,
            // Server name callback rejection (default alert).
            Some(AlertDescription::UnrecognizedName) => reason::CALLBACK_FAILED,
            Some(AlertDescription::IllegalParameter) if text.contains("max_fragment_length") => {
                reason::TLS_EXT_INVALID_MAX_FRAGMENT_LENGTH
            }
            Some(
                AlertDescription::IllegalParameter
                | AlertDescription::MissingExtension
                | AlertDescription::UnsupportedExtension
                // No common certificate type (RFC 7250 §4.2).
                | AlertDescription::UnsupportedCertificate,
            ) => reason::BAD_EXTENSION,
            _ => crate::err::reason::INTERNAL_ERROR,
        },
    };
    raise_ssl(r, func, Some(&text));
}

/// Policy error: version refused (explicit text).
#[track_caller]
pub(crate) fn prohibited_version(func: &CStr, v: core::ffi::c_long) {
    let name = match v {
        0x0300 => "SSLv3",
        0x0301 => "TLSv1",
        0x0302 => "TLSv1.1",
        0xfeff => "DTLSv1",
        _ => "this protocol version",
    };
    raise_ssl(
        reason::UNSUPPORTED_PROTOCOL,
        func,
        Some(&format!(
            "{name} is prohibited by the OpenTLS security policy: obsolete protocol version; \
             use TLS 1.3 (or TLS 1.2 on explicit request)"
        )),
    );
}

// ---------------------------------------------------------------------------
// SSL_METHOD
// ---------------------------------------------------------------------------

/// Role imposed by the method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// `TLS_method`: set by `SSL_connect` / `SSL_accept` or
    /// `SSL_set_connect_state` / `SSL_set_accept_state`.
    Any,
    /// `TLS_client_method`.
    Client,
    /// `TLS_server_method`.
    Server,
}

/// `SSL_METHOD` (static object).
pub struct SslMethod {
    /// Role.
    pub(crate) role: Role,
    /// DTLS (`DTLS_method`…).
    pub(crate) dtls: bool,
}

/// `TLS_method`.
static METHOD_ANY: SslMethod = SslMethod {
    role: Role::Any,
    dtls: false,
};
/// `TLS_client_method`.
static METHOD_CLIENT: SslMethod = SslMethod {
    role: Role::Client,
    dtls: false,
};
/// `TLS_server_method`.
static METHOD_SERVER: SslMethod = SslMethod {
    role: Role::Server,
    dtls: false,
};
/// `DTLS_method`.
static DTLS_ANY: SslMethod = SslMethod {
    role: Role::Any,
    dtls: true,
};
/// `DTLS_client_method`.
static DTLS_CLIENT: SslMethod = SslMethod {
    role: Role::Client,
    dtls: true,
};
/// `DTLS_server_method`.
static DTLS_SERVER: SslMethod = SslMethod {
    role: Role::Server,
    dtls: true,
};

/// `DTLS_method`.
#[unsafe(export_name = "opentls_libssl_DTLS_method")]
pub extern "C" fn DTLS_method() -> *const SslMethod {
    crate::ffi::guard(core::ptr::null(), || &DTLS_ANY)
}

/// `DTLS_client_method`.
#[unsafe(export_name = "opentls_libssl_DTLS_client_method")]
pub extern "C" fn DTLS_client_method() -> *const SslMethod {
    crate::ffi::guard(core::ptr::null(), || &DTLS_CLIENT)
}

/// `DTLS_server_method`.
#[unsafe(export_name = "opentls_libssl_DTLS_server_method")]
pub extern "C" fn DTLS_server_method() -> *const SslMethod {
    crate::ffi::guard(core::ptr::null(), || &DTLS_SERVER)
}

/// `TLS_method`.
#[unsafe(export_name = "opentls_libssl_TLS_method")]
pub extern "C" fn TLS_method() -> *const SslMethod {
    crate::ffi::guard(core::ptr::null(), || &METHOD_ANY)
}

/// `TLS_client_method`.
#[unsafe(export_name = "opentls_libssl_TLS_client_method")]
pub extern "C" fn TLS_client_method() -> *const SslMethod {
    crate::ffi::guard(core::ptr::null(), || &METHOD_CLIENT)
}

/// `TLS_server_method`.
#[unsafe(export_name = "opentls_libssl_TLS_server_method")]
pub extern "C" fn TLS_server_method() -> *const SslMethod {
    crate::ffi::guard(core::ptr::null(), || &METHOD_SERVER)
}

/// `OPENSSL_init_ssl`: loads the `SSL routines` error reasons (the only
/// initialization needed).
#[unsafe(export_name = "opentls_libssl_OPENSSL_init_ssl")]
pub extern "C" fn OPENSSL_init_ssl(_opts: u64, _settings: *const core::ffi::c_void) -> c_int {
    crate::ffi::guard(0, || {
        crate::err::load_ssl_strings();
        1
    })
}

// ---------------------------------------------------------------------------
// SSL_CIPHER
// ---------------------------------------------------------------------------

/// `SSL_CIPHER` (static object, one active-core suite).
pub struct SslCipher {
    /// Suite.
    pub(crate) suite: CipherSuite,
    /// OpenSSL name.
    name: &'static CStr,
    /// IANA name.
    standard: &'static CStr,
}

/// Active-core suites (TLS 1.3: OpenSSL name = IANA name).
static CIPHERS: [SslCipher; 9] = [
    SslCipher {
        suite: CipherSuite::Tls13Aes256GcmSha384,
        name: c"TLS_AES_256_GCM_SHA384",
        standard: c"TLS_AES_256_GCM_SHA384",
    },
    SslCipher {
        suite: CipherSuite::Tls13ChaCha20Poly1305Sha256,
        name: c"TLS_CHACHA20_POLY1305_SHA256",
        standard: c"TLS_CHACHA20_POLY1305_SHA256",
    },
    SslCipher {
        suite: CipherSuite::Tls13Aes128GcmSha256,
        name: c"TLS_AES_128_GCM_SHA256",
        standard: c"TLS_AES_128_GCM_SHA256",
    },
    SslCipher {
        suite: CipherSuite::EcdheEcdsaAes256GcmSha384,
        name: c"ECDHE-ECDSA-AES256-GCM-SHA384",
        standard: c"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    },
    SslCipher {
        suite: CipherSuite::EcdheRsaAes256GcmSha384,
        name: c"ECDHE-RSA-AES256-GCM-SHA384",
        standard: c"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    },
    SslCipher {
        suite: CipherSuite::EcdheEcdsaChaCha20Poly1305Sha256,
        name: c"ECDHE-ECDSA-CHACHA20-POLY1305",
        standard: c"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    },
    SslCipher {
        suite: CipherSuite::EcdheRsaChaCha20Poly1305Sha256,
        name: c"ECDHE-RSA-CHACHA20-POLY1305",
        standard: c"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    },
    SslCipher {
        suite: CipherSuite::EcdheEcdsaAes128GcmSha256,
        name: c"ECDHE-ECDSA-AES128-GCM-SHA256",
        standard: c"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    },
    SslCipher {
        suite: CipherSuite::EcdheRsaAes128GcmSha256,
        name: c"ECDHE-RSA-AES128-GCM-SHA256",
        standard: c"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    },
];

impl SslCipher {
    /// OpenSSL name of a suite.
    pub(crate) fn name_of(s: CipherSuite) -> &'static str {
        CIPHERS
            .iter()
            .find(|c| c.suite == s)
            .and_then(|c| c.name.to_str().ok())
            .unwrap_or_default()
    }
}

/// OpenSSL 4.0 default order (`DEFAULT`), within the active core.
pub(crate) fn default_suites() -> Vec<CipherSuite> {
    CIPHERS.iter().map(|c| c.suite).collect()
}

/// `SSL_CIPHER` of a suite.
pub(crate) fn cipher_of(s: CipherSuite) -> *const SslCipher {
    CIPHERS
        .iter()
        .find(|c| c.suite == s)
        .map_or(core::ptr::null(), core::ptr::from_ref)
}

/// Suite from an OpenSSL or IANA name.
pub(crate) fn suite_by_name(name: &str) -> Option<CipherSuite> {
    CIPHERS
        .iter()
        .find(|c| {
            c.name.to_bytes().eq_ignore_ascii_case(name.as_bytes())
                || c.standard.to_bytes().eq_ignore_ascii_case(name.as_bytes())
        })
        .map(|c| c.suite)
}

/// `SSL_CIPHER *` → `&SslCipher`.
///
/// # Safety
///
/// `c`: null or returned by this module.
unsafe fn cipher<'a>(c: *const SslCipher) -> Option<&'a SslCipher> {
    // SAFETY: static objects of this module (contract).
    unsafe { c.as_ref() }
}

/// `SSL_CIPHER_get_name` (`"(NONE)"` for a null pointer).
///
/// # Safety
///
/// `c`: null or returned by this module.
#[unsafe(export_name = "opentls_libssl_SSL_CIPHER_get_name")]
pub unsafe extern "C" fn SSL_CIPHER_get_name(c: *const SslCipher) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { cipher(c) }.map_or(c"(NONE)".as_ptr(), |c| c.name.as_ptr())
    })
}

/// `SSL_CIPHER_standard_name`.
///
/// # Safety
///
/// `c`: null or returned by this module.
#[unsafe(export_name = "opentls_libssl_SSL_CIPHER_standard_name")]
pub unsafe extern "C" fn SSL_CIPHER_standard_name(c: *const SslCipher) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { cipher(c) }.map_or(c"(NONE)".as_ptr(), |c| c.standard.as_ptr())
    })
}

/// `SSL_CIPHER_get_version`.
///
/// # Safety
///
/// `c`: null or returned by this module.
#[unsafe(export_name = "opentls_libssl_SSL_CIPHER_get_version")]
pub unsafe extern "C" fn SSL_CIPHER_get_version(c: *const SslCipher) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { cipher(c) }.map(|c| c.suite.version()) {
            Some(tls_proto::suites::ProtocolVersion::Tls13) => c"TLSv1.3".as_ptr(),
            Some(tls_proto::suites::ProtocolVersion::Tls12) => c"TLSv1.2".as_ptr(),
            None => c"(NONE)".as_ptr(),
        }
    })
}

/// `SSL_CIPHER_get_bits`: key bits (and, in `alg_bits`, the algorithm's).
///
/// # Safety
///
/// `c`: null or returned by this module; `alg_bits`: null or writable.
#[unsafe(export_name = "opentls_libssl_SSL_CIPHER_get_bits")]
pub unsafe extern "C" fn SSL_CIPHER_get_bits(c: *const SslCipher, alg_bits: *mut c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let bits = unsafe { cipher(c) }.map_or(0, |c| {
            c_int::try_from(c.suite.aead().key_len() * 8).unwrap_or(0)
        });
        // SAFETY: (a) `alg_bits`: nullness tested by `ffi::set`, unaligned
        // write; (b) writable for one value (C contract); (c) exclusive during
        // the call.
        unsafe { crate::ffi::set(alg_bits, bits) };
        bits
    })
}

/// `SSL_CIPHER_get_id`: `0x03000000 | wire value`.
///
/// # Safety
///
/// `c`: null or returned by this module.
#[unsafe(export_name = "opentls_libssl_SSL_CIPHER_get_id")]
pub unsafe extern "C" fn SSL_CIPHER_get_id(c: *const SslCipher) -> u32 {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { cipher(c) }.map_or(0, |c| 0x0300_0000 | u32::from(c.suite.to_u16()))
    })
}

/// `SSL_CIPHER_get_protocol_id`: wire value.
///
/// # Safety
///
/// `c`: null or returned by this module.
#[unsafe(export_name = "opentls_libssl_SSL_CIPHER_get_protocol_id")]
pub unsafe extern "C" fn SSL_CIPHER_get_protocol_id(c: *const SslCipher) -> u16 {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { cipher(c) }.map_or(0, |c| c.suite.to_u16())
    })
}

/// Signature scheme list in OpenSSL's format (`SSL_CTX_set1_sigalgs_list`):
/// IANA names (`ecdsa_secp256r1_sha256`, `rsa_pss_rsae_sha256`, `ed25519`,
/// `mldsa65`...) or `ALGORITHM+DIGEST` forms (`ECDSA+SHA256`,
/// `RSA-PSS+SHA384`), separated by `:`. Schemes known to OpenSSL but outside
/// the active core (PKCS#1, SHA-1, P-521...) are ignored; an unknown name, or
/// a list empty after filtering, returns `None`.
pub(crate) fn parse_sigalgs(list: &str) -> Option<Vec<tls_proto::sigs::SignatureScheme>> {
    use tls_proto::sigs::SignatureScheme as S;
    let mut out: Vec<S> = Vec::new();
    for name in list.split(':').map(str::trim) {
        let codes: &[u16] = match name.to_ascii_lowercase().as_str() {
            "ecdsa_secp256r1_sha256" | "ecdsa+sha256" => &[0x0403],
            "ecdsa_secp384r1_sha384" | "ecdsa+sha384" => &[0x0503],
            "rsa_pss_rsae_sha256" => &[0x0804],
            "rsa_pss_rsae_sha384" => &[0x0805],
            "rsa_pss_rsae_sha512" => &[0x0806],
            "rsa_pss_pss_sha256" => &[0x0809],
            "rsa_pss_pss_sha384" => &[0x080a],
            "rsa_pss_pss_sha512" => &[0x080b],
            "rsa-pss+sha256" | "pss+sha256" => &[0x0804, 0x0809],
            "rsa-pss+sha384" | "pss+sha384" => &[0x0805, 0x080a],
            "rsa-pss+sha512" | "pss+sha512" => &[0x0806, 0x080b],
            "ed25519" => &[0x0807],
            "ed448" => &[0x0808],
            "mldsa44" => &[0x0904],
            "mldsa65" => &[0x0905],
            "mldsa87" => &[0x0906],
            // Known to OpenSSL, outside the active core: ignored.
            "ecdsa_secp521r1_sha512"
            | "ecdsa+sha512"
            | "ecdsa_sha1"
            | "ecdsa+sha1"
            | "rsa_pkcs1_sha1"
            | "rsa_pkcs1_sha256"
            | "rsa_pkcs1_sha384"
            | "rsa_pkcs1_sha512"
            | "rsa+sha1"
            | "rsa+sha256"
            | "rsa+sha384"
            | "rsa+sha512"
            | "rsa+sha224"
            | "ecdsa+sha224"
            | "dsa+sha1"
            | "dsa+sha256"
            | "ecdsa_brainpoolp256r1_sha256"
            | "ecdsa_brainpoolp384r1_sha384"
            | "ecdsa_brainpoolp512r1_sha512" => &[],
            _ => return None,
        };
        for &c in codes {
            if let Some(s) = S::from_u16(c)
                && !out.contains(&s)
            {
                out.push(s);
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// `SSL_CIPHER_find`: active-core suite whose wire value is `ptr[0..2]`
/// (`NULL` otherwise).
///
/// # Safety
///
/// `ptr`: null or readable for 2 bytes; `_ssl` not read.
#[unsafe(export_name = "opentls_libssl_SSL_CIPHER_find")]
pub unsafe extern "C" fn SSL_CIPHER_find(
    _ssl: *const conn::Ssl,
    ptr: *const c_uchar,
) -> *const SslCipher {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `ffi::bytes` refuses a null `ptr` with a non-zero length,
        // alignment 1; (b) `ptr` readable over `2` bytes (C contract); (c) read
        // only, not modified during the call.
        let Some(&[hi, lo]) = (unsafe { crate::ffi::bytes(ptr, 2) }) else {
            return core::ptr::null();
        };
        CipherSuite::from_u16(u16::from_be_bytes([hi, lo])).map_or(core::ptr::null(), cipher_of)
    })
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

/// OpenSSL name of a group (the one from `SSL_get0_group_name`).
pub(crate) const fn group_name(g: NamedGroup) -> &'static CStr {
    match g {
        NamedGroup::Secp256r1 => c"secp256r1",
        NamedGroup::Secp384r1 => c"secp384r1",
        NamedGroup::X25519 => c"x25519",
        NamedGroup::X448 => c"x448",
        NamedGroup::SecP256r1MlKem768 => c"SecP256r1MLKEM768",
        NamedGroup::X25519MlKem768 => c"X25519MLKEM768",
        NamedGroup::SecP384r1MlKem1024 => c"SecP384r1MLKEM1024",
        // IANA name (OpenSSL 4.0.4 has no X448 hybrid TLS group).
        NamedGroup::MlKem1024X448 => c"MLKEM1024X448",
        NamedGroup::MlKem512 => c"MLKEM512",
        NamedGroup::MlKem768 => c"MLKEM768",
        NamedGroup::MlKem1024 => c"MLKEM1024",
        // Experimental HQC groups (decisions.md §1.36, private-use code
        // points): names of draft-preussmattsson-tls-hqckem-03.
        NamedGroup::HqcKem128 => c"HQCKEM128",
        NamedGroup::HqcKem192 => c"HQCKEM192",
        NamedGroup::HqcKem256 => c"HQCKEM256",
        NamedGroup::HqcKem192X25519 => c"HQCKEM192X25519",
        NamedGroup::HqcKem256X448 => c"HQCKEM256X448",
        NamedGroup::HqcKem192MlKem768 => c"HQCKEM192MLKEM768",
        NamedGroup::HqcKem256MlKem1024 => c"HQCKEM256MLKEM1024",
        NamedGroup::HqcKem192MlKem768X25519 => c"HQCKEM192MLKEM768X25519",
        NamedGroup::HqcKem256MlKem1024X448 => c"HQCKEM256MLKEM1024X448",
    }
}

/// Group from an OpenSSL name (case-insensitive, NIST aliases included).
/// Pure ML-KEM, `MLKEM1024X448` and the experimental HQC groups are
/// accepted here but never part of [`default_groups`].
///
/// HQC (decisions.md §1.36): the names of draft-preussmattsson-tls-hqckem-03
/// (`HQCKEM128`… `HQCKEM256MLKEM1024X448`), as OpenSSL accepts the group
/// names a provider declares; their code points are OpenTLS's provisional
/// private-use values `0xFE30`–`0xFE38` (`tls_proto::kx::HQC_GROUPS`), so
/// they interoperate with OpenTLS only. TLS 1.3 / DTLS 1.3 only (ignored in
/// TLS 1.2, as the other post-quantum groups).
pub(crate) fn group_by_name(name: &str) -> Option<NamedGroup> {
    let n = name.to_ascii_lowercase();
    Some(match n.as_str() {
        "secp256r1" | "p-256" | "prime256v1" => NamedGroup::Secp256r1,
        "secp384r1" | "p-384" => NamedGroup::Secp384r1,
        "x25519" => NamedGroup::X25519,
        "x448" => NamedGroup::X448,
        "secp256r1mlkem768" => NamedGroup::SecP256r1MlKem768,
        "x25519mlkem768" => NamedGroup::X25519MlKem768,
        "secp384r1mlkem1024" => NamedGroup::SecP384r1MlKem1024,
        // IANA name, plus the name of the same KEM in OpenSSL / `crypto-core`.
        "mlkem1024x448" | "x448mlkem1024" => NamedGroup::MlKem1024X448,
        "mlkem512" => NamedGroup::MlKem512,
        "mlkem768" => NamedGroup::MlKem768,
        "mlkem1024" => NamedGroup::MlKem1024,
        "hqckem128" => NamedGroup::HqcKem128,
        "hqckem192" => NamedGroup::HqcKem192,
        "hqckem256" => NamedGroup::HqcKem256,
        "hqckem192x25519" => NamedGroup::HqcKem192X25519,
        "hqckem256x448" => NamedGroup::HqcKem256X448,
        "hqckem192mlkem768" => NamedGroup::HqcKem192MlKem768,
        "hqckem256mlkem1024" => NamedGroup::HqcKem256MlKem1024,
        "hqckem192mlkem768x25519" => NamedGroup::HqcKem192MlKem768X25519,
        "hqckem256mlkem1024x448" => NamedGroup::HqcKem256MlKem1024X448,
        _ => return None,
    })
}

/// OpenSSL 4.0 default groups within the active core, and their initial key
/// shares.
pub(crate) fn default_groups() -> (Vec<NamedGroup>, Vec<NamedGroup>) {
    (
        vec![
            NamedGroup::X25519MlKem768,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
            NamedGroup::X448,
            NamedGroup::Secp384r1,
        ],
        vec![NamedGroup::X25519MlKem768, NamedGroup::X25519],
    )
}

/// OpenSSL group list (`a:b/c`, optional `?name`, `*name` key share); `None`
/// for an unknown non-optional name or an empty list.
pub(crate) fn parse_groups(list: &str) -> Option<(Vec<NamedGroup>, Vec<NamedGroup>)> {
    let mut groups = Vec::new();
    let mut shares = Vec::new();
    for tok in list.split([':', '/']) {
        let mut t = tok.trim();
        let mut optional = false;
        let mut share = false;
        loop {
            if let Some(r) = t.strip_prefix('?') {
                optional = true;
                t = r;
            } else if let Some(r) = t.strip_prefix('*') {
                share = true;
                t = r;
            } else {
                break;
            }
        }
        if t.is_empty() {
            continue;
        }
        match group_by_name(t) {
            Some(g) if !groups.contains(&g) => {
                groups.push(g);
                if share && shares.len() < 2 {
                    shares.push(g);
                }
            }
            Some(_) => {}
            None if optional => {}
            None => return None,
        }
    }
    let first = *groups.first()?;
    if shares.is_empty() {
        shares.push(first);
    }
    Some((groups, shares))
}

// ---------------------------------------------------------------------------
// ALPN
// ---------------------------------------------------------------------------

/// ALPN list in wire format (`len ‖ name`...); `None` if malformed.
pub(crate) fn parse_alpn_wire(mut w: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while let Some((&n, rest)) = w.split_first() {
        let n = usize::from(n);
        if n == 0 || rest.len() < n {
            return None;
        }
        let (name, rest) = rest.split_at(n);
        out.push(name.to_vec());
        w = rest;
    }
    Some(out)
}

/// `SSL_select_next_proto` (RFC 7301, OpenSSL's algorithm): first protocol
/// of `server` present in `client`; failing that, the first of `client`
/// (`OPENSSL_NPN_NO_OVERLAP`).
///
/// # Safety
///
/// `out`, `outlen` writable; `server` / `client` readable over their
/// lengths; `*out` will point into `server` or `client`.
#[unsafe(export_name = "opentls_libssl_SSL_select_next_proto")]
pub unsafe extern "C" fn SSL_select_next_proto(
    out: *mut *mut c_uchar,
    outlen: *mut c_uchar,
    server: *const c_uchar,
    server_len: c_uint,
    client: *const c_uchar,
    client_len: c_uint,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `ffi::bytes` refuses a null `server` with a non-zero
        // length, alignment 1; (b) `server` readable over `server_len as usize`
        // bytes (C contract); (c) read only, not modified during the call.
        let Some(s) = (unsafe { crate::ffi::bytes(server, server_len as usize) }) else {
            return 0;
        };
        // SAFETY: (a) `ffi::bytes` refuses a null `client` with a non-zero
        // length, alignment 1; (b) `client` readable over `client_len as usize`
        // bytes (C contract); (c) read only, not modified during the call.
        let Some(c) = (unsafe { crate::ffi::bytes(client, client_len as usize) }) else {
            return 0;
        };
        if out.is_null() || outlen.is_null() {
            return 0;
        }
        let (Some(sl), Some(cl)) = (parse_alpn_wire(s), parse_alpn_wire(c)) else {
            return 0;
        };
        // Position of a name in the original buffer.
        let locate = |buf: &[u8], name: &[u8]| {
            let mut off = 0;
            while let Some(&n) = buf.get(off) {
                let n = usize::from(n);
                if buf.get(off + 1..off + 1 + n) == Some(name) {
                    return Some(off + 1);
                }
                off += 1 + n;
            }
            None
        };
        let (base, at, len, status) = match sl.iter().find(|p| cl.contains(p)) {
            Some(p) => (server, locate(s, p), p.len(), 1),
            None => match cl.first() {
                Some(p) => (client, locate(c, p), p.len(), 2),
                None => return 0,
            },
        };
        let (Some(at), Ok(len)) = (at, c_uchar::try_from(len)) else {
            return 0;
        };
        // SAFETY: `out`, `outlen` non-null, writable (contract); `base + at`
        // stays within the caller's buffer (position found above).
        unsafe { crate::ffi::set(out, base.wrapping_add(at).cast_mut()) };
        // SAFETY: (a) `outlen`: nullness tested by `ffi::set`, unaligned write;
        // (b) writable for one value (C contract); (c) exclusive during the
        // call.
        unsafe { crate::ffi::set(outlen, len) };
        status
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_lists() {
        let (g, s) = parse_groups("X25519MLKEM768:x25519/?brainpool:P-384").unwrap_or_default();
        assert_eq!(
            g,
            [
                NamedGroup::X25519MlKem768,
                NamedGroup::X25519,
                NamedGroup::Secp384r1
            ]
        );
        assert_eq!(s, [NamedGroup::X25519MlKem768]);
        assert!(parse_groups("ffdhe2048").is_none());
        assert!(parse_groups("?ffdhe2048").is_none());
        let (_, s) = parse_groups("*x25519:*secp256r1:x448").unwrap_or_default();
        assert_eq!(s, [NamedGroup::X25519, NamedGroup::Secp256r1]);
        let (g, s) = parse_groups("MLKEM768:mlkem512:MLKEM1024:MLKEM1024X448:X448MLKEM1024")
            .unwrap_or_default();
        assert_eq!(
            g,
            [
                NamedGroup::MlKem768,
                NamedGroup::MlKem512,
                NamedGroup::MlKem1024,
                NamedGroup::MlKem1024X448
            ]
        );
        assert_eq!(s, [NamedGroup::MlKem768]);
        assert_eq!(group_name(NamedGroup::MlKem1024X448), c"MLKEM1024X448");
        assert!(parse_groups("ML-KEM-768").is_none());
        let (d, _) = default_groups();
        assert!(d.iter().all(|g| !g.is_hqc()
            && !matches!(
                g,
                NamedGroup::MlKem512
                    | NamedGroup::MlKem768
                    | NamedGroup::MlKem1024
                    | NamedGroup::MlKem1024X448
            )));
        // Experimental HQC groups: every name of the draft, round trip.
        for (g, _) in tls_proto::kx::HQC_GROUPS {
            let name = group_name(g).to_str().unwrap_or_default();
            assert_eq!(group_by_name(name), Some(g));
            assert_eq!(group_by_name(&name.to_ascii_lowercase()), Some(g));
        }
        let (g, s) = parse_groups("*HQCKEM192MLKEM768X25519:x25519:?HQCKEM999").unwrap_or_default();
        assert_eq!(g, [NamedGroup::HqcKem192MlKem768X25519, NamedGroup::X25519]);
        assert_eq!(s, [NamedGroup::HqcKem192MlKem768X25519]);
        assert!(parse_groups("HQC-128").is_none());
    }

    #[test]
    fn alpn_wire() {
        assert_eq!(
            parse_alpn_wire(b"\x02h2\x08http/1.1"),
            Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        );
        assert_eq!(parse_alpn_wire(b"\x05h2"), None);
        assert_eq!(parse_alpn_wire(b"\x00"), None);
    }
}
