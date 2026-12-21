//! Information functions of the v1 target programs: `SSL_CIPHER` details,
//! alert texts, built-in signature schemes, group names, CA name lists.
//!
//! Values and texts are OpenSSL 4.0's for the active-core suites, groups
//! and schemes (`tests/diff/libssl_v1w1_info.c`).

use super::conn::Ssl;
use super::{SslCipher, cipher, group_name};
use crate::ffi;
use crate::stack::Stack;
use core::ffi::{CStr, c_char, c_int, c_long};
use tls_proto::kx::NamedGroup;
use tls_proto::suites::{AeadAlgorithm, ProtocolVersion, Tls12Auth};

/// `NID_aes_128_gcm`.
const NID_AES_128_GCM: c_int = 895;
/// `NID_aes_256_gcm`.
const NID_AES_256_GCM: c_int = 901;
/// `NID_chacha20_poly1305`.
const NID_CHACHA20_POLY1305: c_int = 1018;
/// `NID_kx_ecdhe`.
const NID_KX_ECDHE: c_int = 1038;
/// `NID_kx_any` (TLS 1.3).
const NID_KX_ANY: c_int = 1063;
/// `NID_auth_rsa`.
const NID_AUTH_RSA: c_int = 1046;
/// `NID_auth_ecdsa`.
const NID_AUTH_ECDSA: c_int = 1047;
/// `NID_auth_any` (TLS 1.3).
const NID_AUTH_ANY: c_int = 1064;
/// `TLSEXT_nid_unknown`: groups without a NID are `TLSEXT_nid_unknown | id`.
const TLSEXT_NID_UNKNOWN: c_int = 0x0100_0000;
/// Size OpenSSL allocates for `SSL_CIPHER_description(c, NULL, 0)`.
const DESCRIPTION_LEN: usize = 128;

/// Defines an exported `SSL_CIPHER` getter.
macro_rules! cipher_get {
    ($(#[$doc:meta])* $name:ident, |$c:ident| $body:expr) => {
        $(#[$doc])*
        ///
        /// # Safety
        ///
        /// `c`: null or an `SSL_CIPHER` of this library.
        #[unsafe(export_name = concat!("opentls_libssl_", stringify!($name)))]
        pub unsafe extern "C" fn $name(c: *const SslCipher) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a)–(c) null or a static `SSL_CIPHER` (contract).
                unsafe { cipher(c) }.map_or(0, |$c| $body)
            })
        }
    };
}

cipher_get!(
    /// `SSL_CIPHER_get_cipher_nid`.
    SSL_CIPHER_get_cipher_nid, |c| match c.suite.aead() {
        AeadAlgorithm::Aes128Gcm => NID_AES_128_GCM,
        AeadAlgorithm::Aes256Gcm => NID_AES_256_GCM,
        AeadAlgorithm::ChaCha20Poly1305 => NID_CHACHA20_POLY1305,
    }
);
cipher_get!(
    /// `SSL_CIPHER_get_digest_nid`: `NID_undef` for the AEAD suites (all of
    /// the active core), as OpenSSL.
    SSL_CIPHER_get_digest_nid, |_c| 0
);
cipher_get!(
    /// `SSL_CIPHER_get_kx_nid`.
    SSL_CIPHER_get_kx_nid, |c| if c.suite.version() == ProtocolVersion::Tls13 {
        NID_KX_ANY
    } else {
        NID_KX_ECDHE
    }
);
cipher_get!(
    /// `SSL_CIPHER_get_auth_nid`.
    SSL_CIPHER_get_auth_nid, |c| match c.suite.tls12_auth() {
        None => NID_AUTH_ANY,
        Some(Tls12Auth::Ecdsa) => NID_AUTH_ECDSA,
        Some(Tls12Auth::Rsa) => NID_AUTH_RSA,
    }
);
cipher_get!(
    /// `SSL_CIPHER_is_aead`: always 1 (AEAD suites only).
    SSL_CIPHER_is_aead, |_c| 1
);

/// OpenSSL description line of a suite.
fn description(c: &SslCipher) -> String {
    let tls13 = c.suite.version() == ProtocolVersion::Tls13;
    let (version, kx) = if tls13 {
        ("TLSv1.3", "any")
    } else {
        ("TLSv1.2", "ECDH")
    };
    let au = match c.suite.tls12_auth() {
        None => "any",
        Some(Tls12Auth::Ecdsa) => "ECDSA",
        Some(Tls12Auth::Rsa) => "RSA",
    };
    let enc = match c.suite.aead() {
        AeadAlgorithm::Aes128Gcm => "AESGCM(128)",
        AeadAlgorithm::Aes256Gcm => "AESGCM(256)",
        AeadAlgorithm::ChaCha20Poly1305 => "CHACHA20/POLY1305(256)",
    };
    let name = c.name.to_str().unwrap_or_default();
    format!("{name:<30} {version:<7} Kx={kx:<8} Au={au:<5} Enc={enc:<22} Mac=AEAD\n")
}

/// `SSL_CIPHER_description`: OpenSSL's line in `buf` (`len` bytes, at least
/// 128), or in a new `OPENSSL_malloc` buffer if `buf` is null; null if
/// `len` < 128.
///
/// # Safety
///
/// `c`: null or an `SSL_CIPHER` of this library; `buf`: null or `len`
/// writable bytes.
#[unsafe(export_name = "opentls_libssl_SSL_CIPHER_description")]
pub unsafe extern "C" fn SSL_CIPHER_description(
    c: *const SslCipher,
    buf: *mut c_char,
    len: c_int,
) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a static `SSL_CIPHER` (contract).
        let Some(c) = (unsafe { cipher(c) }) else {
            return core::ptr::null_mut();
        };
        let mut line = description(c).into_bytes();
        line.truncate(DESCRIPTION_LEN - 1);
        if buf.is_null() {
            return crate::asn1::malloc_copy(&line).cast();
        }
        if usize::try_from(len).unwrap_or(0) < DESCRIPTION_LEN {
            return core::ptr::null_mut();
        }
        line.push(0);
        // SAFETY: (a)–(c) `buf` writable for `len` ≥ 128 > `line.len()`
        // bytes (contract).
        if unsafe { ffi::write(buf.cast(), &line) } {
            buf
        } else {
            core::ptr::null_mut()
        }
    })
}

/// Long alert description texts (OpenSSL's `SSL_alert_desc_string_long`).
fn alert_text(v: c_int) -> &'static CStr {
    match v {
        0 => c"close notify",
        10 => c"unexpected message",
        20 => c"bad record mac",
        21 => c"decryption failed",
        22 => c"record overflow",
        30 => c"decompression failure",
        40 => c"handshake failure",
        41 => c"no certificate",
        42 => c"bad certificate",
        43 => c"unsupported certificate",
        44 => c"certificate revoked",
        45 => c"certificate expired",
        46 => c"certificate unknown",
        47 => c"illegal parameter",
        48 => c"unknown CA",
        49 => c"access denied",
        50 => c"decode error",
        51 => c"decrypt error",
        60 => c"export restriction",
        70 => c"protocol version",
        71 => c"insufficient security",
        80 => c"internal error",
        90 => c"user canceled",
        100 => c"no renegotiation",
        110 => c"unsupported extension",
        111 => c"certificate unobtainable",
        112 => c"unrecognized name",
        113 => c"bad certificate status response",
        114 => c"bad certificate hash value",
        115 => c"unknown PSK identity",
        120 => c"no application protocol",
        _ => c"unknown",
    }
}

/// `SSL_alert_desc_string_long`: text of the alert in the low byte of
/// `value` (as passed to the info callback).
#[unsafe(export_name = "opentls_libssl_SSL_alert_desc_string_long")]
pub extern "C" fn SSL_alert_desc_string_long(value: c_int) -> *const c_char {
    ffi::guard(c"unknown".as_ptr(), || alert_text(value & 0xff).as_ptr())
}

/// `SSL_alert_type_string_long`: level in the second byte of `value`.
#[unsafe(export_name = "opentls_libssl_SSL_alert_type_string_long")]
pub extern "C" fn SSL_alert_type_string_long(value: c_int) -> *const c_char {
    ffi::guard(c"unknown".as_ptr(), || {
        match value >> 8 {
            1 => c"warning",
            2 => c"fatal",
            _ => c"unknown",
        }
        .as_ptr()
    })
}

/// Built-in signature schemes (active core, OpenSSL names and order).
const BUILTIN_SIGALGS: &str = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ed25519:ed448:\
rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha256:\
rsa_pss_pss_sha384:rsa_pss_pss_sha512:mldsa44:mldsa65:mldsa87";

/// `SSL_get1_builtin_sigalgs`: `:`-separated list of the signature schemes
/// OpenTLS supports (active core; OpenSSL also lists SHA-1, PKCS#1 and
/// legacy curves), in an `OPENSSL_malloc` buffer.
#[unsafe(export_name = "opentls_libssl_SSL_get1_builtin_sigalgs")]
pub extern "C" fn SSL_get1_builtin_sigalgs(_libctx: *mut core::ffi::c_void) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        crate::asn1::malloc_copy(BUILTIN_SIGALGS.as_bytes()).cast()
    })
}

/// NID of a group (OpenSSL's `SSL_get_negotiated_group`).
pub(crate) const fn group_nid(g: NamedGroup) -> c_long {
    let nid = match g {
        NamedGroup::Secp256r1 => 415,
        NamedGroup::Secp384r1 => 715,
        NamedGroup::X25519 => 1034,
        NamedGroup::X448 => 1035,
        _ => TLSEXT_NID_UNKNOWN | g.to_u16() as c_int,
    };
    nid as c_long
}

/// `SSL_group_to_name`: name of the group of NID `nid` (or
/// `TLSEXT_nid_unknown | id`), null if unknown.
///
/// # Safety
///
/// `_s`: not read (OpenSSL requires a valid connection).
#[unsafe(export_name = "opentls_libssl_SSL_group_to_name")]
pub unsafe extern "C" fn SSL_group_to_name(_s: *mut Ssl, nid: c_int) -> *const c_char {
    ffi::guard(core::ptr::null(), || {
        let g = match nid {
            415 => Some(NamedGroup::Secp256r1),
            715 => Some(NamedGroup::Secp384r1),
            1034 => Some(NamedGroup::X25519),
            1035 => Some(NamedGroup::X448),
            n if n & TLSEXT_NID_UNKNOWN != 0 => u16::try_from(n & 0xffff)
                .ok()
                .and_then(NamedGroup::from_u16),
            _ => None,
        };
        g.map_or(core::ptr::null(), |g| group_name(g).as_ptr())
    })
}

/// `SSL_dup_CA_list`: copy of a `STACK_OF(X509_NAME)` (names copied).
///
/// # Safety
///
/// `sk`: null or a valid names stack.
#[unsafe(export_name = "opentls_libssl_SSL_dup_CA_list")]
pub unsafe extern "C" fn SSL_dup_CA_list(sk: *const Stack) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or a valid stack (contract), read only.
        let Some(list) = (unsafe { crate::stack::stack(sk) }) else {
            return core::ptr::null_mut();
        };
        let out = crate::stack::new_stack();
        for &n in list.items() {
            // SAFETY: (a)–(c) each element is a valid `X509_NAME`.
            let copy = unsafe { crate::x509::X509_NAME_dup(n.cast()) };
            if copy.is_null() {
                // SAFETY: (a)–(c) stack built here.
                unsafe { super::ctx::free_name_stack(out) };
                return core::ptr::null_mut();
            }
            // SAFETY: (a)–(c) fresh stack; copy handed over.
            unsafe { crate::stack::OPENSSL_sk_push(out, copy.cast()) };
        }
        out
    })
}

/// Adds the subjects of the PEM certificates of `file` absent from `st`;
/// `false` if the file cannot be opened.
///
/// # Safety
///
/// `st`: valid names stack; `file`: valid C string.
unsafe fn add_file(st: *mut Stack, file: *const c_char) -> bool {
    // SAFETY: (a)–(c) valid C string (contract).
    let bio = unsafe { super::ctx::open(file) };
    if bio.is_null() {
        return false;
    }
    // SAFETY: open BIO, freed by `read_all_certs`.
    for x in unsafe { super::ctx::read_all_certs(bio) } {
        // SAFETY: (a)–(c) certificate read above, valid until freed below.
        let name = unsafe { crate::x509::X509_get_subject_name(x) };
        // SAFETY: (a)–(c) valid stack (contract) of valid names, read only.
        let known = unsafe { crate::stack::stack(st) }.is_some_and(|l| {
            l.items().iter().any(|&n| {
                // SAFETY: (a)–(c) both valid names, read only.
                unsafe { crate::x509::X509_NAME_cmp(n.cast(), name) == 0 }
            })
        });
        if !known {
            // SAFETY: (a)–(c) valid stack and certificate.
            unsafe { super::v1::add_subject(st, x) };
        }
        // SAFETY: (a)–(c) reference returned by `read_all_certs`.
        unsafe { crate::x509::X509_free(x) };
    }
    // Like OpenSSL: the end of the PEM file is not an error.
    crate::err::ERR_clear_error();
    true
}

/// `SSL_add_file_cert_subjects_to_stack`: 1, 0 if the file cannot be read.
///
/// # Safety
///
/// `st`: null or a valid names stack; `file`: null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_add_file_cert_subjects_to_stack")]
pub unsafe extern "C" fn SSL_add_file_cert_subjects_to_stack(
    st: *mut Stack,
    file: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        if st.is_null() || file.is_null() {
            return 0;
        }
        // SAFETY: (a)–(c) contract forwarded.
        c_int::from(unsafe { add_file(st, file) })
    })
}

/// `SSL_add_dir_cert_subjects_to_stack`: each file of `dir` (in name
/// order); 1, 0 if the directory or one of its files cannot be read.
///
/// # Safety
///
/// `st`: null or a valid names stack; `dir`: null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_add_dir_cert_subjects_to_stack")]
pub unsafe extern "C" fn SSL_add_dir_cert_subjects_to_stack(
    st: *mut Stack,
    dir: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or a C string (contract), bounded read.
        let Some(d) = (unsafe { ffi::cstr_utf8(dir) }) else {
            return 0;
        };
        if st.is_null() {
            return 0;
        }
        let Ok(entries) = std::fs::read_dir(d) else {
            crate::err::raise_at(
                crate::err::lib::SYS,
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                c"SSL_add_dir_cert_subjects_to_stack",
                file!(),
                line!(),
                Some(d),
            );
            return 0;
        };
        let mut files: Vec<std::path::PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for f in files {
            let Some(c) = f.to_str().and_then(|s| std::ffi::CString::new(s).ok()) else {
                return 0;
            };
            // SAFETY: (a)–(c) valid stack (checked), local C string.
            if !unsafe { add_file(st, c.as_ptr()) } {
                return 0;
            }
        }
        1
    })
}
