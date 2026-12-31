//! PEM readers of the v1 targets: `PEM_X509_INFO_read_bio` (`X509_INFO`
//! lists of libcurl and `mod_ssl`), `PEM_ASN1_read_bio`,
//! `PEM_bytes_read_bio_secmem` (lighttpd), `PEM_read_bio_Parameters` (EC
//! parameters of the base curves), `PEM_write_bio_X509_AUX` (Python), and
//! the refused `PEM_read_bio_DHparams` / `PEM_read_DHparams`
//! (decisions.md §1.28: finite-field DH is removed; exported so that nginx
//! and Python load, the call fails with an explicit error).
//!
//! PEM framing and decoding are those of `formats-store` (strict RFC 7468,
//! constant-time Base64); legacy PEM encryption (`Proc-Type: 4,ENCRYPTED`)
//! is refused everywhere (§0.2).

use core::ffi::{CStr, c_char, c_int, c_long, c_uchar, c_void};

use crypto_core::secret::SecretBytes;
use formats_store::params::DomainParams;
use formats_store::pem::{self as fpem, Label, PemBlock};

use crate::bio::{Bio, CFile, bio_mut};
use crate::crl::X509Crl;
use crate::err::{lib, raise, reason};
use crate::ffi;
use crate::pem::{Block, PemPasswordCb};
use crate::pkey::EvpPkey;
use crate::stack::Stack;
use crate::x509::X509;

/// `PEM_R_NO_START_LINE`.
const PEM_R_NO_START_LINE: c_int = 108;
/// `ERR_R_ASN1_LIB`.
const R_ASN1_LIB: c_int = 13 | (0x2 << 18);
/// `PEM_R_UNSUPPORTED_ENCRYPTION`… for unreadable data: `PEM_R_BAD_BASE64_DECODE`.
const PEM_R_BAD_BASE64_DECODE: c_int = 100;
/// `EVP_MAX_IV_LENGTH`.
const MAX_IV: usize = 16;

/// `EVP_CIPHER_INFO` (always empty: no legacy PEM encryption).
#[repr(C)]
pub struct CipherInfo {
    /// `const EVP_CIPHER *`.
    cipher: *const c_void,
    /// IV.
    iv: [c_uchar; MAX_IV],
}

impl CipherInfo {
    /// Empty.
    const fn empty() -> Self {
        Self {
            cipher: core::ptr::null(),
            iv: [0; MAX_IV],
        }
    }
}

/// `X509_PKEY` (public layout of `<openssl/x509.h>`): only `dec_pkey` is
/// set (`enc_algor` / `enc_pkey` stay null for an encrypted key: OpenTLS
/// does not parse the encrypted data here; its DER is in the entry's
/// `enc_data`).
#[repr(C)]
pub struct X509Pkey {
    /// `version`.
    version: c_int,
    /// `enc_algor`.
    enc_algor: *mut c_void,
    /// `enc_pkey`.
    enc_pkey: *mut c_void,
    /// Decoded key (one reference).
    dec_pkey: *mut EvpPkey,
    /// `key_length`.
    key_length: c_int,
    /// `key_data`.
    key_data: *mut c_char,
    /// `key_free`.
    key_free: c_int,
    /// `cipher`.
    cipher: CipherInfo,
}

impl X509Pkey {
    /// No key.
    const fn empty() -> Self {
        Self {
            version: 0,
            enc_algor: core::ptr::null_mut(),
            enc_pkey: core::ptr::null_mut(),
            dec_pkey: core::ptr::null_mut(),
            key_length: 0,
            key_data: core::ptr::null_mut(),
            key_free: 0,
            cipher: CipherInfo::empty(),
        }
    }
}

impl Drop for X509Pkey {
    fn drop(&mut self) {
        // SAFETY: key owned by the structure (null or one reference).
        unsafe { crate::pkey::EVP_PKEY_free(self.dec_pkey) };
    }
}

/// `X509_INFO` (public layout of `<openssl/x509.h>`, OpenSSL 4.0).
#[repr(C)]
pub struct X509Info {
    /// Certificate (one reference) or null.
    x509: *mut X509,
    /// CRL (one reference) or null.
    crl: *mut X509Crl,
    /// Private key or null.
    x_pkey: *mut X509Pkey,
    /// `enc_cipher` (unused).
    enc_cipher: CipherInfo,
    /// `enc_len`: length of `enc_data`.
    enc_len: c_int,
    /// `enc_data`: DER of an encrypted PKCS#8 key kept undecrypted (libc
    /// block, owned), or null.
    enc_data: *mut c_char,
}

impl X509Info {
    /// Empty entry.
    const fn empty() -> Self {
        Self {
            x509: core::ptr::null_mut(),
            crl: core::ptr::null_mut(),
            x_pkey: core::ptr::null_mut(),
            enc_cipher: CipherInfo::empty(),
            enc_len: 0,
            enc_data: core::ptr::null_mut(),
        }
    }

    /// Nothing set.
    fn is_empty(&self) -> bool {
        self.x509.is_null() && self.crl.is_null() && self.x_pkey.is_null()
    }
}

impl Drop for X509Info {
    fn drop(&mut self) {
        // SAFETY: objects owned by the entry (null or one reference each),
        // possibly replaced by the application with objects of the same
        // kind (OpenSSL contract).
        unsafe {
            crate::x509::X509_free(self.x509);
        }
        // SAFETY: as above.
        unsafe { crate::crl::X509_CRL_free(self.crl) };
        // SAFETY: allocated by `ffi::into_raw` in this module (or null).
        unsafe { ffi::free(self.x_pkey) };
        // SAFETY: libc block from `to_c` (or null), owned by the entry.
        unsafe { crate::mem::CRYPTO_free(self.enc_data.cast(), core::ptr::null(), 0) };
    }
}

/// `X509_INFO_free`.
///
/// # Safety
///
/// `a`: null or from `PEM_X509_INFO_read_bio`, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_INFO_free(a: *mut X509Info) {
    // SAFETY: ownership handed over (contract).
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// Certificate from DER (`d2i_X509`; error recorded on failure).
fn cert(der: &[u8]) -> *mut X509 {
    let mut p = der.as_ptr();
    let Ok(len) = c_long::try_from(der.len()) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `p` reads `der`, alive for the call.
    unsafe { crate::x509::d2i_X509(core::ptr::null_mut(), &raw mut p, len) }
}

/// CRL from DER (`d2i_X509_CRL`).
fn crl(der: &[u8]) -> *mut X509Crl {
    let mut p = der.as_ptr();
    let Ok(len) = c_long::try_from(der.len()) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `p` reads `der`, alive for the call.
    unsafe { crate::crl::d2i_X509_CRL(core::ptr::null_mut(), &raw mut p, len) }
}

/// Is the block a private key?
const fn is_private(l: Label<'_>) -> bool {
    matches!(
        l,
        Label::PrivateKey
            | Label::EncryptedPrivateKey
            | Label::RsaPrivateKey
            | Label::EcPrivateKey
            | Label::DsaPrivateKey
    )
}

/// One step of `PEM_X509_INFO_read_bio`: adds the object of `block` to
/// the current entry (pushing it first if the slot is taken); `false` on
/// error (recorded).
///
/// # Safety
///
/// `cb` / `u`: password callback and data (see `pem::decode_private`).
unsafe fn info_step(
    block: &PemBlock<'_>,
    cur: &mut X509Info,
    out: &mut Vec<X509Info>,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> bool {
    let l = block.label();
    let s = l.as_str();
    if s == "CERTIFICATE" || s == "X509 CERTIFICATE" || s == "TRUSTED CERTIFICATE" {
        // A new entry only when this object's own slot is taken (OpenSSL).
        if !cur.x509.is_null() {
            out.push(core::mem::replace(cur, X509Info::empty()));
        }
        let Ok(der) = block.decode_public() else {
            raise!(
                lib::PEM,
                PEM_R_BAD_BASE64_DECODE,
                c"PEM_X509_INFO_read_bio_ex"
            );
            return false;
        };
        cur.x509 = cert(&der);
        return !cur.x509.is_null();
    }
    if s == "X509 CRL" {
        if !cur.crl.is_null() {
            out.push(core::mem::replace(cur, X509Info::empty()));
        }
        let Ok(der) = block.decode_public() else {
            raise!(
                lib::PEM,
                PEM_R_BAD_BASE64_DECODE,
                c"PEM_X509_INFO_read_bio_ex"
            );
            return false;
        };
        cur.crl = crl(&der);
        return !cur.crl.is_null();
    }
    if is_private(l) {
        if !cur.x_pkey.is_null() {
            out.push(core::mem::replace(cur, X509Info::empty()));
        }
        if l == Label::EncryptedPrivateKey {
            // As OpenSSL: kept encrypted (DER in `enc_data`), the password
            // callback is not called, so a CA bundle never prompts.
            // Private-key label: constant-time decoder (formats-store).
            let Ok(der) = block.decode_secret() else {
                raise!(
                    lib::PEM,
                    PEM_R_BAD_BASE64_DECODE,
                    c"PEM_X509_INFO_read_bio_ex"
                );
                return false;
            };
            let der = der.expose_secret();
            let Ok(len) = c_int::try_from(der.len()) else {
                return false;
            };
            let data = to_c(der, false);
            if data.is_null() {
                return false;
            }
            cur.enc_data = data.cast();
            cur.enc_len = len;
            cur.x_pkey = ffi::into_raw(X509Pkey::empty());
            return true;
        }
        // SAFETY: contract forwarded.
        let k = match unsafe {
            crate::pem::decode_private(block, cb, u, c"PEM_X509_INFO_read_bio_ex", 1)
        } {
            Block::Key(k) => k,
            Block::Stop => return false,
            Block::Skip => {
                raise!(lib::PEM, R_ASN1_LIB, c"PEM_X509_INFO_read_bio_ex");
                return false;
            }
        };
        let mut xp = X509Pkey::empty();
        xp.dec_pkey = k;
        cur.x_pkey = ffi::into_raw(xp);
    }
    true
}

/// `PEM_X509_INFO_read_bio`: certificates, CRLs and private keys of the
/// BIO, grouped as OpenSSL does (a new entry when the slot of the object
/// read is taken). Appended to `sk` if given; on error, nothing is added
/// and `NULL` is returned.
///
/// # Safety
///
/// `bp`: live BIO; `sk`: null or a `STACK_OF(X509_INFO)`; `cb` / `u`:
/// password callback and data.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_X509_INFO_read_bio(
    bp: *mut Bio,
    sk: *mut Stack,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> *mut Stack {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) null or live BIO, exclusive (contract).
        let Some(bio) = (unsafe { bio_mut(bp) }) else {
            raise!(
                lib::PEM,
                reason::PASSED_NULL_PARAMETER,
                c"PEM_X509_INFO_read_bio_ex"
            );
            return core::ptr::null_mut();
        };
        let got = bio.with_input(|input| {
            let mut out = Vec::new();
            let mut cur = X509Info::empty();
            let mut rest = input;
            while let Ok((block, after)) = fpem::parse(rest) {
                rest = after;
                // SAFETY: contract forwarded.
                if !unsafe { info_step(&block, &mut cur, &mut out, cb, u) } {
                    return (input.len(), None);
                }
            }
            if !cur.is_empty() {
                out.push(cur);
            }
            (input.len(), Some(out))
        });
        let Some(Some(items)) = got else {
            return core::ptr::null_mut();
        };
        let st = if sk.is_null() {
            crate::stack::new_stack()
        } else {
            sk
        };
        for it in items {
            let p = ffi::into_raw(it);
            // SAFETY: live stack (created above or given), `p` handed over.
            unsafe { crate::stack::OPENSSL_sk_push(st, p.cast()) };
        }
        st
    })
}

/// Does the PEM name `nm` answer the request `name` (`check_pem`)?
fn name_matches(nm: &str, name: &str) -> bool {
    if nm == name {
        return true;
    }
    match name {
        "ANY PRIVATE KEY" => matches!(
            nm,
            "PRIVATE KEY"
                | "ENCRYPTED PRIVATE KEY"
                | "RSA PRIVATE KEY"
                | "EC PRIVATE KEY"
                | "DSA PRIVATE KEY"
        ),
        "PARAMETERS" => nm.ends_with(" PARAMETERS"),
        "CERTIFICATE" => nm == "X509 CERTIFICATE",
        "TRUSTED CERTIFICATE" => nm == "CERTIFICATE" || nm == "X509 CERTIFICATE",
        "CERTIFICATE REQUEST" => nm == "NEW CERTIFICATE REQUEST",
        "DH PARAMETERS" => nm == "X9.42 DH PARAMETERS",
        _ => false,
    }
}

/// First block named `name` (`PEM_bytes_read_bio`): `(label, DER)`;
/// `None` with the error recorded.
///
/// # Safety
///
/// `bp`: null or a live BIO.
unsafe fn read_bytes(bp: *mut Bio, name: &str, func: &CStr) -> Option<(String, SecretBytes)> {
    // SAFETY: (a)–(c) null or live BIO, exclusive (contract).
    let Some(bio) = (unsafe { bio_mut(bp) }) else {
        raise!(lib::PEM, reason::PASSED_NULL_PARAMETER, func);
        return None;
    };
    bio.with_input(|input| {
        let mut rest = input;
        while let Ok((block, after)) = fpem::parse(rest) {
            let end = input.len() - after.len();
            rest = after;
            let nm = block.label().as_str();
            if !name_matches(nm, name) {
                continue;
            }
            if block.is_legacy_encrypted() {
                crate::pem::policy(
                    func,
                    "traditional PEM encryption (Proc-Type: 4,ENCRYPTED, EVP_BytesToKey)",
                    "MD5",
                );
                return (end, None);
            }
            return match block.decode_secret() {
                Ok(d) => (end, Some((nm.to_owned(), d))),
                Err(_) => {
                    raise!(lib::PEM, PEM_R_BAD_BASE64_DECODE, func);
                    (end, None)
                }
            };
        }
        if name == "PARAMETERS" {
            // `PEM_read_bio_Parameters` goes through the decoders.
            raise!(
                lib::DECODER,
                reason::UNSUPPORTED,
                c"OSSL_DECODER_from_bio",
                "No supported data to decode. Input type: PEM"
            );
        } else {
            raise!(
                lib::PEM,
                PEM_R_NO_START_LINE,
                c"get_name",
                &format!("Expecting: {name}")
            );
        }
        (input.len(), None)
    })
    .flatten()
}

/// Copy into a libc block (`OPENSSL_free` / `OPENSSL_secure_clear_free`).
fn to_c(data: &[u8], nul: bool) -> *mut u8 {
    let n = data.len() + usize::from(nul);
    // SAFETY: allocator without precondition.
    let p = unsafe { crate::mem::CRYPTO_zalloc(n.max(1), core::ptr::null(), 0) }.cast::<u8>();
    if !p.is_null() {
        // SAFETY: block of `n ≥ data.len()` bytes just allocated.
        unsafe { ffi::write(p, data) };
    }
    p
}

/// `PEM_bytes_read_bio_secmem`: DER of the first block named `name`,
/// allocated (free with `OPENSSL_secure_clear_free`); the PEM name in
/// `*pnm` if requested. 1 on success.
///
/// # Safety
///
/// `pdata`, `plen` writable; `pnm` null or writable; `name` C string;
/// `bp` live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_bytes_read_bio_secmem(
    pdata: *mut *mut c_uchar,
    plen: *mut c_long,
    pnm: *mut *mut c_char,
    name: *const c_char,
    bp: *mut Bio,
    _cb: PemPasswordCb,
    _u: *mut c_void,
) -> c_int {
    const FUNC: &CStr = c"PEM_bytes_read_bio_secmem";
    ffi::guard(0, || {
        // SAFETY: bounded C string or null (contract).
        let Some(name) = (unsafe { ffi::cstr_utf8(name) }) else {
            raise!(lib::PEM, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        };
        if pdata.is_null() || plen.is_null() {
            raise!(lib::PEM, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        }
        // SAFETY: contract forwarded.
        let Some((nm, der)) = (unsafe { read_bytes(bp, name, FUNC) }) else {
            return 0;
        };
        let Ok(len) = c_long::try_from(der.len()) else {
            return 0;
        };
        let data = to_c(der.expose_secret(), false);
        if data.is_null() {
            return 0;
        }
        if !pnm.is_null() {
            let n = to_c(nm.as_bytes(), true);
            // SAFETY: `pnm` writable (contract).
            unsafe { ffi::set(pnm, n.cast::<c_char>()) };
        }
        // SAFETY: outputs writable (contract).
        unsafe { ffi::set(pdata, data) };
        // SAFETY: as above.
        unsafe { ffi::set(plen, len) };
        1
    })
}

/// `d2i_of_void`.
pub type D2iFn =
    Option<unsafe extern "C" fn(*mut *mut c_void, *mut *const c_uchar, c_long) -> *mut c_void>;

/// `PEM_ASN1_read_bio`: first block named `name`, decoded by the caller's
/// `d2i`.
///
/// # Safety
///
/// `d2i`: a `d2i_*` function; `name`: C string; `bp`: live BIO; `x`:
/// as `d2i` expects.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_ASN1_read_bio(
    d2i: D2iFn,
    name: *const c_char,
    bp: *mut Bio,
    x: *mut *mut c_void,
    _cb: PemPasswordCb,
    _u: *mut c_void,
) -> *mut c_void {
    const FUNC: &CStr = c"PEM_ASN1_read_bio";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: bounded C string or null (contract).
        let (Some(name), Some(f)) = (unsafe { ffi::cstr_utf8(name) }, d2i) else {
            raise!(lib::PEM, reason::PASSED_NULL_PARAMETER, FUNC);
            return core::ptr::null_mut();
        };
        // SAFETY: contract forwarded.
        let Some((_, der)) = (unsafe { read_bytes(bp, name, FUNC) }) else {
            return core::ptr::null_mut();
        };
        let Ok(len) = c_long::try_from(der.len()) else {
            return core::ptr::null_mut();
        };
        let mut p = der.expose_secret().as_ptr();
        // SAFETY: caller's `d2i`, reading `len` bytes of `der`.
        let r = unsafe { f(x, &raw mut p, len) };
        if r.is_null() {
            raise!(lib::PEM, R_ASN1_LIB, FUNC);
        }
        r
    })
}

/// `PEM_read_bio_Parameters`: EC parameters (P-256, P-384) as a
/// parameter-only key; DH parameters refused (§1.28).
///
/// # Safety
///
/// `bp`: live BIO; `x`: null or writable (`*x` null or a key handed
/// over).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_Parameters(
    bp: *mut Bio,
    x: *mut *mut EvpPkey,
) -> *mut EvpPkey {
    const FUNC: &CStr = c"PEM_read_bio_Parameters_ex";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        let Some((nm, der)) = (unsafe { read_bytes(bp, "PARAMETERS", FUNC) }) else {
            return core::ptr::null_mut();
        };
        if nm.contains("DH") {
            crate::pem::policy(FUNC, "DH", "DH");
            return core::ptr::null_mut();
        }
        if nm != "EC PARAMETERS" {
            raise!(
                lib::PEM,
                PEM_R_NO_START_LINE,
                FUNC,
                &format!("unsupported parameters: {nm}")
            );
            return core::ptr::null_mut();
        }
        let curve = match DomainParams::ec_from_der(der.expose_secret()) {
            Ok(DomainParams::Ec(c)) => c,
            Err(e) => {
                if !crate::pem::policy_error(FUNC, "", &e) {
                    raise!(lib::EC, reason::EC_INVALID_CURVE, FUNC);
                }
                return core::ptr::null_mut();
            }
            #[allow(unreachable_patterns)]
            Ok(_) => return core::ptr::null_mut(),
        };
        let k = crate::pkey::ec_params(curve);
        if !x.is_null() {
            // SAFETY: `x` writable (contract).
            let old = unsafe { x.read() };
            // SAFETY: old key handed over (contract).
            unsafe { crate::pkey::EVP_PKEY_free(old) };
            // SAFETY: as above.
            unsafe { x.write(k) };
        }
        k
    })
}

/// Refused DH parameter reading (§1.28): a `DH PARAMETERS` block is
/// refused with the policy text; without one, OpenSSL's "no start line".
///
/// # Safety
///
/// `bp`: null or a live BIO.
unsafe fn dh_refused(bp: *mut Bio) -> *mut c_void {
    const FUNC: &CStr = c"PEM_read_bio_DHparams";
    // SAFETY: contract forwarded.
    if unsafe { read_bytes(bp, "DH PARAMETERS", FUNC) }.is_some() {
        crate::pem::policy(FUNC, "DH", "DH");
    }
    core::ptr::null_mut()
}

/// `PEM_read_bio_DHparams`: always `NULL` (finite-field DH removed).
///
/// # Safety
///
/// `bp`: null or a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_DHparams(
    bp: *mut Bio,
    _x: *mut *mut c_void,
    _cb: PemPasswordCb,
    _u: *mut c_void,
) -> *mut c_void {
    // SAFETY: contract forwarded.
    ffi::guard(core::ptr::null_mut(), || unsafe { dh_refused(bp) })
}

/// `PEM_read_DHparams`: always `NULL` (finite-field DH removed).
///
/// # Safety
///
/// `fp`: null or an open `FILE *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_DHparams(
    fp: *mut CFile,
    _x: *mut *mut c_void,
    _cb: PemPasswordCb,
    _u: *mut c_void,
) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: open stream (contract), not closed by the BIO.
        let b = unsafe { crate::bio::BIO_new_fp(fp, 0) };
        // SAFETY: BIO just created (or null).
        let r = unsafe { dh_refused(b) };
        // SAFETY: BIO created above.
        unsafe { crate::bio::BIO_free(b) };
        r
    })
}

/// `PEM_read_PrivateKey`: [`crate::pem::PEM_read_bio_PrivateKey`] on a
/// `FILE *` (left open).
///
/// # Safety
///
/// `fp`: null or an open `FILE *`; the rest as
/// [`crate::pem::PEM_read_bio_PrivateKey`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_PrivateKey(
    fp: *mut CFile,
    x: *mut *mut crate::pkey::EvpPkey,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> *mut crate::pkey::EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        if fp.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: open stream (contract), not closed by the BIO.
        let b = unsafe { crate::bio::BIO_new_fp(fp, 0) };
        // SAFETY: BIO just created (or null, refused); contract forwarded.
        let r = unsafe { crate::pem::PEM_read_bio_PrivateKey(b, x, cb, u) };
        // SAFETY: BIO created above.
        unsafe { crate::bio::BIO_free(b) };
        r
    })
}

/// `PEM_write_bio_X509_AUX`: `TRUSTED CERTIFICATE` block (the
/// certificate; OpenTLS keeps no trust settings to append).
///
/// # Safety
///
/// `bp`: live BIO; `x`: null or a valid certificate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_X509_AUX(bp: *mut Bio, x: *const X509) -> c_int {
    ffi::guard(0, || {
        // SAFETY: null or valid certificate (contract); length only.
        let n = unsafe { crate::x509::i2d_X509(x, core::ptr::null_mut()) };
        let Ok(len) = usize::try_from(n) else {
            return 0;
        };
        if len == 0 {
            return 0;
        }
        let mut der = vec![0u8; len];
        let mut p = der.as_mut_ptr();
        // SAFETY: `der` writable over `len` bytes, the size just reported.
        if unsafe { crate::x509::i2d_X509(x, &raw mut p) } != n {
            return 0;
        }
        let Ok(pem) = fpem::encode_public("TRUSTED CERTIFICATE", &der) else {
            return 0;
        };
        // SAFETY: (a)–(c) null or live BIO, exclusive (contract).
        unsafe { bio_mut(bp) }.map_or(0, |b| c_int::from(b.write_all(pem.as_bytes())))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_name_matching() {
        assert!(name_matches("EC PRIVATE KEY", "ANY PRIVATE KEY"));
        assert!(name_matches("EC PARAMETERS", "PARAMETERS"));
        assert!(name_matches("X509 CERTIFICATE", "CERTIFICATE"));
        assert!(!name_matches("CERTIFICATE", "X509 CRL"));
    }

    #[test]
    fn info_layout() {
        // `X509_INFO` of OpenSSL 4.0 on LP64: 3 pointers, EVP_CIPHER_INFO
        // (pointer + 16 bytes), int, pointer.
        assert_eq!(core::mem::size_of::<X509Info>(), 64);
        assert_eq!(core::mem::size_of::<X509Pkey>(), 80);
    }
}
