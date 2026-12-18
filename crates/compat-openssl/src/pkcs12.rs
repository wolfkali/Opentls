//! PKCS#12 (`PKCS12`): DER reading and writing, `PKCS12_parse`,
//! `PKCS12_verify_mac`, `PKCS12_mac_present` and `PKCS12_create`, through
//! `formats_store::pkcs12` (decisions.md §1.10, §1.12, §1.14).
//!
//! Policy: only PBES2 (PBKDF2 + AES-CBC) bags and the PBMAC1 MAC are read
//! and written. A file made with OpenSSL's defaults (classic PKCS12KDF MAC)
//! or PKCS#12 PBEs (3DES, RC2, RC4) is refused with the policy text, then
//! `mac verify failure` / `parse error`; recreate it with
//! `openssl pkcs12 -export -pbmac1_pbkdf2`. `PKCS12_create` writes PBMAC1
//! (HMAC-SHA256) instead of the classic MAC, and its default iteration
//! counts (0) are OpenTLS's (600,000) instead of OpenSSL's 2048 and 1.
//! A file without a MAC is read, as OpenSSL does (no integrity: the
//! caller chose it). The DER is held in wiped memory: with unencrypted
//! bags it contains the private key.

use core::ffi::{CStr, c_char, c_int, c_long, c_uchar};

use crypto_core::secret::SecretBytes;
use formats_store::der::Reader;
use formats_store::pkcs5::{Cipher, Kdf, Pbes2Params, Prf};
use formats_store::pkcs12::{self, ExportParams, MacParams, ParseOptions};

use crate::bio::{Bio, bio_mut};
use crate::err::{self, lib, raise};
use crate::ffi;
use crate::pkey::{EvpPkey, pkey_ref};
use crate::stack::{self, Stack};
use crate::x509::{X509, x509};

/// `PKCS12_R_*` reasons.
mod r {
    use core::ffi::c_int;
    /// `PKCS12_R_INVALID_NULL_ARGUMENT`.
    pub(super) const INVALID_NULL_ARGUMENT: c_int = 104;
    /// `PKCS12_R_INVALID_NULL_PKCS12_POINTER`.
    pub(super) const INVALID_NULL_PKCS12_POINTER: c_int = 105;
    /// `PKCS12_R_MAC_ABSENT`.
    pub(super) const MAC_ABSENT: c_int = 108;
    /// `PKCS12_R_MAC_VERIFY_FAILURE`.
    pub(super) const MAC_VERIFY_FAILURE: c_int = 113;
    /// `PKCS12_R_PARSE_ERROR`.
    pub(super) const PARSE_ERROR: c_int = 114;
}

/// `X509_R_KEY_VALUES_MISMATCH`.
const X509_R_KEY_VALUES_MISMATCH: c_int = 116;
/// Longest password accepted with an explicit length (anti-DoS).
const MAX_PASSWORD: usize = 64 * 1024;

/// `PKCS12`.
pub struct Pkcs12 {
    /// DER (wiped on release).
    der: SecretBytes,
}

/// Borrows a PKCS#12.
///
/// # Safety
///
/// `p`: null or a live object of this library.
unsafe fn p12<'a>(p: *const Pkcs12) -> Option<&'a Pkcs12> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// New object from a DER whose outer structure reads, or ASN.1 error.
fn from_der(der: &[u8]) -> *mut Pkcs12 {
    if pkcs12::has_mac(der).is_err() {
        crate::x509::asn1_error(c"PKCS12");
        return core::ptr::null_mut();
    }
    ffi::into_raw(Pkcs12 {
        der: SecretBytes::from_slice(der),
    })
}

/// `free` callback of `d2i_output`.
///
/// # Safety
///
/// `p`: null or object handed over.
unsafe fn free_p12(p: *mut Pkcs12) {
    // SAFETY: (a)–(c) `p`: null or allocated by `ffi::into_raw` and handed
    // over (C contract); the DER is wiped by `SecretBytes`.
    unsafe { ffi::free(p) };
}

/// Policy text for a refused algorithm; `true` if `e` was one.
fn report_prohibited(func: &CStr, e: &formats_store::Error) -> bool {
    if let formats_store::Error::Crypto(c @ crypto_core::Error::Prohibited { algorithm, .. }) = e {
        err::prohibited(func, algorithm, c);
        true
    } else {
        false
    }
}

/// `d2i_PKCS12`.
///
/// # Safety
///
/// `a`: null or writable (`*a` null or object handed over); `pp`: buffer
/// readable over `length` bytes, advanced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_PKCS12(
    a: *mut *mut Pkcs12,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut Pkcs12 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `pp` readable over `length` bytes (C contract),
        // checked by `d2i_input`.
        let Some(data) = (unsafe { crate::x509::d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let Ok(t) = Reader::new(data).read_tlv() else {
            crate::x509::asn1_error(c"PKCS12");
            return core::ptr::null_mut();
        };
        let o = from_der(t.raw);
        if !o.is_null() {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `d2i_output`.
            unsafe { crate::x509::d2i_output(a, pp, o, t.raw.len(), free_p12) };
        }
        o
    })
}

/// `i2d_PKCS12`.
///
/// # Safety
///
/// `a`: null or valid object; `pp`: `i2d` conventions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_PKCS12(a: *const Pkcs12, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a)–(c) `a`: null or a live object (C contract).
        match unsafe { p12(a) } {
            // SAFETY: (a)–(c) `pp` follows the `i2d` conventions (C
            // contract), covered by `emit_der`.
            Some(o) => unsafe { crate::pem::emit_der(o.der.expose_secret(), pp) },
            None => -1,
        }
    })
}

/// `d2i_PKCS12_bio`.
///
/// # Safety
///
/// `bp`: live BIO; `a`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_PKCS12_bio(bp: *mut Bio, a: *mut *mut Pkcs12) -> *mut Pkcs12 {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `bp`: null or a live BIO, exclusive for the call
        // (C contract).
        let Some(bio) = (unsafe { bio_mut(bp) }) else {
            return core::ptr::null_mut();
        };
        let got = bio.with_input(|input| match Reader::new(input).read_tlv() {
            Ok(t) => (t.raw.len(), from_der(t.raw)),
            Err(_) => {
                raise!(lib::ASN1, 142, c"asn1_d2i_read_bio");
                (input.len(), core::ptr::null_mut())
            }
        });
        let Some(o) = got.filter(|p| !p.is_null()) else {
            return core::ptr::null_mut();
        };
        if !a.is_null() {
            // SAFETY: (a) non-null (tested), pointer slot; (b) readable and
            // writable for one value (C contract); (c) exclusive.
            let old = unsafe { a.read() };
            if old != o {
                // SAFETY: old object handed over (contract).
                unsafe { free_p12(old) };
            }
            // SAFETY: as for the read above.
            unsafe { a.write(o) };
        }
        o
    })
}

/// `i2d_PKCS12_bio`.
///
/// # Safety
///
/// `bp`: live BIO; `a`: valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_PKCS12_bio(bp: *mut Bio, a: *const Pkcs12) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `a`: null or a live object; `bp`: null or a live
        // BIO, exclusive for the call (C contract).
        let (Some(o), Some(b)) = (unsafe { p12(a) }, unsafe { bio_mut(bp) }) else {
            return 0;
        };
        c_int::from(b.write_all(o.der.expose_secret()))
    })
}

/// `PKCS12_free`.
///
/// # Safety
///
/// `a`: null or object handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PKCS12_free(a: *mut Pkcs12) {
    // SAFETY: (a)–(c) `a`: null or an object handed over (C contract).
    ffi::guard((), || unsafe { free_p12(a) });
}

/// `PKCS12_mac_present`.
///
/// # Safety
///
/// `a`: valid object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PKCS12_mac_present(a: *const Pkcs12) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `a`: null or a live object (C contract).
        unsafe { p12(a) }.map_or(0, |o| {
            c_int::from(pkcs12::has_mac(o.der.expose_secret()) == Ok(true))
        })
    })
}

/// Password of a C string (`NULL`: empty).
///
/// # Safety
///
/// `pass`: null or C string.
unsafe fn password<'a>(pass: *const c_char) -> &'a [u8] {
    // SAFETY: (a)–(c) `pass`: null or a NUL-terminated string (C contract),
    // read up to the `ffi` bound.
    unsafe { ffi::cstr(pass) }.unwrap_or_default()
}

/// `PKCS12_verify_mac`: 1 if the MAC matches `pass` (`passlen` -1: C
/// string).
///
/// # Safety
///
/// `a`: valid object; `pass`: null, C string or `passlen` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PKCS12_verify_mac(
    a: *mut Pkcs12,
    pass: *const c_char,
    passlen: c_int,
) -> c_int {
    const FUNC: &CStr = c"PKCS12_verify_mac";
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `a`: null or a live object (C contract).
        let Some(o) = (unsafe { p12(a) }) else {
            return 0;
        };
        let pw: &[u8] = match usize::try_from(passlen) {
            // SAFETY: (a)–(c) `pass`: null or a C string (C contract).
            Err(_) => unsafe { password(pass) },
            Ok(0) => &[],
            Ok(n) if n <= MAX_PASSWORD => {
                // SAFETY: (a) `pass` null (refused by `bytes`) or readable;
                // (b) over `n` bytes (C contract); (c) read only.
                match unsafe { ffi::bytes(pass.cast::<u8>(), n) } {
                    Some(b) => b,
                    None => return 0,
                }
            }
            Ok(_) => return 0,
        };
        match pkcs12::verify_mac_only(o.der.expose_secret(), pw, &ParseOptions::default()) {
            Ok(_) => 1,
            Err(formats_store::Error::MacMissing) => {
                raise!(lib::PKCS12, r::MAC_ABSENT, FUNC);
                0
            }
            Err(formats_store::Error::MacVerifyFailed) => 0,
            Err(e) => {
                report_prohibited(FUNC, &e);
                0
            }
        }
    })
}

/// Sets `*out` to `v` when `out` is non-null.
///
/// # Safety
///
/// `out`: null or writable.
unsafe fn put<T>(out: *mut *mut T, v: *mut T) {
    // SAFETY: (a) nullness tested by `ffi::set`, unaligned write; (b)
    // writable for one value (C contract); (c) exclusive during the call.
    unsafe { ffi::set(out, v) };
}

/// Objects built by `PKCS12_parse`, freed unless handed over.
struct ParseOutputs {
    /// Private key (null: none).
    key: *mut EvpPkey,
    /// Certificate matching the key (null: none).
    cert: *mut X509,
    /// Other certificates.
    others: Vec<*mut X509>,
}

impl Default for ParseOutputs {
    fn default() -> Self {
        Self {
            key: core::ptr::null_mut(),
            cert: core::ptr::null_mut(),
            others: Vec::new(),
        }
    }
}

impl ParseOutputs {
    /// Hands the objects over: key to `*pkey`, certificate to `*cert`,
    /// other certificates appended to `*ca` (created if needed); those
    /// without a destination are freed (on drop).
    ///
    /// # Safety
    ///
    /// `pkey`, `cert`, `ca`: null or writable; `*ca` null or a live stack.
    unsafe fn hand_over(
        &mut self,
        pkey: *mut *mut EvpPkey,
        cert: *mut *mut X509,
        ca: *mut *mut Stack,
    ) {
        if !pkey.is_null() {
            // SAFETY: (a) non-null (tested), aligned slot; (b) writable for
            // one value (C contract); (c) exclusive during the call.
            unsafe {
                put(
                    pkey,
                    core::mem::replace(&mut self.key, core::ptr::null_mut()),
                )
            };
        }
        if !cert.is_null() {
            // SAFETY: as above.
            unsafe {
                put(
                    cert,
                    core::mem::replace(&mut self.cert, core::ptr::null_mut()),
                )
            };
        }
        if ca.is_null() || self.others.is_empty() {
            return;
        }
        // SAFETY: (a) non-null (tested), aligned slot; (b) readable and
        // writable for one value, `*ca` null or a live stack (C contract);
        // (c) exclusive during the call.
        let mut st = unsafe { ca.read() };
        if st.is_null() {
            st = stack::new_stack();
            // SAFETY: as above.
            unsafe { ca.write(st) };
        }
        for p in self.others.drain(..) {
            // SAFETY: (a)–(c) live stack; the certificate's reference goes
            // to it.
            unsafe { stack::OPENSSL_sk_push(st, p.cast()) };
        }
    }
}

impl Drop for ParseOutputs {
    fn drop(&mut self) {
        // SAFETY: (a)–(c) key built by `PKCS12_parse` and not handed over
        // (null accepted), owned here, not used afterwards.
        unsafe { crate::pkey::EVP_PKEY_free(self.key) };
        // SAFETY: as above, for the certificate.
        unsafe { crate::x509::X509_free(self.cert) };
        for p in self.others.drain(..) {
            // SAFETY: as above, for the other certificates.
            unsafe { crate::x509::X509_free(p) };
        }
    }
}

/// `PKCS12_parse`: private key, certificate matching it, other
/// certificates (appended to `*ca`, created if needed). 1 or 0; on
/// failure `*pkey` and `*cert` are null and `*ca` is untouched.
///
/// # Safety
///
/// `a`: valid object; `pass`: null or C string; `pkey`, `cert`, `ca`: null
/// or writable (`*ca` null or valid stack).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PKCS12_parse(
    a: *mut Pkcs12,
    pass: *const c_char,
    pkey: *mut *mut EvpPkey,
    cert: *mut *mut X509,
    ca: *mut *mut Stack,
) -> c_int {
    const FUNC: &CStr = c"PKCS12_parse";
    ffi::guard(0, || {
        // SAFETY: (a)–(c) `a`: null or a live object (C contract).
        let Some(o) = (unsafe { p12(a) }) else {
            raise!(lib::PKCS12, r::INVALID_NULL_PKCS12_POINTER, FUNC);
            return 0;
        };
        // SAFETY: (a)–(c) outputs null or writable (C contract).
        unsafe { put(pkey, core::ptr::null_mut()) };
        // SAFETY: as above.
        unsafe { put(cert, core::ptr::null_mut()) };
        let der = o.der.expose_secret();
        // SAFETY: (a)–(c) `pass`: null or a C string (C contract).
        let pw = unsafe { password(pass) };
        let opts = ParseOptions {
            allow_no_mac: true,
            ..ParseOptions::default()
        };
        if pkcs12::has_mac(der) == Ok(true)
            && let Err(e) = pkcs12::verify_mac_only(der, pw, &opts)
        {
            report_prohibited(FUNC, &e);
            raise!(lib::PKCS12, r::MAC_VERIFY_FAILURE, FUNC);
            return 0;
        }
        let parsed = match pkcs12::parse(der, pw, &opts) {
            Ok(p) => p,
            Err(e) => {
                if !report_prohibited(FUNC, &e) {
                    raise!(lib::PKCS12, r::PARSE_ERROR, FUNC);
                }
                return 0;
            }
        };
        // Objects are only handed to the caller once everything is read: on
        // failure, `*pkey` and `*cert` stay null and `*ca` untouched, as
        // OpenSSL (which frees what it built), so that a caller following
        // its contract leaks nothing.
        let mut out = ParseOutputs::default();
        let mut key_spki = None;
        if !pkey.is_null()
            && let Some(k) = parsed.keys.into_iter().next()
        {
            key_spki = k.key.public_key().to_der().ok();
            let Some(p) = crate::pkey::from_store_private(k.key, FUNC) else {
                return 0;
            };
            out.key = p;
        }
        for c in &parsed.certs {
            let Ok(x) = pki_x509::X509::from_der(c.der.clone()) else {
                raise!(lib::PKCS12, r::PARSE_ERROR, FUNC);
                return 0;
            };
            let matches = !cert.is_null()
                && out.cert.is_null()
                && key_spki.is_some()
                && x.cert().ok().map(|c| c.spki.to_vec()) == key_spki;
            let p = crate::x509::from_pki(&x);
            if p.is_null() {
                raise!(lib::PKCS12, r::PARSE_ERROR, FUNC);
                return 0;
            }
            if matches {
                out.cert = p;
            } else {
                out.others.push(p);
            }
        }
        // SAFETY: (a)–(c) outputs null or writable, `*ca` null or a live
        // stack (C contract).
        unsafe { out.hand_over(pkey, cert, ca) };
        1
    })
}

/// PBES2 parameters of `nid` (0: AES-256-CBC, -1: no encryption);
/// `Err` (error recorded) for any other choice.
fn pbe_of(nid: c_int, iterations: u64, func: &CStr) -> Result<Option<Pbes2Params>, ()> {
    let cipher = match nid {
        -1 => return Ok(None),
        0 | 427 => Cipher::Aes256Cbc,
        419 => Cipher::Aes128Cbc,
        423 => Cipher::Aes192Cbc,
        _ => {
            // PKCS#12 PBEs (RC4: 144-145, 3DES: 146-147, RC2: 148-149) and
            // any other choice.
            let name = match nid {
                144 | 145 => "RC4",
                146 | 147 => "DES-EDE3-CBC",
                148 | 149 => "RC2",
                _ => "PKCS12 PBE",
            };
            if let Err(e @ crypto_core::Error::Prohibited { algorithm, .. }) =
                crypto_core::policy::check_name(name)
            {
                err::prohibited(func, algorithm, &e);
            } else {
                raise!(lib::EVP, err::reason::UNSUPPORTED, func);
            }
            return Err(());
        }
    };
    Ok(Some(Pbes2Params {
        kdf: Kdf::Pbkdf2 {
            prf: Prf::HmacSha256,
            iterations,
        },
        cipher,
        salt_len: 16,
    }))
}

/// Iteration count of a `PKCS12_create` setting (0: OpenTLS default).
fn iterations(v: c_int) -> u64 {
    match u64::try_from(v) {
        Ok(0) | Err(_) => formats_store::pkcs5::DEFAULT_PBKDF2_ITERATIONS,
        Ok(n) => n,
    }
}

/// `PKCS12_create`: PBES2 bags (`nid_key`, `nid_cert`: 0 AES-256-CBC,
/// `NID_aes_{128,192,256}_cbc`, -1 none), PBMAC1 MAC (`mac_iter` -1: none).
/// `keytype` (Microsoft key usage attribute) is ignored.
///
/// # Safety
///
/// `pass`, `name`: null or C strings; `pkey`, `cert`: null or valid;
/// `ca`: null or stack of certificates.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn PKCS12_create(
    pass: *const c_char,
    name: *const c_char,
    pkey: *mut EvpPkey,
    cert: *mut X509,
    ca: *mut Stack,
    nid_key: c_int,
    nid_cert: c_int,
    iter: c_int,
    mac_iter: c_int,
    _keytype: c_int,
) -> *mut Pkcs12 {
    const FUNC: &CStr = c"PKCS12_create";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) `pkey`: null or a live key (C contract).
        let key = match unsafe { pkey_ref(pkey) } {
            None => None,
            Some(k) => match k.store_private() {
                Some(p) => Some(p),
                None => return core::ptr::null_mut(),
            },
        };
        // SAFETY: (a)–(c) `cert`: null or a live certificate (C contract).
        let cert_der = unsafe { x509(cert) }.and_then(X509::encode);
        let mut chain = Vec::new();
        // SAFETY: (a)–(c) `ca`: null or a live stack of certificates.
        if let Some(s) = unsafe { stack::stack(ca) } {
            for &p in s.items() {
                // SAFETY: (a)–(c) items of a certificate stack (C contract).
                if let Some(d) = unsafe { x509(p.cast::<X509>()) }.and_then(X509::encode) {
                    chain.push(d);
                }
            }
        }
        if key.is_none() && cert_der.is_none() && chain.is_empty() {
            raise!(lib::PKCS12, r::INVALID_NULL_ARGUMENT, FUNC);
            return core::ptr::null_mut();
        }
        let iters = iterations(iter);
        let (Ok(key_pbe), Ok(cert_pbe)) =
            (pbe_of(nid_key, iters, FUNC), pbe_of(nid_cert, iters, FUNC))
        else {
            return core::ptr::null_mut();
        };
        let mac = (mac_iter != -1).then(|| MacParams::Pbmac1 {
            prf: Prf::HmacSha256,
            iterations: iterations(mac_iter),
            salt_len: 16,
        });
        // SAFETY: (a)–(c) `name`: null or a C string (C contract).
        let friendly = unsafe { ffi::cstr_utf8(name) };
        // SAFETY: (a)–(c) `pass`: null or a C string (C contract).
        let pw = unsafe { password(pass) };
        let refs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
        let params = ExportParams {
            key_pbe,
            cert_pbe,
            mac,
        };
        match pkcs12::export(
            key.as_ref(),
            cert_der.as_deref(),
            &refs,
            friendly,
            pw,
            &params,
        ) {
            Ok(der) => ffi::into_raw(Pkcs12 { der }),
            Err(formats_store::Error::InvalidKey) => {
                raise!(
                    lib::X509,
                    X509_R_KEY_VALUES_MISMATCH,
                    c"X509_check_private_key"
                );
                core::ptr::null_mut()
            }
            Err(e) => {
                if !report_prohibited(FUNC, &e) {
                    raise!(lib::PKCS12, r::PARSE_ERROR, FUNC);
                }
                core::ptr::null_mut()
            }
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crypto_core::ec::{EcCurve, EcPrivateKey};
    use formats_store::key::PrivateKey;

    /// Regression (fuzzing, `compat-pkcs12`): a file whose key reads but
    /// whose certificate bag holds no valid certificate made
    /// `PKCS12_parse` return 0 with `*pkey` set, leaking the key for a
    /// caller following OpenSSL's contract (nothing to free on failure).
    #[test]
    fn parse_failure_leaves_no_object() {
        let key = PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).unwrap());
        let params = ExportParams {
            key_pbe: None,
            cert_pbe: None,
            mac: Some(MacParams::Pbmac1 {
                prf: Prf::HmacSha256,
                iterations: 1,
                salt_len: 8,
            }),
        };
        let bad_cert: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];
        let der = pkcs12::export(Some(&key), None, &[bad_cert], None, b"pw", &params).unwrap();
        let der = der.expose_secret();
        // The container itself reads: the failure comes from the certificate.
        let opts = ParseOptions::default();
        assert_eq!(pkcs12::parse(der, b"pw", &opts).unwrap().certs.len(), 1);

        let mut p = der.as_ptr();
        let len = c_long::try_from(der.len()).unwrap();
        // SAFETY: `p` readable over `len` bytes.
        let o = unsafe { d2i_PKCS12(core::ptr::null_mut(), &raw mut p, len) };
        assert!(!o.is_null());
        let mut k = core::ptr::null_mut();
        let mut c = core::ptr::null_mut();
        let mut ca = core::ptr::null_mut();
        let pw = c"pw".as_ptr();
        // SAFETY: live object; outputs are writable locals.
        let ret = unsafe { PKCS12_parse(o, pw, &raw mut k, &raw mut c, &raw mut ca) };
        assert_eq!(ret, 0);
        assert!(k.is_null() && c.is_null() && ca.is_null());
        // SAFETY: object handed over, not used afterwards.
        unsafe { PKCS12_free(o) };
        crate::err::ERR_clear_error();
    }
}
