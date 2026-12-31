//! PEM of the low-level `RSA` and `EC_KEY` objects (OpenSSH, `ssh-keygen`):
//! `PEM_write(_bio)_RSAPrivateKey`, `PEM_write(_bio)_ECPrivateKey`,
//! `PEM_write_RSAPublicKey`, `PEM_write_RSA_PUBKEY`, `PEM_write_EC_PUBKEY`,
//! `PEM_read_RSAPublicKey`, `PEM_read_PUBKEY`.
//!
//! Each object goes through an `EVP_PKEY`, where `crypto-core` checks it:
//! RSA below 2048 bits and invalid points or scalars are refused, for
//! writing as for reading. Private keys are written in the traditional form
//! (`RSA PRIVATE KEY`, `EC PRIVATE KEY`) **in clear only**: a cipher asks
//! for the legacy PEM encryption (`Proc-Type: 4,ENCRYPTED`, MD5), refused
//! (CLAUDE.md §0.2); `PEM_write_bio_PrivateKey` writes PBES2 instead.

use core::ffi::{CStr, c_int, c_uchar, c_void};

use formats_store::key::PublicKey;
use formats_store::pem::{self as fpem, Label};
use formats_store::pkcs1;

use super::{
    PEM_read_bio_PUBKEY, PEM_write_bio_PUBKEY, PEM_write_bio_PrivateKey_traditional, PemPasswordCb,
};
use crate::bio::{Bio, CFile, bio_mut, with_fp};
use crate::cipher::EvpCipher;
use crate::ec_key::EcKey;
use crate::err::{lib, raise};
use crate::ffi;
use crate::pkey::lowlevel::{EVP_PKEY_set1_EC_KEY, EVP_PKEY_set1_RSA};
use crate::pkey::{EVP_PKEY_free, EVP_PKEY_new, EvpPkey, pkey_ref};
use crate::rsa_key::{RSA_free, Rsa};

/// Low-level object to write.
#[derive(Clone, Copy)]
enum Object {
    /// `RSA`.
    Rsa(*const Rsa),
    /// `EC_KEY`.
    Ec(*const EcKey),
}

/// Runs `f` on a temporary `EVP_PKEY` holding the object; 0 if the object is
/// refused (error recorded by `EVP_PKEY_assign`).
///
/// # Safety
///
/// `o`: null or a valid object.
unsafe fn with_pkey(o: Object, f: impl FnOnce(*const EvpPkey) -> c_int) -> c_int {
    let k = EVP_PKEY_new();
    // The object is only read (its reference counter is atomic).
    let set = match o {
        // SAFETY: fresh key; object null or valid (contract).
        Object::Rsa(r) => unsafe { EVP_PKEY_set1_RSA(k, r.cast_mut()) },
        // SAFETY: as above.
        Object::Ec(e) => unsafe { EVP_PKEY_set1_EC_KEY(k, e.cast_mut()) },
    };
    let r = if set == 1 { f(k) } else { 0 };
    // SAFETY: key created above, given to nobody.
    unsafe { EVP_PKEY_free(k) };
    r
}

/// Writes a private key in the traditional form, in clear.
///
/// # Safety
///
/// `bp`: null or a live BIO; `o`: null or a valid object; `enc`: null or a
/// valid cipher.
unsafe fn write_private(bp: *mut Bio, o: Object, enc: *const EvpCipher) -> c_int {
    let write = |k: *const EvpPkey| {
        // SAFETY: `bp` and `enc` as in the contract; `k` live.
        unsafe {
            PEM_write_bio_PrivateKey_traditional(
                bp,
                k,
                enc,
                core::ptr::null(),
                0,
                None,
                core::ptr::null_mut(),
            )
        }
    };
    // SAFETY: contract forwarded.
    unsafe { with_pkey(o, write) }
}

/// Declares the private key writers, to a BIO and to a `FILE *`.
macro_rules! private_writers {
    ($($bio:ident, $fp:ident, $ty:ty => $variant:path;)+) => {$(
        #[doc = concat!("`", stringify!($bio), "`: traditional form, in clear; a cipher (`enc`)")]
        /// is refused.
        ///
        /// # Safety
        ///
        /// `bp`: live BIO; `x`: null or a valid object; `enc`: null or a valid
        /// cipher; other arguments: unused.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $bio(
            bp: *mut Bio,
            x: *const $ty,
            enc: *const EvpCipher,
            _kstr: *const c_uchar,
            _klen: c_int,
            _cb: PemPasswordCb,
            _u: *mut c_void,
        ) -> c_int {
            // SAFETY: contract forwarded.
            ffi::guard(0, || unsafe { write_private(bp, $variant(x), enc) })
        }

        #[doc = concat!("`", stringify!($fp), "`: [`", stringify!($bio), "`] to a `FILE *`.")]
        ///
        /// # Safety
        ///
        /// `fp`: null or an open `FILE *`; the rest as the BIO function.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fp(
            fp: *mut CFile,
            x: *const $ty,
            enc: *const EvpCipher,
            _kstr: *const c_uchar,
            _klen: c_int,
            _cb: PemPasswordCb,
            _u: *mut c_void,
        ) -> c_int {
            ffi::guard(0, || {
                let write = |b| {
                    // SAFETY: `b`: live BIO given by `with_fp`; the rest as in
                    // the contract.
                    unsafe { write_private(b, $variant(x), enc) }
                };
                // SAFETY: `fp` null or open (contract).
                unsafe { with_fp(fp, write) }.unwrap_or(0)
            })
        }
    )+};
}

private_writers! {
    PEM_write_bio_RSAPrivateKey, PEM_write_RSAPrivateKey, Rsa => Object::Rsa;
    PEM_write_bio_ECPrivateKey, PEM_write_ECPrivateKey, EcKey => Object::Ec;
}

/// Declares the `SubjectPublicKeyInfo` writers (`PUBLIC KEY`).
macro_rules! spki_writers {
    ($($fp:ident, $ty:ty => $variant:path;)+) => {$(
        #[doc = concat!("`", stringify!($fp), "`: `PUBLIC KEY` block (SPKI).")]
        ///
        /// # Safety
        ///
        /// `fp`: null or an open `FILE *`; `x`: null or a valid object.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $fp(fp: *mut CFile, x: *const $ty) -> c_int {
            ffi::guard(0, || {
                let write = |b| {
                    let spki = |k: *const EvpPkey| {
                        // SAFETY: `b` and `k` live for the call.
                        unsafe { PEM_write_bio_PUBKEY(b, k) }
                    };
                    // SAFETY: `x` null or valid (contract).
                    unsafe { with_pkey($variant(x), spki) }
                };
                // SAFETY: `fp` null or open (contract).
                unsafe { with_fp(fp, write) }.unwrap_or(0)
            })
        }
    )+};
}

spki_writers! {
    PEM_write_RSA_PUBKEY, Rsa => Object::Rsa;
    PEM_write_EC_PUBKEY, EcKey => Object::Ec;
}

/// `PEM_write_RSAPublicKey`: PKCS#1 `RSA PUBLIC KEY` block.
///
/// # Safety
///
/// `fp`: null or an open `FILE *`; `x`: null or a valid `RSA`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_RSAPublicKey(fp: *mut CFile, x: *const Rsa) -> c_int {
    ffi::guard(0, || {
        let write = |b: *mut Bio| {
            let pkcs1 = |k: *const EvpPkey| {
                // SAFETY: `k` live for the call.
                let key = unsafe { pkey_ref(k) }.and_then(EvpPkey::store_public);
                let Some(PublicKey::Rsa(pk)) = key else {
                    return 0;
                };
                let text = pkcs1::encode_public(&pk)
                    .and_then(|der| fpem::encode_public(Label::RsaPublicKey.as_str(), &der));
                let Ok(text) = text else {
                    return 0;
                };
                // SAFETY: `b`: live BIO given by `with_fp`.
                unsafe { bio_mut(b) }.map_or(0, |b| c_int::from(b.write_all(text.as_bytes())))
            };
            // SAFETY: `x` null or valid (contract).
            unsafe { with_pkey(Object::Rsa(x), pkcs1) }
        };
        // SAFETY: `fp` null or open (contract).
        unsafe { with_fp(fp, write) }.unwrap_or(0)
    })
}

/// `PEM_read_PUBKEY`: [`PEM_read_bio_PUBKEY`] from a `FILE *`.
///
/// # Safety
///
/// `fp`: null or an open `FILE *`; the rest as the BIO function.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_PUBKEY(
    fp: *mut CFile,
    x: *mut *mut EvpPkey,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        let read = |b| {
            // SAFETY: `b`: live BIO given by `with_fp`; the rest as in the
            // contract.
            unsafe { PEM_read_bio_PUBKEY(b, x, cb, u) }
        };
        // SAFETY: `fp` null or open (contract).
        unsafe { with_fp(fp, read) }.unwrap_or(core::ptr::null_mut())
    })
}

/// `PEM_R_NO_START_LINE`.
const PEM_R_NO_START_LINE: c_int = 108;
/// `PEM_R_BAD_BASE64_DECODE`.
const PEM_R_BAD_BASE64_DECODE: c_int = 100;

/// First PKCS#1 `RSA PUBLIC KEY` block of `input`; error recorded
/// otherwise. Also returns the position reached.
fn first_rsa_public(input: &[u8]) -> (usize, Option<Rsa>) {
    const FUNC: &CStr = c"PEM_read_RSAPublicKey";
    let mut rest = input;
    while let Ok((block, after)) = fpem::parse(rest) {
        let end = input.len() - after.len();
        rest = after;
        if !matches!(block.label(), Label::RsaPublicKey) {
            continue;
        }
        let Ok(der) = block.decode_public() else {
            raise!(lib::PEM, PEM_R_BAD_BASE64_DECODE, c"PEM_read_bio_ex");
            return (end, None);
        };
        return match pkcs1::decode_public(&der) {
            Ok(pk) => (end, Some(Rsa::from_parts(&pk.n(), &pk.e(), None, None))),
            Err(e) => {
                if !super::policy_error(FUNC, "", &e) {
                    crate::x509::asn1_error(c"RSAPublicKey");
                }
                (end, None)
            }
        };
    }
    raise!(
        lib::PEM,
        PEM_R_NO_START_LINE,
        c"get_name",
        "Expecting: RSA PUBLIC KEY"
    );
    (input.len(), None)
}

/// `PEM_read_RSAPublicKey`: PKCS#1 `RSA PUBLIC KEY` block (RSA below 2048
/// bits refused); the password callback is useless.
///
/// # Safety
///
/// `fp`: null or an open `FILE *`; `x`: null or writable (`*x` null or an
/// `RSA` handed over).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_RSAPublicKey(
    fp: *mut CFile,
    x: *mut *mut Rsa,
    _cb: PemPasswordCb,
    _u: *mut c_void,
) -> *mut Rsa {
    ffi::guard(core::ptr::null_mut(), || {
        let read = |b: *mut Bio| {
            // SAFETY: `b`: live BIO given by `with_fp`.
            unsafe { bio_mut(b) }.and_then(|b| b.with_input(first_rsa_public))
        };
        // SAFETY: `fp` null or open (contract).
        let Some(r) = (unsafe { with_fp(fp, read) }).flatten().flatten() else {
            return core::ptr::null_mut();
        };
        let r = ffi::into_raw(r);
        if !x.is_null() {
            // SAFETY: `x` non-null, readable (contract).
            let old = unsafe { x.read_unaligned() };
            // SAFETY: null or an object handed over by the caller.
            unsafe { RSA_free(old) };
            // SAFETY: `x` writable (contract).
            unsafe { ffi::set(x, r) };
        }
        r
    })
}
