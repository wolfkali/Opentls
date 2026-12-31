//! Keys in PEM and DER: `PEM_read_bio_PrivateKey`,
//! `PEM_write_bio_PrivateKey`, `PEM_read_bio_PUBKEY`, `i2d_PrivateKey`,
//! `d2i_AutoPrivateKey`, `d2i_PUBKEY`… (translation to `formats-store`).
//!
//! ## Formats
//!
//! - Writing a private key: PKCS#8 (`PRIVATE KEY`), encrypted with PBES2
//!   (`ENCRYPTED PRIVATE KEY`) if a cipher is given; traditional form
//!   (`RSA PRIVATE KEY`, `EC PRIVATE KEY`) through
//!   `PEM_write_bio_PrivateKey_traditional` and `i2d_PrivateKey` (RSA, EC),
//!   like OpenSSL.
//! - Reading: plaintext or PBES2-encrypted PKCS#8, PKCS#1, SEC 1, SPKI;
//!   blocks of another type (certificates…) are skipped; so is an
//!   unreadable block, reading continuing at the next block (OpenSSL's
//!   decoder).
//!
//! ## Key encryption (decisions.md §1.10, §1.12)
//!
//! PBES2 only: PBKDF2-HMAC-SHA256 with 600,000 iterations (instead of
//! OpenSSL's 2048, files still readable by OpenSSL), 16-byte salt,
//! AES-128/192/256-CBC (`EVP_aes_256_cbc()`…, objects reserved for this
//! use). Refused with an explicit text: any other cipher (3DES does not
//! exist: `EVP_des_ede3_cbc()` returns `NULL`), legacy PEM encryption
//! (`Proc-Type: 4,ENCRYPTED`, key derived by `EVP_BytesToKey` with MD5)
//! for reading as well as writing, DSA keys.
//!
//! ## Passwords
//!
//! `pem_password_cb` callback (buffer size 1024, like `PEM_BUFSIZE`), or
//! string `u` (`PEM_def_callback`). Without either, the password is asked
//! on the terminal through the default UI method, as OpenSSL
//! (`PEM_def_callback`, decisions.md §1.29): prompt `Enter PEM pass
//! phrase:` on `/dev/tty` with echo off (standard input and error when
//! there is no terminal), answer kept in wiped memory; for writing, at
//! least 4 characters and a second, verifying prompt. A failed read (no
//! terminal and nothing on standard input) fails as OpenSSL: `UI
//! routines::processing error`, `PEM routines::problems getting
//! password`, then the cancellation errors of the caller.
//!
//! ## Errors
//!
//! Same first error code as OpenSSL 4.0.3 (and same associated text),
//! followed by only part of its stack: the internal ASN.1 errors of
//! OpenSSL's decoder (`nested asn1 error`…) are not reproduced.

use core::ffi::{CStr, c_char, c_int, c_long, c_uchar, c_void};

use crypto_core::secret::SecretBytes;
use formats_store::Error as FsError;
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::pem::{self as fpem, Label, PemBlock};
use formats_store::pkcs5::{Cipher as PbeCipher, Pbes2Params};
use formats_store::pkcs8::PrivateKeyInfo;
use formats_store::{pkcs1, sec1};

use crate::bio::{Bio, bio_mut};
use crate::cipher::{EvpCipher, pbes2_cipher};
use crate::err::{self, lib, raise, reason};
use crate::ffi;
use crate::pkey::{EvpPkey, Family, from_store_private, from_store_public, pkey_ref};

pub mod lowlevel;

/// `pem_password_cb`.
pub type PemPasswordCb = Option<
    unsafe extern "C" fn(buf: *mut c_char, size: c_int, rwflag: c_int, u: *mut c_void) -> c_int,
>;

/// `PEM_BUFSIZE`.
const PEM_BUFSIZE: usize = 1024;

/// Common reason "library `n`" (`ERR_R_*_LIB`).
const fn lib_reason(n: c_int) -> c_int {
    n | (0x2 << 18)
}

/// `ERR_R_INTERRUPTED_OR_CANCELLED`.
const R_INTERRUPTED_OR_CANCELLED: c_int = 265 | (0x2 << 18);
/// `PEM_R_BAD_PASSWORD_READ`.
const PEM_R_BAD_PASSWORD_READ: c_int = 104;
/// `PEM_R_PROBLEMS_GETTING_PASSWORD`.
const PEM_R_PROBLEMS_GETTING_PASSWORD: c_int = 109;
/// `PEM_R_UNSUPPORTED_PUBLIC_KEY_TYPE`.
const PEM_R_UNSUPPORTED_PUBLIC_KEY_TYPE: c_int = 110;
/// `PEM_R_ERROR_CONVERTING_PRIVATE_KEY`.
const PEM_R_ERROR_CONVERTING_PRIVATE_KEY: c_int = 115;
/// `ASN1_R_NOT_ENOUGH_DATA`.
const ASN1_R_NOT_ENOUGH_DATA: c_int = 142;
/// `ASN1_R_UNKNOWN_PUBLIC_KEY_TYPE`.
const ASN1_R_UNKNOWN_PUBLIC_KEY_TYPE: c_int = 163;
/// `ASN1_R_UNSUPPORTED_PUBLIC_KEY_TYPE`.
const ASN1_R_UNSUPPORTED_PUBLIC_KEY_TYPE: c_int = 167;
/// `ASN1_R_WRONG_TAG`.
const ASN1_R_WRONG_TAG: c_int = 168;
/// `ASN1_R_UNSUPPORTED_TYPE`.
const ASN1_R_UNSUPPORTED_TYPE: c_int = 196;
/// `ASN1_R_ILLEGAL_ZERO_CONTENT`.
const ASN1_R_ILLEGAL_ZERO_CONTENT: c_int = 222;
/// `PKCS12_R_PKCS12_CIPHERFINAL_ERROR`.
const PKCS12_R_CIPHERFINAL_ERROR: c_int = 116;
/// `PROV_R_BAD_DECRYPT`.
const PROV_R_BAD_DECRYPT: c_int = 100;
/// `PROV_R_UNABLE_TO_GET_PASSPHRASE`.
const PROV_R_UNABLE_TO_GET_PASSPHRASE: c_int = 159;
/// Reason 101 of the encoders (no text in OpenSSL: `reason(101)`).
const ENCODER_R_NOT_FOUND: c_int = 101;
/// `EVP_R_UNSUPPORTED_ALGORITHM`.
const EVP_R_UNSUPPORTED_ALGORITHM: c_int = 156;

/// OpenSSL NIDs of the key types readable by `d2i_PrivateKey`.
const NID_RSA: c_int = 6;
/// `NID_X9_62_id_ecPublicKey`.
const NID_EC: c_int = 408;
/// `NID_X25519`.
const NID_X25519: c_int = 1034;
/// `NID_X448`.
const NID_X448: c_int = 1035;
/// `NID_ED25519`.
const NID_ED25519: c_int = 1087;
/// `NID_ED448`.
const NID_ED448: c_int = 1088;
/// `NID_rsassaPss`.
const NID_RSA_PSS: c_int = 912;
/// `NID_dsa`.
const NID_DSA: c_int = 116;
/// `NID_dhKeyAgreement`.
const NID_DH: c_int = 28;

// ---------------------------------------------------------------------------
// Reproduced OpenSSL errors
// ---------------------------------------------------------------------------

/// Decoder failure (`No supported data to decode. …`).
pub(crate) fn decoder_unsupported(data: &str) {
    raise!(
        lib::DECODER,
        reason::UNSUPPORTED,
        c"OSSL_DECODER_from_bio",
        data
    );
}

/// No encoder (hybrid key).
fn no_encoder() {
    raise!(
        lib::ENCODER,
        ENCODER_R_NOT_FOUND,
        c"OSSL_ENCODER_to_bio",
        "No encoders were found. For standard encoders you need at least one of the default or base providers available. Did you forget to load them?"
    );
}

/// Key without a type (`EVP_PKEY_new()`).
fn unassigned() {
    raise!(
        lib::ENCODER,
        reason::PASSED_INVALID_ARGUMENT,
        c"OSSL_ENCODER_CTX_new_for_pkey",
        "The passed EVP_PKEY must be assigned a key"
    );
}

/// Null key.
fn null_key() {
    raise!(
        lib::ENCODER,
        reason::PASSED_NULL_PARAMETER,
        c"OSSL_ENCODER_CTX_new_for_pkey"
    );
}

/// Public-only key passed to a private key write: error of the family's
/// encoder, then `ASN1 lib`.
fn no_private(f: Family) {
    match f {
        Family::Ecx => raise!(
            lib::PROV,
            reason::PASSED_NULL_PARAMETER,
            c"ecx_pki_priv_to_der"
        ),
        Family::SlhDsa => raise!(
            lib::PROV,
            reason::PASSED_NULL_PARAMETER,
            c"slh_dsa_pki_priv_to_der"
        ),
        Family::Ec => raise!(lib::EC, lib_reason(lib::EC), c"i2d_ECPrivateKey"),
        Family::Rsa | Family::RsaPss => raise!(
            lib::ASN1,
            ASN1_R_ILLEGAL_ZERO_CONTENT,
            c"asn1_template_ex_i2d"
        ),
        Family::MlKem(n) => raise!(
            lib::PROV,
            reason::PROV_NOT_A_PRIVATE_KEY,
            c"ossl_ml_kem_i2d_prvkey",
            &format!("no {n} private key data available")
        ),
        Family::MlDsa(n) => raise!(
            lib::PROV,
            reason::PROV_NOT_A_PRIVATE_KEY,
            c"ossl_ml_dsa_i2d_prvkey",
            &format!("no {n} private key data available")
        ),
        Family::Other(n) => raise!(
            lib::PROV,
            reason::PROV_NOT_A_PRIVATE_KEY,
            c"key_to_p8info",
            &format!("no {n} private key data available")
        ),
        Family::Empty | Family::Hybrid => {}
    }
    raise!(lib::PROV, lib_reason(lib::ASN1), c"key_to_p8info");
}

/// Wrong password (or tampered ciphertext: no oracle, a single
/// error).
pub(crate) fn bad_decrypt(empty: bool) {
    raise!(lib::PROV, PROV_R_BAD_DECRYPT, c"ossl_cipher_unpadblock");
    raise!(
        lib::PKCS12,
        PKCS12_R_CIPHERFINAL_ERROR,
        c"PKCS12_pbe_crypt_ex",
        if empty {
            "empty password"
        } else {
            "maybe wrong password"
        }
    );
}

/// Password callback failure (negative code or too long).
pub(crate) fn passphrase_cancelled(func: &CStr) {
    raise!(lib::CRYPTO, R_INTERRUPTED_OR_CANCELLED, c"do_ui_passphrase");
    raise!(lib::PROV, PROV_R_UNABLE_TO_GET_PASSPHRASE, func);
}

/// `PEM_def_callback` prompt (no `EVP_set_pw_prompt`).
const DEF_PROMPT: &str = "Enter PEM pass phrase:";
/// `MIN_LENGTH` of `pem_lib.c`: shortest password typed for encryption.
const DEF_MIN_LENGTH: usize = 4;

/// `PEM_def_callback` without user data: password typed on the terminal
/// through the default UI method (`rwflag` 1: at least 4 characters,
/// asked twice), at most `max` bytes. The failure is recorded (`PEM
/// routines::problems getting password`, after the UI errors).
fn def_prompt(rwflag: c_int, max: usize) -> Option<SecretBytes> {
    let enc = rwflag != 0;
    let min = if enc { DEF_MIN_LENGTH } else { 0 };
    match crate::ui::read_pw(DEF_PROMPT, min, max, enc) {
        Ok(pw) => Some(pw),
        Err(_) => {
            raise!(
                lib::PEM,
                PEM_R_PROBLEMS_GETTING_PASSWORD,
                c"PEM_def_callback"
            );
            None
        }
    }
}

/// `PEM_def_callback`: copies the string `userdata` (at most `num` bytes,
/// not NUL-terminated, as OpenSSL), or asks the password on the terminal
/// (see the module documentation); length of the password, -1 on failure
/// (`buf` then zeroed).
///
/// # Safety
///
/// `buf`: writable over `num` bytes; `userdata`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_def_callback(
    buf: *mut c_char,
    num: c_int,
    rwflag: c_int,
    userdata: *mut c_void,
) -> c_int {
    ffi::guard(-1, || {
        let Ok(len) = usize::try_from(num) else {
            return -1;
        };
        if buf.is_null() {
            return -1;
        }
        let pw = if userdata.is_null() {
            let Some(max) = len.checked_sub(1) else {
                raise!(
                    lib::PEM,
                    PEM_R_PROBLEMS_GETTING_PASSWORD,
                    c"PEM_def_callback"
                );
                return -1;
            };
            match def_prompt(rwflag, max) {
                Some(pw) => {
                    // NUL-terminated, as `EVP_read_pw_string_min` leaves it.
                    let mut out = SecretBytes::zeroed(pw.len() + 1);
                    if let Some(d) = out.expose_secret_mut().get_mut(..pw.len()) {
                        d.copy_from_slice(pw.expose_secret());
                    }
                    // SAFETY: `buf` writable over `num > pw.len()` bytes
                    // (contract; `max = num - 1`).
                    unsafe { ffi::write(buf.cast(), out.expose_secret()) };
                    return c_int::try_from(pw.len()).unwrap_or(-1);
                }
                None => {
                    // SAFETY: `buf` writable over `num` bytes (contract).
                    unsafe { ffi::write(buf.cast(), &vec![0u8; len]) };
                    return -1;
                }
            }
        } else {
            // SAFETY: `userdata` is a C string (contract); read up to its
            // NUL or `num` bytes.
            unsafe { string_password(userdata, len) }
        };
        // SAFETY: `buf` writable over `num ≥ pw.len()` bytes (contract).
        unsafe { ffi::write(buf.cast(), pw.expose_secret()) };
        c_int::try_from(pw.len()).unwrap_or(-1)
    })
}

/// Password given as the C string `u` (`PEM_def_callback` with user
/// data): at most `max` bytes, read one by one up to the NUL (never beyond
/// the bound).
///
/// # Safety
///
/// `u`: non-null C string (or at least `max` readable bytes).
unsafe fn string_password(u: *mut c_void, max: usize) -> SecretBytes {
    let base = u.cast_const().cast::<u8>();
    let mut pw = SecretBytes::zeroed(max);
    let mut n = 0;
    for (i, slot) in pw.expose_secret_mut().iter_mut().enumerate() {
        // SAFETY: (a) `u` non-null, alignment 1; (b) `i` goes neither past
        // the terminator of the C string promised by the caller (the loop
        // stops at the first NUL) nor past `max`; (c) read only.
        let c = unsafe { base.wrapping_add(i).read() };
        if c == 0 {
            break;
        }
        *slot = c;
        n += 1;
    }
    SecretBytes::from_slice(pw.expose_secret().get(..n).unwrap_or_default())
}

/// Policy refusal for the name `what` (rule `rule`).
pub(crate) fn policy(func: &CStr, what: &str, rule: &str) {
    match crypto_core::policy::check_name(rule) {
        Err(e) => err::prohibited(func, what, &e),
        Ok(()) => err::not_provided(func, what),
    }
}

/// `formats-store` error: policy refusal recorded (`true`), other error
/// to be handled by the caller (`false`).
pub(crate) fn policy_error(func: &CStr, what: &str, e: &FsError) -> bool {
    match e {
        FsError::Crypto(c @ crypto_core::Error::Prohibited { algorithm, .. }) => {
            let requested = if what.is_empty() { algorithm } else { what };
            err::prohibited(func, requested, c);
            true
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------

/// Failure to obtain a password (callback failure: negative code or
/// longer than the buffer; or no answer on the terminal).
pub(crate) struct Cancelled;

/// Password from a callback, from the string `u`, or typed on the
/// terminal (`PEM_def_callback`).
///
/// # Safety
///
/// `cb`: valid C callback; `u`: callback data, or null or a C string if
/// `cb` is null.
pub(crate) unsafe fn ask(
    cb: PemPasswordCb,
    u: *mut c_void,
    rwflag: c_int,
) -> Result<SecretBytes, Cancelled> {
    if let Some(cb) = cb {
        let mut buf = SecretBytes::zeroed(PEM_BUFSIZE);
        let size = c_int::try_from(PEM_BUFSIZE).unwrap_or(0);
        // SAFETY: caller's callback, buffer of `PEM_BUFSIZE` writable
        // bytes (`pem_password_cb` contract).
        let n = unsafe { cb(buf.expose_secret_mut().as_mut_ptr().cast(), size, rwflag, u) };
        let n = usize::try_from(n).map_err(|_| Cancelled)?;
        let pw = buf.expose_secret().get(..n).ok_or(Cancelled)?;
        return Ok(SecretBytes::from_slice(pw));
    }
    if u.is_null() {
        // `PEM_def_callback` without data: the terminal (the terminating
        // NUL of OpenSSL's buffer is not counted).
        return def_prompt(rwflag, PEM_BUFSIZE - 1).ok_or(Cancelled);
    }
    // SAFETY: `u` non-null C string (contract).
    Ok(unsafe { string_password(u, PEM_BUFSIZE) })
}

/// Write password: callback, else `kstr`, else string `u`, else the
/// terminal.
/// `Ok(None)`: negative `klen` (OpenSSL then fails without an error).
///
/// # Safety
///
/// See `ask`; `kstr`: null or readable over `klen` bytes.
unsafe fn write_password(
    kstr: *const c_uchar,
    klen: c_int,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> Result<Option<SecretBytes>, ()> {
    if cb.is_none() && !kstr.is_null() {
        // SAFETY: `kstr` readable over `klen` bytes (contract).
        return Ok(unsafe { ffi::bytes_int(kstr, klen) }.map(SecretBytes::from_slice));
    }
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `ask`.
    match unsafe { ask(cb, u, 1) } {
        Ok(p) => Ok(Some(p)),
        Err(Cancelled) => {
            passphrase_cancelled(c"p8info_to_encp8");
            Err(())
        }
    }
}

/// OpenTLS PBES2 parameters with cipher `c` (§1.10).
fn pbes2(c: PbeCipher) -> Pbes2Params {
    Pbes2Params {
        cipher: c,
        ..Pbes2Params::recommended()
    }
}

// ---------------------------------------------------------------------------
// PEM reading
// ---------------------------------------------------------------------------

/// What a read looks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    /// Private key.
    Private,
    /// Public key.
    Public,
}

/// Outcome of decoding a block.
pub(crate) enum Block {
    /// Key read.
    Key(*mut EvpPkey),
    /// Final failure (error recorded): reading stops.
    Stop,
    /// Unreadable block: reading moves on to the next block.
    Skip,
}

/// Does the block carry what `want` looks for?
fn wanted(l: Label<'_>, want: Want) -> bool {
    match want {
        Want::Private => matches!(
            l,
            Label::PrivateKey
                | Label::EncryptedPrivateKey
                | Label::RsaPrivateKey
                | Label::EcPrivateKey
                | Label::DsaPrivateKey
        ),
        Want::Public => matches!(l, Label::PublicKey | Label::RsaPublicKey),
    }
}

/// Private key read → `EVP_PKEY` (restricted RSA-PSS: not provided yet).
pub(crate) fn private_to_pkey(k: PrivateKey, func: &CStr) -> Block {
    from_store_private(k, func).map_or(Block::Stop, Block::Key)
}

/// Public key read → `EVP_PKEY`.
pub(crate) fn public_to_pkey(k: PublicKey, func: &CStr) -> Block {
    from_store_public(k, func).map_or(Block::Stop, Block::Key)
}

/// Decodes a private key block. The password of an encrypted key is
/// asked up to `tries` times while the callback (or the terminal) fails:
/// OpenSSL 4.0's `PEM_read_bio_PrivateKey` asks once per candidate
/// decoder, i.e. twice (a wrong password is not asked again).
///
/// # Safety
///
/// See `ask`.
pub(crate) unsafe fn decode_private(
    b: &PemBlock<'_>,
    cb: PemPasswordCb,
    u: *mut c_void,
    func: &CStr,
    tries: usize,
) -> Block {
    if b.is_legacy_encrypted() {
        policy(
            func,
            "traditional PEM encryption (Proc-Type: 4,ENCRYPTED, EVP_BytesToKey)",
            "MD5",
        );
        return Block::Stop;
    }
    let Ok(der) = b.decode_secret() else {
        return Block::Skip;
    };
    let der = der.expose_secret();
    let r = match b.label() {
        Label::PrivateKey => PrivateKey::from_der(der),
        Label::RsaPrivateKey => pkcs1::decode_private(der).map(PrivateKey::Rsa),
        Label::EcPrivateKey => sec1::decode_private(der, None).map(PrivateKey::Ec),
        Label::DsaPrivateKey => {
            policy(func, "DSA", "DSA");
            return Block::Stop;
        }
        Label::EncryptedPrivateKey => {
            let mut got = Err(Cancelled);
            for _ in 0..tries.max(1) {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `ask`.
                got = unsafe { ask(cb, u, 0) };
                if got.is_ok() {
                    break;
                }
            }
            let pw = match got {
                Ok(p) => p,
                Err(Cancelled) => {
                    passphrase_cancelled(c"ossl_epki2pki_der_decode");
                    raise!(
                        lib::PEM,
                        PEM_R_BAD_PASSWORD_READ,
                        c"pem_read_bio_key_legacy"
                    );
                    return Block::Stop;
                }
            };
            return decode_encrypted(der, &pw, func);
        }
        _ => return Block::Skip,
    };
    match r {
        Ok(k) => private_to_pkey(k, func),
        Err(e) if policy_error(func, "", &e) => Block::Stop,
        Err(_) => Block::Skip,
    }
}

/// Decrypts and decodes an `EncryptedPrivateKeyInfo` with `pw`.
pub(crate) fn decode_encrypted(der: &[u8], pw: &SecretBytes, func: &CStr) -> Block {
    match PrivateKey::from_encrypted_der(der, pw.expose_secret()) {
        Ok(k) => private_to_pkey(k, func),
        Err(FsError::DecryptionFailed) => {
            bad_decrypt(pw.is_empty());
            Block::Stop
        }
        Err(FsError::KdfLimit) => {
            raise!(
                lib::EVP,
                reason::UNSUPPORTED,
                func,
                "PBES2 parameters exceed the OpenTLS limits (iteration count, salt size)"
            );
            Block::Stop
        }
        Err(e) if policy_error(func, "", &e) => Block::Stop,
        Err(_) => Block::Skip,
    }
}

/// Decodes a public key block.
pub(crate) fn decode_public(b: &PemBlock<'_>, func: &CStr) -> Block {
    let Ok(der) = b.decode_public() else {
        return Block::Skip;
    };
    let r = match b.label() {
        Label::PublicKey => PublicKey::from_der(&der),
        Label::RsaPublicKey => pkcs1::decode_public(&der).map(PublicKey::Rsa),
        _ => return Block::Skip,
    };
    match r {
        Ok(k) => public_to_pkey(k, func),
        Err(e) if policy_error(func, "", &e) => Block::Stop,
        Err(_) => Block::Skip,
    }
}

/// Common PEM read: first readable block of the type looked for.
///
/// Position after reading (OpenSSL's): end of the block read; on
/// failure, end of the first block of the type looked for, or end of the
/// data if there is none.
///
/// # Safety
///
/// `bp`: live BIO or null; `x`: null or writable; see `ask`.
unsafe fn read_key(
    bp: *mut Bio,
    x: *mut *mut EvpPkey,
    cb: PemPasswordCb,
    u: *mut c_void,
    want: Want,
    func: &CStr,
) -> *mut EvpPkey {
    // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(bio) = (unsafe { bio_mut(bp) }) else {
        raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, c"BIO_ctrl");
        return core::ptr::null_mut();
    };
    let got = bio.with_input(|input| {
        let mut rest = input;
        let mut first_end: Option<usize> = None;
        while let Ok((block, after)) = fpem::parse(rest) {
            let end = input.len() - after.len();
            rest = after;
            if !wanted(block.label(), want) {
                continue;
            }
            first_end.get_or_insert(end);
            let r = match want {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `decode_private`.
                Want::Private => unsafe { decode_private(&block, cb, u, func, 2) },
                Want::Public => decode_public(&block, func),
            };
            match r {
                Block::Key(k) => return (end, Some(k)),
                Block::Stop => return (end, None),
                Block::Skip => {}
            }
        }
        decoder_unsupported("No supported data to decode. Input type: PEM");
        (first_end.unwrap_or(input.len()), None)
    });
    let Some(Some(k)) = got else {
        return core::ptr::null_mut();
    };
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `replace`.
    unsafe { replace(x, k) };
    k
}

/// `*x = k`, freeing the old key (`x` null: nothing).
///
/// # Safety
///
/// `x`: null or writable, `*x` null or a valid key handed over.
unsafe fn replace(x: *mut *mut EvpPkey, k: *mut EvpPkey) {
    if x.is_null() {
        return;
    }
    // SAFETY: `x` writable (contract); aligned (C pointer).
    let old = unsafe { x.read() };
    if !old.is_null() && old != k {
        // SAFETY: old key handed over by the caller (OpenSSL contract).
        unsafe { crate::pkey::EVP_PKEY_free(old) };
    }
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `x.write`.
    unsafe { x.write(k) };
}

/// `PEM_read_bio_PrivateKey_ex` (context ignored; the property query
/// `?opentls.experimental=yes` also decodes FN-DSA keys with OpenTLS's
/// provisional OIDs, decisions.md §1.36).
///
/// # Safety
///
/// `bp`: live BIO; `x`: null or writable (`*x` null or a valid key,
/// replaced); `cb` / `u`: password callback and its data, or `u` C string
/// of the password.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_PrivateKey_ex(
    bp: *mut Bio,
    x: *mut *mut EvpPkey,
    cb: PemPasswordCb,
    u: *mut c_void,
    _libctx: *mut c_void,
    propq: *const c_char,
) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `propq`: null or a C string (C contract), bounded read.
        let _experimental = unsafe { crate::pkey::experimental_scope(propq) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `read_key`.
        unsafe { read_key(bp, x, cb, u, Want::Private, c"PEM_read_bio_PrivateKey") }
    })
}

/// `PEM_read_bio_PrivateKey`.
///
/// # Safety
///
/// See [`PEM_read_bio_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_PrivateKey(
    bp: *mut Bio,
    x: *mut *mut EvpPkey,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> *mut EvpPkey {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `PEM_read_bio_PrivateKey_ex`.
        unsafe {
            PEM_read_bio_PrivateKey_ex(bp, x, cb, u, core::ptr::null_mut(), core::ptr::null())
        }
    })
}

/// `PEM_read_bio_PUBKEY_ex`.
///
/// # Safety
///
/// See [`PEM_read_bio_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_PUBKEY_ex(
    bp: *mut Bio,
    x: *mut *mut EvpPkey,
    cb: PemPasswordCb,
    u: *mut c_void,
    _libctx: *mut c_void,
    propq: *const c_char,
) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `propq`: null or a C string (C contract), bounded read.
        let _experimental = unsafe { crate::pkey::experimental_scope(propq) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `read_key`.
        unsafe { read_key(bp, x, cb, u, Want::Public, c"PEM_read_bio_PUBKEY") }
    })
}

/// `PEM_read_bio_PUBKEY`.
///
/// # Safety
///
/// See [`PEM_read_bio_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_read_bio_PUBKEY(
    bp: *mut Bio,
    x: *mut *mut EvpPkey,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> *mut EvpPkey {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `PEM_read_bio_PUBKEY_ex`.
        unsafe { PEM_read_bio_PUBKEY_ex(bp, x, cb, u, core::ptr::null_mut(), core::ptr::null()) }
    })
}

// ---------------------------------------------------------------------------
// PEM / DER writing
// ---------------------------------------------------------------------------

/// Requested encoding of a private key.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Out {
    /// PKCS#8 PEM (encrypted if a cipher is given).
    Pem,
    /// PKCS#8 DER (encrypted if a cipher is given).
    Der,
}

/// Private key ready to encode, or OpenSSL error recorded.
///
/// `pkcs8_only`: `PEM_write_bio_PKCS8PrivateKey` and `i2d_PKCS8PrivateKey_bio`
/// (a single error for an empty key, like OpenSSL).
fn private_for_write(x: Option<&EvpPkey>, pkcs8_only: bool) -> Option<PrivateKey> {
    let Some(k) = x else {
        null_key();
        return None;
    };
    match k.family() {
        Family::Empty => {
            unassigned();
            if !pkcs8_only {
                unassigned();
            }
            None
        }
        Family::Hybrid => {
            no_encoder();
            raise!(lib::PEM, PEM_R_ERROR_CONVERTING_PRIVATE_KEY, c"do_pk8pkey");
            None
        }
        f => {
            if !k.has_private() {
                no_private(f);
                return None;
            }
            let p = k.store_private();
            if p.is_none() {
                raise!(lib::PROV, lib_reason(lib::ASN1), c"key_to_p8info");
            }
            p
        }
    }
}

/// Common writing of PKCS#8 private keys (PEM or DER), encrypted or
/// not.
///
/// # Safety
///
/// `bp`: live BIO; `x`: null or valid key; see `write_password`.
#[allow(clippy::too_many_arguments)]
unsafe fn write_pkcs8(
    bp: *mut Bio,
    x: *const EvpPkey,
    enc: *const EvpCipher,
    kstr: *const c_uchar,
    klen: c_int,
    cb: PemPasswordCb,
    u: *mut c_void,
    out: Out,
    pkcs8_only: bool,
    func: &CStr,
) -> c_int {
    // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(bio) = (unsafe { bio_mut(bp) }) else {
        return 0;
    };
    // SAFETY: valid or null key (contract).
    let Some(key) = private_for_write(unsafe { pkey_ref(x) }, pkcs8_only) else {
        return 0;
    };
    let Ok(cipher) = pbes2_cipher(enc, func) else {
        return 0;
    };
    let bytes = match cipher {
        None => match out {
            Out::Pem => key.to_pem(),
            Out::Der => key.to_der(),
        },
        Some(c) => {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `write_password`.
            let pw = match unsafe { write_password(kstr, klen, cb, u) } {
                Ok(Some(p)) => p,
                _ => return 0,
            };
            match out {
                Out::Pem => key.to_encrypted_pem(pw.expose_secret(), &pbes2(c)),
                Out::Der => key
                    .to_encrypted_der(pw.expose_secret(), &pbes2(c))
                    .map(SecretBytes::from_vec),
            }
        }
    };
    match bytes {
        Ok(b) => c_int::from(bio.write_all(b.expose_secret())),
        Err(e) => {
            if !policy_error(func, "", &e) {
                raise!(lib::PEM, PEM_R_ERROR_CONVERTING_PRIVATE_KEY, func);
            }
            0
        }
    }
}

/// `PEM_write_bio_PrivateKey_ex`: PKCS#8, PBES2-encrypted if `enc` is
/// given (AES-128/192/256-CBC only).
///
/// # Safety
///
/// `bp`: live BIO; `x`: null or valid key; `enc`: null or an OpenTLS
/// `EVP_CIPHER` object; `kstr`: null or readable over `klen` bytes;
/// `cb` / `u`: password callback and its data, or `u` C string.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn PEM_write_bio_PrivateKey_ex(
    bp: *mut Bio,
    x: *const EvpPkey,
    enc: *const EvpCipher,
    kstr: *const c_uchar,
    klen: c_int,
    cb: PemPasswordCb,
    u: *mut c_void,
    _libctx: *mut c_void,
    _propq: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `write_pkcs8`.
        unsafe {
            write_pkcs8(
                bp,
                x,
                enc,
                kstr,
                klen,
                cb,
                u,
                Out::Pem,
                false,
                c"PEM_write_bio_PrivateKey",
            )
        }
    })
}

/// `PEM_write_bio_PrivateKey`.
///
/// # Safety
///
/// See [`PEM_write_bio_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_PrivateKey(
    bp: *mut Bio,
    x: *const EvpPkey,
    enc: *const EvpCipher,
    kstr: *const c_uchar,
    klen: c_int,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `PEM_write_bio_PrivateKey_ex`.
        unsafe {
            PEM_write_bio_PrivateKey_ex(
                bp,
                x,
                enc,
                kstr,
                klen,
                cb,
                u,
                core::ptr::null_mut(),
                core::ptr::null(),
            )
        }
    })
}

/// `PEM_write_bio_PKCS8PrivateKey`.
///
/// # Safety
///
/// See [`PEM_write_bio_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_PKCS8PrivateKey(
    bp: *mut Bio,
    x: *const EvpPkey,
    enc: *const EvpCipher,
    kstr: *const c_char,
    klen: c_int,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `write_pkcs8`.
        unsafe {
            write_pkcs8(
                bp,
                x,
                enc,
                kstr.cast(),
                klen,
                cb,
                u,
                Out::Pem,
                true,
                c"PEM_write_bio_PKCS8PrivateKey",
            )
        }
    })
}

/// `i2d_PKCS8PrivateKey_bio`: PKCS#8 DER, encrypted if `enc` is given.
///
/// # Safety
///
/// See [`PEM_write_bio_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_PKCS8PrivateKey_bio(
    bp: *mut Bio,
    x: *const EvpPkey,
    enc: *const EvpCipher,
    kstr: *const c_char,
    klen: c_int,
    cb: PemPasswordCb,
    u: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `write_pkcs8`.
        unsafe {
            write_pkcs8(
                bp,
                x,
                enc,
                kstr.cast(),
                klen,
                cb,
                u,
                Out::Der,
                true,
                c"i2d_PKCS8PrivateKey_bio",
            )
        }
    })
}

/// Traditional form (RSA: PKCS#1, EC: SEC 1 with the curve):
/// `(label, DER)`; OpenSSL error recorded otherwise.
fn traditional(k: &PrivateKey) -> Option<(Label<'static>, SecretBytes)> {
    k.to_traditional_der().ok()
}

/// `PEM_write_bio_PrivateKey_traditional`: `RSA PRIVATE KEY` /
/// `EC PRIVATE KEY`. Encryption of this form (`Proc-Type`,
/// `EVP_BytesToKey` with MD5) is refused.
///
/// # Safety
///
/// See [`PEM_write_bio_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_PrivateKey_traditional(
    bp: *mut Bio,
    x: *const EvpPkey,
    enc: *const EvpCipher,
    _kstr: *const c_uchar,
    _klen: c_int,
    _cb: PemPasswordCb,
    _u: *mut c_void,
) -> c_int {
    const FUNC: &CStr = c"PEM_write_bio_PrivateKey_traditional";
    ffi::guard(0, || {
        // SAFETY: valid or null key (contract).
        let Some(k) = (unsafe { pkey_ref(x) }) else {
            return 0;
        };
        match k.family() {
            Family::Rsa | Family::Ec => {}
            f => {
                // Types without a legacy equivalent: OpenSSL's "downgraded"
                // copy fails first.
                if matches!(
                    f,
                    Family::MlKem(_)
                        | Family::MlDsa(_)
                        | Family::SlhDsa
                        | Family::Hybrid
                        | Family::Other(_)
                ) {
                    raise!(lib::EVP, EVP_R_UNSUPPORTED_ALGORITHM, c"pkey_set_type");
                }
                raise!(lib::PEM, PEM_R_UNSUPPORTED_PUBLIC_KEY_TYPE, FUNC);
                return 0;
            }
        }
        if !enc.is_null() {
            policy(
                FUNC,
                "traditional PEM encryption (Proc-Type: 4,ENCRYPTED, EVP_BytesToKey)",
                "MD5",
            );
            return 0;
        }
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(bio) = (unsafe { bio_mut(bp) }) else {
            return 0;
        };
        let Some(key) = private_for_write(Some(k), false) else {
            return 0;
        };
        let Some((label, der)) = traditional(&key) else {
            raise!(lib::PEM, PEM_R_ERROR_CONVERTING_PRIVATE_KEY, FUNC);
            return 0;
        };
        match fpem::encode_secret(label.as_str(), der.expose_secret()) {
            Ok(p) => c_int::from(bio.write_all(p.expose_secret())),
            Err(_) => 0,
        }
    })
}

/// SPKI DER of a key, or error recorded (`Err(code)`, code to be returned
/// by `i2d_PUBKEY`).
fn spki(k: Option<&EvpPkey>) -> Result<Vec<u8>, c_int> {
    let Some(k) = k else {
        return Err(0);
    };
    match k.family() {
        Family::Empty | Family::Hybrid => Err(-1),
        _ => k.store_public().and_then(|p| p.to_der().ok()).ok_or(-1),
    }
}

/// `PEM_write_bio_PUBKEY_ex`: `PUBLIC KEY` (SPKI).
///
/// # Safety
///
/// `bp`: live BIO; `x`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_PUBKEY_ex(
    bp: *mut Bio,
    x: *const EvpPkey,
    _libctx: *mut c_void,
    _propq: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: valid or null key (contract).
        let k = unsafe { pkey_ref(x) };
        match k.map(EvpPkey::family) {
            None => null_key(),
            Some(Family::Empty) => unassigned(),
            Some(_) => {}
        }
        let der = match spki(k) {
            Ok(d) => d,
            Err(_) => {
                raise!(
                    lib::PEM,
                    lib_reason(lib::ASN1),
                    c"PEM_ASN1_write_bio_internal"
                );
                return 0;
            }
        };
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(bio) = (unsafe { bio_mut(bp) }) else {
            return 0;
        };
        match fpem::encode_public(Label::PublicKey.as_str(), &der) {
            Ok(p) => c_int::from(bio.write_all(p.as_bytes())),
            Err(_) => 0,
        }
    })
}

/// `PEM_write_bio_PUBKEY`.
///
/// # Safety
///
/// See [`PEM_write_bio_PUBKEY_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn PEM_write_bio_PUBKEY(bp: *mut Bio, x: *const EvpPkey) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `PEM_write_bio_PUBKEY_ex`.
        unsafe { PEM_write_bio_PUBKEY_ex(bp, x, core::ptr::null_mut(), core::ptr::null()) }
    })
}

/// Returns `der` following the `i2d` convention: `pp` null → length;
/// `*pp` null → allocated buffer (to be freed by `OPENSSL_free`);
/// otherwise writes at `*pp` and advances `*pp`.
///
/// # Safety
///
/// `pp`: null or writable; `*pp`: null or writable over
/// `der.len()` bytes.
pub(crate) unsafe fn emit_der(der: &[u8], pp: *mut *mut c_uchar) -> c_int {
    let Ok(n) = c_int::try_from(der.len()) else {
        return -1;
    };
    if pp.is_null() {
        return n;
    }
    // SAFETY: `pp` writable (contract), hence readable.
    let p = unsafe { pp.read() };
    if p.is_null() {
        // SAFETY: libc allocation, freeable by `OPENSSL_free`.
        let buf =
            unsafe { crate::mem::CRYPTO_malloc(der.len(), core::ptr::null(), 0) }.cast::<u8>();
        // SAFETY: `buf`: `der.len()` bytes allocated (or null: `false`).
        if !unsafe { ffi::write(buf, der) } {
            return -1;
        }
        // SAFETY: `pp` writable (contract).
        unsafe { pp.write(buf) };
    } else {
        // SAFETY: `*pp` writable over `der.len()` bytes (`i2d`
        // contract), `der` belongs to OpenTLS: no overlap.
        unsafe { ffi::write(p, der) };
        // SAFETY: likewise, the end of the written buffer.
        unsafe { pp.write(p.wrapping_add(der.len())) };
    }
    n
}

/// DER of a private key following `i2d_PrivateKey`: traditional form
/// for RSA and EC, PKCS#8 otherwise; error recorded otherwise.
fn private_der(k: Option<&EvpPkey>) -> Option<SecretBytes> {
    let k = k?;
    match k.family() {
        Family::Empty => {
            raise!(
                lib::ASN1,
                ASN1_R_UNSUPPORTED_PUBLIC_KEY_TYPE,
                c"i2d_PrivateKey_impl"
            );
            return None;
        }
        Family::Hybrid => {
            no_encoder();
            no_encoder();
            raise!(lib::ASN1, ASN1_R_UNSUPPORTED_TYPE, c"i2d_provided");
            return None;
        }
        f if !k.has_private() => {
            no_private(f);
            raise!(lib::ASN1, ASN1_R_UNSUPPORTED_TYPE, c"i2d_provided");
            return None;
        }
        _ => {}
    }
    let key = k.store_private()?;
    match k.family() {
        Family::Rsa | Family::Ec => traditional(&key).map(|(_, d)| d),
        _ => key.to_der().ok(),
    }
}

/// `i2d_PrivateKey`: RSA (PKCS#1) and EC (SEC 1) in their traditional
/// form, the others in PKCS#8.
///
/// # Safety
///
/// `a`: null or valid key; `pp`: see `emit_der`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_PrivateKey(a: *const EvpPkey, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: valid or null key (contract).
        match private_der(unsafe { pkey_ref(a) }) {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `emit_der`.
            Some(d) => unsafe { emit_der(d.expose_secret(), pp) },
            None => -1,
        }
    })
}

/// `i2d_PUBKEY`: SPKI.
///
/// # Safety
///
/// See [`i2d_PrivateKey`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_PUBKEY(a: *const EvpPkey, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: valid or null key (contract).
        match spki(unsafe { pkey_ref(a) }) {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `emit_der`.
            Ok(d) => unsafe { emit_der(&d, pp) },
            Err(c) => c,
        }
    })
}

/// `i2d_PrivateKey_bio`.
///
/// # Safety
///
/// `bp`: live BIO; `pkey`: null or valid key.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_PrivateKey_bio(bp: *mut Bio, pkey: *const EvpPkey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: valid or null key (contract).
        let Some(d) = private_der(unsafe { pkey_ref(pkey) }) else {
            return 0;
        };
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { bio_mut(bp) }.map_or(0, |b| c_int::from(b.write_all(d.expose_secret())))
    })
}

/// `i2d_PUBKEY_bio`.
///
/// # Safety
///
/// See [`i2d_PrivateKey_bio`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_PUBKEY_bio(bp: *mut Bio, pkey: *const EvpPkey) -> c_int {
    ffi::guard(0, || {
        // SAFETY: valid or null key (contract).
        let Ok(d) = spki(unsafe { pkey_ref(pkey) }) else {
            return 0;
        };
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { bio_mut(bp) }.map_or(0, |b| c_int::from(b.write_all(&d)))
    })
}

// ---------------------------------------------------------------------------
// DER reading
// ---------------------------------------------------------------------------

/// Total length (header included) of the first DER element of `d`, if it
/// is complete and strictly encoded (`formats-store` DER reader: definite,
/// minimal length, low tag number).
pub(crate) fn tlv_len(d: &[u8]) -> Option<usize> {
    formats_store::der::Reader::new(d)
        .read_tlv()
        .ok()
        .map(|t| t.raw.len())
}

/// Type requested from `d2i_PrivateKey`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Typed {
    /// Any of them (`d2i_AutoPrivateKey`).
    Auto,
    /// RSA.
    Rsa,
    /// EC.
    Ec,
    /// Other family identified by its OpenSSL name (`X25519`…).
    Named(&'static str),
}

/// DER private key according to `t`; `Err(true)`: policy refusal
/// recorded.
pub(crate) fn decode_private_der(der: &[u8], t: Typed, func: &CStr) -> Result<PrivateKey, bool> {
    let pkcs8 = || match PrivateKey::from_der(der) {
        Ok(k) => Ok(k),
        Err(e) => Err(policy_error(func, "", &e)),
    };
    let k = match t {
        Typed::Rsa => pkcs1::decode_private(der)
            .map(PrivateKey::Rsa)
            .or_else(|_| pkcs8())?,
        Typed::Ec => sec1::decode_private(der, None)
            .map(PrivateKey::Ec)
            .or_else(|_| pkcs8())?,
        Typed::Named(_) => pkcs8()?,
        Typed::Auto => pkcs8().or_else(|stop| {
            if stop {
                return Err(true);
            }
            pkcs1::decode_private(der)
                .map(PrivateKey::Rsa)
                .or_else(|_| sec1::decode_private(der, None).map(PrivateKey::Ec))
                .map_err(|_| false)
        })?,
    };
    let ok = match t {
        Typed::Auto => true,
        Typed::Rsa => matches!(k, PrivateKey::Rsa(_)),
        Typed::Ec => matches!(k, PrivateKey::Ec(_)),
        Typed::Named(n) => k.algorithm() == n,
    };
    if ok { Ok(k) } else { Err(false) }
}

/// Error for an unreadable private key DER: `PrivateKeyInfo` structure
/// if the DER is one (key of another type), `type-specific` otherwise.
fn der_unsupported(der: &[u8]) {
    let s = if PrivateKeyInfo::parse(der).is_ok() {
        "PrivateKeyInfo"
    } else {
        "type-specific"
    };
    decoder_unsupported(&format!(
        "No supported data to decode.  Input type: DER, Input structure: {s}"
    ));
}

/// Common `d2i` for private keys: reads `*pp` over `length` bytes,
/// advances `*pp` past the element read.
///
/// # Safety
///
/// `pp`: valid pointer to a buffer readable over `length` bytes;
/// `a`: see `replace`.
unsafe fn d2i_private(
    t: Typed,
    a: *mut *mut EvpPkey,
    pp: *mut *const c_uchar,
    length: c_long,
    func: &CStr,
) -> *mut EvpPkey {
    if pp.is_null() {
        raise!(lib::ASN1, reason::PASSED_NULL_PARAMETER, func);
        return core::ptr::null_mut();
    }
    // SAFETY: `pp` non-null, readable (contract).
    let p = unsafe { pp.read() };
    let len = usize::try_from(length).unwrap_or(0);
    // SAFETY: `p` readable over `length` bytes (contract); `len == 0`
    // accesses nothing (`ffi::bytes`).
    let data = unsafe { ffi::bytes(p, len) };
    let Some(data) = data else {
        raise!(lib::ASN1, reason::PASSED_NULL_PARAMETER, func);
        return core::ptr::null_mut();
    };
    let Some(n) = tlv_len(data) else {
        decoder_unsupported(
            "No supported data to decode.  Input type: DER, Input structure: type-specific",
        );
        return core::ptr::null_mut();
    };
    let der = data.get(..n).unwrap_or_default();
    let k = match decode_private_der(der, t, func) {
        Ok(k) => k,
        Err(true) => return core::ptr::null_mut(),
        Err(false) => {
            der_unsupported(der);
            return core::ptr::null_mut();
        }
    };
    let Block::Key(key) = private_to_pkey(k, func) else {
        return core::ptr::null_mut();
    };
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `replace`.
    unsafe { replace(a, key) };
    // SAFETY: `pp` writable (contract); `n ≤ length`: within the buffer.
    unsafe { pp.write(p.wrapping_add(n)) };
    key
}

/// Type requested by NID, or error recorded.
fn typed(t: c_int, func: &CStr) -> Option<Typed> {
    Some(match t {
        NID_RSA => Typed::Rsa,
        NID_EC => Typed::Ec,
        NID_X25519 => Typed::Named("X25519"),
        NID_X448 => Typed::Named("X448"),
        NID_ED25519 => Typed::Named("ED25519"),
        NID_ED448 => Typed::Named("ED448"),
        NID_RSA_PSS => Typed::Named("RSA-PSS"),
        NID_DSA => {
            policy(func, "DSA", "DSA");
            return None;
        }
        NID_DH => {
            policy(func, "DH", "DH");
            return None;
        }
        _ => {
            raise!(lib::OBJ, reason::OBJ_UNKNOWN_NID, c"OBJ_nid2obj");
            raise!(lib::EVP, EVP_R_UNSUPPORTED_ALGORITHM, c"pkey_set_type");
            raise!(
                lib::ASN1,
                ASN1_R_UNKNOWN_PUBLIC_KEY_TYPE,
                c"ossl_d2i_PrivateKey_legacy"
            );
            return None;
        }
    })
}

/// `d2i_PrivateKey_ex` (context ignored; property query as
/// [`PEM_read_bio_PrivateKey_ex`]).
///
/// # Safety
///
/// `pp`: valid pointer to a buffer readable over `length` bytes,
/// advanced past the element read; `a`: null or writable (`*a` null or a
/// valid key, replaced).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_PrivateKey_ex(
    type_: c_int,
    a: *mut *mut EvpPkey,
    pp: *mut *const c_uchar,
    length: c_long,
    _libctx: *mut c_void,
    propq: *const c_char,
) -> *mut EvpPkey {
    const FUNC: &CStr = c"d2i_PrivateKey";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `propq`: null or a C string (C contract), bounded read.
        let _experimental = unsafe { crate::pkey::experimental_scope(propq) };
        let Some(t) = typed(type_, FUNC) else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `d2i_private`.
        unsafe { d2i_private(t, a, pp, length, FUNC) }
    })
}

/// `d2i_PrivateKey`.
///
/// # Safety
///
/// See [`d2i_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_PrivateKey(
    type_: c_int,
    a: *mut *mut EvpPkey,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut EvpPkey {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `d2i_PrivateKey_ex`.
        unsafe {
            d2i_PrivateKey_ex(
                type_,
                a,
                pp,
                length,
                core::ptr::null_mut(),
                core::ptr::null(),
            )
        }
    })
}

/// `d2i_AutoPrivateKey_ex`: PKCS#8, PKCS#1 or SEC 1.
///
/// # Safety
///
/// See [`d2i_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_AutoPrivateKey_ex(
    a: *mut *mut EvpPkey,
    pp: *mut *const c_uchar,
    length: c_long,
    _libctx: *mut c_void,
    propq: *const c_char,
) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `propq`: null or a C string (C contract), bounded read.
        let _experimental = unsafe { crate::pkey::experimental_scope(propq) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `d2i_private`.
        unsafe { d2i_private(Typed::Auto, a, pp, length, c"d2i_AutoPrivateKey") }
    })
}

/// `d2i_AutoPrivateKey`.
///
/// # Safety
///
/// See [`d2i_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_AutoPrivateKey(
    a: *mut *mut EvpPkey,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut EvpPkey {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `d2i_AutoPrivateKey_ex`.
        unsafe { d2i_AutoPrivateKey_ex(a, pp, length, core::ptr::null_mut(), core::ptr::null()) }
    })
}

/// SPKI DER public key, or error recorded.
fn decode_spki(der: &[u8], func: &CStr) -> Option<*mut EvpPkey> {
    match PublicKey::from_der(der) {
        Ok(k) => match public_to_pkey(k, func) {
            Block::Key(p) => Some(p),
            _ => None,
        },
        Err(e) => {
            if !policy_error(func, "", &e) {
                raise!(lib::ASN1, ASN1_R_WRONG_TAG, c"asn1_check_tlen");
            }
            None
        }
    }
}

/// `d2i_PUBKEY_ex`: SPKI.
///
/// # Safety
///
/// See [`d2i_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_PUBKEY_ex(
    a: *mut *mut EvpPkey,
    pp: *mut *const c_uchar,
    length: c_long,
    _libctx: *mut c_void,
    propq: *const c_char,
) -> *mut EvpPkey {
    const FUNC: &CStr = c"d2i_PUBKEY";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: `propq`: null or a C string (C contract), bounded read.
        let _experimental = unsafe { crate::pkey::experimental_scope(propq) };
        if pp.is_null() {
            raise!(lib::ASN1, reason::PASSED_NULL_PARAMETER, FUNC);
            return core::ptr::null_mut();
        }
        // SAFETY: `pp` non-null, readable (contract).
        let p = unsafe { pp.read() };
        let len = usize::try_from(length).unwrap_or(0);
        // SAFETY: `p` readable over `length` bytes (contract); `len == 0`
        // accesses nothing (`ffi::bytes`).
        let data = unsafe { ffi::bytes(p, len) };
        let Some(der) = data.and_then(|d| d.get(..tlv_len(d)?)) else {
            raise!(lib::ASN1, ASN1_R_WRONG_TAG, c"asn1_check_tlen");
            return core::ptr::null_mut();
        };
        let Some(key) = decode_spki(der, FUNC) else {
            return core::ptr::null_mut();
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `replace`.
        unsafe { replace(a, key) };
        // SAFETY: `pp` writable; advances within the buffer.
        unsafe { pp.write(p.wrapping_add(der.len())) };
        key
    })
}

/// `d2i_PUBKEY`.
///
/// # Safety
///
/// See [`d2i_PrivateKey_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_PUBKEY(
    a: *mut *mut EvpPkey,
    pp: *mut *const c_uchar,
    length: c_long,
) -> *mut EvpPkey {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `d2i_PUBKEY_ex`.
        unsafe { d2i_PUBKEY_ex(a, pp, length, core::ptr::null_mut(), core::ptr::null()) }
    })
}

/// Reads a DER element from a BIO (`asn1_d2i_read_bio`), then decodes it
/// with `f`; incomplete data: `not enough data`, everything is
/// consumed.
///
/// # Safety
///
/// `bp`: live BIO or null; `a`: see `replace`.
unsafe fn d2i_bio(
    bp: *mut Bio,
    a: *mut *mut EvpPkey,
    f: impl FnOnce(&[u8]) -> Option<*mut EvpPkey>,
) -> *mut EvpPkey {
    // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(bio) = (unsafe { bio_mut(bp) }) else {
        return core::ptr::null_mut();
    };
    let got = bio.with_input(|input| match tlv_len(input) {
        Some(n) => (n, f(input.get(..n).unwrap_or_default())),
        None => {
            raise!(lib::ASN1, ASN1_R_NOT_ENOUGH_DATA, c"asn1_d2i_read_bio");
            (input.len(), None)
        }
    });
    let Some(Some(k)) = got else {
        return core::ptr::null_mut();
    };
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `replace`.
    unsafe { replace(a, k) };
    k
}

/// `d2i_PrivateKey_bio`: DER private key (PKCS#8, PKCS#1 or SEC 1).
///
/// # Safety
///
/// `bp`: live BIO; `a`: null or writable (`*a` null or a valid key,
/// replaced).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_PrivateKey_bio(bp: *mut Bio, a: *mut *mut EvpPkey) -> *mut EvpPkey {
    const FUNC: &CStr = c"d2i_PrivateKey_bio";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `d2i_bio`.
        unsafe {
            d2i_bio(bp, a, |der| {
                match decode_private_der(der, Typed::Auto, FUNC) {
                    Ok(k) => match private_to_pkey(k, FUNC) {
                        Block::Key(p) => Some(p),
                        _ => None,
                    },
                    Err(stop) => {
                        if !stop {
                            der_unsupported(der);
                        }
                        None
                    }
                }
            })
        }
    })
}

/// `d2i_PUBKEY_bio`: SPKI DER.
///
/// # Safety
///
/// See [`d2i_PrivateKey_bio`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn d2i_PUBKEY_bio(bp: *mut Bio, a: *mut *mut EvpPkey) -> *mut EvpPkey {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `d2i_bio`.
        unsafe { d2i_bio(bp, a, |der| decode_spki(der, c"d2i_PUBKEY_bio")) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_element_length() {
        assert_eq!(tlv_len(&[0x30, 0x03, 1, 2, 3, 9]), Some(5));
        assert_eq!(tlv_len(&[0x30, 0x81, 0x80]), None);
        // Non-minimal long form: refused (strict DER).
        assert_eq!(tlv_len(&[0x30, 0x81, 0x01, 7]), None);
        assert_eq!(tlv_len(&[0x30, 0x04, 1, 2]), None);
        assert_eq!(tlv_len(&[0x30, 0x80]), None);
        assert_eq!(tlv_len(&[0x1F, 0x01, 0x00]), None);
        assert_eq!(tlv_len(&[]), None);
    }
}
