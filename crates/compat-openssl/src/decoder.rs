//! `OSSL_DECODER_CTX`: keys and domain parameters decoded from PEM or DER
//! into an `EVP_PKEY` (`crypto/encode_decode/decoder_*.c`), as Valkey /
//! Redis and HAProxy use it. Parsing is done by `formats-store`.
//!
//! ## Scope
//!
//! - Contexts created by `OSSL_DECODER_CTX_new_for_pkey` for a key type of
//!   the base, or for any of them (null type). As in OpenSSL such a context
//!   is frozen: only the passphrase can still be set.
//! - The provider side of the API (`OSSL_DECODER_fetch`, `add_decoder`,
//!   instances, construct callbacks) is not exported: OpenTLS has no
//!   loadable provider. A context from `OSSL_DECODER_CTX_new` therefore
//!   never has a decoder, and decoding with it fails as in OpenSSL.
//! - One call decodes one object: the first PEM block, or one DER element.
//!   A block of another type is a failure, not skipped (OpenSSL).
//! - The input structure is a hint OpenSSL ignores when it does not match;
//!   it is accepted and ignored.
//!
//! ## Refusals (CLAUDE.md §0.2, decisions.md §1.12, §1.28)
//!
//! These programs mostly decode finite-field DH parameters. A context for a
//! prohibited type (`DH`, `DHX`, `DSA`, `SM2`…) is what OpenSSL returns when
//! no provider implements the type: a context without decoder
//! (`OSSL_DECODER_CTX_get_num_decoders` is 0). `OSSL_DECODER_from_*` then
//! fails with the policy text and leaves the input unread; the program
//! handles it as "no DH parameters".
//!
//! ## Passphrases
//!
//! `OSSL_DECODER_CTX_set_passphrase`, `_set_pem_password_cb` or
//! `_set_passphrase_ui`; the last one set wins. Without any, an encrypted
//! key fails ("No password method specified"): never a terminal prompt.

use core::ffi::{CStr, c_char, c_int, c_uchar, c_void};
use std::ffi::CString;

use crypto_core::secret::SecretBytes;
use formats_store::key::PublicKey;
use formats_store::params::DomainParams;
use formats_store::pem::{self as fpem, Label, PemBlock};
use formats_store::pkcs1;
use formats_store::pkcs5::EncryptedPrivateKeyInfo;

use crate::bio::{Bio, CFile, bio_mut};
use crate::err::{lib, raise, reason};
use crate::ffi;
use crate::pem::{self, Block, PemPasswordCb, Typed};
use crate::pkey::EvpPkey;
use crate::ui::{self, UiMethod};

/// `OSSL_DECODER_R_DECODER_NOT_FOUND` (no text in OpenSSL: `reason(102)`).
const R_DECODER_NOT_FOUND: c_int = 102;
/// `PROV_R_UNABLE_TO_GET_PASSPHRASE`.
const PROV_R_UNABLE_TO_GET_PASSPHRASE: c_int = 159;
/// `OSSL_KEYMGMT_SELECT_PRIVATE_KEY`.
const SELECT_PRIVATE_KEY: c_int = 0x01;
/// `OSSL_KEYMGMT_SELECT_PUBLIC_KEY`.
const SELECT_PUBLIC_KEY: c_int = 0x02;
/// Function named in the decoding errors.
const FROM_BIO: &CStr = c"OSSL_DECODER_from_bio";

/// Source of the passphrase of an encrypted key.
enum Passphrase {
    /// None set.
    None,
    /// `OSSL_DECODER_CTX_set_passphrase`.
    Explicit(SecretBytes),
    /// `OSSL_DECODER_CTX_set_pem_password_cb` (callback, data).
    PemCb(PemPasswordCb, *mut c_void),
    /// `OSSL_DECODER_CTX_set_passphrase_ui` (method, data).
    Ui(*const UiMethod, *mut c_void),
}

/// Input form (`input_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Input {
    /// Not given: PEM if the data holds a PEM block, DER otherwise.
    Any,
    /// `PEM`.
    Pem,
    /// `DER`.
    Der,
    /// Form without decoder.
    Unknown,
}

impl Input {
    /// Form of an `input_type` argument (`None`: null).
    fn from_name(n: Option<&[u8]>) -> Self {
        match n {
            None => Self::Any,
            Some(n) if n.eq_ignore_ascii_case(b"PEM") => Self::Pem,
            Some(n) if n.eq_ignore_ascii_case(b"DER") => Self::Der,
            Some(_) => Self::Unknown,
        }
    }

    /// Input part of OpenSSL's "No supported data to decode." text.
    const fn describe(self) -> &'static str {
        match self {
            Self::Pem => "No supported data to decode. Input type: PEM",
            Self::Der => "No supported data to decode. Input type: DER",
            Self::Any | Self::Unknown => "No supported data to decode. ",
        }
    }
}

/// What a selection asks for: its most specific part decides (OpenSSL
/// tries the structures of that part only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wanted {
    /// Selection 0: anything.
    Any,
    /// Private key.
    Private,
    /// Public key.
    Public,
    /// Domain parameters.
    Params,
}

impl Wanted {
    /// Reads a selection.
    const fn from_selection(s: c_int) -> Self {
        if s == 0 {
            Self::Any
        } else if s & SELECT_PRIVATE_KEY != 0 {
            Self::Private
        } else if s & SELECT_PUBLIC_KEY != 0 {
            Self::Public
        } else {
            Self::Params
        }
    }

    /// Is `part` asked for?
    fn includes(self, part: Self) -> bool {
        self == Self::Any || self == part
    }
}

/// Key types a context decodes.
enum Decoders {
    /// None (`OSSL_DECODER_CTX_new`, unknown type or input form).
    None,
    /// None: the type is prohibited (name, for the refusal text).
    Prohibited(String),
    /// Any type of the base.
    Any,
    /// One type of the base.
    One(CString),
}

/// `OSSL_DECODER_CTX`.
pub struct DecoderCtx {
    /// Types decoded.
    decoders: Decoders,
    /// Input form.
    input: Input,
    /// `OSSL_KEYMGMT_SELECT_*`.
    selection: c_int,
    /// Created for a key: input and selection can no longer change.
    frozen: bool,
    /// Where the key goes (`EVP_PKEY **` of the caller, may be null).
    out: *mut *mut EvpPkey,
    /// Passphrase of encrypted keys.
    passphrase: Passphrase,
    /// Opt-in of the property query for experimental key types
    /// (decisions.md §1.36).
    experimental: Option<&'static CStr>,
}

impl DecoderCtx {
    /// Context with the given decoders.
    const fn new(decoders: Decoders, input: Input) -> Self {
        Self {
            decoders,
            input,
            selection: 0,
            frozen: false,
            out: core::ptr::null_mut(),
            passphrase: Passphrase::None,
            experimental: None,
        }
    }

    /// Can the context decode something? The reason why not is recorded.
    fn ready(&self) -> bool {
        match &self.decoders {
            Decoders::Any | Decoders::One(_) => true,
            Decoders::Prohibited(n) => {
                pem::policy(FROM_BIO, n, n);
                false
            }
            Decoders::None => {
                raise!(
                    lib::DECODER,
                    R_DECODER_NOT_FOUND,
                    FROM_BIO,
                    "No decoders were found. For standard decoders you need at least one of the default or base providers available. Did you forget to load them?"
                );
                false
            }
        }
    }

    /// Passphrase of an encrypted key, or `None` after recording the error.
    fn ask(&self) -> Option<SecretBytes> {
        let pw = match &self.passphrase {
            Passphrase::Explicit(p) => Some(p.duplicate()),
            Passphrase::PemCb(cb, u) => {
                // SAFETY: callback and data given together by the application
                // (`OSSL_DECODER_CTX_set_pem_password_cb` contract), callback
                // non-null: valid until the context is freed or changed.
                let r = unsafe { pem::ask(*cb, *u, 0) };
                if r.is_err() {
                    pem::passphrase_cancelled(c"ossl_epki2pki_der_decode");
                    return None;
                }
                r.ok()
            }
            Passphrase::Ui(m, d) => ui::passphrase(*m, *d, None).ok(),
            Passphrase::None => {
                raise!(
                    lib::CRYPTO,
                    reason::PASSED_INVALID_ARGUMENT,
                    c"ossl_pw_get_passphrase",
                    "No password method specified"
                );
                None
            }
        };
        if pw.is_none() {
            raise!(
                lib::PROV,
                PROV_R_UNABLE_TO_GET_PASSPHRASE,
                c"ossl_epki2pki_der_decode"
            );
        }
        pw
    }

    /// Encrypted PKCS#8 key.
    fn encrypted(&self, der: &[u8]) -> Block {
        self.ask()
            .map_or(Block::Stop, |pw| pem::decode_encrypted(der, &pw, FROM_BIO))
    }

    /// Prohibited object met: refused with the policy text if the context
    /// accepts any type, else simply not of the type looked for.
    fn prohibited(&self, name: &str) -> Block {
        if matches!(self.decoders, Decoders::Any) {
            pem::policy(FROM_BIO, name, name);
            return Block::Stop;
        }
        Block::Skip
    }

    /// Decodes one PEM block.
    fn block(&self, b: &PemBlock<'_>) -> Block {
        let want = Wanted::from_selection(self.selection);
        let of = |part| want.includes(part);
        match b.label() {
            Label::EncryptedPrivateKey if of(Wanted::Private) => match b.decode_secret() {
                Ok(der) => self.encrypted(der.expose_secret()),
                Err(_) => Block::Skip,
            },
            Label::DsaPrivateKey if of(Wanted::Private) => self.prohibited("DSA"),
            Label::PrivateKey | Label::RsaPrivateKey | Label::EcPrivateKey
                if of(Wanted::Private) =>
            {
                // SAFETY: no callback nor data: not an encrypted PKCS#8
                // block, and traditional encryption is refused before any
                // passphrase is asked.
                unsafe { pem::decode_private(b, None, core::ptr::null_mut(), FROM_BIO, 1) }
            }
            Label::PublicKey | Label::RsaPublicKey if of(Wanted::Public) => {
                pem::decode_public(b, FROM_BIO)
            }
            Label::EcParameters if of(Wanted::Params) => {
                b.decode_public().map_or(Block::Skip, |d| params(&d))
            }
            Label::DhParameters | Label::X942DhParameters if of(Wanted::Params) => {
                self.prohibited("DH")
            }
            Label::DsaParameters if of(Wanted::Params) => self.prohibited("DSA"),
            _ => Block::Skip,
        }
    }

    /// Decodes one DER element.
    fn element(&self, der: &[u8]) -> Block {
        let want = Wanted::from_selection(self.selection);
        if want.includes(Wanted::Private) {
            if EncryptedPrivateKeyInfo::parse(der).is_ok() {
                return self.encrypted(der);
            }
            match pem::decode_private_der(der, Typed::Auto, FROM_BIO) {
                Ok(k) => return pem::private_to_pkey(k, FROM_BIO),
                Err(true) => return Block::Stop,
                Err(false) => {}
            }
        }
        if want.includes(Wanted::Public) {
            match PublicKey::from_der(der) {
                Ok(k) => return pem::public_to_pkey(k, FROM_BIO),
                Err(e) if pem::policy_error(FROM_BIO, "", &e) => return Block::Stop,
                Err(_) => {}
            }
            // Bare `RSAPublicKey`: a guess (two INTEGERs), so its refusals
            // are not reported.
            if let Ok(k) = pkcs1::decode_public(der) {
                return pem::public_to_pkey(PublicKey::Rsa(k), FROM_BIO);
            }
        }
        if want.includes(Wanted::Params) {
            return params(der);
        }
        Block::Skip
    }

    /// Decodes the first object of `input`: bytes read, and the key (`None`
    /// after recording the error).
    fn decode(&self, input: &[u8]) -> (usize, Option<*mut EvpPkey>) {
        // SAFETY: null or a static C string.
        let _experimental = unsafe {
            crate::pkey::experimental_scope(
                self.experimental.map_or(core::ptr::null(), CStr::as_ptr),
            )
        };
        let mut used = input.len();
        let mut r = Block::Skip;
        let pem_block = match self.input {
            Input::Der => None,
            _ => fpem::parse(input).ok(),
        };
        if let Some((b, after)) = pem_block {
            used = input.len().saturating_sub(after.len());
            r = self.block(&b);
        } else if self.input != Input::Pem
            && let Some(n) = pem::tlv_len(input)
        {
            used = n;
            r = self.element(input.get(..n).unwrap_or_default());
        }
        match r {
            Block::Key(k) if self.accepts(k) => return (used, Some(k)),
            // SAFETY: key just decoded, not handed out.
            Block::Key(k) => unsafe { crate::pkey::EVP_PKEY_free(k) },
            Block::Stop => return (used, None),
            Block::Skip => {}
        }
        pem::decoder_unsupported(self.input.describe());
        (used, None)
    }

    /// Is `k` of the type looked for?
    fn accepts(&self, k: *mut EvpPkey) -> bool {
        match &self.decoders {
            Decoders::Any => true,
            // SAFETY: live key (just decoded) and valid C string.
            Decoders::One(t) => unsafe { crate::pkey::EVP_PKEY_is_a(k, t.as_ptr()) == 1 },
            Decoders::None | Decoders::Prohibited(_) => false,
        }
    }

    /// Hands `k` over to the caller of `OSSL_DECODER_CTX_new_for_pkey`. The
    /// previous value of its variable is overwritten without being freed, as
    /// OpenSSL does (it may be uninitialised).
    fn deliver(&self, k: Option<*mut EvpPkey>) -> c_int {
        let Some(k) = k else {
            return 0;
        };
        if self.out.is_null() {
            // SAFETY: key just decoded, not handed out.
            unsafe { crate::pkey::EVP_PKEY_free(k) };
            raise!(lib::DECODER, reason::PASSED_NULL_PARAMETER, FROM_BIO);
            return 0;
        }
        // SAFETY: variable of the caller, alive as long as the context
        // (`OSSL_DECODER_CTX_new_for_pkey` contract).
        unsafe { ffi::set(self.out, k) };
        1
    }
}

/// Named curve parameters (`ECParameters`).
fn params(der: &[u8]) -> Block {
    match DomainParams::ec_from_der(der) {
        Ok(DomainParams::Ec(c)) => Block::Key(crate::pkey::ec_params(c)),
        Err(e) if pem::policy_error(FROM_BIO, "", &e) => Block::Stop,
        _ => Block::Skip,
    }
}

/// Context behind `c`; a null one is recorded for `func`.
///
/// # Safety
///
/// `c`: null or a live context, not borrowed elsewhere.
unsafe fn ctx<'a>(c: *mut DecoderCtx, func: &CStr) -> Option<&'a mut DecoderCtx> {
    // SAFETY: (a)–(c) contract.
    let r = unsafe { ffi::handle_mut(c) };
    if r.is_none() {
        raise!(lib::DECODER, reason::PASSED_NULL_PARAMETER, func);
    }
    r
}

/// As [`ctx`], for a setter refused once the context is made for a key.
///
/// # Safety
///
/// See [`ctx`].
unsafe fn unfrozen<'a>(c: *mut DecoderCtx, func: &CStr) -> Option<&'a mut DecoderCtx> {
    // SAFETY: contract forwarded.
    let r = unsafe { ctx(c, func) }?;
    if r.frozen {
        raise!(lib::DECODER, reason::SHOULD_NOT_HAVE_BEEN_CALLED, func);
        return None;
    }
    Some(r)
}

/// `OSSL_DECODER_CTX_new`: context without decoder.
#[unsafe(no_mangle)]
pub extern "C" fn OSSL_DECODER_CTX_new() -> *mut DecoderCtx {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(DecoderCtx::new(Decoders::None, Input::Any))
    })
}

/// `OSSL_DECODER_CTX_free` (the passphrase is wiped).
///
/// # Safety
///
/// `c`: null or a live context, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_CTX_free(c: *mut DecoderCtx) {
    // SAFETY: ownership handed over (contract).
    ffi::guard((), || unsafe { ffi::free(c) });
}

/// `OSSL_DECODER_CTX_new_for_pkey`: context decoding a key of type
/// `keytype` (null: any) into `*pkey`. Never `NULL` for an unknown or
/// prohibited type: the context then has no decoder (see the module).
///
/// # Safety
///
/// `pkey`: null or writable for the life of the context; the strings: null
/// or C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_CTX_new_for_pkey(
    pkey: *mut *mut EvpPkey,
    input_type: *const c_char,
    _input_struct: *const c_char,
    keytype: *const c_char,
    selection: c_int,
    _libctx: *mut c_void,
    propquery: *const c_char,
) -> *mut DecoderCtx {
    ffi::guard(core::ptr::null_mut(), || {
        let input = if input_type.is_null() {
            Input::Any
        } else {
            // SAFETY: (a) non-null; (b) C string (contract), bounded read;
            // (c) read only. Too long a name has no decoder.
            Input::from_name(Some(unsafe { ffi::cstr(input_type) }.unwrap_or_default()))
        };
        // SAFETY: (a)–(c) null (gives `None`) or a C string (contract),
        // bounded read during the call.
        let name = unsafe { ffi::cstr_utf8(keytype) };
        let decoders = match name {
            None if keytype.is_null() => Decoders::Any,
            None => Decoders::None,
            Some(n) if crypto_core::policy::check_name(n).is_err() => {
                Decoders::Prohibited(n.to_owned())
            }
            Some(n) if crate::pkey::has_key_format(n) => {
                CString::new(n).map_or(Decoders::None, Decoders::One)
            }
            Some(_) => Decoders::None,
        };
        let decoders = match (input, decoders) {
            (Input::Unknown, Decoders::Any | Decoders::One(_)) => Decoders::None,
            (_, d) => d,
        };
        let mut c = DecoderCtx::new(decoders, input);
        c.selection = selection;
        c.frozen = true;
        c.out = pkey;
        // SAFETY: (a)–(c) as `keytype`.
        if unsafe { ffi::cstr(propquery) }.is_some_and(crate::pkey::propq_selects_experimental) {
            c.experimental = Some(c"opentls.experimental=yes");
        }
        ffi::into_raw(c)
    })
}

/// `OSSL_DECODER_CTX_get_num_decoders`: 0 if nothing can be decoded, else 1
/// (OpenSSL counts the decoder implementations of its providers).
///
/// # Safety
///
/// `c`: null or a live context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_CTX_get_num_decoders(c: *mut DecoderCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) null or live context (contract).
        unsafe { ffi::handle(c.cast_const()) }.map_or(0, |c| {
            c_int::from(matches!(c.decoders, Decoders::Any | Decoders::One(_)))
        })
    })
}

/// `OSSL_DECODER_CTX_set_selection` (refused on a context made for a key).
///
/// # Safety
///
/// `c`: null or a live context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_CTX_set_selection(
    c: *mut DecoderCtx,
    selection: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract.
        let Some(c) = (unsafe { unfrozen(c, c"OSSL_DECODER_CTX_set_selection") }) else {
            return 0;
        };
        c.selection = selection;
        1
    })
}

/// `OSSL_DECODER_CTX_set_input_type` (refused on a context made for a key).
///
/// # Safety
///
/// `c`: null or a live context; `input_type`: null or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_CTX_set_input_type(
    c: *mut DecoderCtx,
    input_type: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract.
        let Some(c) = (unsafe { unfrozen(c, c"OSSL_DECODER_CTX_set_input_type") }) else {
            return 0;
        };
        // SAFETY: (a)–(c) null or C string (contract), bounded read.
        c.input = Input::from_name(unsafe { ffi::cstr(input_type) });
        1
    })
}

/// `OSSL_DECODER_CTX_set_input_structure`: accepted, without effect (see
/// the module); refused on a context made for a key.
///
/// # Safety
///
/// `c`: null or a live context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_CTX_set_input_structure(
    c: *mut DecoderCtx,
    _input_structure: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract.
        let c = unsafe { unfrozen(c, c"OSSL_DECODER_CTX_set_input_structure") };
        c_int::from(c.is_some())
    })
}

/// `OSSL_DECODER_CTX_set_passphrase` (copied, wiped with the context).
///
/// # Safety
///
/// `c`: null or a live context; `kstr`: null or `klen` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_CTX_set_passphrase(
    c: *mut DecoderCtx,
    kstr: *const c_uchar,
    klen: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract.
        let Some(c) = (unsafe { ctx(c, c"OSSL_DECODER_CTX_set_passphrase") }) else {
            return 0;
        };
        // SAFETY: (a) null refused below; (b) `klen` readable bytes
        // (contract); (c) copied before returning.
        let bytes = unsafe { ffi::bytes(kstr, klen) };
        let (Some(p), false) = (bytes, kstr.is_null()) else {
            raise!(
                lib::CRYPTO,
                reason::PASSED_NULL_PARAMETER,
                c"ossl_pw_set_passphrase"
            );
            return 0;
        };
        c.passphrase = Passphrase::Explicit(SecretBytes::from_slice(p));
        1
    })
}

/// `OSSL_DECODER_CTX_set_pem_password_cb`.
///
/// # Safety
///
/// `c`: null or a live context; `cb` / `cbarg`: valid until the context is
/// freed or changed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_CTX_set_pem_password_cb(
    c: *mut DecoderCtx,
    cb: PemPasswordCb,
    cbarg: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract.
        let Some(c) = (unsafe { ctx(c, c"OSSL_DECODER_CTX_set_pem_password_cb") }) else {
            return 0;
        };
        if cb.is_none() {
            raise!(
                lib::CRYPTO,
                reason::PASSED_NULL_PARAMETER,
                c"ossl_pw_set_pem_password_cb"
            );
            return 0;
        }
        c.passphrase = Passphrase::PemCb(cb, cbarg);
        1
    })
}

/// `OSSL_DECODER_CTX_set_passphrase_ui`.
///
/// # Safety
///
/// `c`: null or a live context; `ui_method` / `ui_data`: valid until the
/// context is freed or changed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_CTX_set_passphrase_ui(
    c: *mut DecoderCtx,
    ui_method: *const UiMethod,
    ui_data: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract.
        let Some(c) = (unsafe { ctx(c, c"OSSL_DECODER_CTX_set_passphrase_ui") }) else {
            return 0;
        };
        if ui_method.is_null() {
            raise!(
                lib::CRYPTO,
                reason::PASSED_NULL_PARAMETER,
                c"ossl_pw_set_ui_method"
            );
            return 0;
        }
        c.passphrase = Passphrase::Ui(ui_method, ui_data);
        1
    })
}

/// Decodes the next object of `bp`.
///
/// # Safety
///
/// `c`: null or a live context; `bp`: null or a live BIO.
unsafe fn from_bio(c: *mut DecoderCtx, bp: *mut Bio) -> c_int {
    // SAFETY: (a)–(c) null or live BIO, exclusive for the call (contract).
    let Some(bio) = (unsafe { bio_mut(bp) }) else {
        raise!(lib::DECODER, reason::PASSED_NULL_PARAMETER, FROM_BIO);
        return 0;
    };
    // SAFETY: contract.
    let Some(c) = (unsafe { ctx(c, FROM_BIO) }) else {
        return 0;
    };
    if !c.ready() {
        return 0;
    }
    c.deliver(bio.with_input(|input| c.decode(input)).flatten())
}

/// `OSSL_DECODER_from_bio`: decodes the next object (one PEM block or DER
/// element, consumed even if it is not of the type looked for).
///
/// # Safety
///
/// `c`: null or a live context whose key variable is still alive; `bp`:
/// null or a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_from_bio(c: *mut DecoderCtx, bp: *mut Bio) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { from_bio(c, bp) })
}

/// `OSSL_DECODER_from_fp`: as [`OSSL_DECODER_from_bio`], from a stream
/// (left just after the object read).
///
/// # Safety
///
/// `c`: as [`OSSL_DECODER_from_bio`]; `fp`: null (refused) or an open
/// `FILE *`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_from_fp(c: *mut DecoderCtx, fp: *mut CFile) -> c_int {
    ffi::guard(0, || {
        if fp.is_null() {
            raise!(
                lib::DECODER,
                reason::PASSED_NULL_PARAMETER,
                c"OSSL_DECODER_from_fp"
            );
            return 0;
        }
        // SAFETY: open stream (contract), not closed by the BIO.
        let b = unsafe { crate::bio::BIO_new_fp(fp, 0) };
        // SAFETY: context (contract) and BIO just created.
        let r = unsafe { from_bio(c, b) };
        // SAFETY: BIO created above.
        unsafe { crate::bio::BIO_free(b) };
        r
    })
}

/// `OSSL_DECODER_from_data`: decodes the object at `*pdata`; on success
/// `*pdata` / `*pdata_len` move past it, on failure they do not change.
///
/// # Safety
///
/// `c`: as [`OSSL_DECODER_from_bio`]; `pdata`, `pdata_len`: null (refused)
/// or readable and writable; `*pdata`: `*pdata_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_DECODER_from_data(
    c: *mut DecoderCtx,
    pdata: *mut *const c_uchar,
    pdata_len: *mut usize,
) -> c_int {
    const FUNC: &CStr = c"OSSL_DECODER_from_data";
    ffi::guard(0, || {
        // SAFETY: (a) null gives `None`, aligned (C variable of the caller);
        // (b) one pointer readable (contract); (c) copied.
        let p = unsafe { pdata.as_ref() }
            .copied()
            .unwrap_or(core::ptr::null());
        // SAFETY: as above, for one `size_t`.
        let len = unsafe { pdata_len.as_ref() }.copied();
        let (Some(len), false) = (len, p.is_null()) else {
            raise!(lib::DECODER, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        };
        // SAFETY: contract.
        let Some(c) = (unsafe { ctx(c, FUNC) }) else {
            return 0;
        };
        // SAFETY: (a) `p` non-null; (b) `len` readable bytes (contract); (c)
        // read only during the call.
        let Some(data) = (unsafe { ffi::bytes(p, len) }) else {
            raise!(lib::DECODER, reason::PASSED_NULL_PARAMETER, FUNC);
            return 0;
        };
        if !c.ready() {
            return 0;
        }
        let (used, k) = c.decode(data);
        let r = c.deliver(k);
        if r == 1 {
            // SAFETY: `pdata` non-null and writable (contract); `used ≤ len`.
            unsafe { ffi::set(pdata, p.wrapping_add(used)) };
            // SAFETY: `pdata_len` non-null and writable (contract).
            unsafe { ffi::set(pdata_len, len.saturating_sub(used)) };
        }
        r
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_most_specific_part() {
        assert_eq!(Wanted::from_selection(0), Wanted::Any);
        assert_eq!(Wanted::from_selection(0x87), Wanted::Private);
        assert_eq!(Wanted::from_selection(0x86), Wanted::Public);
        assert_eq!(Wanted::from_selection(0x04), Wanted::Params);
        assert_eq!(Wanted::from_selection(0x80), Wanted::Params);
        assert_eq!(Wanted::from_selection(-1), Wanted::Private);
    }

    #[test]
    fn input_names() {
        assert_eq!(Input::from_name(None), Input::Any);
        assert_eq!(Input::from_name(Some(b"pem")), Input::Pem);
        assert_eq!(Input::from_name(Some(b"DER")), Input::Der);
        assert_eq!(Input::from_name(Some(b"PVK")), Input::Unknown);
    }
}
