//! Digests: `EVP_MD`, `EVP_MD_CTX`, `EVP_Digest*`, `EVP_Q_digest`.
//!
//! - `EVP_MD`s are static objects: those of the legacy constructors
//!   (`EVP_sha256()`, `EVP_get_digestbyname`) and those of `EVP_MD_fetch`,
//!   which differ as in OpenSSL by name (`SHA256` / `SHA2-256`), associated
//!   key type and announced size for SHAKE. `EVP_MD_free` and
//!   `EVP_MD_up_ref` therefore have no effect. A received pointer is used
//!   only after being recognized as one of these objects: a foreign pointer
//!   is refused without being read.
//! - SHA-1 (decisions.md §1.29, fifth §1.11 exception): `EVP_sha1()`,
//!   `EVP_MD_fetch(…, "SHA1", …)` and `EVP_get_digestbyname("sha1")` return
//!   a usable object, but **only for plain hashing** (`EVP_Digest*`,
//!   `EVP_Q_digest`, `X509_digest`, `X509_NAME_digest`,
//!   `X509_pubkey_digest`…), computed by `crypto_core::sha1_id`
//!   (`Sha1Use::CAbiDigest`). It is not a `DigestAlgorithm`: every consumer
//!   that gives the digest a security role (signature, MAC, KDF, MGF1,
//!   OAEP…) obtains it through `algorithm` / `optional`, which refuse it
//!   at use with the §1.11 policy text.
//! - A prohibited algorithm (`EVP_md5()`, `EVP_MD_fetch(…, "MD5", …)`, …)
//!   is refused with OpenSSL's error for an unavailable
//!   algorithm and the explicit policy text (`crate::err::prohibited`).
//!   `EVP_MD_fetch` and `EVP_get_digestbyname` return `NULL`; the legacy
//!   constructors (`EVP_sha1()`…) return an **unusable** non-`NULL` object
//!   (lot 8a), because `NULL` means "default digest" for
//!   `EVP_DigestSignInit`, `X509_sign`…: a request for a prohibited
//!   algorithm would otherwise be silently replaced by SHA-256. Every
//!   function receiving this object fails.
//! - Behaviours reproduced from OpenSSL 4.0: SHAKE has no default length
//!   (`EVP_DigestFinal_ex` fails without error, unless the `xoflen`
//!   parameter is given at initialization); update or finalization after
//!   finalization: `update error` / `final error`.

use core::ffi::{CStr, c_char, c_int, c_uint, c_ulong, c_void};
use std::ffi::CString;

use crypto_core::Error;
use crypto_core::digest::{DigestAlgorithm, Hasher, MAX_OUTPUT_LEN};
use crypto_core::sha1_id::{Sha1IdHasher, Sha1Use};

use crate::err::{self, lib, raise, reason};
use crate::ffi;
use crate::params::{self, OsslParam};

/// `EVP_MD_FLAG_XOF`.
const FLAG_XOF: c_ulong = 0x2;
/// `EVP_MD_FLAG_DIGALGID_ABSENT`.
const FLAG_DIGALGID_ABSENT: c_ulong = 0x8;

/// Maximum XOF output size requested at once (anti-DoS): 256 MiB.
const MAX_XOF_LEN: usize = 1 << 28;

/// Algorithm behind an `EVP_MD`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    /// General-purpose `crypto-core` digest.
    Core(DigestAlgorithm),
    /// SHA-1 for plain hashing only (decisions.md §1.29).
    Sha1,
}

/// SHA-1 block size, in bytes.
const SHA1_BLOCK_LEN: usize = 64;

/// Names of SHA-1 accepted by `EVP_MD_fetch` (OpenSSL 4.0 provider names).
const SHA1_NAMES: &[&str] = &["SHA1", "SHA-1", "SSL3-SHA1", "1.3.14.3.2.26"];

/// Additional names accepted by `EVP_get_digestbyname` (legacy object
/// table aliases of OpenSSL 4.0, which return the plain digest).
const SHA1_LEGACY_ALIASES: &[&str] = &["RSA-SHA1", "sha1WithRSAEncryption", "RSA-SHA1-2"];

impl Alg {
    /// Extendable output.
    fn is_xof(self) -> bool {
        matches!(self, Self::Core(a) if a.is_xof())
    }

    /// Block size.
    fn block_len(self) -> usize {
        match self {
            Self::Core(a) => a.block_len(),
            Self::Sha1 => SHA1_BLOCK_LEN,
        }
    }

    /// Names (`EVP_MD_is_a`, `EVP_MD_names_do_all`).
    fn names(self) -> &'static [&'static str] {
        match self {
            Self::Core(a) => a.names(),
            Self::Sha1 => SHA1_NAMES,
        }
    }

    /// Fresh hash state.
    fn state(self) -> State {
        match self {
            Self::Core(a) => State::Core(Hasher::new(a)),
            Self::Sha1 => State::Sha1(Sha1IdHasher::new(Sha1Use::CAbiDigest)),
        }
    }
}

/// Running hash state of a context.
#[derive(Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "the general-purpose state is the common case; boxing it would add an allocation per digest"
)]
enum State {
    /// General-purpose digest (state wiped on drop by `crypto-core`).
    Core(Hasher),
    /// SHA-1, plain hashing (decisions.md §1.29).
    Sha1(Sha1IdHasher),
}

impl State {
    /// Feeds data.
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Core(h) => h.update(data),
            Self::Sha1(h) => h.update(data),
        }
    }

    /// Fixed-size output.
    fn finalize(self) -> Option<Vec<u8>> {
        match self {
            Self::Core(h) => {
                let mut out = [0u8; MAX_OUTPUT_LEN];
                let n = h.finalize_into(&mut out).ok()?;
                Some(out.get(..n)?.to_vec())
            }
            Self::Sha1(h) => Some(h.finalize().to_vec()),
        }
    }
}

/// A digest algorithm (`EVP_MD`), static object.
pub struct EvpMd {
    /// Algorithm.
    alg: Alg,
    /// Name returned by `EVP_MD_get0_name`.
    name: &'static CStr,
    /// Description (`EVP_MD_get0_description`).
    desc: &'static CStr,
    /// NID (`EVP_MD_get_type`).
    nid: c_int,
    /// NID of the associated RSA signature (`EVP_MD_get_pkey_type`).
    pkey: c_int,
    /// Announced size (`EVP_MD_get_size`).
    size: c_int,
    /// Legacy object (`EVP_sha256()`): without a provider, it does not list
    /// its names (`EVP_MD_names_do_all`), as in OpenSSL.
    legacy: bool,
}

/// Description shared by both variants of an algorithm.
struct Info {
    /// Algorithm.
    alg: DigestAlgorithm,
    /// Legacy name (`EVP_sha256()`).
    legacy: &'static CStr,
    /// Canonical `EVP_MD_fetch` name.
    fetched: &'static CStr,
    /// Description.
    desc: &'static CStr,
    /// NID.
    nid: c_int,
    /// NID of the associated RSA signature (legacy object only).
    pkey: c_int,
    /// Size announced by the legacy object (SHAKE: 16 / 32).
    legacy_size: c_int,
}

/// The core-set algorithms (values taken from OpenSSL 4.0.3).
const INFOS: [Info; 8] = [
    Info {
        alg: DigestAlgorithm::Sha256,
        legacy: c"SHA256",
        fetched: c"SHA2-256",
        desc: c"sha256",
        nid: 672,
        pkey: 668,
        legacy_size: 32,
    },
    Info {
        alg: DigestAlgorithm::Sha384,
        legacy: c"SHA384",
        fetched: c"SHA2-384",
        desc: c"sha384",
        nid: 673,
        pkey: 669,
        legacy_size: 48,
    },
    Info {
        alg: DigestAlgorithm::Sha512,
        legacy: c"SHA512",
        fetched: c"SHA2-512",
        desc: c"sha512",
        nid: 674,
        pkey: 670,
        legacy_size: 64,
    },
    Info {
        alg: DigestAlgorithm::Sha3_256,
        legacy: c"SHA3-256",
        fetched: c"SHA3-256",
        desc: c"sha3-256",
        nid: 1097,
        pkey: 1117,
        legacy_size: 32,
    },
    Info {
        alg: DigestAlgorithm::Sha3_384,
        legacy: c"SHA3-384",
        fetched: c"SHA3-384",
        desc: c"sha3-384",
        nid: 1098,
        pkey: 1118,
        legacy_size: 48,
    },
    Info {
        alg: DigestAlgorithm::Sha3_512,
        legacy: c"SHA3-512",
        fetched: c"SHA3-512",
        desc: c"sha3-512",
        nid: 1099,
        pkey: 1119,
        legacy_size: 64,
    },
    Info {
        alg: DigestAlgorithm::Shake128,
        legacy: c"SHAKE128",
        fetched: c"SHAKE-128",
        desc: c"shake128",
        nid: 1100,
        pkey: 0,
        legacy_size: 16,
    },
    Info {
        alg: DigestAlgorithm::Shake256,
        legacy: c"SHAKE256",
        fetched: c"SHAKE-256",
        desc: c"shake256",
        nid: 1101,
        pkey: 0,
        legacy_size: 32,
    },
];

/// `EVP_MD` object of a description: legacy or from `fetch`.
const fn make(i: &Info, legacy: bool) -> EvpMd {
    EvpMd {
        alg: Alg::Core(i.alg),
        name: if legacy { i.legacy } else { i.fetched },
        desc: i.desc,
        nid: i.nid,
        pkey: if legacy { i.pkey } else { 0 },
        size: if legacy || !i.alg.is_xof() {
            i.legacy_size
        } else {
            0
        },
        legacy,
    }
}

/// Builds the 8 objects of a variant.
const fn table(legacy: bool) -> [EvpMd; 8] {
    [
        make(&INFOS[0], legacy),
        make(&INFOS[1], legacy),
        make(&INFOS[2], legacy),
        make(&INFOS[3], legacy),
        make(&INFOS[4], legacy),
        make(&INFOS[5], legacy),
        make(&INFOS[6], legacy),
        make(&INFOS[7], legacy),
    ]
}

/// Objects of the legacy constructors (`EVP_sha256()`, …).
static LEGACY: [EvpMd; 8] = table(true);
/// Objects returned by `EVP_MD_fetch`.
static FETCHED: [EvpMd; 8] = table(false);

/// `EVP_sha1()` object (values of OpenSSL 4.0: NID 64, signature NID 65).
static SHA1_LEGACY: EvpMd = EvpMd {
    alg: Alg::Sha1,
    name: c"SHA1",
    desc: c"sha1",
    nid: 64,
    pkey: 65,
    size: 20,
    legacy: true,
};

/// `EVP_MD_fetch(…, "SHA1", …)` object.
static SHA1_FETCHED: EvpMd = EvpMd {
    alg: Alg::Sha1,
    name: c"SHA1",
    desc: c"sha1",
    nid: 64,
    pkey: 0,
    size: 20,
    legacy: false,
};

/// Recognizes an OpenTLS `EVP_MD` by its address, without reading it.
fn known(p: *const EvpMd) -> Option<&'static EvpMd> {
    LEGACY
        .iter()
        .chain(FETCHED.iter())
        .chain([&SHA1_LEGACY, &SHA1_FETCHED])
        .find(|m| core::ptr::eq(*m, p))
}

/// SHA-1 name (`legacy`: also the aliases of `EVP_get_digestbyname`).
fn is_sha1_name(n: &str, legacy: bool) -> bool {
    let aliases: &[&str] = if legacy { SHA1_LEGACY_ALIASES } else { &[] };
    SHA1_NAMES
        .iter()
        .chain(aliases)
        .any(|x| x.eq_ignore_ascii_case(n))
}

/// Object of an algorithm in a variant.
/// Canonical name of a digest (the `EVP_MD_fetch` one, e.g. `SHA2-256`).
pub(crate) fn fetched_name(alg: DigestAlgorithm) -> &'static CStr {
    object(alg, false).map_or(c"", |m| m.name)
}

/// Object of an algorithm in a variant.
fn object(alg: DigestAlgorithm, legacy: bool) -> Option<&'static EvpMd> {
    let t = if legacy { &LEGACY } else { &FETCHED };
    t.iter().find(|m| m.alg == Alg::Core(alg))
}

impl EvpMd {
    /// `EVP_MD_get_flags`.
    fn flags(&self) -> c_ulong {
        if self.alg.is_xof() {
            FLAG_XOF | FLAG_DIGALGID_ABSENT
        } else {
            FLAG_DIGALGID_ABSENT
        }
    }

    /// C pointer.
    fn as_ptr(&'static self) -> *const EvpMd {
        self
    }
}

/// Names known to OpenSSL 4.0 but absent from OpenTLS without being prohibited.
const NOT_PROVIDED: &[&str] = &["NULL", "MD-NULL", "WHIRLPOOL"];

/// Resolves a name for `EVP_MD_fetch` / `EVP_Q_digest`, recording OpenSSL's
/// error on failure.
///
/// # Safety
///
/// `name` and `props` must be null or valid C strings.
unsafe fn fetch(
    libctx: *mut c_void,
    name: *const c_char,
    props: *const c_char,
) -> Option<&'static EvpMd> {
    const FUNC: &CStr = c"inner_evp_generic_fetch";
    // SAFETY: valid C strings or null (contract).
    let n = unsafe { ffi::cstr_utf8(name) };
    // SAFETY: (a)–(b) `props`: null (refused) or a NUL-terminated C string (C
    // contract), read at most up to the `ffi` bound; (c) read only during the
    // call.
    let p = unsafe { ffi::cstr(props) };
    if let Some(n) = n {
        if is_sha1_name(n, false) {
            return Some(&SHA1_FETCHED);
        }
        match DigestAlgorithm::from_name(n) {
            Ok(alg) => return object(alg, false),
            Err(e @ Error::Prohibited { .. }) => {
                err::prohibited(FUNC, n, &e);
                return None;
            }
            Err(_) if NOT_PROVIDED.iter().any(|x| x.eq_ignore_ascii_case(n)) => {
                err::not_provided(FUNC, n);
                return None;
            }
            Err(_) => {}
        }
    }
    // OpenSSL's message for an unknown algorithm, verbatim.
    let ctx = if libctx.is_null() {
        "Global default library context"
    } else {
        "Non-default library context"
    };
    let props = p.map_or_else(|| "<null>".into(), String::from_utf8_lossy);
    let name = n.unwrap_or("<null>");
    raise!(
        lib::EVP,
        reason::UNSUPPORTED,
        FUNC,
        &format!("{ctx}, Algorithm ({name} : 0), Properties ({props})")
    );
    None
}

/// `EVP_MD_fetch`: algorithm by name (case-insensitive, aliases and OIDs
/// included). `libctx` and `properties` do not affect the choice (single
/// provider).
///
/// # Safety
///
/// `algorithm` and `properties` must be null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_fetch(
    libctx: *mut c_void,
    algorithm: *const c_char,
    properties: *const c_char,
) -> *mut EvpMd {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `libctx`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { fetch(libctx, algorithm, properties) }
            .map_or(core::ptr::null_mut(), |m| m.as_ptr().cast_mut())
    })
}

/// `EVP_MD_do_all_provided` callback.
pub type MdCb = unsafe extern "C" fn(*mut EvpMd, *mut c_void);

/// `EVP_MD_do_all_provided`: calls `f` for each provided digest (the
/// `EVP_MD_fetch` objects, single provider; `libctx` has no effect).
/// Prohibited and retired algorithms are not listed.
///
/// # Safety
///
/// `f` must be null or a valid function; `arg` is passed to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_do_all_provided(
    _libctx: *mut c_void,
    f: Option<MdCb>,
    arg: *mut c_void,
) {
    ffi::guard((), || {
        let Some(f) = f else {
            return;
        };
        for m in &FETCHED {
            // SAFETY: static object pointer (never written through: every
            // function receiving it reads only); `f` valid (contract).
            unsafe { f(m.as_ptr().cast_mut(), arg) };
        }
    })
}

/// `EVP_default_properties_is_fips_enabled`: 0, the FIPS provider and the
/// `fips=yes` property do not exist in OpenTLS (single built-in provider).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_default_properties_is_fips_enabled(_libctx: *mut c_void) -> c_int {
    ffi::guard(0, || 0)
}

/// `EVP_get_digestbyname`: legacy object, `NULL` without error if the name
/// is unknown (as OpenSSL); `NULL` with the policy text if prohibited.
///
/// # Safety
///
/// `name` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_get_digestbyname(name: *const c_char) -> *const EvpMd {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: valid C string or null (contract).
        let Some(n) = (unsafe { ffi::cstr_utf8(name) }) else {
            return core::ptr::null();
        };
        if is_sha1_name(n, true) {
            return SHA1_LEGACY.as_ptr();
        }
        match DigestAlgorithm::from_name(n) {
            Ok(alg) => object(alg, true).map_or(core::ptr::null(), EvpMd::as_ptr),
            Err(e @ Error::Prohibited { .. }) => {
                err::prohibited(c"EVP_get_digestbyname", n, &e);
                core::ptr::null()
            }
            Err(_) => core::ptr::null(),
        }
    })
}

/// Declares the legacy constructors (`EVP_sha256()`, …).
macro_rules! legacy {
    ($($(#[$d:meta])* $name:ident => $alg:ident;)+) => {$(
        $(#[$d])*
        #[unsafe(no_mangle)]
        pub extern "C" fn $name() -> *const EvpMd {
            crate::ffi::guard(core::ptr::null(), || {
                object(DigestAlgorithm::$alg, true).map_or(core::ptr::null(), EvpMd::as_ptr)
            })
        }
    )+};
}

legacy! {
    /// `EVP_sha256`.
    EVP_sha256 => Sha256;
    /// `EVP_sha384`.
    EVP_sha384 => Sha384;
    /// `EVP_sha512`.
    EVP_sha512 => Sha512;
    /// `EVP_sha3_256`.
    EVP_sha3_256 => Sha3_256;
    /// `EVP_sha3_384`.
    EVP_sha3_384 => Sha3_384;
    /// `EVP_sha3_512`.
    EVP_sha3_512 => Sha3_512;
    /// `EVP_shake128`.
    EVP_shake128 => Shake128;
    /// `EVP_shake256`.
    EVP_shake256 => Shake256;
}

/// `EVP_sha1`: usable for plain hashing only (decisions.md §1.29); refused
/// at use by signature, MAC and KDF consumers (`algorithm`).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_sha1() -> *const EvpMd {
    ffi::guard(core::ptr::null(), || SHA1_LEGACY.as_ptr())
}

/// Object returned by the refused legacy constructors: unknown to
/// [`known`], hence refused by every function receiving it.
static REFUSED: EvpMd = EvpMd {
    alg: Alg::Core(DigestAlgorithm::Sha256),
    name: c"UNDEF",
    desc: c"digest refused by the OpenTLS security policy",
    nid: 0,
    pkey: 0,
    size: -1,
    legacy: true,
};

/// Unusable object for refused digests, without recording an error
/// (`X509_REQ_to_X509`, which signs with MD5 as OpenSSL).
pub(crate) const fn refused_object() -> *const EvpMd {
    &raw const REFUSED
}

/// Legacy constructor of a refused algorithm: unusable object
/// ([`REFUSED`]) and explicit text (policy, or outside the core set).
pub(crate) fn refused(func: &CStr, name: &str) -> *const EvpMd {
    match crypto_core::policy::check_name(name) {
        Err(e) => err::prohibited(func, name, &e),
        Ok(()) => err::not_provided(func, name),
    }
    &raw const REFUSED
}

/// Declares the refused legacy constructors.
macro_rules! refused {
    ($($name:ident => $alg:literal;)+) => {$(
        #[doc = concat!("`", stringify!($name), "`: refused (unusable object, explicit error).")]
        #[unsafe(no_mangle)]
        pub extern "C" fn $name() -> *const EvpMd {
            ffi::guard(core::ptr::null(), || refused(
                // `stringify!` contains no NUL.
                CString::new(stringify!($name)).as_deref().unwrap_or(c"EVP_MD"),
                $alg,
            ))
        }
    )+};
}

refused! {
    EVP_md4 => "MD4";
    EVP_md5 => "MD5";
    EVP_md5_sha1 => "MD5-SHA1";
    EVP_sha224 => "SHA224";
    EVP_sha512_224 => "SHA512-224";
    EVP_sha512_256 => "SHA512-256";
    EVP_sha3_224 => "SHA3-224";
    EVP_ripemd160 => "RIPEMD160";
    EVP_blake2b512 => "BLAKE2B-512";
    EVP_blake2s256 => "BLAKE2S-256";
    EVP_whirlpool => "WHIRLPOOL";
    EVP_md_null => "MD-NULL";
}

/// `EVP_MD_get_size`: digest size; `-1` and an error if `md` is null or
/// unknown.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_get_size(md: *const EvpMd) -> c_int {
    crate::ffi::guard(0, || {
        known(md).map_or_else(
            || {
                raise!(
                    lib::EVP,
                    reason::EVP_MESSAGE_DIGEST_IS_NULL,
                    c"EVP_MD_get_size"
                );
                -1
            },
            |m| m.size,
        )
    })
}

/// `EVP_MD_get_block_size`: block size; `-1` and an error if `md` is null
/// or unknown.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_get_block_size(md: *const EvpMd) -> c_int {
    crate::ffi::guard(0, || {
        known(md).map_or_else(
            || {
                raise!(
                    lib::EVP,
                    reason::EVP_MESSAGE_DIGEST_IS_NULL,
                    c"EVP_MD_get_block_size"
                );
                -1
            },
            |m| c_int::try_from(m.alg.block_len()).unwrap_or(-1),
        )
    })
}

/// `EVP_MD_get_type`: NID (`NID_undef` = 0 if unknown).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_get_type(md: *const EvpMd) -> c_int {
    crate::ffi::guard(0, || known(md).map_or(0, |m| m.nid))
}

/// `EVP_MD_get_pkey_type`: NID of the associated RSA signature (legacy
/// objects), 0 otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_get_pkey_type(md: *const EvpMd) -> c_int {
    crate::ffi::guard(0, || known(md).map_or(0, |m| m.pkey))
}

/// `EVP_MD_get_flags`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_get_flags(md: *const EvpMd) -> c_ulong {
    crate::ffi::guard(0, || known(md).map_or(0, EvpMd::flags))
}

/// `EVP_MD_xof`: 1 for SHAKE.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_xof(md: *const EvpMd) -> c_int {
    crate::ffi::guard(0, || known(md).map_or(0, |m| c_int::from(m.alg.is_xof())))
}

/// `EVP_MD_get0_name`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_get0_name(md: *const EvpMd) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        known(md).map_or(core::ptr::null(), |m| m.name.as_ptr())
    })
}

/// `EVP_MD_get0_description`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_get0_description(md: *const EvpMd) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        known(md).map_or(core::ptr::null(), |m| m.desc.as_ptr())
    })
}

/// `EVP_MD_is_a`: 1 if `name` designates the algorithm of `md`.
///
/// # Safety
///
/// `name` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_is_a(md: *const EvpMd, name: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: valid C string or null (contract).
        let (Some(m), Some(n)) = (known(md), unsafe { ffi::cstr_utf8(name) }) else {
            return 0;
        };
        if m.legacy {
            // Legacy object (no provider): OpenSSL compares with the object
            // table names only (short name, long name, OID).
            let oid = n.bytes().all(|b| b.is_ascii_digit() || b == b'.');
            return c_int::from(
                m.name.to_bytes().eq_ignore_ascii_case(n.as_bytes())
                    || m.desc.to_bytes().eq_ignore_ascii_case(n.as_bytes())
                    || (oid && m.alg.names().contains(&n)),
            );
        }
        c_int::from(m.alg.names().iter().any(|x| x.eq_ignore_ascii_case(n)))
    })
}

/// `EVP_MD_names_do_all` callback.
pub type NameCb = unsafe extern "C" fn(*const c_char, *mut c_void);

/// `EVP_MD_names_do_all`: calls `f` for each name of the algorithm.
///
/// # Safety
///
/// `f` must be a valid function; `data` is passed to it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_names_do_all(
    md: *const EvpMd,
    f: Option<NameCb>,
    data: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        let (Some(m), Some(f)) = (known(md), f) else {
            return 0;
        };
        if m.legacy {
            return 1;
        }
        for n in m.alg.names() {
            if let Ok(c) = CString::new(*n) {
                // SAFETY: `c` is a valid C string during the call; `f`
                // valid (contract).
                unsafe { f(c.as_ptr(), data) };
            }
        }
        1
    })
}

/// `EVP_MD_up_ref`: static objects, 1.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_up_ref(_md: *mut EvpMd) -> c_int {
    crate::ffi::guard(0, || 1)
}

/// `EVP_MD_free`: static objects, no effect.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_free(_md: *mut EvpMd) {
    crate::ffi::guard((), || {})
}

// ---------------------------------------------------------------------------
// Contexts.
// ---------------------------------------------------------------------------

/// Digest context (`EVP_MD_CTX`). The hash state is wiped on free by
/// `crypto-core`.
#[derive(Clone, Default)]
pub struct EvpMdCtx {
    /// Algorithm set at initialization.
    md: Option<&'static EvpMd>,
    /// Current state (`None`: not initialized or finalized).
    state: Option<State>,
    /// Finalized (`EVP_MD_CTX_FLAG_FINALISED`).
    finalized: bool,
    /// XOF output length set by the `xoflen` parameter.
    xoflen: Option<usize>,
    /// Caller's `EVP_MD_CTX_FLAG_*` flags.
    flags: c_int,
    /// Signature or verification in progress (`EVP_DigestSignInit`…).
    sig: Option<crate::pkey::SigState>,
}

impl EvpMdCtx {
    /// Resets the context for a signature or a verification.
    pub(crate) fn reset_for_signature(&mut self, st: crate::pkey::SigState) {
        *self = Self {
            sig: Some(st),
            ..Self::default()
        };
    }

    /// Signature state, if any.
    pub(crate) fn signature_mut(&mut self) -> Option<&mut crate::pkey::SigState> {
        self.sig.as_mut()
    }
}

/// `EVP_MD_CTX_new`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_MD_CTX_new() -> *mut EvpMdCtx {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(EvpMdCtx::default()))
}

/// `EVP_MD_CTX_free`: frees (and wipes) the context; nothing if null.
///
/// # Safety
///
/// `ctx` must be null or come from `EVP_MD_CTX_new` / `EVP_MD_CTX_dup`, not
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_free(ctx: *mut EvpMdCtx) {
    // SAFETY: (a)–(b) `ctx`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(ctx) });
}

/// `EVP_MD_CTX_reset`: resets the context to new; 1.
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_reset(ctx: *mut EvpMdCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ffi::handle_mut(ctx) } {
            *c = EvpMdCtx::default();
        }
        1
    })
}

/// `EVP_MD_CTX_copy_ex`: `out` becomes a copy of `in` (even uninitialized,
/// as OpenSSL 4.0).
///
/// # Safety
///
/// `out` and `in_` must be valid contexts (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_copy_ex(out: *mut EvpMdCtx, in_: *const EvpMdCtx) -> c_int {
    ffi::guard(0, || {
        if core::ptr::eq(out, in_) {
            return c_int::from(!out.is_null());
        }
        // SAFETY: valid, distinct contexts (tested above).
        let (Some(o), Some(i)) = (unsafe { ffi::handle_mut(out) }, unsafe { ffi::handle(in_) })
        else {
            raise!(
                lib::EVP,
                reason::PASSED_NULL_PARAMETER,
                c"EVP_MD_CTX_copy_ex"
            );
            return 0;
        };
        o.clone_from(i);
        1
    })
}

/// `EVP_MD_CTX_copy`: like `EVP_MD_CTX_copy_ex`.
///
/// # Safety
///
/// See `EVP_MD_CTX_copy_ex`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_copy(out: *mut EvpMdCtx, in_: *const EvpMdCtx) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_MD_CTX_copy_ex`.
        unsafe { EVP_MD_CTX_copy_ex(out, in_) }
    })
}

/// `EVP_MD_CTX_dup`: new context, copy of `in`.
///
/// # Safety
///
/// `in_` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_dup(in_: *const EvpMdCtx) -> *mut EvpMdCtx {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `in_`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { ffi::handle(in_) } {
            Some(i) => ffi::into_raw(i.clone()),
            None => {
                raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, c"EVP_MD_CTX_dup");
                core::ptr::null_mut()
            }
        }
    })
}

/// Algorithm of a context (`NULL` if not initialized).
///
/// # Safety
///
/// `ctx` must be null or a valid context.
unsafe fn ctx_md(ctx: *const EvpMdCtx) -> *const EvpMd {
    // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(ctx) }
        .and_then(|c| c.md)
        .map_or(core::ptr::null(), EvpMd::as_ptr)
}

/// `EVP_MD_CTX_get0_md`.
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_get0_md(ctx: *const EvpMdCtx) -> *const EvpMd {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `ctx_md`.
    ffi::guard(core::ptr::null(), || unsafe { ctx_md(ctx) })
}

/// `EVP_MD_CTX_md` (old name of `EVP_MD_CTX_get0_md`).
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_md(ctx: *const EvpMdCtx) -> *const EvpMd {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `ctx_md`.
    ffi::guard(core::ptr::null(), || unsafe { ctx_md(ctx) })
}

/// `EVP_MD_CTX_get1_md` (static objects: no reference count).
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_get1_md(ctx: *mut EvpMdCtx) -> *mut EvpMd {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `ctx_md`.
    ffi::guard(core::ptr::null_mut(), || unsafe { ctx_md(ctx) }.cast_mut())
}

/// `EVP_MD_CTX_get_size_ex`: output size (`xoflen` for SHAKE, `-1` if not
/// set).
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_get_size_ex(ctx: *const EvpMdCtx) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let c = unsafe { ffi::handle(ctx) };
        let Some((m, xoflen)) = c.and_then(|c| c.md.map(|m| (m, c.xoflen))) else {
            raise!(
                lib::EVP,
                reason::EVP_MESSAGE_DIGEST_IS_NULL,
                c"EVP_MD_get_size"
            );
            return -1;
        };
        if m.alg.is_xof() {
            xoflen.and_then(|l| c_int::try_from(l).ok()).unwrap_or(-1)
        } else {
            m.size
        }
    })
}

/// `EVP_MD_CTX_set_flags`.
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_set_flags(ctx: *mut EvpMdCtx, flags: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ffi::handle_mut(ctx) } {
            c.flags |= flags;
        }
    })
}

/// `EVP_MD_CTX_clear_flags`.
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_clear_flags(ctx: *mut EvpMdCtx, flags: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ffi::handle_mut(ctx) } {
            c.flags &= !flags;
        }
    })
}

/// `EVP_MD_CTX_test_flags`.
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_MD_CTX_test_flags(ctx: *const EvpMdCtx, flags: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ffi::handle(ctx) }.map_or(0, |c| c.flags & flags)
    })
}

/// `EVP_DigestInit_ex2`: null `md` reuses the context's algorithm;
/// recognized parameter: `xoflen` (SHAKE).
///
/// # Safety
///
/// `ctx` must be null or a valid context; `params` null or a terminated
/// `OSSL_PARAM` array.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestInit_ex2(
    ctx: *mut EvpMdCtx,
    md: *const EvpMd,
    params: *const OsslParam,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            raise!(
                lib::EVP,
                reason::PASSED_NULL_PARAMETER,
                c"EVP_DigestInit_ex2"
            );
            return 0;
        };
        let m = if md.is_null() {
            c.md
        } else {
            let k = known(md);
            if k.is_none() {
                raise!(
                    lib::EVP,
                    reason::PASSED_INVALID_ARGUMENT,
                    c"evp_md_init_internal"
                );
                return 0;
            }
            k
        };
        let Some(m) = m else {
            raise!(lib::EVP, reason::EVP_NO_DIGEST_SET, c"evp_md_init_internal");
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `parse`.
        let Some(ps) = (unsafe { params::parse(params) }) else {
            raise!(
                lib::EVP,
                reason::PASSED_INVALID_ARGUMENT,
                c"evp_md_init_internal"
            );
            return 0;
        };
        let mut xoflen = None;
        for p in &ps {
            if p.key == b"xoflen" {
                match p.as_usize() {
                    Some(v) if m.alg.is_xof() => xoflen = Some(v),
                    _ => {
                        raise!(
                            lib::EVP,
                            reason::PASSED_INVALID_ARGUMENT,
                            c"evp_md_init_internal"
                        );
                        return 0;
                    }
                }
            }
        }
        *c = EvpMdCtx {
            md: Some(m),
            state: Some(m.alg.state()),
            finalized: false,
            xoflen,
            flags: c.flags,
            sig: None,
        };
        1
    })
}

/// `EVP_DigestInit_ex` (`impl`: engine, must be null in 4.0; ignored).
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestInit_ex(
    ctx: *mut EvpMdCtx,
    md: *const EvpMd,
    _impl: *mut c_void,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_DigestInit_ex2`.
        unsafe { EVP_DigestInit_ex2(ctx, md, core::ptr::null()) }
    })
}

/// `EVP_DigestInit`: reset then `EVP_DigestInit_ex`.
///
/// # Safety
///
/// `ctx` must be null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestInit(ctx: *mut EvpMdCtx, md: *const EvpMd) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_MD_CTX_reset`.
        unsafe {
            EVP_MD_CTX_reset(ctx);
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_DigestInit_ex2`.
        unsafe { EVP_DigestInit_ex2(ctx, md, core::ptr::null()) }
    })
}

/// `EVP_DigestUpdate`: `cnt == 0` always succeeds; uninitialized or
/// finalized context: `update error`.
///
/// # Safety
///
/// `ctx` must be null or a valid context; `d` readable over `cnt` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestUpdate(
    ctx: *mut EvpMdCtx,
    d: *const c_void,
    cnt: usize,
) -> c_int {
    ffi::guard(0, || {
        if cnt == 0 {
            return 1;
        }
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let state = unsafe { ffi::handle_mut(ctx) }.and_then(|c| c.state.as_mut());
        let Some(h) = state else {
            raise!(lib::EVP, reason::EVP_UPDATE_ERROR, c"EVP_DigestUpdate");
            return 0;
        };
        // SAFETY: `d` valid over `cnt` bytes (contract).
        let Some(data) = (unsafe { ffi::bytes(d.cast(), cnt) }) else {
            raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, c"EVP_DigestUpdate");
            return 0;
        };
        h.update(data);
        1
    })
}

/// Finishes the computation: `Ok(output)`, `Err(true)` if an error was
/// recorded, `Err(false)` for a silent failure (as OpenSSL).
fn finish(c: &mut EvpMdCtx, func: &CStr) -> Result<Vec<u8>, bool> {
    let Some(m) = c.md else { return Err(false) };
    if c.finalized {
        raise!(lib::EVP, reason::EVP_FINAL_ERROR, func);
        return Err(true);
    }
    if m.alg.is_xof() && c.xoflen.is_none() {
        return Err(false);
    }
    let h = c.state.take().ok_or(false)?;
    c.finalized = true;
    match (h, c.xoflen) {
        (State::Core(h), Some(len)) => xof(h, len, func),
        (h, _) => h.finalize().ok_or(false),
    }
}

/// XOF output of `len` bytes.
fn xof(h: Hasher, len: usize, func: &CStr) -> Result<Vec<u8>, bool> {
    if len > MAX_XOF_LEN {
        raise!(lib::EVP, reason::EVP_INVALID_LENGTH, func);
        return Err(true);
    }
    let mut out = Vec::new();
    if out.try_reserve_exact(len).is_err() {
        raise!(lib::EVP, reason::MALLOC_FAILURE, func);
        return Err(true);
    }
    out.resize(len, 0);
    h.finalize_xof_into(&mut out).map_err(|_| false)?;
    Ok(out)
}

/// `EVP_DigestFinal_ex`: writes the digest to `md` and its size to `*s`.
///
/// # Safety
///
/// `ctx` must be null or a valid context; `md` writable over the digest
/// size (`EVP_MAX_MD_SIZE` suffices, except with `xoflen`); `s` null or
/// valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestFinal_ex(
    ctx: *mut EvpMdCtx,
    md: *mut u8,
    s: *mut c_uint,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ffi::handle_mut(ctx) }) else {
            return 0;
        };
        let Ok(out) = finish(c, c"EVP_DigestFinal_ex") else {
            return 0;
        };
        // SAFETY: `md` valid over `out.len()` bytes (contract).
        if !unsafe { ffi::write(md, &out) } {
            raise!(
                lib::EVP,
                reason::PASSED_NULL_PARAMETER,
                c"EVP_DigestFinal_ex"
            );
            return 0;
        }
        // SAFETY: `s` null or valid (contract).
        unsafe { ffi::set(s, c_uint::try_from(out.len()).unwrap_or(0)) };
        1
    })
}

/// `EVP_DigestFinal`: `EVP_DigestFinal_ex` then reset.
///
/// # Safety
///
/// See `EVP_DigestFinal_ex`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestFinal(ctx: *mut EvpMdCtx, md: *mut u8, s: *mut c_uint) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_DigestFinal_ex`.
        let r = unsafe { EVP_DigestFinal_ex(ctx, md, s) };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_MD_CTX_reset`.
        unsafe {
            EVP_MD_CTX_reset(ctx);
        }
        r
    })
}

/// `EVP_DigestFinalXOF`: `len` output bytes (SHAKE only; 0 without error
/// for a fixed-size digest, as OpenSSL).
///
/// # Safety
///
/// `ctx` must be null or a valid context; `md` writable over `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_DigestFinalXOF(ctx: *mut EvpMdCtx, md: *mut u8, len: usize) -> c_int {
    const FUNC: &CStr = c"EVP_DigestFinalXOF";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let c = unsafe { ffi::handle_mut(ctx) };
        let Some((c, m)) = c.and_then(|c| c.md.map(|m| (c, m))) else {
            raise!(lib::EVP, reason::EVP_INVALID_NULL_ALGORITHM, FUNC);
            return 0;
        };
        if c.finalized {
            raise!(lib::EVP, reason::EVP_FINAL_ERROR, FUNC);
            return 0;
        }
        if !m.alg.is_xof() {
            return 0;
        }
        let Some(State::Core(h)) = c.state.take() else {
            return 0;
        };
        c.finalized = true;
        c.xoflen = Some(len);
        let Ok(out) = xof(h, len, FUNC) else { return 0 };
        // SAFETY: `md` valid over `len` bytes (contract).
        c_int::from(unsafe { ffi::write(md, &out) })
    })
}

/// One-shot computation, shared by `EVP_Digest` and `EVP_Q_digest`.
fn oneshot(m: &'static EvpMd, data: &[u8]) -> Option<Vec<u8>> {
    if m.alg.is_xof() {
        return None;
    }
    let mut h = m.alg.state();
    h.update(data);
    h.finalize()
}

/// `EVP_Digest`: one-shot digest (SHAKE: 0 without error, as OpenSSL 4.0).
///
/// # Safety
///
/// `data` readable over `count` bytes; `md` writable over the digest size;
/// `size` null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_Digest(
    data: *const c_void,
    count: usize,
    md: *mut u8,
    size: *mut c_uint,
    t: *const EvpMd,
    _impl: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        let Some(m) = known(t) else {
            raise!(lib::EVP, reason::EVP_NO_DIGEST_SET, c"evp_md_init_internal");
            return 0;
        };
        // SAFETY: `data` valid over `count` bytes (contract).
        let Some(input) = (unsafe { ffi::bytes(data.cast(), count) }) else {
            raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, c"EVP_Digest");
            return 0;
        };
        let Some(out) = oneshot(m, input) else {
            return 0;
        };
        // SAFETY: `md` valid over `out.len()` bytes (contract).
        if !unsafe { ffi::write(md, &out) } {
            return 0;
        }
        // SAFETY: `size` null or valid (contract).
        unsafe { ffi::set(size, c_uint::try_from(out.len()).unwrap_or(0)) };
        1
    })
}

/// `EVP_Q_digest`: one-shot digest by algorithm name.
///
/// # Safety
///
/// `name`, `propq`: null or valid C strings; `data` valid over `datalen`
/// bytes; `md` writable over the digest size; `mdlen` null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_Q_digest(
    libctx: *mut c_void,
    name: *const c_char,
    propq: *const c_char,
    data: *const c_void,
    datalen: usize,
    md: *mut u8,
    mdlen: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `libctx`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(m) = (unsafe { fetch(libctx, name, propq) }) else {
            return 0;
        };
        // SAFETY: `data` valid over `datalen` bytes (contract).
        let Some(input) = (unsafe { ffi::bytes(data.cast(), datalen) }) else {
            return 0;
        };
        let Some(out) = oneshot(m, input) else {
            return 0;
        };
        // SAFETY: `md` valid over `out.len()` bytes (contract).
        if !unsafe { ffi::write(md, &out) } {
            return 0;
        }
        // SAFETY: `mdlen` null or valid (contract).
        unsafe { ffi::set(mdlen, out.len()) };
        1
    })
}

/// Algorithm of an OpenTLS `EVP_MD` for a consumer that gives the digest
/// a security role (signature, MAC, KDF, MGF1, OAEP…): `None` for an
/// unknown object, and for SHA-1 after recording the §1.11 policy text
/// (decisions.md §1.29: SHA-1 is accepted for plain hashing only).
pub(crate) fn algorithm(md: *const EvpMd) -> Option<DigestAlgorithm> {
    algorithm_refusing_sha1(md, c"evp_md_check_policy", "SHA1", "SHA1")
}

/// Like [`algorithm`], with the policy text of the consumer: `requested`
/// is the name shown, `policy_name` the name whose §1.11 reason is given
/// (`HMAC-SHA1` for MACs and KDFs).
pub(crate) fn algorithm_refusing_sha1(
    md: *const EvpMd,
    func: &CStr,
    requested: &str,
    policy_name: &str,
) -> Option<DigestAlgorithm> {
    match known(md)?.alg {
        Alg::Core(a) => Some(a),
        Alg::Sha1 => {
            if let Err(e) = crypto_core::policy::check_name(policy_name) {
                err::prohibited(func, requested, &e);
            }
            None
        }
    }
}

/// `md` is the SHA-1 object (legacy or fetched).
pub(crate) fn is_sha1(md: *const EvpMd) -> bool {
    known(md).is_some_and(|m| m.alg == Alg::Sha1)
}

/// Optional digest of a setting (`NULL`: default); an unrecognized object
/// (refused constructor, foreign pointer) is refused (`invalid digest`)
/// instead of meaning "default".
pub(crate) fn optional(md: *const EvpMd, func: &CStr) -> Result<Option<DigestAlgorithm>, ()> {
    if md.is_null() {
        return Ok(None);
    }
    match algorithm(md) {
        Some(a) => Ok(Some(a)),
        None => {
            raise!(lib::EVP, reason::EVP_INVALID_DIGEST, func);
            Err(())
        }
    }
}

/// Legacy `EVP_MD` of an algorithm (for `HMAC_CTX_get_md`).
pub(crate) fn legacy_ptr(alg: DigestAlgorithm) -> *const EvpMd {
    object(alg, true).map_or(core::ptr::null(), EvpMd::as_ptr)
}

#[cfg(test)]
// Tests: sequences of C API calls under one contract (valid local
// buffers), documented per block rather than per call.
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks
)]
mod tests {
    use super::*;

    /// Hex digest through the C API.
    fn hex_digest(md: *const EvpMd, data: &[u8]) -> String {
        let mut out = [0u8; 64];
        let mut n: c_uint = 0;
        // SAFETY: valid buffers.
        let r = unsafe {
            EVP_Digest(
                data.as_ptr().cast(),
                data.len(),
                out.as_mut_ptr(),
                &mut n,
                md,
                core::ptr::null_mut(),
            )
        };
        assert_eq!(r, 1);
        out.iter()
            .take(n as usize)
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn sha256_abc() {
        assert_eq!(
            hex_digest(EVP_sha256(), b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// SHA-1 in the C ABI (decisions.md §1.29): the plain digest grants the
    /// traced exception `Sha1CAbiDigest`; HMAC and PBKDF2 over SHA-1 are
    /// refused and grant nothing (`docs/specs/exceptions.md`).
    #[test]
    fn sha1_exception_is_granted_only_for_plain_digests() {
        use crypto_core::policy::exception::{Exception, thread_snapshot};
        err::clear();
        let before = thread_snapshot();
        assert_eq!(
            hex_digest(EVP_sha1(), b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        let after = thread_snapshot();
        for (i, e) in Exception::ALL.iter().enumerate() {
            let want = u64::from(*e == Exception::Sha1CAbiDigest);
            assert_eq!(after[i].1 - before[i].1, want, "{e}");
        }
        let mut out = [0u8; 32];
        let mut n: c_uint = 0;
        let r = unsafe {
            crate::hmac::HMAC(
                EVP_sha1(),
                b"k".as_ptr().cast(),
                1,
                b"m".as_ptr(),
                1,
                out.as_mut_ptr(),
                &mut n,
            )
        };
        assert!(r.is_null());
        let r = unsafe {
            crate::kdf::PKCS5_PBKDF2_HMAC(
                c"pw".as_ptr(),
                2,
                b"salt".as_ptr(),
                4,
                1,
                EVP_sha1(),
                32,
                out.as_mut_ptr(),
            )
        };
        assert_eq!(r, 0);
        assert_eq!(thread_snapshot(), after, "refused uses grant nothing");
        err::clear();
    }

    #[test]
    fn prohibited_constructors_are_unusable_with_reason() {
        err::clear();
        let md5 = EVP_md5();
        // Unusable object, never `NULL` (signatures' "default").
        assert!(!md5.is_null());
        assert_eq!(algorithm(md5), None);
        assert_eq!(err::peek_code(), Some(0x0308_010C));
        assert!(
            err::last_data()
                .unwrap_or_default()
                .starts_with("MD5 is prohibited")
        );
        err::clear();
        // SAFETY: valid C string.
        assert!(
            unsafe { EVP_MD_fetch(core::ptr::null_mut(), c"md4".as_ptr(), core::ptr::null()) }
                .is_null()
        );
        assert!(
            err::last_data()
                .unwrap_or_default()
                .contains("is prohibited by the OpenTLS security policy")
        );
        err::clear();
        // SAFETY: valid C string.
        assert!(
            unsafe { EVP_MD_fetch(core::ptr::null_mut(), c"FOO".as_ptr(), core::ptr::null()) }
                .is_null()
        );
        assert_eq!(
            err::last_data().as_deref(),
            Some("Global default library context, Algorithm (FOO : 0), Properties (<null>)")
        );
        err::clear();
    }

    #[test]
    fn metadata_matches_openssl() {
        let s = EVP_shake128();
        assert_eq!(
            (
                EVP_MD_get_size(s),
                EVP_MD_get_block_size(s),
                EVP_MD_get_flags(s)
            ),
            (16, 168, 0xa)
        );
        // SAFETY: valid C string.
        let f = unsafe {
            EVP_MD_fetch(
                core::ptr::null_mut(),
                c"SHAKE128".as_ptr(),
                core::ptr::null(),
            )
        };
        assert_eq!(EVP_MD_get_size(f), 0);
        // SAFETY: static pointer returned by the API.
        assert_eq!(
            unsafe { ffi::cstr(EVP_MD_get0_name(f)) },
            Some(&b"SHAKE-128"[..])
        );
        assert_eq!(
            (
                EVP_MD_get_type(EVP_sha256()),
                EVP_MD_get_pkey_type(EVP_sha256())
            ),
            (672, 668)
        );
        // Foreign pointer: refused without being read.
        let bogus = 0x10 as *const EvpMd;
        assert_eq!(EVP_MD_get_type(bogus), 0);
        err::clear();
    }

    #[test]
    fn context_lifecycle() {
        err::clear();
        let ctx = EVP_MD_CTX_new();
        let mut out = [0u8; 64];
        let mut n: c_uint = 0;
        // SAFETY: valid context and buffers.
        unsafe {
            assert_eq!(
                EVP_DigestInit_ex(ctx, core::ptr::null(), core::ptr::null_mut()),
                0
            );
            assert_eq!(err::ERR_get_error(), 0x0300_008B);
            assert_eq!(
                EVP_DigestInit_ex(ctx, EVP_sha256(), core::ptr::null_mut()),
                1
            );
            assert_eq!(EVP_DigestUpdate(ctx, b"a".as_ptr().cast(), 1), 1);
            let dup = EVP_MD_CTX_dup(ctx);
            assert_eq!(EVP_DigestFinal_ex(ctx, out.as_mut_ptr(), &mut n), 1);
            assert_eq!(n, 32);
            assert_eq!(EVP_DigestUpdate(ctx, b"a".as_ptr().cast(), 1), 0);
            assert_eq!(err::ERR_get_error(), 0x0300_00BD);
            assert_eq!(EVP_DigestFinal_ex(ctx, out.as_mut_ptr(), &mut n), 0);
            assert_eq!(err::ERR_get_error(), 0x0300_00BC);
            let mut out2 = [0u8; 64];
            assert_eq!(EVP_DigestFinal_ex(dup, out2.as_mut_ptr(), &mut n), 1);
            assert_eq!(out, out2);
            assert_eq!(
                EVP_DigestInit_ex(ctx, EVP_shake128(), core::ptr::null_mut()),
                1
            );
            assert_eq!(EVP_DigestFinal_ex(ctx, out.as_mut_ptr(), &mut n), 0);
            assert_eq!(err::ERR_get_error(), 0);
            assert_eq!(EVP_DigestFinalXOF(ctx, out.as_mut_ptr(), 5), 1);
            EVP_MD_CTX_free(dup);
            EVP_MD_CTX_free(ctx);
        }
    }

    #[test]
    fn sha1_plain_digest_only() {
        err::clear();
        let md = EVP_sha1();
        assert_eq!(err::peek_code(), None);
        assert_eq!(
            hex_digest(md, b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            (
                EVP_MD_get_size(md),
                EVP_MD_get_block_size(md),
                EVP_MD_get_type(md),
                EVP_MD_get_pkey_type(md),
                EVP_MD_get_flags(md)
            ),
            (20, 64, 64, 65, 8)
        );
        // SAFETY: valid C strings.
        let (f, b) = unsafe {
            (
                EVP_MD_fetch(core::ptr::null_mut(), c"SHA-1".as_ptr(), core::ptr::null()),
                EVP_get_digestbyname(c"sha1WithRSAEncryption".as_ptr()),
            )
        };
        assert!(core::ptr::eq(b, md));
        assert_eq!(EVP_MD_get_pkey_type(f), 0);
        // Incremental, through a copy.
        let ctx = EVP_MD_CTX_new();
        let mut out = [0u8; 64];
        let mut n: c_uint = 0;
        // SAFETY: valid context and buffers.
        unsafe {
            assert_eq!(EVP_DigestInit_ex(ctx, f, core::ptr::null_mut()), 1);
            assert_eq!(EVP_DigestUpdate(ctx, b"ab".as_ptr().cast(), 2), 1);
            let dup = EVP_MD_CTX_dup(ctx);
            assert_eq!(EVP_DigestUpdate(dup, b"c".as_ptr().cast(), 1), 1);
            assert_eq!(EVP_DigestFinal_ex(dup, out.as_mut_ptr(), &mut n), 1);
            assert_eq!(EVP_DigestFinalXOF(ctx, out.as_mut_ptr(), 5), 0);
            EVP_MD_CTX_free(dup);
            EVP_MD_CTX_free(ctx);
        }
        assert_eq!(n, 20);
        assert_eq!(out.get(..4), Some(&[0xa9, 0x99, 0x3e, 0x36][..]));
        // Security consumers refuse it with the §1.11 policy text.
        assert_eq!(algorithm(md), None);
        assert!(
            err::last_data()
                .unwrap_or_default()
                .starts_with("SHA1 (SHA-1) is prohibited")
        );
        err::clear();
        assert_eq!(optional(f, c"test"), Err(()));
        err::clear();
    }
}
