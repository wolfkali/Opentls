//! Symmetric encryption: `EVP_CIPHER`, `EVP_CIPHER_CTX`,
//! `EVP_Encrypt*` / `EVP_Decrypt*` / `EVP_Cipher*`.
//!
//! Algorithms provided (core set, `docs/specs/socle-actif.md`):
//! AES-128/192/256-GCM, ChaCha20-Poly1305, AES-128/192/256-GCM-SIV,
//! AES-128/192/256-WRAP and -WRAP-PAD (RFC 3394 / 5649), and, through
//! `EVP_CIPHER_fetch` only as in OpenSSL, the inverse wraps
//! AES-128/192/256-WRAP-INV and -WRAP-PAD-INV and AES-128/192/256-SIV
//! (RFC 5297; decisions.md §1.17). Any other cipher is refused: prohibited
//! (`EVP_des_ede3_cbc()`, `EVP_rc4()`…) with OpenSSL's code for an
//! unavailable algorithm and the policy text, or not provided (`NULL`) with an
//! explicit text.
//!
//! AES-128/192/256-CBC (`EVP_aes_256_cbc()`, `fetch("AES-256-CBC")`)
//! returns an object reserved for PBES2 (decisions.md §1.12): accepted as
//! the cipher of a PEM / PKCS#8 private key (`PEM_write_bio_PrivateKey` and
//! related), refused by every `EVP_*Init*` with the policy text. Returning
//! `NULL` would make a caller asking for `PEM_write_bio_PrivateKey(…,
//! EVP_aes_256_cbc(), …)` write the key **in plaintext** (`enc` null: no
//! encryption).
//!
//! ## Decryption rule (decisions.md §1.16)
//!
//! OpenTLS **never** returns unauthenticated plaintext. For an AEAD, the
//! expected tag must therefore be set (`EVP_CTRL_AEAD_SET_TAG` or the `tag`
//! parameter) **before** the ciphertext, and the whole ciphertext must be
//! passed in **a single** `EVP_DecryptUpdate`: it checks the tag then writes
//! the plaintext, or writes nothing and returns 0. Other usages are refused
//! with an explicit message. Encryption stays streaming, as in OpenSSL (a
//! partial ciphertext exposes no secret).
//!
//! ## Other intended deviations from OpenSSL 4.0.3
//!
//! - Encrypting without a key or IV is refused (OpenSSL then encrypts with
//!   an undefined state).
//! - Expected GCM tag shorter than 12 bytes refused (SP 800-38D appendix
//!   C); ChaCha20-Poly1305 and GCM-SIV: exactly 16 bytes.
//! - GCM-SIV: a single data `Update`, tag readable after `Final`; OpenSSL
//!   4.0.3 returns the plaintext even if the tag is wrong and does not
//!   provide the tag on encryption.
//! - AES-KW with a custom IV: refused (not provided).
//! - Copying a context in the middle of an encryption: refused.
//! - Generated GCM nonces never repeat (`cipher/ivgen.rs`).

mod ivgen;
pub mod oneshot;

use core::ffi::{CStr, c_char, c_int, c_uchar, c_ulong, c_void};
use std::ffi::CString;

use crypto_core::aead::{
    AesGcm, AesGcmSiv, AesSiv, ChaCha20Poly1305, ChaCha20Poly1305Sealer, GcmSealer,
};
use crypto_core::cipher::Aes;
use crypto_core::cipher::keywrap;
use crypto_core::secret::SecretBytes;

use crate::err::{self, lib, raise, reason};
use crate::ffi;
use crate::params::{self, OsslParam};

/// `EVP_CTRL_INIT`.
const CTRL_INIT: c_int = 0x0;
/// `EVP_CTRL_SET_KEY_LENGTH`.
const CTRL_SET_KEY_LENGTH: c_int = 0x1;
/// `EVP_CTRL_RAND_KEY`.
const CTRL_RAND_KEY: c_int = 0x6;
/// `EVP_CTRL_COPY`.
const CTRL_COPY: c_int = 0x8;
/// `EVP_CTRL_AEAD_SET_IVLEN`.
const CTRL_AEAD_SET_IVLEN: c_int = 0x9;
/// `EVP_CTRL_AEAD_GET_TAG`.
const CTRL_AEAD_GET_TAG: c_int = 0x10;
/// `EVP_CTRL_AEAD_SET_TAG`.
const CTRL_AEAD_SET_TAG: c_int = 0x11;
/// `EVP_CTRL_AEAD_SET_IV_FIXED`.
const CTRL_AEAD_SET_IV_FIXED: c_int = 0x12;
/// `EVP_CTRL_GCM_IV_GEN`.
const CTRL_GCM_IV_GEN: c_int = 0x13;
/// `EVP_CTRL_AEAD_TLS1_AAD`.
const CTRL_AEAD_TLS1_AAD: c_int = 0x16;
/// `EVP_CTRL_GCM_SET_IV_INV`.
const CTRL_GCM_SET_IV_INV: c_int = 0x18;
/// `EVP_CTRL_GET_IVLEN`.
const CTRL_GET_IVLEN: c_int = 0x25;

/// `EVP_CIPH_MODE`: mode mask in the flags.
const MODE_MASK: c_ulong = 0xF_0007;

/// Longest GCM IV accepted.
const MAX_GCM_IV: usize = 1024;
/// Shortest GCM tag accepted on decryption (SP 800-38D).
const MIN_GCM_TAG: usize = 12;
/// Maximum size of pending associated data (anti-DoS).
const MAX_BUFFERED_AAD: usize = 1 << 28;

/// Algorithm family.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// AES-GCM.
    Gcm,
    /// ChaCha20-Poly1305.
    ChaCha,
    /// AES-GCM-SIV.
    GcmSiv,
    /// AES-KW (RFC 3394).
    Kw,
    /// AES-KWP (RFC 5649).
    Kwp,
    /// Inverse AES-KW (`AES-*-WRAP-INV`, SP 800-38F §5.1).
    KwInv,
    /// Inverse AES-KWP (`AES-*-WRAP-PAD-INV`).
    KwpInv,
    /// AES-SIV (RFC 5297): no IV, associated data as separate components.
    Siv,
    /// AES-CBC reserved for PBES2 (decisions.md §1.12): accepted only as
    /// the cipher of a PEM / PKCS#8 private key (`enc` of
    /// `PEM_write_bio_PrivateKey`…), refused by every `EVP_*Init*`.
    Pbes2Cbc,
    /// Object of a refused legacy constructor (`EVP_des_ede3_cbc()`…):
    /// unusable, every use is refused with the policy text. `NULL` would
    /// make `PEM_write_bio_PrivateKey(…, EVP_des_ede3_cbc(), …)` write a
    /// key in plaintext.
    Refused,
}

impl Kind {
    /// AEAD (tag)?
    const fn is_aead(self) -> bool {
        matches!(self, Self::Gcm | Self::ChaCha | Self::GcmSiv | Self::Siv)
    }

    /// Padded key wrapping (RFC 5649)?
    const fn is_padded_wrap(self) -> bool {
        matches!(self, Self::Kwp | Self::KwpInv)
    }

    /// Available through `EVP_CIPHER_fetch` only (no legacy object, as in
    /// OpenSSL 4.0)?
    const fn fetch_only(self) -> bool {
        matches!(self, Self::GcmSiv | Self::Siv | Self::KwInv | Self::KwpInv)
    }
}

/// A cipher algorithm (`EVP_CIPHER`), static object.
pub struct EvpCipher {
    /// Family.
    kind: Kind,
    /// Key size.
    key_len: usize,
    /// Name (`EVP_CIPHER_get0_name`).
    name: &'static CStr,
    /// Description.
    desc: &'static CStr,
    /// NID.
    nid: c_int,
    /// ASN.1 type (`EVP_CIPHER_get_type`).
    type_: c_int,
    /// Block size.
    block: c_int,
    /// Default IV size.
    iv_len: usize,
    /// Flags (`EVP_CIPHER_get_flags`).
    flags: c_ulong,
    /// Names listed by `EVP_CIPHER_names_do_all` (`fetch` objects).
    names: &'static [&'static CStr],
    /// Legacy object (`EVP_aes_128_gcm()`).
    legacy: bool,
}

/// Description shared by both variants of an algorithm.
struct Info {
    /// Family.
    kind: Kind,
    /// Key size.
    key_len: usize,
    /// `fetch` name.
    fetched: &'static CStr,
    /// Legacy name (`None`: no legacy object).
    legacy: Option<&'static CStr>,
    /// Description.
    desc: &'static CStr,
    /// NID.
    nid: c_int,
    /// ASN.1 type.
    type_: c_int,
    /// Block size.
    block: c_int,
    /// Default IV.
    iv_len: usize,
    /// Flags of the `fetch` object.
    fetched_flags: c_ulong,
    /// Flags of the legacy object.
    legacy_flags: c_ulong,
    /// Names (OpenSSL order).
    names: &'static [&'static CStr],
}

/// Algorithms provided (values taken from OpenSSL 4.0.3).
const INFOS: [Info; 25] = [
    Info {
        kind: Kind::Gcm,
        key_len: 16,
        fetched: c"AES-128-GCM",
        legacy: Some(c"id-aes128-GCM"),
        desc: c"aes-128-gcm",
        nid: 895,
        type_: 895,
        block: 1,
        iv_len: 12,
        fetched_flags: 0x30_0016,
        legacy_flags: 0x30_0C76,
        names: &[c"id-aes128-GCM", c"aes-128-gcm", c"2.16.840.1.101.3.4.1.6"],
    },
    Info {
        kind: Kind::Gcm,
        key_len: 32,
        fetched: c"AES-256-GCM",
        legacy: Some(c"id-aes256-GCM"),
        desc: c"aes-256-gcm",
        nid: 901,
        type_: 901,
        block: 1,
        iv_len: 12,
        fetched_flags: 0x30_0016,
        legacy_flags: 0x30_0C76,
        names: &[c"id-aes256-GCM", c"aes-256-gcm", c"2.16.840.1.101.3.4.1.46"],
    },
    Info {
        kind: Kind::ChaCha,
        key_len: 32,
        fetched: c"ChaCha20-Poly1305",
        legacy: Some(c"ChaCha20-Poly1305"),
        desc: c"chacha20-poly1305",
        nid: 1018,
        type_: 0,
        block: 1,
        iv_len: 12,
        fetched_flags: 0x30_0010,
        legacy_flags: 0x30_0C70,
        names: &[c"ChaCha20-Poly1305"],
    },
    Info {
        kind: Kind::GcmSiv,
        key_len: 16,
        fetched: c"AES-128-GCM-SIV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 1,
        iv_len: 12,
        fetched_flags: 0x31_0015,
        legacy_flags: 0,
        names: &[c"AES-128-GCM-SIV"],
    },
    Info {
        kind: Kind::GcmSiv,
        key_len: 32,
        fetched: c"AES-256-GCM-SIV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 1,
        iv_len: 12,
        fetched_flags: 0x31_0015,
        legacy_flags: 0,
        names: &[c"AES-256-GCM-SIV"],
    },
    Info {
        kind: Kind::Kw,
        key_len: 16,
        fetched: c"AES-128-WRAP",
        legacy: Some(c"id-aes128-wrap"),
        desc: c"id-aes128-wrap",
        nid: 788,
        type_: 788,
        block: 8,
        iv_len: 8,
        fetched_flags: 0x1_0012,
        legacy_flags: 0x11_0032,
        names: &[
            c"id-aes128-wrap",
            c"2.16.840.1.101.3.4.1.5",
            c"AES-128-WRAP",
            c"AES128-WRAP",
        ],
    },
    Info {
        kind: Kind::Kw,
        key_len: 32,
        fetched: c"AES-256-WRAP",
        legacy: Some(c"id-aes256-wrap"),
        desc: c"id-aes256-wrap",
        nid: 790,
        type_: 790,
        block: 8,
        iv_len: 8,
        fetched_flags: 0x1_0012,
        legacy_flags: 0x11_0032,
        names: &[
            c"id-aes256-wrap",
            c"2.16.840.1.101.3.4.1.45",
            c"AES-256-WRAP",
            c"AES256-WRAP",
        ],
    },
    Info {
        kind: Kind::Kwp,
        key_len: 16,
        fetched: c"AES-128-WRAP-PAD",
        legacy: Some(c"id-aes128-wrap-pad"),
        desc: c"id-aes128-wrap-pad",
        nid: 897,
        type_: 897,
        block: 8,
        iv_len: 4,
        fetched_flags: 0x1_0012,
        legacy_flags: 0x11_0032,
        names: &[
            c"id-aes128-wrap-pad",
            c"2.16.840.1.101.3.4.1.8",
            c"AES-128-WRAP-PAD",
            c"AES128-WRAP-PAD",
        ],
    },
    Info {
        kind: Kind::Kwp,
        key_len: 32,
        fetched: c"AES-256-WRAP-PAD",
        legacy: Some(c"id-aes256-wrap-pad"),
        desc: c"id-aes256-wrap-pad",
        nid: 903,
        type_: 903,
        block: 8,
        iv_len: 4,
        fetched_flags: 0x1_0012,
        legacy_flags: 0x11_0032,
        names: &[
            c"id-aes256-wrap-pad",
            c"2.16.840.1.101.3.4.1.48",
            c"AES-256-WRAP-PAD",
            c"AES256-WRAP-PAD",
        ],
    },
    Info {
        kind: Kind::Pbes2Cbc,
        key_len: 16,
        fetched: c"AES-128-CBC",
        legacy: Some(c"AES-128-CBC"),
        desc: c"aes-128-cbc",
        nid: 419,
        type_: 419,
        block: 16,
        iv_len: 16,
        fetched_flags: 0x10_0002,
        legacy_flags: 0x2,
        names: &[c"AES-128-CBC", c"2.16.840.1.101.3.4.1.2", c"AES128"],
    },
    Info {
        kind: Kind::Pbes2Cbc,
        key_len: 24,
        fetched: c"AES-192-CBC",
        legacy: Some(c"AES-192-CBC"),
        desc: c"aes-192-cbc",
        nid: 423,
        type_: 423,
        block: 16,
        iv_len: 16,
        fetched_flags: 0x10_0002,
        legacy_flags: 0x2,
        names: &[c"AES-192-CBC", c"2.16.840.1.101.3.4.1.22", c"AES192"],
    },
    Info {
        kind: Kind::Pbes2Cbc,
        key_len: 32,
        fetched: c"AES-256-CBC",
        legacy: Some(c"AES-256-CBC"),
        desc: c"aes-256-cbc",
        nid: 427,
        type_: 427,
        block: 16,
        iv_len: 16,
        fetched_flags: 0x10_0002,
        legacy_flags: 0x2,
        names: &[c"AES-256-CBC", c"2.16.840.1.101.3.4.1.42", c"AES256"],
    },
    Info {
        kind: Kind::Gcm,
        key_len: 24,
        fetched: c"AES-192-GCM",
        legacy: Some(c"id-aes192-GCM"),
        desc: c"aes-192-gcm",
        nid: 898,
        type_: 898,
        block: 1,
        iv_len: 12,
        fetched_flags: 0x30_0016,
        legacy_flags: 0x30_0C76,
        names: &[c"id-aes192-GCM", c"aes-192-gcm", c"2.16.840.1.101.3.4.1.26"],
    },
    Info {
        kind: Kind::Kw,
        key_len: 24,
        fetched: c"AES-192-WRAP",
        legacy: Some(c"id-aes192-wrap"),
        desc: c"id-aes192-wrap",
        nid: 789,
        type_: 789,
        block: 8,
        iv_len: 8,
        fetched_flags: 0x1_0012,
        legacy_flags: 0x11_0032,
        names: &[
            c"id-aes192-wrap",
            c"2.16.840.1.101.3.4.1.25",
            c"AES-192-WRAP",
            c"AES192-WRAP",
        ],
    },
    Info {
        kind: Kind::Kwp,
        key_len: 24,
        fetched: c"AES-192-WRAP-PAD",
        legacy: Some(c"id-aes192-wrap-pad"),
        desc: c"id-aes192-wrap-pad",
        nid: 900,
        type_: 900,
        block: 8,
        iv_len: 4,
        fetched_flags: 0x1_0012,
        legacy_flags: 0x11_0032,
        names: &[
            c"id-aes192-wrap-pad",
            c"2.16.840.1.101.3.4.1.28",
            c"AES-192-WRAP-PAD",
            c"AES192-WRAP-PAD",
        ],
    },
    Info {
        kind: Kind::KwInv,
        key_len: 16,
        fetched: c"AES-128-WRAP-INV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 8,
        iv_len: 8,
        fetched_flags: 0x1_0012,
        legacy_flags: 0,
        names: &[c"AES-128-WRAP-INV", c"AES128-WRAP-INV"],
    },
    Info {
        kind: Kind::KwInv,
        key_len: 24,
        fetched: c"AES-192-WRAP-INV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 8,
        iv_len: 8,
        fetched_flags: 0x1_0012,
        legacy_flags: 0,
        names: &[c"AES-192-WRAP-INV", c"AES192-WRAP-INV"],
    },
    Info {
        kind: Kind::KwInv,
        key_len: 32,
        fetched: c"AES-256-WRAP-INV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 8,
        iv_len: 8,
        fetched_flags: 0x1_0012,
        legacy_flags: 0,
        names: &[c"AES-256-WRAP-INV", c"AES256-WRAP-INV"],
    },
    Info {
        kind: Kind::KwpInv,
        key_len: 16,
        fetched: c"AES-128-WRAP-PAD-INV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 8,
        iv_len: 4,
        fetched_flags: 0x1_0012,
        legacy_flags: 0,
        names: &[c"AES-128-WRAP-PAD-INV", c"AES128-WRAP-PAD-INV"],
    },
    Info {
        kind: Kind::KwpInv,
        key_len: 24,
        fetched: c"AES-192-WRAP-PAD-INV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 8,
        iv_len: 4,
        fetched_flags: 0x1_0012,
        legacy_flags: 0,
        names: &[c"AES-192-WRAP-PAD-INV", c"AES192-WRAP-PAD-INV"],
    },
    Info {
        kind: Kind::KwpInv,
        key_len: 32,
        fetched: c"AES-256-WRAP-PAD-INV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 8,
        iv_len: 4,
        fetched_flags: 0x1_0012,
        legacy_flags: 0,
        names: &[c"AES-256-WRAP-PAD-INV", c"AES256-WRAP-PAD-INV"],
    },
    Info {
        kind: Kind::Siv,
        key_len: 32,
        fetched: c"AES-128-SIV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 1,
        iv_len: 0,
        fetched_flags: 0x31_0014,
        legacy_flags: 0,
        names: &[c"AES-128-SIV"],
    },
    Info {
        kind: Kind::Siv,
        key_len: 48,
        fetched: c"AES-192-SIV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 1,
        iv_len: 0,
        fetched_flags: 0x31_0014,
        legacy_flags: 0,
        names: &[c"AES-192-SIV"],
    },
    Info {
        kind: Kind::Siv,
        key_len: 64,
        fetched: c"AES-256-SIV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 1,
        iv_len: 0,
        fetched_flags: 0x31_0014,
        legacy_flags: 0,
        names: &[c"AES-256-SIV"],
    },
    Info {
        kind: Kind::GcmSiv,
        key_len: 24,
        fetched: c"AES-192-GCM-SIV",
        legacy: None,
        desc: c"undefined",
        nid: 0,
        type_: 0,
        block: 1,
        iv_len: 12,
        fetched_flags: 0x31_0015,
        legacy_flags: 0,
        names: &[c"AES-192-GCM-SIV"],
    },
];

/// `EVP_CIPHER` object of a description.
const fn make(i: &Info, legacy: bool) -> EvpCipher {
    let name = match (legacy, i.legacy) {
        (true, Some(n)) => n,
        _ => i.fetched,
    };
    EvpCipher {
        kind: i.kind,
        key_len: i.key_len,
        name,
        desc: i.desc,
        nid: i.nid,
        type_: i.type_,
        block: i.block,
        iv_len: i.iv_len,
        flags: if legacy {
            i.legacy_flags
        } else {
            i.fetched_flags
        },
        names: i.names,
        legacy,
    }
}

/// Number of algorithms provided.
const PROVIDED: usize = INFOS.len();

/// Builds the objects of a variant.
const fn table(legacy: bool) -> [EvpCipher; PROVIDED] {
    [
        make(&INFOS[0], legacy),
        make(&INFOS[1], legacy),
        make(&INFOS[2], legacy),
        make(&INFOS[3], legacy),
        make(&INFOS[4], legacy),
        make(&INFOS[5], legacy),
        make(&INFOS[6], legacy),
        make(&INFOS[7], legacy),
        make(&INFOS[8], legacy),
        make(&INFOS[9], legacy),
        make(&INFOS[10], legacy),
        make(&INFOS[11], legacy),
        make(&INFOS[12], legacy),
        make(&INFOS[13], legacy),
        make(&INFOS[14], legacy),
        make(&INFOS[15], legacy),
        make(&INFOS[16], legacy),
        make(&INFOS[17], legacy),
        make(&INFOS[18], legacy),
        make(&INFOS[19], legacy),
        make(&INFOS[20], legacy),
        make(&INFOS[21], legacy),
        make(&INFOS[22], legacy),
        make(&INFOS[23], legacy),
        make(&INFOS[24], legacy),
    ]
}

/// Legacy objects (the entries of `fetch`-only algorithms are never
/// returned).
static LEGACY: [EvpCipher; PROVIDED] = table(true);
/// `EVP_CIPHER_fetch` objects.
static FETCHED: [EvpCipher; PROVIDED] = table(false);

/// Recognizes an OpenTLS `EVP_CIPHER` by its address, without reading it.
fn known(p: *const EvpCipher) -> Option<&'static EvpCipher> {
    LEGACY
        .iter()
        .chain(FETCHED.iter())
        .chain(REFUSED.iter())
        .find(|c| core::ptr::eq(*c, p))
}

impl EvpCipher {
    /// C pointer.
    fn as_ptr(&'static self) -> *const EvpCipher {
        self
    }

    /// Does name `n` designate this algorithm (case-insensitive)?
    fn matches(&self, n: &str) -> bool {
        let eq = |c: &CStr| c.to_bytes().eq_ignore_ascii_case(n.as_bytes());
        eq(self.name) || eq(self.desc) || self.names.iter().any(|c| eq(c))
    }

    /// Mode (`EVP_CIPHER_get_mode`).
    fn mode(&self) -> c_int {
        c_int::try_from(self.flags & MODE_MASK).unwrap_or(0)
    }
}

/// PBES2 cipher designated by `enc` (`enc` argument of PEM / PKCS#8 key
/// writers): `Ok(None)` if `enc` is null (no encryption), `Err(())` (error
/// recorded) for an object that is not an OpenTLS AES-CBC.
pub(crate) fn pbes2_cipher(
    enc: *const EvpCipher,
    func: &CStr,
) -> Result<Option<formats_store::pkcs5::Cipher>, ()> {
    use formats_store::pkcs5::Cipher;
    if enc.is_null() {
        return Ok(None);
    }
    match known(enc) {
        Some(c) if c.kind == Kind::Refused => {
            let n = String::from_utf8_lossy(c.name.to_bytes());
            if !explain(func, &n) {
                err::not_provided(func, &n);
            }
            Err(())
        }
        Some(c) if c.kind == Kind::Pbes2Cbc => Ok(Some(match c.key_len {
            16 => Cipher::Aes128Cbc,
            24 => Cipher::Aes192Cbc,
            _ => Cipher::Aes256Cbc,
        })),
        Some(c) => {
            raise!(
                lib::EVP,
                reason::UNSUPPORTED,
                func,
                &format!(
                    "{} cannot encrypt a private key: PBES2 with AES-128/192/256-CBC only",
                    String::from_utf8_lossy(c.name.to_bytes())
                )
            );
            Err(())
        }
        None => {
            raise!(
                lib::EVP,
                reason::EVP_INITIALIZATION_ERROR,
                func,
                "unknown EVP_CIPHER object (not created by OpenTLS)"
            );
            Err(())
        }
    }
}

/// Object of a name in a variant (`None`: unknown).
fn lookup(n: &str, legacy: bool) -> Option<&'static EvpCipher> {
    let t = if legacy { &LEGACY } else { &FETCHED };
    // The legacy object is also looked up by the `fetch` names.
    FETCHED
        .iter()
        .position(|c| c.matches(n) || c.name.to_bytes().eq_ignore_ascii_case(n.as_bytes()))
        .and_then(|i| t.get(i))
        .filter(|c| !(legacy && c.kind.fetch_only()))
}

/// Names known to OpenSSL 4.0, neither prohibited nor provided by the OpenTLS
/// C ABI.
const NOT_PROVIDED: &[&str] = &["NULL"];

/// Records the error for a refused or unknown name; `true` if an explicit
/// error was set (prohibited or not provided).
fn explain(func: &CStr, n: &str) -> bool {
    if let Err(e) = crypto_core::policy::check_name(n) {
        err::prohibited(func, n, &e);
        return true;
    }
    if NOT_PROVIDED.iter().any(|x| x.eq_ignore_ascii_case(n)) {
        err::not_provided(func, n);
        return true;
    }
    false
}

/// `EVP_CIPHER_fetch`: algorithm by name (case-insensitive, aliases and
/// OIDs included).
///
/// # Safety
///
/// `algorithm` and `properties` must be null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_fetch(
    libctx: *mut c_void,
    algorithm: *const c_char,
    properties: *const c_char,
) -> *mut EvpCipher {
    const FUNC: &CStr = c"inner_evp_generic_fetch";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid C strings or null (contract).
        let n = unsafe { ffi::cstr_utf8(algorithm) };
        // SAFETY: (a)–(b) `properties`: null (refused) or a NUL-terminated C
        // string (C contract), read at most up to the `ffi` bound; (c) read
        // only during the call.
        let p = unsafe { ffi::cstr(properties) };
        // Null name: `NULL` without error, as OpenSSL.
        let Some(n) = n else {
            return core::ptr::null_mut();
        };
        if let Some(c) = lookup(n, false) {
            return c.as_ptr().cast_mut();
        }
        if explain(FUNC, n) {
            return core::ptr::null_mut();
        }
        let ctx = if libctx.is_null() {
            "Global default library context"
        } else {
            "Non-default library context"
        };
        let props = p.map_or_else(|| "<null>".into(), String::from_utf8_lossy);
        raise!(
            lib::EVP,
            reason::UNSUPPORTED,
            FUNC,
            &format!("{ctx}, Algorithm ({n} : 0), Properties ({props})")
        );
        core::ptr::null_mut()
    })
}

/// `EVP_get_cipherbyname`: legacy object; `NULL` without error for an
/// unknown name (as OpenSSL), with the policy text for a prohibited or
/// not-provided name.
///
/// # Safety
///
/// `name` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_get_cipherbyname(name: *const c_char) -> *const EvpCipher {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: valid C string or null (contract).
        let Some(n) = (unsafe { ffi::cstr_utf8(name) }) else {
            return core::ptr::null();
        };
        if let Some(c) = lookup(n, true) {
            return c.as_ptr();
        }
        // GCM-SIV: no legacy object, `NULL` without error (OpenSSL).
        if lookup(n, false).is_none() {
            explain(c"EVP_get_cipherbyname", n);
        }
        core::ptr::null()
    })
}

/// Declares the provided legacy constructors.
macro_rules! legacy {
    ($($name:ident => $index:literal;)+) => {$(
        #[doc = concat!("`", stringify!($name), "`.")]
        #[unsafe(no_mangle)]
        pub extern "C" fn $name() -> *const EvpCipher {
            crate::ffi::guard(core::ptr::null(), || {
                LEGACY.get($index).map_or(core::ptr::null(), EvpCipher::as_ptr)
            })
        }
    )+};
}

legacy! {
    EVP_aes_128_gcm => 0;
    EVP_aes_256_gcm => 1;
    EVP_chacha20_poly1305 => 2;
    EVP_aes_128_wrap => 5;
    EVP_aes_256_wrap => 6;
    EVP_aes_128_wrap_pad => 7;
    EVP_aes_256_wrap_pad => 8;
    EVP_aes_128_cbc => 9;
    EVP_aes_192_cbc => 10;
    EVP_aes_256_cbc => 11;
    EVP_aes_192_gcm => 12;
    EVP_aes_192_wrap => 13;
    EVP_aes_192_wrap_pad => 14;
}

/// Unusable object of a refused constructor (see [`Kind::Refused`]).
const fn refused_object(name: &'static CStr) -> EvpCipher {
    EvpCipher {
        kind: Kind::Refused,
        key_len: 0,
        name,
        desc: name,
        nid: 0,
        type_: 0,
        block: 0,
        iv_len: 0,
        flags: 0,
        names: &[],
        legacy: true,
    }
}

/// Refused legacy constructor: explicit error, and an unusable object
/// (never `NULL`, see [`Kind::Refused`]).
fn refused(func: &CStr, name: &'static CStr) -> *const EvpCipher {
    let n = String::from_utf8_lossy(name.to_bytes());
    if !explain(func, &n) {
        err::not_provided(func, &n);
    }
    REFUSED
        .iter()
        .find(|c| c.name == name)
        .map_or(core::ptr::null(), EvpCipher::as_ptr)
}

/// Declares the refused legacy constructors and their objects.
macro_rules! refused {
    ($($name:ident => $alg:literal;)+) => {
        /// Objects of the refused constructors.
        static REFUSED: [EvpCipher; [$($alg),+].len()] = [$(refused_object($alg)),+];
        $(
        #[doc = concat!("`", stringify!($name), "`: refused (unusable object, explicit error).")]
        #[unsafe(no_mangle)]
        pub extern "C" fn $name() -> *const EvpCipher {
            ffi::guard(core::ptr::null(), || refused(
                // `stringify!` contains no NUL.
                CString::new(stringify!($name)).as_deref().unwrap_or(c"EVP_CIPHER"),
                $alg,
            ))
        }
        )+
    };
}

refused! {
    EVP_aes_128_ecb => c"AES-128-ECB";
    EVP_aes_192_ecb => c"AES-192-ECB";
    EVP_aes_256_ecb => c"AES-256-ECB";
    EVP_aes_128_ctr => c"AES-128-CTR";
    EVP_aes_192_ctr => c"AES-192-CTR";
    EVP_aes_256_ctr => c"AES-256-CTR";
    EVP_aes_128_cfb1 => c"AES-128-CFB1";
    EVP_aes_192_cfb1 => c"AES-192-CFB1";
    EVP_aes_256_cfb1 => c"AES-256-CFB1";
    EVP_aes_128_cfb8 => c"AES-128-CFB8";
    EVP_aes_192_cfb8 => c"AES-192-CFB8";
    EVP_aes_256_cfb8 => c"AES-256-CFB8";
    EVP_aes_128_cfb128 => c"AES-128-CFB";
    EVP_aes_192_cfb128 => c"AES-192-CFB";
    EVP_aes_256_cfb128 => c"AES-256-CFB";
    EVP_aes_128_ofb => c"AES-128-OFB";
    EVP_aes_192_ofb => c"AES-192-OFB";
    EVP_aes_256_ofb => c"AES-256-OFB";
    EVP_aes_128_xts => c"AES-128-XTS";
    EVP_aes_256_xts => c"AES-256-XTS";
    EVP_aes_128_ccm => c"AES-128-CCM";
    EVP_aes_192_ccm => c"AES-192-CCM";
    EVP_aes_256_ccm => c"AES-256-CCM";
    EVP_aes_128_ocb => c"AES-128-OCB";
    EVP_aes_192_ocb => c"AES-192-OCB";
    EVP_aes_256_ocb => c"AES-256-OCB";
    EVP_aes_128_cbc_hmac_sha1 => c"AES-128-CBC-HMAC-SHA1";
    EVP_aes_256_cbc_hmac_sha1 => c"AES-256-CBC-HMAC-SHA1";
    EVP_aes_128_cbc_hmac_sha256 => c"AES-128-CBC-HMAC-SHA256";
    EVP_aes_256_cbc_hmac_sha256 => c"AES-256-CBC-HMAC-SHA256";
    EVP_aria_128_cbc => c"ARIA-128-CBC";
    EVP_aria_128_ccm => c"ARIA-128-CCM";
    EVP_aria_128_cfb1 => c"ARIA-128-CFB1";
    EVP_aria_128_cfb128 => c"ARIA-128-CFB";
    EVP_aria_128_cfb8 => c"ARIA-128-CFB8";
    EVP_aria_128_ctr => c"ARIA-128-CTR";
    EVP_aria_128_ecb => c"ARIA-128-ECB";
    EVP_aria_128_gcm => c"ARIA-128-GCM";
    EVP_aria_128_ofb => c"ARIA-128-OFB";
    EVP_aria_192_cbc => c"ARIA-192-CBC";
    EVP_aria_192_ccm => c"ARIA-192-CCM";
    EVP_aria_192_cfb1 => c"ARIA-192-CFB1";
    EVP_aria_192_cfb128 => c"ARIA-192-CFB";
    EVP_aria_192_cfb8 => c"ARIA-192-CFB8";
    EVP_aria_192_ctr => c"ARIA-192-CTR";
    EVP_aria_192_ecb => c"ARIA-192-ECB";
    EVP_aria_192_gcm => c"ARIA-192-GCM";
    EVP_aria_192_ofb => c"ARIA-192-OFB";
    EVP_aria_256_cbc => c"ARIA-256-CBC";
    EVP_aria_256_ccm => c"ARIA-256-CCM";
    EVP_aria_256_cfb1 => c"ARIA-256-CFB1";
    EVP_aria_256_cfb128 => c"ARIA-256-CFB";
    EVP_aria_256_cfb8 => c"ARIA-256-CFB8";
    EVP_aria_256_ctr => c"ARIA-256-CTR";
    EVP_aria_256_ecb => c"ARIA-256-ECB";
    EVP_aria_256_gcm => c"ARIA-256-GCM";
    EVP_aria_256_ofb => c"ARIA-256-OFB";
    EVP_bf_cbc => c"BF-CBC";
    EVP_bf_cfb64 => c"BF-CFB";
    EVP_bf_ecb => c"BF-ECB";
    EVP_bf_ofb => c"BF-OFB";
    EVP_camellia_128_cbc => c"CAMELLIA-128-CBC";
    EVP_camellia_128_cfb1 => c"CAMELLIA-128-CFB1";
    EVP_camellia_128_cfb128 => c"CAMELLIA-128-CFB";
    EVP_camellia_128_cfb8 => c"CAMELLIA-128-CFB8";
    EVP_camellia_128_ctr => c"CAMELLIA-128-CTR";
    EVP_camellia_128_ecb => c"CAMELLIA-128-ECB";
    EVP_camellia_128_ofb => c"CAMELLIA-128-OFB";
    EVP_camellia_192_cbc => c"CAMELLIA-192-CBC";
    EVP_camellia_192_cfb1 => c"CAMELLIA-192-CFB1";
    EVP_camellia_192_cfb128 => c"CAMELLIA-192-CFB";
    EVP_camellia_192_cfb8 => c"CAMELLIA-192-CFB8";
    EVP_camellia_192_ctr => c"CAMELLIA-192-CTR";
    EVP_camellia_192_ecb => c"CAMELLIA-192-ECB";
    EVP_camellia_192_ofb => c"CAMELLIA-192-OFB";
    EVP_camellia_256_cbc => c"CAMELLIA-256-CBC";
    EVP_camellia_256_cfb1 => c"CAMELLIA-256-CFB1";
    EVP_camellia_256_cfb128 => c"CAMELLIA-256-CFB";
    EVP_camellia_256_cfb8 => c"CAMELLIA-256-CFB8";
    EVP_camellia_256_ctr => c"CAMELLIA-256-CTR";
    EVP_camellia_256_ecb => c"CAMELLIA-256-ECB";
    EVP_camellia_256_ofb => c"CAMELLIA-256-OFB";
    EVP_cast5_cbc => c"CAST5-CBC";
    EVP_cast5_cfb64 => c"CAST5-CFB";
    EVP_cast5_ecb => c"CAST5-ECB";
    EVP_cast5_ofb => c"CAST5-OFB";
    EVP_chacha20 => c"ChaCha20";
    EVP_des_cbc => c"DES-CBC";
    EVP_des_cfb1 => c"DES-CFB1";
    EVP_des_cfb64 => c"DES-CFB";
    EVP_des_cfb8 => c"DES-CFB8";
    EVP_des_ecb => c"DES-ECB";
    EVP_des_ede => c"DES-EDE";
    EVP_des_ede3 => c"DES-EDE3";
    EVP_des_ede3_cbc => c"DES-EDE3-CBC";
    EVP_des_ede3_cfb1 => c"DES-EDE3-CFB1";
    EVP_des_ede3_cfb64 => c"DES-EDE3-CFB";
    EVP_des_ede3_cfb8 => c"DES-EDE3-CFB8";
    EVP_des_ede3_ecb => c"DES-EDE3-ECB";
    EVP_des_ede3_ofb => c"DES-EDE3-OFB";
    EVP_des_ede3_wrap => c"DES3-WRAP";
    EVP_des_ede_cbc => c"DES-EDE-CBC";
    EVP_des_ede_cfb64 => c"DES-EDE-CFB";
    EVP_des_ede_ecb => c"DES-EDE-ECB";
    EVP_des_ede_ofb => c"DES-EDE-OFB";
    EVP_des_ofb => c"DES-OFB";
    EVP_desx_cbc => c"DESX-CBC";
    EVP_enc_null => c"NULL";
    EVP_idea_cbc => c"IDEA-CBC";
    EVP_idea_cfb64 => c"IDEA-CFB";
    EVP_idea_ecb => c"IDEA-ECB";
    EVP_idea_ofb => c"IDEA-OFB";
    EVP_rc2_40_cbc => c"RC2-40-CBC";
    EVP_rc2_64_cbc => c"RC2-64-CBC";
    EVP_rc2_cbc => c"RC2-CBC";
    EVP_rc2_cfb64 => c"RC2-CFB";
    EVP_rc2_ecb => c"RC2-ECB";
    EVP_rc2_ofb => c"RC2-OFB";
    EVP_rc4 => c"RC4";
    EVP_rc4_40 => c"RC4-40";
    EVP_rc4_hmac_md5 => c"RC4-HMAC-MD5";
    EVP_rc5_32_12_16_cbc => c"RC5-CBC";
    EVP_rc5_32_12_16_cfb64 => c"RC5-CFB";
    EVP_rc5_32_12_16_ecb => c"RC5-ECB";
    EVP_rc5_32_12_16_ofb => c"RC5-OFB";
    EVP_seed_cbc => c"SEED-CBC";
    EVP_seed_cfb128 => c"SEED-CFB";
    EVP_seed_ecb => c"SEED-ECB";
    EVP_seed_ofb => c"SEED-OFB";
}

/// Declares an integer accessor of `EVP_CIPHER` (0 if unknown).
macro_rules! getter {
    ($($(#[$d:meta])* $name:ident => |$c:ident| $e:expr;)+) => {$(
        $(#[$d])*
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(cipher: *const EvpCipher) -> c_int {
            crate::ffi::guard(0, || {
                known(cipher).map_or(0, |$c| $e)
            })
        }
    )+};
}

getter! {
    /// `EVP_CIPHER_get_nid`.
    EVP_CIPHER_get_nid => |c| c.nid;
    /// `EVP_CIPHER_get_type`.
    EVP_CIPHER_get_type => |c| c.type_;
    /// `EVP_CIPHER_get_block_size`.
    EVP_CIPHER_get_block_size => |c| c.block;
    /// `EVP_CIPHER_get_key_length`.
    EVP_CIPHER_get_key_length => |c| c_int::try_from(c.key_len).unwrap_or(0);
    /// `EVP_CIPHER_get_iv_length`.
    EVP_CIPHER_get_iv_length => |c| c_int::try_from(c.iv_len).unwrap_or(0);
    /// `EVP_CIPHER_get_mode`.
    EVP_CIPHER_get_mode => |c| c.mode();
}

/// `EVP_CIPHER_get_flags`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_CIPHER_get_flags(cipher: *const EvpCipher) -> c_ulong {
    crate::ffi::guard(0, || known(cipher).map_or(0, |c| c.flags))
}

/// `EVP_CIPHER_get0_name`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_CIPHER_get0_name(cipher: *const EvpCipher) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        known(cipher).map_or(core::ptr::null(), |c| c.name.as_ptr())
    })
}

/// `EVP_CIPHER_get0_description`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_CIPHER_get0_description(cipher: *const EvpCipher) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        known(cipher).map_or(core::ptr::null(), |c| c.desc.as_ptr())
    })
}

/// `EVP_CIPHER_is_a`.
///
/// # Safety
///
/// `name` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_is_a(cipher: *const EvpCipher, name: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: valid C string or null (contract).
        let n = unsafe { ffi::cstr_utf8(name) };
        match (known(cipher), n) {
            (Some(c), Some(n)) => c_int::from(c.matches(n)),
            _ => 0,
        }
    })
}

/// `EVP_CIPHER_names_do_all`: `fetch` objects only (legacy objects list
/// nothing, as in OpenSSL).
///
/// # Safety
///
/// `f` must be null or a function with the expected signature.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_names_do_all(
    cipher: *const EvpCipher,
    f: Option<unsafe extern "C" fn(*const c_char, *mut c_void)>,
    data: *mut c_void,
) -> c_int {
    ffi::guard(0, || {
        let Some(c) = known(cipher) else { return 0 };
        if let (Some(f), false) = (f, c.legacy) {
            for n in c.names {
                // SAFETY: callback supplied by the caller (contract), static
                // NUL-terminated string.
                unsafe { f(n.as_ptr(), data) };
            }
        }
        1
    })
}

/// `EVP_CIPHER_free`: no effect (static objects).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_CIPHER_free(_cipher: *mut EvpCipher) {
    crate::ffi::guard((), || {})
}

/// `EVP_CIPHER_up_ref`: no effect (static objects).
#[unsafe(no_mangle)]
pub extern "C" fn EVP_CIPHER_up_ref(cipher: *mut EvpCipher) -> c_int {
    crate::ffi::guard(0, || c_int::from(known(cipher).is_some()))
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

/// Streaming AEAD encryption in progress.
enum Sealer {
    /// AES-GCM.
    Gcm(Box<GcmSealer<Aes>>),
    /// ChaCha20-Poly1305.
    ChaCha(Box<ChaCha20Poly1305Sealer>),
}

/// Cipher context (`EVP_CIPHER_CTX`). Key and secret state wiped on free.
pub struct EvpCipherCtx {
    /// Algorithm.
    cipher: Option<&'static EvpCipher>,
    /// Direction: encryption?
    encrypt: bool,
    /// Key (algorithm size).
    key: Option<SecretBytes>,
    /// Message IV.
    iv: Option<Vec<u8>>,
    /// Next IV of the context's own generation (AES-GCM, [`ivgen`]).
    next_iv: Option<Vec<u8>>,
    /// Current IV length.
    iv_len: usize,
    /// Tag length (`EVP_CIPHER_CTX_get_tag_length`), `None`: the algorithm's
    /// default.
    tag_len: Option<usize>,
    /// Tag: expected (decryption) or computed (encryption).
    tag: Option<[u8; 16]>,
    /// Pending associated data (decryption, GCM-SIV, AES-SIV).
    aad: Vec<u8>,
    /// AES-SIV: lengths of the successive components of `aad` (one per
    /// `Update` with a null output, as OpenSSL).
    aad_parts: Vec<usize>,
    /// Streaming encryption.
    sealer: Option<Sealer>,
    /// Data processed (a single data `Update` for decryption, GCM-SIV and
    /// wraps).
    data_done: bool,
    /// Wrong tag: the message is rejected.
    failed: bool,
    /// `Final` done.
    finished: bool,
    /// Flags (`EVP_CIPHER_CTX_set_flags`).
    flags: c_int,
    /// Application data.
    app_data: *mut c_void,
    /// `libssl` ticket key context (`ticket_key_capture_ctx`): AES-CBC
    /// accepted at initialisation only to record the key, never usable for
    /// encryption.
    capture: bool,
    /// Key recorded in capture mode.
    captured: Option<SecretBytes>,
}

impl EvpCipherCtx {
    /// Empty context (direction: encryption, like OpenSSL).
    const fn new() -> Self {
        Self {
            cipher: None,
            encrypt: true,
            key: None,
            iv: None,
            next_iv: None,
            iv_len: 0,
            tag_len: None,
            tag: None,
            aad: Vec::new(),
            aad_parts: Vec::new(),
            sealer: None,
            data_done: false,
            failed: false,
            finished: false,
            flags: 0,
            app_data: core::ptr::null_mut(),
            capture: false,
            captured: None,
        }
    }

    /// New message: operation state reset (key, IV and parameters kept).
    fn restart(&mut self) {
        self.aad.clear();
        self.aad_parts.clear();
        self.sealer = None;
        self.data_done = false;
        self.failed = false;
        self.finished = false;
        self.tag = None;
    }

    /// Announced tag length.
    fn tag_length(&self) -> usize {
        match self.cipher.map(|c| c.kind) {
            Some(Kind::Gcm | Kind::GcmSiv | Kind::Siv) => self.tag_len.unwrap_or(16),
            Some(Kind::ChaCha) => self.tag_len.unwrap_or(0),
            _ => 0,
        }
    }
}

/// Context behind a C handle.
///
/// # Safety
///
/// `p` must be null or a context from [`EVP_CIPHER_CTX_new`], not freed,
/// with no other access during the call.
unsafe fn ctx_mut<'a>(p: *mut EvpCipherCtx) -> Option<&'a mut EvpCipherCtx> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// `EVP_CIPHER_CTX_new`.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_CIPHER_CTX_new() -> *mut EvpCipherCtx {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(EvpCipherCtx::new()))
}

/// Cipher context handed to a `libssl` ticket key callback: AES-CBC
/// initialisation only records the key (`captured_ticket_key`).
pub(crate) fn ticket_key_capture_ctx() -> *mut EvpCipherCtx {
    let mut c = EvpCipherCtx::new();
    c.capture = true;
    ffi::into_raw(c)
}

/// Key recorded by a context of [`ticket_key_capture_ctx`].
///
/// # Safety
///
/// `ctx`: null or a valid context with no other access during the call.
pub(crate) unsafe fn captured_ticket_key(ctx: *mut EvpCipherCtx) -> Option<SecretBytes> {
    // SAFETY: (a)–(c) contract forwarded to `ctx_mut`.
    unsafe { ctx_mut(ctx) }.and_then(|c| c.captured.take())
}

/// `EVP_CIPHER_CTX_free`: wipes then frees.
///
/// # Safety
///
/// `ctx` must be null or a context from [`EVP_CIPHER_CTX_new`], not freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_free(ctx: *mut EvpCipherCtx) {
    ffi::guard((), || {
        // SAFETY: (a)–(b) `ctx`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { ffi::free(ctx) }
    });
}

/// `EVP_CIPHER_CTX_reset`: resets the context to new.
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_reset(ctx: *mut EvpCipherCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        match unsafe { ctx_mut(ctx) } {
            Some(c) => {
                *c = EvpCipherCtx::new();
                1
            }
            None => 1,
        }
    })
}

/// Copy of a context (refused during streaming encryption).
fn duplicate(src: &EvpCipherCtx) -> Option<EvpCipherCtx> {
    if src.sealer.is_some() {
        raise!(
            lib::EVP,
            reason::EVP_INVALID_OPERATION,
            c"EVP_CIPHER_CTX_copy",
            "OpenTLS cannot copy a cipher context in the middle of a streaming encryption"
        );
        return None;
    }
    Some(EvpCipherCtx {
        cipher: src.cipher,
        encrypt: src.encrypt,
        key: src.key.as_ref().map(SecretBytes::duplicate),
        iv: src.iv.clone(),
        // Never two contexts producing the same nonces.
        next_iv: None,
        iv_len: src.iv_len,
        tag_len: src.tag_len,
        tag: src.tag,
        aad: src.aad.clone(),
        aad_parts: src.aad_parts.clone(),
        sealer: None,
        data_done: src.data_done,
        failed: src.failed,
        finished: src.finished,
        flags: src.flags,
        app_data: src.app_data,
        capture: false,
        captured: None,
    })
}

/// `EVP_CIPHER_CTX_copy`.
///
/// # Safety
///
/// `out` and `in_`: valid, distinct contexts (see [`EVP_CIPHER_CTX_free`]).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_copy(
    out: *mut EvpCipherCtx,
    in_: *const EvpCipherCtx,
) -> c_int {
    ffi::guard(0, || {
        if core::ptr::eq(out, in_) {
            return 1;
        }
        // SAFETY: valid context (contract), read-only.
        let Some(src) = (unsafe { ffi::handle(in_) }) else {
            raise!(
                lib::EVP,
                reason::EVP_INPUT_NOT_INITIALIZED,
                c"EVP_CIPHER_CTX_copy"
            );
            return 0;
        };
        let Some(copy) = duplicate(src) else { return 0 };
        // SAFETY: valid, distinct context (contract).
        match unsafe { ctx_mut(out) } {
            Some(dst) => {
                *dst = copy;
                1
            }
            None => 0,
        }
    })
}

/// `EVP_CIPHER_CTX_dup`.
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_dup(in_: *const EvpCipherCtx) -> *mut EvpCipherCtx {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid context (contract), read-only.
        let Some(src) = (unsafe { ffi::handle(in_) }) else {
            return core::ptr::null_mut();
        };
        duplicate(src).map_or(core::ptr::null_mut(), ffi::into_raw)
    })
}

/// Reads a context for the accessors.
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
unsafe fn ctx_ref<'a>(p: *const EvpCipherCtx) -> Option<&'a EvpCipherCtx> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// Declares an integer context accessor (`dflt` without context).
macro_rules! ctx_getter {
    ($($(#[$d:meta])* $name:ident ($dflt:expr) => |$c:ident| $e:expr;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// See [`EVP_CIPHER_CTX_free`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(ctx: *const EvpCipherCtx) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a) `ctx`: null (gives `None`) or a live object
                // handed out by this library (C contract), aligned by its
                // `Box`; (b) valid for the whole object; (c) shared borrow, no
                // write to it during the call.
                unsafe { ctx_ref(ctx) }.map_or($dflt, |$c| $e)
            })
        }
    )+};
}

ctx_getter! {
    /// `EVP_CIPHER_CTX_get_nid`.
    EVP_CIPHER_CTX_get_nid (0) => |c| c.cipher.map_or(0, |x| x.nid);
    /// `EVP_CIPHER_CTX_get_block_size`.
    EVP_CIPHER_CTX_get_block_size (0) => |c| c.cipher.map_or(0, |x| x.block);
    /// `EVP_CIPHER_CTX_get_key_length`.
    EVP_CIPHER_CTX_get_key_length (0) =>
        |c| c.cipher.map_or(0, |x| c_int::try_from(x.key_len).unwrap_or(0));
    /// `EVP_CIPHER_CTX_get_iv_length`.
    EVP_CIPHER_CTX_get_iv_length (0) => |c| c_int::try_from(c.iv_len).unwrap_or(0);
    /// `EVP_CIPHER_CTX_get_tag_length`.
    EVP_CIPHER_CTX_get_tag_length (0) => |c| c_int::try_from(c.tag_length()).unwrap_or(0);
    /// `EVP_CIPHER_CTX_is_encrypting`.
    EVP_CIPHER_CTX_is_encrypting (0) => |c| c_int::from(c.encrypt);
}

/// Algorithm of the context (`EVP_CIPHER_CTX_get0_cipher`).
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_get0_cipher(ctx: *const EvpCipherCtx) -> *const EvpCipher {
    ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(ctx) }
            .and_then(|c| c.cipher)
            .map_or(core::ptr::null(), EvpCipher::as_ptr)
    })
}

/// `EVP_CIPHER_CTX_get1_cipher` (static objects: same pointer).
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_get1_cipher(ctx: *mut EvpCipherCtx) -> *mut EvpCipher {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_CIPHER_CTX_get0_cipher`.
        unsafe { EVP_CIPHER_CTX_get0_cipher(ctx) }.cast_mut()
    })
}

/// `EVP_CIPHER_CTX_cipher` (legacy name of `get0_cipher`).
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_cipher(ctx: *const EvpCipherCtx) -> *const EvpCipher {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `EVP_CIPHER_CTX_get0_cipher`.
        unsafe { EVP_CIPHER_CTX_get0_cipher(ctx) }
    })
}

/// `EVP_CIPHER_CTX_set_padding`: not applicable to these modes.
#[unsafe(no_mangle)]
pub extern "C" fn EVP_CIPHER_CTX_set_padding(_ctx: *mut EvpCipherCtx, _pad: c_int) -> c_int {
    crate::ffi::guard(0, || 1)
}

/// Changes the key length: only the algorithm's own is accepted.
fn set_key_length(c: &EvpCipherCtx, len: c_int, func: &CStr) -> c_int {
    let Some(cipher) = c.cipher else {
        raise!(lib::EVP, reason::EVP_NO_CIPHER_SET, func);
        return 0;
    };
    if usize::try_from(len).ok() == Some(cipher.key_len) {
        return 1;
    }
    if cipher.kind == Kind::Gcm && func == c"EVP_CIPHER_CTX_set_key_length" {
        raise!(lib::EVP, reason::EVP_INVALID_KEY_LENGTH, func);
    } else {
        raise!(
            lib::PROV,
            reason::PROV_INVALID_KEY_LENGTH,
            c"set_ctx_params"
        );
    }
    0
}

/// `EVP_CIPHER_CTX_set_key_length`.
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_set_key_length(
    ctx: *mut EvpCipherCtx,
    keylen: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(ctx) }.map_or(0, |c| {
            set_key_length(c, keylen, c"EVP_CIPHER_CTX_set_key_length")
        })
    })
}

/// `EVP_CIPHER_CTX_set_flags`.
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_set_flags(ctx: *mut EvpCipherCtx, flags: c_int) {
    ffi::guard((), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx_mut(ctx) } {
            c.flags |= flags;
        }
    });
}

/// `EVP_CIPHER_CTX_clear_flags`.
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_clear_flags(ctx: *mut EvpCipherCtx, flags: c_int) {
    ffi::guard((), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx_mut(ctx) } {
            c.flags &= !flags;
        }
    });
}

/// `EVP_CIPHER_CTX_test_flags`.
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_test_flags(
    ctx: *const EvpCipherCtx,
    flags: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(ctx) }.map_or(0, |c| c.flags & flags)
    })
}

/// `EVP_CIPHER_CTX_get_app_data`.
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_get_app_data(ctx: *const EvpCipherCtx) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ctx_ref(ctx) }.map_or(core::ptr::null_mut(), |c| c.app_data)
    })
}

/// `EVP_CIPHER_CTX_set_app_data`.
///
/// # Safety
///
/// See [`EVP_CIPHER_CTX_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_set_app_data(ctx: *mut EvpCipherCtx, data: *mut c_void) {
    ffi::guard((), || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { ctx_mut(ctx) } {
            c.app_data = data;
        }
    });
}

// ---------------------------------------------------------------------------
// Parameters (ctrl, OSSL_PARAM)
// ---------------------------------------------------------------------------

/// OpenSSL internal function name for an algorithm's parameters.
const fn params_func(kind: Kind, get: bool) -> &'static CStr {
    match (kind, get) {
        (Kind::Gcm, false) => c"ossl_gcm_set_ctx_params",
        (Kind::Gcm, true) => c"ossl_gcm_get_ctx_params",
        (Kind::ChaCha, false) => c"chacha20_poly1305_set_ctx_params",
        (Kind::ChaCha, true) => c"chacha20_poly1305_get_ctx_params",
        (Kind::GcmSiv, false) => c"ossl_aes_gcm_siv_set_ctx_params",
        (Kind::GcmSiv, true) => c"ossl_aes_gcm_siv_get_ctx_params",
        (Kind::Kw | Kind::Kwp | Kind::KwInv | Kind::KwpInv, false) => c"aes_wrap_set_ctx_params",
        (Kind::Kw | Kind::Kwp | Kind::KwInv | Kind::KwpInv, true) => c"aes_wrap_get_ctx_params",
        (Kind::Siv, false) => c"aes_siv_set_ctx_params",
        (Kind::Siv, true) => c"aes_siv_get_ctx_params",
        (Kind::Pbes2Cbc | Kind::Refused, false) => c"aes_set_ctx_params",
        (Kind::Pbes2Cbc | Kind::Refused, true) => c"aes_get_ctx_params",
    }
}

/// Sets the IV length.
fn set_iv_len(c: &mut EvpCipherCtx, cipher: &EvpCipher, len: usize) -> bool {
    let func = params_func(cipher.kind, false);
    let ok = match cipher.kind {
        Kind::Gcm => (1..=MAX_GCM_IV).contains(&len),
        Kind::ChaCha | Kind::GcmSiv => len == 12,
        Kind::Kw
        | Kind::Kwp
        | Kind::KwInv
        | Kind::KwpInv
        | Kind::Siv
        | Kind::Pbes2Cbc
        | Kind::Refused => len == cipher.iv_len,
    };
    if !ok {
        if cipher.kind == Kind::GcmSiv && len != 0 {
            raise!(
                lib::PROV,
                reason::PROV_INVALID_IV_LENGTH,
                func,
                "OpenTLS supports AES-GCM-SIV with 12-byte nonces only"
            );
        } else {
            raise!(lib::PROV, reason::PROV_INVALID_IV_LENGTH, func);
        }
        return false;
    }
    if len != c.iv_len {
        c.iv_len = len;
        c.iv = None;
        c.next_iv = None;
        c.restart();
    }
    true
}

/// Sets the expected tag (`tag` non-null) or its length (`tag` null).
fn set_tag(c: &mut EvpCipherCtx, cipher: &EvpCipher, len: usize, tag: Option<&[u8]>) -> bool {
    let func = params_func(cipher.kind, false);
    let bad_len = match cipher.kind {
        Kind::ChaCha => reason::PROV_INVALID_TAG_LENGTH,
        _ => reason::PROV_INVALID_TAG,
    };
    if !cipher.kind.is_aead() {
        return true;
    }
    if len > 16 && cipher.kind != Kind::ChaCha {
        // OpenSSL: copy into the 16-byte internal buffer refused.
        raise!(
            lib::CRYPTO,
            reason::CRYPTO_TOO_SMALL_BUFFER,
            c"get_string_internal"
        );
        raise!(lib::PROV, reason::PROV_FAILED_TO_GET_PARAMETER, func);
        return false;
    }
    if len == 0 || len > 16 {
        raise!(lib::PROV, bad_len, func);
        return false;
    }
    let Some(tag) = tag else {
        // Length only: ChaCha20-Poly1305 accepts it (OpenSSL).
        if cipher.kind == Kind::ChaCha {
            c.tag_len = Some(len);
            return true;
        }
        raise!(
            lib::CRYPTO,
            reason::PASSED_NULL_PARAMETER,
            c"get_string_internal"
        );
        raise!(lib::PROV, reason::PROV_FAILED_TO_GET_PARAMETER, func);
        return false;
    };
    if c.encrypt {
        if cipher.kind == Kind::ChaCha {
            raise!(lib::PROV, reason::PROV_TAG_NOT_NEEDED, func);
        } else {
            raise!(lib::PROV, reason::PROV_INVALID_TAG, func);
        }
        return false;
    }
    let min = if cipher.kind == Kind::Gcm {
        MIN_GCM_TAG
    } else {
        16
    };
    if len < min {
        raise!(
            lib::PROV,
            reason::PROV_INVALID_TAG_LENGTH,
            func,
            &format!(
                "{len}-byte tags are refused by OpenTLS: {} requires at least {min} bytes \
                 to authenticate the message",
                cipher.name.to_string_lossy()
            )
        );
        return false;
    }
    let mut t = [0u8; 16];
    if let (Some(dst), Some(src)) = (t.get_mut(..len), tag.get(..len)) {
        dst.copy_from_slice(src);
    } else {
        return false;
    }
    c.tag = Some(t);
    c.tag_len = Some(len);
    true
}

/// `EVP_CIPHER_CTX_ctrl`.
///
/// # Safety
///
/// `ctx`: see [`EVP_CIPHER_CTX_free`]; `ptr` must suit the command (`arg`
/// bytes for tags and generated IVs, the IV length for a zero `arg` of
/// `EVP_CTRL_GCM_IV_GEN` and for `EVP_CTRL_GCM_SET_IV_FIXED` with -1, a key
/// for `EVP_CTRL_RAND_KEY`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_ctrl(
    ctx: *mut EvpCipherCtx,
    cmd: c_int,
    arg: c_int,
    ptr: *mut c_void,
) -> c_int {
    const FUNC: &CStr = c"EVP_CIPHER_CTX_ctrl";
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return 0;
        };
        let Some(cipher) = c.cipher else {
            raise!(lib::EVP, reason::EVP_NO_CIPHER_SET, FUNC);
            return 0;
        };
        match cmd {
            CTRL_INIT | CTRL_COPY => 1,
            CTRL_SET_KEY_LENGTH => set_key_length(c, arg, FUNC),
            CTRL_RAND_KEY => {
                let mut k = SecretBytes::zeroed(cipher.key_len);
                if crypto_core::rand::priv_bytes(k.expose_secret_mut()).is_err() {
                    return 0;
                }
                // SAFETY: `ptr`: buffer of `key_len` bytes (contract).
                c_int::from(unsafe { ffi::write(ptr.cast::<u8>(), k.expose_secret()) })
            }
            CTRL_AEAD_SET_IVLEN => match usize::try_from(arg) {
                Ok(len) if cipher.kind.is_aead() => c_int::from(set_iv_len(c, cipher, len)),
                Ok(_) => {
                    raise!(lib::EVP, reason::EVP_CTRL_NOT_IMPLEMENTED, FUNC);
                    0
                }
                Err(_) => 0,
            },
            CTRL_AEAD_SET_TAG => {
                let len = usize::try_from(arg).unwrap_or(0);
                let tag = if ptr.is_null() {
                    None
                } else {
                    // SAFETY: `ptr`: `arg` readable bytes (contract), bounded
                    // to 16 before reading.
                    unsafe { ffi::bytes(ptr.cast::<u8>().cast_const(), len.min(16)) }
                };
                c_int::from(set_tag(c, cipher, len, tag))
            }
            CTRL_AEAD_GET_TAG => {
                let len = usize::try_from(arg).unwrap_or(0);
                match get_tag(c, cipher, len) {
                    Some(t) => {
                        // SAFETY: `ptr`: `arg` writable bytes (contract).
                        c_int::from(unsafe { ffi::write(ptr.cast::<u8>(), t) })
                    }
                    None => 0,
                }
            }
            CTRL_GCM_IV_GEN if cipher.kind == Kind::Gcm => {
                // SAFETY: `ptr`: null or writable over the bytes requested
                // (contract).
                c_int::from(unsafe { ivgen::generate(c, arg, ptr.cast()) })
            }
            CTRL_AEAD_SET_IV_FIXED if cipher.kind == Kind::Gcm => {
                // SAFETY: `ptr`: null or readable over the fixed field, the
                // whole IV if `arg` is -1 (contract).
                c_int::from(unsafe { ivgen::set_fixed(c, arg, ptr.cast_const().cast()) })
            }
            CTRL_AEAD_TLS1_AAD | CTRL_GCM_SET_IV_INV if cipher.kind == Kind::Gcm => {
                raise!(
                    lib::EVP,
                    reason::EVP_CTRL_NOT_IMPLEMENTED,
                    FUNC,
                    "TLS 1.2 record helpers (explicit invocation field, record AAD) are not \
                     provided by OpenTLS: libssl handles TLS records"
                );
                0
            }
            CTRL_GCM_IV_GEN | CTRL_AEAD_SET_IV_FIXED | CTRL_AEAD_TLS1_AAD | CTRL_GCM_SET_IV_INV => {
                1
            }
            CTRL_GET_IVLEN => {
                raise!(lib::EVP, reason::EVP_CTRL_NOT_IMPLEMENTED, FUNC);
                0
            }
            _ => {
                raise!(lib::EVP, reason::EVP_CTRL_NOT_IMPLEMENTED, FUNC);
                0
            }
        }
    })
}

/// Computed tag, truncated to `len` bytes (encryption finished).
fn get_tag<'a>(c: &'a EvpCipherCtx, cipher: &EvpCipher, len: usize) -> Option<&'a [u8]> {
    let func = params_func(cipher.kind, true);
    if !cipher.kind.is_aead() {
        raise!(
            lib::EVP,
            reason::EVP_CTRL_NOT_IMPLEMENTED,
            c"EVP_CIPHER_CTX_ctrl"
        );
        return None;
    }
    if len == 0 || len > 16 {
        let r = if cipher.kind == Kind::ChaCha {
            reason::PROV_INVALID_TAG_LENGTH
        } else {
            reason::PROV_INVALID_TAG
        };
        raise!(lib::PROV, r, func);
        return None;
    }
    match (&c.tag, c.encrypt && c.finished) {
        (Some(t), true) => t.get(..len),
        _ => {
            raise!(lib::PROV, reason::PROV_INVALID_TAG, func);
            None
        }
    }
}

/// Applies input parameters (`OSSL_PARAM`).
///
/// # Safety
///
/// `p`: valid, terminated `OSSL_PARAM` array, or null.
unsafe fn apply_params(c: &mut EvpCipherCtx, cipher: &EvpCipher, p: *const OsslParam) -> bool {
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `parse`.
    let Some(list) = (unsafe { params::parse(p) }) else {
        return false;
    };
    for prm in &list {
        let ok = match prm.key {
            b"ivlen" => prm.as_usize().is_some_and(|l| set_iv_len(c, cipher, l)),
            b"keylen" => prm.as_usize().is_some_and(|l| {
                set_key_length(c, c_int::try_from(l).unwrap_or(-1), c"set_ctx_params") == 1
            }),
            b"tag" => match prm.octets() {
                Some(t) => set_tag(c, cipher, prm.data_size(), t),
                None => false,
            },
            _ => true,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// `EVP_CIPHER_CTX_set_params`.
///
/// # Safety
///
/// `ctx`: see [`EVP_CIPHER_CTX_free`]; `params`: terminated `OSSL_PARAM`
/// array, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_set_params(
    ctx: *mut EvpCipherCtx,
    params: *const OsslParam,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { ctx_mut(ctx) }) else {
            return 0;
        };
        let Some(cipher) = c.cipher else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `apply_params`.
        c_int::from(unsafe { apply_params(c, cipher, params) })
    })
}

/// `EVP_CIPHER_CTX_get_params`: `ivlen`, `keylen`, `taglen`, `tag` (after
/// encryption); other keys are ignored.
///
/// # Safety
///
/// `ctx`: see [`EVP_CIPHER_CTX_free`]; `params`: terminated, mutable
/// `OSSL_PARAM` array, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_CIPHER_CTX_get_params(
    ctx: *mut EvpCipherCtx,
    params: *mut OsslParam,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(c) = (unsafe { ctx_ref(ctx) }) else {
            return 0;
        };
        let Some(cipher) = c.cipher else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `parse_mut`.
        let Some(list) = (unsafe { params::parse_mut(params) }) else {
            return 0;
        };
        for prm in &list {
            let ok = match prm.key.as_slice() {
                b"ivlen" => prm.set_usize(c.iv_len),
                b"keylen" => prm.set_usize(cipher.key_len),
                b"taglen" => prm.set_usize(c.tag_length()),
                b"tag" => {
                    let want = 16usize;
                    match get_tag(c, cipher, want) {
                        Some(t) => prm.set_octets(t),
                        None => false,
                    }
                }
                _ => true,
            };
            if !ok {
                return 0;
            }
        }
        1
    })
}

// ---------------------------------------------------------------------------
// Initialisation
// ---------------------------------------------------------------------------

/// Common core of the `EVP_*Init*` functions.
///
/// # Safety
///
/// `ctx`: see [`EVP_CIPHER_CTX_free`]; `key` and `iv`: null or of the
/// algorithm's key / IV size; `params`: terminated array or null.
unsafe fn init(
    ctx: *mut EvpCipherCtx,
    cipher: *const EvpCipher,
    key: *const c_uchar,
    iv: *const c_uchar,
    enc: c_int,
    params: *const OsslParam,
) -> c_int {
    const FUNC: &CStr = c"evp_cipher_init_internal";
    // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some(c) = (unsafe { ctx_mut(ctx) }) else {
        return 0;
    };
    // Key buffer kept across a reset: a new key of the same length is
    // copied into it (locked, wiped region) instead of allocating another.
    let mut spare: Option<SecretBytes> = None;
    if !cipher.is_null() {
        let Some(new) = known(cipher) else {
            raise!(
                lib::EVP,
                reason::EVP_INITIALIZATION_ERROR,
                FUNC,
                "unknown EVP_CIPHER object (not created by OpenTLS)"
            );
            return 0;
        };
        // `libssl` ticket key callback (nginx, Apache, lighttpd initialise
        // AES-CBC with their ticket key): the key is only recorded; libssl
        // derives an AES-256-GCM ticket key from it (`tls_proto::ticket`).
        if c.capture && new.kind == Kind::Pbes2Cbc {
            if !key.is_null() {
                // SAFETY: (a)–(c) `key` readable for the algorithm's key size
                // (`EVP_EncryptInit_ex` contract), read only.
                if let Some(k) = unsafe { ffi::bytes(key, new.key_len) } {
                    c.captured = Some(SecretBytes::from_slice(k));
                }
            }
            return 1;
        }
        // AES-CBC exists only inside PBES2 (§1.12): never directly;
        // object of a refused constructor: unusable.
        if matches!(new.kind, Kind::Pbes2Cbc | Kind::Refused) {
            if !explain(FUNC, &String::from_utf8_lossy(new.name.to_bytes())) {
                err::not_provided(FUNC, "AES-CBC");
            }
            return 0;
        }
        // New algorithm: context reset to new (as OpenSSL's provider).
        // Legacy object: the context keeps the matching `fetch` object
        // (OpenSSL fetches the provider implementation).
        let new = LEGACY
            .iter()
            .position(|x| core::ptr::eq(x, new))
            .and_then(|i| FETCHED.get(i))
            .unwrap_or(new);
        let (flags, app) = (c.flags, c.app_data);
        spare = c.key.take();
        *c = EvpCipherCtx::new();
        c.flags = flags;
        c.app_data = app;
        c.cipher = Some(new);
        c.iv_len = new.iv_len;
    }
    let Some(cipher) = c.cipher else {
        raise!(lib::EVP, reason::EVP_NO_CIPHER_SET, FUNC);
        return 0;
    };
    match enc {
        -1 => {}
        0 => c.encrypt = false,
        _ => c.encrypt = true,
    }
    if !iv.is_null() && !cipher.kind.is_aead() {
        raise!(
            lib::EVP,
            reason::UNSUPPORTED,
            FUNC,
            "a custom AES key-wrap IV is not provided by OpenTLS (default RFC 3394/5649 IV only)"
        );
        return 0;
    }
    if !key.is_null() {
        // SAFETY: `key`: `key_len` readable bytes (OpenSSL contract).
        let Some(k) = (unsafe { ffi::bytes(key, cipher.key_len) }) else {
            return 0;
        };
        let mut buf = c.key.take().or(spare.take());
        match buf.as_mut().map(SecretBytes::expose_secret_mut) {
            Some(b) if b.len() == k.len() => b.copy_from_slice(k),
            _ => buf = Some(SecretBytes::from_slice(k)),
        }
        c.key = buf;
    }
    if !iv.is_null() {
        // SAFETY: `iv`: `iv_len` readable bytes (OpenSSL contract).
        let Some(v) = (unsafe { ffi::bytes(iv, c.iv_len) }) else {
            return 0;
        };
        c.iv = Some(v.to_vec());
        c.next_iv = None;
    }
    if c.next_iv.is_some() {
        // A generated IV serves one message: the next one needs `IV_GEN`.
        c.iv = None;
    }
    c.restart();
    // SAFETY: (a)–(c) the pointer arguments come unchanged from this function's
    // caller: its `# Safety` contract (pointers null or valid for their
    // lengths, exclusive access for the call) covers that of `apply_params`.
    c_int::from(unsafe { apply_params(c, cipher, params) })
}

/// Declares the initialization functions.
macro_rules! init_fns {
    ($($(#[$d:meta])* $name:ident ($($arg:ident: $t:ty),*) => |$c:ident, $k:ident, $i:ident| ($enc:expr, $p:expr, $reset:expr);)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `ctx`: valid context; `key` / `iv`: null or of the algorithm's size;
        /// `params`: terminated `OSSL_PARAM` array or null.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            ctx: *mut EvpCipherCtx,
            cipher: *const EvpCipher,
            $($arg: $t),*
        ) -> c_int {
            ffi::guard(0, || {
                let ($c, $k, $i) = (cipher, $k, $i);
                if $reset && !$c.is_null() {
                    // SAFETY: (a) `ctx`: null (gives `None`) or a live object
                    // handed out by this library (C contract), aligned by its
                    // `Box`; (b) valid for the whole object; (c) exclusive
                    // borrow for the call (the C API forbids concurrent use of
                    // one object).
                    if let Some(x) = unsafe { ctx_mut(ctx) } {
                        *x = EvpCipherCtx::new();
                    }
                }
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `init`.
                unsafe { init(ctx, $c, $k, $i, $enc, $p) }
            })
        }
    )+};
}

init_fns! {
    /// `EVP_CipherInit_ex2`.
    EVP_CipherInit_ex2(key: *const c_uchar, iv: *const c_uchar, enc: c_int, params: *const OsslParam)
        => |c, key, iv| (enc, params, false);
    /// `EVP_CipherInit_ex` (`impl`: engine, ignored).
    EVP_CipherInit_ex(_impl_: *mut c_void, key: *const c_uchar, iv: *const c_uchar, enc: c_int)
        => |c, key, iv| (enc, core::ptr::null(), false);
    /// `EVP_CipherInit`: resets the context to new if `cipher` is given.
    EVP_CipherInit(key: *const c_uchar, iv: *const c_uchar, enc: c_int)
        => |c, key, iv| (enc, core::ptr::null(), true);
    /// `EVP_EncryptInit_ex2`.
    EVP_EncryptInit_ex2(key: *const c_uchar, iv: *const c_uchar, params: *const OsslParam)
        => |c, key, iv| (1, params, false);
    /// `EVP_EncryptInit_ex`.
    EVP_EncryptInit_ex(_impl_: *mut c_void, key: *const c_uchar, iv: *const c_uchar)
        => |c, key, iv| (1, core::ptr::null(), false);
    /// `EVP_EncryptInit`.
    EVP_EncryptInit(key: *const c_uchar, iv: *const c_uchar)
        => |c, key, iv| (1, core::ptr::null(), true);
    /// `EVP_DecryptInit_ex2`.
    EVP_DecryptInit_ex2(key: *const c_uchar, iv: *const c_uchar, params: *const OsslParam)
        => |c, key, iv| (0, params, false);
    /// `EVP_DecryptInit_ex`.
    EVP_DecryptInit_ex(_impl_: *mut c_void, key: *const c_uchar, iv: *const c_uchar)
        => |c, key, iv| (0, core::ptr::null(), false);
    /// `EVP_DecryptInit`.
    EVP_DecryptInit(key: *const c_uchar, iv: *const c_uchar)
        => |c, key, iv| (0, core::ptr::null(), true);
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// Direction requested by the called function.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    /// `EVP_Encrypt*`.
    Encrypt,
    /// `EVP_Decrypt*`.
    Decrypt,
    /// `EVP_Cipher*`: direction of the context.
    Either,
}

/// Common checks of `*Update` / `*Final`: context, algorithm, direction.
fn check_dir<'a>(
    c: Option<&'a mut EvpCipherCtx>,
    dir: Dir,
    func: &CStr,
) -> Option<(&'a mut EvpCipherCtx, &'static EvpCipher)> {
    let c = c?;
    let ok = match dir {
        Dir::Encrypt => c.encrypt,
        Dir::Decrypt => !c.encrypt,
        Dir::Either => true,
    };
    match c.cipher {
        Some(cipher) if ok => Some((c, cipher)),
        _ => {
            raise!(lib::EVP, reason::EVP_INVALID_OPERATION, func);
            None
        }
    }
}

/// Prepared AES key.
fn aes(c: &EvpCipherCtx) -> Option<Aes> {
    Aes::new(c.key.as_ref()?.expose_secret()).ok()
}

/// 12-byte IV (ChaCha20-Poly1305, GCM-SIV).
fn iv12(c: &EvpCipherCtx) -> Option<[u8; 12]> {
    c.iv.as_deref()?.try_into().ok()
}

/// "Missing key or IV" error (intended deviation: OpenSSL sometimes encrypts).
fn missing_key_or_iv(c: &EvpCipherCtx, func: &CStr) -> bool {
    if c.key.is_none() {
        raise!(
            lib::PROV,
            reason::PROV_NO_KEY_SET,
            func,
            "no key set: OpenTLS refuses to process data without a key"
        );
        return true;
    }
    if c.iv.is_none() && c.cipher.is_none_or(|x| x.kind != Kind::Siv) {
        raise!(
            lib::PROV,
            reason::PROV_CIPHER_OPERATION_FAILED,
            func,
            "no IV set: OpenTLS refuses to process data with an implicit IV"
        );
        return true;
    }
    false
}

/// Starts streaming encryption (GCM, ChaCha20-Poly1305) if needed.
fn sealer<'a>(c: &'a mut EvpCipherCtx, cipher: &EvpCipher, func: &CStr) -> Option<&'a mut Sealer> {
    if c.sealer.is_none() {
        if missing_key_or_iv(c, func) {
            return None;
        }
        let iv = c.iv.as_deref()?;
        let s = match cipher.kind {
            Kind::Gcm => AesGcm::new(aes(c)?)
                .sealer(iv)
                .ok()
                .map(|s| Sealer::Gcm(Box::new(s))),
            Kind::ChaCha => {
                let k: &[u8; 32] = c.key.as_ref()?.expose_secret().try_into().ok()?;
                let n = iv12(c)?;
                ChaCha20Poly1305::new(k)
                    .sealer(&n)
                    .ok()
                    .map(|s| Sealer::ChaCha(Box::new(s)))
            }
            _ => None,
        };
        c.sealer = s;
    }
    c.sealer.as_mut()
}

/// Associated data (`out` null).
fn update_aad(c: &mut EvpCipherCtx, cipher: &EvpCipher, aad: &[u8], func: &CStr) -> bool {
    let fail = |data: Option<&str>| {
        match data {
            Some(d) => raise!(lib::PROV, reason::PROV_CIPHER_OPERATION_FAILED, func, d),
            None => raise!(lib::PROV, reason::PROV_CIPHER_OPERATION_FAILED, func),
        }
        false
    };
    if c.finished || c.data_done {
        return cipher.kind != Kind::ChaCha && fail(None);
    }
    if c.encrypt && matches!(cipher.kind, Kind::Gcm | Kind::ChaCha) {
        let ok = match sealer(c, cipher, func) {
            Some(Sealer::Gcm(s)) => s.aad(aad).is_ok(),
            Some(Sealer::ChaCha(s)) => s.aad(aad).is_ok(),
            None => return false,
        };
        // ChaCha20-Poly1305: silent failure, as OpenSSL.
        return ok || (cipher.kind != Kind::ChaCha && fail(None));
    }
    if missing_key_or_iv(c, func) {
        return false;
    }
    if c.aad.len().saturating_add(aad.len()) > MAX_BUFFERED_AAD {
        return fail(Some(
            "additional authenticated data too large (OpenTLS limit: 256 MiB)",
        ));
    }
    if cipher.kind == Kind::Siv {
        // RFC 5297: at most 126 components (S2V); checked here so that the
        // failure comes from the offending call.
        if c.aad_parts.len() >= SIV_MAX_AAD_PARTS {
            return fail(Some(
                "AES-SIV accepts at most 126 associated data components (RFC 5297)",
            ));
        }
        c.aad_parts.push(aad.len());
    }
    c.aad.extend_from_slice(aad);
    true
}

/// Largest number of AES-SIV associated data components (RFC 5297 §7).
const SIV_MAX_AAD_PARTS: usize = 126;

/// AES-SIV associated data components, cut from the concatenated buffer.
fn siv_aad(c: &EvpCipherCtx) -> Vec<&[u8]> {
    let mut parts = Vec::with_capacity(c.aad_parts.len());
    let mut rest = c.aad.as_slice();
    for &n in &c.aad_parts {
        let (head, tail) = rest.split_at(n.min(rest.len()));
        parts.push(head);
        rest = tail;
    }
    parts
}

/// Message for the "single Update" decryption rule.
const SINGLE_UPDATE: &str = "OpenTLS decrypts an AEAD message in a single EVP_DecryptUpdate \
     call: the tag is verified before any plaintext is released";

/// AEAD data: encrypts or decrypts `input` into `out`.
///
/// # Safety
///
/// `out`: `input.len()` writable bytes.
unsafe fn update_aead(
    c: &mut EvpCipherCtx,
    cipher: &EvpCipher,
    out: *mut u8,
    input: &[u8],
    func: &CStr,
) -> bool {
    let fail = |r: c_int, d: Option<&str>| {
        match d {
            Some(d) => raise!(lib::PROV, r, func, d),
            None => raise!(lib::PROV, r, func),
        }
        false
    };
    if c.finished {
        // ChaCha20-Poly1305: silent failure, as OpenSSL.
        return cipher.kind != Kind::ChaCha && fail(reason::PROV_CIPHER_OPERATION_FAILED, None);
    }
    // Wiped work buffer: plaintext passes through it only after
    // authentication (decryption) or before encryption.
    let mut buf = SecretBytes::from_slice(input);
    let ok = if c.encrypt {
        match cipher.kind {
            Kind::Gcm | Kind::ChaCha => {
                let r = match sealer(c, cipher, func) {
                    Some(Sealer::Gcm(s)) => s.encrypt(buf.expose_secret_mut()),
                    Some(Sealer::ChaCha(s)) => s.encrypt(buf.expose_secret_mut()),
                    None => return false,
                };
                r.is_ok() || fail(reason::PROV_CIPHER_OPERATION_FAILED, None)
            }
            _ => {
                // GCM-SIV: a single data Update (OpenSSL: 0 without
                // error for the second).
                if c.data_done {
                    return false;
                }
                if missing_key_or_iv(c, func) {
                    return false;
                }
                if cipher.kind == Kind::Siv {
                    let Some(siv) = c
                        .key
                        .as_ref()
                        .and_then(|k| AesSiv::new(k.expose_secret()).ok())
                    else {
                        return fail(reason::PROV_CIPHER_OPERATION_FAILED, None);
                    };
                    let sealed = siv.seal_in_place(&siv_aad(c), buf.expose_secret_mut());
                    return match sealed {
                        Ok(t) => {
                            c.tag = Some(t);
                            c.data_done = true;
                            // SAFETY: (a) `out` non-null for a non-empty
                            // input (checked by the caller), alignment 1;
                            // (b) `input.len()` writable bytes (contract);
                            // (c) `buf` is an internal buffer.
                            unsafe { ffi::write(out, buf.expose_secret()) }
                        }
                        Err(_) => fail(reason::PROV_CIPHER_OPERATION_FAILED, None),
                    };
                }
                let (Some(siv), Some(n)) = (
                    c.key
                        .as_ref()
                        .and_then(|k| AesGcmSiv::new(k.expose_secret()).ok()),
                    iv12(c),
                ) else {
                    return fail(reason::PROV_CIPHER_OPERATION_FAILED, None);
                };
                match siv.seal_in_place(&n, &c.aad, buf.expose_secret_mut()) {
                    Ok(t) => {
                        c.tag = Some(t);
                        c.data_done = true;
                        true
                    }
                    Err(_) => fail(reason::PROV_CIPHER_OPERATION_FAILED, None),
                }
            }
        }
    } else {
        if c.data_done {
            return fail(reason::PROV_UPDATE_CALL_OUT_OF_ORDER, Some(SINGLE_UPDATE));
        }
        if missing_key_or_iv(c, func) {
            return false;
        }
        let Some(tag) = c.tag else {
            return fail(
                reason::PROV_TAG_NOT_SET,
                Some(
                    "set the expected tag (EVP_CTRL_AEAD_SET_TAG) before the ciphertext: \
                     OpenTLS never releases unauthenticated plaintext",
                ),
            );
        };
        c.data_done = true;
        let tag_len = c.tag_len.unwrap_or(16);
        if open(c, cipher, &tag, tag_len, buf.expose_secret_mut()) {
            true
        } else {
            c.failed = true;
            return fail(
                reason::PROV_CIPHER_OPERATION_FAILED,
                Some(
                    "authentication failed (wrong tag, AAD or ciphertext; OpenTLS verifies the whole \
                     message in a single EVP_DecryptUpdate call): no plaintext released",
                ),
            );
        }
    };
    // SAFETY: `out`: `input.len()` writable bytes (contract); `buf`
    // is a distinct internal buffer.
    ok && unsafe { ffi::write(out, buf.expose_secret()) }
}

/// Checks the tag then decrypts `buf` in place (all or nothing).
fn open(
    c: &EvpCipherCtx,
    cipher: &EvpCipher,
    tag: &[u8; 16],
    tag_len: usize,
    buf: &mut [u8],
) -> bool {
    match cipher.kind {
        Kind::Gcm => c.iv.as_deref().zip(aes(c)).is_some_and(|(iv, a)| {
            tag.get(..tag_len)
                .is_some_and(|t| AesGcm::new(a).open_in_place(iv, &c.aad, buf, t).is_ok())
        }),
        Kind::ChaCha => {
            let (Some(k), Some(n)) = (
                c.key
                    .as_ref()
                    .and_then(|k| <&[u8; 32]>::try_from(k.expose_secret()).ok()),
                iv12(c),
            ) else {
                return false;
            };
            ChaCha20Poly1305::new(k)
                .open_in_place(&n, &c.aad, buf, tag)
                .is_ok()
        }
        Kind::GcmSiv => {
            let (Some(siv), Some(n)) = (
                c.key
                    .as_ref()
                    .and_then(|k| AesGcmSiv::new(k.expose_secret()).ok()),
                iv12(c),
            ) else {
                return false;
            };
            siv.open_in_place(&n, &c.aad, buf, tag).is_ok()
        }
        Kind::Siv => c
            .key
            .as_ref()
            .and_then(|k| AesSiv::new(k.expose_secret()).ok())
            .is_some_and(|siv| siv.open_in_place(&siv_aad(c), buf, tag).is_ok()),
        Kind::Kw | Kind::Kwp | Kind::KwInv | Kind::KwpInv | Kind::Pbes2Cbc | Kind::Refused => false,
    }
}

/// Wraps or unwraps (a single call); `out` null: size only.
///
/// # Safety
///
/// `out`: null or large enough for the result (input size + 8 at most).
unsafe fn update_wrap(
    c: &mut EvpCipherCtx,
    cipher: &EvpCipher,
    out: *mut u8,
    input: &[u8],
    func: &CStr,
) -> Option<usize> {
    let fail = |r: c_int| {
        raise!(lib::PROV, r, func);
        None
    };
    let n = input.len();
    if n == 0 {
        return Some(0);
    }
    let pad = cipher.kind.is_padded_wrap();
    let inverse = matches!(cipher.kind, Kind::KwInv | Kind::KwpInv);
    let needed = if c.encrypt {
        if !pad && !n.is_multiple_of(8) {
            return fail(reason::PROV_INVALID_INPUT_LENGTH);
        }
        if pad { n.div_ceil(8) * 8 + 8 } else { n + 8 }
    } else {
        if !n.is_multiple_of(8) || n < 16 {
            return fail(reason::PROV_INVALID_INPUT_LENGTH);
        }
        n - 8
    };
    if out.is_null() {
        return Some(needed);
    }
    if c.data_done {
        return fail(reason::PROV_UPDATE_CALL_OUT_OF_ORDER);
    }
    if c.key.is_none() {
        raise!(lib::PROV, reason::PROV_NO_KEY_SET, func);
        return None;
    }
    let a = aes(c)?;
    let mut buf = SecretBytes::zeroed(needed.max(16));
    let f = match (c.encrypt, pad, inverse) {
        (true, false, false) => keywrap::aes_key_wrap,
        (true, true, false) => keywrap::aes_key_wrap_pad,
        (false, false, false) => keywrap::aes_key_unwrap,
        (false, true, false) => keywrap::aes_key_unwrap_pad,
        (true, false, true) => keywrap::aes_key_wrap_inv,
        (true, true, true) => keywrap::aes_key_wrap_pad_inv,
        (false, false, true) => keywrap::aes_key_unwrap_inv,
        (false, true, true) => keywrap::aes_key_unwrap_pad_inv,
    };
    let r = f(&a, input, buf.expose_secret_mut());
    let Ok(len) = r else {
        return fail(reason::PROV_CIPHER_OPERATION_FAILED);
    };
    c.data_done = true;
    let res = buf.expose_secret().get(..len)?;
    // SAFETY: `out`: `needed ≥ len` writable bytes (contract); `buf`
    // is a distinct internal buffer.
    unsafe { ffi::write(out, res) }.then_some(len)
}

/// Core of the `*Update` functions.
///
/// # Safety
///
/// `EVP_EncryptUpdate` contract: `out` large enough, `in_` of `inl` bytes,
/// `outl` writable.
unsafe fn update(
    ctx: *mut EvpCipherCtx,
    out: *mut c_uchar,
    outl: *mut c_int,
    in_: *const c_uchar,
    inl: c_int,
    dir: Dir,
    func: &CStr,
) -> c_int {
    // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some((c, cipher)) = check_dir(unsafe { ctx_mut(ctx) }, dir, func) else {
        // SAFETY: `outl` writable or null.
        unsafe { ffi::set(outl, 0) };
        return 0;
    };
    if outl.is_null() {
        raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, func);
        return 0;
    }
    // SAFETY: `outl` non-null, writable (contract).
    unsafe { ffi::set(outl, 0) };
    let Ok(n) = usize::try_from(inl) else {
        raise!(lib::EVP, reason::EVP_INVALID_LENGTH, func);
        return 0;
    };
    // Output extent: `n` (AEAD), at most `⌈n/8⌉·8 + 8` (wrapping) or
    // `n - 8` (unwrapping).
    let out_extent = if cipher.kind.is_aead() {
        n
    } else if c.encrypt {
        n.div_ceil(8).saturating_mul(8).saturating_add(8)
    } else {
        n.saturating_sub(8)
    };
    let aliasing = ffi::overlap(in_, n, out, out_extent);
    if aliasing == ffi::Overlap::Partial {
        // OpenSSL 4.0 providers process such buffers silently, with
        // unspecified output; OpenTLS refuses them (CLAUDE.md §0.3.2) with
        // the legacy EVP reason.
        raise!(lib::EVP, reason::EVP_PARTIALLY_OVERLAPPING, func);
        return 0;
    }
    let pfunc: &CStr = match cipher.kind {
        Kind::Gcm => c"ossl_gcm_stream_update",
        Kind::ChaCha => c"chacha20_poly1305_cipher",
        Kind::GcmSiv => c"ossl_aes_gcm_siv_stream_update",
        Kind::Siv => c"siv_cipher",
        Kind::Kw | Kind::Kwp | Kind::KwInv | Kind::KwpInv => c"aes_wrap_cipher_internal",
        Kind::Pbes2Cbc | Kind::Refused => c"ossl_cipher_generic_block_update",
    };
    if cipher.kind.is_aead() {
        // Null input: empty (associated data) or error (data).
        // SAFETY: `in_`: `inl` readable bytes (contract); null accepted.
        let input = unsafe { ffi::bytes(in_, n) };
        if out.is_null() {
            let aad = input.unwrap_or(&[]);
            if !update_aad(c, cipher, aad, pfunc) {
                return 0;
            }
            let reported = if in_.is_null() { 0 } else { inl };
            // SAFETY: `outl` non-null (checked).
            unsafe { ffi::set(outl, reported) };
            return 1;
        }
        let Some(input) = input else {
            raise!(lib::PROV, reason::PROV_CIPHER_OPERATION_FAILED, pfunc);
            return 0;
        };
        // AES-SIV processes an empty message at once, as OpenSSL (the tag
        // is then checked by this call, not by `Final`).
        if input.is_empty() && cipher.kind != Kind::Siv {
            return 1;
        }
        // Streaming encryption (GCM, ChaCha20-Poly1305): the plaintext is
        // placed in `out` and encrypted there, with no internal buffer.
        if c.encrypt && !c.finished && matches!(cipher.kind, Kind::Gcm | Kind::ChaCha) {
            // SAFETY: (a) `out` non-null (tested above), alignment 1; (b)
            // `inl` writable bytes (C contract); (c) `input` is either `out`
            // itself (exact in place: nothing to copy) or disjoint from it
            // (checked by `ffi::overlap`), and is no longer read afterwards.
            if aliasing != ffi::Overlap::Exact && !unsafe { ffi::write(out, input) } {
                return 0;
            }
            // SAFETY: as above; `input` is no longer used, so this is the
            // only live reference to these `n` bytes during the call.
            let dst = unsafe { core::slice::from_raw_parts_mut(out, n) };
            // `None`: no key or IV (error raised by `sealer`).
            let r = match sealer(c, cipher, pfunc) {
                Some(Sealer::Gcm(s)) => Some(s.encrypt(dst).is_ok()),
                Some(Sealer::ChaCha(s)) => Some(s.encrypt(dst).is_ok()),
                None => None,
            };
            if r != Some(true) {
                // No plaintext left behind in the output on failure.
                dst.fill(0);
                if r == Some(false) {
                    raise!(lib::PROV, reason::PROV_CIPHER_OPERATION_FAILED, pfunc);
                }
                return 0;
            }
            // SAFETY: `outl` non-null (checked).
            unsafe { ffi::set(outl, inl) };
            return 1;
        }
        // In place (`out == in_`): the borrowed input must not live while
        // `out` is written, so it is copied first (wiped buffer).
        let owned;
        let input = if aliasing == ffi::Overlap::Exact {
            owned = SecretBytes::from_slice(input);
            owned.expose_secret()
        } else {
            input
        };
        // SAFETY: (a) `out` non-null (tested above), alignment 1; (b)
        // `inl` writable bytes (C contract); (c) `input` is either disjoint
        // from `out` (checked by `ffi::overlap`) or an internal copy.
        if !unsafe { update_aead(c, cipher, out, input, pfunc) } {
            return 0;
        }
        // SAFETY: `outl` non-null (checked).
        unsafe { ffi::set(outl, inl) };
        return 1;
    }
    // SAFETY: `in_`: `inl` readable bytes (contract).
    let Some(input) = (unsafe { ffi::bytes(in_, n) }) else {
        raise!(lib::PROV, reason::PROV_CIPHER_OPERATION_FAILED, pfunc);
        return 0;
    };
    let owned;
    let input = if aliasing == ffi::Overlap::Exact {
        owned = SecretBytes::from_slice(input);
        owned.expose_secret()
    } else {
        input
    };
    // SAFETY: (a) `out` null (size query) or non-null, alignment 1; (b)
    // large enough for the result (C contract); (c) `input` is disjoint
    // from `out` (checked by `ffi::overlap`) or an internal copy.
    match unsafe { update_wrap(c, cipher, out, input, pfunc) } {
        Some(len) => {
            // SAFETY: `outl` non-null (checked).
            unsafe { ffi::set(outl, c_int::try_from(len).unwrap_or(0)) };
            1
        }
        None => 0,
    }
}

/// Core of the `*Final` functions.
///
/// # Safety
///
/// `outl` writable; `out` is never written (no leftover).
unsafe fn finalize(ctx: *mut EvpCipherCtx, outl: *mut c_int, dir: Dir, func: &CStr) -> c_int {
    // SAFETY: (a) `ctx`: null (gives `None`) or a live object handed out by
    // this library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    let Some((c, cipher)) = check_dir(unsafe { ctx_mut(ctx) }, dir, func) else {
        // SAFETY: `outl` writable or null.
        unsafe { ffi::set(outl, 0) };
        return 0;
    };
    if outl.is_null() {
        raise!(lib::EVP, reason::PASSED_NULL_PARAMETER, func);
        return 0;
    }
    // SAFETY: `outl` non-null, writable (contract).
    unsafe { ffi::set(outl, 0) };
    if !cipher.kind.is_aead() {
        return 1;
    }
    if c.finished || c.failed {
        return 0;
    }
    let pfunc: &CStr = c"gcm_cipher_internal";
    if c.encrypt {
        match cipher.kind {
            Kind::Gcm | Kind::ChaCha => {
                if sealer(c, cipher, pfunc).is_none() {
                    return 0;
                }
                let tag = match c.sealer.take() {
                    Some(Sealer::Gcm(s)) => s.finish(),
                    Some(Sealer::ChaCha(s)) => s.finish(),
                    None => return 0,
                };
                c.tag = Some(tag);
            }
            _ => {
                if !c.data_done {
                    let mut empty = [0u8; 0];
                    // SAFETY: empty input: `out` is not written.
                    if !unsafe { update_aead(c, cipher, empty.as_mut_ptr(), &[], pfunc) } {
                        return 0;
                    }
                }
            }
        }
        c.finished = true;
        return 1;
    }
    if !c.data_done {
        // Empty message: the tag is checked here.
        if c.tag.is_none() {
            raise!(lib::PROV, reason::PROV_TAG_NOT_SET, pfunc);
            return 0;
        }
        let mut empty = [0u8; 0];
        // SAFETY: empty input: nothing is written.
        if !unsafe { update_aead(c, cipher, empty.as_mut_ptr(), &[], pfunc) } {
            return 0;
        }
    }
    c.finished = true;
    1
}

/// C name of an API function (string NUL-terminated by `concat!`).
fn fname(s: &'static str) -> &'static CStr {
    CStr::from_bytes_with_nul(s.as_bytes()).unwrap_or(c"EVP")
}

/// Declares the `*Update` functions.
macro_rules! update_fns {
    ($($(#[$d:meta])* $name:ident => $dir:expr;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `ctx`: valid context; `in_`: `inl` readable bytes; `out`: at least
        /// `inl` writable bytes (+ 8 for AES-KW wrapping, + 15 for AES-KWP) or
        /// null (associated data, wrap size); `outl` writable.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            ctx: *mut EvpCipherCtx,
            out: *mut c_uchar,
            outl: *mut c_int,
            in_: *const c_uchar,
            inl: c_int,
        ) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `update`.
                unsafe { update(ctx, out, outl, in_, inl, $dir, fname(concat!(stringify!($name), "\0"))) }
            })
        }
    )+};
}

update_fns! {
    /// `EVP_EncryptUpdate`.
    EVP_EncryptUpdate => Dir::Encrypt;
    /// `EVP_DecryptUpdate`: a single data call, tag set beforehand (see the
    /// module header).
    EVP_DecryptUpdate => Dir::Decrypt;
    /// `EVP_CipherUpdate`.
    EVP_CipherUpdate => Dir::Either;
}

/// Declares the `*Final` functions.
macro_rules! final_fns {
    ($($(#[$d:meta])* $name:ident => $dir:expr;)+) => {$(
        $(#[$d])*
        ///
        /// # Safety
        ///
        /// `ctx`: valid context; `outl` writable (`out` is never written: these
        /// modes have no leftover).
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            ctx: *mut EvpCipherCtx,
            _out: *mut c_uchar,
            outl: *mut c_int,
        ) -> c_int {
            ffi::guard(0, || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `finalize`.
                unsafe { finalize(ctx, outl, $dir, fname(concat!(stringify!($name), "\0"))) }
            })
        }
    )+};
}

final_fns! {
    /// `EVP_EncryptFinal_ex`.
    EVP_EncryptFinal_ex => Dir::Encrypt;
    /// `EVP_EncryptFinal`.
    EVP_EncryptFinal => Dir::Encrypt;
    /// `EVP_DecryptFinal_ex`: 0 if the tag has not been checked.
    EVP_DecryptFinal_ex => Dir::Decrypt;
    /// `EVP_DecryptFinal`.
    EVP_DecryptFinal => Dir::Decrypt;
    /// `EVP_CipherFinal_ex`.
    EVP_CipherFinal_ex => Dir::Either;
    /// `EVP_CipherFinal`.
    EVP_CipherFinal => Dir::Either;
}

#[cfg(test)]
// Tests: sequences of C API calls under one contract (valid local
// buffers), documented per block rather than per call.
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const IV: [u8; 12] = [9; 12];

    /// Encrypts `pt` in two pieces with `cipher`; returns (ciphertext, tag).
    fn seal(cipher: *const EvpCipher, pt: &[u8]) -> (Vec<u8>, [u8; 16]) {
        let mut ct = vec![0u8; pt.len()];
        let mut tag = [0u8; 16];
        let mut ol = 0;
        unsafe {
            let x = EVP_CIPHER_CTX_new();
            assert_eq!(
                EVP_EncryptInit_ex2(x, cipher, KEY.as_ptr(), IV.as_ptr(), core::ptr::null()),
                1
            );
            assert_eq!(
                EVP_EncryptUpdate(x, core::ptr::null_mut(), &mut ol, b"aad".as_ptr(), 3),
                1
            );
            let half = pt.len() / 2;
            assert_eq!(
                EVP_EncryptUpdate(x, ct.as_mut_ptr(), &mut ol, pt.as_ptr(), half as c_int),
                1
            );
            assert_eq!(
                EVP_EncryptUpdate(
                    x,
                    ct.as_mut_ptr().add(half),
                    &mut ol,
                    pt.as_ptr().add(half),
                    (pt.len() - half) as c_int
                ),
                1
            );
            assert_eq!(EVP_EncryptFinal_ex(x, core::ptr::null_mut(), &mut ol), 1);
            assert_eq!(
                EVP_CIPHER_CTX_ctrl(x, CTRL_AEAD_GET_TAG, 16, tag.as_mut_ptr().cast()),
                1
            );
            EVP_CIPHER_CTX_free(x);
        }
        (ct, tag)
    }

    /// Decrypts in a single Update; `tag_first`: tag set beforehand.
    fn open(
        cipher: *const EvpCipher,
        ct: &[u8],
        tag: &[u8; 16],
        tag_first: bool,
    ) -> (c_int, Vec<u8>) {
        let mut out = vec![0xEEu8; ct.len()];
        let mut ol = 0;
        unsafe {
            let x = EVP_CIPHER_CTX_new();
            EVP_DecryptInit_ex2(x, cipher, KEY.as_ptr(), IV.as_ptr(), core::ptr::null());
            if tag_first {
                EVP_CIPHER_CTX_ctrl(x, CTRL_AEAD_SET_TAG, 16, tag.as_ptr().cast_mut().cast());
            }
            EVP_DecryptUpdate(x, core::ptr::null_mut(), &mut ol, b"aad".as_ptr(), 3);
            let r = EVP_DecryptUpdate(x, out.as_mut_ptr(), &mut ol, ct.as_ptr(), ct.len() as c_int);
            let f = EVP_DecryptFinal_ex(x, core::ptr::null_mut(), &mut ol);
            EVP_CIPHER_CTX_free(x);
            (r & f, out)
        }
    }

    #[test]
    fn decryption_never_releases_unauthenticated_plaintext() {
        crate::err::clear();
        let pt: Vec<u8> = (0..100u8).collect();
        for cipher in [
            EVP_aes_128_gcm(),
            EVP_aes_256_gcm(),
            EVP_chacha20_poly1305(),
        ] {
            let (ct, tag) = seal(cipher, &pt);
            assert_eq!(open(cipher, &ct, &tag, true), (1, pt.clone()));
            // Tag after the ciphertext: refused, buffer untouched.
            let (r, out) = open(cipher, &ct, &tag, false);
            assert_eq!(r, 0);
            assert!(out.iter().all(|&b| b == 0xEE));
            // Wrong tag: refused, buffer untouched.
            let mut bad = tag;
            bad[0] ^= 1;
            let (r, out) = open(cipher, &ct, &bad, true);
            assert_eq!(r, 0);
            assert!(out.iter().all(|&b| b == 0xEE));
        }
        crate::err::clear();
    }

    #[test]
    fn prohibited_ciphers_are_refused_with_explanation() {
        crate::err::clear();
        // Unusable object, never `NULL` (`enc` null: key written in
        // plaintext by `PEM_write_bio_PrivateKey`).
        let des = EVP_des_ede3_cbc();
        assert!(known(des).is_some_and(|c| c.kind == Kind::Refused));
        let data = crate::err::last_data().unwrap_or_default();
        assert!(
            data.contains("prohibited by the OpenTLS security policy"),
            "{data}"
        );
        crate::err::clear();
        // decisions.md §1.17: AES-192-GCM and AES-192-GCM-SIV provided.
        assert!(known(EVP_aes_192_gcm()).is_some_and(|c| c.kind == Kind::Gcm && c.key_len == 24));
        assert!(
            lookup("AES-192-GCM-SIV", false)
                .is_some_and(|c| c.kind == Kind::GcmSiv && c.key_len == 24)
        );
        assert!(lookup("AES-256-SIV", false).is_some_and(|c| c.key_len == 64));
        assert!(lookup("AES-256-SIV", true).is_none());
        assert!(explain(c"test", "NULL"));
        let data = crate::err::last_data().unwrap_or_default();
        assert!(data.contains("not provided by OpenTLS"), "{data}");
        crate::err::clear();
        // Every initialization is refused with the policy text.
        let ctx = EVP_CIPHER_CTX_new();
        // SAFETY: new context; null key and IV accepted.
        let r = unsafe {
            EVP_EncryptInit_ex2(
                ctx,
                des,
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
            )
        };
        assert_eq!(r, 0);
        let data = crate::err::last_data().unwrap_or_default();
        assert!(data.contains("DES"), "{data}");
        // SAFETY: context created above.
        unsafe { EVP_CIPHER_CTX_free(ctx) };
        // AES-CBC: reserved for PBES2, refused directly.
        assert_eq!(
            pbes2_cipher(EVP_aes_256_cbc(), c"t"),
            Ok(Some(formats_store::pkcs5::Cipher::Aes256Cbc))
        );
        assert!(pbes2_cipher(des, c"t").is_err());
        assert_eq!(pbes2_cipher(core::ptr::null(), c"t"), Ok(None));
        crate::err::clear();
    }
}
