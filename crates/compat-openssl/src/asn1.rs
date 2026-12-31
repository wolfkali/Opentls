//! ASN.1 strings of the C ABI: `ASN1_STRING` and its aliases (`ASN1_INTEGER`,
//! `ASN1_OCTET_STRING`, `ASN1_TIME`…): creation, reading, modification
//! (lot 8a), comparison, dates.
//!
//! An `ASN1_STRING` is a type plus content; as in OpenSSL, the content is
//! always followed by a NUL byte (not counted), so callers reading
//! `ASN1_STRING_get0_data` as a C string stay bounded.
//!
//! Dates follow OpenSSL 4.0's `ossl_asn1_time_to_tm` (documented port):
//! optional seconds, fractional seconds (`GeneralizedTime`), `+hhmm` /
//! `-hhmm` offset; `ASN1_TIME_set` and `ASN1_TIME_adj` choose `UTCTime`
//! for 1950 to 2049 and `GeneralizedTime` otherwise (RFC 5280 §4.1.2.5).

use core::ffi::{c_char, c_int, c_long, c_uchar};

use formats_store::der::Tlv;

use crate::bio::{Bio, bio_mut};
use crate::err::{lib, raise};
use crate::ffi;

pub mod octets;

/// `V_ASN1_INTEGER`.
pub(crate) const V_ASN1_INTEGER: c_int = 2;
/// `V_ASN1_NEG_INTEGER`.
pub(crate) const V_ASN1_NEG_INTEGER: c_int = 0x102;
/// `V_ASN1_BIT_STRING`.
pub(crate) const V_ASN1_BIT_STRING: c_int = 3;
/// `V_ASN1_OCTET_STRING`.
pub(crate) const V_ASN1_OCTET_STRING: c_int = 4;
/// `V_ASN1_ENUMERATED`.
pub(crate) const V_ASN1_ENUMERATED: c_int = 10;
/// `V_ASN1_UTCTIME`.
pub(crate) const V_ASN1_UTCTIME: c_int = 23;
/// `V_ASN1_GENERALIZEDTIME`.
pub(crate) const V_ASN1_GENERALIZEDTIME: c_int = 24;
/// `V_ASN1_UNDEF`.
pub(crate) const V_ASN1_UNDEF: c_int = -1;
/// `V_ASN1_NEG`.
const V_ASN1_NEG: c_int = 0x100;

/// Raisons `ASN1_R_*`.
pub(crate) mod r {
    use core::ffi::c_int;
    /// `ASN1_R_TOO_LARGE`.
    pub(crate) const TOO_LARGE: c_int = 223;
    /// `ASN1_R_ILLEGAL_NEGATIVE_VALUE`.
    pub(crate) const ILLEGAL_NEGATIVE_VALUE: c_int = 226;
    /// `ASN1_R_ILLEGAL_ZERO_CONTENT`.
    pub(crate) const ILLEGAL_ZERO_CONTENT: c_int = 222;
    /// `ASN1_R_ERROR_GETTING_TIME`.
    pub(crate) const ERROR_GETTING_TIME: c_int = 173;
    /// `ASN1_R_STRING_TOO_LONG`.
    pub(crate) const STRING_TOO_LONG: c_int = 151;
    /// `ASN1_R_STRING_TOO_SHORT`.
    pub(crate) const STRING_TOO_SHORT: c_int = 152;
    /// `ASN1_R_ILLEGAL_CHARACTERS`.
    pub(crate) const ILLEGAL_CHARACTERS: c_int = 124;
    /// `ASN1_R_INVALID_UTF8STRING`.
    pub(crate) const INVALID_UTF8STRING: c_int = 134;
    /// `ASN1_R_INVALID_BMPSTRING_LENGTH`.
    pub(crate) const INVALID_BMPSTRING_LENGTH: c_int = 129;
    /// `ASN1_R_INVALID_UNIVERSALSTRING_LENGTH`.
    pub(crate) const INVALID_UNIVERSALSTRING_LENGTH: c_int = 133;
    /// `ASN1_R_UNKNOWN_FORMAT`.
    pub(crate) const UNKNOWN_FORMAT: c_int = 160;
    /// `ASN1_R_CONTEXT_NOT_INITIALISED`.
    pub(crate) const CONTEXT_NOT_INITIALISED: c_int = 217;
    /// `ASN1_R_DIGEST_AND_KEY_TYPE_NOT_SUPPORTED`.
    pub(crate) const DIGEST_AND_KEY_TYPE_NOT_SUPPORTED: c_int = 198;
    /// `ASN1_R_TOO_LONG`.
    pub(crate) const TOO_LONG: c_int = 155;
    /// `ASN1_R_NESTED_ASN1_ERROR` (raison commune).
    pub(crate) const NESTED_ASN1_ERROR: c_int = 266 | (0x2 << 18);
}

// ---------------------------------------------------------------------------
// ASN1_STRING
// ---------------------------------------------------------------------------

/// `ASN1_STRING` (and `ASN1_INTEGER`, `ASN1_TIME`, `ASN1_OCTET_STRING`…).
#[derive(Clone)]
pub struct AsnString {
    /// Type (`V_ASN1_*`).
    kind: c_int,
    /// Content followed by a NUL byte (not counted).
    buf: Vec<u8>,
    /// `ASN1_STRING_FLAG_MSTRING`: date read from a certificate or created by
    /// `X509_new` (its type then follows the year when adjusted).
    mstring: bool,
    /// `ASN1_STRING_FLAG_BITS_LEFT`: unused-bit count of a BIT STRING read or
    /// signed; `None`: computed at encoding (trailing zeros stripped, as
    /// `i2c_ASN1_BIT_STRING`).
    bits_left: Option<u8>,
}

impl AsnString {
    /// String of type `kind` with content `content`.
    pub(crate) fn new(kind: c_int, content: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(content.len() + 1);
        buf.extend_from_slice(content);
        buf.push(0);
        Self {
            kind,
            buf,
            mstring: false,
            bits_left: None,
        }
    }

    /// Contenu.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.buf.split_last().map_or(&[], |(_, c)| c)
    }

    /// Type.
    pub(crate) const fn kind(&self) -> c_int {
        self.kind
    }

    /// Replaces the content.
    fn set_bytes(&mut self, content: &[u8]) {
        self.buf.clear();
        self.buf.extend_from_slice(content);
        self.buf.push(0);
    }

    /// String from a DER element (type = universal tag).
    pub(crate) fn from_tlv(t: &Tlv<'_>) -> Self {
        Self::new(c_int::from(t.tag.0 & 0x1F), t.value)
    }

    /// `ASN1_TIME` from a DER date element (`UTCTime` or `GeneralizedTime`),
    /// as read from a certificate.
    pub(crate) fn time_element(der: &[u8]) -> Self {
        let mut r = formats_store::der::Reader::new(der);
        let mut s = r
            .read_tlv()
            .map_or_else(|_| Self::new(V_ASN1_UNDEF, &[]), |t| Self::from_tlv(&t));
        s.mstring = true;
        s
    }

    /// Empty date of an `X509_new` (undefined type).
    pub(crate) fn empty_time() -> Self {
        let mut s = Self::new(V_ASN1_UNDEF, &[]);
        s.mstring = true;
        s
    }

    /// `ASN1_INTEGER` from DER INTEGER content (two's complement): magnitude
    /// and negative type if any, as OpenSSL.
    pub(crate) fn integer(content: &[u8]) -> Self {
        let negative = content.first().is_some_and(|&b| b & 0x80 != 0);
        let mag = if negative {
            twos_complement(content)
        } else {
            content.to_vec()
        };
        let start = mag
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(mag.len().saturating_sub(1));
        Self::new(
            if negative {
                V_ASN1_NEG_INTEGER
            } else {
                V_ASN1_INTEGER
            },
            mag.get(start..).unwrap_or_default(),
        )
    }

    /// Integer of magnitude `mag` (big-endian) and sign `neg`; zero is stored
    /// on one byte, as `ASN1_INTEGER_set(0)`.
    fn set_integer(&mut self, mag: &[u8], neg: bool) {
        let start = mag.iter().position(|&b| b != 0).unwrap_or(mag.len());
        let m = mag.get(start..).unwrap_or_default();
        let neg = neg && !m.is_empty();
        self.kind = if neg {
            V_ASN1_NEG_INTEGER
        } else {
            V_ASN1_INTEGER
        };
        self.set_bytes(if m.is_empty() { &[0] } else { m });
    }

    /// `ASN1_ENUMERATED` from DER ENUMERATED content.
    pub(crate) fn enumerated(content: &[u8]) -> Self {
        let mut s = Self::integer(content);
        s.kind = V_ASN1_ENUMERATED | (s.kind & V_ASN1_NEG);
        s
    }

    /// BIT STRING from DER content (unused-bits byte first); `None` if the
    /// content is malformed.
    pub(crate) fn bit_string(content: &[u8]) -> Option<Self> {
        let (&unused, bits) = content.split_first()?;
        if unused > 7 || (bits.is_empty() && unused != 0) {
            return None;
        }
        let mut s = Self::new(V_ASN1_BIT_STRING, bits);
        s.bits_left = Some(unused);
        Some(s)
    }

    /// BIT STRING of a signature (whole bytes).
    pub(crate) fn signature(sig: &[u8]) -> Self {
        let mut s = Self::new(V_ASN1_BIT_STRING, sig);
        s.bits_left = Some(0);
        s
    }

    /// DER element of the BIT STRING (`i2c_ASN1_BIT_STRING`): unused bits known,
    /// or derived from trailing zeros.
    pub(crate) fn bit_string_der(&self) -> Option<Vec<u8>> {
        let (unused, bits) = match self.bits_left {
            Some(n) => (n & 0x07, self.bytes()),
            None => {
                let b = self.bytes();
                let end = b.iter().rposition(|&x| x != 0).map_or(0, |i| i + 1);
                let bits = b.get(..end).unwrap_or_default();
                let last = bits.last().copied().unwrap_or(0);
                let unused = if last == 0 {
                    0
                } else {
                    u8::try_from(last.trailing_zeros()).unwrap_or(0)
                };
                (unused, bits)
            }
        };
        let mut c = Vec::with_capacity(bits.len() + 1);
        c.push(unused);
        c.extend_from_slice(bits);
        tlv(0x03, &c)
    }

    /// Negative (`V_ASN1_NEG`).
    pub(crate) const fn is_negative(&self) -> bool {
        self.kind & V_ASN1_NEG != 0
    }

    /// DER content of the INTEGER (minimal two's complement); `None` for an
    /// empty integer (`X509_new`: `illegal zero content`).
    pub(crate) fn integer_content(&self) -> Option<Vec<u8>> {
        let mag = self.bytes();
        let start = mag.iter().position(|&b| b != 0).unwrap_or(mag.len());
        let m = mag.get(start..).unwrap_or_default();
        if mag.is_empty() {
            return None;
        }
        if m.is_empty() {
            return Some(vec![0]);
        }
        if !self.is_negative() {
            let mut v = Vec::with_capacity(m.len() + 1);
            if m.first().is_some_and(|&b| b & 0x80 != 0) {
                v.push(0);
            }
            v.extend_from_slice(m);
            return Some(v);
        }
        // Negative: two's complement, with a sign byte if needed.
        let mut v = vec![0u8];
        v.extend_from_slice(m);
        let mut c = twos_complement(&v);
        while c.len() > 1 && c.first() == Some(&0xFF) && c.get(1).is_some_and(|&b| b & 0x80 != 0) {
            c.remove(0);
        }
        Some(c)
    }

    /// DER element of the date (`None`: not a time type).
    pub(crate) fn time_der(&self) -> Option<Vec<u8>> {
        let tag = match self.kind {
            V_ASN1_UTCTIME => 0x17,
            V_ASN1_GENERALIZEDTIME => 0x18,
            _ => return None,
        };
        tlv(tag, self.bytes())
    }
}

/// DER element `tag` with content `content`.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Option<Vec<u8>> {
    formats_store::der::to_vec(&formats_store::der::Primitive {
        tag: formats_store::der::Tag(tag),
        content,
    })
    .ok()
}

/// DER content of the INTEGER `v`.
pub(crate) fn long_content(v: c_long) -> Option<Vec<u8>> {
    let mut s = AsnString::new(V_ASN1_INTEGER, &[]);
    s.set_integer(&v.unsigned_abs().to_be_bytes(), v < 0);
    s.integer_content()
}

/// Two's complement (same length).
fn twos_complement(v: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = v.iter().map(|b| !b).collect();
    for b in out.iter_mut().rev() {
        let (r, carry) = b.overflowing_add(1);
        *b = r;
        if !carry {
            break;
        }
    }
    out
}

/// `ASN1_STRING *` → `&AsnString`.
///
/// # Safety
///
/// `p`: null or a string valid for `'a`.
pub(crate) unsafe fn string<'a>(p: *const AsnString) -> Option<&'a AsnString> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { p.as_ref() }
}

/// `ASN1_STRING *` → `&mut AsnString`.
///
/// # Safety
///
/// `p`: null or a string valid and unshared for `'a`.
unsafe fn string_mut<'a>(p: *mut AsnString) -> Option<&'a mut AsnString> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// Copies `v` (NUL-terminated) into an `OPENSSL_malloc` buffer.
pub(crate) fn malloc_copy(v: &[u8]) -> *mut c_uchar {
    // SAFETY: libc allocation, freeable by `OPENSSL_free`.
    let p = unsafe { crate::mem::CRYPTO_malloc(v.len() + 1, core::ptr::null(), 0) }.cast::<u8>();
    let mut with_nul = v.to_vec();
    with_nul.push(0);
    // SAFETY: `p`: `v.len() + 1` bytes allocated (or null: `false`).
    if unsafe { ffi::write(p, &with_nul) } {
        p
    } else {
        core::ptr::null_mut()
    }
}

/// C length of a content.
fn c_len(v: &[u8]) -> c_int {
    c_int::try_from(v.len()).unwrap_or(c_int::MAX)
}

/// `ASN1_STRING_length`.
///
/// # Safety
///
/// `x`: null or a valid `ASN1_STRING`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_length(x: *const AsnString) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { string(x) }.map_or(0, |s| c_len(s.bytes()))
    })
}

/// `ASN1_STRING_get0_data` (content followed by a NUL).
///
/// # Safety
///
/// `x`: null or a valid `ASN1_STRING`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_get0_data(x: *const AsnString) -> *const c_uchar {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { string(x) }.map_or(core::ptr::null(), |s| s.buf.as_ptr())
    })
}

/// `ASN1_STRING_type`.
///
/// # Safety
///
/// `x`: null or a valid `ASN1_STRING`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_type(x: *const AsnString) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `x`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { string(x) }.map_or(0, |s| s.kind)
    })
}

/// `ASN1_STRING_type_new`.
#[unsafe(no_mangle)]
pub extern "C" fn ASN1_STRING_type_new(kind: c_int) -> *mut AsnString {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(AsnString::new(kind, &[]))
    })
}

/// `ASN1_STRING_new` (`OCTET STRING`).
#[unsafe(no_mangle)]
pub extern "C" fn ASN1_STRING_new() -> *mut AsnString {
    crate::ffi::guard(core::ptr::null_mut(), || {
        ASN1_STRING_type_new(V_ASN1_OCTET_STRING)
    })
}

/// `ASN1_OCTET_STRING_new`.
#[unsafe(no_mangle)]
pub extern "C" fn ASN1_OCTET_STRING_new() -> *mut AsnString {
    crate::ffi::guard(core::ptr::null_mut(), || {
        ASN1_STRING_type_new(V_ASN1_OCTET_STRING)
    })
}

/// `ASN1_INTEGER_new` (empty).
#[unsafe(no_mangle)]
pub extern "C" fn ASN1_INTEGER_new() -> *mut AsnString {
    crate::ffi::guard(core::ptr::null_mut(), || {
        ASN1_STRING_type_new(V_ASN1_INTEGER)
    })
}

/// `ASN1_TIME_new` (undefined type).
#[unsafe(no_mangle)]
pub extern "C" fn ASN1_TIME_new() -> *mut AsnString {
    crate::ffi::guard(core::ptr::null_mut(), || ASN1_STRING_type_new(V_ASN1_UNDEF))
}

/// `ASN1_STRING_free`.
///
/// # Safety
///
/// `a`: null or a string owned by the caller (not a sub-object of a
/// certificate), not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_free(a: *mut AsnString) {
    // SAFETY: (a)–(b) `a`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    ffi::guard((), || unsafe { ffi::free(a) });
}

/// Declares the aliases of `ASN1_STRING_free`.
macro_rules! free_alias {
    ($($name:ident),+) => {$(
        /// Alias of [`ASN1_STRING_free`].
        ///
        /// # Safety
        ///
        /// See [`ASN1_STRING_free`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(a: *mut AsnString) {
            crate::ffi::guard((), || {
                // SAFETY: (a)–(b) `a`: null or allocated by the matching
                // constructor and not yet freed (C contract); (c) ownership
                // handed over, not used afterwards.
                unsafe { ASN1_STRING_free(a) }
            })
        }
    )+};
}

free_alias!(ASN1_INTEGER_free, ASN1_OCTET_STRING_free, ASN1_TIME_free);

/// `ASN1_STRING_set`: `len < 0`: C string length; `data` null: content of
/// `len` zero bytes.
///
/// # Safety
///
/// `s`: valid, exclusive string; `data`: null or readable over `len` bytes
/// (or a NUL-terminated C string if `len < 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_set(
    s: *mut AsnString,
    data: *const core::ffi::c_void,
    len: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { string_mut(s) }) else {
            return 0;
        };
        let content: Vec<u8> = if len < 0 {
            // SAFETY: NUL-terminated C string (contract).
            let Some(c) = (unsafe { ffi::cstr_bounded(data.cast(), 1 << 20) }) else {
                return 0;
            };
            c.to_vec()
        } else if data.is_null() {
            vec![0; usize::try_from(len).unwrap_or(0)]
        } else {
            // SAFETY: readable over `len` bytes (contract).
            let Some(c) = (unsafe { ffi::bytes_int(data.cast(), len) }) else {
                return 0;
            };
            c.to_vec()
        };
        s.set_bytes(&content);
        1
    })
}

/// `ASN1_OCTET_STRING_set`.
///
/// # Safety
///
/// See [`ASN1_STRING_set`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_OCTET_STRING_set(
    s: *mut AsnString,
    data: *const c_uchar,
    len: c_int,
) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ASN1_STRING_set`.
        unsafe { ASN1_STRING_set(s, data.cast(), len) }
    })
}

/// `ASN1_STRING_dup` (and aliases).
///
/// # Safety
///
/// `a`: null or a valid string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_dup(a: *const AsnString) -> *mut AsnString {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { string(a) }.map_or(core::ptr::null_mut(), |s| ffi::into_raw(s.clone()))
    })
}

/// Declares the aliases of `ASN1_STRING_dup`.
macro_rules! dup_alias {
    ($($name:ident),+) => {$(
        /// Alias of [`ASN1_STRING_dup`].
        ///
        /// # Safety
        ///
        /// See [`ASN1_STRING_dup`].
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(a: *const AsnString) -> *mut AsnString {
            crate::ffi::guard(core::ptr::null_mut(), || {
                // SAFETY: (a)–(c) the pointer arguments come unchanged from
                // this function's caller: its `# Safety` contract (pointers
                // null or valid for their lengths, exclusive access for the
                // call) covers that of `ASN1_STRING_dup`.
                unsafe { ASN1_STRING_dup(a) }
            })
        }
    )+};
}

dup_alias!(ASN1_INTEGER_dup, ASN1_OCTET_STRING_dup, ASN1_TIME_dup);

/// `ASN1_STRING_copy`: type and content of `src` into `dst`.
///
/// # Safety
///
/// `dst`: valid, exclusive string; `src`: valid string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_copy(dst: *mut AsnString, src: *const AsnString) -> c_int {
    ffi::guard(0, || {
        if core::ptr::eq(dst.cast_const(), src) {
            return 1;
        }
        // SAFETY: contract forwarded (distinct objects).
        let (Some(d), Some(s)) = (unsafe { string_mut(dst) }, unsafe { string(src) }) else {
            return 0;
        };
        d.kind = s.kind;
        d.buf.clone_from(&s.buf);
        d.mstring = s.mstring;
        d.bits_left = s.bits_left;
        1
    })
}

/// `ASN1_STRING_cmp`: length, then bytes, then type.
fn cmp_strings(a: &AsnString, b: &AsnString) -> c_int {
    let (x, y) = (a.bytes(), b.bytes());
    if x.len() != y.len() {
        return c_len(x) - c_len(y);
    }
    if let Some((p, q)) = x.iter().zip(y).find(|(p, q)| p != q) {
        return c_int::from(*p) - c_int::from(*q);
    }
    a.kind - b.kind
}

/// `ASN1_STRING_cmp`.
///
/// # Safety
///
/// `a`, `b`: valid strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_cmp(a: *const AsnString, b: *const AsnString) -> c_int {
    crate::ffi::guard(-1, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match (unsafe { string(a) }, unsafe { string(b) }) {
            (Some(x), Some(y)) => cmp_strings(x, y),
            _ => -1,
        }
    })
}

/// `ASN1_OCTET_STRING_cmp`.
///
/// # Safety
///
/// See [`ASN1_STRING_cmp`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_OCTET_STRING_cmp(a: *const AsnString, b: *const AsnString) -> c_int {
    crate::ffi::guard(-1, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ASN1_STRING_cmp`.
        unsafe { ASN1_STRING_cmp(a, b) }
    })
}

/// UTF-8 text of a string per OpenSSL's `tag2nbyte` table: Latin-1 bytes
/// (`NumericString`, `PrintableString`, `T61String`, `IA5String`, `UTCTime`,
/// `GeneralizedTime`, `VisibleString`), UTF-8, UCS-4 (`UniversalString`),
/// UCS-2 (`BMPString`); `None` for other types (no error, as OpenSSL) or
/// invalid content.
pub(crate) fn to_utf8(s: &AsnString) -> Option<String> {
    let data = s.bytes();
    match s.kind {
        18 | 19 | 20 | 22 | 23 | 24 | 26 => Some(data.iter().map(|&b| char::from(b)).collect()),
        12 => String::from_utf8(data.to_vec()).ok(),
        28 => data
            .chunks(4)
            .map(|c| {
                <[u8; 4]>::try_from(c)
                    .ok()
                    .and_then(|b| char::from_u32(u32::from_be_bytes(b)))
            })
            .collect(),
        30 => {
            let units: Option<Vec<u16>> = data
                .chunks(2)
                .map(|c| <[u8; 2]>::try_from(c).ok().map(u16::from_be_bytes))
                .collect();
            String::from_utf16(&units?).ok()
        }
        _ => None,
    }
}

/// `ASN1_STRING_to_UTF8`: allocated UTF-8 text (`OPENSSL_free`), length or
/// -1.
///
/// # Safety
///
/// `out`: writable; `in_`: null or a valid `ASN1_STRING`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_STRING_to_UTF8(
    out: *mut *mut c_uchar,
    in_: *const AsnString,
) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `in_`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(s) = (unsafe { string(in_) }) else {
            return -1;
        };
        if out.is_null() {
            return -1;
        }
        let Some(text) = to_utf8(s) else {
            return -1;
        };
        let p = malloc_copy(text.as_bytes());
        if p.is_null() {
            return -1;
        }
        // SAFETY: `out` non-null, writable (contract).
        unsafe { out.write(p) };
        c_len(text.as_bytes())
    })
}

// ---------------------------------------------------------------------------
// ASN1_INTEGER
// ---------------------------------------------------------------------------

/// Absolute value of an integer on 64 bits (`too large` beyond), with its
/// sign.
fn uint64_of(s: &AsnString, func: &core::ffi::CStr) -> Option<(u64, bool)> {
    let data = s.bytes();
    let start = data.iter().position(|&b| b != 0).unwrap_or(data.len());
    let m = data.get(start..).unwrap_or_default();
    if m.len() > 8 {
        raise!(lib::ASN1, r::TOO_LARGE, func);
        return None;
    }
    let v = m.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    Some((v, s.is_negative()))
}

/// Signed 64-bit value (`too large` if it does not fit).
fn int64_of(s: &AsnString) -> Option<i64> {
    let (v, neg) = uint64_of(s, c"asn1_get_uint64")?;
    match (neg, i64::try_from(v)) {
        (false, Ok(x)) => Some(x),
        (true, Ok(x)) => Some(-x),
        (true, Err(_)) if v == 1 << 63 => Some(i64::MIN),
        _ => {
            raise!(lib::ASN1, r::TOO_LARGE, c"asn1_string_get_int64");
            None
        }
    }
}

/// `ASN1_INTEGER_get`: value, or -1 if it does not fit in a `long` (as
/// OpenSSL).
///
/// # Safety
///
/// `a`: null or a valid `ASN1_INTEGER`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_INTEGER_get(a: *const AsnString) -> c_long {
    ffi::guard(-1, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(s) = (unsafe { string(a) }) else {
            return 0;
        };
        if s.bytes().is_empty() {
            return -1;
        }
        int64_of(s).unwrap_or(-1)
    })
}

/// `ASN1_INTEGER_get_int64`.
///
/// # Safety
///
/// `pr`: writable; `a`: valid `ASN1_INTEGER`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_INTEGER_get_int64(pr: *mut i64, a: *const AsnString) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(s) = (unsafe { string(a) }) else {
            raise!(
                lib::ASN1,
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"asn1_string_get_int64"
            );
            return 0;
        };
        let Some(v) = int64_of(s) else { return 0 };
        // SAFETY: writable (contract).
        unsafe { ffi::set(pr, v) };
        1
    })
}

/// `ASN1_INTEGER_get_uint64` (`illegal negative value` for a negative).
///
/// # Safety
///
/// `pr`: writable; `a`: valid `ASN1_INTEGER`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_INTEGER_get_uint64(pr: *mut u64, a: *const AsnString) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(s) = (unsafe { string(a) }) else {
            raise!(
                lib::ASN1,
                crate::err::reason::PASSED_NULL_PARAMETER,
                c"ASN1_INTEGER_get_uint64"
            );
            return 0;
        };
        if s.is_negative() {
            raise!(
                lib::ASN1,
                r::ILLEGAL_NEGATIVE_VALUE,
                c"ASN1_INTEGER_get_uint64"
            );
            return 0;
        }
        let Some((v, _)) = uint64_of(s, c"asn1_get_uint64") else {
            return 0;
        };
        // SAFETY: writable (contract).
        unsafe { ffi::set(pr, v) };
        1
    })
}

/// Stores `mag` / `neg` in `a`.
///
/// # Safety
///
/// `a`: null or a valid, exclusive `ASN1_INTEGER`.
unsafe fn set_int(a: *mut AsnString, mag: &[u8], neg: bool) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(s) = (unsafe { string_mut(a) }) else {
            return 0;
        };
        s.set_integer(mag, neg);
        1
    })
}

/// `ASN1_INTEGER_set`.
///
/// # Safety
///
/// `a`: null or a valid, exclusive `ASN1_INTEGER`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_INTEGER_set(a: *mut AsnString, v: c_long) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `set_int`.
        unsafe { set_int(a, &v.unsigned_abs().to_be_bytes(), v < 0) }
    })
}

/// `ASN1_INTEGER_set_int64`.
///
/// # Safety
///
/// See [`ASN1_INTEGER_set`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_INTEGER_set_int64(a: *mut AsnString, v: i64) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `set_int`.
        unsafe { set_int(a, &v.unsigned_abs().to_be_bytes(), v < 0) }
    })
}

/// `ASN1_INTEGER_set_uint64`.
///
/// # Safety
///
/// See [`ASN1_INTEGER_set`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_INTEGER_set_uint64(a: *mut AsnString, v: u64) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `set_int`.
        unsafe { set_int(a, &v.to_be_bytes(), false) }
    })
}

/// `ASN1_INTEGER_cmp`: sign, then `ASN1_STRING_cmp` (reversed for two
/// negatives).
///
/// # Safety
///
/// `x`, `y`: valid integers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_INTEGER_cmp(x: *const AsnString, y: *const AsnString) -> c_int {
    crate::ffi::guard(-1, || {
        // SAFETY: (a) `x`, `y`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let (Some(a), Some(b)) = (unsafe { string(x) }, unsafe { string(y) }) else {
            return -1;
        };
        let neg = a.is_negative();
        if neg != b.is_negative() {
            return if neg { -1 } else { 1 };
        }
        let r = cmp_strings(a, b);
        if neg { -r } else { r }
    })
}

/// `i2d_ASN1_INTEGER`.
///
/// # Safety
///
/// `a`: valid `ASN1_INTEGER`; `pp`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn i2d_ASN1_INTEGER(a: *const AsnString, pp: *mut *mut c_uchar) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(s) = (unsafe { string(a) }) else {
            return -1;
        };
        let Some(c) = s.integer_content() else {
            raise!(lib::ASN1, r::ILLEGAL_ZERO_CONTENT, c"ASN1_item_ex_i2d");
            return -1;
        };
        let Some(der) = tlv(0x02, &c) else {
            return -1;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `emit_der`.
        unsafe { crate::pem::emit_der(&der, pp) }
    })
}

/// `ASN1_INTEGER_to_BN`.
///
/// # Safety
///
/// `ai`: valid `ASN1_INTEGER`; `bn`: null or a valid `BIGNUM` (reused).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_INTEGER_to_BN(
    ai: *const AsnString,
    bn: *mut crate::bn::Bignum,
) -> *mut crate::bn::Bignum {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `ai`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(s) = (unsafe { string(ai) }) else {
            return core::ptr::null_mut();
        };
        let mut out = bn;
        // SAFETY: `out` null or a valid `BIGNUM` (contract).
        if !unsafe { crate::bn::store(&mut out, s.bytes()) } {
            return core::ptr::null_mut();
        }
        if s.is_negative() {
            // SAFETY: `out` has just been filled.
            unsafe { crate::bn::set_negative(out) };
        }
        out
    })
}

/// `BN_to_ASN1_INTEGER` (`ai` null: new integer).
///
/// # Safety
///
/// `bn`: valid `BIGNUM`; `ai`: null or a valid, exclusive `ASN1_INTEGER`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BN_to_ASN1_INTEGER(
    bn: *const crate::bn::Bignum,
    ai: *mut AsnString,
) -> *mut AsnString {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `magnitude`, `is_negative`.
        let (Some(mag), neg) = (unsafe { crate::bn::magnitude(bn) }, unsafe {
            crate::bn::is_negative(bn)
        }) else {
            return core::ptr::null_mut();
        };
        let out = if ai.is_null() { ASN1_INTEGER_new() } else { ai };
        // SAFETY: `out`: valid integer (new or supplied).
        match unsafe { string_mut(out) } {
            Some(s) => {
                s.set_integer(&mag, neg);
                out
            }
            None => core::ptr::null_mut(),
        }
    })
}

// ---------------------------------------------------------------------------
// ASN1_TIME
// ---------------------------------------------------------------------------

/// Days since 1970-01-01 of the civil date (`y`, `m`, `d`).
const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date (`y`, `m`, `d`) of day `z` since 1970-01-01.
const fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

/// Broken-down civil date.
#[derive(Clone, Copy)]
pub(crate) struct Civil {
    /// Year.
    pub(crate) year: i64,
    /// Month (1 to 12).
    pub(crate) month: i64,
    /// Day (1 to 31).
    pub(crate) day: i64,
    /// Hour.
    pub(crate) hour: i64,
    /// Minute.
    pub(crate) minute: i64,
    /// Seconde.
    pub(crate) second: i64,
}

impl Civil {
    /// Instant Unix.
    pub(crate) const fn unix(&self) -> i64 {
        days_from_civil(self.year, self.month, self.day) * 86_400
            + self.hour * 3600
            + self.minute * 60
            + self.second
    }

    /// Date of a Unix instant.
    pub(crate) const fn from_unix(t: i64) -> Self {
        let days = t.div_euclid(86_400);
        let s = t.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: s / 3600,
            minute: (s % 3600) / 60,
            second: s % 60,
        }
    }
}

/// Leap year.
const fn leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Date of an `ASN1_TIME` (`ossl_asn1_time_to_tm`): Unix instant (offset
/// applied if `apply_offset`) and fractional second if any (`.fff`,
/// `GeneralizedTime`).
pub(crate) fn parse_time(kind: c_int, a: &[u8], apply_offset: bool) -> Option<(i64, &[u8])> {
    const MIN: [i64; 9] = [0, 0, 1, 1, 0, 0, 0, 0, 0];
    const MAX: [i64; 9] = [99, 99, 12, 31, 23, 59, 59, 12, 59];
    const MDAYS: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let utc = kind == V_ASN1_UTCTIME;
    let (end, btz, min_l) = match kind {
        V_ASN1_UTCTIME => (6usize, 5usize, 13usize),
        V_ASN1_GENERALIZEDTIME => (7, 6, 15),
        _ => return None,
    };
    let l = a.len();
    if l < min_l {
        return None;
    }
    let at = |o: usize| a.get(o).copied().unwrap_or(0);
    let digit = |o: usize| {
        let c = at(o);
        c.is_ascii_digit().then(|| i64::from(c - b'0'))
    };
    let (mut year, mut mon, mut mday, mut hour, mut min, mut sec) = (0i64, 0i64, 0i64, 0, 0, 0);
    let mut o = 0usize;
    for i in 0..end {
        if i == btz && matches!(at(o), b'Z' | b'+' | b'-') {
            break;
        }
        let hi = digit(o)?;
        o += 1;
        if o == l {
            return None;
        }
        let n = hi * 10 + digit(o)?;
        o += 1;
        if o == l {
            return None;
        }
        let i2 = if utc { i + 1 } else { i };
        if n < *MIN.get(i2)? || n > *MAX.get(i2)? {
            return None;
        }
        match i2 {
            0 => year = n * 100,
            1 => {
                if utc {
                    year = if n < 50 { 2000 + n } else { 1900 + n };
                } else {
                    year += n;
                }
            }
            2 => mon = n,
            3 => {
                let md = if mon == 2 {
                    28 + i64::from(leap(year))
                } else {
                    *MDAYS.get(usize::try_from(mon - 1).ok()?)?
                };
                if n > md {
                    return None;
                }
                mday = n;
            }
            4 => hour = n,
            5 => min = n,
            _ => sec = n,
        }
    }
    let mut frac: &[u8] = &[];
    if !utc && at(o) == b'.' {
        let start = o;
        o += 1;
        if o == l {
            return None;
        }
        let i = o;
        while o < l && at(o).is_ascii_digit() {
            o += 1;
        }
        if i == o || o == l {
            return None;
        }
        frac = a.get(start..o)?;
    }
    let mut offset = 0i64;
    match at(o) {
        b'Z' => o += 1,
        c @ (b'+' | b'-') => {
            o += 1;
            if o + 4 != l {
                return None;
            }
            let sign = if c == b'-' { 1 } else { -1 };
            let mut parts = [0i64; 2];
            for (k, p) in parts.iter_mut().enumerate() {
                let n = digit(o)? * 10 + digit(o + 1)?;
                let i2 = if utc { end + k + 1 } else { end + k };
                if n < *MIN.get(i2)? || n > *MAX.get(i2)? {
                    return None;
                }
                *p = n;
                o += 2;
            }
            if apply_offset {
                offset = sign * (parts[0] * 3600 + parts[1] * 60);
            }
        }
        _ => return None,
    }
    if o != l {
        return None;
    }
    let t = Civil {
        year,
        month: mon,
        day: mday,
        hour,
        minute: min,
        second: sec,
    }
    .unix();
    Some((t + offset, frac))
}

/// Unix instant of an `ASN1_TIME` (offset applied).
pub(crate) fn unix_of(s: &AsnString) -> Option<i64> {
    parse_time(s.kind, s.bytes(), true).map(|(t, _)| t)
}

/// Year within the `UTCTime` range (1950 to 2049).
const fn is_utc(year: i64) -> bool {
    year >= 1950 && year < 2050
}

/// `ossl_asn1_time_from_tm`: writes instant `t` into `s` with type `kind`
/// (`V_ASN1_UNDEF`: by year); `false` if the type cannot represent the
/// year.
fn time_from_unix(s: &mut AsnString, t: i64, kind: c_int) -> bool {
    let c = Civil::from_unix(t);
    let kind = match kind {
        V_ASN1_UNDEF if is_utc(c.year) => V_ASN1_UTCTIME,
        V_ASN1_UNDEF | V_ASN1_GENERALIZEDTIME => V_ASN1_GENERALIZEDTIME,
        V_ASN1_UTCTIME if is_utc(c.year) => V_ASN1_UTCTIME,
        _ => return false,
    };
    if !(0..=9999).contains(&c.year) {
        return false;
    }
    let text = if kind == V_ASN1_GENERALIZEDTIME {
        format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            c.year, c.month, c.day, c.hour, c.minute, c.second
        )
    } else {
        format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            c.year % 100,
            c.month,
            c.day,
            c.hour,
            c.minute,
            c.second
        )
    };
    s.kind = kind;
    s.set_bytes(text.as_bytes());
    true
}

/// Adjusts `t` by `days` days and `secs` seconds (`OPENSSL_gmtime_adj`:
/// years 0 to 9999).
fn adjusted(t: i64, days: c_int, secs: c_long) -> Option<i64> {
    let r = t
        .checked_add(i64::from(days).checked_mul(86_400)?)?
        .checked_add(secs)?;
    (0..=9999).contains(&Civil::from_unix(r).year).then_some(r)
}

/// Writes `t + days + secs` into `s` (null: new date) with type `kind`;
/// `NULL` on failure (a supplied `s` is left unchanged).
///
/// # Safety
///
/// `s`: null or a valid, exclusive `ASN1_TIME`.
unsafe fn time_adj_kind(
    s: *mut AsnString,
    t: i64,
    days: c_int,
    secs: c_long,
    kind: c_int,
) -> *mut AsnString {
    if Civil::from_unix(t).year > 9999 || Civil::from_unix(t).year < 0 {
        raise!(lib::ASN1, r::ERROR_GETTING_TIME, c"ASN1_TIME_adj");
        return core::ptr::null_mut();
    }
    let Some(t) = adjusted(t, days, secs) else {
        return core::ptr::null_mut();
    };
    let mut tmp = AsnString::new(V_ASN1_UNDEF, &[]);
    if !time_from_unix(&mut tmp, t, kind) {
        return core::ptr::null_mut();
    }
    if s.is_null() {
        return ffi::into_raw(tmp);
    }
    // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    match unsafe { string_mut(s) } {
        Some(d) => {
            d.kind = tmp.kind;
            d.buf = tmp.buf;
            s
        }
        None => core::ptr::null_mut(),
    }
}

/// `ASN1_TIME_adj`: `t` + `offset_day` days + `offset_sec` seconds, type
/// by year.
///
/// # Safety
///
/// `s`: null or a valid, exclusive `ASN1_TIME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_adj(
    s: *mut AsnString,
    t: i64,
    offset_day: c_int,
    offset_sec: c_long,
) -> *mut AsnString {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `time_adj_kind`.
        unsafe { time_adj_kind(s, t, offset_day, offset_sec, V_ASN1_UNDEF) }
    })
}

/// `ASN1_TIME_set`.
///
/// # Safety
///
/// See [`ASN1_TIME_adj`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_set(s: *mut AsnString, t: i64) -> *mut AsnString {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `ASN1_TIME_adj`.
        unsafe { ASN1_TIME_adj(s, t, 0, 0) }
    })
}

/// `X509_time_adj_ex`: like [`ASN1_TIME_adj`] (instant `*in_tm`, or now),
/// keeping the type of a `UTCTime` or `GeneralizedTime` date created by the
/// caller.
///
/// # Safety
///
/// `s`: null or a valid, exclusive `ASN1_TIME`; `in_tm`: null or readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_time_adj_ex(
    s: *mut AsnString,
    offset_day: c_int,
    offset_sec: c_long,
    in_tm: *const i64,
) -> *mut AsnString {
    ffi::guard(core::ptr::null_mut(), || {
        let t = if in_tm.is_null() {
            match formats_store::der::Time::now() {
                Ok(n) => n.unix(),
                Err(_) => return core::ptr::null_mut(),
            }
        } else {
            // SAFETY: readable (contract).
            unsafe { in_tm.read() }
        };
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let kind = unsafe { string(s) }.map_or(V_ASN1_UNDEF, |x| {
            if x.mstring || !matches!(x.kind, V_ASN1_UTCTIME | V_ASN1_GENERALIZEDTIME) {
                V_ASN1_UNDEF
            } else {
                x.kind
            }
        });
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `time_adj_kind`.
        unsafe { time_adj_kind(s, t, offset_day, offset_sec, kind) }
    })
}

/// `X509_time_adj`: `offset_sec` seconds after `*in_tm`.
///
/// # Safety
///
/// See [`X509_time_adj_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_time_adj(
    s: *mut AsnString,
    offset_sec: c_long,
    in_tm: *const i64,
) -> *mut AsnString {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_time_adj_ex`.
        unsafe { X509_time_adj_ex(s, 0, offset_sec, in_tm) }
    })
}

/// `X509_gmtime_adj`: `adj` seconds after now.
///
/// # Safety
///
/// See [`X509_time_adj_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_gmtime_adj(s: *mut AsnString, adj: c_long) -> *mut AsnString {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_time_adj_ex`.
        unsafe { X509_time_adj_ex(s, 0, adj, core::ptr::null()) }
    })
}

/// `ASN1_UTCTIME_set_string` then `ASN1_GENERALIZEDTIME_set_string`: text
/// checked (offset included), copied as is.
fn set_time_string(s: Option<&mut AsnString>, text: &[u8]) -> bool {
    for kind in [V_ASN1_UTCTIME, V_ASN1_GENERALIZEDTIME] {
        if parse_time(kind, text, false).is_some() {
            if let Some(d) = s {
                d.kind = kind;
                d.set_bytes(text);
                d.mstring = false;
            }
            return true;
        }
    }
    false
}

/// `ASN1_TIME_set_string` (`s` null: check only).
///
/// # Safety
///
/// `s`: null or a valid, exclusive `ASN1_TIME`; `str_`: C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_set_string(s: *mut AsnString, str_: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(b) `str_`: null (refused) or a NUL-terminated C string
        // (C contract), read at most up to the `ffi` bound; (c) read only
        // during the call.
        let Some(text) = (unsafe { ffi::cstr(str_) }) else {
            return 0;
        };
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        c_int::from(set_time_string(unsafe { string_mut(s) }, text))
    })
}

/// `ASN1_TIME_set_string_X509`: RFC 5280 form only (13 or 15 characters
/// ending in `Z`), converted to `UTCTime` for 1950 to 2049.
///
/// # Safety
///
/// See [`ASN1_TIME_set_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_set_string_X509(
    s: *mut AsnString,
    str_: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(b) `str_`: null (refused) or a NUL-terminated C string
        // (C contract), read at most up to the `ffi` bound; (c) read only
        // during the call.
        let Some(text) = (unsafe { ffi::cstr(str_) }) else {
            return 0;
        };
        let kind = match text.len() {
            13 => V_ASN1_UTCTIME,
            15 => V_ASN1_GENERALIZEDTIME,
            _ => return 0,
        };
        if text.last() != Some(&b'Z') {
            return 0;
        }
        let Some((t, _)) = parse_time(kind, text, true) else {
            return 0;
        };
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let dst = unsafe { string_mut(s) };
        if dst.is_none() {
            return 1;
        }
        let text = if kind == V_ASN1_GENERALIZEDTIME && is_utc(Civil::from_unix(t).year) {
            text.get(2..).unwrap_or_default()
        } else {
            text
        };
        c_int::from(set_time_string(dst, text))
    })
}

/// `ASN1_TIME_check`.
///
/// # Safety
///
/// `t`: valid `ASN1_TIME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_check(t: *const AsnString) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `t`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { string(t) }.map_or(0, |s| {
            c_int::from(parse_time(s.kind, s.bytes(), false).is_some())
        })
    })
}

/// `ASN1_TIME_compare`: -1, 0 or 1; -2 on error.
///
/// # Safety
///
/// `a`, `b`: valid `ASN1_TIME`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_compare(a: *const AsnString, b: *const AsnString) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `a`, `b`: null (gives `None`) or a live object handed out
        // by this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let (Some(x), Some(y)) = (
            unsafe { string(a) }.and_then(unix_of),
            unsafe { string(b) }.and_then(unix_of),
        ) else {
            return -2;
        };
        match x.cmp(&y) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        }
    })
}

/// `ASN1_TIME_cmp_time_t`: -1, 0 or 1; -2 on error.
///
/// # Safety
///
/// `s`: valid `ASN1_TIME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_cmp_time_t(s: *const AsnString, t: i64) -> c_int {
    crate::ffi::guard(-2, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(x) = unsafe { string(s) }.and_then(unix_of) else {
            return -2;
        };
        match x.cmp(&t) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        }
    })
}

/// Text `Jan  1 00:00:00[.fff] 2026 GMT` of an `ASN1_TIME`.
pub(crate) fn time_text(s: &AsnString) -> Option<String> {
    const M: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (t, frac) = parse_time(s.kind, s.bytes(), true)?;
    let c = Civil::from_unix(t);
    Some(format!(
        "{} {:2} {:02}:{:02}:{:02}{} {} GMT",
        M.get(usize::try_from(c.month - 1).ok()?)?,
        c.day,
        c.hour,
        c.minute,
        c.second,
        String::from_utf8_lossy(frac),
        c.year
    ))
}

/// `ASN1_TIME_print`: `Jan  1 00:00:00 2026 GMT`.
///
/// # Safety
///
/// `bp`: live BIO; `tm`: valid `ASN1_TIME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_print(bp: *mut Bio, tm: *const AsnString) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `tm`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(text) = (unsafe { string(tm) }).and_then(time_text) else {
            // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out
            // by this library (C contract), aligned by its `Box`; (b) valid for
            // the whole object; (c) exclusive borrow for the call (the C API
            // forbids concurrent use of one object).
            if let Some(b) = unsafe { bio_mut(bp) } {
                b.write_all(b"Bad time value");
            }
            return 0;
        };
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { bio_mut(bp) }.map_or(0, |b| c_int::from(b.write_all(text.as_bytes())))
    })
}

/// libc `struct tm` (glibc, 64-bit).
#[repr(C)]
pub struct Tm {
    /// Secondes.
    tm_sec: c_int,
    /// Minutes.
    tm_min: c_int,
    /// Hours.
    tm_hour: c_int,
    /// Day of the month.
    tm_mday: c_int,
    /// Month (0 to 11).
    tm_mon: c_int,
    /// Year − 1900.
    tm_year: c_int,
    /// Day of the week (0: Sunday).
    tm_wday: c_int,
    /// Day of the year (0 to 365).
    tm_yday: c_int,
    /// Daylight saving time (0).
    tm_isdst: c_int,
    /// UTC offset (0).
    tm_gmtoff: c_long,
    /// Time zone (null).
    tm_zone: *const c_char,
}

/// Current instant.
fn now() -> Option<i64> {
    formats_store::der::Time::now().ok().map(|t| t.unix())
}

/// `ASN1_TIME_to_tm` (`s` null: the current instant).
///
/// # Safety
///
/// `s`: null or a valid `ASN1_TIME`; `tm`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_to_tm(s: *const AsnString, tm: *mut Tm) -> c_int {
    ffi::guard(0, || {
        let t = if s.is_null() {
            now()
        } else {
            // SAFETY: (a) `s`: null (gives `None`) or a live object handed out
            // by this library (C contract), aligned by its `Box`; (b) valid for
            // the whole object; (c) shared borrow, no write to it during the
            // call.
            unsafe { string(s) }.and_then(unix_of)
        };
        let Some(t) = t else { return 0 };
        if tm.is_null() {
            return 0;
        }
        let c = Civil::from_unix(t);
        let days = t.div_euclid(86_400);
        let jan1 = days_from_civil(c.year, 1, 1);
        let int = |v: i64| c_int::try_from(v).unwrap_or(0);
        let v = Tm {
            tm_sec: int(c.second),
            tm_min: int(c.minute),
            tm_hour: int(c.hour),
            tm_mday: int(c.day),
            tm_mon: int(c.month - 1),
            tm_year: int(c.year - 1900),
            tm_wday: int((days + 4).rem_euclid(7)),
            tm_yday: int(days - jan1),
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        };
        // SAFETY: `tm` non-null, writable (contract).
        unsafe { tm.write(v) };
        1
    })
}

/// libc `time_t` instant (`cmp_time` null: now).
///
/// # Safety
///
/// `cmp_time`: null or readable.
unsafe fn ref_time(cmp_time: *const i64) -> Option<i64> {
    if cmp_time.is_null() {
        return now();
    }
    // SAFETY: readable (contract).
    Some(unsafe { cmp_time.read() })
}

/// `X509_cmp_time`: -1 if `ctm` ≤ reference, 1 otherwise, 0 on error.
///
/// # Safety
///
/// `ctm`: valid `ASN1_TIME`; `cmp_time`: null or a readable `time_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_cmp_time(ctm: *const AsnString, cmp_time: *const i64) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `string`, `ref_time`.
        let (Some(t), Some(r)) = (unsafe { string(ctm) }.and_then(unix_of), unsafe {
            ref_time(cmp_time)
        }) else {
            return 0;
        };
        if t <= r { -1 } else { 1 }
    })
}

/// `X509_cmp_current_time`.
///
/// # Safety
///
/// `ctm`: valid `ASN1_TIME`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn X509_cmp_current_time(ctm: *const AsnString) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `X509_cmp_time`.
        unsafe { X509_cmp_time(ctm, core::ptr::null()) }
    })
}

/// `ASN1_TIME_diff`: `to - from` in days and seconds (same sign).
///
/// # Safety
///
/// `pday`, `psec`: null or writable; `from`, `to`: null (now) or valid
/// `ASN1_TIME`s.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ASN1_TIME_diff(
    pday: *mut c_int,
    psec: *mut c_int,
    from: *const AsnString,
    to: *const AsnString,
) -> c_int {
    ffi::guard(0, || {
        let get = |p: *const AsnString| {
            if p.is_null() {
                now()
            } else {
                // SAFETY: (a) `p`: null (gives `None`) or a live object handed
                // out by this library (C contract), aligned by its `Box`; (b)
                // valid for the whole object; (c) shared borrow, no write to it
                // during the call.
                unsafe { string(p) }.and_then(unix_of)
            }
        };
        let (Some(a), Some(b)) = (get(from), get(to)) else {
            return 0;
        };
        let d = b - a;
        let (days, secs) = (d / 86_400, d % 86_400);
        // SAFETY: null or writable (contract).
        unsafe { ffi::set(pday, c_int::try_from(days).unwrap_or(0)) };
        // SAFETY: (a) `psec`: nullness tested by `ffi::set`, unaligned write;
        // (b) writable for one value (C contract); (c) exclusive during the
        // call.
        unsafe { ffi::set(psec, c_int::try_from(secs).unwrap_or(0)) };
        1
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip() {
        for t in [
            0i64,
            -1,
            1_767_225_600,
            2_524_608_000,
            253_402_300_799,
            -631_152_001,
            -62_135_596_800,
        ] {
            assert_eq!(Civil::from_unix(t).unix(), t);
        }
        let c = Civil::from_unix(253_402_300_799);
        assert_eq!((c.year, c.month, c.day, c.second), (9999, 12, 31, 59));
    }

    #[test]
    fn openssl_time_syntax() {
        let ok = |k, s: &str| parse_time(k, s.as_bytes(), true).map(|(t, _)| t);
        assert_eq!(ok(V_ASN1_UTCTIME, "260101000000Z"), Some(1_767_225_600));
        assert_eq!(ok(V_ASN1_UTCTIME, "2601010000Z"), None);
        assert_eq!(ok(V_ASN1_GENERALIZEDTIME, "202601010000Z"), None);
        assert_eq!(
            ok(V_ASN1_GENERALIZEDTIME, "20260101000000+0100"),
            Some(1_767_225_600 - 3600)
        );
        assert_eq!(ok(V_ASN1_GENERALIZEDTIME, "20260230000000Z"), None);
        assert!(ok(V_ASN1_GENERALIZEDTIME, "20240229000000Z").is_some());
        let (_, f) = parse_time(V_ASN1_GENERALIZEDTIME, b"20260101000000.25Z", true).unwrap();
        assert_eq!(f, b".25");
    }

    #[test]
    fn integer_encoding() {
        let mut s = AsnString::new(V_ASN1_INTEGER, &[]);
        assert_eq!(s.integer_content(), None);
        for (v, der) in [
            (0i64, vec![0u8]),
            (128, vec![0, 0x80]),
            (-1, vec![0xFF]),
            (-128, vec![0x80]),
            (-129, vec![0xFF, 0x7F]),
            (i64::MIN, vec![0x80, 0, 0, 0, 0, 0, 0, 0]),
        ] {
            s.set_integer(&v.unsigned_abs().to_be_bytes(), v < 0);
            assert_eq!(s.integer_content().unwrap(), der, "{v}");
            assert_eq!(AsnString::integer(&der).bytes(), s.bytes(), "{v}");
        }
    }
}
