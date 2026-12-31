//! Text output of OpenSSL's C API for X.509 (§6 exception: shared between
//! `cli` and `compat-openssl`): `X509_NAME_print_ex`, `X509_NAME_oneline`,
//! `X509_NAME_hash_ex` (`x509 -hash`, `CApath`), `GENERAL_NAME_print`,
//! `X509V3_EXT_print` and `X509_print_ex` (`x509 -text`).
//!
//! ## Contract (OpenSSL 4.0, documented port, §1.7 item 4)
//!
//! Formats taken from `crypto/asn1/a_strex.c` (names, escapes, `XN_FLAG_*` /
//! `ASN1_STRFLGS_*` flags with the same numeric values), `crypto/x509/x_name.c`
//! (canonical name form), `x509_obj.c`, `t_x509.c`, `v3_*.c` (extensions) and
//! `rsa_ameth.c` (PSS parameters). Output is bytes: without
//! `ASN1_STRFLGS_UTF8_CONVERT`, a `TeletexString` is copied as is.
//!
//! Extensions without a print method here are printed as OpenSSL prints an
//! unknown extension (`ASN1_STRING_print`: non-printable bytes replaced by
//! `.`).
//!
//! Validation: module tests; `tests/display_oracles.rs` (output compared
//! byte for byte with `openssl x509 -text`, `-subject`, `-nameopt …`,
//! `-hash`).

use crypto_core::digest::DigestAlgorithm;
use formats_store::der::{Reader, Tag, Time};
use formats_store::display;
use formats_store::oid::{self, ObjectIdentifier};
use formats_store::signature::PssParams;

use crate::Error;
use crate::certificate::{Certificate, integer_hex};
use crate::crl::{CertificateList, IssuingDistributionPoint, crl_oids};
use crate::extension::{
    AccessDescription, AuthorityKeyId, BasicConstraints, DistributionPoint, DistributionPointName,
    KeyUsage, NameConstraints, PolicyConstraints, PolicyInformation, ext_key_usage,
    inhibit_any_policy, oids, policy_mappings, subject_key_id,
};
use crate::general_name::{GeneralName, parse_general_names};
use crate::name::Name;
use crate::ocsp::{
    CertId, CertStatus, Request as OcspRequestView, ResponderId, Response as OcspResponseView,
    ocsp_oids,
};

/// `X509_NAME_print_ex` flags (OpenSSL values).
pub mod flags {
    /// `ASN1_STRFLGS_ESC_2253`.
    pub const ESC_2253: u32 = 1;
    /// `ASN1_STRFLGS_ESC_CTRL`.
    pub const ESC_CTRL: u32 = 2;
    /// `ASN1_STRFLGS_ESC_MSB`.
    pub const ESC_MSB: u32 = 4;
    /// `ASN1_STRFLGS_ESC_QUOTE`.
    pub const ESC_QUOTE: u32 = 8;
    /// `ASN1_STRFLGS_UTF8_CONVERT`.
    pub const UTF8_CONVERT: u32 = 0x10;
    /// `ASN1_STRFLGS_IGNORE_TYPE`.
    pub const IGNORE_TYPE: u32 = 0x20;
    /// `ASN1_STRFLGS_SHOW_TYPE`.
    pub const SHOW_TYPE: u32 = 0x40;
    /// `ASN1_STRFLGS_DUMP_ALL`.
    pub const DUMP_ALL: u32 = 0x80;
    /// `ASN1_STRFLGS_DUMP_UNKNOWN`.
    pub const DUMP_UNKNOWN: u32 = 0x100;
    /// `ASN1_STRFLGS_DUMP_DER`.
    pub const DUMP_DER: u32 = 0x200;
    /// `ASN1_STRFLGS_ESC_2254`.
    pub const ESC_2254: u32 = 0x400;
    /// `ASN1_STRFLGS_RFC2253`.
    pub const STR_RFC2253: u32 =
        ESC_2253 | ESC_CTRL | ESC_MSB | UTF8_CONVERT | DUMP_UNKNOWN | DUMP_DER;
    /// `XN_FLAG_SEP_COMMA_PLUS`.
    pub const SEP_COMMA_PLUS: u32 = 1 << 16;
    /// `XN_FLAG_SEP_CPLUS_SPC`.
    pub const SEP_CPLUS_SPC: u32 = 2 << 16;
    /// `XN_FLAG_SEP_SPLUS_SPC`.
    pub const SEP_SPLUS_SPC: u32 = 3 << 16;
    /// `XN_FLAG_SEP_MULTILINE`.
    pub const SEP_MULTILINE: u32 = 4 << 16;
    /// `XN_FLAG_SEP_MASK`.
    pub const SEP_MASK: u32 = 0xF << 16;
    /// `XN_FLAG_DN_REV`.
    pub const DN_REV: u32 = 1 << 20;
    /// `XN_FLAG_FN_LN`.
    pub const FN_LN: u32 = 1 << 21;
    /// `XN_FLAG_FN_OID`.
    pub const FN_OID: u32 = 2 << 21;
    /// `XN_FLAG_FN_NONE`.
    pub const FN_NONE: u32 = 3 << 21;
    /// `XN_FLAG_FN_MASK`.
    pub const FN_MASK: u32 = 3 << 21;
    /// `XN_FLAG_SPC_EQ`.
    pub const SPC_EQ: u32 = 1 << 23;
    /// `XN_FLAG_DUMP_UNKNOWN_FIELDS`.
    pub const DUMP_UNKNOWN_FIELDS: u32 = 1 << 24;
    /// `XN_FLAG_FN_ALIGN`.
    pub const FN_ALIGN: u32 = 1 << 25;
    /// Default of the OpenSSL 3/4 commands (`get_nameopt`).
    pub const DEFAULT: u32 = SEP_CPLUS_SPC | UTF8_CONVERT;
    /// `XN_FLAG_ONELINE`.
    pub const ONELINE: u32 = STR_RFC2253 | ESC_QUOTE | SEP_CPLUS_SPC | SPC_EQ;
    /// `XN_FLAG_RFC2253`.
    pub const RFC2253: u32 = STR_RFC2253 | SEP_COMMA_PLUS | DN_REV | DUMP_UNKNOWN_FIELDS;
    /// `XN_FLAG_MULTILINE`.
    pub const MULTILINE: u32 = ESC_CTRL | ESC_MSB | SEP_MULTILINE | SPC_EQ | FN_LN | FN_ALIGN;
}

/// OpenSSL's `char_type` (`crypto/asn1/charmap.h`) for 0..127.
const CHAR_TYPE: [u16; 128] = [
    1026, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 120, 0, 1, 40, 0, 0, 0, 16, 1040, 1040, 33792, 25, 25, 16400, 8208, 16, 4112, 4112, 4112,
    4112, 4112, 4112, 4112, 4112, 4112, 4112, 16, 9, 9, 16, 9, 16, 0, 4112, 4112, 4112, 4112, 4112,
    4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112,
    4112, 4112, 4112, 4112, 4112, 0, 1025, 0, 0, 0, 0, 4112, 4112, 4112, 4112, 4112, 4112, 4112,
    4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112, 4112,
    4112, 4112, 4112, 0, 0, 0, 0, 2,
];

/// `CHARTYPE_FIRST_ESC_2253`.
const FIRST_ESC: u32 = 0x20;
/// `CHARTYPE_LAST_ESC_2253`.
const LAST_ESC: u32 = 0x40;
/// `CHARTYPE_BS_ESC`.
const BS_ESC: u32 = flags::ESC_2253 | FIRST_ESC | LAST_ESC;
/// `ESC_FLAGS`.
const ESC_FLAGS: u32 =
    flags::ESC_2253 | flags::ESC_2254 | flags::ESC_QUOTE | flags::ESC_CTRL | flags::ESC_MSB;

/// `do_esc_char`: writes `c` with the requested escapes.
fn esc_char(out: &mut Vec<u8>, c: u32, fl: u32, quotes: &mut bool) {
    if c > 0xFFFF {
        out.extend_from_slice(format!("\\W{c:08X}").as_bytes());
        return;
    }
    if c > 0xFF {
        out.extend_from_slice(format!("\\U{c:04X}").as_bytes());
        return;
    }
    let ch = c as u8;
    let chflgs = if ch > 0x7F {
        fl & flags::ESC_MSB
    } else {
        u32::from(CHAR_TYPE.get(usize::from(ch)).copied().unwrap_or(0)) & fl
    };
    if chflgs & BS_ESC != 0 {
        if chflgs & flags::ESC_QUOTE != 0 {
            *quotes = true;
            out.push(ch);
            return;
        }
        out.push(b'\\');
        out.push(ch);
        return;
    }
    if chflgs & (flags::ESC_CTRL | flags::ESC_MSB | flags::ESC_2254) != 0 {
        out.extend_from_slice(format!("\\{ch:02X}").as_bytes());
        return;
    }
    if ch == b'\\' && fl & ESC_FLAGS != 0 {
        out.extend_from_slice(b"\\\\");
        return;
    }
    out.push(ch);
}

/// Character width of a universal string (`tag2nbyte`): 0 = UTF-8, 1, 2, 4;
/// `None` = unknown type.
fn tag_width(tag: u8) -> Option<u8> {
    match tag {
        12 => Some(0),
        18 | 19 | 20 | 22 | 23 | 24 | 26 => Some(1),
        28 => Some(4),
        30 => Some(2),
        _ => None,
    }
}

/// `do_buf`: decodes the characters (width `width`) and writes them,
/// converted to UTF-8 if `conv`.
fn do_buf(
    out: &mut Vec<u8>,
    data: &[u8],
    width: u8,
    conv: bool,
    fl: u32,
    quotes: &mut bool,
) -> Result<(), Error> {
    let chars: Vec<u32> = match width {
        4 => {
            if !data.len().is_multiple_of(4) {
                return Err(Error::InvalidName);
            }
            data.chunks_exact(4)
                .map(|c| c.iter().fold(0u32, |a, &b| (a << 8) | u32::from(b)))
                .collect()
        }
        2 => {
            if !data.len().is_multiple_of(2) {
                return Err(Error::InvalidName);
            }
            data.chunks_exact(2)
                .map(|c| c.iter().fold(0u32, |a, &b| (a << 8) | u32::from(b)))
                .collect()
        }
        0 => core::str::from_utf8(data)
            .map_err(|_| Error::InvalidName)?
            .chars()
            .map(u32::from)
            .collect(),
        _ => data.iter().map(|&b| u32::from(b)).collect(),
    };
    let n = chars.len();
    for (i, &c) in chars.iter().enumerate() {
        let mut orf = 0;
        if fl & flags::ESC_2253 != 0 {
            if i == 0 {
                orf = FIRST_ESC;
            }
            if i + 1 == n {
                orf = LAST_ESC;
            }
        }
        if conv {
            let ch = char::from_u32(c).ok_or(Error::InvalidName)?;
            let mut b = [0u8; 4];
            for &u in ch.encode_utf8(&mut b).as_bytes() {
                esc_char(out, u32::from(u), fl | orf, quotes);
            }
        } else {
            esc_char(out, c, fl | orf, quotes);
        }
    }
    Ok(())
}

/// `do_print_ex`: name attribute value.
fn print_value(
    out: &mut Vec<u8>,
    value: &formats_store::der::Tlv<'_>,
    lflags: u32,
) -> Result<(), Error> {
    let fl = lflags & ESC_FLAGS;
    let universal_prim = value.tag.0 & 0xE0 == 0;
    let tag = value.tag.0 & 0x1F;
    if lflags & flags::SHOW_TYPE != 0 {
        out.extend_from_slice(tag_name(tag).as_bytes());
        out.push(b':');
    }
    let width = if lflags & flags::DUMP_ALL != 0 {
        None
    } else if lflags & flags::IGNORE_TYPE != 0 {
        Some(1)
    } else {
        match (universal_prim, tag_width(tag)) {
            (true, Some(w)) => Some(w),
            _ if lflags & flags::DUMP_UNKNOWN == 0 => Some(1),
            _ => None,
        }
    };
    let Some(mut width) = width else {
        out.push(b'#');
        let src = if lflags & flags::DUMP_DER != 0 {
            value.raw
        } else {
            value.value
        };
        for b in src {
            out.extend_from_slice(format!("{b:02X}").as_bytes());
        }
        return Ok(());
    };
    let mut conv = false;
    if lflags & flags::UTF8_CONVERT != 0 {
        if width == 0 {
            width = 1;
        } else {
            conv = true;
        }
    }
    let mut quotes = false;
    let mut body = Vec::new();
    do_buf(&mut body, value.value, width, conv, fl, &mut quotes)?;
    if quotes {
        out.push(b'"');
    }
    out.extend_from_slice(&body);
    if quotes {
        out.push(b'"');
    }
    Ok(())
}

/// Name of a universal tag (`ASN1_tag2str`).
fn tag_name(tag: u8) -> &'static str {
    const N: [&str; 31] = [
        "EOC",
        "BOOLEAN",
        "INTEGER",
        "BIT STRING",
        "OCTET STRING",
        "NULL",
        "OBJECT",
        "OBJECT DESCRIPTOR",
        "EXTERNAL",
        "REAL",
        "ENUMERATED",
        "<ASN1 11>",
        "UTF8STRING",
        "<ASN1 13>",
        "<ASN1 14>",
        "<ASN1 15>",
        "SEQUENCE",
        "SET",
        "NUMERICSTRING",
        "PRINTABLESTRING",
        "T61STRING",
        "VIDEOTEXSTRING",
        "IA5STRING",
        "UTCTIME",
        "GENERALIZEDTIME",
        "GRAPHICSTRING",
        "VISIBLESTRING",
        "GENERALSTRING",
        "UNIVERSALSTRING",
        "<ASN1 29>",
        "BMPSTRING",
    ];
    N.get(usize::from(tag)).copied().unwrap_or("(unknown)")
}

/// OpenSSL short name of an OID, or dotted form.
fn short_name(o: ObjectIdentifier<'_>) -> (String, bool) {
    match oid::openssl_names(o.as_bytes()) {
        Some((s, _)) => (s.to_owned(), true),
        None => (o.to_string(), false),
    }
}

/// `X509_NAME_print_ex`: name with flags `fl` and indent `indent`.
///
/// # Errors
///
/// [`Error::InvalidName`] for a badly encoded value (invalid UTF-8, odd
/// `BMPString` length…), like OpenSSL's failure.
pub fn name_print(name: &Name<'_>, indent: usize, fl: u32) -> Result<Vec<u8>, Error> {
    let mut out = vec![b' '; indent];
    let (sep_dn, sep_mv, mut ind): (&[u8], &[u8], usize) = match fl & flags::SEP_MASK {
        flags::SEP_MULTILINE => (b"\n", b" + ", indent),
        flags::SEP_COMMA_PLUS => (b",", b"+", 0),
        flags::SEP_CPLUS_SPC => (b", ", b" + ", 0),
        flags::SEP_SPLUS_SPC => (b"; ", b" + ", 0),
        _ => return Err(Error::InvalidName),
    };
    if fl & flags::SEP_MASK != flags::SEP_MULTILINE {
        ind = 0;
    }
    let sep_eq: &[u8] = if fl & flags::SPC_EQ != 0 {
        b" = "
    } else {
        b"="
    };
    let fn_opt = fl & flags::FN_MASK;
    let mut entries: Vec<(usize, &crate::name::Atv<'_>)> = name
        .rdns
        .iter()
        .enumerate()
        .flat_map(|(i, r)| r.attrs.iter().map(move |a| (i, a)))
        .collect();
    if fl & flags::DN_REV != 0 {
        entries.reverse();
    }
    let mut prev: Option<usize> = None;
    for (set, atv) in entries {
        if let Some(p) = prev {
            if p == set {
                out.extend_from_slice(sep_mv);
            } else {
                out.extend_from_slice(sep_dn);
                out.extend(core::iter::repeat_n(b' ', ind));
            }
        }
        prev = Some(set);
        let names = oid::openssl_names(atv.oid.as_bytes());
        if fn_opt != flags::FN_NONE {
            let (objbuf, fld_len) = match (fn_opt, names) {
                (flags::FN_OID, _) | (_, None) => (atv.oid.to_string(), 0),
                (flags::FN_LN, Some((_, l))) => (l.to_owned(), 25),
                (_, Some((s, _))) => (s.to_owned(), 10),
            };
            out.extend_from_slice(objbuf.as_bytes());
            if objbuf.len() < fld_len && fl & flags::FN_ALIGN != 0 {
                out.extend(core::iter::repeat_n(b' ', fld_len - objbuf.len()));
            }
            out.extend_from_slice(sep_eq);
        }
        let orf = if names.is_none() && fl & flags::DUMP_UNKNOWN_FIELDS != 0 {
            flags::DUMP_ALL
        } else {
            0
        };
        print_value(&mut out, &atv.value, fl | orf)?;
    }
    Ok(out)
}

/// `X509_NAME_print` (legacy `XN_FLAG_COMPAT` format): the
/// `X509_NAME_oneline` form where each `/` followed by one or two uppercase
/// letters and `=` becomes `, `.
#[must_use]
pub fn name_print_compat(name: &Name<'_>) -> Vec<u8> {
    let b = name_oneline(name);
    let mut out = Vec::with_capacity(b.len());
    let Some(s) = b.get(1..) else {
        return out;
    };
    let up = |i: usize| s.get(i).is_some_and(u8::is_ascii_uppercase);
    let at = |i: usize, c: u8| s.get(i) == Some(&c);
    let mut start = 0;
    let mut i = 0;
    loop {
        let end = i >= s.len();
        let sep =
            !end && at(i, b'/') && up(i + 1) && (at(i + 2, b'=') || (up(i + 2) && at(i + 3, b'=')));
        if sep || end {
            out.extend_from_slice(s.get(start..i).unwrap_or(&[]));
            start = i + 1;
            if !end {
                out.extend_from_slice(b", ");
            }
        }
        if end {
            break;
        }
        i += 1;
    }
    out
}

/// `X509_NAME_print_ex`: zero flags (`XN_FLAG_COMPAT`) = legacy format,
/// otherwise [`name_print`].
///
/// # Errors
///
/// As [`name_print`].
pub fn name_print_ex(name: &Name<'_>, indent: usize, fl: u32) -> Result<Vec<u8>, Error> {
    if fl == 0 {
        Ok(name_print_compat(name))
    } else {
        name_print(name, indent, fl)
    }
}

/// `X509_NAME_oneline`: `/C=FR/O=…` (`+` between attributes of one RDN,
/// `\xHH` for bytes outside printable ASCII, `/` and `+` escaped).
#[must_use]
pub fn name_oneline(name: &Name<'_>) -> Vec<u8> {
    name_oneline_parts(name).concat()
}

/// Pieces of [`name_oneline`], one per attribute (`/C=FR`, `+OU=Web`…):
/// `X509_NAME_oneline` into a caller buffer only appends whole attributes.
#[must_use]
pub fn name_oneline_parts(name: &Name<'_>) -> Vec<Vec<u8>> {
    let mut parts = Vec::new();
    for rdn in &name.rdns {
        for (j, atv) in rdn.attrs.iter().enumerate() {
            let mut out = Vec::new();
            out.push(if j == 0 { b'/' } else { b'+' });
            out.extend_from_slice(short_name(atv.oid).0.as_bytes());
            out.push(b'=');
            let q = atv.value.value;
            let tag = atv.value.tag.0;
            // UCS-4 GeneralString: one byte in four if the first three are zero
            // everywhere.
            let keep = |j: usize| -> bool {
                if tag != 27 || !q.len().is_multiple_of(4) {
                    return true;
                }
                let nz = |k: usize| q.iter().skip(k).step_by(4).any(|&b| b != 0);
                if nz(0) || nz(1) || nz(2) {
                    true
                } else {
                    j % 4 == 3
                }
            };
            for (k, &n) in q.iter().enumerate() {
                if !keep(k) {
                    continue;
                }
                if !(b' '..=b'~').contains(&n) {
                    out.extend_from_slice(format!("\\x{n:02X}").as_bytes());
                } else {
                    if n == b'/' || n == b'+' {
                        out.push(b'\\');
                    }
                    out.push(n);
                }
            }
            parts.push(out);
        }
    }
    parts
}

/// Canonical form of a name (`x509_name_canon`): each RDN re-encoded (SET
/// sorted), text values as lowercase-ASCII `UTF8String`, whitespace
/// collapsed; without the outer SEQUENCE header.
///
/// # Errors
///
/// Badly encoded string.
pub fn name_canonical(name: &Name<'_>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(name.raw.len());
    // Encoded `AttributeTypeAndValue`s of a multi-valued RDN (sorted).
    let mut atvs: Vec<Vec<u8>> = Vec::new();
    let mut text = Vec::new();
    for rdn in &name.rdns {
        if let [atv] = rdn.attrs.as_slice() {
            // Single-valued RDN (the usual case): encoded in place, no sort.
            text.clear();
            let value = canonical_value(atv, &mut text)?;
            let oid = atv.oid.as_bytes();
            let seq_len = tlv_len(oid.len()) + value.encoded_len();
            push_header(&mut out, 0x31, tlv_len(seq_len));
            push_header(&mut out, 0x30, seq_len);
            push_header(&mut out, 0x06, oid.len());
            out.extend_from_slice(oid);
            value.push_to(&mut out);
            continue;
        }
        atvs.clear();
        for atv in &rdn.attrs {
            text.clear();
            let value = canonical_value(atv, &mut text)?;
            let oid = atv.oid.as_bytes();
            let seq_len = tlv_len(oid.len()) + value.encoded_len();
            let mut e = Vec::with_capacity(tlv_len(seq_len));
            push_header(&mut e, 0x30, seq_len);
            push_header(&mut e, 0x06, oid.len());
            e.extend_from_slice(oid);
            value.push_to(&mut e);
            atvs.push(e);
        }
        atvs.sort();
        push_header(&mut out, 0x31, atvs.iter().map(Vec::len).sum());
        for e in &atvs {
            out.extend_from_slice(e);
        }
    }
    Ok(out)
}

/// Canonical attribute value: lowercase-ASCII `UTF8String` content for text
/// types (`text` receives it), the raw element otherwise.
enum CanonValue<'v> {
    /// Canonicalised text (content of a `UTF8String`).
    Text(&'v [u8]),
    /// Non-text value, kept as encoded (full element).
    Raw(&'v [u8]),
}

impl CanonValue<'_> {
    /// Length of the encoded element.
    fn encoded_len(&self) -> usize {
        match self {
            Self::Text(t) => tlv_len(t.len()),
            Self::Raw(r) => r.len(),
        }
    }

    /// Appends the encoded element.
    fn push_to(&self, out: &mut Vec<u8>) {
        match self {
            Self::Text(t) => {
                push_header(out, 0x0C, t.len());
                out.extend_from_slice(t);
            }
            Self::Raw(r) => out.extend_from_slice(r),
        }
    }
}

/// Canonical value of `atv` (`asn1_string_canon`): text types decoded to
/// UTF-8, trimmed, inner whitespace runs collapsed to one space, ASCII
/// lowercased.
fn canonical_value<'v>(
    atv: &'v crate::name::Atv<'_>,
    text: &'v mut Vec<u8>,
) -> Result<CanonValue<'v>, Error> {
    let tag = atv.value.tag.0;
    if !matches!(tag, 12 | 30 | 28 | 19 | 20 | 22 | 26) {
        return Ok(CanonValue::Raw(atv.value.raw));
    }
    let decoded;
    let b: &[u8] = if tag != 30 && tag != 28 && atv.value.value.is_ascii() {
        // ASCII content of a byte-oriented string type: its UTF-8 form is
        // itself (whatever the type's strict alphabet).
        atv.value.value
    } else {
        decoded = formats_store::der::string::decode(&atv.value).or_else(|_| {
            // Visible / T61 outside the strict rules: Latin-1.
            Ok::<String, Error>(atv.value.value.iter().map(|&b| char::from(b)).collect())
        })?;
        decoded.as_bytes()
    };
    let start = b.iter().position(|c| !is_space(*c)).unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !is_space(*c))
        .map_or(start, |e| e + 1);
    let trimmed = b.get(start..end).unwrap_or(&[]);
    text.reserve(trimmed.len());
    let mut i = 0;
    while let Some(&c) = trimmed.get(i) {
        if !c.is_ascii() {
            text.push(c);
            i += 1;
        } else if is_space(c) {
            text.push(b' ');
            while trimmed.get(i).is_some_and(|x| is_space(*x)) {
                i += 1;
            }
        } else {
            text.push(c.to_ascii_lowercase());
            i += 1;
        }
    }
    Ok(CanonValue::Text(text))
}

/// Length of a TLV (single-byte tag) whose content is `n` bytes.
const fn tlv_len(n: usize) -> usize {
    let mut len_bytes = 0;
    let mut m = n;
    while m > 0 {
        len_bytes += 1;
        m >>= 8;
    }
    1 + n + if n < 0x80 { 1 } else { 1 + len_bytes }
}

/// Appends a TLV header (single-byte tag, DER length).
fn push_header(out: &mut Vec<u8>, tag: u8, n: usize) {
    out.push(tag);
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        out.push(0x80 | (b.len() - skip) as u8);
        out.extend_from_slice(b.get(skip..).unwrap_or(&[]));
    }
}

/// `ossl_isspace`: space, `\t`, `\n`, `\v`, `\f`, `\r`.
const fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

/// Simple TLV (single-byte tag).
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        v.push(0x80 | (b.len() - skip) as u8);
        v.extend_from_slice(b.get(skip..).unwrap_or(&[]));
    }
    v.extend_from_slice(content);
    v
}

/// `X509_NAME_hash_ex`: first 4 bytes of the SHA-1 of the canonical form,
/// little-endian (`x509 -hash`, `CApath` names).
///
/// # Errors
///
/// Badly encoded string.
pub fn name_hash(name: &Name<'_>) -> Result<u32, Error> {
    let canon = name_canonical(name)?;
    // SHA-1: exception §1.11, case 1 (index `CApath`, `x509 -hash`).
    let d = crypto_core::sha1_id::sha1_identifier(
        crypto_core::sha1_id::Sha1Use::CapathIndex,
        &[&canon],
    );
    Ok(u32::from_le_bytes([d[0], d[1], d[2], d[3]]))
}

/// `ossl_ipaddr_to_asc`.
fn ip_text(p: &[u8]) -> String {
    match p {
        [a, b, c, d] => format!("{a}.{b}.{c}.{d}"),
        _ if p.len() == 16 => p
            .chunks_exact(2)
            .map(|c| c.iter().fold(0u16, |a, &b| (a << 8) | u16::from(b)))
            .map(|g| format!("{g:X}"))
            .collect::<Vec<_>>()
            .join(":"),
        _ => format!("<invalid length={}>", p.len()),
    }
}

/// Text of an OID (`i2t_ASN1_OBJECT` / `i2a_ASN1_OBJECT`): OpenSSL long
/// name or dotted form.
fn obj_text(o: ObjectIdentifier<'_>) -> String {
    oid::display_name(o)
}

/// `ASN1_STRING_print`: bytes, `.` for non-printable ones.
fn string_print(out: &mut Vec<u8>, b: &[u8]) {
    out.extend(b.iter().map(|&c| {
        if c > b'~' || (c < b' ' && c != b'\n' && c != b'\r') {
            b'.'
        } else {
            c
        }
    }));
}

/// `otherName` value known to OpenSSL: (tag, display name).
fn othername_label(o: ObjectIdentifier<'_>) -> Option<(&'static str, u8)> {
    let known: [(&str, &str, u8); 5] = [
        ("1.3.6.1.5.5.7.8.9", "SmtpUTF8Mailbox", 0x0C),
        ("1.3.6.1.5.5.7.8.5", "XmppAddr", 0x0C),
        ("1.3.6.1.5.5.7.8.7", "SRVName", 0x16),
        ("1.3.6.1.4.1.311.20.2.3", "UPN", 0x0C),
        ("1.3.6.1.5.5.7.8.8", "NAIRealm", 0x0C),
    ];
    known
        .iter()
        .find(|(d, _, _)| o == oid::Oid::from_dotted(d))
        .map(|(_, n, t)| (*n, *t))
}

/// `GENERAL_NAME_print`.
///
/// # Errors
///
/// Badly encoded directory name.
pub fn general_name_print(out: &mut Vec<u8>, g: &GeneralName<'_>) -> Result<(), Error> {
    match g {
        GeneralName::OtherName { oid: o, value } => match othername_label(*o) {
            Some((n, t)) if value.tag.0 == t => {
                out.extend_from_slice(format!("othername:{n}:").as_bytes());
                out.extend_from_slice(value.value);
            }
            _ => out.extend_from_slice(b"othername:<unsupported>"),
        },
        GeneralName::X400(_) => out.extend_from_slice(b"X400Name:<unsupported>"),
        GeneralName::EdiParty(_) => out.extend_from_slice(b"EdiPartyName:<unsupported>"),
        GeneralName::Rfc822(s) => {
            out.extend_from_slice(b"email:");
            string_print(out, s.as_bytes());
        }
        GeneralName::Dns(s) => {
            out.extend_from_slice(b"DNS:");
            string_print(out, s.as_bytes());
        }
        GeneralName::Uri(s) => {
            out.extend_from_slice(b"URI:");
            string_print(out, s.as_bytes());
        }
        GeneralName::Directory(n) => {
            out.extend_from_slice(b"DirName:");
            out.extend_from_slice(&name_print(n, 0, flags::ONELINE)?);
        }
        GeneralName::Ip(ip) => {
            out.extend_from_slice(format!("IP Address:{}", ip_text(ip)).as_bytes())
        }
        GeneralName::RegisteredId(o) => {
            out.extend_from_slice(format!("Registered ID:{}", obj_text(*o)).as_bytes());
        }
    }
    Ok(())
}

/// `i2v_GENERAL_NAME`: (name, value) of a `CONF_VALUE` list.
fn general_name_value(g: &GeneralName<'_>) -> (String, Vec<u8>) {
    match g {
        GeneralName::OtherName { oid: o, value } => match othername_label(*o) {
            Some((n, t)) if value.tag.0 == t => (format!("othername: {n}"), value.value.to_vec()),
            Some((n, _)) => (format!("othername: {n}"), b"<unsupported>".to_vec()),
            None => {
                let label = format!("othername: {}", obj_text(*o));
                if matches!(value.tag.0, 0x16 | 0x0C) {
                    (label, value.value.to_vec())
                } else {
                    (label, b"<unsupported>".to_vec())
                }
            }
        },
        GeneralName::X400(_) => ("X400Name".into(), b"<unsupported>".to_vec()),
        GeneralName::EdiParty(_) => ("EdiPartyName".into(), b"<unsupported>".to_vec()),
        GeneralName::Rfc822(s) => ("email".into(), s.as_bytes().to_vec()),
        GeneralName::Dns(s) => ("DNS".into(), s.as_bytes().to_vec()),
        GeneralName::Uri(s) => ("URI".into(), s.as_bytes().to_vec()),
        GeneralName::Directory(n) => ("DirName".into(), name_oneline(n)),
        GeneralName::Ip(ip) => ("IP Address".into(), ip_text(ip).into_bytes()),
        GeneralName::RegisteredId(o) => ("Registered ID".into(), obj_text(*o).into_bytes()),
    }
}

/// `CONF_VALUE` value: (optional name, optional value).
type ConfValue = (Option<String>, Option<Vec<u8>>);

/// `X509V3_EXT_val_prn`.
fn val_prn(out: &mut Vec<u8>, vals: &[ConfValue], indent: usize, ml: bool) {
    if !ml || vals.is_empty() {
        out.extend(core::iter::repeat_n(b' ', indent));
        if vals.is_empty() {
            out.extend_from_slice(b"<EMPTY>\n");
        }
    }
    for (i, (n, v)) in vals.iter().enumerate() {
        if ml {
            if i > 0 {
                out.push(b'\n');
            }
            out.extend(core::iter::repeat_n(b' ', indent));
        } else if i > 0 {
            out.extend_from_slice(b", ");
        }
        match (n, v) {
            (None, Some(v)) => out.extend_from_slice(v),
            (Some(n), None) => out.extend_from_slice(n.as_bytes()),
            (Some(n), Some(v)) => {
                out.extend_from_slice(n.as_bytes());
                out.push(b':');
                out.extend_from_slice(v);
            }
            (None, None) => {}
        }
    }
}

/// `i2s_ASN1_INTEGER` of a non-negative integer.
fn int_text(v: u64) -> String {
    v.to_string()
}

/// `i2s_ASN1_INTEGER` (DER content of an INTEGER): decimal below 128 bits,
/// otherwise `0x` followed by uppercase hex (`bignum_to_string`).
fn integer_text(content: &[u8]) -> String {
    let neg = content.first().is_some_and(|b| b & 0x80 != 0);
    // Magnitude: two's complement inverted for a negative value.
    let mut mag: Vec<u8> = if neg {
        let mut v: Vec<u8> = content.iter().map(|b| !b).collect();
        for b in v.iter_mut().rev() {
            let (r, c) = b.overflowing_add(1);
            *b = r;
            if !c {
                break;
            }
        }
        v
    } else {
        content.to_vec()
    };
    let skip = mag.iter().take_while(|&&b| b == 0).count();
    mag.drain(..skip);
    let sign = if neg { "-" } else { "" };
    let bits = mag
        .first()
        .map_or(0, |b| 8 * mag.len() - b.leading_zeros() as usize);
    if bits < 128 {
        let v = mag.iter().fold(0u128, |a, &b| (a << 8) | u128::from(b));
        format!("{sign}{v}")
    } else {
        let hex: String = mag.iter().map(|b| format!("{b:02X}")).collect();
        format!("{sign}0x{hex}")
    }
}

/// Uppercase hex separated by `:` (`i2s_ASN1_OCTET_STRING`).
fn colon_hex_upper(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Body of a known extension (`X509V3_EXT_print`); `Ok(false)` if the
/// extension has no method here or does not parse (fallback to
/// `ASN1_STRING_print`, like OpenSSL).
fn ext_body(
    out: &mut Vec<u8>,
    oid_: ObjectIdentifier<'_>,
    value: &[u8],
    ind: usize,
) -> Result<bool, Error> {
    let pad = |out: &mut Vec<u8>, n: usize| out.extend(core::iter::repeat_n(b' ', n));
    if oid_ == oids::SUBJECT_KEY_ID {
        let Ok(k) = subject_key_id(value) else {
            return Ok(false);
        };
        pad(out, ind);
        out.extend_from_slice(colon_hex_upper(k).as_bytes());
    } else if oid_ == oids::AUTHORITY_KEY_ID {
        let Ok(a) = AuthorityKeyId::parse(value) else {
            return Ok(false);
        };
        let mut vals: Vec<ConfValue> = Vec::new();
        if let Some(k) = a.key_id {
            let label = (a.issuer.is_some() || a.serial.is_some()).then(|| "keyid".to_owned());
            vals.push((label, Some(colon_hex_upper(k).into_bytes())));
        }
        if let Some(names) = &a.issuer {
            for g in names {
                let (n, v) = general_name_value(g);
                vals.push((Some(n), Some(v)));
            }
        }
        if let Some(s) = a.serial {
            vals.push((Some("serial".into()), Some(integer_text(s).into_bytes())));
        }
        val_prn(out, &vals, ind, true);
    } else if oid_ == oids::SUBJECT_ALT_NAME || oid_ == oids::ISSUER_ALT_NAME {
        let Ok(names) = parse_general_names(value) else {
            return Ok(false);
        };
        let vals: Vec<ConfValue> = names
            .iter()
            .map(|g| {
                let (n, v) = general_name_value(g);
                (Some(n), Some(v))
            })
            .collect();
        val_prn(out, &vals, ind, false);
    } else if oid_ == oids::KEY_USAGE {
        let Ok(ku) = KeyUsage::parse(value) else {
            return Ok(false);
        };
        const NAMES: [(u16, &str); 9] = [
            (KeyUsage::DIGITAL_SIGNATURE, "Digital Signature"),
            (KeyUsage::NON_REPUDIATION, "Non Repudiation"),
            (KeyUsage::KEY_ENCIPHERMENT, "Key Encipherment"),
            (KeyUsage::DATA_ENCIPHERMENT, "Data Encipherment"),
            (KeyUsage::KEY_AGREEMENT, "Key Agreement"),
            (KeyUsage::KEY_CERT_SIGN, "Certificate Sign"),
            (KeyUsage::CRL_SIGN, "CRL Sign"),
            (KeyUsage::ENCIPHER_ONLY, "Encipher Only"),
            (KeyUsage::DECIPHER_ONLY, "Decipher Only"),
        ];
        let vals: Vec<ConfValue> = NAMES
            .iter()
            .filter(|(b, _)| ku.has(*b))
            .map(|(_, n)| (Some((*n).to_owned()), None))
            .collect();
        val_prn(out, &vals, ind, false);
    } else if oid_ == oids::EXT_KEY_USAGE {
        let Ok(list) = ext_key_usage(value) else {
            return Ok(false);
        };
        let vals: Vec<ConfValue> = list
            .iter()
            .map(|o| (None, Some(obj_text(*o).into_bytes())))
            .collect();
        val_prn(out, &vals, ind, false);
    } else if oid_ == oids::BASIC_CONSTRAINTS {
        let Ok(bc) = BasicConstraints::parse(value) else {
            return Ok(false);
        };
        let mut vals: Vec<ConfValue> = vec![(
            Some("CA".into()),
            Some(if bc.ca {
                b"TRUE".to_vec()
            } else {
                b"FALSE".to_vec()
            }),
        )];
        if let Some(p) = bc.path_len {
            vals.push((Some("pathlen".into()), Some(int_text(p).into_bytes())));
        }
        val_prn(out, &vals, ind, false);
    } else if oid_ == oids::AUTHORITY_INFO_ACCESS || oid_ == oids::SUBJECT_INFO_ACCESS {
        let Ok(list) = AccessDescription::parse_list(value) else {
            return Ok(false);
        };
        let vals: Vec<ConfValue> = list
            .iter()
            .map(|a| {
                let (n, v) = general_name_value(&a.location);
                (Some(format!("{} - {n}", obj_text(a.method))), Some(v))
            })
            .collect();
        val_prn(out, &vals, ind, true);
    } else if oid_ == oids::CRL_DISTRIBUTION_POINTS || oid_ == oids::FRESHEST_CRL {
        let Ok(list) = DistributionPoint::parse_list(value) else {
            return Ok(false);
        };
        for (i, p) in list.iter().enumerate() {
            if i > 0 {
                out.push(b'\n');
            }
            if let Some(n) = &p.name {
                print_distpoint(out, n, ind)?;
            }
            if let Some(r) = p.reasons {
                print_reasons(out, "Reasons", r, ind);
            }
            if let Some(names) = &p.crl_issuer {
                pad(out, ind);
                out.extend_from_slice(b"CRL Issuer:\n");
                general_names_print(out, names, ind)?;
            }
        }
    } else if oid_ == crl_oids::ISSUING_DISTRIBUTION_POINT {
        // `i2r_idp`.
        let Ok(idp) = IssuingDistributionPoint::parse(value) else {
            return Ok(false);
        };
        if let Some(n) = &idp.distribution_point {
            print_distpoint(out, n, ind)?;
        }
        let line = |out: &mut Vec<u8>, s: &[u8]| {
            pad(out, ind);
            out.extend_from_slice(s);
        };
        if idp.only_user {
            line(out, b"Only User Certificates\n");
        }
        if idp.only_ca {
            line(out, b"Only CA Certificates\n");
        }
        if idp.indirect {
            line(out, b"Indirect CRL\n");
        }
        if let Some(r) = idp.only_some_reasons {
            print_reasons(out, "Only Some Reasons", r, ind);
        }
        if idp.only_attr {
            line(out, b"Only Attribute Certificates\n");
        }
        if idp.distribution_point.is_none()
            && !idp.only_user
            && !idp.only_ca
            && !idp.indirect
            && idp.only_some_reasons.is_none()
            && !idp.only_attr
        {
            line(out, b"<EMPTY>\n");
        }
    } else if oid_ == crl_oids::CRL_NUMBER || oid_ == crl_oids::DELTA_CRL_INDICATOR {
        let mut r = Reader::new(value);
        let Ok(t) = r.read(Tag::INTEGER) else {
            return Ok(false);
        };
        if r.finish().is_err() {
            return Ok(false);
        }
        pad(out, ind);
        out.extend_from_slice(integer_text(t.value).as_bytes());
    } else if oid_ == crl_oids::REASON_CODE {
        // `i2s_ASN1_ENUMERATED_TABLE`.
        let mut r = Reader::new(value);
        let Ok(t) = r.read(Tag(0x0A)) else {
            return Ok(false);
        };
        if r.finish().is_err() {
            return Ok(false);
        }
        const REASONS: [&str; 11] = [
            "Unspecified",
            "Key Compromise",
            "CA Compromise",
            "Affiliation Changed",
            "Superseded",
            "Cessation Of Operation",
            "Certificate Hold",
            "",
            "Remove From CRL",
            "Privilege Withdrawn",
            "AA Compromise",
        ];
        let v = t.as_integer().and_then(|i| i.to_i64()).ok();
        let name = v
            .and_then(|v| usize::try_from(v).ok())
            .and_then(|v| REASONS.get(v))
            .filter(|n| !n.is_empty());
        pad(out, ind);
        match name {
            Some(n) => out.extend_from_slice(n.as_bytes()),
            None => out.extend_from_slice(integer_text(t.value).as_bytes()),
        }
    } else if oid_ == crl_oids::HOLD_INSTRUCTION {
        // `i2r_object`.
        let mut r = Reader::new(value);
        let Ok(o) = r.oid() else {
            return Ok(false);
        };
        if r.finish().is_err() {
            return Ok(false);
        }
        pad(out, ind);
        out.extend_from_slice(obj_text(o).as_bytes());
    } else if oid_ == crl_oids::INVALIDITY_DATE {
        let mut r = Reader::new(value);
        let Ok(t) = r.read(Tag::GENERALIZED_TIME) else {
            return Ok(false);
        };
        let Ok(time) = Time::from_tlv(&t) else {
            return Ok(false);
        };
        pad(out, ind);
        out.extend_from_slice(time_text(time).as_bytes());
    } else if oid_ == crl_oids::CERTIFICATE_ISSUER {
        let Ok(names) = parse_general_names(value) else {
            return Ok(false);
        };
        let vals: Vec<ConfValue> = names
            .iter()
            .map(|g| {
                let (n, v) = general_name_value(g);
                (Some(n), Some(v))
            })
            .collect();
        val_prn(out, &vals, ind, false);
    } else if oid_ == oids::CERTIFICATE_POLICIES {
        let Ok(list) = PolicyInformation::parse_list(value) else {
            return Ok(false);
        };
        for (i, p) in list.iter().enumerate() {
            if i > 0 {
                out.push(b'\n');
            }
            pad(out, ind);
            out.extend_from_slice(format!("Policy: {}", obj_text(p.policy)).as_bytes());
            if !p.qualifiers.is_empty() {
                out.push(b'\n');
                print_qualifiers(out, &p.qualifiers, ind + 2)?;
            }
        }
    } else if oid_ == oids::POLICY_CONSTRAINTS {
        let Ok(pc) = PolicyConstraints::parse(value) else {
            return Ok(false);
        };
        let mut vals: Vec<ConfValue> = Vec::new();
        if let Some(v) = pc.require_explicit {
            vals.push((
                Some("Require Explicit Policy".into()),
                Some(int_text(v).into_bytes()),
            ));
        }
        if let Some(v) = pc.inhibit_mapping {
            vals.push((
                Some("Inhibit Policy Mapping".into()),
                Some(int_text(v).into_bytes()),
            ));
        }
        val_prn(out, &vals, ind, false);
    } else if oid_ == oids::POLICY_MAPPINGS {
        let Ok(list) = policy_mappings(value) else {
            return Ok(false);
        };
        let vals: Vec<ConfValue> = list
            .iter()
            .map(|(a, b)| (Some(obj_text(*a)), Some(obj_text(*b).into_bytes())))
            .collect();
        val_prn(out, &vals, ind, false);
    } else if oid_ == oids::INHIBIT_ANY_POLICY {
        let Ok(v) = inhibit_any_policy(value) else {
            return Ok(false);
        };
        pad(out, ind);
        out.extend_from_slice(int_text(v).as_bytes());
    } else if oid_ == oids::NAME_CONSTRAINTS {
        let Ok(nc) = NameConstraints::parse(value) else {
            return Ok(false);
        };
        for (label, subs) in [("Permitted", &nc.permitted), ("Excluded", &nc.excluded)] {
            if label == "Excluded" && !nc.permitted.is_empty() && !nc.excluded.is_empty() {
                out.push(b'\n');
            }
            if !subs.is_empty() {
                pad(out, ind);
                out.extend_from_slice(format!("{label}:\n").as_bytes());
            }
            for (i, s) in subs.iter().enumerate() {
                if i > 0 {
                    out.push(b'\n');
                }
                pad(out, ind + 2);
                match &s.base {
                    GeneralName::Ip(ip) => {
                        let l1 = if ip.len() >= 16 {
                            16
                        } else if ip.len() >= 4 {
                            4
                        } else {
                            ip.len()
                        };
                        let (a, b) = ip.split_at(l1);
                        out.extend_from_slice(
                            format!("IP:{}/{}", ip_text(a), ip_text(b)).as_bytes(),
                        );
                    }
                    other => general_name_print(out, other)?,
                }
            }
        }
    } else if let Some(arc) = netscape_arc(oid_) {
        if arc == 1 {
            // nsCertType: BIT STRING (same decoding as keyUsage).
            let Ok(bits) = KeyUsage::parse(value) else {
                return Ok(false);
            };
            const NAMES: [&str; 8] = [
                "SSL Client",
                "SSL Server",
                "S/MIME",
                "Object Signing",
                "Unused",
                "SSL CA",
                "S/MIME CA",
                "Object Signing CA",
            ];
            let vals: Vec<ConfValue> = NAMES
                .iter()
                .enumerate()
                .filter(|(i, _)| bits.has(1 << i))
                .map(|(_, n)| (Some((*n).to_owned()), None))
                .collect();
            val_prn(out, &vals, ind, false);
        } else {
            // Netscape strings (`i2s_ASN1_IA5STRING`): raw bytes.
            let mut r = Reader::new(value);
            let Ok(t) = r.read(Tag(0x16)) else {
                return Ok(false);
            };
            if r.finish().is_err() {
                return Ok(false);
            }
            pad(out, ind);
            out.extend_from_slice(t.value);
        }
    } else if oid_ == crate::extension::TLS_FEATURE {
        // `i2v_TLS_FEATURE`: known names, otherwise the number.
        let Ok(list) = crate::extension::tls_features(value) else {
            return Ok(false);
        };
        let vals: Vec<ConfValue> = list
            .iter()
            .map(|c| match c {
                [5] => (Some("status_request".to_owned()), None),
                [17] => (Some("status_request_v2".to_owned()), None),
                _ => (None, Some(integer_text(c).into_bytes())),
            })
            .collect();
        val_prn(out, &vals, ind, false);
    } else if oid_ == ocsp_oids::NONCE {
        // `i2r_ocsp_nonce`: the whole value, in hex.
        pad(out, ind);
        out.extend_from_slice(i2a_string(value).as_bytes());
    } else if oid_ == ocsp_oids::NOCHECK {
        // `i2r_ocsp_nocheck` prints nothing.
    } else if oid_ == ocsp_oids::ARCHIVE_CUTOFF {
        let mut r = Reader::new(value);
        let Ok(t) = r.read(Tag::GENERALIZED_TIME) else {
            return Ok(false);
        };
        let Ok(time) = Time::from_tlv(&t) else {
            return Ok(false);
        };
        pad(out, ind);
        out.extend_from_slice(time_text(time).as_bytes());
    } else if oid_ == ocsp_oids::CRL_ID {
        // `i2r_ocsp_crlid`.
        let mut r = Reader::new(value);
        let Ok(mut s) = r.sequence() else {
            return Ok(false);
        };
        if let Ok(Some(mut u)) = s.explicit(0) {
            let Ok(t) = u.read(Tag(0x16)) else {
                return Ok(false);
            };
            pad(out, ind);
            out.extend_from_slice(b"crlUrl: ");
            string_print(out, t.value);
            out.push(b'\n');
        }
        if let Ok(Some(mut n)) = s.explicit(1) {
            let Ok(t) = n.read(Tag::INTEGER) else {
                return Ok(false);
            };
            pad(out, ind);
            out.extend_from_slice(b"crlNum: ");
            out.extend_from_slice(i2a_integer(t.value).as_bytes());
            out.push(b'\n');
        }
        if let Ok(Some(mut tt)) = s.explicit(2) {
            let Ok(t) = tt.read(Tag::GENERALIZED_TIME) else {
                return Ok(false);
            };
            let Ok(time) = Time::from_tlv(&t) else {
                return Ok(false);
            };
            pad(out, ind);
            out.extend_from_slice(b"crlTime: ");
            out.extend_from_slice(time_text(time).as_bytes());
            out.push(b'\n');
        }
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// `i2a_ASN1_STRING`: uppercase hex, `\` + newline break every 35 bytes,
/// `0` for an empty string.
#[must_use]
pub fn i2a_string(b: &[u8]) -> String {
    if b.is_empty() {
        return "0".into();
    }
    let mut s = String::with_capacity(b.len() * 2);
    for (i, x) in b.iter().enumerate() {
        if i != 0 && i % 35 == 0 {
            s.push_str("\\\n");
        }
        s.push_str(&format!("{x:02X}"));
    }
    s
}

/// `ocsp_certid_print`.
fn certid_print(out: &mut Vec<u8>, id: &CertId, indent: usize) {
    let pad = |out: &mut Vec<u8>, n: usize| out.extend(core::iter::repeat_n(b' ', n));
    pad(out, indent);
    out.extend_from_slice(b"Certificate ID:\n");
    let ind = indent + 2;
    pad(out, ind);
    out.extend_from_slice(b"Hash Algorithm: ");
    match ObjectIdentifier::from_content(&id.hash_oid) {
        Ok(o) => out.extend_from_slice(obj_text(o).as_bytes()),
        Err(_) => out.extend_from_slice(b"<INVALID>"),
    }
    out.push(b'\n');
    pad(out, ind);
    out.extend_from_slice(b"Issuer Name Hash: ");
    out.extend_from_slice(i2a_string(&id.name_hash).as_bytes());
    out.push(b'\n');
    pad(out, ind);
    out.extend_from_slice(b"Issuer Key Hash: ");
    out.extend_from_slice(i2a_string(&id.key_hash).as_bytes());
    out.push(b'\n');
    pad(out, ind);
    out.extend_from_slice(b"Serial Number: ");
    out.extend_from_slice(i2a_integer(&id.serial).as_bytes());
    out.push(b'\n');
}

/// `X509_print` then `PEM_write_bio_X509` (certificates attached to OCSP
/// requests and responses).
fn print_attached(out: &mut Vec<u8>, certs: &[crate::X509]) -> Result<(), Error> {
    for x in certs {
        out.extend_from_slice(&x509_text(&x.cert()?, 0)?);
        out.extend_from_slice(x.to_pem()?.as_bytes());
    }
    Ok(())
}

/// `OCSP_REQUEST_print` (`openssl ocsp -req_text`).
///
/// # Errors
///
/// Badly encoded name or extension.
pub fn ocsp_request_text(r: &OcspRequestView<'_>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    out.extend_from_slice(b"OCSP Request Data:\n");
    out.extend_from_slice(format!("    Version: {} (0x{:x})", r.version + 1, r.version).as_bytes());
    if let Some(g) = &r.requestor {
        out.extend_from_slice(b"\n    Requestor Name: ");
        general_name_print(&mut out, g)?;
    }
    out.extend_from_slice(b"\n    Requestor List:\n");
    for one in &r.requests {
        certid_print(&mut out, &one.cert_id, 8);
        extensions_print(
            &mut out,
            &one.extensions,
            Some("Request Single Extensions"),
            8,
        )?;
    }
    extensions_print(&mut out, &r.extensions, Some("Request Extensions"), 4)?;
    if let Some(sig) = &r.signature {
        signature_print(&mut out, &sig.algorithm, Some(sig.signature));
        print_attached(&mut out, &sig.certs)?;
    }
    Ok(out)
}

/// `OCSP_RESPONSE_print` (`openssl ocsp -resp_text`).
///
/// # Errors
///
/// Badly encoded name or extension.
pub fn ocsp_response_text(r: &OcspResponseView<'_>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    out.extend_from_slice(b"OCSP Response Data:\n");
    out.extend_from_slice(
        format!(
            "    OCSP Response Status: {} (0x{:x})\n",
            crate::ocsp::response_status_str(r.status),
            r.status
        )
        .as_bytes(),
    );
    let Some(ty) = r.response_type else {
        return Ok(out);
    };
    out.extend_from_slice(b"    Response Type: ");
    out.extend_from_slice(obj_text(ty).as_bytes());
    let Some(b) = &r.basic else {
        out.extend_from_slice(b" (unknown response type)\n");
        return Ok(out);
    };
    out.extend_from_slice(
        format!("\n    Version: {} (0x{:x})\n", b.version + 1, b.version).as_bytes(),
    );
    out.extend_from_slice(b"    Responder Id: ");
    match &b.responder {
        ResponderId::ByName(n) => out.extend_from_slice(&name_print(n, 0, flags::ONELINE)?),
        ResponderId::ByKey(h) => out.extend_from_slice(i2a_string(h).as_bytes()),
    }
    out.extend_from_slice(b"\n    Produced At: ");
    out.extend_from_slice(time_text(b.produced_at).as_bytes());
    out.extend_from_slice(b"\n    Responses:\n");
    for s in &b.responses {
        certid_print(&mut out, &s.cert_id, 4);
        out.extend_from_slice(format!("    Cert Status: {}", s.status.as_str()).as_bytes());
        if let CertStatus::Revoked { time, reason } = s.status {
            out.extend_from_slice(b"\n    Revocation Time: ");
            out.extend_from_slice(time_text(time).as_bytes());
            if let Some(r) = reason {
                out.extend_from_slice(
                    format!(
                        "\n    Revocation Reason: {} (0x{:x})",
                        crate::ocsp::crl_reason_str(r),
                        r
                    )
                    .as_bytes(),
                );
            }
        }
        out.extend_from_slice(b"\n    This Update: ");
        out.extend_from_slice(time_text(s.this_update).as_bytes());
        if let Some(n) = s.next_update {
            out.extend_from_slice(b"\n    Next Update: ");
            out.extend_from_slice(time_text(n).as_bytes());
        }
        out.push(b'\n');
        extensions_print(
            &mut out,
            &s.extensions,
            Some("Response Single Extensions"),
            8,
        )?;
        out.push(b'\n');
    }
    extensions_print(&mut out, &b.extensions, Some("Response Extensions"), 4)?;
    signature_print(&mut out, &b.signature_algorithm, Some(b.signature));
    print_attached(&mut out, &b.certs)?;
    Ok(out)
}

/// `print_distpoint`: full or relative name of a distribution point.
fn print_distpoint(
    out: &mut Vec<u8>,
    name: &DistributionPointName<'_>,
    ind: usize,
) -> Result<(), Error> {
    let pad = |out: &mut Vec<u8>, n: usize| out.extend(core::iter::repeat_n(b' ', n));
    match name {
        DistributionPointName::Full(names) => {
            pad(out, ind);
            out.extend_from_slice(b"Full Name:\n");
            general_names_print(out, names, ind)?;
            out.push(b'\n');
        }
        DistributionPointName::RelativeToIssuer(raw) => {
            pad(out, ind);
            out.extend_from_slice(b"Relative Name:\n");
            pad(out, ind + 2);
            // RDN printed as a single-RDN name.
            let wrapped = tlv(0x30, &tlv(0x31, raw));
            let n = Name::parse(&wrapped)?;
            out.extend_from_slice(&name_print(&n, 0, flags::ONELINE)?);
            out.push(b'\n');
        }
    }
    Ok(())
}

/// `print_reasons`: `ReasonFlags` reasons (bits 0 to 8).
fn print_reasons(out: &mut Vec<u8>, label: &str, r: u16, ind: usize) {
    const R: [&str; 9] = [
        "Unused",
        "Key Compromise",
        "CA Compromise",
        "Affiliation Changed",
        "Superseded",
        "Cessation Of Operation",
        "Certificate Hold",
        "Privilege Withdrawn",
        "AA Compromise",
    ];
    out.extend(core::iter::repeat_n(b' ', ind));
    out.extend_from_slice(format!("{label}:\n").as_bytes());
    out.extend(core::iter::repeat_n(b' ', ind + 2));
    let names: Vec<&str> = R
        .iter()
        .enumerate()
        .filter(|(i, _)| r & (1 << i) != 0)
        .map(|(_, n)| *n)
        .collect();
    if names.is_empty() {
        out.extend_from_slice(b"<EMPTY>\n");
    } else {
        out.extend_from_slice(names.join(", ").as_bytes());
        out.push(b'\n');
    }
}

/// `i2a_ASN1_INTEGER`: magnitude in uppercase hex, `-` if negative, `\` +
/// newline break every 35 bytes.
fn i2a_integer(content: &[u8]) -> String {
    let hex = integer_hex(content);
    let (sign, mag) = match hex.strip_prefix('-') {
        Some(m) => ("-", m),
        None => ("", hex.as_str()),
    };
    let mut s = String::from(sign);
    for (i, pair) in mag.as_bytes().chunks(2).enumerate() {
        if i != 0 && i % 35 == 0 {
            s.push_str("\\\n");
        }
        s.push_str(core::str::from_utf8(pair).unwrap_or(""));
    }
    s
}

/// `X509_CRL_print_ex` (`openssl crl -text`) with name flags `nmfl`.
///
/// # Errors
///
/// Badly encoded name or extension.
pub fn crl_text(c: &CertificateList<'_>, nmfl: u32) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let multiline = nmfl & flags::SEP_MASK == flags::SEP_MULTILINE;
    let (mlch, nmindent) = if multiline { (b'\n', 8) } else { (b' ', 0) };
    out.extend_from_slice(b"Certificate Revocation List (CRL):\n");
    out.extend_from_slice(
        format!("    Version {} (0x{:x})\n", c.version + 1, c.version).as_bytes(),
    );
    signature_print(&mut out, &c.signature_algorithm, None);
    out.extend_from_slice(b"    Issuer:");
    out.push(mlch);
    out.extend_from_slice(&name_print(&c.issuer, nmindent, nmfl)?);
    out.extend_from_slice(b"\n    Last Update: ");
    out.extend_from_slice(time_text(c.this_update).as_bytes());
    out.extend_from_slice(b"\n    Next Update: ");
    match c.next_update {
        Some(t) => out.extend_from_slice(time_text(t).as_bytes()),
        None => out.extend_from_slice(b"NONE"),
    }
    out.push(b'\n');
    extensions_print(&mut out, &c.extensions, Some("CRL extensions"), 4)?;
    if c.revoked.is_empty() {
        out.extend_from_slice(b"No Revoked Certificates.\n");
    } else {
        out.extend_from_slice(b"Revoked Certificates:\n");
    }
    for r in &c.revoked {
        out.extend_from_slice(b"    Serial Number: ");
        out.extend_from_slice(i2a_integer(r.serial).as_bytes());
        out.extend_from_slice(b"\n        Revocation Date: ");
        out.extend_from_slice(time_text(r.revocation_date).as_bytes());
        out.push(b'\n');
        extensions_print(&mut out, &r.extensions, Some("CRL entry extensions"), 8)?;
    }
    signature_print(&mut out, &c.signature_algorithm, Some(c.signature));
    Ok(out)
}

/// Arc of the Netscape extensions handled by OpenSSL
/// (`2.16.840.1.113730.1.{1,2,3,4,7,8,12,13}`).
fn netscape_arc(o: ObjectIdentifier<'_>) -> Option<u8> {
    const PREFIX: [u8; 8] = [0x60, 0x86, 0x48, 0x01, 0x86, 0xF8, 0x42, 0x01];
    match o.as_bytes() {
        [p @ .., arc] if *p == PREFIX && matches!(arc, 1 | 2 | 3 | 4 | 7 | 8 | 12 | 13) => {
            Some(*arc)
        }
        _ => None,
    }
}

/// `OSSL_GENERAL_NAMES_print`.
fn general_names_print(
    out: &mut Vec<u8>,
    names: &[GeneralName<'_>],
    ind: usize,
) -> Result<(), Error> {
    for (i, g) in names.iter().enumerate() {
        if i > 0 {
            out.push(b'\n');
        }
        out.extend(core::iter::repeat_n(b' ', ind + 2));
        general_name_print(out, g)?;
    }
    Ok(())
}

/// `print_qualifiers` (`certificatePolicies`).
fn print_qualifiers(
    out: &mut Vec<u8>,
    quals: &[(ObjectIdentifier<'_>, formats_store::der::Tlv<'_>)],
    ind: usize,
) -> Result<(), Error> {
    let cps = oid::Oid::from_dotted("1.3.6.1.5.5.7.2.1");
    let unotice = oid::Oid::from_dotted("1.3.6.1.5.5.7.2.2");
    for (i, (id, v)) in quals.iter().enumerate() {
        if i > 0 {
            out.push(b'\n');
        }
        if *id == cps {
            out.extend(core::iter::repeat_n(b' ', ind));
            out.extend_from_slice(b"CPS: ");
            out.extend_from_slice(v.value);
        } else if *id == unotice {
            out.extend(core::iter::repeat_n(b' ', ind));
            out.extend_from_slice(b"User Notice:\n");
            print_notice(out, v, ind + 2)?;
        } else {
            out.extend(core::iter::repeat_n(b' ', ind + 2));
            out.extend_from_slice(format!("Unknown Qualifier: {}", obj_text(*id)).as_bytes());
        }
    }
    Ok(())
}

/// `print_notice` (`UserNotice`).
fn print_notice(
    out: &mut Vec<u8>,
    v: &formats_store::der::Tlv<'_>,
    ind: usize,
) -> Result<(), Error> {
    let mut s = Reader::new(v.raw).sequence()?;
    let mut noticeref = None;
    let mut exptext = None;
    while !s.is_empty() {
        let t = s.read_tlv()?;
        if t.tag == Tag::SEQUENCE {
            noticeref = Some(t);
        } else {
            exptext = Some(t);
        }
    }
    if let Some(nr) = noticeref {
        let mut n = s.enter(&nr)?;
        let org = n.read_tlv()?;
        let mut nums = n.sequence()?;
        let mut list = Vec::new();
        while !nums.is_empty() {
            list.push(nums.u64()?);
        }
        out.extend(core::iter::repeat_n(b' ', ind));
        out.extend_from_slice(b"Organization: ");
        out.extend_from_slice(org.value);
        out.push(b'\n');
        out.extend(core::iter::repeat_n(b' ', ind));
        out.extend_from_slice(
            format!("Number{}: ", if list.len() > 1 { "s" } else { "" }).as_bytes(),
        );
        out.extend_from_slice(
            list.iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(", ")
                .as_bytes(),
        );
        if exptext.is_some() {
            out.push(b'\n');
        }
    }
    if let Some(e) = exptext {
        out.extend(core::iter::repeat_n(b' ', ind));
        out.extend_from_slice(b"Explicit Text: ");
        out.extend_from_slice(e.value);
    }
    Ok(())
}

/// `X509V3_extensions_print` (title `X509v3 extensions`, indent 8).
///
/// # Errors
///
/// Badly encoded directory name in an extension.
pub fn extensions_print(
    out: &mut Vec<u8>,
    exts: &[crate::extension::Extension<'_>],
    title: Option<&str>,
    mut indent: usize,
) -> Result<(), Error> {
    if exts.is_empty() {
        return Ok(());
    }
    if let Some(t) = title {
        out.extend(core::iter::repeat_n(b' ', indent));
        out.extend_from_slice(t.as_bytes());
        out.extend_from_slice(b":\n");
        indent += 4;
    }
    for e in exts {
        out.extend(core::iter::repeat_n(b' ', indent));
        out.extend_from_slice(obj_text(e.oid).as_bytes());
        out.extend_from_slice(if e.critical { b": critical\n" } else { b": \n" });
        let mut body = Vec::new();
        if ext_body(&mut body, e.oid, e.value, indent + 4)? {
            out.extend_from_slice(&body);
        } else {
            out.extend(core::iter::repeat_n(b' ', indent + 4));
            string_print(out, e.value);
        }
        out.push(b'\n');
    }
    Ok(())
}

/// `ASN1_TIME_print` (`Nov 27 08:00:00 2026 GMT`).
#[must_use]
pub fn time_text(t: Time) -> String {
    const M: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let d = t.to_datetime();
    format!(
        "{} {:2} {:02}:{:02}:{:02} {} GMT",
        M.get(usize::from(d.month).saturating_sub(1))
            .copied()
            .unwrap_or("???"),
        d.day,
        d.hour,
        d.minute,
        d.second,
        d.year
    )
}

/// `X509_signature_dump`: 24 bytes per line, indent `indent`.
fn signature_dump(out: &mut Vec<u8>, sig: &[u8], indent: usize) {
    for (i, b) in sig.iter().enumerate() {
        if i % 24 == 0 {
            if i > 0 {
                out.push(b'\n');
            }
            out.extend(core::iter::repeat_n(b' ', indent));
        }
        out.extend_from_slice(format!("{b:02x}").as_bytes());
        if i + 1 != sig.len() {
            out.push(b':');
        }
    }
    out.push(b'\n');
}

/// `X509_signature_print` (algorithm, PSS parameters, value).
fn signature_print(
    out: &mut Vec<u8>,
    alg: &formats_store::spki::AlgorithmIdentifier<'_>,
    sig: Option<&[u8]>,
) {
    out.extend_from_slice(b"    Signature Algorithm: ");
    out.extend_from_slice(obj_text(alg.oid).as_bytes());
    if sig.is_some() {
        out.extend_from_slice(b"\n    Signature Value:");
    }
    if alg.oid == oid::RSASSA_PSS {
        // `rsa_pss_param_print`, retrait 8.
        out.extend_from_slice(b"        ");
        let params = alg.params.and_then(|p| PssParams::from_der(p.raw).ok());
        match params {
            None => out.extend_from_slice(b"(INVALID PSS PARAMETERS)\n"),
            Some(p) => {
                let raw = alg.params.map(|t| t.raw).unwrap_or(&[]);
                let (has_h, has_m, has_s, has_t) = pss_fields(raw);
                out.push(b'\n');
                out.extend_from_slice(b"        Hash Algorithm: ");
                if has_h {
                    out.extend_from_slice(md_long(p.digest).as_bytes());
                } else {
                    out.extend_from_slice(b"sha1 (default)");
                }
                out.extend_from_slice(b"\n        Mask Algorithm: ");
                if has_m {
                    out.extend_from_slice(format!("mgf1 with {}", md_long(p.mgf1)).as_bytes());
                } else {
                    out.extend_from_slice(b"mgf1 with sha1 (default)");
                }
                out.extend_from_slice(b"\n         Salt Length: 0x");
                if has_s {
                    out.extend_from_slice(salt_hex(p.salt_len).as_bytes());
                } else {
                    out.extend_from_slice(b"14 (default)");
                }
                out.extend_from_slice(b"\n        Trailer Field: 0x");
                if has_t {
                    out.extend_from_slice(b"01");
                } else {
                    out.extend_from_slice(b"01 (default)");
                }
                out.push(b'\n');
            }
        }
    } else {
        out.push(b'\n');
    }
    if let Some(s) = sig {
        signature_dump(out, s, 8);
    }
}

/// `i2a_ASN1_INTEGER` of a positive integer: magnitude bytes in uppercase
/// hex, no leading zero (`00` for zero).
fn salt_hex(v: usize) -> String {
    let b = v.to_be_bytes();
    let skip = b.iter().take_while(|&&x| x == 0).count().min(b.len() - 1);
    b.iter().skip(skip).map(|x| format!("{x:02X}")).collect()
}

/// Fields present in `RSASSA-PSS-params`: (`[0]`, `[1]`, `[2]`, `[3]`).
fn pss_fields(raw: &[u8]) -> (bool, bool, bool, bool) {
    let mut r = Reader::new(raw);
    let Ok(mut s) = r.sequence() else {
        return (false, false, false, false);
    };
    let mut f = (false, false, false, false);
    while let Ok(t) = s.read_tlv() {
        match t.tag.0 {
            0xA0 => f.0 = true,
            0xA1 => f.1 = true,
            0xA2 => f.2 = true,
            0xA3 => f.3 = true,
            _ => {}
        }
    }
    f
}

/// OpenSSL long name of a digest (`sha256`…).
fn md_long(md: DigestAlgorithm) -> String {
    formats_store::signature::digest_oid(md)
        .ok()
        .and_then(|o| oid::openssl_names(o.as_bytes()).map(|(_, l)| l.to_owned()))
        .unwrap_or_else(|| "UNKNOWN".into())
}

/// `ossl_serial_number_print`.
fn serial_print(out: &mut Vec<u8>, serial: &[u8]) {
    if serial.is_empty() {
        out.extend_from_slice(b" (Empty)");
        return;
    }
    let neg = serial.first().is_some_and(|b| b & 0x80 != 0);
    let hex = integer_hex(serial);
    let mag_hex = hex.trim_start_matches('-');
    let mag: Vec<u8> = (0..mag_hex.len() / 2)
        .filter_map(|i| u8::from_str_radix(mag_hex.get(2 * i..2 * i + 2)?, 16).ok())
        .collect();
    let fits = mag.len() <= 8 && {
        let v = mag.iter().fold(0u128, |a, &b| (a << 8) | u128::from(b));
        if neg {
            v <= 1u128 << 63
        } else {
            v < 1u128 << 63
        }
    };
    if fits {
        let v = mag.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
        let s = if neg { "-" } else { "" };
        out.extend_from_slice(format!(" {s}{v} ({s}0x{v:x})").as_bytes());
    } else {
        out.push(b'\n');
        out.extend(core::iter::repeat_n(b' ', 12));
        if neg {
            out.extend_from_slice(b" (Negative)");
        }
        let lower: Vec<String> = mag.iter().map(|b| format!("{b:02x}")).collect();
        out.extend_from_slice(lower.join(":").as_bytes());
    }
}

/// `X509_print_ex` (`openssl x509 -text`) with name flags `nmfl`
/// ([`flags::DEFAULT`] for OpenSSL's default output).
///
/// # Errors
///
/// Badly encoded name or extension.
pub fn x509_text(c: &Certificate<'_>, nmfl: u32) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let multiline = nmfl & flags::SEP_MASK == flags::SEP_MULTILINE;
    let (mlch, nmindent) = if multiline { (b'\n', 12) } else { (b' ', 0) };
    out.extend_from_slice(b"Certificate:\n    Data:\n");
    out.extend_from_slice(
        format!("        Version: {} (0x{:x})\n", c.version + 1, c.version).as_bytes(),
    );
    out.extend_from_slice(b"        Serial Number:");
    serial_print(&mut out, c.serial);
    out.push(b'\n');
    out.extend_from_slice(b"    ");
    // TBS algorithm (identical to the outer one, checked at parse time).
    signature_print(&mut out, &c.signature_algorithm, None);
    out.extend_from_slice(b"        Issuer:");
    out.push(mlch);
    out.extend_from_slice(&name_print_ex(&c.issuer, nmindent, nmfl)?);
    out.push(b'\n');
    out.extend_from_slice(b"        Validity\n            Not Before: ");
    out.extend_from_slice(time_text(c.not_before).as_bytes());
    out.extend_from_slice(b"\n            Not After : ");
    out.extend_from_slice(time_text(c.not_after).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(b"        Subject:");
    out.push(mlch);
    out.extend_from_slice(&name_print_ex(&c.subject, nmindent, nmfl)?);
    out.push(b'\n');
    out.extend_from_slice(b"        Subject Public Key Info:\n            Public Key Algorithm: ");
    let spki = formats_store::spki::SubjectPublicKeyInfo::parse(c.spki)?;
    out.extend_from_slice(obj_text(spki.algorithm.oid).as_bytes());
    out.push(b'\n');
    match c.public_key() {
        Ok(k) => out.extend_from_slice(display::public_key_text(&k, 16)?.as_bytes()),
        Err(_) => out.extend_from_slice(b"            Unable to load Public Key\n"),
    }
    for (label, uid) in [("Issuer", c.issuer_uid), ("Subject", c.subject_uid)] {
        if let Some(u) = uid {
            out.extend_from_slice(format!("        {label} Unique ID: ").as_bytes());
            signature_dump(&mut out, u, 12);
        }
    }
    extensions_print(&mut out, &c.extensions, Some("X509v3 extensions"), 8)?;
    signature_print(&mut out, &c.signature_algorithm, Some(c.signature));
    Ok(out)
}

/// `X509_REQ_print_ex` (`openssl req -text`) with name flags `nmfl`.
///
/// Reproduces an OpenSSL 4.0 quirk: `Requested Extensions:` is always
/// printed (even with no extension, after `(none)`). Identical to OpenSSL
/// for a CSR whose only attributes are requested extensions; other PKCS#9
/// attributes are not interpreted (`(not interpreted)`, module retired,
/// §1.12; isolated reading §1.13).
///
/// # Errors
///
/// Badly encoded name or extension.
pub fn req_text(r: &crate::csr::CertificationRequest<'_>, nmfl: u32) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let multiline = nmfl & flags::SEP_MASK == flags::SEP_MULTILINE;
    let (mlch, nmindent) = if multiline { (b'\n', 12) } else { (b' ', 0) };
    out.extend_from_slice(b"Certificate Request:\n    Data:\n        Version: 1 (0x0)\n");
    out.extend_from_slice(b"        Subject:");
    out.push(mlch);
    out.extend_from_slice(&name_print_ex(&r.subject, nmindent, nmfl)?);
    out.push(b'\n');
    out.extend_from_slice(b"        Subject Public Key Info:\n            Public Key Algorithm: ");
    let spki = formats_store::spki::SubjectPublicKeyInfo::parse(r.spki)?;
    out.extend_from_slice(obj_text(spki.algorithm.oid).as_bytes());
    out.push(b'\n');
    match r.public_key() {
        Ok(k) => out.extend_from_slice(display::public_key_text(&k, 16)?.as_bytes()),
        Err(_) => out.extend_from_slice(b"            Unable to load Public Key\n"),
    }
    out.extend_from_slice(b"        Attributes:\n");
    if r.attributes.is_empty() {
        out.extend_from_slice(b"            (none)\n");
    }
    for a in &r.attributes {
        if crate::csr::is_extension_request(a.oid) {
            continue;
        }
        // Attributes other than requested extensions: not interpreted (PKCS#9
        // module retired, §1.12).
        out.extend_from_slice(b"            ");
        out.extend_from_slice(obj_text(a.oid).as_bytes());
        out.extend_from_slice(b":(not interpreted)\n");
    }
    out.extend_from_slice(b"            Requested Extensions:\n");
    for e in &r.extensions {
        out.extend(core::iter::repeat_n(b' ', 16));
        out.extend_from_slice(obj_text(e.oid).as_bytes());
        out.extend_from_slice(if e.critical { b": critical\n" } else { b": \n" });
        let mut body = Vec::new();
        if ext_body(&mut body, e.oid, e.value, 20)? {
            out.extend_from_slice(&body);
        } else {
            out.extend(core::iter::repeat_n(b' ', 20));
            string_print(&mut out, e.value);
        }
        out.push(b'\n');
    }
    signature_print(&mut out, &r.signature_algorithm, Some(r.signature));
    Ok(out)
}

/// `X509_POLICY_NODE_print`: policy, criticality, qualifiers.
///
/// # Errors
///
/// Badly encoded qualifier.
pub fn policy_node_print(
    out: &mut Vec<u8>,
    node: &crate::verify::policy::PolicyNode,
    indent: usize,
) -> Result<(), Error> {
    out.extend(core::iter::repeat_n(b' ', indent));
    out.extend_from_slice(b"Policy: ");
    match ObjectIdentifier::from_content(&node.policy) {
        Ok(o) => out.extend_from_slice(obj_text(o).as_bytes()),
        Err(_) => return Err(Error::InvalidExtension),
    }
    out.push(b'\n');
    out.extend(core::iter::repeat_n(b' ', indent + 2));
    out.extend_from_slice(if node.critical {
        b"Critical\n"
    } else {
        b"Non Critical\n"
    });
    match &node.qualifiers {
        Some(q) => {
            let mut quals = Vec::with_capacity(q.len());
            for (o, raw) in q {
                let oid = ObjectIdentifier::from_content(o).map_err(|_| Error::InvalidExtension)?;
                let tlv = Reader::new(raw).read_tlv()?;
                quals.push((oid, tlv));
            }
            print_qualifiers(out, &quals, indent + 2)?;
            out.push(b'\n');
        }
        None => {
            out.extend(core::iter::repeat_n(b' ', indent + 2));
            out.extend_from_slice(b"No Qualifiers\n");
        }
    }
    Ok(())
}

/// `policies_print` of `openssl verify`: explicit-policy requirement,
/// authority and user policies (`<empty>` without a tree).
///
/// # Errors
///
/// Badly encoded qualifier.
pub fn policies_print(res: Option<&crate::verify::policy::PolicyResult>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let explicit = res.is_some_and(|r| r.explicit);
    out.extend_from_slice(
        format!(
            "Require explicit Policy: {}\n",
            if explicit { "True" } else { "False" }
        )
        .as_bytes(),
    );
    let tree = res.and_then(|r| r.tree.as_ref());
    let sets = [
        ("Authority", tree.map(|t| t.authority.as_slice())),
        ("User", tree.and_then(|t| t.user.as_deref())),
    ];
    for (name, nodes) in sets {
        out.extend_from_slice(format!("{name} Policies:").as_bytes());
        match nodes.filter(|n| !n.is_empty()) {
            Some(nodes) => {
                out.push(b'\n');
                for n in nodes {
                    policy_node_print(&mut out, n, 2)?;
                }
            }
            None => out.extend_from_slice(b" <empty>\n"),
        }
    }
    Ok(out)
}

/// Outcome of [`ext_print`] (`X509V3_EXT_print`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtPrint {
    /// Printed by its method.
    Printed,
    /// OpenSSL has a method for this extension but the value does not
    /// decode (`<Parse Error>`).
    ParseError,
    /// No method (`<Not Supported>`).
    NoMethod,
}

/// Does OpenSSL 4.0 have a print method (`X509V3_EXT_get`) for this
/// extension (those printed by [`ext_print`])?
fn has_print_method(o: ObjectIdentifier<'_>) -> bool {
    [
        oids::SUBJECT_KEY_ID,
        oids::AUTHORITY_KEY_ID,
        oids::SUBJECT_ALT_NAME,
        oids::ISSUER_ALT_NAME,
        oids::KEY_USAGE,
        oids::EXT_KEY_USAGE,
        oids::BASIC_CONSTRAINTS,
        oids::AUTHORITY_INFO_ACCESS,
        oids::SUBJECT_INFO_ACCESS,
        oids::CRL_DISTRIBUTION_POINTS,
        oids::FRESHEST_CRL,
        oids::CERTIFICATE_POLICIES,
        oids::POLICY_CONSTRAINTS,
        oids::POLICY_MAPPINGS,
        oids::INHIBIT_ANY_POLICY,
        oids::NAME_CONSTRAINTS,
        crl_oids::ISSUING_DISTRIBUTION_POINT,
        crl_oids::CRL_NUMBER,
        crl_oids::DELTA_CRL_INDICATOR,
        crl_oids::REASON_CODE,
        crl_oids::HOLD_INSTRUCTION,
        crl_oids::INVALIDITY_DATE,
        crl_oids::CERTIFICATE_ISSUER,
        ocsp_oids::NONCE,
        ocsp_oids::NOCHECK,
        ocsp_oids::ARCHIVE_CUTOFF,
        ocsp_oids::CRL_ID,
        crate::extension::TLS_FEATURE,
    ]
    .iter()
    .any(|x| o == *x)
        || netscape_arc(o).is_some()
}

/// `X509V3_EXT_print` of one extension value at `indent`: body printed by
/// the extension's method, as `X509_print_ex` does.
///
/// # Errors
///
/// Badly encoded directory name in the extension.
pub fn ext_print(
    out: &mut Vec<u8>,
    o: ObjectIdentifier<'_>,
    value: &[u8],
    indent: usize,
) -> Result<ExtPrint, Error> {
    let mut body = Vec::new();
    if ext_body(&mut body, o, value, indent)? {
        out.extend_from_slice(&body);
        return Ok(ExtPrint::Printed);
    }
    Ok(if has_print_method(o) {
        ExtPrint::ParseError
    } else {
        ExtPrint::NoMethod
    })
}

/// `ASN1_STRING_print`: bytes, `.` for non-printable ones.
#[must_use]
pub fn asn1_string_print(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    string_print(&mut out, b);
    out
}

/// `ASN1_STRING_print_ex` of a string of universal type `tag` (`V_ASN1_*`
/// below 31) and content `content`, with `ASN1_STRFLGS_*` flags.
///
/// # Errors
///
/// Content not decodable at the type's character width.
pub fn asn1_string_print_ex(tag: u8, content: &[u8], fl: u32) -> Result<Vec<u8>, Error> {
    let raw = tlv(tag, content);
    let mut r = formats_store::der::Reader::new(&raw);
    let t = r.read_tlv().map_err(|_| Error::InvalidName)?;
    let mut out = Vec::new();
    print_value(&mut out, &t, fl)?;
    Ok(out)
}

/// `ASN1_tag2str` of a universal tag.
#[must_use]
pub fn asn1_tag_name(tag: u8) -> &'static str {
    tag_name(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_feature_print() {
        // SEQUENCE { INTEGER 5, INTEGER 17, INTEGER 9 }
        let v = [0x30, 0x09, 0x02, 0x01, 5, 0x02, 0x01, 17, 0x02, 0x01, 9];
        let mut out = Vec::new();
        let r = ext_print(&mut out, crate::extension::TLS_FEATURE.as_oid(), &v, 2).unwrap();
        assert!(matches!(r, ExtPrint::Printed));
        assert_eq!(out, b"  status_request, status_request_v2, 9");
    }

    /// Previous (allocation-heavy) `name_canonical`, kept as the reference
    /// for the optimised one.
    fn canonical_reference(name: &Name<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        for rdn in &name.rdns {
            let mut atvs: Vec<Vec<u8>> = Vec::new();
            for atv in &rdn.attrs {
                let tag = atv.value.tag.0;
                let value = if matches!(tag, 12 | 30 | 28 | 19 | 20 | 22 | 26) {
                    let s = formats_store::der::string::decode(&atv.value).unwrap_or_else(|_| {
                        atv.value.value.iter().map(|&b| char::from(b)).collect()
                    });
                    let b = s.as_bytes();
                    let start = b.iter().position(|c| !is_space(*c)).unwrap_or(b.len());
                    let end = b
                        .iter()
                        .rposition(|c| !is_space(*c))
                        .map_or(start, |e| e + 1);
                    let trimmed = &b[start..end];
                    let mut canon = Vec::new();
                    let mut i = 0;
                    while let Some(&c) = trimmed.get(i) {
                        if !c.is_ascii() {
                            canon.push(c);
                            i += 1;
                        } else if is_space(c) {
                            canon.push(b' ');
                            while trimmed.get(i).is_some_and(|x| is_space(*x)) {
                                i += 1;
                            }
                        } else {
                            canon.push(c.to_ascii_lowercase());
                            i += 1;
                        }
                    }
                    tlv(0x0C, &canon)
                } else {
                    atv.value.raw.to_vec()
                };
                let mut seq = tlv(0x06, atv.oid.as_bytes());
                seq.extend_from_slice(&value);
                atvs.push(tlv(0x30, &seq));
            }
            atvs.sort();
            out.extend_from_slice(&tlv(0x31, &atvs.concat()));
        }
        out
    }

    /// The optimised canonical form equals the reference on varied names:
    /// string types, whitespace, case, non-ASCII, multi-valued RDNs, long
    /// values (multi-byte lengths), non-text values.
    #[test]
    fn name_canonical_matches_reference() {
        use crate::name::{NameBuilder, StringMask};
        use formats_store::oid::ObjectIdentifier;
        let cn = formats_store::oid::from_openssl_name("CN").unwrap();
        let o = formats_store::oid::from_openssl_name("O").unwrap();
        let ou = formats_store::oid::from_openssl_name("OU").unwrap();
        let long = "Ab  ".repeat(80);
        let values: Vec<Vec<u8>> = vec![
            tlv(0x13, b"  Hello   World  "),
            tlv(0x0C, "Caf\u{e9}  Cr\u{e8}me".as_bytes()),
            tlv(0x14, &[b'A', 0xE9, b' ', b' ', b'B']),
            tlv(0x16, b"MiXeD@Example.ORG"),
            tlv(
                0x1E,
                &[0x00, b'A', 0x00, b' ', 0x00, b' ', 0x00, b'b', 0x00, 0xE9],
            ),
            tlv(0x1C, &[0, 0, 0, b'X', 0, 0, 0, b'y']),
            tlv(0x1A, b"\tTab\x0bbed "),
            tlv(0x13, b""),
            tlv(0x13, b"   "),
            tlv(0x0C, long.as_bytes()),
            tlv(0x02, &[0x01, 0x02]),
            tlv(0x03, &[0x00, 0xFF]),
        ];
        for (i, v) in values.iter().enumerate() {
            for multi in [false, true] {
                let mut b = NameBuilder::new(StringMask::default());
                let push = |b: &mut NameBuilder, o: &[u8], v: &[u8], m: bool| {
                    b.push_der(ObjectIdentifier::from_content(o).unwrap(), v, m)
                        .unwrap();
                };
                push(&mut b, &o, &tlv(0x13, b"Org"), false);
                push(&mut b, &cn, v, false);
                if multi {
                    push(&mut b, &ou, &values[(i + 1) % values.len()], true);
                    push(&mut b, &o, &tlv(0x0C, b" z Z "), true);
                }
                let der = b.to_der().unwrap();
                let n = Name::parse(&der).unwrap();
                assert_eq!(
                    name_canonical(&n).unwrap(),
                    canonical_reference(&n),
                    "value {i}, multi {multi}"
                );
            }
        }
    }

    #[test]
    fn name_flags_and_hash() {
        // SEQUENCE { SET { cn = "A, b" } SET { o = "X" , ou = "Y" } }
        let atv = |oidb: &[u8], v: &[u8]| {
            let mut s = tlv(0x06, oidb);
            s.extend_from_slice(&tlv(0x0C, v));
            tlv(0x30, &s)
        };
        let cn = atv(&[0x55, 4, 3], b"A, b ");
        let o = atv(&[0x55, 4, 10], b"X");
        let ou = atv(&[0x55, 4, 11], b"Y");
        let mut rdn2 = [o, ou];
        rdn2.sort();
        let der = tlv(0x30, &[tlv(0x31, &cn), tlv(0x31, &rdn2.concat())].concat());
        let n = Name::parse(&der).unwrap();
        assert_eq!(
            name_print(&n, 0, flags::DEFAULT).unwrap(),
            b"CN=A, b , O=X + OU=Y"
        );
        assert_eq!(
            name_print(&n, 0, flags::RFC2253).unwrap(),
            b"OU=Y+O=X,CN=A\\, b\\ "
        );
        assert_eq!(
            name_print(&n, 0, flags::ONELINE).unwrap(),
            b"CN = \"A, b \", O = X + OU = Y"
        );
        assert_eq!(name_oneline(&n), b"/CN=A, b /O=X+OU=Y");
        let canon = name_canonical(&n).unwrap();
        assert!(canon.windows(4).any(|w| w == b"a, b"));
        assert!(name_hash(&n).is_ok());
    }
}
