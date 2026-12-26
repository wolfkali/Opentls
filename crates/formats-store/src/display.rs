//! Textual printing of OpenSSL's C API, shared between `cli` and
//! `compat-openssl` (`docs/specs/formats-store.md` §3):
//! `EVP_PKEY_print_private`, `EVP_PKEY_print_public`,
//! `EVP_PKEY_print_params` (outputs of `openssl pkey -text`, `-text_pub`,
//! `pkeyparam -text`, `ecparam -text`; DH is removed, §1.12).
//!
//! ## Contract (OpenSSL 4.0, documented port, §1.7 point 4)
//!
//! The format is that of `providers/implementations/encode_decode/
//! encode_key2text.c` and of the helpers `ossl_bio_print_labeled_bignum` /
//! `ossl_bio_print_labeled_buf` (`crypto/encode_decode/encoder_lib.c`):
//! bytes in lowercase hexadecimal separated by `:`, 16 per line, indent
//! of 4 spaces; integer fitting in 64 bits printed as `value (0xhex)`;
//! labels and field order specific to each family. The global
//! indent (`indent`) prefixes every line, like the `BIO_f_prefix`
//! of `EVP_PKEY_print_*`.
//!
//! ## Confidentiality
//!
//! The text of a private key contains the plaintext key (that is the contract
//! of `openssl pkey -text`): it is produced in two passes (exact size,
//! then writing) directly into a [`SecretBytes`], with no buffer that
//! would grow and leave copies behind.
//!
//! Validation: module tests; `tests/display_oracles.rs` (text of
//! each family compared byte for byte with `openssl pkey -text`,
//! `-text_pub` and `pkeyparam -text`).

use crypto_core::digest::DigestAlgorithm;
use crypto_core::ec::EcCurve;
use crypto_core::pqc::SlhDsaParams;
use crypto_core::secret::SecretBytes;

use crate::Error;
use crate::key::{self, PrivateKey, PublicKey};
use crate::oid;
use crate::params::DomainParams;
use crate::signature::PssParams;

/// Two-pass text destination.
enum Text<'b> {
    /// Counting.
    Count(usize),
    /// Writing.
    Write {
        /// Buffer.
        buf: &'b mut [u8],
        /// Position.
        pos: usize,
    },
}

impl Text<'_> {
    /// Appends `s`.
    fn s(&mut self, s: &str) -> Result<(), Error> {
        self.b(s.as_bytes())
    }

    /// Appends ASCII bytes.
    fn b(&mut self, b: &[u8]) -> Result<(), Error> {
        match self {
            Text::Count(n) => *n = n.checked_add(b.len()).ok_or(Error::TooLarge)?,
            Text::Write { buf, pos } => {
                let end = pos.checked_add(b.len()).ok_or(Error::TooLarge)?;
                buf.get_mut(*pos..end)
                    .ok_or(Error::OutputSize)?
                    .copy_from_slice(b);
                *pos = end;
            }
        }
        Ok(())
    }

    /// Byte as two lowercase hexadecimal digits, without a table indexed
    /// by the value (which may be secret).
    fn hex_byte(&mut self, v: u8) -> Result<(), Error> {
        let nib = |n: u8| {
            // n < 10: '0' + n; otherwise 'a' + n − 10, with a mask.
            let lt10 = ((u16::from(n).wrapping_sub(10) >> 8) & 1) as u8;
            let mask = lt10.wrapping_neg();
            (mask & (b'0' + n)) | (!mask & (b'a'.wrapping_add(n).wrapping_sub(10)))
        };
        self.b(&[nib(v >> 4), nib(v & 0x0F)])
    }
}

/// Renders `f` into a protected buffer of the exact size, with an indent of
/// `indent` spaces at the start of every line.
fn render(
    indent: usize,
    f: impl Fn(&mut Text<'_>) -> Result<(), Error>,
) -> Result<SecretBytes, Error> {
    let mut c = Text::Count(0);
    f(&mut c)?;
    let Text::Count(n) = c else {
        return Err(Error::OutputSize);
    };
    let mut raw = SecretBytes::zeroed(n);
    let mut w = Text::Write {
        buf: raw.expose_secret_mut(),
        pos: 0,
    };
    f(&mut w)?;
    if indent == 0 {
        return Ok(raw);
    }
    let lines = raw.expose_secret().iter().filter(|&&b| b == b'\n').count();
    let mut out = SecretBytes::zeroed(n + lines * indent);
    let mut w = Text::Write {
        buf: out.expose_secret_mut(),
        pos: 0,
    };
    let pad = vec![b' '; indent];
    for line in raw.expose_secret().split_inclusive(|&b| b == b'\n') {
        w.b(&pad)?;
        w.b(line)?;
    }
    Ok(out)
}

/// Public text: conversion to `String` (ASCII by construction).
fn public_text(s: SecretBytes) -> String {
    String::from_utf8_lossy(s.expose_secret()).into_owned()
}

/// `ossl_bio_print_labeled_buf`: label, then bytes 16 per line.
fn labeled_buf(t: &mut Text<'_>, label: &str, buf: &[u8]) -> Result<(), Error> {
    t.s(label)?;
    t.s("\n")?;
    for (i, &v) in buf.iter().enumerate() {
        if i % 16 == 0 {
            if i > 0 {
                t.s("\n")?;
            }
            t.s("    ")?;
        }
        t.hex_byte(v)?;
        if i + 1 != buf.len() {
            t.s(":")?;
        }
    }
    t.s("\n")
}

/// `ossl_bio_print_labeled_bignum` for a big-endian positive integer.
///
/// The short form (`value (0xhex)`) only concerns integers of at most 64
/// bits: public exponents, small parameters. The branches
/// depend on the **length** of the integer, already visible in the encoding.
fn labeled_bignum(t: &mut Text<'_>, label: Option<&str>, be: &[u8]) -> Result<(), Error> {
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    let mag = be.get(start..).unwrap_or(&[]);
    let (label, spc) = match label {
        Some(l) => (l, " "),
        None => ("", ""),
    };
    if mag.is_empty() {
        t.s(label)?;
        t.s(spc)?;
        return t.s("0\n");
    }
    if mag.len() <= 8 {
        let v = mag.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
        t.s(label)?;
        t.s(spc)?;
        return t.s(&format!("{v} (0x{v:x})\n"));
    }
    t.s(label)?;
    t.s("\n    ")?;
    for (i, &v) in mag.iter().enumerate() {
        if i > 0 {
            if i % 16 == 0 {
                t.s(":\n    ")?;
            } else {
                t.s(":")?;
            }
        }
        t.hex_byte(v)?;
    }
    t.s("\n")
}

/// Short name of a curve (`prime256v1`…).
fn curve_short_name(curve: EcCurve) -> &'static str {
    let o = key::curve_oid(curve);
    oid::REGISTRY
        .iter()
        .find(|e| e.oid == o)
        .map_or("", |e| e.short_name)
}

/// NIST name of a curve, if any (`EC_curve_nid2nist`).
const fn nist_name(curve: EcCurve) -> Option<&'static str> {
    match curve {
        EcCurve::P256 => Some("P-256"),
        EcCurve::P384 => Some("P-384"),
    }
}

/// Named-curve parameters (`ec_param_to_text`).
fn ec_params(t: &mut Text<'_>, curve: EcCurve) -> Result<(), Error> {
    t.s(&format!("ASN1 OID: {}\n", curve_short_name(curve)))?;
    if let Some(n) = nist_name(curve) {
        t.s(&format!("NIST CURVE: {n}\n"))?;
    }
    Ok(())
}

/// OpenSSL name of a PSS digest (`ossl_rsa_oaeppss_nid2name`).
const fn pss_md_name(md: DigestAlgorithm) -> &'static str {
    match md {
        DigestAlgorithm::Sha256 => "SHA2-256",
        DigestAlgorithm::Sha384 => "SHA2-384",
        DigestAlgorithm::Sha512 => "SHA2-512",
        _ => "",
    }
}

/// PSS restrictions of a `RSASSA-PSS` key.
fn pss_restrictions(t: &mut Text<'_>, params: Option<&[u8]>) -> Result<(), Error> {
    let Some(der) = params else {
        return t.s("No PSS parameter restrictions\n");
    };
    let p = PssParams::from_der(der)?;
    let dflt = |b: bool| if b { " (default)" } else { "" };
    t.s("PSS parameter restrictions:\n")?;
    // Digest and MGF1 always explicit: their default value
    // (SHA-1) is refused when reading (§1.11).
    t.s(&format!("  Hash Algorithm: {}\n", pss_md_name(p.digest)))?;
    t.s(&format!(
        "  Mask Algorithm: MGF1 with {}\n",
        pss_md_name(p.mgf1)
    ))?;
    t.s(&format!(
        "  Minimum Salt Length: {}{}\n",
        p.salt_len,
        dflt(p.salt_len == 20)
    ))?;
    t.s("  Trailer Field: 0x1 (default)\n")
}

/// OpenSSL name of an SLH-DSA parameter set.
const fn slh_name(p: SlhDsaParams) -> &'static str {
    match p {
        SlhDsaParams::Sha2_128s => "SLH-DSA-SHA2-128s",
        SlhDsaParams::Sha2_128f => "SLH-DSA-SHA2-128f",
        SlhDsaParams::Sha2_192s => "SLH-DSA-SHA2-192s",
        SlhDsaParams::Sha2_192f => "SLH-DSA-SHA2-192f",
        SlhDsaParams::Sha2_256s => "SLH-DSA-SHA2-256s",
        SlhDsaParams::Sha2_256f => "SLH-DSA-SHA2-256f",
        SlhDsaParams::Shake128s => "SLH-DSA-SHAKE-128s",
        SlhDsaParams::Shake128f => "SLH-DSA-SHAKE-128f",
        SlhDsaParams::Shake192s => "SLH-DSA-SHAKE-192s",
        SlhDsaParams::Shake192f => "SLH-DSA-SHAKE-192f",
        SlhDsaParams::Shake256s => "SLH-DSA-SHAKE-256s",
        _ => "SLH-DSA-SHAKE-256f",
    }
}

/// Public part (and parameters) of a key, after the optional header.
fn public_body(t: &mut Text<'_>, key: &PublicKey, header: bool) -> Result<(), Error> {
    match key {
        PublicKey::Rsa(k) | PublicKey::RsaPss { key: k, .. } => {
            let n = k.n();
            if header {
                t.s(&format!("Public-Key: ({} bit)\n", k.bits()))?;
            }
            labeled_bignum(t, Some("Modulus:"), &n)?;
            labeled_bignum(t, Some("Exponent:"), &k.e())?;
            if let PublicKey::RsaPss { params, .. } = key {
                pss_restrictions(t, params.as_deref())?;
            }
            Ok(())
        }
        PublicKey::Ec(k) => {
            let c = k.curve();
            if header {
                t.s(&format!(
                    "Public-Key: ({} bit field, {} bit security level)\n",
                    c.bits(),
                    c.security_bits()
                ))?;
            }
            labeled_buf(t, "pub:", &k.to_sec1(false))?;
            ec_params(t, c)
        }
        PublicKey::X25519(x) => {
            ecx_header(t, header, "X25519")?;
            labeled_buf(t, "pub:", x)
        }
        PublicKey::X448(x) => {
            ecx_header(t, header, "X448")?;
            labeled_buf(t, "pub:", x)
        }
        PublicKey::Ed25519(k) => {
            ecx_header(t, header, "ED25519")?;
            labeled_buf(t, "pub:", &k.to_bytes())
        }
        PublicKey::Ed448(k) => {
            ecx_header(t, header, "ED448")?;
            labeled_buf(t, "pub:", &k.to_bytes())
        }
        PublicKey::MlKem(k) => {
            if header {
                t.s(&format!("{} Public-Key:\n", key.algorithm()))?;
            }
            labeled_buf(t, "ek:", k.as_bytes())
        }
        PublicKey::MlDsa(k) => {
            if header {
                t.s(&format!("{} Public-Key:\n", key.algorithm()))?;
            }
            labeled_buf(t, "pub:", k.as_bytes())
        }
        PublicKey::SlhDsa(k) => {
            if header {
                t.s(&format!("{} Public-Key:\n", slh_name(k.params())))?;
            }
            labeled_buf(t, "pub:", k.as_bytes())
        }
        // Stateful hash-based keys (verification only, §1.35): parameter
        // sets named as in the IANA registries, then the raw key.
        PublicKey::Hss(k) => {
            if header {
                let top = k.top();
                t.s(&format!(
                    "LMS Public-Key: (HSS levels: {}, {}, {})\n",
                    k.levels(),
                    top.lms_params().name(),
                    top.lmots_params().name()
                ))?;
            }
            labeled_buf(t, "pub:", k.as_bytes())
        }
        PublicKey::Xmss(k) => {
            if header {
                t.s(&format!("XMSS Public-Key: ({})\n", k.params().name()))?;
            }
            labeled_buf(t, "pub:", k.as_bytes())
        }
        PublicKey::XmssMt(k) => {
            if header {
                t.s(&format!("XMSSMT Public-Key: ({})\n", k.params().name()))?;
            }
            labeled_buf(t, "pub:", k.as_bytes())
        }
        // No OpenSSL format (OpenSSL 4.0 lacks these algorithms): same
        // layout as ML-DSA, RFC 10073 name, raw `pkML ‖ pkTrad`.
        PublicKey::CompositeMlDsa(k) => {
            if header {
                t.s(&format!("{} Public-Key:\n", key.algorithm()))?;
            }
            labeled_buf(t, "pub:", k.as_bytes())
        } // Experimental (provisional OIDs, decisions.md §1.36): same layout.
        PublicKey::FnDsa(k) => {
            if header {
                t.s(&format!("{} Public-Key (experimental):\n", key.algorithm()))?;
            }
            labeled_buf(t, "pub:", k.as_bytes())
        }
    }
}

/// Header `X25519 Public-Key:`…
fn ecx_header(t: &mut Text<'_>, header: bool, name: &str) -> Result<(), Error> {
    if header {
        t.s(name)?;
        t.s(" Public-Key:\n")?;
    }
    Ok(())
}

/// `EVP_PKEY_print_public` (`openssl pkey -text_pub`).
///
/// # Errors
///
/// [`Error::Unsupported`] for an unsupported family.
pub fn public_key_text(key: &PublicKey, indent: usize) -> Result<String, Error> {
    render(indent, |t| public_body(t, key, true)).map(public_text)
}

/// `EVP_PKEY_print_private` (`openssl pkey -text`), in protected memory.
///
/// # Errors
///
/// [`Error::Unsupported`] for an unsupported family or an RSA key
/// without CRT components (which OpenSSL cannot print either).
pub fn private_key_text(key: &PrivateKey, indent: usize) -> Result<SecretBytes, Error> {
    let pk = key.public_key();
    render(indent, |t| match key {
        PrivateKey::Rsa(k) | PrivateKey::RsaPss { key: k, .. } => {
            let [p, q, dp, dq, qi] = k.crt_components().ok_or(Error::Unsupported)?;
            let pub_k = k.public_key();
            t.s(&format!("Private-Key: ({} bit, 2 primes)\n", pub_k.bits()))?;
            labeled_bignum(t, Some("modulus:"), &pub_k.n())?;
            labeled_bignum(t, Some("publicExponent:"), &pub_k.e())?;
            labeled_bignum(t, Some("privateExponent:"), k.d().expose_secret())?;
            labeled_bignum(t, Some("prime1:"), p.expose_secret())?;
            labeled_bignum(t, Some("prime2:"), q.expose_secret())?;
            labeled_bignum(t, Some("exponent1:"), dp.expose_secret())?;
            labeled_bignum(t, Some("exponent2:"), dq.expose_secret())?;
            labeled_bignum(t, Some("coefficient:"), qi.expose_secret())?;
            if let PrivateKey::RsaPss { params, .. } = key {
                pss_restrictions(t, params.as_deref())?;
            }
            Ok(())
        }
        PrivateKey::Ec(k) => {
            let c = k.public_key().curve();
            t.s(&format!(
                "Private-Key: ({} bit field, {} bit security level)\n",
                c.bits(),
                c.security_bits()
            ))?;
            labeled_buf(t, "priv:", k.d().expose_secret())?;
            labeled_buf(t, "pub:", &k.public_key().to_sec1(false))?;
            ec_params(t, c)
        }
        PrivateKey::X25519(k) => {
            t.s("X25519 Private-Key:\n")?;
            labeled_buf(t, "priv:", k.to_bytes().expose_secret())?;
            public_body(t, &pk, false)
        }
        PrivateKey::X448(k) => {
            t.s("X448 Private-Key:\n")?;
            labeled_buf(t, "priv:", k.to_bytes().expose_secret())?;
            public_body(t, &pk, false)
        }
        PrivateKey::Ed25519(k) => {
            t.s("ED25519 Private-Key:\n")?;
            labeled_buf(t, "priv:", k.seed().expose_secret())?;
            public_body(t, &pk, false)
        }
        PrivateKey::Ed448(k) => {
            t.s("ED448 Private-Key:\n")?;
            labeled_buf(t, "priv:", k.seed().expose_secret())?;
            public_body(t, &pk, false)
        }
        PrivateKey::MlKem(k) => {
            t.s(&format!("{} Private-Key:\n", key.algorithm()))?;
            if let Some(seed) = k.seed() {
                labeled_buf(t, "seed:", seed.expose_secret())?;
            }
            labeled_buf(t, "dk:", k.to_bytes().expose_secret())?;
            public_body(t, &pk, false)
        }
        PrivateKey::MlDsa(k) => {
            t.s(&format!("{} Private-Key:\n", key.algorithm()))?;
            if let Some(seed) = k.seed() {
                labeled_buf(t, "seed:", seed.expose_secret())?;
            }
            labeled_buf(t, "priv:", k.to_bytes().expose_secret())?;
            public_body(t, &pk, false)
        }
        PrivateKey::SlhDsa(k) => {
            t.s(&format!("{} Private-Key:\n", slh_name(k.params())))?;
            labeled_buf(t, "priv:", k.to_bytes().expose_secret())?;
            public_body(t, &pk, false)
        }
        PrivateKey::CompositeMlDsa(k) => {
            t.s(&format!("{} Private-Key:\n", key.algorithm()))?;
            labeled_buf(t, "priv:", k.to_bytes()?.expose_secret())?;
            public_body(t, &pk, false)
        }
        PrivateKey::FnDsa(k) => {
            t.s(&format!(
                "{} Private-Key (experimental):\n",
                key.algorithm()
            ))?;
            labeled_buf(t, "priv:", k.to_bytes().expose_secret())?;
            public_body(t, &pk, false)
        }
    })
}

/// `EVP_PKEY_print_params` (`openssl pkeyparam -text`, `ecparam -text`).
///
/// # Errors
///
/// Encoding error (none in practice).
pub fn params_text(p: &DomainParams, indent: usize) -> Result<String, Error> {
    render(indent, |t| match p {
        DomainParams::Ec(c) => {
            t.s(&format!(
                "EC-Parameters: ({} bit field, {} bit security level)\n",
                c.bits(),
                c.security_bits()
            ))?;
            ec_params(t, *c)
        }
    })
    .map(public_text)
}

// ------------------------------------------------------------- asn1parse

/// Result of [`asn1parse`]: text produced, and true if parsing went
/// all the way (otherwise the text ends with OpenSSL's error
/// message, like `ASN1_parse_dump` returning 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asn1Dump {
    /// Text (bytes: strings are copied as is).
    pub text: Vec<u8>,
    /// Complete parse.
    pub complete: bool,
}

/// Maximum depth of `asn1parse` (`ASN1_PARSE_MAXDEPTH`).
const ASN1_PARSE_MAXDEPTH: usize = 128;

/// BER header read the way `ASN1_get_object` does.
struct Header {
    /// Class (bits 7-6 of the tag byte).
    class: u8,
    /// Constructed form.
    constructed: bool,
    /// Indefinite length.
    indefinite: bool,
    /// Tag number.
    tag: u64,
    /// Header size.
    hl: usize,
    /// Announced length (0 if indefinite).
    len: usize,
    /// Length exceeding the available data.
    too_long: bool,
}

/// `ASN1_get_object`: `None` for an invalid header.
fn ber_header(d: &[u8]) -> Option<Header> {
    let (&b0, mut rest) = d.split_first()?;
    let class = b0 & 0xC0;
    let constructed = b0 & 0x20 != 0;
    let mut tag = u64::from(b0 & 0x1F);
    if tag == 0x1F {
        tag = 0;
        loop {
            let (&b, r) = rest.split_first()?;
            rest = r;
            tag = (tag << 7) | u64::from(b & 0x7F);
            if tag > u64::from(i32::MAX as u32 >> 7) {
                return None;
            }
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let (&l0, r) = rest.split_first()?;
    rest = r;
    let (len, indefinite) = if l0 & 0x80 == 0 {
        (usize::from(l0), false)
    } else if l0 == 0x80 {
        if !constructed {
            return None;
        }
        (0, true)
    } else {
        let n = usize::from(l0 & 0x7F);
        let (bytes, r) = rest.split_at_checked(n)?;
        rest = r;
        let sig: Vec<u8> = bytes.iter().copied().skip_while(|&b| b == 0).collect();
        if sig.len() > 8 {
            return None;
        }
        let v = sig.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
        if v > i64::MAX as u64 {
            return None;
        }
        (usize::try_from(v).ok()?, false)
    };
    let hl = d.len() - rest.len();
    Some(Header {
        class,
        constructed,
        indefinite,
        tag,
        hl,
        len,
        too_long: len > rest.len(),
    })
}

/// Name of a universal tag (`ASN1_tag2str`).
fn tag2str(tag: u64) -> String {
    const NAMES: [&str; 31] = [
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
    usize::try_from(tag)
        .ok()
        .and_then(|t| NAMES.get(t))
        .map_or_else(|| format!("<ASN1 {tag}>"), |s| (*s).to_owned())
}

/// `BIO_dump_indent` (indent 6, 16 bytes per line).
fn bio_dump(out: &mut Vec<u8>, data: &[u8]) {
    for (row, chunk) in data.chunks(16).enumerate() {
        out.extend_from_slice(format!("      {:04x} - ", row * 16).as_bytes());
        for j in 0..16 {
            match chunk.get(j) {
                Some(b) => {
                    out.extend_from_slice(
                        format!("{b:02x}{}", if j == 7 { '-' } else { ' ' }).as_bytes(),
                    );
                }
                None => out.extend_from_slice(b"   "),
            }
        }
        out.extend_from_slice(b"  ");
        out.extend(
            chunk
                .iter()
                .map(|&c| if (b' '..=b'~').contains(&c) { c } else { b'.' }),
        );
        out.push(b'\n');
    }
}

/// Internal result of one `asn1_parse2` level (0: error, 1: end, 2:
/// EOC encountered).
#[allow(clippy::too_many_arguments)] // same signature as OpenSSL, recursive
fn asn1_parse2(
    out: &mut Vec<u8>,
    data: &[u8],
    pos: &mut usize,
    length: usize,
    offset: usize,
    depth: usize,
    indent: bool,
    dump: Option<usize>,
) -> u8 {
    if depth > ASN1_PARSE_MAXDEPTH {
        out.extend_from_slice(b"BAD RECURSION DEPTH\n");
        return 0;
    }
    let start = *pos;
    // End of this level (`tot = p + length` in OpenSSL): an indefinite
    // element nested in a definite one cannot run past it.
    let tot = start.saturating_add(length).min(data.len());
    let mut length = length;
    while length > 0 {
        let op = *pos;
        let Some(h) = data
            .get(op..op + length.min(tot.saturating_sub(op)))
            .and_then(ber_header)
            .filter(|h| !h.too_long)
        else {
            out.extend_from_slice(b"Error in encoding\n");
            return 0;
        };
        *pos = op + h.hl;
        length -= h.hl;
        // Prefix of `asn1_print_info`.
        let cons = if h.constructed { "cons: " } else { "prim: " };
        let at = offset + (op - start);
        let prefix = if h.indefinite {
            format!("{at:5}:d={depth:<2} hl={} l=inf  {cons}", h.hl)
        } else {
            format!("{at:5}:d={depth:<2} hl={} l={:4} {cons}", h.hl, h.len)
        };
        out.extend_from_slice(prefix.as_bytes());
        if indent {
            out.extend(core::iter::repeat_n(b' ', depth));
        }
        let name = match h.class {
            0xC0 => format!("priv [ {} ] ", h.tag),
            0x80 => format!("cont [ {} ]", h.tag),
            0x40 => format!("appl [ {} ]", h.tag),
            _ if h.tag > 30 => format!("<ASN1 {}>", h.tag),
            _ => tag2str(h.tag),
        };
        out.extend_from_slice(format!("{name:<18}").as_bytes());
        if h.constructed {
            out.push(b'\n');
            if h.len > length {
                out.extend_from_slice(format!("length is greater than {length}\n").as_bytes());
                return 0;
            }
            let sp = *pos;
            if h.indefinite {
                loop {
                    let r = asn1_parse2(
                        out,
                        data,
                        pos,
                        tot.saturating_sub(*pos),
                        offset + (*pos - start),
                        depth + 1,
                        indent,
                        dump,
                    );
                    if r == 0 {
                        return 0;
                    }
                    if r == 2 || *pos >= tot {
                        break;
                    }
                }
                let used = *pos - sp;
                length = length.saturating_sub(used);
            } else {
                let ep = sp + h.len;
                let mut tmp = h.len;
                while *pos < ep {
                    let s2 = *pos;
                    let r = asn1_parse2(
                        out,
                        data,
                        pos,
                        tmp,
                        offset + (*pos - start),
                        depth + 1,
                        indent,
                        dump,
                    );
                    if r == 0 {
                        return 0;
                    }
                    tmp = tmp.saturating_sub(*pos - s2);
                }
                length -= h.len;
            }
            continue;
        }
        let content = data.get(*pos..*pos + h.len).unwrap_or(&[]);
        if h.class != 0 {
            out.push(b'\n');
        } else {
            let mut nl = false;
            let mut dump_cont = false;
            match h.tag {
                19 | 20 | 22 | 26 | 18 | 12 | 23 | 24 => {
                    out.push(b':');
                    out.extend_from_slice(content);
                }
                6 => match crate::oid::ObjectIdentifier::from_content(content) {
                    Ok(o) => {
                        out.push(b':');
                        out.extend_from_slice(crate::oid::display_name(o).as_bytes());
                    }
                    Err(_) => {
                        out.extend_from_slice(b":BAD OBJECT");
                        dump_cont = true;
                    }
                },
                1 => {
                    if h.len != 1 {
                        out.extend_from_slice(b":BAD BOOLEAN");
                        dump_cont = true;
                    }
                    if let Some(b) = content.first() {
                        out.extend_from_slice(format!(":{b}").as_bytes());
                    }
                }
                30 => {}
                4 => {
                    if !content.is_empty() {
                        let printable = content.iter().all(|&c| {
                            (b' '..=b'~').contains(&c) || matches!(c, b'\n' | b'\r' | b'\t')
                        });
                        if printable {
                            out.push(b':');
                            out.extend_from_slice(content);
                        } else if let Some(limit) = dump {
                            out.push(b'\n');
                            bio_dump(
                                out,
                                content.get(..limit.min(content.len())).unwrap_or(content),
                            );
                            nl = true;
                        } else {
                            out.extend_from_slice(b"[HEX DUMP]:");
                            for b in content {
                                out.extend_from_slice(format!("{b:02X}").as_bytes());
                            }
                        }
                    }
                }
                2 | 10 => {
                    let bad = if h.tag == 2 {
                        ":BAD INTEGER"
                    } else {
                        ":BAD ENUMERATED"
                    };
                    match asn1_integer_text(content) {
                        Some(t) => {
                            out.push(b':');
                            out.extend_from_slice(t.as_bytes());
                        }
                        None => {
                            out.extend_from_slice(bad.as_bytes());
                            dump_cont = true;
                        }
                    }
                }
                _ => {
                    if let (Some(limit), false) = (dump, content.is_empty()) {
                        out.push(b'\n');
                        bio_dump(
                            out,
                            content.get(..limit.min(content.len())).unwrap_or(content),
                        );
                        nl = true;
                    }
                }
            }
            if dump_cont {
                out.extend_from_slice(b":[");
                for b in content {
                    out.extend_from_slice(format!("{b:02X}").as_bytes());
                }
                out.push(b']');
            }
            if !nl {
                out.push(b'\n');
            }
            if h.tag == 0 {
                *pos += h.len;
                return 2;
            }
        }
        *pos += h.len;
        length -= h.len;
    }
    1
}

/// Text of an INTEGER the way `d2i_ASN1_INTEGER` + `asn1parse`
/// printing do: magnitude in uppercase hexadecimal, `-` if negative,
/// `00` for zero; `None` for an encoding refused by OpenSSL (empty, or
/// non-minimal).
fn asn1_integer_text(c: &[u8]) -> Option<String> {
    match c {
        [] => return None,
        [0x00, b, ..] if b & 0x80 == 0 => return None,
        [0xFF, b, ..] if b & 0x80 != 0 => return None,
        _ => {}
    }
    let neg = c.first().is_some_and(|b| b & 0x80 != 0);
    let mag: Vec<u8> = if neg {
        // Two's complement → magnitude.
        let mut v: Vec<u8> = c.iter().map(|b| !b).collect();
        for b in v.iter_mut().rev() {
            let (r, carry) = b.overflowing_add(1);
            *b = r;
            if !carry {
                break;
            }
        }
        let skip = v.iter().take_while(|&&b| b == 0).count();
        v.split_off(skip.min(v.len().saturating_sub(1)))
    } else {
        let skip = c.iter().take_while(|&&b| b == 0).count();
        c.get(skip..).unwrap_or(&[]).to_vec()
    };
    let mut s = String::new();
    if neg {
        s.push('-');
    }
    for b in &mag {
        s.push_str(&format!("{b:02X}"));
    }
    if mag.is_empty() {
        s.push_str("00");
    }
    Some(s)
}

/// `ASN1_parse_dump` (`openssl asn1parse`; `-i`: `indent`, `-dump` /
/// `-dlimit`: `dump`). The input is parsed as BER (indefinite lengths
/// included); public data only (a private key would
/// appear in it in plaintext).
#[must_use]
pub fn asn1parse(data: &[u8], indent: bool, dump: Option<usize>) -> Asn1Dump {
    let mut text = Vec::new();
    let mut pos = 0usize;
    let r = asn1_parse2(&mut text, data, &mut pos, data.len(), 0, 0, indent, dump);
    Asn1Dump {
        text,
        complete: r != 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_core::curve25519::Ed25519PrivateKey;

    #[test]
    fn helpers() {
        let s = render(0, |t| {
            labeled_bignum(t, Some("e:"), &[1, 0, 1])?;
            labeled_bignum(t, Some("z:"), &[0, 0])?;
            labeled_bignum(t, Some("big:"), &[0xAB; 17])?;
            labeled_buf(t, "buf:", &[0x0F; 17])
        })
        .unwrap();
        let s = core::str::from_utf8(s.expose_secret()).unwrap().to_owned();
        assert_eq!(
            s,
            "e: 65537 (0x10001)\nz: 0\nbig:\n    ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:\n    ab\n\
             buf:\n    0f:0f:0f:0f:0f:0f:0f:0f:0f:0f:0f:0f:0f:0f:0f:0f:\n    0f\n"
        );
        let k = PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::from_seed(&[1; 32])));
        let t = public_key_text(&k.public_key(), 4).unwrap();
        assert!(t.starts_with("    ED25519 Public-Key:\n    pub:\n        "));
    }
}
