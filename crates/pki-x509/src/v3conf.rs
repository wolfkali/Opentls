//! X.509 v3 extensions described by a text value (`X509V3_EXT_nconf`
//! without configuration, `-addext` form): `name = [critical,]value` to the
//! DER extension.
//!
//! Configuration files and sections (`-extfile`, `@section`,
//! `dirName:section`, `relativename`, `userNotice = @section`) and the raw
//! forms `ASN1:` / `otherName:OID;ASN1` are retired with the `conf` and
//! `asn1gen` modules (`docs/specs/decisions.md` §1.12): these values are
//! rejected ([`Error::InvalidExtension`]).
//!
//! ## Contract (OpenSSL 4.0, `crypto/x509/v3_*.c`, documented port)
//!
//! The produced bytes go into signed certificates: they match OpenSSL
//! exactly.
//!
//! - A leading `critical,` makes the extension critical; `DER:hex` produces
//!   a generic extension (OID by OpenSSL name or dotted form).
//! - The name is an OpenSSL **short name** (`OBJ_sn2nid`); `a:b, c, …`
//!   lists follow `X509V3_parse_list`.
//! - Supported: `basicConstraints`, `keyUsage`, `extendedKeyUsage`,
//!   `subjectKeyIdentifier` (`hash`, `hash:sha1`, `none`, hex),
//!   `authorityKeyIdentifier` (`keyid`, `issuer`, `:always`, `:nonss`,
//!   `none`), `subjectAltName` (`email:copy`), `issuerAltName`
//!   (`issuer:copy`), `crlDistributionPoints`, `freshestCRL`,
//!   `issuingDistributionPoint`, `authorityInfoAccess`,
//!   `subjectInfoAccess`, `certificatePolicies` (OID and `ia5org`),
//!   `policyConstraints`, `policyMappings`,
//!   `inhibitAnyPolicy`, `nameConstraints`, `nsCertType`, `nsComment` and
//!   the other Netscape strings, `noCheck`.
//! - General names: `email`, `URI`, `DNS`, `RID`, `IP` (IPv4, IPv6,
//!   `address/mask` in constraints) (`.n` suffixes allowed: `DNS.1`).
//!   `IA5String`s are copied as is, like OpenSSL; a result `pki-x509`
//!   cannot read (NUL or non-ASCII byte) is rejected when building the
//!   certificate.
//! - `email:move` is rejected if the subject carries an address
//!   (OpenSSL 4.0).
//! - **Deliberate deviation (§1.11, case 2)**: `subjectKeyIdentifier = hash`
//!   and the identifier computed by `authorityKeyIdentifier` use the RFC 7093
//!   method (SHA-256 truncated to 160 bits), not OpenSSL's SHA-1;
//!   `hash:sha1` (OpenTLS extension) gives back OpenSSL's bytes when
//!   compatibility requires it.
//!
//! Validation: module tests; `tests/issue_oracles.rs` (certificates
//! byte-identical to `openssl req -x509 -addext`).

use formats_store::der::{Reader, Tag};
use formats_store::oid;

use crate::Error;
use crate::extension::oids;
use crate::ocsp::OwnedExtension;

/// Issuer view for `authorityKeyIdentifier` and `issuer:copy`.
#[derive(Clone, Debug, Default)]
pub struct IssuerView {
    /// Name of the **issuer** of the issuer certificate (DER), copied into
    /// `authorityCertIssuer`.
    pub issuer_name: Vec<u8>,
    /// Serial number of the issuer certificate (INTEGER content).
    pub serial: Vec<u8>,
    /// `subjectKeyIdentifier` of the issuer certificate (extension value), if
    /// it has one.
    pub skid_ext: Option<Vec<u8>>,
    /// `subjectAltName` of the issuer certificate (extension value).
    pub san_ext: Option<Vec<u8>>,
}

/// Extension context (`X509V3_CTX`).
#[derive(Clone, Debug, Default)]
pub struct V3Context {
    /// Issuer certificate (absent: no AKID nor `issuer:copy`).
    pub issuer: Option<IssuerView>,
    /// Subject name (DER), for `email:copy`.
    pub subject_name: Option<Vec<u8>>,
    /// Subject SPKI (DER), for `subjectKeyIdentifier = hash`.
    pub subject_spki: Option<Vec<u8>>,
    /// The issuer certificate is the certificate being built
    /// (`subject_cert == issuer_cert`).
    pub same_issuer: bool,
    /// Issuer private key supplied (`X509V3_set_issuer_pkey`): SPKI DER of its
    /// public part.
    pub issuer_pkey_spki: Option<Vec<u8>>,
    /// Test mode (`X509V3_set_ctx_test`): context-dependent values left empty.
    pub test: bool,
}

/// Simple DER element.
fn tlv(tag: u8, content: &[u8]) -> Result<Vec<u8>, Error> {
    crate::encode_tlv(Tag(tag), content)
}

/// `name[:value]` pair from `X509V3_parse_list`.
pub type ConfValue = (String, Option<String>);

/// `strip_spaces`: without surrounding whitespace, `None` if empty.
fn strip(s: &str) -> Option<&str> {
    let t = s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C'));
    (!t.is_empty()).then_some(t)
}

/// `X509V3_parse_list`: `name:value, name, …` (stops at the first
/// newline).
///
/// # Errors
///
/// [`Error::InvalidExtension`] for an empty name or value.
pub fn parse_list(line: &str) -> Result<Vec<ConfValue>, Error> {
    let bad = Error::InvalidExtension;
    let line = line.split(['\r', '\n']).next().unwrap_or("");
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    let mut start = 0;
    let mut in_value = false;
    for (i, c) in line.char_indices() {
        if !in_value {
            if c == ':' {
                name = Some(
                    strip(line.get(start..i).unwrap_or(""))
                        .ok_or(bad)?
                        .to_owned(),
                );
                in_value = true;
                start = i + 1;
            } else if c == ',' {
                let n = strip(line.get(start..i).unwrap_or("")).ok_or(bad)?;
                out.push((n.to_owned(), None));
                start = i + 1;
            }
        } else if c == ',' {
            let v = strip(line.get(start..i).unwrap_or("")).ok_or(bad)?;
            out.push((name.take().unwrap_or_default(), Some(v.to_owned())));
            in_value = false;
            start = i + 1;
        }
    }
    let rest = line.get(start..).unwrap_or("");
    if in_value {
        let v = strip(rest).ok_or(bad)?;
        out.push((name.take().unwrap_or_default(), Some(v.to_owned())));
    } else {
        let n = strip(rest).ok_or(bad)?;
        out.push((n.to_owned(), None));
    }
    Ok(out)
}

/// `ossl_v3_name_cmp(name, cmp) == 0`: equal, or followed by `.suffix`.
fn name_is(name: &str, cmp: &str) -> bool {
    name.strip_prefix(cmp)
        .is_some_and(|r| r.is_empty() || r.starts_with('.'))
}

/// OID by OpenSSL name or dotted form (`OBJ_txt2obj(…, 0)`).
fn obj(name: &str) -> Result<Vec<u8>, Error> {
    oid::from_openssl_name(name).map_err(|_| Error::InvalidExtension)
}

/// Full DER OID.
fn oid_der(name: &str) -> Result<Vec<u8>, Error> {
    tlv(0x06, &obj(name)?)
}

/// `s2i_ASN1_INTEGER` integer (decimal or `0x…`, `-` sign) as DER content.
///
/// # Errors
///
/// [`Error::InvalidExtension`] for a malformed number.
pub fn integer_content(value: &str) -> Result<Vec<u8>, Error> {
    let bad = Error::InvalidExtension;
    let (neg, v) = match value.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, value),
    };
    let (radix, digits) = match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(h) => (16u32, h),
        None => (10u32, v),
    };
    if digits.is_empty() {
        return Err(bad);
    }
    // Base-256 magnitude, big-endian.
    let mut mag: Vec<u8> = Vec::new();
    for ch in digits.chars() {
        let d = ch.to_digit(radix).ok_or(bad)?;
        let mut carry = d;
        for b in mag.iter_mut().rev() {
            let x = u32::from(*b) * radix + carry;
            *b = (x & 0xFF) as u8;
            carry = x >> 8;
        }
        while carry > 0 {
            mag.insert(0, (carry & 0xFF) as u8);
            carry >>= 8;
        }
    }
    let first = mag.iter().position(|&b| b != 0);
    let Some(first) = first else {
        return Ok(vec![0]);
    };
    let mag = mag.get(first..).unwrap_or(&[]).to_vec();
    if !neg {
        let mut out = Vec::with_capacity(mag.len() + 1);
        if mag.first().is_some_and(|b| b & 0x80 != 0) {
            out.push(0);
        }
        out.extend_from_slice(&mag);
        return Ok(out);
    }
    // Two's complement, minimal form.
    let mut out: Vec<u8> = mag.iter().map(|b| !b).collect();
    for b in out.iter_mut().rev() {
        let (x, c) = b.overflowing_add(1);
        *b = x;
        if !c {
            break;
        }
    }
    if out.first().is_some_and(|b| b & 0x80 == 0) {
        out.insert(0, 0xFF);
    }
    while out.len() > 1 && out.first() == Some(&0xFF) && out.get(1).is_some_and(|b| b & 0x80 != 0) {
        out.remove(0);
    }
    Ok(out)
}

/// `X509V3_get_value_bool`.
fn get_bool(v: Option<&str>) -> Result<bool, Error> {
    match v {
        Some("TRUE" | "true" | "Y" | "y" | "YES" | "yes") => Ok(true),
        Some("FALSE" | "false" | "N" | "n" | "NO" | "no") => Ok(false),
        _ => Err(Error::InvalidExtension),
    }
}

/// Named-bit BIT STRING (trailing zero bytes removed, unused bits counted
/// on the last byte).
fn named_bits(bits: &[u32]) -> Result<Vec<u8>, Error> {
    let mut bytes: Vec<u8> = Vec::new();
    for &b in bits {
        let i = usize::try_from(b / 8).map_err(|_| Error::InvalidExtension)?;
        if bytes.len() <= i {
            bytes.resize(i + 1, 0);
        }
        if let Some(x) = bytes.get_mut(i) {
            *x |= 0x80 >> (b % 8);
        }
    }
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    let unused = bytes.last().map_or(0, |b| b.trailing_zeros() as u8);
    let mut content = vec![unused];
    content.extend_from_slice(&bytes);
    tlv(0x03, &content)
}

/// IPv4 component (`get_ipv4_component`).
fn ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for o in &mut out {
        let p = parts.next()?;
        if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        // No leading zero ("01" rejected), value ≤ 255.
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        *o = p.parse::<u16>().ok().filter(|v| *v <= 255)? as u8;
    }
    parts.next().is_none().then_some(out)
}

/// `ipv6_from_asc`.
fn ipv6(s: &str) -> Option<[u8; 16]> {
    let mut tmp: Vec<u8> = Vec::new();
    let mut zero_pos: Option<usize> = None;
    let mut zero_cnt = 0;
    let n_elems = s.split(':').count();
    for (idx, elem) in s.split(':').enumerate() {
        if tmp.len() == 16 {
            return None;
        }
        if elem.is_empty() {
            match zero_pos {
                None => zero_pos = Some(tmp.len()),
                Some(z) if z != tmp.len() => return None,
                Some(_) => {}
            }
            zero_cnt += 1;
        } else if elem.len() > 4 {
            // IPv4 component: only in last position.
            if tmp.len() > 12 || idx + 1 != n_elems {
                return None;
            }
            tmp.extend_from_slice(&ipv4(elem)?);
        } else {
            let v = u16::from_str_radix(elem, 16).ok()?;
            if !elem.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            tmp.extend_from_slice(&v.to_be_bytes());
        }
    }
    let total = tmp.len();
    match zero_pos {
        None => {
            if total != 16 {
                return None;
            }
        }
        Some(z) => {
            if total == 16 || zero_cnt > 3 {
                return None;
            }
            if zero_cnt == 3 && total > 0 {
                return None;
            }
            if zero_cnt == 2 && z != 0 && z != total {
                return None;
            }
            if zero_cnt == 1 && (z == 0 || z == total) {
                return None;
            }
        }
    }
    let mut out = [0u8; 16];
    match zero_pos {
        Some(z) => {
            out.get_mut(..z)?.copy_from_slice(tmp.get(..z)?);
            let rest = tmp.get(z..)?;
            out.get_mut(16 - rest.len()..)?.copy_from_slice(rest);
        }
        None => out.copy_from_slice(&tmp),
    }
    Some(out)
}

/// `ossl_a2i_ipadd`.
fn ipadd(s: &str) -> Option<Vec<u8>> {
    if s.contains(':') {
        ipv6(s).map(|a| a.to_vec())
    } else {
        ipv4(s).map(|a| a.to_vec())
    }
}

/// `a2i_IPADDRESS_NC`: `address/mask` of the same family.
fn ipadd_nc(s: &str) -> Option<Vec<u8>> {
    let (a, m) = s.split_once('/')?;
    let mut x = ipadd(a)?;
    let y = ipadd(m)?;
    if x.len() != y.len() {
        return None;
    }
    x.extend_from_slice(&y);
    Some(x)
}

/// `a2i_GENERAL_NAME`: DER general name.
fn general_name(kind: &str, value: &str, is_nc: bool) -> Result<Vec<u8>, Error> {
    let bad = Error::InvalidExtension;
    if name_is(kind, "email") {
        tlv(0x81, value.as_bytes())
    } else if name_is(kind, "URI") {
        tlv(0x86, value.as_bytes())
    } else if name_is(kind, "DNS") {
        tlv(0x82, value.as_bytes())
    } else if name_is(kind, "RID") {
        tlv(0x88, &obj(value)?)
    } else if name_is(kind, "IP") {
        let ip = if is_nc { ipadd_nc(value) } else { ipadd(value) }.ok_or(bad)?;
        tlv(0x87, &ip)
    } else {
        // `dirName:section` and `otherName:OID;ASN1`: sections and
        // `asn1gen` retired (§1.12).
        Err(bad)
    }
}

/// `v2i_GENERAL_NAMES` (SEQUENCE content).
fn general_names_content(vals: &[ConfValue]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for (k, v) in vals {
        let v = v.as_deref().ok_or(Error::InvalidExtension)?;
        out.extend_from_slice(&general_name(k, v, false)?);
    }
    Ok(out)
}

/// `gnames_from_sectname` without section: list only.
fn gnames_from(value: &str) -> Result<Vec<u8>, Error> {
    general_names_content(&parse_list(value)?)
}

/// `ReasonFlags` reason bits (`set_reasons`).
fn reasons(value: &str) -> Result<Vec<u8>, Error> {
    const R: [&str; 9] = [
        "unused",
        "keyCompromise",
        "CACompromise",
        "affiliationChanged",
        "superseded",
        "cessationOfOperation",
        "certificateHold",
        "privilegeWithdrawn",
        "AACompromise",
    ];
    let mut bits = Vec::new();
    for (n, _) in parse_list(value)? {
        let i = R
            .iter()
            .position(|r| *r == n)
            .ok_or(Error::InvalidExtension)?;
        bits.push(u32::try_from(i).map_err(|_| Error::InvalidExtension)?);
    }
    named_bits(&bits)
}

/// `set_dist_point_name`: `Some(DistributionPointName [0] EXPLICIT)` for
/// `fullname` / `relativename`, `None` for any other key.
fn dist_point_name(name: &str, value: &str) -> Result<Option<Vec<u8>>, Error> {
    if name.starts_with("fullname") {
        let gens = gnames_from(value)?;
        Ok(Some(tlv(0xA0, &tlv(0xA0, &gens)?)?))
    } else {
        Ok(None)
    }
}

/// `v2i_crld`: `cRLDistributionPoints` / `freshestCRL`.
fn crld(vals: &[ConfValue]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for (k, v) in vals {
        match v {
            // Distribution point described by a section: retired.
            None => return Err(Error::InvalidExtension),
            Some(v) => {
                let gn = general_name(k, v, false)?;
                let dpn = tlv(0xA0, &tlv(0xA0, &gn)?)?;
                out.extend_from_slice(&tlv(0x30, &dpn)?);
            }
        }
    }
    tlv(0x30, &out)
}

/// `v2i_idp`.
fn idp(vals: &[ConfValue]) -> Result<Vec<u8>, Error> {
    let bad = Error::InvalidExtension;
    let mut dp = None;
    let (mut user, mut ca, mut attr, mut indirect) = (false, false, false, false);
    let mut rs = None;
    for (k, v) in vals {
        let vs = v.as_deref();
        if let Some(val) = vs
            && let Some(d) = dist_point_name(k, val)?
        {
            if dp.is_some() {
                return Err(bad);
            }
            dp = Some(d);
            continue;
        }
        match k.as_str() {
            "onlyuser" => user = get_bool(vs)?,
            "onlyCA" => ca = get_bool(vs)?,
            "onlyAA" => attr = get_bool(vs)?,
            "indirectCRL" => indirect = get_bool(vs)?,
            "onlysomereasons" => {
                if rs.is_some() {
                    return Err(bad);
                }
                let bits = reasons(vs.ok_or(bad)?)?;
                rs = Some([&[0x83u8][..], bits.get(1..).unwrap_or(&[])].concat());
            }
            _ => return Err(bad),
        }
    }
    let flag = |t: u8, on: bool| -> Option<Vec<u8>> { on.then(|| vec![t, 1, 0xFF]) };
    let body: Vec<u8> = [
        dp,
        flag(0x81, user),
        flag(0x82, ca),
        rs,
        flag(0x84, indirect),
        flag(0x85, attr),
    ]
    .into_iter()
    .flatten()
    .flatten()
    .collect();
    tlv(0x30, &body)
}

/// `r2i_certpol`.
fn cert_policies(value: &str) -> Result<Vec<u8>, Error> {
    let bad = Error::InvalidExtension;
    let mut out = Vec::new();
    for (k, v) in parse_list(value)? {
        if v.is_some() {
            return Err(bad);
        }
        if k == "ia5org" {
            // No effect: it only applied to section-described `userNotice`s, which
            // are retired.
        } else if k.starts_with('@') {
            // Policy described by a section: retired (§1.12).
            return Err(bad);
        } else {
            out.extend_from_slice(&tlv(0x30, &oid_der(&k)?)?);
        }
    }
    tlv(0x30, &out)
}

/// `v2i_AUTHORITY_KEYID`.
fn akid(vals: &[ConfValue], ctx: &V3Context) -> Result<Vec<u8>, Error> {
    /// `enum qualifier`.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Q {
        Never,
        Nonss,
        Maybe,
        Gotto,
    }
    let bad = Error::InvalidExtension;
    if vals.len() == 1 && vals.first().is_some_and(|(n, _)| n == "none") {
        return tlv(0x30, &[]);
    }
    let (mut keyid, mut issuer) = (Q::Never, Q::Never);
    for (n, v) in vals {
        let q = match v.as_deref() {
            None | Some("") => Q::Maybe,
            Some("always") => Q::Gotto,
            Some("nonss") => Q::Nonss,
            Some(_) => return Err(bad),
        };
        if n == "keyid" && keyid == Q::Never {
            keyid = q;
        } else if n == "issuer" && issuer == Q::Never {
            issuer = q;
        } else {
            return Err(bad);
        }
    }
    if ctx.test {
        return tlv(0x30, &[]);
    }
    let iv = ctx.issuer.as_ref().ok_or(bad)?;
    let same = ctx.same_issuer;
    let ss = match &ctx.issuer_pkey_spki {
        Some(k) => ctx.subject_spki.as_ref() == Some(k),
        None => same,
    };
    let mut ikeyid: Option<Vec<u8>> = None;
    if keyid > Q::Nonss || (keyid == Q::Nonss && !ss) {
        if let Some(ext) = &iv.skid_ext
            && (!same || ss)
        {
            let k = crate::extension::subject_key_id(ext)?;
            if !k.is_empty() {
                ikeyid = Some(k.to_vec());
            }
        }
        if ikeyid.is_none()
            && same
            && !ss
            && let Some(k) = &ctx.issuer_pkey_spki
        {
            ikeyid = Some(pubkey_hash(k)?);
        }
        if keyid == Q::Gotto && ikeyid.is_none() {
            return Err(bad);
        }
    }
    let mut name_serial = None;
    if (!same || ss)
        && (issuer == Q::Gotto
            || (ikeyid.is_none() && (issuer == Q::Maybe || (issuer == Q::Nonss && !ss))))
    {
        name_serial = Some((iv.issuer_name.clone(), iv.serial.clone()));
    }
    if issuer == Q::Gotto && name_serial.is_none() {
        return Err(bad);
    }
    let mut body = Vec::new();
    if let Some(k) = ikeyid {
        body.extend_from_slice(&tlv(0x80, &k)?);
    }
    if let Some((n, s)) = name_serial {
        body.extend_from_slice(&tlv(0xA1, &tlv(0xA4, &n)?)?);
        body.extend_from_slice(&tlv(0x82, &s)?);
    }
    tlv(0x30, &body)
}

/// OpenTLS default key identifier: RFC 7093 §2 method 1, the leading 160
/// bits of the SHA-256 of the public key (BIT STRING content of the SPKI).
/// Replaces the RFC 5280 §4.2.1.2 SHA-1 method (`ossl_x509_pubkey_hash`),
/// used only on explicit request (`hash:sha1`, `docs/specs/decisions.md`
/// §1.11 case 2).
fn pubkey_hash(spki: &[u8]) -> Result<Vec<u8>, Error> {
    let s = formats_store::spki::SubjectPublicKeyInfo::parse(spki)?;
    let mut d = formats_store::signature::digest(
        crypto_core::digest::DigestAlgorithm::Sha256,
        &[s.public_key.raw_bytes()],
    )?;
    d.truncate(20);
    Ok(d)
}

/// Key identifier by the RFC 5280 §4.2.1.2 SHA-1 method
/// (`ossl_x509_pubkey_hash`, bytes identical to OpenSSL), only on explicit
/// compatibility request.
fn pubkey_hash_sha1(spki: &[u8]) -> Result<Vec<u8>, Error> {
    let s = formats_store::spki::SubjectPublicKeyInfo::parse(spki)?;
    // SHA-1: exception §1.11, case 2 (SKI, explicit request).
    Ok(crypto_core::sha1_id::sha1_identifier(
        crypto_core::sha1_id::Sha1Use::SubjectKeyId,
        &[s.public_key.raw_bytes()],
    )
    .to_vec())
}

/// `OPENSSL_hexstr2buf` (`:` separator allowed).
fn hex(s: &str) -> Result<Vec<u8>, Error> {
    let bad = Error::InvalidExtension;
    if s.len() <= 1 {
        return Err(bad);
    }
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let hi = *b.get(i).ok_or(bad)?;
        i += 1;
        if hi == b':' {
            continue;
        }
        let lo = *b.get(i).ok_or(bad)?;
        i += 1;
        let d = |c: u8| (c as char).to_digit(16).ok_or(bad);
        out.push(u8::try_from(d(hi)? << 4 | d(lo)?).map_err(|_| bad)?);
    }
    Ok(out)
}

/// `X509V3_parse_list` list (the `@section` form is retired, §1.12).
fn list_or_section(value: &str) -> Result<Vec<ConfValue>, Error> {
    if value.starts_with('@') {
        return Err(Error::InvalidExtension);
    }
    let vals = parse_list(value)?;
    if vals.is_empty() {
        return Err(Error::InvalidExtension);
    }
    Ok(vals)
}

/// DER value of the extension with short name `name` (`X509V3_EXT_METHOD`
/// method): `None` for a name without a method.
fn ext_value(name: &str, value: &str, ctx: &V3Context) -> Result<Option<Vec<u8>>, Error> {
    let bad = Error::InvalidExtension;
    let v = match name {
        "basicConstraints" => {
            let (mut ca, mut pathlen) = (false, None);
            for (k, v) in list_or_section(value)? {
                match k.as_str() {
                    "CA" => ca = get_bool(v.as_deref())?,
                    "pathlen" => pathlen = Some(integer_content(v.as_deref().ok_or(bad)?)?),
                    _ => return Err(bad),
                }
            }
            let mut body = Vec::new();
            if ca {
                body.extend_from_slice(&[0x01, 0x01, 0xFF]);
            }
            if let Some(p) = pathlen {
                body.extend_from_slice(&tlv(0x02, &p)?);
            }
            tlv(0x30, &body)?
        }
        "keyUsage" | "nsCertType" => {
            const KU: [(u32, &str, &str); 10] = [
                (0, "Digital Signature", "digitalSignature"),
                (1, "Non Repudiation", "nonRepudiation"),
                (1, "Content Commitment", "contentCommitment"),
                (2, "Key Encipherment", "keyEncipherment"),
                (3, "Data Encipherment", "dataEncipherment"),
                (4, "Key Agreement", "keyAgreement"),
                (5, "Certificate Sign", "keyCertSign"),
                (6, "CRL Sign", "cRLSign"),
                (7, "Encipher Only", "encipherOnly"),
                (8, "Decipher Only", "decipherOnly"),
            ];
            const NS: [(u32, &str, &str); 8] = [
                (0, "SSL Client", "client"),
                (1, "SSL Server", "server"),
                (2, "S/MIME", "email"),
                (3, "Object Signing", "objsign"),
                (4, "Unused", "reserved"),
                (5, "SSL CA", "sslCA"),
                (6, "S/MIME CA", "emailCA"),
                (7, "Object Signing CA", "objCA"),
            ];
            let table: &[(u32, &str, &str)] = if name == "keyUsage" { &KU } else { &NS };
            let mut bits = Vec::new();
            for (k, _) in list_or_section(value)? {
                let b = table
                    .iter()
                    .find(|(_, l, s)| *s == k || *l == k)
                    .ok_or(bad)?;
                bits.push(b.0);
            }
            named_bits(&bits)?
        }
        "extendedKeyUsage" => {
            let mut body = Vec::new();
            for (k, v) in list_or_section(value)? {
                body.extend_from_slice(&oid_der(v.as_deref().unwrap_or(&k))?);
            }
            tlv(0x30, &body)?
        }
        "subjectKeyIdentifier" => {
            let k = match value {
                "none" => Vec::new(),
                "hash" | "hash:sha1" if ctx.test => Vec::new(),
                "hash" => pubkey_hash(ctx.subject_spki.as_deref().ok_or(bad)?)?,
                "hash:sha1" => pubkey_hash_sha1(ctx.subject_spki.as_deref().ok_or(bad)?)?,
                h => hex(h)?,
            };
            tlv(0x04, &k)?
        }
        "authorityKeyIdentifier" => akid(&list_or_section(value)?, ctx)?,
        "subjectAltName" | "issuerAltName" | "certificateIssuer" => {
            let mut body = Vec::new();
            for (k, v) in list_or_section(value)? {
                let vs = v.as_deref().ok_or(bad)?;
                if name == "subjectAltName" && name_is(&k, "email") && vs == "copy" {
                    if ctx.test {
                        continue;
                    }
                    let n = ctx.subject_name.as_deref().ok_or(bad)?;
                    let parsed = crate::name::Name::parse(n)?;
                    for atv in parsed
                        .attributes(formats_store::oid::Oid::from_dotted("1.2.840.113549.1.9.1"))
                    {
                        // ASN1_STRING_dup: original type, copied into [1].
                        body.extend_from_slice(&tlv(0x81, atv.value.value)?);
                    }
                } else if name == "subjectAltName" && name_is(&k, "email") && vs == "move" {
                    // `copy_email(…, move)`: rejected as soon as an address
                    // exists (OpenSSL 4.0), no effect otherwise.
                    if ctx.test {
                        continue;
                    }
                    let n = ctx.subject_name.as_deref().ok_or(bad)?;
                    let parsed = crate::name::Name::parse(n)?;
                    let email = formats_store::oid::Oid::from_dotted("1.2.840.113549.1.9.1");
                    if parsed.attributes(email).next().is_some() {
                        return Err(bad);
                    }
                } else if name == "issuerAltName" && name_is(&k, "issuer") && vs == "copy" {
                    if ctx.test {
                        continue;
                    }
                    let iv = ctx.issuer.as_ref().ok_or(bad)?;
                    if let Some(san) = &iv.san_ext {
                        let mut r = Reader::new(san);
                        let t = r.read(Tag::SEQUENCE)?;
                        body.extend_from_slice(t.value);
                    }
                } else {
                    body.extend_from_slice(&general_name(&k, vs, false)?);
                }
            }
            tlv(0x30, &body)?
        }
        "crlDistributionPoints" | "freshestCRL" => crld(&list_or_section(value)?)?,
        "issuingDistributionPoint" => idp(&list_or_section(value)?)?,
        "authorityInfoAccess" | "subjectInfoAccess" => {
            let mut body = Vec::new();
            for (k, v) in list_or_section(value)? {
                let (method, kind) = k.split_once(';').ok_or(bad)?;
                let mut ad = oid_der(method)?;
                ad.extend_from_slice(&general_name(kind, v.as_deref().ok_or(bad)?, false)?);
                body.extend_from_slice(&tlv(0x30, &ad)?);
            }
            tlv(0x30, &body)?
        }
        "certificatePolicies" => cert_policies(value)?,
        "policyConstraints" => {
            let (mut req, mut inh) = (None, None);
            for (k, v) in list_or_section(value)? {
                let n = integer_content(v.as_deref().ok_or(bad)?)?;
                match k.as_str() {
                    "requireExplicitPolicy" => req = Some(n),
                    "inhibitPolicyMapping" => inh = Some(n),
                    _ => return Err(bad),
                }
            }
            if req.is_none() && inh.is_none() {
                return Err(bad);
            }
            let mut body = Vec::new();
            if let Some(r) = req {
                body.extend_from_slice(&tlv(0x80, &r)?);
            }
            if let Some(i) = inh {
                body.extend_from_slice(&tlv(0x81, &i)?);
            }
            tlv(0x30, &body)?
        }
        "policyMappings" => {
            let mut body = Vec::new();
            for (k, v) in list_or_section(value)? {
                let mut m = oid_der(&k)?;
                m.extend_from_slice(&oid_der(v.as_deref().ok_or(bad)?)?);
                body.extend_from_slice(&tlv(0x30, &m)?);
            }
            tlv(0x30, &body)?
        }
        "inhibitAnyPolicy" | "crlNumber" | "deltaCRL" => tlv(0x02, &integer_content(value)?)?,
        "nameConstraints" => {
            let (mut perm, mut excl) = (Vec::new(), Vec::new());
            for (k, v) in list_or_section(value)? {
                let vs = v.as_deref().ok_or(bad)?;
                let (target, kind) =
                    if let Some(r) = k.strip_prefix("permitted").filter(|r| !r.is_empty()) {
                        (&mut perm, r.get(1..).unwrap_or(""))
                    } else if let Some(r) = k.strip_prefix("excluded").filter(|r| !r.is_empty()) {
                        (&mut excl, r.get(1..).unwrap_or(""))
                    } else {
                        return Err(bad);
                    };
                let gn = general_name(kind, vs, true)?;
                target.extend_from_slice(&tlv(0x30, &gn)?);
            }
            let mut body = Vec::new();
            if !perm.is_empty() {
                body.extend_from_slice(&tlv(0xA0, &perm)?);
            }
            if !excl.is_empty() {
                body.extend_from_slice(&tlv(0xA1, &excl)?);
            }
            tlv(0x30, &body)?
        }
        "nsComment" | "nsBaseUrl" | "nsRevocationUrl" | "nsCaRevocationUrl" | "nsRenewalUrl"
        | "nsCaPolicyUrl" | "nsSslServerName" => tlv(0x16, value.as_bytes())?,
        "noCheck" => vec![0x05, 0x00],
        _ => return Ok(None),
    };
    Ok(Some(v))
}

/// Extensions whose absence is requested by `subjectKeyIdentifier = none`
/// or `authorityKeyIdentifier = none`.
fn is_empty_marker(name: &str, value: &[u8]) -> bool {
    (name == "subjectKeyIdentifier" && value == [0x04, 0x00])
        || (name == "authorityKeyIdentifier" && value == [0x30, 0x00])
}

/// `X509V3_EXT_nconf_int(NULL, ctx, name, value)`: extension described by
/// `name = value`. `None`: extension deliberately absent
/// (`subjectKeyIdentifier = none`, `authorityKeyIdentifier = none`).
///
/// # Errors
///
/// [`Error::InvalidExtension`]: unknown name or name without a method,
/// invalid value or retired form (section, `ASN1:`), missing context data.
pub fn build_extension(
    name: &str,
    value: &str,
    ctx: &V3Context,
) -> Result<Option<OwnedExtension>, Error> {
    let bad = Error::InvalidExtension;
    let (critical, value) = match value.strip_prefix("critical,") {
        Some(r) => (
            true,
            r.trim_start_matches([' ', '\t', '\n', '\r', '\x0B', '\x0C']),
        ),
        None => (false, value),
    };
    let generic = if let Some(r) = value.strip_prefix("DER:") {
        Some(hex(r.trim_start())?)
    } else if value.starts_with("ASN1:") {
        // `asn1gen` retired (§1.12).
        return Err(bad);
    } else {
        None
    };
    if let Some(v) = generic {
        return Ok(Some(OwnedExtension {
            oid: obj(name)?,
            critical,
            value: v,
        }));
    }
    // OBJ_sn2nid: short name only.
    let short_ok = oid::from_openssl_name(name)
        .ok()
        .and_then(|c| oid::openssl_names(&c).map(|(s, _)| (s == name, c)));
    let Some((true, oid_content)) = short_ok else {
        return Err(bad);
    };
    let v = ext_value(name, value, ctx)?.ok_or(bad)?;
    if is_empty_marker(name, &v) {
        return Ok(None);
    }
    Ok(Some(OwnedExtension {
        oid: oid_content,
        critical,
        value: v,
    }))
}

/// Processing order of a section (`X509V3_EXT_add_nconf_sk`):
/// `subjectKeyIdentifier` is processed before `authorityKeyIdentifier` when
/// written after it.
#[must_use]
pub fn processing_order(entries: &[(String, String)]) -> Vec<usize> {
    let akid = entries
        .iter()
        .position(|(n, _)| n == "authorityKeyIdentifier");
    let skid = entries
        .iter()
        .position(|(n, _)| n == "subjectKeyIdentifier");
    let mut order: Vec<usize> = (0..entries.len()).collect();
    if let (Some(a), Some(s)) = (akid, skid)
        && s > a
    {
        order.swap(a, s);
    }
    order
}

/// True if `oid` is the `subjectKeyIdentifier` OID.
#[must_use]
pub fn is_skid(oid_content: &[u8]) -> bool {
    oid_content == oids::SUBJECT_KEY_ID.as_bytes()
}

/// Cause of a [`build_extension`] rejection, in terms of OpenSSL's
/// `X509V3_R_*` reasons, with the text OpenSSL attaches to the error (the C
/// ABI reproduces it). The strings come from the caller-supplied value:
/// they are never secret.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum V3Fault {
    /// `X509V3_R_INVALID_BOOLEAN_STRING` (`CA:MAYBE`).
    InvalidBooleanString {
        /// Name of the pair.
        name: String,
        /// Rejected value.
        value: Option<String>,
    },
    /// `X509V3_R_INVALID_NAME`: unknown pair name (`basicConstraints`).
    InvalidName {
        /// Rejected name.
        name: String,
        /// Associated value.
        value: Option<String>,
    },
    /// `X509V3_R_UNKNOWN_BIT_STRING_ARGUMENT` (`keyUsage`, `nsCertType`).
    UnknownBitStringArgument(String),
    /// `X509V3_R_INVALID_OBJECT_IDENTIFIER` (`extendedKeyUsage`).
    InvalidObjectIdentifier(String),
    /// `X509V3_R_UNSUPPORTED_OPTION`: unknown general-name type.
    UnsupportedOption(String),
    /// `X509V3_R_MISSING_VALUE`: general name without a value.
    MissingValue,
    /// `X509V3_R_BAD_IP_ADDRESS`.
    BadIpAddress(String),
    /// `X509V3_R_BAD_OBJECT` (`RID:`).
    BadObject(String),
    /// `X509V3_R_INVALID_EXTENSION_STRING`: empty or malformed list.
    InvalidExtensionString {
        /// Short name of the extension.
        name: String,
        /// Value ("section" for OpenSSL).
        section: String,
    },
}

/// OpenSSL-style cause of the [`build_extension`] failure for
/// `name = value` (`critical,` already stripped); `None` if no detailed
/// cause is known (the caller then reports a generic error).
#[must_use]
pub fn diagnose(name: &str, value: &str) -> Option<V3Fault> {
    let invalid_string = || V3Fault::InvalidExtensionString {
        name: name.to_owned(),
        section: value.to_owned(),
    };
    let is_list = matches!(
        name,
        "basicConstraints"
            | "keyUsage"
            | "nsCertType"
            | "extendedKeyUsage"
            | "subjectAltName"
            | "issuerAltName"
    );
    if !is_list {
        return None;
    }
    let Ok(vals) = parse_list(value) else {
        return Some(invalid_string());
    };
    if vals.is_empty() {
        return Some(invalid_string());
    }
    match name {
        "basicConstraints" => vals.into_iter().find_map(|(k, v)| match k.as_str() {
            "CA" => get_bool(v.as_deref())
                .is_err()
                .then(|| V3Fault::InvalidBooleanString {
                    name: k.clone(),
                    value: v.clone(),
                }),
            "pathlen" => None,
            _ => Some(V3Fault::InvalidName { name: k, value: v }),
        }),
        "keyUsage" | "nsCertType" => {
            // Allowed arguments: see `ext_value` (long or short names).
            let ok = |k: &str| {
                ext_value(name, k, &V3Context::default())
                    .ok()
                    .flatten()
                    .is_some()
            };
            vals.into_iter()
                .find(|(k, _)| !ok(k))
                .map(|(k, _)| V3Fault::UnknownBitStringArgument(k))
        }
        "extendedKeyUsage" => vals.into_iter().find_map(|(k, v)| {
            let s = v.unwrap_or(k);
            obj(&s)
                .is_err()
                .then_some(V3Fault::InvalidObjectIdentifier(s))
        }),
        _ => vals.into_iter().find_map(|(k, v)| {
            let known = ["email", "URI", "DNS", "RID", "IP", "dirName", "otherName"]
                .iter()
                .any(|n| name_is(&k, n));
            if !known {
                return Some(V3Fault::UnsupportedOption(k));
            }
            let Some(v) = v else {
                return Some(V3Fault::MissingValue);
            };
            if name_is(&k, "IP") && ipadd(&v).is_none() {
                return Some(V3Fault::BadIpAddress(v));
            }
            if name_is(&k, "RID") && obj(&v).is_err() {
                return Some(V3Fault::BadObject(v));
            }
            None
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Detailed rejection causes (OpenSSL `X509V3_R_*` reasons).
    #[test]
    fn diagnose_matches_openssl_reasons() {
        let ctx = V3Context::default();
        let cases: [(&str, &str, Option<V3Fault>); 9] = [
            (
                "basicConstraints",
                "CA:MAYBE",
                Some(V3Fault::InvalidBooleanString {
                    name: "CA".into(),
                    value: Some("MAYBE".into()),
                }),
            ),
            (
                "basicConstraints",
                "foo:1",
                Some(V3Fault::InvalidName {
                    name: "foo".into(),
                    value: Some("1".into()),
                }),
            ),
            (
                "keyUsage",
                "digitalSignature, fly",
                Some(V3Fault::UnknownBitStringArgument("fly".into())),
            ),
            (
                "extendedKeyUsage",
                "serverAuth, nope",
                Some(V3Fault::InvalidObjectIdentifier("nope".into())),
            ),
            (
                "subjectAltName",
                "FOO:bar",
                Some(V3Fault::UnsupportedOption("FOO".into())),
            ),
            ("subjectAltName", "DNS", Some(V3Fault::MissingValue)),
            (
                "subjectAltName",
                "IP:1.2.3",
                Some(V3Fault::BadIpAddress("1.2.3".into())),
            ),
            (
                "keyUsage",
                ",",
                Some(V3Fault::InvalidExtensionString {
                    name: "keyUsage".into(),
                    section: ",".into(),
                }),
            ),
            ("nsComment", "x", None),
        ];
        for (name, value, want) in cases {
            if want.is_some() {
                assert!(
                    build_extension(name, value, &ctx).is_err(),
                    "{name}={value}"
                );
            }
            assert_eq!(diagnose(name, value), want, "{name}={value}");
        }
    }

    #[test]
    fn helpers() {
        assert_eq!(
            parse_list("CA:TRUE, pathlen:0").unwrap(),
            vec![
                ("CA".to_owned(), Some("TRUE".to_owned())),
                ("pathlen".to_owned(), Some("0".to_owned()))
            ]
        );
        assert_eq!(parse_list("a, b").unwrap().len(), 2);
        assert!(parse_list("a,,b").is_err());
        assert_eq!(integer_content("0").unwrap(), [0]);
        assert_eq!(integer_content("128").unwrap(), [0, 0x80]);
        assert_eq!(integer_content("-1").unwrap(), [0xFF]);
        assert_eq!(integer_content("-128").unwrap(), [0x80]);
        assert_eq!(integer_content("0x1234").unwrap(), [0x12, 0x34]);
        assert_eq!(ipadd("10.0.0.1").unwrap(), [10, 0, 0, 1]);
        assert!(ipadd("10.0.0.01").is_none());
        assert_eq!(
            ipadd("2001:db8::1").unwrap(),
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(ipadd("::").unwrap(), [0u8; 16]);
        assert!(ipadd("1::2::3").is_none());
        assert_eq!(ipadd("::ffff:192.0.2.1").unwrap()[12..], [192, 0, 2, 1]);
        assert!(ipadd("::192.0.2.1:1").is_none());
        assert_eq!(named_bits(&[0, 5, 6]).unwrap(), [0x03, 0x02, 0x01, 0x86]);
        assert_eq!(named_bits(&[]).unwrap(), [0x03, 0x01, 0x00]);
        assert_eq!(hex("01:ab").unwrap(), [1, 0xab]);
    }
}
