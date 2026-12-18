//! Helpers shared by `req` and `x509`: `-subj` subject, dates (`-days`,
//! `-not_before`, `-not_after`), serial number, name printing (`-nameopt`),
//! extensions copied from a CSR (`-copy_extensions`).

use crate::CliError;
use formats_store::der::{DateTime, Time};
use pki_x509::display::{self, flags};
use pki_x509::extension::{KeyUsage, oids};
use pki_x509::issue::RequestedExtensionPolicy;
use pki_x509::name::{Name, NameBuilder, StringMask};

/// Parses `-subj /type0=value0/type1=value1+type2=value2…` (OpenSSL syntax:
/// `\` escapes the next character, `+` adds an attribute to the same RDN).
/// An attribute without a value is ignored with a warning, as by OpenSSL; an
/// unknown type is refused.
///
/// # Errors
///
/// Subject without a leading `/`, attribute without `=`, unknown type, value
/// refused by the type (length, characters).
pub(crate) fn parse_subject(s: &str, cmd: &str) -> Result<Vec<u8>, CliError> {
    let rest = s.strip_prefix('/').ok_or_else(|| {
        CliError::new("-subj: the name starts with '/' (e.g. /C=FR/O=Ex/CN=name)")
    })?;
    let mut b = NameBuilder::new(StringMask::UTF8ONLY);
    let mut chars = rest.chars();
    let mut multi = false;
    loop {
        // Type, up to `=`.
        let mut ty = String::new();
        let mut c = chars.next();
        if c.is_none() {
            break;
        }
        while let Some(ch) = c {
            match ch {
                '=' => break,
                '\\' => ty.extend(chars.next()),
                _ => ty.push(ch),
            }
            c = chars.next();
        }
        if c.is_none() {
            return Err(CliError::new(format!("-subj: missing '=' after '{ty}'")));
        }
        // Value, up to an unescaped `/` or `+`.
        let mut value = String::new();
        let mut next_multi = false;
        while let Some(ch) = chars.next() {
            match ch {
                '/' => break,
                '+' => {
                    next_multi = true;
                    break;
                }
                '\\' => value.extend(chars.next()),
                _ => value.push(ch),
            }
        }
        if ty.is_empty() {
            return Err(CliError::new("-subj: empty attribute type"));
        }
        if value.is_empty() {
            eprintln!(
                "{cmd} warning: No value provided for subject name attribute \"{ty}\", skipped"
            );
        } else {
            let oid = formats_store::oid::from_openssl_name(&ty)
                .map_err(|_| CliError::new(format!("-subj: unknown attribute type: {ty}")))?;
            let oid = formats_store::oid::ObjectIdentifier::from_content(&oid)
                .map_err(|_| CliError::new(format!("-subj: unknown attribute type: {ty}")))?;
            b.push(oid, &value, multi)
                .map_err(|e| CliError::new(format!("-subj: {ty}={value}: {e}")))?;
        }
        multi = next_multi;
    }
    Ok(b.to_der()?)
}

/// Parses a `-not_before` / `-not_after` date: `today`, `YYMMDDHHMMSSZ`
/// (years 1950 to 2049) or `YYYYMMDDHHMMSSZ`.
///
/// # Errors
///
/// Invalid form or field.
pub(crate) fn parse_time(s: &str) -> Result<Time, CliError> {
    if s == "today" {
        return Ok(Time::now()?);
    }
    let bad = || {
        CliError::new(format!(
            "invalid date: {s} (YYYYMMDDHHMMSSZ, YYMMDDHHMMSSZ or today)"
        ))
    };
    let digits = s.strip_suffix('Z').ok_or_else(bad)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let num = |r: core::ops::Range<usize>| -> Result<u16, CliError> {
        digits.get(r).and_then(|d| d.parse().ok()).ok_or_else(bad)
    };
    let (year, off) = match digits.len() {
        12 => {
            let yy = num(0..2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        14 => (num(0..4)?, 4),
        _ => return Err(bad()),
    };
    let byte = |i: usize| -> Result<u8, CliError> {
        u8::try_from(num(off + i..off + i + 2)?).map_err(|_| bad())
    };
    let dt = DateTime {
        year,
        month: byte(0)?,
        day: byte(2)?,
        hour: byte(4)?,
        minute: byte(6)?,
        second: byte(8)?,
    };
    Time::from_datetime(&dt).map_err(|_| bad())
}

/// Validity period: start `not_before` (now by default), end `not_after`,
/// otherwise start + `days` days (30 by default, as in OpenSSL).
///
/// # Errors
///
/// Invalid date, duration out of bounds, end before start.
pub(crate) fn validity(
    not_before: Option<&str>,
    not_after: Option<&str>,
    days: Option<&str>,
) -> Result<(Time, Time), CliError> {
    let start = match not_before {
        Some(s) => parse_time(s)?,
        None => Time::now()?,
    };
    let end = match (not_after, days) {
        (Some(s), _) => parse_time(s)?,
        (None, d) => {
            let days: i64 = match d {
                Some(d) => d.parse().ok().filter(|n| *n >= 0).ok_or_else(|| {
                    CliError::new(format!("-days: positive integer expected: {d}"))
                })?,
                None => 30,
            };
            let secs = days
                .checked_mul(86_400)
                .and_then(|s| start.unix().checked_add(s))
                .ok_or_else(|| CliError::new("-days: duration too large"))?;
            Time::from_unix(secs).map_err(|_| CliError::new("-days: duration too large"))?
        }
    };
    if end.unix() < start.unix() {
        return Err(CliError::new("validity end before validity start"));
    }
    Ok((start, end))
}

/// Serial number: `-set_serial` (decimal or `0x…` hex), otherwise 159
/// random bits (positive, as in OpenSSL).
///
/// # Errors
///
/// Malformed number; randomness unavailable.
pub(crate) fn serial(set_serial: Option<&str>) -> Result<Vec<u8>, CliError> {
    let text = match set_serial {
        Some(s) => s.to_owned(),
        None => {
            let mut r = [0u8; 20];
            crypto_core::rand::bytes(&mut r)?;
            if let Some(b) = r.first_mut() {
                *b &= 0x7f;
            }
            let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
            format!("0x{hex}")
        }
    };
    let v = pki_x509::v3conf::integer_content(&text)
        .map_err(|_| CliError::new(format!("-set_serial: invalid number: {text}")))?;
    Ok(v)
}

/// `-nameopt` names (OpenSSL `ex_tbl`, `apps/lib/apps.c`): flags set, and
/// mask cleared first (`0`: none).
const NAMEOPT_TABLE: [(&str, u32, u32); 28] = [
    ("esc_2253", flags::ESC_2253, 0),
    ("esc_2254", flags::ESC_2254, 0),
    ("esc_ctrl", flags::ESC_CTRL, 0),
    ("esc_msb", flags::ESC_MSB, 0),
    ("use_quote", flags::ESC_QUOTE, 0),
    ("utf8", flags::UTF8_CONVERT, 0),
    ("ignore_type", flags::IGNORE_TYPE, 0),
    ("show_type", flags::SHOW_TYPE, 0),
    ("dump_all", flags::DUMP_ALL, 0),
    ("dump_nostr", flags::DUMP_UNKNOWN, 0),
    ("dump_der", flags::DUMP_DER, 0),
    ("compat", 0, u32::MAX),
    ("sep_comma_plus", flags::SEP_COMMA_PLUS, flags::SEP_MASK),
    (
        "sep_comma_plus_space",
        flags::SEP_CPLUS_SPC,
        flags::SEP_MASK,
    ),
    ("sep_semi_plus_space", flags::SEP_SPLUS_SPC, flags::SEP_MASK),
    ("sep_multiline", flags::SEP_MULTILINE, flags::SEP_MASK),
    ("dn_rev", flags::DN_REV, 0),
    ("nofname", flags::FN_NONE, flags::FN_MASK),
    ("sname", 0, flags::FN_MASK),
    ("lname", flags::FN_LN, flags::FN_MASK),
    ("align", flags::FN_ALIGN, 0),
    ("oid", flags::FN_OID, flags::FN_MASK),
    ("space_eq", flags::SPC_EQ, 0),
    ("dump_unknown", flags::DUMP_UNKNOWN_FIELDS, 0),
    ("RFC2253", flags::RFC2253, u32::MAX),
    ("oneline", flags::ONELINE, u32::MAX),
    ("multiline", flags::MULTILINE, u32::MAX),
    ("ca_default", flags::MULTILINE, u32::MAX),
];

/// Applies a `-nameopt` value to the flags `current` (`None`: first
/// `-nameopt`, OpenSSL then starts from `0`, not from the default), as
/// OpenSSL's `set_nameopt`: comma-separated list of names
/// (case-insensitive, surrounding blanks ignored), each prefixed by `-`
/// (clear) or `+` (set, the default); a name with a mask (`sep_*`,
/// `lname`, `oneline`…) clears it first.
///
/// # Errors
///
/// Unknown name.
pub(crate) fn nameopt(v: &str, current: Option<u32>) -> Result<u32, CliError> {
    let mut fl = current.unwrap_or(0);
    for item in v.split(',').map(str::trim).filter(|i| !i.is_empty()) {
        let (clear, name) = match item.strip_prefix('-') {
            Some(n) => (true, n),
            None => (false, item.strip_prefix('+').unwrap_or(item)),
        };
        let (_, flag, mask) = NAMEOPT_TABLE
            .iter()
            .find(|(n, _, _)| n.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                CliError::new(format!(
                    "-nameopt: unknown name: {name} (RFC2253, oneline, multiline, compat, \
                     utf8, esc_2253, sep_comma_plus, dn_rev, lname…)"
                ))
            })?;
        if clear {
            fl &= !flag;
        } else {
            fl = (fl & !mask) | flag;
        }
    }
    Ok(fl)
}

/// Effective name flags: OpenSSL's default if `-nameopt` is absent; a
/// non-zero value without a separator prints as `sep_comma_plus_space`
/// (OpenSSL 4.0 behaviour), `0` is the `compat` form.
pub(crate) fn name_flags(nameopt: Option<u32>) -> u32 {
    match nameopt {
        None => flags::DEFAULT,
        Some(f) if f != 0 && f & flags::SEP_MASK == 0 => f | flags::SEP_CPLUS_SPC,
        Some(f) => f,
    }
}

/// `title=name` followed by a newline, according to flags `fl` (like
/// `print_name` in the OpenSSL programs).
///
/// # Errors
///
/// Badly encoded name.
pub(crate) fn print_name(title: &str, name: &Name<'_>, fl: u32) -> Result<Vec<u8>, CliError> {
    let mut out = title.as_bytes().to_vec();
    if fl == 0 {
        out.extend_from_slice(&display::name_oneline(name));
    } else if fl & flags::SEP_MASK == flags::SEP_MULTILINE {
        out.push(b'\n');
        out.extend_from_slice(&display::name_print_ex(name, 4, fl)?);
    } else {
        out.extend_from_slice(&display::name_print_ex(name, 0, fl)?);
    }
    out.push(b'\n');
    Ok(out)
}

/// `-copy_extensions` policy: `none` (default) copies nothing; `copy`
/// copies, after checks (decisions.md §1.13), `subjectAltName`,
/// `extendedKeyUsage`, `keyUsage` without CA bits (`keyCertSign`,
/// `cRLSign`) and `basicConstraints` without `cA`; `copyall` (raw copy) is
/// refused.
///
/// # Errors
///
/// `copyall` or unknown value.
pub(crate) fn copy_policy(v: &str) -> Result<Option<RequestedExtensionPolicy>, CliError> {
    match v.to_ascii_lowercase().as_str() {
        "none" => Ok(None),
        "copy" => Ok(Some(RequestedExtensionPolicy {
            allowed: vec![
                oids::SUBJECT_ALT_NAME,
                oids::EXT_KEY_USAGE,
                oids::KEY_USAGE,
                oids::BASIC_CONSTRAINTS,
            ],
            allow_ca: false,
            // All keyUsage bits except the CA ones.
            key_usage_mask: 0x01ff & !(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN),
            name_check: None,
            reject_on_refusal: false,
        })),
        "copyall" => Err(CliError::new(
            "-copy_extensions copyall refused: CSR extensions are only copied \
             after checking (decisions.md §1.13); use copy",
        )),
        _ => Err(CliError::new(format!(
            "-copy_extensions: {v} (none or copy)"
        ))),
    }
}

/// Lit `-addext nom = valeur`.
///
/// # Errors
///
/// `=` absent.
pub(crate) fn parse_addext(v: &str) -> Result<(String, String), CliError> {
    let (n, val) = v
        .split_once('=')
        .ok_or_else(|| CliError::new(format!("-addext: 'name = value' expected: {v}")))?;
    Ok((n.trim().to_owned(), val.trim().to_owned()))
}

/// OID (content) of an extension name, to compare two spellings.
fn ext_oid(name: &str) -> Option<Vec<u8>> {
    formats_store::oid::from_openssl_name(name).ok()
}

/// Default extensions, each replaced in place by an `-addext` of the same
/// type, then the other `-addext`s in order.
pub(crate) fn merge_extensions(
    defaults: &[(&str, &str)],
    user: &[(String, String)],
) -> Vec<(String, String)> {
    let same = |a: &str, b: &str| match (ext_oid(a), ext_oid(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    };
    let mut out: Vec<(String, String)> = defaults
        .iter()
        .map(|(n, v)| {
            user.iter()
                .rev()
                .find(|(u, _)| same(u, n))
                .cloned()
                .unwrap_or_else(|| ((*n).to_owned(), (*v).to_owned()))
        })
        .collect();
    for (i, (n, v)) in user.iter().enumerate() {
        let in_defaults = defaults.iter().any(|(d, _)| same(n, d));
        let later = user.iter().skip(i + 1).any(|(m, _)| same(m, n));
        if !in_defaults && !later {
            out.push((n.clone(), v.clone()));
        }
    }
    out
}

/// Reports on stderr the requested extensions that were dropped.
pub(crate) fn report_refused(r: &pki_x509::issue::RequestedExtensionsReport) {
    for (oid, why) in &r.refused {
        let name = formats_store::oid::ObjectIdentifier::from_content(oid)
            .map(|o| o.to_string())
            .unwrap_or_default();
        eprintln!("requested extension dropped: {name} ({why:?})");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_syntax() {
        let der = parse_subject("/C=FR/O=a\\/b+OU=x\\+y/CN=nom", "req").unwrap();
        let n = Name::parse(&der).unwrap();
        assert_eq!(
            display::name_oneline(&n),
            b"/C=FR/O=a\\/b+OU=x\\+y/CN=nom".to_vec()
        );
        assert!(parse_subject("CN=x", "req").is_err());
        assert!(parse_subject("/CN", "req").is_err());
        assert!(parse_subject("/inconnu=x", "req").is_err());
        assert!(parse_subject("/C=FRA", "req").is_err());
        // Empty attribute ignored.
        let der = parse_subject("/CN=x/OU=", "req").unwrap();
        assert_eq!(
            display::name_oneline(&Name::parse(&der).unwrap()),
            b"/CN=x".to_vec()
        );
    }

    #[test]
    fn dates() {
        let t = parse_time("20260101000000Z").unwrap();
        assert_eq!(t.unix(), 1_767_225_600);
        assert_eq!(parse_time("260101000000Z").unwrap(), t);
        assert_eq!(
            parse_time("500101000000Z").unwrap().to_datetime().year,
            1950
        );
        assert!(parse_time("20261301000000Z").is_err());
        assert!(parse_time("2026010100000Z").is_err());
        assert!(parse_time("20260101000000").is_err());
        let (a, b) = validity(Some("20260101000000Z"), None, Some("2")).unwrap();
        assert_eq!(b.unix() - a.unix(), 2 * 86_400);
        assert!(validity(Some("20260101000000Z"), Some("20250101000000Z"), None).is_err());
        assert!(validity(None, None, Some("-1")).is_err());
    }

    #[test]
    fn nameopt_lists() {
        assert_eq!(nameopt("RFC2253", None).unwrap(), flags::RFC2253);
        assert_eq!(
            nameopt("oneline", Some(flags::RFC2253)).unwrap(),
            flags::ONELINE
        );
        assert_eq!(nameopt("compat", Some(flags::ONELINE)).unwrap(), 0);
        assert_eq!(
            nameopt(" utf8 , SEP_COMMA_PLUS", None).unwrap(),
            flags::UTF8_CONVERT | flags::SEP_COMMA_PLUS
        );
        assert_eq!(
            nameopt("RFC2253,-esc_msb", None).unwrap(),
            flags::RFC2253 & !flags::ESC_MSB
        );
        // A separator replaces the previous one; repeated -nameopt add up.
        let f = nameopt("oneline", None).unwrap();
        let f = nameopt("+sep_comma_plus,dn_rev", Some(f)).unwrap();
        assert_eq!(f & flags::SEP_MASK, flags::SEP_COMMA_PLUS);
        assert_ne!(f & flags::DN_REV, 0);
        assert_eq!(nameopt("lname,sname", None).unwrap() & flags::FN_MASK, 0);
        assert!(nameopt("bogus", None).is_err());
        assert!(nameopt("oneline,bogus", None).is_err());
        assert_eq!(name_flags(None), flags::DEFAULT);
        assert_eq!(name_flags(Some(0)), 0);
        assert_eq!(
            name_flags(Some(flags::DN_REV)),
            flags::DN_REV | flags::SEP_CPLUS_SPC
        );
    }

    #[test]
    fn serials() {
        assert_eq!(serial(Some("0x00ab")).unwrap(), vec![0x00, 0xab]);
        assert_eq!(serial(Some("4660")).unwrap(), vec![0x12, 0x34]);
        let r = serial(None).unwrap();
        assert!(r.len() <= 20 && r.first().is_some_and(|b| b & 0x80 == 0));
    }
}
