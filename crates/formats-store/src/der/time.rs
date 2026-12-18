//! ASN.1 times: `UTCTime` and `GeneralizedTime` (X.680 §46–47, DER rules
//! of X.690 §11.7–11.8, RFC 5280 §4.1.2.5 profile).
//!
//! ## Choices (decisions.md §1.7)
//!
//! - **Strict DER form when reading**: `YYMMDDHHMMSSZ` (13 characters)
//!   for `UTCTime`, `YYYYMMDDHHMMSSZ` (15 characters) for
//!   `GeneralizedTime`; seconds mandatory, `Z` mandatory, no
//!   time-zone offset, no fractional seconds. This is the profile of
//!   RFC 5280 (certificates, CRLs), of RFC 5652 (`signingTime`) and the rule
//!   of BoringSSL (`CBS_parse_utc_time` / `CBS_parse_generalized_time` in
//!   strict mode). Fractions (RFC 3161 timestamping) are not
//!   needed by the formats of this crate and are refused.
//! - **`UTCTime` century**: `YY ≥ 50` → 19YY, otherwise 20YY (RFC 5280).
//! - **Validated fields**: month 1–12, day according to the month (Gregorian
//!   leap years), hour 0–23, minute 0–59, second 0–59 (the
//!   leap second `60` is refused, as in OpenSSL
//!   `ASN1_TIME_to_tm`).
//! - **Representation**: seconds since the Unix epoch ([`Time`], `i64`),
//!   years 0000 to 9999; civil conversion by H. Hinnant's algorithm
//!   (*chrono-Compatible Low-Level Date Algorithms*), with no table and no
//!   allocation.
//! - **Writing** ([`Time::encode_rfc5280`]): `UTCTime` for the years
//!   1950 to 2049, `GeneralizedTime` otherwise, as in RFC 5280 and OpenSSL
//!   (`ASN1_TIME_set`).
//!
//! Times are public data: no constant-time
//! requirement.
//!
//! Validation: module tests (bounds, leap years, refused
//! forms, round trip over the whole range).

use core::fmt;

use super::{Encode, Reader, Tag, Tlv, Writer, tlv_len};
use crate::{Asn1Error, Error};

/// UTC instant to the second (seconds since 1970-01-01T00:00:00Z).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Time(i64);

/// Broken-down UTC civil date and time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DateTime {
    /// Year (0 to 9999).
    pub year: u16,
    /// Month (1 to 12).
    pub month: u8,
    /// Day (1 to 31).
    pub day: u8,
    /// Hour (0 to 23).
    pub hour: u8,
    /// Minute (0 to 59).
    pub minute: u8,
    /// Second (0 to 59).
    pub second: u8,
}

/// Days since 1970-01-01 of the given civil day (Hinnant, `days_from_civil`).
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil day (year, month, day) `days` days after 1970-01-01
/// (Hinnant, `civil_from_days`).
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// True for a Gregorian leap year.
const fn is_leap(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Number of days in month `month` (1 to 12) of `year`.
const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Unix second of 0000-01-01T00:00:00Z.
const MIN_SECONDS: i64 = days_from_civil(0, 1, 1) * 86_400;
/// Unix second of 9999-12-31T23:59:59Z.
const MAX_SECONDS: i64 = days_from_civil(9999, 12, 31) * 86_400 + 86_399;

impl DateTime {
    /// True if every field is within its bounds.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.year <= 9999
            && self.month >= 1
            && self.month <= 12
            && self.day >= 1
            && self.day <= days_in_month(self.year, self.month)
            && self.hour <= 23
            && self.minute <= 59
            && self.second <= 59
    }
}

impl Time {
    /// Instant `seconds` seconds after the Unix epoch.
    ///
    /// # Errors
    ///
    /// [`Error::Asn1`] ([`Asn1Error::InvalidTime`]) outside the years 0000 to
    /// 9999.
    pub const fn from_unix(seconds: i64) -> Result<Self, Error> {
        if seconds < MIN_SECONDS || seconds > MAX_SECONDS {
            return Err(Error::asn1(Asn1Error::InvalidTime, 0));
        }
        Ok(Self(seconds))
    }

    /// Seconds since the Unix epoch.
    #[must_use]
    pub const fn unix(self) -> i64 {
        self.0
    }

    /// Current system time (truncated to the second).
    ///
    /// # Errors
    ///
    /// [`Error::Asn1`] ([`Asn1Error::InvalidTime`]) if the clock is outside
    /// the representable range.
    pub fn now() -> Result<Self, Error> {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::asn1(Asn1Error::InvalidTime, 0))?;
        let s = i64::try_from(d.as_secs()).map_err(|_| Error::asn1(Asn1Error::InvalidTime, 0))?;
        Self::from_unix(s)
    }

    /// Instant corresponding to a civil date.
    ///
    /// # Errors
    ///
    /// [`Error::Asn1`] ([`Asn1Error::InvalidTime`]) for a field out of
    /// bounds.
    pub const fn from_datetime(dt: &DateTime) -> Result<Self, Error> {
        if !dt.is_valid() {
            return Err(Error::asn1(Asn1Error::InvalidTime, 0));
        }
        let days = days_from_civil(dt.year as i64, dt.month as i64, dt.day as i64);
        Ok(Self(
            days * 86_400 + dt.hour as i64 * 3600 + dt.minute as i64 * 60 + dt.second as i64,
        ))
    }

    /// UTC civil date.
    #[must_use]
    pub const fn to_datetime(self) -> DateTime {
        let days = self.0.div_euclid(86_400);
        let secs = self.0.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        // Bounds guaranteed by construction (years 0 to 9999).
        DateTime {
            year: y as u16,
            month: m as u8,
            day: d as u8,
            hour: (secs / 3600) as u8,
            minute: (secs / 60 % 60) as u8,
            second: (secs % 60) as u8,
        }
    }

    /// Reads a `UTCTime` or a `GeneralizedTime` (strict DER form).
    ///
    /// # Errors
    ///
    /// [`Asn1Error::UnexpectedTag`] for another tag,
    /// [`Asn1Error::InvalidTime`] for an invalid form or field.
    pub fn from_tlv(t: &Tlv<'_>) -> Result<Self, Error> {
        let err = Error::asn1(Asn1Error::InvalidTime, t.offset);
        let (year, rest) = match t.tag {
            Tag::UTC_TIME => {
                if t.value.len() != 13 {
                    return Err(err);
                }
                let yy = two_digits(t.value, 0).ok_or(err)?;
                let year = if yy >= 50 { 1900 } else { 2000 } + u16::from(yy);
                (year, t.value.get(2..).ok_or(err)?)
            }
            Tag::GENERALIZED_TIME => {
                if t.value.len() != 15 {
                    return Err(err);
                }
                let hi = two_digits(t.value, 0).ok_or(err)?;
                let lo = two_digits(t.value, 2).ok_or(err)?;
                (
                    u16::from(hi) * 100 + u16::from(lo),
                    t.value.get(4..).ok_or(err)?,
                )
            }
            other => {
                return Err(Error::asn1(
                    Asn1Error::UnexpectedTag {
                        expected: Tag::UTC_TIME.0,
                        found: Some(other.0),
                    },
                    t.offset,
                ));
            }
        };
        // `rest` = MMDDHHMMSSZ.
        if rest.get(10) != Some(&b'Z') {
            return Err(err);
        }
        let dt = DateTime {
            year,
            month: two_digits(rest, 0).ok_or(err)?,
            day: two_digits(rest, 2).ok_or(err)?,
            hour: two_digits(rest, 4).ok_or(err)?,
            minute: two_digits(rest, 6).ok_or(err)?,
            second: two_digits(rest, 8).ok_or(err)?,
        };
        Self::from_datetime(&dt).map_err(|_| err)
    }

    /// Reads the next element of `r` as a time.
    ///
    /// # Errors
    ///
    /// As [`Time::from_tlv`], or invalid DER.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Self::from_tlv(&r.read_tlv()?)
    }

    /// `UTCTime` encoder (years 1950 to 2049 only).
    ///
    /// # Errors
    ///
    /// [`Asn1Error::InvalidTime`] outside this range.
    pub fn utc_time(self) -> Result<TimeDer, Error> {
        let dt = self.to_datetime();
        if !(1950..=2049).contains(&dt.year) {
            return Err(Error::asn1(Asn1Error::InvalidTime, 0));
        }
        Ok(TimeDer::new(dt, false))
    }

    /// `GeneralizedTime` encoder.
    #[must_use]
    pub fn generalized_time(self) -> TimeDer {
        TimeDer::new(self.to_datetime(), true)
    }

    /// Encoder per RFC 5280 §4.1.2.5: `UTCTime` from 1950 to 2049,
    /// `GeneralizedTime` otherwise.
    #[must_use]
    pub fn encode_rfc5280(self) -> TimeDer {
        let dt = self.to_datetime();
        let generalized = dt.year < 1950 || dt.year > 2049;
        TimeDer::new(dt, generalized)
    }
}

impl fmt::Display for Time {
    /// ISO 8601 form (`2026-11-26T12:00:00Z`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.to_datetime();
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            d.year, d.month, d.day, d.hour, d.minute, d.second
        )
    }
}

/// Two ASCII decimal digits at position `at`.
fn two_digits(b: &[u8], at: usize) -> Option<u8> {
    let hi = b.get(at)?.checked_sub(b'0').filter(|d| *d <= 9)?;
    let lo = b.get(at + 1)?.checked_sub(b'0').filter(|d| *d <= 9)?;
    Some(hi * 10 + lo)
}

/// Time ready for encoding (fixed-size ASCII text, no allocation).
#[derive(Clone, Copy, Debug)]
pub struct TimeDer {
    /// ASCII text (15 bytes at most).
    text: [u8; 15],
    /// Useful length (13 or 15).
    len: usize,
    /// Tag.
    tag: Tag,
}

impl TimeDer {
    /// Text of `dt` in `UTCTime` or `GeneralizedTime` form.
    fn new(dt: DateTime, generalized: bool) -> Self {
        let year = if generalized { dt.year } else { dt.year % 100 };
        let mut digits = [0u8; 14];
        let fields = [
            (u32::from(year), if generalized { 4 } else { 2 }),
            (u32::from(dt.month), 2),
            (u32::from(dt.day), 2),
            (u32::from(dt.hour), 2),
            (u32::from(dt.minute), 2),
            (u32::from(dt.second), 2),
        ];
        let mut len = 0usize;
        for (value, width) in fields {
            for k in (0..width).rev() {
                if let Some(slot) = digits.get_mut(len) {
                    // Decimal digit: always < 10, the conversion is exact.
                    *slot = b'0' + (value / 10u32.pow(k) % 10) as u8;
                }
                len += 1;
            }
        }
        let mut text = [0u8; 15];
        for (d, s) in text.iter_mut().zip(digits.iter().take(len)) {
            *d = *s;
        }
        if let Some(z) = text.get_mut(len) {
            *z = b'Z';
        }
        Self {
            text,
            len: len + 1,
            tag: if generalized {
                Tag::GENERALIZED_TIME
            } else {
                Tag::UTC_TIME
            },
        }
    }

    /// Encoded ASCII text.
    fn content(&self) -> &[u8] {
        self.text.get(..self.len).unwrap_or(&self.text)
    }
}

impl Encode for TimeDer {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.len)
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.header(self.tag, self.len)?;
        w.bytes(self.content())
    }
}

#[cfg(test)]
mod tests {
    use super::super::to_vec;
    use super::*;

    /// Reads an encoded time.
    fn parse(der: &[u8]) -> Result<Time, Error> {
        Time::read(&mut Reader::new(der))
    }

    /// Encodes `tag` + text.
    fn tlv(tag: u8, s: &str) -> Vec<u8> {
        let mut v = vec![tag, s.len() as u8];
        v.extend(s.as_bytes());
        v
    }

    #[test]
    fn known_values() {
        assert_eq!(parse(&tlv(0x17, "700101000000Z")).unwrap().unix(), 0);
        assert_eq!(
            parse(&tlv(0x17, "491231235959Z")).unwrap().to_string(),
            "2049-12-31T23:59:59Z"
        );
        assert_eq!(
            parse(&tlv(0x17, "500101000000Z")).unwrap().to_string(),
            "1950-01-01T00:00:00Z"
        );
        assert_eq!(
            parse(&tlv(0x18, "20240229120000Z")).unwrap().unix(),
            1_709_208_000
        );
        assert_eq!(
            parse(&tlv(0x18, "99991231235959Z")).unwrap().unix(),
            MAX_SECONDS
        );
        assert_eq!(
            parse(&tlv(0x18, "00000101000000Z")).unwrap().unix(),
            MIN_SECONDS
        );
    }

    #[test]
    fn rejected_forms() {
        for (tag, s) in [
            (0x17, "7001010000Z"),       // no seconds
            (0x17, "700101000000+0100"), // offset
            (0x17, "700101000000"),      // no Z
            (0x17, "701301000000Z"),     // month 13
            (0x17, "700230000000Z"),     // 30 February
            (0x17, "700101240000Z"),     // 24 h
            (0x17, "700101006000Z"),     // minute 60
            (0x17, "700101000060Z"),     // leap second
            (0x17, "7a0101000000Z"),     // non-numeric
            (0x18, "20230229000000Z"),   // 2023 not a leap year
            (0x18, "21000229000000Z"),   // 2100 not a leap year
            (0x18, "20240101000000.5Z"), // fraction
            (0x18, "202401010000Z"),     // no seconds
            (0x18, "20240101000000z"),   // lowercase z
        ] {
            assert!(
                matches!(
                    parse(&tlv(tag, s)),
                    Err(Error::Asn1 {
                        kind: Asn1Error::InvalidTime,
                        ..
                    })
                ),
                "{s}"
            );
        }
        assert!(parse(&tlv(0x04, "700101000000Z")).is_err());
        assert!(parse(&tlv(0x18, "20000229000000Z")).is_ok());
    }

    #[test]
    fn encoding_and_round_trip() {
        let t = parse(&tlv(0x17, "261126120000Z")).unwrap();
        assert_eq!(
            to_vec(&t.encode_rfc5280()).unwrap(),
            tlv(0x17, "261126120000Z")
        );
        assert_eq!(
            to_vec(&t.generalized_time()).unwrap(),
            tlv(0x18, "20261126120000Z")
        );
        let t = parse(&tlv(0x18, "20500101000000Z")).unwrap();
        assert_eq!(
            to_vec(&t.encode_rfc5280()).unwrap(),
            tlv(0x18, "20500101000000Z")
        );
        assert!(t.utc_time().is_err());
        let mut s = MIN_SECONDS;
        while s <= MAX_SECONDS {
            let t = Time::from_unix(s).unwrap();
            assert_eq!(Time::from_datetime(&t.to_datetime()).unwrap(), t);
            let back = parse(&to_vec(&t.generalized_time()).unwrap()).unwrap();
            assert_eq!(back, t);
            s += 86_400 * 37 + 3_671;
        }
        assert!(Time::from_unix(MAX_SECONDS + 1).is_err());
        assert!(Time::from_unix(MIN_SECONDS - 1).is_err());
    }
}
