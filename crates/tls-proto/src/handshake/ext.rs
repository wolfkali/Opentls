//! TLS extensions (RFC 8446 §4.2, RFC 6066, RFC 7301, RFC 8449,
//! RFC 7627, RFC 5746).
//!
//! [`Extensions`] keeps the list in wire order (re-encoding
//! is therefore identical byte for byte) and refuses duplicates
//! (`illegal_parameter`). The functions of this module decode the content
//! of a given extension, with its bounds; unknown extensions
//! are kept and ignored by the caller.
//!
//! Validation: this module's tests; RFC 8448 extensions
//! (`tests/rfc8448.rs`).

use crate::Error;
use crate::codec::{LenPrefix, Reader, Writer};
use std::borrow::Cow;

/// Extension types used by the stack.
pub mod typ {
    /// `server_name` (RFC 6066).
    pub const SERVER_NAME: u16 = 0;
    /// `max_fragment_length` (RFC 6066 §4).
    pub const MAX_FRAGMENT_LENGTH: u16 = 1;
    /// `status_request` (stapled OCSP).
    pub const STATUS_REQUEST: u16 = 5;
    /// `supported_groups`.
    pub const SUPPORTED_GROUPS: u16 = 10;
    /// `ec_point_formats` (TLS 1.2).
    pub const EC_POINT_FORMATS: u16 = 11;
    /// `signature_algorithms`.
    pub const SIGNATURE_ALGORITHMS: u16 = 13;
    /// `application_layer_protocol_negotiation` (RFC 7301).
    pub const ALPN: u16 = 16;
    /// `signed_certificate_timestamp` (RFC 6962 §3.3.1).
    pub const SIGNED_CERTIFICATE_TIMESTAMP: u16 = 18;
    /// `client_certificate_type` (RFC 7250).
    pub const CLIENT_CERTIFICATE_TYPE: u16 = 19;
    /// `server_certificate_type` (RFC 7250).
    pub const SERVER_CERTIFICATE_TYPE: u16 = 20;
    /// `extended_master_secret` (RFC 7627).
    pub const EXTENDED_MASTER_SECRET: u16 = 23;
    /// `record_size_limit` (RFC 8449).
    pub const RECORD_SIZE_LIMIT: u16 = 28;
    /// `delegated_credential` (RFC 9345 §4.1.1).
    pub const DELEGATED_CREDENTIAL: u16 = 34;
    /// `session_ticket` (TLS 1.2, RFC 5077).
    pub const SESSION_TICKET: u16 = 35;
    /// `pre_shared_key`.
    pub const PRE_SHARED_KEY: u16 = 41;
    /// `early_data` (0-RTT: never accepted).
    pub const EARLY_DATA: u16 = 42;
    /// `supported_versions`.
    pub const SUPPORTED_VERSIONS: u16 = 43;
    /// `cookie`.
    pub const COOKIE: u16 = 44;
    /// `psk_key_exchange_modes`.
    pub const PSK_KEY_EXCHANGE_MODES: u16 = 45;
    /// `certificate_authorities`.
    pub const CERTIFICATE_AUTHORITIES: u16 = 47;
    /// `post_handshake_auth` (RFC 8446 §4.2.6, empty).
    pub const POST_HANDSHAKE_AUTH: u16 = 49;
    /// `key_share`.
    pub const KEY_SHARE: u16 = 51;
    /// `connection_id` (RFC 9146 §3, DTLS only).
    pub const CONNECTION_ID: u16 = 54;
    /// `renegotiation_info` (RFC 5746: signals only the refusal).
    pub const RENEGOTIATION_INFO: u16 = 0xff01;
}

/// PSK mode `psk_dhe_ke` (the only one accepted; `psk_ke` = 0 is refused).
pub const PSK_DHE_KE: u8 = 1;

/// Ordered list of extensions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extensions<'a> {
    /// `(type, content)` in wire order.
    list: Vec<(u16, Cow<'a, [u8]>)>,
}

impl<'a> Extensions<'a> {
    /// Empty list.
    #[must_use]
    pub const fn new() -> Self {
        Self { list: Vec::new() }
    }

    /// Decodes an `Extension extensions<0..2^16-1>` block.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed block, `illegal_parameter` for a
    /// duplicate.
    pub fn decode(r: &mut Reader<'a>) -> Result<Self, Error> {
        let mut block = r.sub(LenPrefix::U16, 0, 0xffff)?;
        let mut out = Self::new();
        while !block.is_empty() {
            let t = block.u16()?;
            let data = block.bytes(LenPrefix::U16, 0, 0xffff)?;
            out.insert(t, Cow::Borrowed(data))?;
        }
        Ok(out)
    }

    /// Adds an extension, refusing duplicates.
    fn insert(&mut self, t: u16, data: Cow<'a, [u8]>) -> Result<(), Error> {
        if self.contains(t) {
            return Err(Error::illegal("duplicate extension"));
        }
        self.list.push((t, data));
        Ok(())
    }

    /// Adds the extension `t` whose content is written by `f`.
    ///
    /// # Errors
    ///
    /// Error from `f`; `illegal_parameter` for a duplicate.
    pub fn push_with(
        &mut self,
        t: u16,
        f: impl FnOnce(&mut Writer<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut data = Vec::new();
        f(&mut Writer::new(&mut data))?;
        self.insert(t, Cow::Owned(data))
    }

    /// Adds the empty extension `t`.
    ///
    /// # Errors
    ///
    /// `illegal_parameter` for a duplicate.
    pub fn push_empty(&mut self, t: u16) -> Result<(), Error> {
        self.insert(t, Cow::Owned(Vec::new()))
    }

    /// Content of the extension `t`, if it is present.
    #[must_use]
    pub fn get(&self, t: u16) -> Option<&[u8]> {
        self.list
            .iter()
            .find(|(k, _)| *k == t)
            .map(|(_, d)| d.as_ref())
    }

    /// Is the extension `t` present?
    #[must_use]
    pub fn contains(&self, t: u16) -> bool {
        self.list.iter().any(|(k, _)| *k == t)
    }

    /// Types present, in order.
    pub fn types(&self) -> impl Iterator<Item = u16> + '_ {
        self.list.iter().map(|(k, _)| *k)
    }

    /// Type of the last extension.
    #[must_use]
    pub fn last_type(&self) -> Option<u16> {
        self.list.last().map(|(k, _)| *k)
    }

    /// Refuses any extension outside `allowed` (`unsupported_extension`):
    /// responses from the peer, which may contain only what was offered.
    ///
    /// # Errors
    ///
    /// `unsupported_extension` for an extension that is not accepted.
    pub fn check_only(&self, allowed: &[u16]) -> Result<(), Error> {
        if self.types().all(|t| allowed.contains(&t)) {
            Ok(())
        } else {
            Err(Error::protocol(
                crate::alert::AlertDescription::UnsupportedExtension,
                "unsolicited extension",
            ))
        }
    }

    /// Encodes the extensions block (16-bit prefix).
    ///
    /// # Errors
    ///
    /// `internal_error` if the block exceeds 2^16 − 1 bytes.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.nested(LenPrefix::U16, |w| {
            for (t, d) in &self.list {
                w.u16(*t);
                w.vec(LenPrefix::U16, d)?;
            }
            Ok(())
        })
    }
}

/// Extension whose content must be empty.
///
/// # Errors
///
/// `decode_error` otherwise.
pub fn expect_empty(data: &[u8]) -> Result<(), Error> {
    if data.is_empty() {
        Ok(())
    } else {
        Err(Error::decode("non-empty extension"))
    }
}

/// List of 16-bit integers prefixed by `prefix` (at least one element).
///
/// # Errors
///
/// `decode_error` for an empty list, one of odd length or badly bounded.
pub fn u16_list(data: &[u8], prefix: LenPrefix) -> Result<Vec<u16>, Error> {
    let mut r = Reader::new(data);
    let mut l = r.sub(prefix, 2, prefix.max())?;
    r.finish()?;
    if l.remaining() % 2 != 0 {
        return Err(Error::decode("list of odd length"));
    }
    let mut out = Vec::with_capacity(l.remaining() / 2);
    while !l.is_empty() {
        out.push(l.u16()?);
    }
    Ok(out)
}

/// Writes a list of 16-bit integers prefixed by `prefix`.
///
/// # Errors
///
/// `internal_error` if the list is too long.
pub fn write_u16_list(w: &mut Writer<'_>, prefix: LenPrefix, items: &[u16]) -> Result<(), Error> {
    w.nested(prefix, |w| {
        for v in items {
            w.u16(*v);
        }
        Ok(())
    })
}

/// Is this a DNS host name acceptable for SNI (RFC 6066 §3: ASCII,
/// without a trailing dot and not an IP literal)?
#[must_use]
pub fn is_valid_host_name(name: &[u8]) -> bool {
    let labels_ok = name.split(|&b| b == b'.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
            && l.first() != Some(&b'-')
            && l.last() != Some(&b'-')
    });
    let all_numeric = name.iter().all(|&b| b.is_ascii_digit() || b == b'.');
    !name.is_empty() && name.len() <= 253 && labels_ok && !all_numeric
}

/// Client `server_name`: a single `host_name`, valid DNS name.
///
/// # Errors
///
/// `decode_error` for a malformed list; `illegal_parameter` for an
/// invalid name or several names.
pub fn server_name(data: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(data);
    let mut list = r.sub(LenPrefix::U16, 1, 0xffff)?;
    r.finish()?;
    let mut host = None;
    while !list.is_empty() {
        let name_type = list.u8()?;
        let name = list.bytes(LenPrefix::U16, 1, 0xffff)?;
        if name_type == 0 {
            if host.is_some() {
                return Err(Error::illegal("several SNI host names"));
            }
            host = Some(name);
        }
    }
    let host = host.ok_or(Error::illegal("SNI without host_name"))?;
    if !is_valid_host_name(host) {
        return Err(Error::illegal("invalid SNI host name"));
    }
    Ok(host)
}

/// Writes `server_name` for `host`.
///
/// # Errors
///
/// `internal_error` for a name too long.
pub fn write_server_name(w: &mut Writer<'_>, host: &[u8]) -> Result<(), Error> {
    w.nested(LenPrefix::U16, |w| {
        w.u8(0);
        w.vec(LenPrefix::U16, host)
    })
}

/// `ClientHello` `key_share`: `(group, share)`; duplicate groups
/// refused.
///
/// # Errors
///
/// `decode_error` for a malformed list; `illegal_parameter` for a
/// duplicate group.
pub fn key_share_client(data: &[u8]) -> Result<Vec<(u16, &[u8])>, Error> {
    let mut r = Reader::new(data);
    let mut list = r.sub(LenPrefix::U16, 0, 0xffff)?;
    r.finish()?;
    let mut out: Vec<(u16, &[u8])> = Vec::new();
    while !list.is_empty() {
        let g = list.u16()?;
        let k = list.bytes(LenPrefix::U16, 1, 0xffff)?;
        if out.iter().any(|(x, _)| *x == g) {
            return Err(Error::illegal("duplicate key share"));
        }
        out.push((g, k));
    }
    Ok(out)
}

/// `ServerHello` `key_share`: a single share.
///
/// # Errors
///
/// `decode_error` for malformed content.
pub fn key_share_server(data: &[u8]) -> Result<(u16, &[u8]), Error> {
    let mut r = Reader::new(data);
    let g = r.u16()?;
    let k = r.bytes(LenPrefix::U16, 1, 0xffff)?;
    r.finish()?;
    Ok((g, k))
}

/// `HelloRetryRequest` `key_share`: the requested group.
///
/// # Errors
///
/// `decode_error` for malformed content.
pub fn key_share_hrr(data: &[u8]) -> Result<u16, Error> {
    let mut r = Reader::new(data);
    let g = r.u16()?;
    r.finish()?;
    Ok(g)
}

/// Writes a list of key shares (`ClientHello`).
///
/// # Errors
///
/// `internal_error` for a list too long.
pub fn write_key_shares(w: &mut Writer<'_>, shares: &[(u16, &[u8])]) -> Result<(), Error> {
    w.nested(LenPrefix::U16, |w| {
        for (g, k) in shares {
            w.u16(*g);
            w.vec(LenPrefix::U16, k)?;
        }
        Ok(())
    })
}

/// Client `supported_versions`.
///
/// # Errors
///
/// `decode_error` for a malformed list.
pub fn supported_versions_client(data: &[u8]) -> Result<Vec<u16>, Error> {
    u16_list(data, LenPrefix::U8)
}

/// Server `supported_versions`: a single version.
///
/// # Errors
///
/// `decode_error` for malformed content.
pub fn supported_version_server(data: &[u8]) -> Result<u16, Error> {
    let mut r = Reader::new(data);
    let v = r.u16()?;
    r.finish()?;
    Ok(v)
}

/// ALPN list (at least one protocol, non-empty names).
///
/// # Errors
///
/// `decode_error` for a malformed list.
pub fn alpn(data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut r = Reader::new(data);
    let mut list = r.sub(LenPrefix::U16, 2, 0xffff)?;
    r.finish()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        out.push(list.bytes(LenPrefix::U8, 1, 0xff)?);
    }
    Ok(out)
}

/// Writes an ALPN list.
///
/// # Errors
///
/// `internal_error` for an empty or too long name.
pub fn write_alpn(w: &mut Writer<'_>, protocols: &[&[u8]]) -> Result<(), Error> {
    w.nested(LenPrefix::U16, |w| {
        for p in protocols {
            if p.is_empty() {
                return Err(Error::internal("empty ALPN protocol"));
            }
            w.vec(LenPrefix::U8, p)?;
        }
        Ok(())
    })
}

/// `psk_key_exchange_modes`: list of modes.
///
/// # Errors
///
/// `decode_error` for a malformed list.
pub fn psk_modes(data: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(data);
    let m = r.bytes(LenPrefix::U8, 1, 0xff)?;
    r.finish()?;
    Ok(m)
}

/// PSKs offered by the client (`pre_shared_key`, RFC 8446 §4.2.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedPsks<'a> {
    /// `(identity, obfuscated age)`.
    pub identities: Vec<(&'a [u8], u32)>,
    /// Binders, in the same order.
    pub binders: Vec<&'a [u8]>,
    /// Size of the binders vector, prefix included (to truncate the
    /// `ClientHello` before computing the binders).
    pub binders_len: usize,
}

/// Client `pre_shared_key`.
///
/// # Errors
///
/// `decode_error` for malformed content; `illegal_parameter` if the
/// numbers of identities and binders differ.
pub fn pre_shared_key_client(data: &[u8]) -> Result<OfferedPsks<'_>, Error> {
    let mut r = Reader::new(data);
    let mut ids = r.sub(LenPrefix::U16, 7, 0xffff)?;
    let binders_len = r.remaining();
    let mut bs = r.sub(LenPrefix::U16, 33, 0xffff)?;
    r.finish()?;
    let mut identities = Vec::new();
    while !ids.is_empty() {
        let id = ids.bytes(LenPrefix::U16, 1, 0xffff)?;
        identities.push((id, ids.u32()?));
    }
    let mut binders = Vec::new();
    while !bs.is_empty() {
        binders.push(bs.bytes(LenPrefix::U8, 32, 0xff)?);
    }
    if binders.len() != identities.len() {
        return Err(Error::illegal(
            "different numbers of PSK identities and binders",
        ));
    }
    Ok(OfferedPsks {
        identities,
        binders,
        binders_len,
    })
}

/// Server `pre_shared_key`: index of the selected identity.
///
/// # Errors
///
/// `decode_error` for malformed content.
pub fn pre_shared_key_server(data: &[u8]) -> Result<u16, Error> {
    let mut r = Reader::new(data);
    let i = r.u16()?;
    r.finish()?;
    Ok(i)
}

/// `cookie` (non-empty).
///
/// # Errors
///
/// `decode_error` for malformed content.
pub fn cookie(data: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(data);
    let c = r.bytes(LenPrefix::U16, 1, 0xffff)?;
    r.finish()?;
    Ok(c)
}

/// `connection_id` (RFC 9146 §3): `opaque cid<0..2^8-1>`.
///
/// # Errors
///
/// `decode_error` for malformed content.
pub fn connection_id(data: &[u8]) -> Result<&[u8], Error> {
    let mut r = Reader::new(data);
    let cid = r.bytes(LenPrefix::U8, 0, 255)?;
    r.finish()?;
    Ok(cid)
}

/// `record_size_limit` (at least 64, RFC 8449 §4).
///
/// # Errors
///
/// `decode_error` for malformed content, `illegal_parameter` for a
/// limit below 64.
pub fn record_size_limit(data: &[u8]) -> Result<u16, Error> {
    let mut r = Reader::new(data);
    let v = r.u16()?;
    r.finish()?;
    if v < 64 {
        return Err(Error::illegal("record_size_limit below 64"));
    }
    Ok(v)
}

/// `max_fragment_length` (RFC 6066 §4): one code byte.
///
/// # Errors
///
/// `decode_error` for malformed content, `illegal_parameter` for a code
/// other than 1 to 4.
pub fn max_fragment_length(data: &[u8]) -> Result<crate::config::MaxFragmentLength, Error> {
    let mut r = Reader::new(data);
    let v = r.u8()?;
    r.finish()?;
    crate::config::MaxFragmentLength::from_code(v)
        .ok_or(Error::illegal("invalid max_fragment_length code"))
}

/// Content of a `DistinguishedName authorities<3..2^16-1>` list (length
/// prefix already removed: TLS 1.2 `CertificateRequest` field), each name
/// `opaque DistinguishedName<1..2^16-1>` (RFC 8446 §4.2.4, RFC 5246
/// §7.4.4); the names are not interpreted.
///
/// # Errors
///
/// `decode_error` for malformed content.
pub fn distinguished_names(list: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut r = Reader::new(list);
    let mut out = Vec::new();
    while !r.is_empty() {
        out.push(r.bytes(LenPrefix::U16, 1, 0xffff)?);
    }
    Ok(out)
}

/// `certificate_authorities` extension (RFC 8446 §4.2.4): at least one
/// name.
///
/// # Errors
///
/// `decode_error` for malformed content or an empty list.
pub fn certificate_authorities(data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut r = Reader::new(data);
    let list = r.bytes(LenPrefix::U16, 3, 0xffff)?;
    r.finish()?;
    distinguished_names(list)
}

/// Writes the names `names` as a list of `DistinguishedName` (each with
/// its 16-bit length, without the list prefix).
///
/// # Errors
///
/// `internal_error` for a name too long.
pub fn write_distinguished_names(w: &mut Writer<'_>, names: &[Vec<u8>]) -> Result<(), Error> {
    for n in names {
        w.vec(LenPrefix::U16, n)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9846 §4.3: data after an extension's structure gives
    /// `decode_error`.
    #[test]
    fn trailing_extension_data_is_a_decode_error() {
        use crate::alert::AlertDescription::DecodeError;
        let cases: [Result<(), Error>; 8] = [
            supported_version_server(&[3, 4, 0]).map(drop),
            supported_versions_client(&[2, 3, 4, 0]).map(drop),
            key_share_server(&[0, 0x1d, 0, 1, 9, 0]).map(drop),
            key_share_hrr(&[0, 0x1d, 0]).map(drop),
            psk_modes(&[1, 1, 0]).map(drop),
            alpn(&[0, 3, 2, b'h', b'2', 0]).map(drop),
            cookie(&[0, 1, 7, 0]).map(drop),
            u16_list(&[0, 2, 0, 0x1d, 0], LenPrefix::U16).map(drop),
        ];
        for r in cases {
            assert_eq!(r.unwrap_err().alert(), Some(DecodeError));
        }
        assert_eq!(supported_version_server(&[3, 4]).unwrap(), 0x0304);
    }

    #[test]
    fn distinguished_name_lists() {
        assert_eq!(
            certificate_authorities(&[0, 7, 0, 2, 0x30, 0, 0, 1, 0x31]).unwrap(),
            vec![&[0x30, 0][..], &[0x31][..]]
        );
        assert!(certificate_authorities(&[0, 0]).is_err());
        assert!(certificate_authorities(&[0, 3, 0, 0, 1]).is_err());
        assert!(distinguished_names(&[0, 5, 1]).is_err());
        assert!(distinguished_names(&[]).unwrap().is_empty());
        let mut out = Vec::new();
        write_distinguished_names(&mut Writer::new(&mut out), &[vec![0x30, 0], vec![0x31]])
            .unwrap();
        assert_eq!(out, [0, 2, 0x30, 0, 0, 1, 0x31]);
    }

    #[test]
    fn list_round_trip_and_duplicates() {
        let mut e = Extensions::new();
        e.push_with(typ::SUPPORTED_VERSIONS, |w| {
            write_u16_list(w, LenPrefix::U8, &[0x0304])
        })
        .unwrap();
        e.push_empty(49).unwrap();
        assert!(e.push_empty(49).is_err());
        let mut out = Vec::new();
        e.encode(&mut Writer::new(&mut out)).unwrap();
        assert_eq!(out, [0, 11, 0, 43, 0, 3, 2, 3, 4, 0, 49, 0, 0]);
        let mut r = Reader::new(&out);
        let d = Extensions::decode(&mut r).unwrap();
        assert_eq!(d, e);
        assert_eq!(d.last_type(), Some(49));
        assert_eq!(
            supported_versions_client(d.get(typ::SUPPORTED_VERSIONS).unwrap()).unwrap(),
            [0x0304]
        );
        assert!(d.check_only(&[typ::SUPPORTED_VERSIONS]).is_err());
        let dup = [0, 8, 0, 49, 0, 0, 0, 49, 0, 0];
        assert!(Extensions::decode(&mut Reader::new(&dup)).is_err());
    }

    #[test]
    fn connection_id_extension() {
        assert_eq!(connection_id(&[0]).unwrap(), &[] as &[u8]);
        assert_eq!(connection_id(&[2, 7, 8]).unwrap(), &[7, 8]);
        assert!(connection_id(&[]).is_err());
        assert!(connection_id(&[2, 7]).is_err());
        assert!(connection_id(&[1, 7, 8]).is_err());
    }

    #[test]
    fn sni_rules() {
        let mut out = Vec::new();
        write_server_name(&mut Writer::new(&mut out), b"example.com").unwrap();
        assert_eq!(server_name(&out).unwrap(), b"example.com");
        for bad in [
            &b"10.0.0.1"[..],
            b"a..b",
            b"-a.com",
            b"exa mple",
            b"x.",
            b"",
        ] {
            assert!(!is_valid_host_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn key_shares_and_psk() {
        let mut out = Vec::new();
        write_key_shares(
            &mut Writer::new(&mut out),
            &[(0x1d, &[1; 32]), (0x17, &[4; 65])],
        )
        .unwrap();
        let ks = key_share_client(&out).unwrap();
        assert_eq!(ks.len(), 2);
        assert_eq!(ks[1].0, 0x17);
        let mut dup = Vec::new();
        write_key_shares(
            &mut Writer::new(&mut dup),
            &[(0x1d, &[1; 32]), (0x1d, &[2; 32])],
        )
        .unwrap();
        assert!(key_share_client(&dup).is_err());

        // One identity, one 32-byte binder.
        let mut psk = Vec::new();
        let mut w = Writer::new(&mut psk);
        w.nested(LenPrefix::U16, |w| {
            w.vec(LenPrefix::U16, b"ticket")?;
            w.u32(7);
            Ok(())
        })
        .unwrap();
        w.nested(LenPrefix::U16, |w| w.vec(LenPrefix::U8, &[9; 32]))
            .unwrap();
        let p = pre_shared_key_client(&psk).unwrap();
        assert_eq!(p.identities, [(&b"ticket"[..], 7)]);
        assert_eq!(p.binders_len, 2 + 33);
        assert!(record_size_limit(&[0, 63]).is_err());
        assert_eq!(alpn(&[0, 3, 2, b'h', b'2']).unwrap(), [b"h2"]);
        assert!(alpn(&[0, 1, 0]).is_err());
    }
}
