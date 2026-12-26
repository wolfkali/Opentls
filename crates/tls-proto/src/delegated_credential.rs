//! Delegated Credentials for TLS 1.3 (RFC 9345, decisions.md §1.35).
//!
//! A delegated credential (DC) is a short-lived key pair, signed by the key
//! of an X.509 end-entity certificate, that signs the handshake
//! (`CertificateVerify`) in place of the certificate key. TLS 1.3 only.
//!
//! - Structures (RFC 9345 §4): [`DelegatedCredential`] holds the
//!   `Credential` (`valid_time`, `dc_cert_verify_algorithm`,
//!   `ASN1_subjectPublicKeyInfo`), the `algorithm` of its signature and the
//!   signature itself, made by the certificate key over 64 spaces, the
//!   context string (`"TLS, server delegated credentials"` or
//!   `"TLS, client delegated credentials"`), a zero byte, the DER
//!   end-entity certificate, the encoded `Credential` and the `algorithm`
//!   ([`DelegatedCredential::signed_content`]).
//! - Certificate (§4.2): the end-entity certificate must carry the
//!   non-critical `DelegationUsage` extension ([`DELEGATION_USAGE`],
//!   `1.3.6.1.4.1.44363.44`, value `NULL`) and the `digitalSignature` key
//!   usage.
//! - Issuance: [`issue`] builds and signs a DC with the certificate key, at
//!   most [`MAX_VALIDITY`] (7 days) and never past the certificate's
//!   `notAfter`.
//! - Validation (§4.1.3, [`verify`]): current time before the expiry
//!   (`notBefore + valid_time`), expiry at most 7 days ahead and not past
//!   the certificate's `notAfter`, `dc_cert_verify_algorithm` among the
//!   schemes advertised in our `delegated_credential` extension, `algorithm`
//!   among our `signature_algorithms`, certificate conditions of §4.2,
//!   signature by the end-entity key. Any failure: `illegal_parameter`
//!   (§4.1.3); the `CertificateVerify` scheme must then equal
//!   `dc_cert_verify_algorithm` (`illegal_parameter` otherwise).
//! - Negotiation (§4.1.1, §4.1.2): the client opts in with
//!   `ClientConfig::with_delegated_credentials` (extension
//!   `delegated_credential`, 34, in the `ClientHello`), the server presents
//!   a DC attached to its certificate (`CertifiedKey::with_delegated_credential`)
//!   in the end-entity `CertificateEntry` when the client offered a
//!   matching scheme. For client authentication the server opts in with
//!   `ServerConfig::with_client_delegated_credentials` (extension in the
//!   `CertificateRequest`, in-handshake only, not post-handshake). A DC
//!   received without having been offered: `unexpected_message`; in another
//!   entry than the end-entity one: `illegal_parameter`.
//!
//! The `rsa_pss_rsae_*` schemes are refused as `dc_cert_verify_algorithm`
//! (§4: a DC RSA key must be `id-RSASSA-PSS`); so are the RSASSA-PKCS1-v1_5
//! composites, which cannot sign a `CertificateVerify`.
//!
//! **Experimental FN-DSA** (decisions.md §1.36, provisional code points
//! `0xFE20` / `0xFE21`): same opt-in as a handshake signature. An FN-DSA
//! `dc_cert_verify_algorithm` is accepted only when listed explicitly in
//! the `delegated_credential` schemes (`with_delegated_credentials`,
//! `with_client_delegated_credentials`, never by default), an FN-DSA
//! `algorithm` (FN-DSA certificate key) only when listed in the
//! `signature_algorithms` (the chain itself needing
//! `WebPkiVerifier::experimental_fn_dsa`); a server presents such a
//! credential only to a peer that listed the scheme, and falls back to the
//! certificate key otherwise.
//!
//! Validation: this module's tests, `tests/delegated_credentials.rs`.

use crate::Error;
use crate::codec::{LenPrefix, Reader, Writer};
use crate::sigs::SignatureScheme;
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::oid::Oid;
use pki_x509::extension::KeyUsage;

/// `id-pe-delegationUsage` (RFC 9345 §4.2, `1.3.6.1.4.1.44363.44`).
pub const DELEGATION_USAGE: Oid = Oid::from_dotted("1.3.6.1.4.1.44363.44");

/// Maximum validity period of a delegated credential, in seconds (7 days,
/// RFC 9345 §4.1.3 default).
pub const MAX_VALIDITY: u64 = 7 * 24 * 3600;

/// Side that the delegated credential authenticates (selects the context
/// string of the signature, RFC 9345 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Server authentication (`"TLS, server delegated credentials"`).
    Server,
    /// Client authentication (`"TLS, client delegated credentials"`).
    Client,
}

impl Role {
    /// Context string of the signature.
    const fn context(self) -> &'static [u8] {
        match self {
            Self::Server => b"TLS, server delegated credentials",
            Self::Client => b"TLS, client delegated credentials",
        }
    }
}

/// `DelegatedCredential` (RFC 9345 §4). Scheme fields keep their raw wire
/// value: an unknown scheme makes the credential invalid, not malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedCredential {
    /// `cred.valid_time`: seconds after the certificate's `notBefore` at
    /// which the credential expires.
    pub valid_time: u32,
    /// `cred.dc_cert_verify_algorithm`: scheme of the `CertificateVerify`
    /// signed with the credential key.
    pub dc_cert_verify_algorithm: u16,
    /// `cred.ASN1_subjectPublicKeyInfo`: DER credential public key.
    pub spki: Vec<u8>,
    /// `algorithm`: scheme of the signature by the certificate key.
    pub algorithm: u16,
    /// `signature` (certificate key).
    pub signature: Vec<u8>,
}

impl DelegatedCredential {
    /// Decodes a `DelegatedCredential` (content of the extension in a
    /// `CertificateEntry`).
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed structure (lengths `<1..2^24-1>` for
    /// the key, `<1..2^16-1>` for the signature, trailing bytes).
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(data);
        let valid_time = r.u32()?;
        let dc_cert_verify_algorithm = r.u16()?;
        let spki = r.bytes(LenPrefix::U24, 1, 0xff_ffff)?.to_vec();
        let algorithm = r.u16()?;
        let signature = r.bytes(LenPrefix::U16, 1, 0xffff)?.to_vec();
        r.finish()?;
        Ok(Self {
            valid_time,
            dc_cert_verify_algorithm,
            spki,
            algorithm,
            signature,
        })
    }

    /// Encodes the `Credential` part (`cred`).
    ///
    /// # Errors
    ///
    /// `internal_error` for an empty or oversized key.
    pub fn credential_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.spki.is_empty() {
            return Err(Error::internal("empty delegated credential key"));
        }
        let mut out = Vec::with_capacity(9 + self.spki.len());
        let mut w = Writer::new(&mut out);
        w.u32(self.valid_time);
        w.u16(self.dc_cert_verify_algorithm);
        w.vec(LenPrefix::U24, &self.spki)?;
        Ok(out)
    }

    /// Encodes the whole `DelegatedCredential`.
    ///
    /// # Errors
    ///
    /// `internal_error` for an empty or oversized field.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.signature.is_empty() {
            return Err(Error::internal("empty delegated credential signature"));
        }
        let mut out = self.credential_bytes()?;
        let mut w = Writer::new(&mut out);
        w.u16(self.algorithm);
        w.vec(LenPrefix::U16, &self.signature)?;
        Ok(out)
    }

    /// Content signed by the certificate key (RFC 9345 §4): 64 spaces, the
    /// context string of `role`, a zero byte, the DER end-entity
    /// certificate `end_entity`, `cred`, then `algorithm`.
    ///
    /// # Errors
    ///
    /// Like [`Self::credential_bytes`].
    pub fn signed_content(&self, role: Role, end_entity: &[u8]) -> Result<Vec<u8>, Error> {
        let cred = self.credential_bytes()?;
        let ctx = role.context();
        let mut m = Vec::with_capacity(64 + ctx.len() + 1 + end_entity.len() + cred.len() + 2);
        m.resize(64, 0x20);
        m.extend_from_slice(ctx);
        m.push(0);
        m.extend_from_slice(end_entity);
        m.extend_from_slice(&cred);
        m.extend_from_slice(&self.algorithm.to_be_bytes());
        Ok(m)
    }

    /// Expiry time (Unix seconds) for a certificate whose `notBefore` is
    /// `not_before` (Unix seconds).
    #[must_use]
    pub fn expiry(&self, not_before: i64) -> i64 {
        not_before.saturating_add(i64::from(self.valid_time))
    }
}

/// Parameters of [`issue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationParams {
    /// Side the credential authenticates.
    pub role: Role,
    /// Scheme of the signature by the certificate key (`algorithm`); must
    /// suit the certificate key.
    pub algorithm: SignatureScheme,
    /// Scheme the credential key will use in `CertificateVerify`
    /// (`dc_cert_verify_algorithm`); must suit the credential key.
    pub dc_cert_verify_algorithm: SignatureScheme,
    /// Issuance time (Unix seconds).
    pub now: u64,
    /// Lifetime from `now`, in seconds (at most [`MAX_VALIDITY`]).
    pub lifetime: u64,
}

/// Builds and signs a delegated credential for the credential public key
/// `dc_public` with the end-entity certificate `end_entity` (DER) and its
/// private key `cert_key` (RFC 9345 §4).
///
/// # Errors
///
/// [`Error::InvalidConfig`]: certificate unreadable or without
/// `DelegationUsage` / `digitalSignature`, `cert_key` not the certificate's
/// key, scheme unsuited to its key or refused for credentials
/// (`rsa_pss_rsae_*`, PKCS#1 v1.5 composites), lifetime over
/// [`MAX_VALIDITY`], `now` before `notBefore` or expiry past `notAfter`;
/// `internal_error` if signing fails.
pub fn issue(
    end_entity: &[u8],
    cert_key: &PrivateKey,
    dc_public: &PublicKey,
    params: &DelegationParams,
) -> Result<DelegatedCredential, Error> {
    let cert = pki_x509::Certificate::parse(end_entity)
        .map_err(|_| Error::InvalidConfig("unreadable delegation certificate"))?;
    if !delegation_allowed(&cert) {
        return Err(Error::InvalidConfig(
            "certificate without DelegationUsage or digitalSignature (RFC 9345 §4.2)",
        ));
    }
    let cert_public = cert
        .public_key()
        .map_err(|_| Error::InvalidConfig("unsupported certificate key"))?;
    let same = matches!(
        (cert_public.key_bytes(), cert_key.public_key().key_bytes()),
        (Ok(a), Ok(b)) if a == b
    );
    if !same {
        return Err(Error::KeyMismatch);
    }
    if !params.algorithm.matches_key(&cert_public) {
        return Err(Error::InvalidConfig(
            "delegated credential: algorithm unsuited to the certificate key",
        ));
    }
    if !dc_scheme_allowed(params.dc_cert_verify_algorithm)
        || !params.dc_cert_verify_algorithm.matches_key(dc_public)
    {
        return Err(Error::InvalidConfig(
            "delegated credential: dc_cert_verify_algorithm refused or unsuited to the key",
        ));
    }
    if params.lifetime == 0 || params.lifetime > MAX_VALIDITY {
        return Err(Error::InvalidConfig(
            "delegated credential: lifetime over 7 days (RFC 9345 §4.1.3)",
        ));
    }
    let now = i64::try_from(params.now)
        .map_err(|_| Error::InvalidConfig("delegated credential: invalid time"))?;
    let expiry = now.saturating_add(i64::try_from(params.lifetime).unwrap_or(i64::MAX));
    let not_before = cert.not_before.unix();
    if now < not_before || expiry > cert.not_after.unix() {
        return Err(Error::InvalidConfig(
            "delegated credential outside the certificate's validity",
        ));
    }
    let valid_time = u32::try_from(expiry.saturating_sub(not_before))
        .map_err(|_| Error::InvalidConfig("delegated credential: valid_time overflow"))?;
    let spki = dc_public
        .to_der()
        .map_err(|_| Error::InvalidConfig("delegated credential: unencodable key"))?;
    let mut dc = DelegatedCredential {
        valid_time,
        dc_cert_verify_algorithm: params.dc_cert_verify_algorithm.to_u16(),
        spki,
        algorithm: params.algorithm.to_u16(),
        signature: Vec::new(),
    };
    let content = dc.signed_content(params.role, end_entity)?;
    dc.signature = cert_key
        .sign(&params.algorithm.algorithm(), &content)
        .map_err(|_| Error::internal("delegated credential signing failed"))?;
    Ok(dc)
}

/// Lists accepted for a received credential: our `signature_algorithms`
/// (for `algorithm`) and our `delegated_credential` list (for
/// `dc_cert_verify_algorithm`), RFC 9345 §4.1.1–§4.1.3.
#[derive(Debug, Clone, Copy)]
pub struct Accepted<'a> {
    /// Schemes advertised in `signature_algorithms`.
    pub signature_algorithms: &'a [SignatureScheme],
    /// Schemes advertised in the `delegated_credential` extension.
    pub dc_algorithms: &'a [SignatureScheme],
}

/// Validated delegated credential: the key and scheme that must sign the
/// peer's `CertificateVerify`.
#[derive(Debug, Clone)]
pub struct Validated {
    /// Credential public key.
    pub public_key: PublicKey,
    /// Required `CertificateVerify` scheme (`dc_cert_verify_algorithm`).
    pub scheme: SignatureScheme,
}

/// Validates a received delegated credential (RFC 9345 §4.1.3) for the
/// end-entity certificate `end_entity` (DER) at `now` (Unix seconds).
///
/// # Errors
///
/// `illegal_parameter` for any invalid credential (§4.1.3): expired, valid
/// for more than 7 days or past the certificate, scheme not advertised or
/// refused, certificate without `DelegationUsage` / `digitalSignature`,
/// wrong signature, unreadable or unsuited key.
pub fn verify(
    dc: &DelegatedCredential,
    role: Role,
    end_entity: &[u8],
    now: u64,
    accepted: &Accepted<'_>,
) -> Result<Validated, Error> {
    let scheme = SignatureScheme::from_u16(dc.dc_cert_verify_algorithm)
        .filter(|s| dc_scheme_allowed(*s) && accepted.dc_algorithms.contains(s))
        .ok_or(invalid("dc_cert_verify_algorithm not offered or refused"))?;
    let algorithm = SignatureScheme::from_u16(dc.algorithm)
        .filter(|s| accepted.signature_algorithms.contains(s))
        .ok_or(invalid("delegated credential algorithm not offered"))?;
    let cert = pki_x509::Certificate::parse(end_entity)
        .map_err(|_| invalid("unreadable delegation certificate"))?;
    let now = i64::try_from(now).unwrap_or(i64::MAX);
    let not_before = cert.not_before.unix();
    let expiry = dc.expiry(not_before);
    if now < not_before || now >= expiry {
        return Err(invalid("expired delegated credential"));
    }
    let max = i64::try_from(MAX_VALIDITY).unwrap_or(i64::MAX);
    if expiry > now.saturating_add(max) {
        return Err(invalid("delegated credential valid for more than 7 days"));
    }
    if expiry > cert.not_after.unix() {
        return Err(invalid("delegated credential outlives its certificate"));
    }
    if !delegation_allowed(&cert) {
        return Err(invalid(
            "certificate without DelegationUsage or digitalSignature",
        ));
    }
    let cert_public = cert
        .public_key()
        .map_err(|_| invalid("unsupported certificate key"))?;
    if !algorithm.matches_key(&cert_public) {
        return Err(invalid(
            "delegated credential algorithm unsuited to the certificate",
        ));
    }
    let content = dc.signed_content(role, end_entity)?;
    cert_public
        .verify(&algorithm.algorithm(), &content, &dc.signature)
        .map_err(|_| invalid("wrong delegated credential signature"))?;
    let public_key = PublicKey::from_der(&dc.spki)
        .map_err(|_| invalid("unreadable delegated credential key"))?;
    if !scheme.matches_key(&public_key) {
        return Err(invalid(
            "dc_cert_verify_algorithm unsuited to the credential key",
        ));
    }
    Ok(Validated { public_key, scheme })
}

/// Verifies a `CertificateVerify` signed with a validated credential: the
/// scheme must be `dc_cert_verify_algorithm` (RFC 9345 §4.1.3 step 3).
///
/// # Errors
///
/// `illegal_parameter` for another scheme, `decrypt_error` for a wrong
/// signature.
pub fn verify_certificate_verify(
    dc: &Validated,
    scheme: u16,
    message: &[u8],
    signature: &[u8],
) -> Result<SignatureScheme, Error> {
    if scheme != dc.scheme.to_u16() {
        return Err(Error::illegal(
            "CertificateVerify scheme differs from dc_cert_verify_algorithm",
        ));
    }
    crate::sigs::verify_with_public_key(&dc.public_key, dc.scheme, message, signature)?;
    Ok(dc.scheme)
}

/// May `s` be a `dc_cert_verify_algorithm`? Not `rsa_pss_rsae_*` (RFC 9345
/// §4) nor a scheme unusable in `CertificateVerify`.
#[must_use]
pub const fn dc_scheme_allowed(s: SignatureScheme) -> bool {
    s.allowed_in_certificate_verify()
        && !matches!(
            s,
            SignatureScheme::RsaPssRsaeSha256
                | SignatureScheme::RsaPssRsaeSha384
                | SignatureScheme::RsaPssRsaeSha512
        )
}

/// Does the certificate allow delegation (RFC 9345 §4.2)? Non-critical
/// `DelegationUsage` whose value is `NULL`, and a `keyUsage` with
/// `digitalSignature`.
#[must_use]
pub fn delegation_allowed(cert: &pki_x509::Certificate<'_>) -> bool {
    let usage_ok = cert
        .extension(DELEGATION_USAGE)
        .is_some_and(|e| !e.critical && e.value == [0x05, 0x00]);
    let ku_ok = matches!(
        cert.key_usage(),
        Ok(Some(k)) if k.0 & KeyUsage::DIGITAL_SIGNATURE != 0
    );
    usage_ok && ku_ok
}

/// Parses a `SignatureSchemeList` (`delegated_credential` extension in a
/// `ClientHello` or `CertificateRequest`, RFC 9345 §4.1.1): unknown
/// schemes and those refused for credentials are dropped.
///
/// # Errors
///
/// `decode_error` for a malformed list.
pub fn parse_scheme_list(data: &[u8]) -> Result<Vec<SignatureScheme>, Error> {
    Ok(crate::handshake::ext::u16_list(data, LenPrefix::U16)?
        .into_iter()
        .filter_map(SignatureScheme::from_u16)
        .filter(|s| dc_scheme_allowed(*s))
        .collect())
}

/// Checks the `delegated_credential` extensions of received `Certificate`
/// entries and decodes the end-entity one: `unexpected_message` if the
/// extension was not offered (RFC 9345 §4.1.1, §4.1.2), `illegal_parameter`
/// in a non end-entity entry.
///
/// # Errors
///
/// As above; `decode_error` for a malformed credential.
pub(crate) fn from_entries(
    entries: &[crate::handshake::msgs::CertificateEntry<'_>],
    offered: bool,
) -> Result<Option<DelegatedCredential>, Error> {
    let typ = crate::handshake::ext::typ::DELEGATED_CREDENTIAL;
    let Some((leaf, rest)) = entries.split_first() else {
        return Ok(None);
    };
    let anywhere = entries.iter().any(|e| e.extensions.contains(typ));
    if anywhere && !offered {
        return Err(Error::unexpected(
            "delegated credential received without being offered",
        ));
    }
    if rest.iter().any(|e| e.extensions.contains(typ)) {
        return Err(Error::illegal(
            "delegated credential outside the end-entity certificate",
        ));
    }
    leaf.extensions
        .get(typ)
        .map(DelegatedCredential::decode)
        .transpose()
}

/// Invalid credential (`illegal_parameter`, RFC 9345 §4.1.3).
const fn invalid(reason: &'static str) -> Error {
    Error::illegal(reason)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::alert::AlertDescription;
    use crate::test_common::{Ca, Kind};

    const DU: (&str, &str) = ("1.3.6.1.4.1.44363.44", "DER:0500");
    const DAY: u64 = 86_400;

    fn now() -> u64 {
        formats_store::der::Time::now().unwrap().unix() as u64
    }

    fn setup(extra: &[(&str, &str)]) -> (Vec<u8>, PrivateKey, PrivateKey) {
        let ca = Ca::new("DC CA");
        let (cert, key) = ca.issue_with(
            Kind::P256,
            "DNS:dc.example",
            "serverAuth",
            (-3600, 30 * 86_400),
            extra,
        );
        let dc_key = crate::test_common::key(Kind::Ed25519);
        (cert.der().to_vec(), key, dc_key)
    }

    fn params(now: u64, lifetime: u64) -> DelegationParams {
        DelegationParams {
            role: Role::Server,
            algorithm: SignatureScheme::EcdsaP256Sha256,
            dc_cert_verify_algorithm: SignatureScheme::Ed25519,
            now,
            lifetime,
        }
    }

    const ALL: Accepted<'static> = Accepted {
        signature_algorithms: &SignatureScheme::DEFAULT,
        dc_algorithms: &SignatureScheme::DEFAULT,
    };

    #[test]
    fn issue_encode_decode_verify() {
        let (cert, key, dc_key) = setup(&[DU]);
        let t = now();
        let dc = issue(&cert, &key, &dc_key.public_key(), &params(t, DAY)).unwrap();
        let enc = dc.encode().unwrap();
        assert_eq!(DelegatedCredential::decode(&enc).unwrap(), dc);
        let v = verify(&dc, Role::Server, &cert, t, &ALL).unwrap();
        assert_eq!(v.scheme, SignatureScheme::Ed25519);
        // Wrong role: the context string differs.
        assert_eq!(
            verify(&dc, Role::Client, &cert, t, &ALL)
                .unwrap_err()
                .alert(),
            Some(AlertDescription::IllegalParameter)
        );
        // CertificateVerify with the credential key.
        let sig = dc_key
            .sign(&SignatureScheme::Ed25519.algorithm(), b"m")
            .unwrap();
        verify_certificate_verify(&v, 0x0807, b"m", &sig).unwrap();
        assert_eq!(
            verify_certificate_verify(&v, 0x0403, b"m", &sig)
                .unwrap_err()
                .alert(),
            Some(AlertDescription::IllegalParameter)
        );
        // Trailing byte / truncated: decode_error.
        let mut long = enc.clone();
        long.push(0);
        assert_eq!(
            DelegatedCredential::decode(&long).unwrap_err().alert(),
            Some(AlertDescription::DecodeError)
        );
        assert!(DelegatedCredential::decode(&enc[..enc.len() - 1]).is_err());
    }

    #[test]
    fn signed_content_layout() {
        let dc = DelegatedCredential {
            valid_time: 0x0102_0304,
            dc_cert_verify_algorithm: 0x0807,
            spki: vec![0xAA, 0xBB],
            algorithm: 0x0403,
            signature: vec![1],
        };
        let m = dc.signed_content(Role::Client, b"CERT").unwrap();
        assert!(m[..64].iter().all(|&b| b == 0x20));
        let ctx = b"TLS, client delegated credentials";
        assert_eq!(&m[64..64 + ctx.len()], ctx);
        let rest = &m[64 + ctx.len()..];
        assert_eq!(
            rest,
            [
                &[0u8][..],
                b"CERT",
                &[1, 2, 3, 4, 0x08, 0x07, 0, 0, 2, 0xAA, 0xBB, 0x04, 0x03]
            ]
            .concat()
        );
    }

    #[test]
    fn time_checks() {
        let (cert, key, dc_key) = setup(&[DU]);
        let t = now();
        let dc = issue(&cert, &key, &dc_key.public_key(), &params(t, DAY)).unwrap();
        // Expired.
        let e = verify(&dc, Role::Server, &cert, t + DAY + 1, &ALL).unwrap_err();
        assert_eq!(e.alert(), Some(AlertDescription::IllegalParameter));
        // Issuance refuses more than 7 days, and past the certificate.
        assert!(issue(&cert, &key, &dc_key.public_key(), &params(t, 8 * DAY)).is_err());
        assert!(
            issue(
                &cert,
                &key,
                &dc_key.public_key(),
                &params(t + 29 * DAY, 2 * DAY)
            )
            .is_err()
        );
        // A credential whose validity exceeds 7 days from now (forged by the
        // certificate key): refused.
        let mut long = dc.clone();
        long.valid_time += u32::try_from(7 * DAY).unwrap();
        long.signature = key
            .sign(
                &SignatureScheme::EcdsaP256Sha256.algorithm(),
                &long.signed_content(Role::Server, &cert).unwrap(),
            )
            .unwrap();
        assert_eq!(
            verify(&long, Role::Server, &cert, t, &ALL)
                .unwrap_err()
                .alert(),
            Some(AlertDescription::IllegalParameter)
        );
        // Later, within 7 days of its expiry, it is accepted.
        verify(&long, Role::Server, &cert, t + 2 * DAY, &ALL).unwrap();
    }

    #[test]
    fn scheme_lists_and_refused_schemes() {
        let (cert, key, dc_key) = setup(&[DU]);
        let t = now();
        let dc = issue(&cert, &key, &dc_key.public_key(), &params(t, DAY)).unwrap();
        let only_ecdsa = [SignatureScheme::EcdsaP256Sha256];
        let a = Accepted {
            signature_algorithms: &SignatureScheme::DEFAULT,
            dc_algorithms: &only_ecdsa,
        };
        assert!(verify(&dc, Role::Server, &cert, t, &a).is_err());
        let a = Accepted {
            signature_algorithms: &[SignatureScheme::Ed25519],
            dc_algorithms: &SignatureScheme::DEFAULT,
        };
        assert!(verify(&dc, Role::Server, &cert, t, &a).is_err());
        assert!(!dc_scheme_allowed(SignatureScheme::RsaPssRsaeSha256));
        assert!(dc_scheme_allowed(SignatureScheme::RsaPssPssSha256));
        // rsae refused at issuance, and dropped from parsed lists.
        let mut p = params(t, DAY);
        p.dc_cert_verify_algorithm = SignatureScheme::RsaPssRsaeSha256;
        assert!(issue(&cert, &key, &dc_key.public_key(), &p).is_err());
        assert_eq!(
            parse_scheme_list(&[0, 4, 0x08, 0x04, 0x08, 0x07]).unwrap(),
            [SignatureScheme::Ed25519]
        );
        // Algorithm unsuited to the certificate key.
        let mut p = params(t, DAY);
        p.algorithm = SignatureScheme::Ed25519;
        assert!(issue(&cert, &key, &dc_key.public_key(), &p).is_err());
        // Wrong certificate key.
        let other = crate::test_common::key(Kind::P256);
        assert!(matches!(
            issue(&cert, &other, &dc_key.public_key(), &params(t, DAY)),
            Err(Error::KeyMismatch)
        ));
    }

    #[test]
    fn certificate_conditions() {
        let t = now();
        // No DelegationUsage.
        let (cert, key, dc_key) = setup(&[]);
        assert!(issue(&cert, &key, &dc_key.public_key(), &params(t, DAY)).is_err());
        // Critical DelegationUsage.
        let (cert, key, dc_key) = setup(&[("1.3.6.1.4.1.44363.44", "critical,DER:0500")]);
        assert!(issue(&cert, &key, &dc_key.public_key(), &params(t, DAY)).is_err());
        // A credential signed for a valid certificate does not validate
        // against one without the extension (signature input differs too,
        // but the certificate check comes first).
        let (good, gkey, dc_key) = setup(&[DU]);
        let dc = issue(&good, &gkey, &dc_key.public_key(), &params(t, DAY)).unwrap();
        let (bad, _, _) = setup(&[]);
        assert_eq!(
            verify(&dc, Role::Server, &bad, t, &ALL)
                .unwrap_err()
                .alert(),
            Some(AlertDescription::IllegalParameter)
        );
        // Tampered signature.
        let mut forged = dc.clone();
        forged.valid_time -= 1;
        assert!(verify(&forged, Role::Server, &good, t, &ALL).is_err());
    }
}
