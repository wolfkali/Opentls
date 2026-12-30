//! **Experimental** (decisions.md §1.35, no semver promise): TLS trust
//! anchor IDs (`draft-ietf-tls-trust-anchor-ids-08`) and Merkle Tree
//! certificates in TLS 1.3 (`draft-ietf-plants-merkle-tree-certs-09` §8).
//!
//! Off by default on both sides; nothing here runs unless the application
//! calls [`crate::config::ClientConfig::with_mtc_trust`] or
//! [`crate::config::ServerConfig::with_trust_anchor_candidates`].
//!
//! ## Code point
//!
//! `trust_anchors` = **51764** (`0xCA34`), the value printed in
//! `draft-ietf-tls-trust-anchor-ids-08` §5.1 and §12.1 (TLS 1.3, in
//! `ClientHello`, `EncryptedExtensions`, `CertificateRequest` and
//! `Certificate`) and registered by IANA as temporary (18 November 2026,
//! expiring 18 November 2027). It may change until RFC publication.
//!
//! ## Server (authenticating party)
//!
//! [`TrustAnchorCandidate`]s are certification paths with a trust anchor
//! ID and trust anchor group patterns (§5.3): typically a landmark-relative
//! MTC certificate (ID `{caID 1 N L}`, pattern `caID.2.N.{L-}`) then the
//! standalone one (ID `caID`, pattern `caID.2.{0-}.{0-}`), in server
//! preference order. When the `ClientHello` carries `trust_anchors`, the
//! first candidate that matches it (§5.3) and has a signature scheme the
//! client accepts is sent, with an empty `trust_anchors` extension in its
//! first `CertificateEntry` (§5.5); the IDs of every usable candidate go in
//! the `EncryptedExtensions` (§5.6, recovery). No match, or no extension:
//! the ordinary certificate resolver is used (X.509 fallback, §5.4).
//!
//! ## Client (relying party)
//!
//! [`MtcClientTrust`] holds [`MtcTrustAnchor`]s and the requested IDs sent
//! in the `ClientHello` (the CA IDs by default; landmark groups
//! `{caID 2 N L}` once landmarks are trusted, MTC draft-09 §8.2.1). An end
//! entity whose signature algorithm is `id-alg-mtcProof` is verified by
//! the anchor whose CA ID is its issuer (§7.2) instead of X.509 path
//! building; validity dates, `extendedKeyUsage` (`serverAuth` when present)
//! and the server name (RFC 9525, `subjectAltName` only) are then checked;
//! `CertificateVerify` uses the subject key as usual. Every other
//! certificate goes to the configured X.509 verifier. The server's
//! `EncryptedExtensions` list is exposed for the recovery of §5.6
//! ([`crate::client::ClientConnection::server_trust_anchors`]).
//!
//! Alerts: issuer not among the anchors → `unknown_ca`; proof, cosignatures
//! or trusted subtree that do not verify (tampered inclusion proof, unknown
//! landmark) → `bad_certificate`; revoked range → `certificate_revoked`;
//! dates → `certificate_expired`; name → `bad_certificate`; usage →
//! `unsupported_certificate`.
//!
//! ## Client certificates (`CertificateRequest`, §5)
//!
//! The roles swap: a server configured with
//! [`crate::config::ServerConfig::with_client_mtc_trust`] sends its
//! requested IDs in `trust_anchors` of the TLS 1.3 `CertificateRequest`
//! (in-handshake only) and verifies a Merkle Tree client certificate
//! through its CAs (`clientAuth` when `extendedKeyUsage` is present, no
//! name); other client certificates go to the client verifier. A client
//! configured with
//! [`crate::config::ClientConfig::with_client_trust_anchor_candidates`]
//! sends the first candidate the request matches, marked with an empty
//! `trust_anchors` in its first `CertificateEntry`; no match or no
//! extension: ordinary client certificate selection. There is no
//! `AvailableTrustAnchorList` in this direction (no message carries one).
//!
//! ## After the handshake
//!
//! The same settings apply to post-handshake `CertificateRequest`s (the
//! server's request carries its requested IDs, the client selects and
//! marks a candidate, the server verifies a Merkle Tree client certificate
//! through its CAs) and to Exported Authenticators (RFC 9261): requests
//! carry the requested IDs of the requester's settings;
//! `trust_anchor_exported_authenticator` selects and marks a configured
//! candidate; [`crate::exported_auth::ValidatedAuthenticator`] reports the
//! mark and `verify_authenticator_trust_anchors` verifies a Merkle Tree
//! end entity (or runs the strict path check on a marked X.509 chain).
//!
//! ## Strict certification paths (§5.5)
//!
//! Opt-in ([`MtcClientTrust::with_strict_paths`]): when the peer marks its
//! X.509 path as matching, its `certificate_list` must be complete and
//! ordered — each certificate signed by the next (canonical issuer and
//! subject names equal), no extraneous certificate — and its last
//! certificate signed by an X.509 anchor named with
//! [`MtcClientTrust::with_x509_anchor`] whose ID we requested; then the
//! configured X.509 verifier still runs (dates, usages, name, revocation).
//! Failures: `bad_certificate` (`Invalid`) for a broken path, `unknown_ca`
//! (`UnknownIssuer`) for another anchor. Unmarked paths keep path building.
//!
//! ## Recovery (§5.6)
//!
//! [`MtcClientTrust::retry`] and
//! [`crate::client::ClientConnection::trust_anchor_retry`] /
//! `trust_anchor_retry_config`: after a failed connection or an untrusted
//! certificate, settings requesting exactly the first ID of the server's
//! list that the client trusts (a configured Merkle Tree CA or X.509
//! anchor, or a landmark ID covered by a requested landmark group), never
//! the IDs of a Merkle Tree CA whose certificate was refused for another
//! reason (the CA ID and its landmark IDs; only the landmark IDs when a
//! landmark-relative certificate's subtree is not held). At most one retry:
//! settings built by `retry` refuse another. The new connection, and so the
//! network, stay the application's.
//!
//! Timestamped landmark groups (MTC draft-09 §8.2.2) need nothing more
//! here: their IDs are requested IDs and their patterns candidate patterns
//! (`pki_x509::experimental::mtc::tai::TimestampedLandmarkGroups`).
//!
//! Validation: this module's tests (codec), `tests/mtc_tls.rs` (handshakes).

use std::sync::Arc;

use pki_x509::experimental::mtc::tai::{TrustAnchorId, TrustAnchorIdPattern, pattern_contains};
use pki_x509::experimental::mtc::verify::MtcTrustAnchor;
use pki_x509::experimental::mtc::{ID_ALG_MTC_PROOF, MtcError};

use crate::Error;
use crate::alert::AlertDescription;
use crate::codec::{LenPrefix, Reader, Writer};
use crate::error::CertificateError;
use crate::sign::CertifiedKey;

/// `trust_anchors` extension type (`draft-ietf-tls-trust-anchor-ids-08`
/// §5.1, §12.1).
pub const TRUST_ANCHORS_EXT: u16 = 51764;

/// Largest `TrustAnchorID` (§4: `opaque TrustAnchorID<1..32>`).
pub const MAX_ID_LEN: usize = 32;

/// Largest number of requested IDs a client is configured with (its list
/// must fit the 2^16 - 1 bytes of the extension).
pub const MAX_REQUESTED: usize = 1024;

/// Reads `TrustAnchorID list<min..2^16-1>`: each ID 1 to 32 bytes, no
/// trailing data. IDs are opaque here (§5.3.1 matching is defined on
/// arbitrary bytes).
fn parse_list(data: &[u8], min: usize) -> Result<Vec<&[u8]>, Error> {
    let mut r = Reader::new(data);
    let mut list = r.sub(LenPrefix::U16, min, 0xffff)?;
    r.finish()?;
    let mut out = Vec::new();
    while !list.is_empty() {
        out.push(list.bytes(LenPrefix::U8, 1, MAX_ID_LEN)?);
    }
    Ok(out)
}

/// `RequestedTrustAnchorList` of a `ClientHello` or `CertificateRequest`
/// (may be empty).
///
/// # Errors
///
/// `decode_error` for a malformed list.
pub fn parse_requested(data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    parse_list(data, 0)
}

/// `AvailableTrustAnchorList` of an `EncryptedExtensions` (non-empty).
///
/// # Errors
///
/// `decode_error` for a malformed or empty list.
pub fn parse_available(data: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let list = parse_list(data, 1)?;
    if list.is_empty() {
        return Err(Error::decode("empty AvailableTrustAnchorList"));
    }
    Ok(list)
}

/// Writes a `TrustAnchorID` list.
///
/// # Errors
///
/// An ID outside 1 to 32 bytes, or a list over 2^16 - 1 bytes.
pub fn write_list(w: &mut Writer<'_>, ids: &[&[u8]]) -> Result<(), Error> {
    w.nested(LenPrefix::U16, |w| {
        for id in ids {
            if id.is_empty() || id.len() > MAX_ID_LEN {
                return Err(Error::internal("trust anchor ID length"));
            }
            w.vec(LenPrefix::U8, id)?;
        }
        Ok(())
    })
}

/// A certification path that takes part in trust anchor negotiation
/// (§5.3): the certified key, the trust anchor ID of its issuer and the
/// trust anchor group patterns containing it.
#[derive(Clone, Debug)]
pub struct TrustAnchorCandidate {
    /// Path and key.
    certified: Arc<CertifiedKey>,
    /// Trust anchor ID of the issuing CA (or landmark).
    id: TrustAnchorId,
    /// Groups containing the issuer.
    patterns: Vec<TrustAnchorIdPattern>,
}

impl TrustAnchorCandidate {
    /// Candidate `certified` (end entity first) issued under `id`.
    #[must_use]
    pub const fn new(certified: Arc<CertifiedKey>, id: TrustAnchorId) -> Self {
        Self {
            certified,
            id,
            patterns: Vec::new(),
        }
    }

    /// Adds a trust anchor group pattern (§5.3.1).
    #[must_use]
    pub fn with_pattern(mut self, pattern: TrustAnchorIdPattern) -> Self {
        self.patterns.push(pattern);
        self
    }

    /// Trust anchor ID.
    #[must_use]
    pub const fn id(&self) -> &TrustAnchorId {
        &self.id
    }

    /// Certified key.
    #[must_use]
    pub const fn certified(&self) -> &Arc<CertifiedKey> {
        &self.certified
    }

    /// Does the candidate match the requested IDs (§5.3): one of them is
    /// its ID or is contained in one of its patterns?
    #[must_use]
    pub fn matches(&self, requested: &[&[u8]]) -> bool {
        requested.iter().any(|r| {
            *r == self.id.as_bytes()
                || self
                    .patterns
                    .iter()
                    .any(|p| pattern_contains(p.as_bytes(), r))
        })
    }
}

/// An X.509 trust anchor with its trust anchor ID (§4), for strict
/// certification paths (§5.5) and the §5.6 retry.
#[derive(Clone, Debug)]
struct X509Anchor {
    /// Trust anchor ID.
    id: TrustAnchorId,
    /// Canonical subject (RFC 5280 §7.1).
    subject: Vec<u8>,
    /// Subject public key (DER `SubjectPublicKeyInfo`).
    spki: Vec<u8>,
}

/// Relying-party trust anchor ID settings: Merkle Tree CAs, X.509 trust
/// anchors identified by trust anchor IDs, the IDs requested, the strict
/// path option (§5.5) and the retry state (§5.6).
#[derive(Clone, Debug, Default)]
pub struct MtcClientTrust {
    /// Configured CAs.
    anchors: Vec<MtcTrustAnchor>,
    /// Requested IDs (binary); `None`: the CA IDs, then the X.509 anchor
    /// IDs.
    requested: Option<Vec<TrustAnchorId>>,
    /// X.509 trust anchors with an ID.
    x509: Vec<X509Anchor>,
    /// §5.5: a path the peer marked as matching must be a complete,
    /// ordered path to a requested X.509 anchor.
    strict_paths: bool,
    /// Built by [`Self::retry`]: no further retry (§5.6, at most once).
    retried: bool,
}

impl MtcClientTrust {
    /// No CA, requested list derived from the CAs.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            anchors: Vec::new(),
            requested: None,
            x509: Vec::new(),
            strict_paths: false,
            retried: false,
        }
    }

    /// Adds an X.509 trust anchor (DER certificate `cert`) identified by
    /// `id` (draft §4: an ID the PKI assigns to it). Its ID is requested by
    /// default, trusted by the §5.6 retry, and it is the anchor a strict
    /// path (§5.5) must end at. The X.509 verifier of the configuration
    /// must still trust it: this only names it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: unreadable certificate, ID already used,
    /// too many anchors.
    pub fn with_x509_anchor(mut self, id: TrustAnchorId, cert: &[u8]) -> Result<Self, Error> {
        let bad = Error::InvalidConfig("invalid X.509 trust anchor");
        let c = pki_x509::Certificate::parse(cert).map_err(|_| bad)?;
        let subject = pki_x509::display::name_canonical(&c.subject).map_err(|_| bad)?;
        if self.x509.iter().any(|a| a.id == id)
            || self.anchors.iter().any(|a| *a.ca_id() == id)
            || self.x509.len() >= MAX_REQUESTED
        {
            return Err(Error::InvalidConfig("trust anchor ID already configured"));
        }
        self.x509.push(X509Anchor {
            id,
            subject,
            spki: c.spki.to_vec(),
        });
        Ok(self)
    }

    /// §5.5 strict certification paths: when the peer marks its X.509 path
    /// as matching our `trust_anchors` (empty extension in its first
    /// `CertificateEntry`), the `certificate_list` must be a complete
    /// path, in order, without extraneous certificates — each certificate
    /// signed by the next one, the last one signed by an X.509 anchor of
    /// [`Self::with_x509_anchor`] whose ID we requested — instead of being
    /// handed to path building. The configured verifier still checks the
    /// path (dates, usages, name, revocation). Off by default.
    #[must_use]
    pub const fn with_strict_paths(mut self, strict: bool) -> Self {
        self.strict_paths = strict;
        self
    }

    /// Is the strict path option on?
    #[must_use]
    pub const fn strict_paths(&self) -> bool {
        self.strict_paths
    }

    /// Was this built by [`Self::retry`] (no further retry)?
    #[must_use]
    pub const fn is_retry(&self) -> bool {
        self.retried
    }

    /// Adds a Merkle Tree CA (its trusted subtrees accept landmark-relative
    /// certificates).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: a CA with the same ID is already
    /// configured, or too many CAs.
    pub fn with_anchor(mut self, anchor: MtcTrustAnchor) -> Result<Self, Error> {
        if self.anchors.iter().any(|a| a.ca_id() == anchor.ca_id())
            || self.anchors.len() >= MAX_REQUESTED
        {
            return Err(Error::InvalidConfig("Merkle Tree CA already configured"));
        }
        self.anchors.push(anchor);
        Ok(self)
    }

    /// Replaces the requested IDs (CA IDs, landmark groups such as
    /// [`TrustAnchorId::landmark_group_id`], other groups). An empty list
    /// sends an empty extension (§5.1 allows it).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for more than [`MAX_REQUESTED`] IDs.
    pub fn with_requested(mut self, ids: Vec<TrustAnchorId>) -> Result<Self, Error> {
        if ids.len() > MAX_REQUESTED {
            return Err(Error::InvalidConfig("too many requested trust anchor IDs"));
        }
        self.requested = Some(ids);
        Ok(self)
    }

    /// IDs sent in the `ClientHello` (or `CertificateRequest`).
    #[must_use]
    pub fn requested(&self) -> Vec<&[u8]> {
        match &self.requested {
            Some(ids) => ids.iter().map(TrustAnchorId::as_bytes).collect(),
            None => self
                .anchors
                .iter()
                .map(|a| a.ca_id().as_bytes())
                .chain(self.x509.iter().map(|a| a.id.as_bytes()))
                .collect(),
        }
    }

    /// Does this relying party trust the trust anchor ID `id` (§5.6)? The
    /// ID of a configured Merkle Tree CA or X.509 anchor, or a landmark ID
    /// `{caID 1 N M}` of a configured CA covered by a requested landmark
    /// group `{caID 2 N L}` with `M <= L` (MTC draft-09 §8.2.1: requesting
    /// the group claims those landmarks).
    #[must_use]
    pub fn trusts_id(&self, id: &[u8]) -> bool {
        if self.anchors.iter().any(|a| a.ca_id().as_bytes() == id)
            || self.x509.iter().any(|a| a.id.as_bytes() == id)
        {
            return true;
        }
        let Ok(id) = TrustAnchorId::from_bytes(id) else {
            return false;
        };
        let requested = self.requested();
        self.anchors.iter().any(|a| {
            let Some([1, n, m]) = arcs_after(&id, a.ca_id()) else {
                return false;
            };
            requested.iter().any(|r| {
                TrustAnchorId::from_bytes(r)
                    .ok()
                    .and_then(|r| arcs_after(&r, a.ca_id()))
                    .is_some_and(|g| matches!(g, [2, gn, l] if gn == n && m <= l))
            })
        })
    }

    /// Recovery (`draft-ietf-tls-trust-anchor-ids-08` §5.6) after a failed
    /// connection or an untrusted certificate: these settings requesting
    /// only the first ID of `available` (the server's
    /// `AvailableTrustAnchorList`, preference order) that we trust
    /// ([`Self::trusts_id`]) and that no pattern of `excluded` contains
    /// (anchors whose path was refused for another reason). `None` when
    /// nothing qualifies or when these settings are already a retry (at
    /// most one retry per connection attempt). The new connection is the
    /// application's.
    #[must_use]
    pub fn retry(&self, available: &[Vec<u8>], excluded: &[TrustAnchorIdPattern]) -> Option<Self> {
        if self.retried {
            return None;
        }
        let id = available
            .iter()
            .find(|a| self.trusts_id(a) && !excluded.iter().any(|p| p.contains(a)))?;
        let mut t = self.clone();
        t.requested = Some(vec![TrustAnchorId::from_bytes(id).ok()?]);
        t.retried = true;
        Some(t)
    }

    /// IDs a retry must not select after the Merkle Tree end entity `der`
    /// was refused with `error` (§5.6): nothing when its CA is not
    /// configured (untrusted); the CA's landmark IDs `caID.1.{0-}.{0-}`
    /// when a landmark-relative certificate's subtree did not verify (the
    /// landmark is not held: the standalone certificate may still work);
    /// otherwise the CA ID and its landmark IDs.
    pub(crate) fn exclusions(&self, der: &[u8], error: &Error) -> Vec<TrustAnchorIdPattern> {
        let Ok(cert) = pki_x509::Certificate::parse(der) else {
            return Vec::new();
        };
        let Ok(ca) = TrustAnchorId::from_name(&cert.issuer) else {
            return Vec::new();
        };
        if !self.anchors.iter().any(|a| *a.ca_id() == ca) {
            return Vec::new();
        }
        let exact: Vec<(u64, Option<u64>)> = ca.arcs().map(|a| (a, Some(a))).collect();
        let mut landmarks = exact.clone();
        landmarks.extend([(1, Some(1)), (0, None), (0, None)]);
        let landmark_relative = pki_x509::experimental::mtc::proof::MtcProof::parse(cert.signature)
            .is_ok_and(|p| p.signatures.is_empty());
        let only_landmarks =
            landmark_relative && error.certificate_error() == Some(CertificateError::Invalid);
        let mut out = Vec::new();
        if !only_landmarks && let Ok(p) = TrustAnchorIdPattern::from_ranges(&exact) {
            out.push(p);
        }
        if let Ok(p) = TrustAnchorIdPattern::from_ranges(&landmarks) {
            out.push(p);
        }
        out
    }

    /// §5.5 strict path check of `chain` (DER, end entity first), when on
    /// and the peer marked its path as matching our request.
    ///
    /// # Errors
    ///
    /// `bad_certificate` for a path that is not complete and ordered;
    /// `unknown_ca` when its last certificate is not signed by a requested
    /// X.509 anchor.
    pub(crate) fn check_strict_path(&self, chain: &[&[u8]]) -> Result<(), Error> {
        if !self.strict_paths {
            return Ok(());
        }
        let bad = |reason| {
            Error::certificate(
                AlertDescription::BadCertificate,
                CertificateError::Invalid,
                reason,
            )
        };
        let certs = chain
            .iter()
            .map(|d| pki_x509::Certificate::parse(d))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| bad("unreadable certificate"))?;
        let canonical =
            |n| pki_x509::display::name_canonical(n).map_err(|_| bad("unreadable name"));
        for pair in certs.windows(2) {
            let [child, parent] = pair else {
                continue;
            };
            let key = parent
                .public_key()
                .map_err(|_| bad("unusable issuer key"))?;
            if canonical(&child.issuer)? != canonical(&parent.subject)?
                || child.verify_signature(&key).is_err()
            {
                return Err(bad(
                    "strict path: certificate not certified by the next one",
                ));
            }
        }
        let last = certs.last().ok_or(bad("empty path"))?;
        let issuer = canonical(&last.issuer)?;
        let requested = self.requested();
        let certified = self.x509.iter().any(|a| {
            a.subject == issuer
                && requested.contains(&a.id.as_bytes())
                && formats_store::key::PublicKey::from_der(&a.spki)
                    .is_ok_and(|k| last.verify_signature(&k).is_ok())
        });
        if certified {
            Ok(())
        } else {
            Err(Error::certificate(
                AlertDescription::UnknownCa,
                CertificateError::UnknownIssuer,
                "strict path: not certified by a requested trust anchor",
            ))
        }
    }

    /// Configured CAs.
    #[must_use]
    pub fn anchors(&self) -> &[MtcTrustAnchor] {
        &self.anchors
    }

    /// Verifies the server's MTC end entity `der` for `server_name` at
    /// `now` (seconds since 1970): §7.2 signature verification by the CA
    /// named in the issuer, then dates, `serverAuth` and the name.
    ///
    /// # Errors
    ///
    /// Error carrying the alert (module documentation).
    pub(crate) fn verify_server(
        &self,
        der: &[u8],
        server_name: &str,
        now: u64,
    ) -> Result<(), Error> {
        self.verify_end_entity(
            der,
            now,
            pki_x509::extension::oids::SERVER_AUTH,
            Some(server_name),
        )
    }

    /// Verifies a client's MTC end entity `der` at `now` (seconds since
    /// 1970), on the server: as [`Self::verify_server`] with `clientAuth`
    /// and no name.
    ///
    /// # Errors
    ///
    /// Error carrying the alert (module documentation).
    pub(crate) fn verify_client(&self, der: &[u8], now: u64) -> Result<(), Error> {
        self.verify_end_entity(der, now, pki_x509::extension::oids::CLIENT_AUTH, None)
    }

    /// §7.2 verification, dates, `usage` when `extendedKeyUsage` is present,
    /// no unsupported critical extension, then `server_name` if given.
    fn verify_end_entity(
        &self,
        der: &[u8],
        now: u64,
        usage: formats_store::oid::Oid,
        server_name: Option<&str>,
    ) -> Result<(), Error> {
        let bad = |reason| {
            Error::certificate(
                AlertDescription::BadCertificate,
                CertificateError::Invalid,
                reason,
            )
        };
        let cert = pki_x509::Certificate::parse(der).map_err(|_| bad("unreadable certificate"))?;
        let issuer = TrustAnchorId::from_name(&cert.issuer).map_err(|_| {
            Error::certificate(
                AlertDescription::UnknownCa,
                CertificateError::UnknownIssuer,
                "Merkle Tree certificate issuer is not a trust anchor ID",
            )
        })?;
        let anchor =
            self.anchors
                .iter()
                .find(|a| *a.ca_id() == issuer)
                .ok_or(Error::certificate(
                    AlertDescription::UnknownCa,
                    CertificateError::UnknownIssuer,
                    "unknown Merkle Tree CA",
                ))?;
        anchor.verify_certificate(der).map_err(|e| match e {
            pki_x509::Error::Mtc(MtcError::Revoked) => Error::certificate(
                AlertDescription::CertificateRevoked,
                CertificateError::Revoked,
                "Merkle Tree certificate in a revoked range",
            ),
            _ => bad("Merkle Tree certificate proof does not verify"),
        })?;
        let now = i64::try_from(now).unwrap_or(i64::MAX);
        if now < cert.not_before.unix() || now > cert.not_after.unix() {
            return Err(Error::certificate(
                AlertDescription::CertificateExpired,
                CertificateError::Expired,
                "certificate expired or not yet valid",
            ));
        }
        let eku = cert
            .ext_key_usage()
            .map_err(|_| bad("malformed extendedKeyUsage"))?;
        if let Some(list) = eku
            && !list.iter().any(|o| *o == usage)
        {
            return Err(Error::certificate(
                AlertDescription::UnsupportedCertificate,
                CertificateError::BadUsage,
                "unsuitable certificate usage",
            ));
        }
        if cert.unsupported_critical_extensions().next().is_some() {
            return Err(bad("unsupported critical extension"));
        }
        let Some(server_name) = server_name else {
            return Ok(());
        };
        let matched = match pki_x509::hostname::parse_ip(server_name.as_bytes()) {
            Some(ip) => pki_x509::hostname::check_ip(&cert, &ip),
            None => pki_x509::hostname::check_dns(&cert, server_name.as_bytes(), 0).is_some(),
        };
        if !matched {
            return Err(Error::certificate(
                AlertDescription::BadCertificate,
                CertificateError::NameMismatch,
                "the certificate does not match the server name",
            ));
        }
        Ok(())
    }
}

/// Arcs of `id` after the prefix `ca` (both valid IDs: a byte prefix ends
/// on an arc boundary), when there are exactly three.
fn arcs_after(id: &TrustAnchorId, ca: &TrustAnchorId) -> Option<[u64; 3]> {
    let rest = id.as_bytes().strip_prefix(ca.as_bytes())?;
    let rest = TrustAnchorId::from_bytes(rest).ok()?;
    let mut arcs = rest.arcs();
    let out = [arcs.next()?, arcs.next()?, arcs.next()?];
    arcs.next().is_none().then_some(out)
}

/// Is `der` a Merkle Tree certificate (signature algorithm
/// `id-alg-mtcProof`, MTC draft-09 §6.2)?
pub(crate) fn is_mtc_certificate(der: &[u8]) -> bool {
    pki_x509::Certificate::parse(der).is_ok_and(|c| c.signature_algorithm.oid == ID_ALG_MTC_PROOF)
}

/// Server choice (§5.4, §5.6): the first candidate matching `requested`
/// with a scheme in `schemes`, and the IDs of every candidate with such a
/// scheme (preference order, without duplicates).
pub(crate) fn select<'c>(
    candidates: &'c [TrustAnchorCandidate],
    requested: &[&[u8]],
    schemes: &[crate::sigs::SignatureScheme],
) -> (Option<&'c TrustAnchorCandidate>, Vec<&'c [u8]>) {
    let mut chosen = None;
    let mut available: Vec<&[u8]> = Vec::new();
    for c in candidates {
        if c.certified.choose_scheme(schemes).is_none() || !c.certified.has_certificate() {
            continue;
        }
        if chosen.is_none() && c.matches(requested) {
            chosen = Some(c);
        }
        let id = c.id.as_bytes();
        if !available.contains(&id) {
            available.push(id);
        }
    }
    (chosen, available)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn lists() {
        let ids: [&[u8]; 2] = [&[0x81, 0xfd, 0x59, 0x01], &[0x2a]];
        let mut buf = Vec::new();
        write_list(&mut Writer::new(&mut buf), &ids).unwrap();
        assert_eq!(buf, [0, 7, 4, 0x81, 0xfd, 0x59, 0x01, 1, 0x2a]);
        assert_eq!(parse_requested(&buf).unwrap(), ids);
        assert_eq!(parse_available(&buf).unwrap(), ids);
        // Empty: allowed in a request, not in EncryptedExtensions.
        assert!(parse_requested(&[0, 0]).unwrap().is_empty());
        assert!(parse_available(&[0, 0]).is_err());
        // Zero-length ID, ID over 32 bytes, truncation, trailing data.
        assert!(parse_requested(&[0, 1, 0]).is_err());
        let mut long = vec![0, 34, 33];
        long.extend([1u8; 33]);
        assert!(parse_requested(&long).is_err());
        assert!(parse_requested(&[0, 3, 4, 1, 2]).is_err());
        assert!(parse_requested(&[0, 2, 1, 1, 0]).is_err());
        assert!(parse_requested(&[]).is_err());
        let bad: [&[u8]; 1] = [&[]];
        assert!(write_list(&mut Writer::new(&mut Vec::new()), &bad).is_err());
    }
}
