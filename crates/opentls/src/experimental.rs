//! **Experimental, hidden, no semver promise** (decisions.md §1.35): IETF
//! drafts exposed for evaluation. Each item is pinned to the draft
//! revision it cites and may change or disappear in any release.
//!
//! - [`mtc`]: Merkle Tree certificates in TLS 1.3 with trust anchor IDs
//!   (`draft-ietf-plants-merkle-tree-certs-09` §7, §8;
//!   `draft-ietf-tls-trust-anchor-ids-08`), off unless
//!   [`ClientConfigBuilder::experimental_merkle_tree_trust`] /
//!   [`ServerConfigBuilder::experimental_trust_anchor_candidates`] are
//!   called; client certificates the same way in the other direction
//!   ([`ServerConfigBuilder::experimental_client_merkle_tree_trust`] /
//!   [`ClientConfigBuilder::experimental_client_trust_anchor_candidates`],
//!   `trust_anchors` in the `CertificateRequest`). The same settings apply
//!   to post-handshake requests and to Exported Authenticators
//!   (`experimental_trust_anchor_authenticator`,
//!   `experimental_validate_trust_anchor_authenticator`); strict
//!   certification paths (§5.5, [`mtc::MerkleTreeTrust::with_strict_paths`]);
//!   the §5.6 retry ([`ClientConnection::experimental_trust_anchor_retry`],
//!   [`crate::TlsStream::experimental_connect_with_trust_anchor_retry`]);
//!   timestamped landmark groups (MTC draft-09 §8.2.2,
//!   [`mtc::TimestampedGroups`]). Not in the C ABI (`opentls-ffi`): hidden
//!   items carry no ABI.
//! - [`fn_dsa`]: FN-DSA keys in PKCS#8 / SPKI, certificates, chain
//!   verification and TLS 1.3 signature schemes (decisions.md §1.36), with
//!   **provisional, non-interoperable** private OIDs and code points
//!   (`formats_store::experimental`); off unless the functions of this
//!   module or [`ClientConfigBuilder::experimental_fn_dsa`] /
//!   [`ServerConfigBuilder::experimental_fn_dsa`] are used. The same
//!   switches extend to delegated credentials (FN-DSA credential keys
//!   accepted, `accept_delegated_credentials`) and to Exported
//!   Authenticators (FN-DSA requested, the returned chain verified with
//!   [`fn_dsa::verify_chain`]). The stable raw-key API
//!   (`KeyPair::from_raw_private_key`, `PublicKey::from_raw`) is unchanged.

use crate::error::Facade;
use crate::{
    Certificate, ClientConfig, ClientConfigBuilder, ClientConnection, Error, ExportedAuthenticator,
    Identity, Result, ServerConfigBuilder, ServerConnection,
};
use std::sync::Arc;

/// Merkle Tree certificates and trust anchor IDs (experimental).
pub mod mtc {
    use super::{Certificate, Error, ExportedAuthenticator, Identity, Result};
    use pki_x509::experimental::mtc::tai::{TimestampedLandmarkGroups, TrustAnchorId};
    use pki_x509::experimental::mtc::tree::Subtree;
    use pki_x509::experimental::mtc::verify::{MtcTrustAnchor, TrustedSubtree};

    /// Parses a dotted trust anchor ID.
    pub(crate) fn id(dotted: &str) -> Result<TrustAnchorId> {
        TrustAnchorId::from_dotted(dotted).map_err(|_| Error::invalid("invalid trust anchor ID"))
    }

    /// Dotted form of a binary trust anchor ID, hexadecimal when it has
    /// components above `u64`.
    pub(crate) fn display(bytes: &[u8]) -> String {
        TrustAnchorId::from_bytes(bytes).map_or_else(
            |_| bytes.iter().map(|b| format!("{b:02x}")).collect(),
            |i| i.to_string(),
        )
    }

    /// A Merkle Tree CA trusted by a client (draft-09 §7.1).
    #[derive(Debug, Clone)]
    pub struct MerkleTreeCa {
        /// Core relying-party state.
        pub(crate) inner: MtcTrustAnchor,
    }

    impl MerkleTreeCa {
        /// From the CA's certificate (§5.5: critical
        /// `id-pe-mtcCertificationAuthority-SHA256` extension, CA ID in the
        /// subject; CA cosignature required, no witness).
        ///
        /// # Errors
        ///
        /// Not a Merkle Tree CA certificate.
        pub fn from_ca_certificate(cert: &Certificate) -> Result<Self> {
            MtcTrustAnchor::from_ca_certificate(cert.der())
                .map(|inner| Self { inner })
                .map_err(|_| Error::invalid("not a Merkle Tree CA certificate"))
        }

        /// CA ID (dotted trust anchor ID).
        #[must_use]
        pub fn ca_id(&self) -> String {
            self.inner.ca_id().to_string()
        }

        /// Trusts landmark subtree `[start, end)` of log `log_number` with
        /// hash `hash`, as delivered by an update service the application
        /// trusts to have checked it against cosigned checkpoints (§7.4).
        ///
        /// # Errors
        ///
        /// Invalid subtree, bound reached, conflicting hash.
        pub fn trust_landmark_subtree(
            &mut self,
            log_number: u16,
            start: u64,
            end: u64,
            hash: [u8; 32],
        ) -> Result<()> {
            self.inner
                .trust_subtree_unchecked(TrustedSubtree {
                    log_number,
                    subtree: Subtree { start, end, hash },
                })
                .map_err(|_| Error::invalid("invalid trusted subtree"))
        }

        /// Landmark group ID `{caID 2 N L}` (§8.2.1) to request once the
        /// subtrees of landmark `landmark` of log `log_number` are trusted.
        ///
        /// # Errors
        ///
        /// Log number zero, ID too long.
        pub fn landmark_group_id(&self, log_number: u16, landmark: u64) -> Result<String> {
            self.inner
                .ca_id()
                .landmark_group_id(log_number, landmark)
                .map(|i| i.to_string())
                .map_err(|_| Error::invalid("invalid landmark group"))
        }
    }

    /// Client settings: trusted Merkle Tree CAs and the trust anchor IDs
    /// requested in the `ClientHello` (the CA IDs by default).
    #[derive(Debug, Clone, Default)]
    pub struct MerkleTreeTrust {
        /// Core settings.
        pub(crate) inner: tls_proto::trust_anchors::MtcClientTrust,
    }

    impl MerkleTreeTrust {
        /// No CA.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Adds a CA.
        ///
        /// # Errors
        ///
        /// A CA with the same ID is already configured.
        pub fn with_ca(self, ca: MerkleTreeCa) -> Result<Self> {
            self.inner
                .with_anchor(ca.inner)
                .map(|inner| Self { inner })
                .map_err(|e| Error::tls(e).into_config())
        }

        /// Replaces the requested IDs (dotted: CA IDs, landmark groups,
        /// timestamped groups).
        ///
        /// # Errors
        ///
        /// Invalid ID, too many IDs.
        pub fn with_requested(self, ids: &[&str]) -> Result<Self> {
            let ids = ids.iter().map(|s| id(s)).collect::<Result<Vec<_>>>()?;
            self.inner
                .with_requested(ids)
                .map(|inner| Self { inner })
                .map_err(|e| Error::tls(e).into_config())
        }

        /// Names the X.509 trust anchor `anchor` with the trust anchor ID
        /// `anchor_id` (dotted, assigned by its PKI): requested by default,
        /// trusted by the §5.6 retry, and the anchor a strict path must end
        /// at. The configuration's X.509 anchors must still contain it.
        ///
        /// # Errors
        ///
        /// Invalid ID, ID already used, unreadable certificate.
        pub fn with_x509_anchor(self, anchor_id: &str, anchor: &Certificate) -> Result<Self> {
            self.inner
                .with_x509_anchor(id(anchor_id)?, anchor.der())
                .map(|inner| Self { inner })
                .map_err(|e| Error::tls(e).into_config())
        }

        /// draft-ietf-tls-trust-anchor-ids-08 §5.5: an X.509 path the peer
        /// marks as matching must be complete and ordered, ending at an
        /// anchor named by [`Self::with_x509_anchor`] whose ID was
        /// requested (no path building); the usual verification follows.
        #[must_use]
        pub fn with_strict_paths(self, strict: bool) -> Self {
            Self {
                inner: self.inner.with_strict_paths(strict),
            }
        }
    }

    /// A family of timestamped landmark groups (draft-09 §8.2.2): groups
    /// `base.V` (standalone certificates of the CAs of version `V`) and
    /// `base.V.T` (plus landmark-relative certificates whose landmark was
    /// active at tick `T`, `start_time + T * tick_duration`).
    #[derive(Debug, Clone)]
    pub struct TimestampedGroups {
        /// Core family.
        inner: TimestampedLandmarkGroups,
    }

    impl TimestampedGroups {
        /// Family `base` (dotted), tick zero at `start_time` (seconds since
        /// the Epoch), one tick every `tick_duration` seconds.
        ///
        /// # Errors
        ///
        /// Invalid base, zero tick duration.
        pub fn new(base: &str, start_time: u64, tick_duration: u64) -> Result<Self> {
            TimestampedLandmarkGroups::new(id(base)?, start_time, tick_duration)
                .map(|inner| Self { inner })
                .map_err(|_| Error::invalid("invalid timestamped landmark groups"))
        }

        /// ID a relying party requests: `base.V.T` with `T` the tick of
        /// `landmarks_as_of` (the time up to which its landmarks are
        /// complete), `base.V` without landmark state.
        ///
        /// # Errors
        ///
        /// ID too long.
        pub fn relying_party_id(
            &self,
            version: u64,
            landmarks_as_of: Option<u64>,
        ) -> Result<String> {
            self.inner
                .relying_party_id(version, landmarks_as_of)
                .map(|i| i.to_string())
                .map_err(|_| Error::invalid("invalid timestamped landmark group"))
        }
    }

    /// A validated Exported Authenticator with its trust anchor ID checks.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct TrustAnchorAuthenticator {
        /// The validated authenticator.
        pub authenticator: ExportedAuthenticator,
        /// The peer marked its path as matching our request's IDs.
        pub trust_anchor_matched: bool,
        /// A Merkle Tree end entity verified through the configured CAs:
        /// nothing else to check. `false`: verify the X.509 chain as usual
        /// ([`ExportedAuthenticator::verify`]).
        pub merkle_tree_verified: bool,
    }

    /// A server certification path selected by the client's trust anchor
    /// IDs (draft-ietf-tls-trust-anchor-ids-08 §5.3).
    #[derive(Debug, Clone)]
    pub struct TrustAnchorCandidate {
        /// Core candidate.
        pub(crate) inner: tls_proto::trust_anchors::TrustAnchorCandidate,
    }

    impl TrustAnchorCandidate {
        /// Standalone Merkle Tree certificate (or any path) issued by CA
        /// `ca_id`: ID `caID`, landmark groups `caID.2.{0-}.{0-}`
        /// (draft-09 §8.1, §8.2.1).
        ///
        /// # Errors
        ///
        /// Invalid CA ID.
        pub fn standalone(identity: &Identity, ca_id: &str) -> Result<Self> {
            let ca = id(ca_id)?;
            let pattern = ca
                .standalone_group_pattern()
                .map_err(|_| Error::invalid("invalid trust anchor ID"))?;
            Ok(Self {
                inner: tls_proto::trust_anchors::TrustAnchorCandidate::new(
                    std::sync::Arc::clone(&identity.certified),
                    ca,
                )
                .with_pattern(pattern),
            })
        }

        /// Landmark-relative Merkle Tree certificate of CA `ca_id`, log
        /// `log_number`, landmark `landmark`: ID `{caID 1 N L}`, landmark
        /// groups `caID.2.N.{L-}` (draft-09 §8.2, §8.2.1).
        ///
        /// # Errors
        ///
        /// Invalid CA ID, log number zero.
        pub fn landmark_relative(
            identity: &Identity,
            ca_id: &str,
            log_number: u16,
            landmark: u64,
        ) -> Result<Self> {
            let ca = id(ca_id)?;
            let bad = |_| Error::invalid("invalid landmark");
            let lid = ca.landmark_id(log_number, landmark).map_err(bad)?;
            let pattern = ca
                .landmark_group_pattern(log_number, landmark)
                .map_err(bad)?;
            Ok(Self {
                inner: tls_proto::trust_anchors::TrustAnchorCandidate::new(
                    std::sync::Arc::clone(&identity.certified),
                    lid,
                )
                .with_pattern(pattern),
            })
        }

        /// X.509 certification path of `identity` announced under the
        /// trust anchor ID `anchor_id` (dotted) of its anchor (§5.3).
        ///
        /// # Errors
        ///
        /// Invalid ID.
        pub fn x509(identity: &Identity, anchor_id: &str) -> Result<Self> {
            Ok(Self {
                inner: tls_proto::trust_anchors::TrustAnchorCandidate::new(
                    std::sync::Arc::clone(&identity.certified),
                    id(anchor_id)?,
                ),
            })
        }

        /// Adds the timestamped group patterns of a standalone certificate
        /// whose CA joined `groups` in version `v_min` and left after
        /// `v_max` (`None`: still in): `base.{V_min-V_max}` and
        /// `base.{V_min-V_max}.{0-}` (draft-09 §8.2.2).
        ///
        /// # Errors
        ///
        /// `v_max < v_min`.
        pub fn with_timestamped_standalone_groups(
            self,
            groups: &TimestampedGroups,
            v_min: u64,
            v_max: Option<u64>,
        ) -> Result<Self> {
            let [a, b] = groups
                .inner
                .standalone_patterns(v_min, v_max)
                .map_err(|_| Error::invalid("invalid group versions"))?;
            Ok(Self {
                inner: self.inner.with_pattern(a).with_pattern(b),
            })
        }

        /// Adds the timestamped group pattern of a landmark-relative
        /// certificate whose landmark is active from `active_from` to
        /// `active_until` (excluded, seconds since the Epoch):
        /// `base.{V_min-V_max}.{T_min-T_max}`.
        ///
        /// # Errors
        ///
        /// `v_max < v_min`, no tick inside the interval.
        pub fn with_timestamped_landmark_group(
            self,
            groups: &TimestampedGroups,
            v_min: u64,
            v_max: Option<u64>,
            active_from: u64,
            active_until: u64,
        ) -> Result<Self> {
            let p = groups
                .inner
                .landmark_pattern(v_min, v_max, active_from, active_until)
                .map_err(|_| Error::invalid("invalid landmark activity"))?;
            Ok(Self {
                inner: self.inner.with_pattern(p),
            })
        }
    }
}

/// FN-DSA with provisional identifiers (experimental, decisions.md §1.36).
///
/// The OIDs (`2.25.24361394971048676516136515358588443976.1.1` / `.1.2`)
/// and TLS code points (`0xFE20` / `0xFE21`) are private values chosen by
/// OpenTLS while FIPS 206, `draft-ietf-lamps-fn-dsa-certificates` and
/// `draft-song-tls-fndsa` leave them unassigned: keys, certificates and
/// handshakes produced here are understood by OpenTLS only, and stop being
/// recognised once the official values replace them.
pub mod fn_dsa {
    use std::time::SystemTime;

    use super::{Error, Identity, Result};
    use crate::error::Facade;
    use crate::keys::PublicKey;
    use crate::{CertificateChain, KeyPair, Purpose, TrustStore, VerifiedChain};
    use crypto_core::pqc::FnDsaParams;
    use formats_store::key::{KeySpec, PrivateKey as CorePrivateKey, PublicKey as CorePublicKey};

    /// Provisional OID of FN-DSA-512 (dotted).
    pub const OID_FN_DSA_512: &str = "2.25.24361394971048676516136515358588443976.1.1";
    /// Provisional OID of FN-DSA-1024 (dotted).
    pub const OID_FN_DSA_1024: &str = "2.25.24361394971048676516136515358588443976.1.2";
    /// Provisional TLS `SignatureScheme` of FN-DSA-512.
    pub const TLS_FN_DSA_512: u16 = formats_store::experimental::TLS_FN_DSA_512_PROVISIONAL;
    /// Provisional TLS `SignatureScheme` of FN-DSA-1024.
    pub const TLS_FN_DSA_1024: u16 = formats_store::experimental::TLS_FN_DSA_1024_PROVISIONAL;

    /// FN-DSA parameter set.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Variant {
        /// FN-DSA-512 (NIST category 1).
        FnDsa512,
        /// FN-DSA-1024 (NIST category 5).
        FnDsa1024,
    }

    impl Variant {
        const fn core(self) -> FnDsaParams {
            match self {
                Self::FnDsa512 => FnDsaParams::FnDsa512,
                Self::FnDsa1024 => FnDsaParams::FnDsa1024,
            }
        }
    }

    /// Refuses a key that is not FN-DSA.
    fn only_fn_dsa(key: &CorePublicKey) -> Result<()> {
        if matches!(key, CorePublicKey::FnDsa(_)) {
            Ok(())
        } else {
            Err(Error::invalid(
                "not an FN-DSA key (use the stable API for other algorithms)",
            ))
        }
    }

    /// New FN-DSA key pair, exportable as encrypted PKCS#8
    /// (`KeyPair::to_encrypted_pkcs8_pem`), usable for certificates and
    /// TLS identities (provisional OIDs).
    ///
    /// # Errors
    ///
    /// Random generator unavailable.
    pub fn generate(variant: Variant) -> Result<KeyPair> {
        KeyPair::from_core_experimental(
            CorePrivateKey::generate(KeySpec::FnDsa(variant.core())).facade()?,
        )
    }

    /// FN-DSA key pair from a PEM `PRIVATE KEY` or, with `password`,
    /// `ENCRYPTED PRIVATE KEY` (provisional OID).
    ///
    /// # Errors
    ///
    /// Invalid PEM, wrong password, or not an FN-DSA key.
    pub fn key_pair_from_pem(text: &[u8], password: Option<&[u8]>) -> Result<KeyPair> {
        let key = match password {
            Some(p) => CorePrivateKey::from_pem_with_password(text, p),
            None => CorePrivateKey::from_pem(text),
        }
        .facade()?;
        only_fn_dsa(&key.public_key())?;
        KeyPair::from_core_experimental(key)
    }

    /// FN-DSA key pair from an unencrypted PKCS#8 `PrivateKeyInfo` (DER).
    ///
    /// # Errors
    ///
    /// Invalid DER or not an FN-DSA key.
    pub fn key_pair_from_pkcs8_der(der: &[u8]) -> Result<KeyPair> {
        let key = CorePrivateKey::from_der(der).facade()?;
        only_fn_dsa(&key.public_key())?;
        KeyPair::from_core_experimental(key)
    }

    /// FN-DSA public key from its DER `SubjectPublicKeyInfo` (provisional
    /// OID).
    ///
    /// # Errors
    ///
    /// Invalid DER or not an FN-DSA key.
    pub fn public_key_from_der(der: &[u8]) -> Result<PublicKey> {
        let key = CorePublicKey::from_der(der).facade()?;
        only_fn_dsa(&key)?;
        Ok(PublicKey::from_core(key))
    }

    /// FN-DSA public key from a PEM `PUBLIC KEY` block.
    ///
    /// # Errors
    ///
    /// Invalid PEM or not an FN-DSA key.
    pub fn public_key_from_pem(text: &[u8]) -> Result<PublicKey> {
        let key = CorePublicKey::from_pem(text).facade()?;
        only_fn_dsa(&key)?;
        Ok(PublicKey::from_core(key))
    }

    /// Identity (chain + key) whose key is FN-DSA: PEM chain, end entity
    /// first, and PEM private key (`PRIVATE KEY`).
    ///
    /// # Errors
    ///
    /// Invalid PEM, not an FN-DSA key, key not matching the certificate.
    pub fn identity_from_pem(chain_pem: &[u8], key_pem: &[u8]) -> Result<Identity> {
        let key = CorePrivateKey::from_pem(key_pem).facade()?;
        only_fn_dsa(&key.public_key())?;
        let chain = pki_x509::X509::all_from_pem(chain_pem).facade()?;
        Identity::assemble_with(chain.iter().map(|c| c.der().to_vec()).collect(), key, true)
    }

    /// [`CertificateChain::verify`] also accepting FN-DSA keys and
    /// signatures anywhere in the chain.
    ///
    /// # Errors
    ///
    /// As [`CertificateChain::verify`].
    pub fn verify_chain(
        chain: &CertificateChain,
        anchors: &TrustStore,
        purpose: &Purpose,
        time: Option<SystemTime>,
    ) -> Result<VerifiedChain> {
        chain.verify_with(anchors, purpose, time, true)
    }
}

impl ClientConfigBuilder {
    /// **Experimental, no semver promise** (decisions.md §1.36). Offers the
    /// FN-DSA TLS 1.3 signature schemes (provisional private-use code
    /// points `0xFE20` / `0xFE21`, understood by OpenTLS only) and accepts
    /// FN-DSA keys and signatures in the server's chain; a client FN-DSA
    /// identity signs only when the server requested the scheme. Off by
    /// default.
    #[doc(hidden)]
    pub fn experimental_fn_dsa(mut self) -> Self {
        self.experimental_fn_dsa = true;
        self
    }
}

impl ServerConfigBuilder {
    /// **Experimental, no semver promise.** Requests the FN-DSA schemes
    /// from authenticating clients and accepts FN-DSA client chains, as
    /// [`ClientConfigBuilder::experimental_fn_dsa`]. The server's own
    /// FN-DSA identity is used whenever the client offers the scheme.
    #[doc(hidden)]
    pub fn experimental_fn_dsa(mut self) -> Self {
        self.experimental_fn_dsa = true;
        self
    }
}

impl ClientConfigBuilder {
    /// **Experimental, no semver promise.** Requests trust anchor IDs and
    /// verifies Merkle Tree server certificates through `trust`'s CAs
    /// (TLS 1.3 only); other certificates still go to the X.509 anchors,
    /// which stay required. Off by default.
    #[doc(hidden)]
    pub fn experimental_merkle_tree_trust(mut self, trust: mtc::MerkleTreeTrust) -> Self {
        self.experimental_mtc = Some(trust.inner);
        self
    }

    /// **Experimental, no semver promise.** Client certification paths
    /// selected by the trust anchor IDs of the server's `CertificateRequest`,
    /// in preference order (TLS 1.3 only); the client identity of the
    /// configuration is the X.509 fallback. Off by default.
    #[doc(hidden)]
    pub fn experimental_client_trust_anchor_candidates(
        mut self,
        candidates: Vec<mtc::TrustAnchorCandidate>,
    ) -> Self {
        self.experimental_client_trust_anchors = candidates.into_iter().map(|c| c.inner).collect();
        self
    }
}

impl ServerConfigBuilder {
    /// **Experimental, no semver promise.** Certification paths selected by
    /// the client's trust anchor IDs, in preference order (landmark-relative
    /// before standalone); the identity of the configuration is the X.509
    /// fallback. Off by default.
    #[doc(hidden)]
    pub fn experimental_trust_anchor_candidates(
        mut self,
        candidates: Vec<mtc::TrustAnchorCandidate>,
    ) -> Self {
        self.experimental_trust_anchors = candidates.into_iter().map(|c| c.inner).collect();
        self
    }

    /// **Experimental, no semver promise.** Requests `trust`'s trust anchor
    /// IDs in the `CertificateRequest` and verifies Merkle Tree client
    /// certificates through its CAs (`clientAuth` when `extendedKeyUsage`
    /// is present; TLS 1.3 only). Client authentication must still be
    /// configured; other client certificates go to its X.509 anchors. Off
    /// by default.
    #[doc(hidden)]
    pub fn experimental_client_merkle_tree_trust(mut self, trust: mtc::MerkleTreeTrust) -> Self {
        self.experimental_client_mtc = Some(trust.inner);
        self
    }
}

impl ClientConnection {
    /// **Experimental.** Trust anchor IDs (dotted) the server listed as
    /// available (recovery, draft-ietf-tls-trust-anchor-ids-08 §5.6).
    #[doc(hidden)]
    #[must_use]
    pub fn experimental_server_trust_anchors(&self) -> Vec<String> {
        self.inner
            .server_trust_anchors()
            .iter()
            .map(|b| mtc::display(b))
            .collect()
    }

    /// **Experimental.** Was the server certificate a Merkle Tree
    /// certificate verified through a configured CA?
    #[doc(hidden)]
    #[must_use]
    pub fn experimental_peer_is_merkle_tree_certificate(&self) -> bool {
        self.inner.peer_is_merkle_tree_certificate()
    }

    /// **Experimental.** Did the server mark its path as matching our
    /// trust anchor IDs (§5.5)?
    #[doc(hidden)]
    #[must_use]
    pub fn experimental_trust_anchor_matched(&self) -> bool {
        self.inner.trust_anchor_matched()
    }

    /// **Experimental.** Recovery (draft-ietf-tls-trust-anchor-ids-08
    /// §5.6) after this connection failed or its certificate was not
    /// trusted: `config` (the configuration this connection was opened
    /// with) requesting exactly one trust anchor ID the server listed and
    /// the client trusts, for a new connection to the same endpoint made by
    /// the application. `None`: nothing to retry with, or this connection
    /// was already a retry.
    #[doc(hidden)]
    #[must_use]
    pub fn experimental_trust_anchor_retry(&self, config: &ClientConfig) -> Option<ClientConfig> {
        let inner = self.inner.trust_anchor_retry_config()?;
        Some(ClientConfig {
            inner: Arc::new(inner),
            ..config.clone()
        })
    }

    /// **Experimental.** Answers the server's authenticator request like
    /// [`Self::exported_authenticator`], first with the configured client
    /// trust anchor candidates its `trust_anchors` matches, otherwise
    /// `fallback`; returns the authenticator and the trust anchor ID
    /// (dotted) of the candidate sent.
    ///
    /// # Errors
    ///
    /// As [`Self::exported_authenticator`].
    #[doc(hidden)]
    pub fn experimental_trust_anchor_authenticator(
        &mut self,
        request: &[u8],
        fallback: Option<&Identity>,
    ) -> Result<(Vec<u8>, Option<String>)> {
        let cert = fallback.map(|i| &*i.certified);
        let (out, id) = self
            .inner
            .trust_anchor_exported_authenticator(request, cert)
            .facade()?;
        Ok((out, id.as_deref().map(mtc::display)))
    }

    /// **Experimental.** [`Self::validate_exported_authenticator`], then
    /// the trust anchor ID checks: a Merkle Tree end entity is verified
    /// for `server_name` through the configured CAs; a marked X.509 path
    /// passes the strict check when it is on.
    ///
    /// # Errors
    ///
    /// As [`Self::validate_exported_authenticator`];
    /// [`ErrorKind::Certificate`](crate::ErrorKind::Certificate) for a
    /// failed check.
    #[doc(hidden)]
    pub fn experimental_validate_trust_anchor_authenticator(
        &mut self,
        request: Option<&[u8]>,
        authenticator: &[u8],
        server_name: &str,
    ) -> Result<mtc::TrustAnchorAuthenticator> {
        let v = self
            .inner
            .validate_exported_authenticator(request, authenticator)
            .facade()?;
        let merkle_tree_verified = self
            .inner
            .verify_authenticator_trust_anchors(&v, server_name)
            .facade()?;
        authenticator_outcome(v, merkle_tree_verified)
    }

    /// **Experimental.** Trust anchor ID (dotted) of the client candidate
    /// path sent because it matched the server's `CertificateRequest`
    /// (`None`: ordinary client identity).
    #[doc(hidden)]
    #[must_use]
    pub fn experimental_selected_client_trust_anchor(&self) -> Option<String> {
        self.inner.selected_client_trust_anchor().map(mtc::display)
    }
}

impl ServerConnection {
    /// **Experimental.** Trust anchor ID (dotted) of the candidate path sent
    /// because it matched the client's request (`None`: fallback identity).
    #[doc(hidden)]
    #[must_use]
    pub fn experimental_selected_trust_anchor(&self) -> Option<String> {
        self.inner.selected_trust_anchor().map(mtc::display)
    }

    /// **Experimental.** Was the client certificate a Merkle Tree
    /// certificate verified through a configured CA?
    #[doc(hidden)]
    #[must_use]
    pub fn experimental_client_is_merkle_tree_certificate(&self) -> bool {
        self.inner.client_is_merkle_tree_certificate()
    }

    /// **Experimental.** Answers the client's authenticator request like
    /// [`Self::exported_authenticator`], first with the configured trust
    /// anchor candidates its `trust_anchors` matches, otherwise `fallback`;
    /// returns the authenticator and the trust anchor ID (dotted) of the
    /// candidate sent.
    ///
    /// # Errors
    ///
    /// As [`Self::exported_authenticator`].
    #[doc(hidden)]
    pub fn experimental_trust_anchor_authenticator(
        &mut self,
        request: &[u8],
        fallback: Option<&Identity>,
    ) -> Result<(Vec<u8>, Option<String>)> {
        let cert = fallback.map(|i| &*i.certified);
        let (out, id) = self
            .inner
            .trust_anchor_exported_authenticator(request, cert)
            .facade()?;
        Ok((out, id.as_deref().map(mtc::display)))
    }

    /// **Experimental.** [`Self::validate_exported_authenticator`], then
    /// the trust anchor ID checks with the client Merkle Tree trust
    /// (`clientAuth`, no name).
    ///
    /// # Errors
    ///
    /// As [`Self::validate_exported_authenticator`];
    /// [`ErrorKind::Certificate`](crate::ErrorKind::Certificate) for a
    /// failed check.
    #[doc(hidden)]
    pub fn experimental_validate_trust_anchor_authenticator(
        &mut self,
        request: &[u8],
        authenticator: &[u8],
    ) -> Result<mtc::TrustAnchorAuthenticator> {
        let v = self
            .inner
            .validate_exported_authenticator(request, authenticator)
            .facade()?;
        let merkle_tree_verified = self.inner.verify_authenticator_trust_anchors(&v).facade()?;
        authenticator_outcome(v, merkle_tree_verified)
    }
}

/// Façade outcome of a validated authenticator.
fn authenticator_outcome(
    v: tls_proto::exported_auth::ValidatedAuthenticator,
    merkle_tree_verified: bool,
) -> Result<mtc::TrustAnchorAuthenticator> {
    let trust_anchor_matched = matches!(
        v,
        tls_proto::exported_auth::ValidatedAuthenticator::Certificate {
            trust_anchor_matched: true,
            ..
        }
    );
    Ok(mtc::TrustAnchorAuthenticator {
        authenticator: ExportedAuthenticator::from_core(v)?,
        trust_anchor_matched,
        merkle_tree_verified,
    })
}

/// May a failed handshake be retried (draft-ietf-tls-trust-anchor-ids-08
/// §5.6: "a connection error or an untrusted certificate")? A certificate
/// refused for another reason is retried only when it was a Merkle Tree
/// certificate of a configured CA, whose IDs the retry then avoids (for an
/// X.509 path the anchor it chained to is not known).
pub(crate) fn retry_allowed(error: &Error, refused_merkle_tree: bool) -> bool {
    use crate::{CertificateError, ErrorKind};
    match error.kind() {
        ErrorKind::Certificate(CertificateError::UnknownIssuer | CertificateError::Invalid) => true,
        ErrorKind::Certificate(_) => refused_merkle_tree,
        ErrorKind::Io | ErrorKind::Protocol | ErrorKind::AlertReceived => true,
        _ => false,
    }
}

/// Wires the experimental settings into the core configurations.
pub(crate) fn apply_client(
    c: tls_proto::config::ClientConfig,
    trust: Option<tls_proto::trust_anchors::MtcClientTrust>,
    candidates: Vec<tls_proto::trust_anchors::TrustAnchorCandidate>,
) -> Result<tls_proto::config::ClientConfig> {
    let c = match trust {
        Some(t) => c.with_mtc_trust(t),
        None => c,
    };
    if candidates.is_empty() {
        return Ok(c);
    }
    c.with_client_trust_anchor_candidates(candidates)
        .map_err(|e| Error::tls(e).into_config())
}

/// Server side of [`apply_client`].
pub(crate) fn apply_server(
    c: tls_proto::config::ServerConfig,
    candidates: Vec<tls_proto::trust_anchors::TrustAnchorCandidate>,
    client_trust: Option<tls_proto::trust_anchors::MtcClientTrust>,
) -> Result<tls_proto::config::ServerConfig> {
    let c = match client_trust {
        Some(t) => c.with_client_mtc_trust(t),
        None => c,
    };
    if candidates.is_empty() {
        return Ok(c);
    }
    c.with_trust_anchor_candidates(candidates)
        .map_err(|e| Error::tls(e).into_config())
}
