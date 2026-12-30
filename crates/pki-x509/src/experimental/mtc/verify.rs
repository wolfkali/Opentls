//! Relying party side (`draft-ietf-plants-merkle-tree-certs-09` §7).
//!
//! An [`MtcTrustAnchor`] holds what §7.1 requires for one Merkle Tree CA:
//! the CA ID, the CA cosigner and other trusted cosigners, a cosigner
//! policy (§7.3), trusted subtrees (§7.4) and revoked serial ranges (§7.5).
//! It is built from a CA certificate (§5.5) or explicitly.
//!
//! [`MtcTrustAnchor::verify_certificate`] implements the signature
//! verification procedure of §7.2. It only replaces the signature check of
//! RFC 5280 path validation: validity dates, names, key usages and
//! revocation stay the caller's job (the draft says the same).
//!
//! Trusted subtrees are only added through
//! [`MtcTrustAnchor::trust_subtree`], which requires a checkpoint whose
//! cosignatures satisfy the policy ([`MtcTrustAnchor::verify_checkpoint`])
//! and a valid subtree consistency proof against it (§7.4); a cosigner may
//! also vouch for that checkpoint by signing a larger checkpoint linked to
//! it by a Merkle consistency proof
//! ([`MtcTrustAnchor::verify_reference_checkpoint`]). A relying party
//! that trusts an update service to have done those checks can use
//! [`MtcTrustAnchor::trust_subtree_unchecked`].

use formats_store::der::Reader;
use formats_store::key::PublicKey;
use formats_store::signature::SignatureAlgorithm;
use formats_store::spki::AlgorithmIdentifier;

use super::proof::{CosignerKey, MtcProof};
use super::tai::TrustAnchorId;
use super::tree::{Hash, Subtree, evaluate_inclusion_proof, hash_leaf, verify_consistency_proof};
use super::{ID_PE_MTC_CA_SHA256, MAX_INDEX, MTC_MIN_SERIAL, MTC_PROOF_ALGORITHM_DER, MtcError};
use crate::Error;
use crate::experimental::raw::RawCert;
use crate::extension::KeyUsage;

/// Largest number of trusted subtrees kept per CA (draft-09 §6.4.2: 338 for
/// one week of hourly landmarks; §7.4 asks for a bound).
pub const DEFAULT_MAX_TRUSTED_SUBTREES: usize = 4096;

/// Largest number of additional cosigners and revoked ranges per CA.
pub const MAX_CONFIG_ITEMS: usize = 1024;

/// Inclusive range of revoked serial numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevokedRange {
    /// First revoked serial.
    pub first: u64,
    /// Last revoked serial (inclusive).
    pub last: u64,
}

/// Cosigner requirements (§7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CosignerPolicy {
    /// A valid CA cosignature is required (authenticity, RECOMMENDED).
    pub require_ca: bool,
    /// Number of distinct additional trusted cosigners whose valid
    /// cosignatures are required (transparency).
    pub quorum: usize,
}

impl Default for CosignerPolicy {
    /// CA cosignature only (applications without transparency requirements,
    /// §7.3).
    fn default() -> Self {
        Self {
            require_ca: true,
            quorum: 0,
        }
    }
}

/// A trusted subtree of one log (§7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedSubtree {
    /// Log number.
    pub log_number: u16,
    /// Subtree and hash.
    pub subtree: Subtree,
}

/// One cosignature on a checkpoint (`CosignedSubtree` with `start = 0`,
/// `end = tree_size`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointSignature {
    /// Cosigner ID.
    pub cosigner_id: TrustAnchorId,
    /// `timestamp` of the signed structure (zero or the signing time).
    pub timestamp: u64,
    /// Signature.
    pub signature: Vec<u8>,
}

/// A cosigned checkpoint of the same log, at least as large as a reference
/// checkpoint, with the Merkle consistency proof between the two
/// (RFC 9162 §2.1.4, which equals the subtree consistency proof of
/// `[0, reference size)`, draft-09 §4.4.1): the second way of §7.4 for a
/// cosigner to vouch for the reference checkpoint.
#[derive(Clone, Copy, Debug)]
pub struct ExtendingCheckpoint<'a> {
    /// Tree size (at least the reference checkpoint's).
    pub tree_size: u64,
    /// Root hash.
    pub root_hash: Hash,
    /// Cosignatures on this checkpoint.
    pub signatures: &'a [CheckpointSignature],
    /// Consistency proof from the reference checkpoint to this one.
    pub consistency_proof: &'a [u8],
}

/// A checkpoint whose cosignatures satisfied the policy; only
/// [`MtcTrustAnchor::verify_checkpoint`] creates one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    /// Log number.
    log_number: u16,
    /// Tree size.
    tree_size: u64,
    /// Root hash.
    root_hash: Hash,
}

impl VerifiedCheckpoint {
    /// Log number.
    #[must_use]
    pub const fn log_number(&self) -> u16 {
        self.log_number
    }

    /// Tree size.
    #[must_use]
    pub const fn tree_size(&self) -> u64 {
        self.tree_size
    }

    /// Root hash.
    #[must_use]
    pub const fn root_hash(&self) -> &Hash {
        &self.root_hash
    }
}

/// How the subtree of a verified certificate was authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authentication {
    /// Trusted subtree (landmark-relative certificate).
    TrustedSubtree,
    /// Cosignatures satisfying the policy: the cosigners whose signature
    /// verified.
    Cosigners(Vec<TrustAnchorId>),
}

/// Result of a successful verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtcVerification {
    /// Log number (serial >> 48).
    pub log_number: u16,
    /// Entry index (low 48 bits of the serial).
    pub index: u64,
    /// Subtree proven, with the hash computed from the certificate.
    pub subtree: Subtree,
    /// How the subtree was trusted.
    pub authentication: Authentication,
}

/// Configuration of one Merkle Tree CA (§7.1).
#[derive(Clone, Debug)]
pub struct MtcTrustAnchor {
    /// CA cosigner; its ID is the CA ID.
    ca: CosignerKey,
    /// Other trusted cosigners (distinct IDs).
    cosigners: Vec<CosignerKey>,
    /// Cosigner policy.
    policy: CosignerPolicy,
    /// Trusted subtrees.
    trusted: Vec<TrustedSubtree>,
    /// Bound on `trusted`.
    max_trusted: usize,
    /// Revoked serial ranges.
    revoked: Vec<RevokedRange>,
}

/// Unsigned value of a serial INTEGER (content octets), `None` if negative
/// or above 2^64 - 1 (§7.2 step 3).
pub(super) fn serial_u64(content: &[u8]) -> Option<u64> {
    let first = *content.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let mag = if first == 0 {
        content.get(1..)?
    } else {
        content
    };
    if mag.len() > 8 {
        return None;
    }
    Some(mag.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
}

impl MtcTrustAnchor {
    /// Trust anchor for the CA whose cosigner is `ca` (its ID is the CA
    /// ID), default policy, no trusted subtree, no revoked range.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidCaCertificate`] if the algorithm does not match the
    /// key.
    pub fn new(ca: CosignerKey) -> Result<Self, MtcError> {
        if !ca.algorithm.matches_key(&ca.key) {
            return Err(MtcError::InvalidCaCertificate);
        }
        Ok(Self {
            ca,
            cosigners: Vec::new(),
            policy: CosignerPolicy::default(),
            trusted: Vec::new(),
            max_trusted: DEFAULT_MAX_TRUSTED_SUBTREES,
            revoked: Vec::new(),
        })
    }

    /// Trust anchor from a Merkle Tree CA certificate (§5.5, §7.1): CA ID
    /// from the subject, CA cosigner from the subject public key and the
    /// critical `id-pe-mtcCertificationAuthority-SHA256` extension, revoked
    /// ranges `[0, minSerial)` and `(maxSerial, 2^64)`. The certificate's own
    /// signature is not checked (it is a trust anchor, typically unsigned,
    /// RFC 9925).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidCaCertificate`] (missing or non-critical MTC
    /// extension, key usage without `keyCertSign`, basic constraints
    /// without `cA`, serial bounds outside `[2^48, 2^64 - 1]` or inverted,
    /// algorithm inconsistent with the key); [`MtcError::InvalidTrustAnchorId`]
    /// (subject); parse errors.
    pub fn from_ca_certificate(der: &[u8]) -> Result<Self, Error> {
        let raw = RawCert::parse(der)?;
        let cert = &raw.cert;
        let ca_id = TrustAnchorId::from_name(&cert.subject)?;
        let ext = cert
            .extension(ID_PE_MTC_CA_SHA256)
            .ok_or(MtcError::InvalidCaCertificate)?;
        if !ext.critical {
            return Err(MtcError::InvalidCaCertificate.into());
        }
        let ku = cert.key_usage()?.ok_or(MtcError::InvalidCaCertificate)?;
        let bc = cert
            .basic_constraints()?
            .ok_or(MtcError::InvalidCaCertificate)?;
        if !ku.has(KeyUsage::KEY_CERT_SIGN) || !bc.ca {
            return Err(MtcError::InvalidCaCertificate.into());
        }
        let mut r = Reader::new(ext.value);
        let mut s = r.sequence()?;
        r.finish()?;
        let alg = AlgorithmIdentifier::read(&mut s)?;
        let min = s.u64()?;
        let max = s.u64()?;
        s.finish()?;
        if min < MTC_MIN_SERIAL || max < MTC_MIN_SERIAL || min > max {
            return Err(MtcError::InvalidCaCertificate.into());
        }
        let algorithm = SignatureAlgorithm::from_algorithm(&alg)?;
        let key = PublicKey::from_der(cert.spki)?;
        let mut ta = Self::new(CosignerKey {
            id: ca_id,
            key,
            algorithm,
        })?;
        ta.revoked.push(RevokedRange {
            first: 0,
            last: min - 1,
        });
        if max < u64::MAX {
            ta.revoked.push(RevokedRange {
                first: max + 1,
                last: u64::MAX,
            });
        }
        Ok(ta)
    }

    /// CA ID.
    #[must_use]
    pub const fn ca_id(&self) -> &TrustAnchorId {
        &self.ca.id
    }

    /// Current policy.
    #[must_use]
    pub const fn policy(&self) -> CosignerPolicy {
        self.policy
    }

    /// Revoked ranges.
    #[must_use]
    pub fn revoked(&self) -> &[RevokedRange] {
        &self.revoked
    }

    /// Trusted subtrees.
    #[must_use]
    pub fn trusted_subtrees(&self) -> &[TrustedSubtree] {
        &self.trusted
    }

    /// Adds a trusted cosigner (e.g. a witness or mirror).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidCaCertificate`]: ID already known, algorithm not
    /// matching the key, too many cosigners.
    pub fn add_cosigner(&mut self, cosigner: CosignerKey) -> Result<(), MtcError> {
        if cosigner.id == self.ca.id
            || self.cosigners.iter().any(|c| c.id == cosigner.id)
            || !cosigner.algorithm.matches_key(&cosigner.key)
            || self.cosigners.len() >= MAX_CONFIG_ITEMS
        {
            return Err(MtcError::InvalidCaCertificate);
        }
        self.cosigners.push(cosigner);
        Ok(())
    }

    /// Sets the cosigner policy.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidCaCertificate`] for a policy that requires no
    /// signature at all, or more additional cosigners than configured.
    pub fn set_policy(&mut self, policy: CosignerPolicy) -> Result<(), MtcError> {
        if (!policy.require_ca && policy.quorum == 0) || policy.quorum > self.cosigners.len() {
            return Err(MtcError::InvalidCaCertificate);
        }
        self.policy = policy;
        Ok(())
    }

    /// Adds a revoked serial range.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidCaCertificate`] (`first > last`, too many ranges).
    pub fn revoke(&mut self, range: RevokedRange) -> Result<(), MtcError> {
        if range.first > range.last || self.revoked.len() >= MAX_CONFIG_ITEMS {
            return Err(MtcError::InvalidCaCertificate);
        }
        self.revoked.push(range);
        Ok(())
    }

    /// Sets the bound on trusted subtrees (§7.4: newer ones beyond it are
    /// refused).
    pub const fn set_max_trusted_subtrees(&mut self, max: usize) {
        self.max_trusted = max;
    }

    /// Known cosigner with this ID (the CA cosigner included).
    fn cosigner(&self, id: &TrustAnchorId) -> Option<&CosignerKey> {
        if *id == self.ca.id {
            Some(&self.ca)
        } else {
            self.cosigners.iter().find(|c| c.id == *id)
        }
    }

    /// Applies the policy to the IDs whose signature verified.
    fn satisfied(&self, valid: &[TrustAnchorId]) -> bool {
        let ca = valid.contains(&self.ca.id);
        let others = valid.iter().filter(|id| **id != self.ca.id).count();
        (ca || !self.policy.require_ca) && others >= self.policy.quorum && !valid.is_empty()
    }

    /// Verifies the cosignatures of a checkpoint (`[0, tree_size)` of log
    /// `log_number` with root `root_hash`) against the policy (§7.4).
    /// Unknown cosigners and invalid signatures are ignored; the policy
    /// decides.
    ///
    /// # Errors
    ///
    /// [`MtcError::Untrusted`] (policy not satisfied); invalid log number or
    /// tree size.
    pub fn verify_checkpoint(
        &self,
        log_number: u16,
        tree_size: u64,
        root_hash: &Hash,
        signatures: &[CheckpointSignature],
    ) -> Result<VerifiedCheckpoint, Error> {
        self.verify_reference_checkpoint(log_number, tree_size, root_hash, signatures, &[])
    }

    /// Verifies a reference checkpoint (`[0, tree_size)` of log
    /// `log_number` with root `root_hash`) as §7.4 allows: each cosigner
    /// counts toward the policy if it signed the reference checkpoint
    /// itself (`signatures`) or signed one of the `extending` checkpoints
    /// whose consistency proof from the reference verifies. A cosigner
    /// counts once; unknown cosigners, invalid signatures and extending
    /// checkpoints whose proof does not verify are ignored; the policy
    /// decides.
    ///
    /// # Errors
    ///
    /// [`MtcError::Untrusted`] (policy not satisfied); [`MtcError::Malformed`]
    /// (tree size above 2^48 - 1, more than
    /// [`super::proof::MAX_COSIGNATURES`] signatures or extending
    /// checkpoints, or in one extending checkpoint); invalid log number.
    pub fn verify_reference_checkpoint(
        &self,
        log_number: u16,
        tree_size: u64,
        root_hash: &Hash,
        signatures: &[CheckpointSignature],
        extending: &[ExtendingCheckpoint<'_>],
    ) -> Result<VerifiedCheckpoint, Error> {
        let max = super::proof::MAX_COSIGNATURES;
        if tree_size > MAX_INDEX
            || signatures.len() > max
            || extending.len() > max
            || extending
                .iter()
                .any(|x| x.tree_size > MAX_INDEX || x.signatures.len() > max)
        {
            return Err(MtcError::Malformed.into());
        }
        let log_id = self.ca.id.log_id(log_number)?;
        let mut valid: Vec<TrustAnchorId> = Vec::new();
        self.collect_valid(&log_id, tree_size, root_hash, signatures, &mut valid);
        for x in extending {
            // The proof links the reference to `x`; a proof that does not
            // verify gives `x` no weight (ignored like a bad signature).
            if x.tree_size < tree_size
                || verify_consistency_proof(
                    x.tree_size,
                    0,
                    tree_size,
                    x.consistency_proof,
                    root_hash,
                    &x.root_hash,
                )
                .is_err()
            {
                continue;
            }
            self.collect_valid(&log_id, x.tree_size, &x.root_hash, x.signatures, &mut valid);
        }
        if !self.satisfied(&valid) {
            return Err(MtcError::Untrusted.into());
        }
        Ok(VerifiedCheckpoint {
            log_number,
            tree_size,
            root_hash: *root_hash,
        })
    }

    /// Adds to `valid` the known cosigners not yet in it whose signature on
    /// checkpoint `[0, tree_size)` with root `root_hash` verifies.
    fn collect_valid(
        &self,
        log_id: &TrustAnchorId,
        tree_size: u64,
        root_hash: &Hash,
        signatures: &[CheckpointSignature],
        valid: &mut Vec<TrustAnchorId>,
    ) {
        let subtree = Subtree {
            start: 0,
            end: tree_size,
            hash: *root_hash,
        };
        for s in signatures {
            if valid.contains(&s.cosigner_id) {
                continue;
            }
            if let Some(c) = self.cosigner(&s.cosigner_id)
                && c.verify(s.timestamp, log_id, &subtree, &s.signature)
                    .is_ok()
            {
                valid.push(s.cosigner_id.clone());
            }
        }
    }

    /// Adds `subtree` of the checkpoint's log as trusted after checking its
    /// subtree consistency proof against the checkpoint (§7.4).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidSubtree`] / [`MtcError::InvalidProof`];
    /// [`MtcError::InvalidLandmark`] when the bound on trusted subtrees is
    /// reached.
    pub fn trust_subtree(
        &mut self,
        checkpoint: &VerifiedCheckpoint,
        subtree: Subtree,
        consistency_proof: &[u8],
    ) -> Result<(), MtcError> {
        verify_consistency_proof(
            checkpoint.tree_size,
            subtree.start,
            subtree.end,
            consistency_proof,
            &subtree.hash,
            &checkpoint.root_hash,
        )?;
        self.trust_subtree_unchecked(TrustedSubtree {
            log_number: checkpoint.log_number,
            subtree,
        })
    }

    /// Adds a trusted subtree whose consistency the caller has already
    /// established (update service trusted per §7.4).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidSubtree`] (invalid subtree, log number 0);
    /// [`MtcError::InvalidLandmark`] (bound reached, or a different hash for
    /// a subtree already trusted).
    pub fn trust_subtree_unchecked(&mut self, t: TrustedSubtree) -> Result<(), MtcError> {
        if t.log_number == 0 || !super::tree::is_valid_subtree(t.subtree.start, t.subtree.end) {
            return Err(MtcError::InvalidSubtree);
        }
        if let Some(old) = self.find_trusted(t.log_number, t.subtree.start, t.subtree.end) {
            return if crypto_core::ct::eq(&old.subtree.hash, &t.subtree.hash) {
                Ok(())
            } else {
                Err(MtcError::InvalidLandmark)
            };
        }
        if self.trusted.len() >= self.max_trusted {
            return Err(MtcError::InvalidLandmark);
        }
        self.trusted.push(t);
        Ok(())
    }

    /// Trusted subtree with these coordinates.
    fn find_trusted(&self, log_number: u16, start: u64, end: u64) -> Option<&TrustedSubtree> {
        self.trusted.iter().find(|t| {
            t.log_number == log_number && t.subtree.start == start && t.subtree.end == end
        })
    }

    /// Verifies the signature of a Merkle Tree certificate issued by this CA
    /// (§7.2). The certificate must be strict DER.
    ///
    /// # Errors
    ///
    /// [`Error::Mtc`] with the step that failed; parse errors.
    pub fn verify_certificate(&self, der: &[u8]) -> Result<MtcVerification, Error> {
        let raw = RawCert::parse(der)?;
        // Step 1 (the outer algorithm equals the inner one: checked by the
        // parse).
        if raw.tbs.signature != MTC_PROOF_ALGORITHM_DER {
            return Err(MtcError::NotMtcCertificate.into());
        }
        // Step 2: whole number of bytes (checked by the parse), strict
        // MTCProof without trailing data.
        let proof = MtcProof::parse(raw.cert.signature)?;
        // Steps 3 to 5.
        let serial = serial_u64(raw.cert.serial).ok_or(MtcError::InvalidSerial)?;
        if self
            .revoked
            .iter()
            .any(|r| r.first <= serial && serial <= r.last)
        {
            return Err(MtcError::Revoked.into());
        }
        let index = serial & MAX_INDEX;
        let log_number = u16::try_from(serial >> 48).map_err(|_| MtcError::InvalidSerial)?;
        if log_number == 0 {
            return Err(MtcError::InvalidSerial.into());
        }
        // Step 6: the issuer must be this CA.
        let issuer = TrustAnchorId::from_name(&raw.cert.issuer)?;
        if issuer != self.ca.id {
            return Err(MtcError::WrongIssuer.into());
        }
        let log_id = issuer.log_id(log_number)?;
        // Steps 7 to 9.
        let data = super::entry::tbs_cert_entry_data(&raw.tbs)?;
        let entry = super::entry::tbs_cert_log_entry(&proof.extensions, &data)?;
        let entry_hash = hash_leaf(&entry);
        // Step 10.
        let expected = evaluate_inclusion_proof(
            index,
            &entry_hash,
            proof.start,
            proof.end,
            &proof.inclusion_proof,
        )?;
        let subtree = Subtree {
            start: proof.start,
            end: proof.end,
            hash: expected,
        };
        // Step 11.
        if let Some(t) = self.find_trusted(log_number, proof.start, proof.end) {
            return if crypto_core::ct::eq(&t.subtree.hash, &expected) {
                Ok(MtcVerification {
                    log_number,
                    index,
                    subtree,
                    authentication: Authentication::TrustedSubtree,
                })
            } else {
                Err(MtcError::Untrusted.into())
            };
        }
        // Step 12: unknown cosigners ignored, timestamp zero.
        let mut valid: Vec<TrustAnchorId> = Vec::new();
        for c in &proof.signatures {
            if let Some(k) = self.cosigner(&c.cosigner_id)
                && k.verify(0, &log_id, &subtree, &c.signature).is_ok()
            {
                valid.push(c.cosigner_id.clone());
            }
        }
        if !self.satisfied(&valid) {
            return Err(MtcError::Untrusted.into());
        }
        Ok(MtcVerification {
            log_number,
            index,
            subtree,
            authentication: Authentication::Cosigners(valid),
        })
    }
}
