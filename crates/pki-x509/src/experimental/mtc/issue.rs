//! CA side (`draft-ietf-plants-merkle-tree-certs-09` §5, §6): one issuance
//! log held in memory, CA cosignatures, standalone and landmark-relative
//! certificates.
//!
//! The flow of §6.3: [`MtcCa::add`] appends the `TBSCertificateLogEntry`
//! of a template and returns the final `TBSCertificate` (serial
//! `log_number << 48 | index`, signature `id-alg-mtcProof`);
//! [`MtcCa::checkpoint`] signs the checkpoint and the (at most two) subtrees
//! covering the entries added since the previous checkpoint (§4.5);
//! external cosignatures are attached with [`MtcCa::add_cosignature`];
//! [`MtcCa::standalone_certificate`] assembles the certificate.
//! [`MtcCa::allocate_landmark`] and [`MtcCa::landmark_certificate`] follow
//! §6.4.
//!
//! The CA keeps the log entries themselves (served as entry bundles,
//! [`super::tlog`]) and the latest checkpoint with every cosignature
//! collected on it, as signed-note lines ([`super::note`]); the serving
//! formats are in [`super::tlog`], the cosigner request protocol in
//! [`super::witness`], persistence in [`super::state`]. The CA adds no
//! entry extension: none is defined, and a CA must not certify what it does
//! not recognise (§5.4).

use formats_store::der::{self, BitStringOctets, Constructed, Raw, Tag, Time};
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::signature::SignatureAlgorithm;

use super::entry::{self, encode_extensions};
use super::landmark::LandmarkSequence;
use super::note::{self, Checkpoint, Note, NoteSignature};
use super::proof::{Cosignature, CosignerKey, MtcProof, cosign};
use super::tai::TrustAnchorId;
use super::tree::{Hash, MerkleTree, Subtree, covering_subtrees};
use super::verify::CheckpointSignature;
use super::{ID_PE_MTC_CA_SHA256, MAX_INDEX, MTC_PROOF_ALGORITHM_DER, MtcError};
use crate::experimental::raw::RawTbs;
use crate::ocsp::OwnedExtension;
use crate::{Error, X509};

/// Content of a certificate to issue (§6.1): everything the CA certifies.
#[derive(Clone, Debug)]
pub struct TbsTemplate {
    /// Subject name (DER).
    pub subject: Vec<u8>,
    /// Subject public key (SubjectPublicKeyInfo DER); must decode into an
    /// allowed key.
    pub spki: Vec<u8>,
    /// Start of validity.
    pub not_before: Time,
    /// End of validity.
    pub not_after: Time,
    /// X.509 extensions, in order.
    pub extensions: Vec<OwnedExtension>,
}

/// An entry added to the log, waiting for a checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingCertificate {
    /// Entry index.
    pub index: u64,
    /// Final `TBSCertificate` (DER).
    pub tbs: Vec<u8>,
}

/// A subtree signed by the CA, with the cosignatures collected for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedSubtree {
    /// Subtree and hash.
    pub subtree: Subtree,
    /// CA cosignature first, then external ones.
    pub cosignatures: Vec<Cosignature>,
}

/// The latest checkpoint of the log, with every checkpoint cosignature
/// collected on it (the CA's first), as signed-note signature lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedCheckpoint {
    /// Tree size.
    pub tree_size: u64,
    /// Root hash.
    pub root_hash: Hash,
    /// Note signature lines (CA cosignature first, distinct name and key ID
    /// pairs).
    pub signatures: Vec<NoteSignature>,
}

impl PublishedCheckpoint {
    /// Checkpoint body for the log `log_id`.
    #[must_use]
    pub fn checkpoint(&self, log_id: &TrustAnchorId) -> Checkpoint {
        Checkpoint {
            origin: log_id.origin(),
            tree_size: self.tree_size,
            root_hash: self.root_hash,
            extensions: Vec::new(),
        }
    }

    /// Signed note of this checkpoint (C2SP tlog-checkpoint).
    ///
    /// # Errors
    ///
    /// [`MtcError::Malformed`] (no signature, invalid line).
    pub fn to_note(&self, log_id: &TrustAnchorId) -> Result<Note, MtcError> {
        Note::new(self.checkpoint(log_id).to_text()?, self.signatures.clone())
    }
}

/// A Merkle Tree CA with one issuance log.
#[derive(Debug)]
pub struct MtcCa {
    /// CA ID (also the CA cosigner ID).
    pub(super) ca_id: TrustAnchorId,
    /// Log number of the current log.
    pub(super) log_number: u16,
    /// Log ID.
    pub(super) log_id: TrustAnchorId,
    /// CA cosigner key.
    pub(super) key: PrivateKey,
    /// CA cosigner algorithm.
    pub(super) algorithm: SignatureAlgorithm,
    /// The issuance log.
    pub(super) tree: MerkleTree,
    /// The `MTCLogEntry` values, `entries[i]` hashing to leaf `i`.
    pub(super) entries: Vec<Vec<u8>>,
    /// Tree size at the last checkpoint.
    pub(super) checkpoint_size: u64,
    /// Subtrees signed at checkpoints.
    pub(super) signed: Vec<SignedSubtree>,
    /// Landmark sequence of the log.
    pub(super) landmarks: LandmarkSequence,
    /// Latest checkpoint and its cosignatures.
    pub(super) latest: Option<PublishedCheckpoint>,
}

/// Certificate `{ tbs, id-alg-mtcProof, proof }` (§6.2: the `MTCProof`
/// bytes are the BIT STRING content, no ASN.1 wrapping).
///
/// # Errors
///
/// Encoding error; the result must parse as a certificate.
pub fn assemble_certificate(tbs: &[u8], proof: &MtcProof) -> Result<X509, Error> {
    let p = proof.encode()?;
    let cert = der::to_vec(&Constructed {
        tag: Tag::SEQUENCE,
        items: &[
            &Raw(tbs),
            &Raw(&MTC_PROOF_ALGORITHM_DER),
            &BitStringOctets(&p),
        ],
    })?;
    X509::from_der(cert)
}

impl MtcCa {
    /// CA `ca_id` operating log `log_number` with cosigner key `key`.
    ///
    /// # Errors
    ///
    /// [`MtcError::Issuance`] (log number zero, algorithm not matching the
    /// key); trust anchor ID too long for the log ID.
    pub fn new(
        ca_id: TrustAnchorId,
        log_number: u16,
        key: PrivateKey,
        algorithm: SignatureAlgorithm,
    ) -> Result<Self, MtcError> {
        if log_number == 0 || !algorithm.matches_key(&key.public_key()) {
            return Err(MtcError::Issuance);
        }
        let log_id = ca_id.log_id(log_number)?;
        Ok(Self {
            ca_id,
            log_number,
            log_id,
            key,
            algorithm,
            tree: MerkleTree::new(),
            entries: Vec::new(),
            checkpoint_size: 0,
            signed: Vec::new(),
            landmarks: LandmarkSequence::new(),
            latest: None,
        })
    }

    /// The log entries (`MTCLogEntry` encodings), in index order.
    #[must_use]
    pub fn entries(&self) -> &[Vec<u8>] {
        &self.entries
    }

    /// Latest checkpoint, if any was signed.
    #[must_use]
    pub const fn latest_checkpoint(&self) -> Option<&PublishedCheckpoint> {
        self.latest.as_ref()
    }

    /// Signed note of the latest checkpoint, as served at
    /// `<prefix>/checkpoint` (C2SP tlog-tiles).
    ///
    /// # Errors
    ///
    /// [`MtcError::Issuance`] (no checkpoint yet); encoding error.
    pub fn checkpoint_note(&self) -> Result<Vec<u8>, MtcError> {
        self.latest
            .as_ref()
            .ok_or(MtcError::Issuance)?
            .to_note(&self.log_id)?
            .encode()
    }

    /// Attaches the checkpoint cosignature `sig` of `cosigner` to the
    /// latest checkpoint after verifying it (C2SP tlog-witness
    /// `add-checkpoint` response). Returns `false` if that cosigner's line
    /// is already present.
    ///
    /// # Errors
    ///
    /// [`MtcError::Issuance`] (no checkpoint, zero timestamp, cosigner ID
    /// mismatch, too many signatures); signature verification error.
    pub fn add_checkpoint_cosignature(
        &mut self,
        cosigner: &CosignerKey,
        sig: &super::verify::CheckpointSignature,
    ) -> Result<bool, Error> {
        let latest = self.latest.as_mut().ok_or(MtcError::Issuance)?;
        if sig.timestamp == 0 || sig.cosigner_id != cosigner.id {
            return Err(MtcError::Issuance.into());
        }
        let root = Subtree {
            start: 0,
            end: latest.tree_size,
            hash: latest.root_hash,
        };
        cosigner.verify(sig.timestamp, &self.log_id, &root, &sig.signature)?;
        let line = note::cosignature_line(cosigner, sig)?;
        if latest
            .signatures
            .iter()
            .any(|l| l.name == line.name && l.key_id == line.key_id)
        {
            return Ok(false);
        }
        if latest.signatures.len() >= note::MAX_NOTE_SIGNATURES {
            return Err(MtcError::Issuance.into());
        }
        latest.signatures.push(line);
        Ok(true)
    }

    /// CA ID.
    #[must_use]
    pub const fn ca_id(&self) -> &TrustAnchorId {
        &self.ca_id
    }

    /// Log number.
    #[must_use]
    pub const fn log_number(&self) -> u16 {
        self.log_number
    }

    /// Log ID.
    #[must_use]
    pub const fn log_id(&self) -> &TrustAnchorId {
        &self.log_id
    }

    /// The issuance log tree.
    #[must_use]
    pub const fn tree(&self) -> &MerkleTree {
        &self.tree
    }

    /// Landmark sequence.
    #[must_use]
    pub const fn landmarks(&self) -> &LandmarkSequence {
        &self.landmarks
    }

    /// Subtrees signed so far.
    #[must_use]
    pub fn signed_subtrees(&self) -> &[SignedSubtree] {
        &self.signed
    }

    /// The CA cosigner as relying parties configure it.
    #[must_use]
    pub fn cosigner_key(&self) -> CosignerKey {
        CosignerKey {
            id: self.ca_id.clone(),
            key: self.key.public_key(),
            algorithm: self.algorithm,
        }
    }

    /// Subject name of the CA certificate (the CA ID as a distinguished
    /// name, §5.5).
    ///
    /// # Errors
    ///
    /// Encoding error.
    pub fn ca_name(&self) -> Result<Vec<u8>, Error> {
        self.ca_id.to_name_der()
    }

    /// Value of the critical `id-pe-mtcCertificationAuthority-SHA256`
    /// extension of the CA certificate (§5.5).
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidCaCertificate`] (bounds outside `[2^48, 2^64 - 1]`
    /// or inverted); encoding error.
    pub fn ca_extension(&self, min_serial: u64, max_serial: u64) -> Result<OwnedExtension, Error> {
        if min_serial < super::MTC_MIN_SERIAL || min_serial > max_serial {
            return Err(MtcError::InvalidCaCertificate.into());
        }
        let alg = self.algorithm.to_der()?;
        let value = der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[
                &Raw(&alg),
                &der::SmallUint(min_serial),
                &der::SmallUint(max_serial),
            ],
        })?;
        Ok(OwnedExtension {
            oid: ID_PE_MTC_CA_SHA256.as_bytes().to_vec(),
            critical: true,
            value,
        })
    }

    /// `TBSCertificate` of `t` with serial `serial`.
    fn tbs(&self, t: &TbsTemplate, serial: u64) -> Result<Vec<u8>, Error> {
        // Never certify a key path validation would refuse (as CertBuilder).
        PublicKey::from_der(&t.spki)?;
        let mut body = Vec::new();
        body.extend_from_slice(&crate::encode_tlv(
            Tag::context(0, true),
            &[0x02, 0x01, 0x02],
        )?);
        body.extend_from_slice(&der::to_vec(&der::SmallUint(serial))?);
        body.extend_from_slice(&MTC_PROOF_ALGORITHM_DER);
        body.extend_from_slice(&self.ca_name()?);
        let validity = [
            der::to_vec(&t.not_before.encode_rfc5280())?,
            der::to_vec(&t.not_after.encode_rfc5280())?,
        ]
        .concat();
        body.extend_from_slice(&crate::encode_tlv(Tag::SEQUENCE, &validity)?);
        body.extend_from_slice(&t.subject);
        body.extend_from_slice(&t.spki);
        if !t.extensions.is_empty() {
            let borrowed: Vec<crate::extension::Extension<'_>> = t
                .extensions
                .iter()
                .map(|e| {
                    Ok(crate::extension::Extension {
                        oid: formats_store::oid::ObjectIdentifier::from_content(&e.oid)
                            .map_err(|_| Error::InvalidExtension)?,
                        critical: e.critical,
                        explicit_false: false,
                        value: &e.value,
                    })
                })
                .collect::<Result<_, Error>>()?;
            let seq = crate::csr::encode_extensions(&borrowed)?;
            body.extend_from_slice(&crate::encode_tlv(Tag::context(3, true), &seq)?);
        }
        crate::encode_tlv(Tag::SEQUENCE, &body)
    }

    /// Appends the log entry certifying `t` (§6.3 first step) and returns
    /// the final `TBSCertificate`.
    ///
    /// # Errors
    ///
    /// Template refused (key, extensions, encoding); log full; entry above
    /// 65,535 bytes.
    pub fn add(&mut self, t: &TbsTemplate) -> Result<PendingCertificate, Error> {
        let index = self.tree.len();
        if index >= MAX_INDEX {
            return Err(MtcError::Issuance.into());
        }
        let serial = (u64::from(self.log_number) << 48) | index;
        let tbs = self.tbs(t, serial)?;
        let raw = RawTbs::parse(&tbs)?;
        let data = entry::tbs_cert_entry_data(&raw)?;
        let log_entry = entry::tbs_cert_log_entry(&encode_extensions(&[])?, &data)?;
        let pushed = self.tree.push(&log_entry)?;
        if pushed != index {
            return Err(MtcError::Issuance.into());
        }
        self.entries.push(log_entry);
        Ok(PendingCertificate { index, tbs })
    }

    /// Appends a `null_entry` (§5.2.1) and returns its index.
    ///
    /// # Errors
    ///
    /// Log full.
    pub fn add_null_entry(&mut self) -> Result<u64, MtcError> {
        let e = entry::null_log_entry();
        let index = self.tree.push(&e)?;
        self.entries.push(e.to_vec());
        Ok(index)
    }

    /// Signs a checkpoint of the current tree at `timestamp` (non-zero) and
    /// the subtrees covering the entries added since the previous checkpoint
    /// (§6.3 steps 1 to 3). Returns the checkpoint's root and CA signature.
    ///
    /// # Errors
    ///
    /// [`MtcError::Issuance`] (zero timestamp); signing error.
    pub fn checkpoint(&mut self, timestamp: u64) -> Result<(Subtree, CheckpointSignature), Error> {
        if timestamp == 0 {
            return Err(MtcError::Issuance.into());
        }
        let size = self.tree.len();
        let root = self.tree.subtree(0, size)?;
        let c = cosign(
            &self.ca_id,
            &self.key,
            &self.algorithm,
            timestamp,
            &self.log_id,
            &root,
        )?;
        for (start, end) in covering_subtrees(self.checkpoint_size, size)? {
            if start == end {
                continue;
            }
            let st = self.tree.subtree(start, end)?;
            let sig = cosign(
                &self.ca_id,
                &self.key,
                &self.algorithm,
                0,
                &self.log_id,
                &st,
            )?;
            self.signed.push(SignedSubtree {
                subtree: st,
                cosignatures: vec![sig],
            });
        }
        self.checkpoint_size = size;
        let sig = CheckpointSignature {
            cosigner_id: c.cosigner_id,
            timestamp,
            signature: c.signature,
        };
        self.latest = Some(PublishedCheckpoint {
            tree_size: size,
            root_hash: root.hash,
            signatures: vec![note::cosignature_line(&self.cosigner_key(), &sig)?],
        });
        Ok((root, sig))
    }

    /// Attaches an external cosignature to the signed subtree `[start,
    /// end)` (§6.3 step 4).
    ///
    /// # Errors
    ///
    /// [`MtcError::Issuance`] (unknown subtree, cosigner already present).
    pub fn add_cosignature(
        &mut self,
        start: u64,
        end: u64,
        c: Cosignature,
    ) -> Result<(), MtcError> {
        let s = self
            .signed
            .iter_mut()
            .find(|s| s.subtree.start == start && s.subtree.end == end)
            .ok_or(MtcError::Issuance)?;
        if s.cosignatures
            .iter()
            .any(|x| x.cosigner_id == c.cosigner_id)
            || s.cosignatures.len() >= super::proof::MAX_COSIGNATURES
        {
            return Err(MtcError::Issuance);
        }
        s.cosignatures.push(c);
        Ok(())
    }

    /// Standalone certificate for `p` (§6.3 step 5): the smallest signed
    /// subtree containing the entry, its inclusion proof and cosignatures.
    ///
    /// # Errors
    ///
    /// [`MtcError::Issuance`] (no checkpoint covers the entry yet).
    pub fn standalone_certificate(&self, p: &PendingCertificate) -> Result<X509, Error> {
        let s = self
            .signed
            .iter()
            .filter(|s| s.subtree.start <= p.index && p.index < s.subtree.end)
            .min_by_key(|s| s.subtree.end - s.subtree.start)
            .ok_or(MtcError::Issuance)?;
        let proof = MtcProof {
            extensions: encode_extensions(&[])?,
            start: s.subtree.start,
            end: s.subtree.end,
            inclusion_proof: self
                .tree
                .inclusion_proof(p.index, s.subtree.start, s.subtree.end)?,
            signatures: s.cosignatures.clone(),
        };
        assemble_certificate(&p.tbs, &proof)
    }

    /// Allocates a landmark at the current tree size expiring at `expiry`
    /// (§6.4.2 step 4); `None` if the tree did not grow since the latest
    /// landmark.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`] (expiry before the previous landmark's).
    pub fn allocate_landmark(&mut self, expiry: u64) -> Result<Option<u64>, MtcError> {
        let size = self.tree.len();
        if self.landmarks.latest().is_some_and(|l| l.tree_size == size) {
            return Ok(None);
        }
        self.landmarks.push(size, expiry).map(Some)
    }

    /// Landmark subtree for entry `index` with its hash (what relying
    /// parties predistribute), and the landmark number.
    ///
    /// # Errors
    ///
    /// [`MtcError::InvalidLandmark`] (no landmark covers the entry yet).
    pub fn landmark_subtree(&self, index: u64) -> Result<(u64, Subtree), MtcError> {
        let (number, (start, end)) = self.landmarks.landmark_for_index(index)?;
        Ok((number, self.tree.subtree(start, end)?))
    }

    /// Landmark-relative certificate for `p` (§6.4.4): inclusion proof to
    /// the landmark subtree containing the entry, no cosignature.
    ///
    /// # Errors
    ///
    /// As [`MtcCa::landmark_subtree`].
    pub fn landmark_certificate(&self, p: &PendingCertificate) -> Result<X509, Error> {
        let (_, st) = self.landmark_subtree(p.index)?;
        let proof = MtcProof {
            extensions: encode_extensions(&[])?,
            start: st.start,
            end: st.end,
            inclusion_proof: self.tree.inclusion_proof(p.index, st.start, st.end)?,
            signatures: Vec::new(),
        };
        assemble_certificate(&p.tbs, &proof)
    }
}
