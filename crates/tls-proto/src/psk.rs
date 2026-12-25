//! External PSKs (RFC 8446 §2.2, §4.2.11; RFC 9257; decisions.md §1.22).
//!
//! A key shared out of band, under an identity, authenticates the TLS 1.3
//! handshake without a certificate (connected devices, DTLS). Only the
//! `psk_dhe_ke` mode is accepted: an ephemeral key exchange (ECDHE or
//! post-quantum hybrid) always accompanies the PSK, hence forward
//! secrecy; `psk_ke` (PSK alone) is refused.
//!
//! Client: [`crate::config::ClientConfig::with_external_psk`] offers
//! the identity (zero age, `ext binder` binder); if the server does not
//! select it, the handshake uses a certificate, verified as usual.
//! Server: [`crate::config::ServerConfig::with_external_psks`] looks up
//! the identity in a [`PskStore`]; once selected, neither certificate nor
//! `CertificateRequest` is sent and the suite is chosen with the
//! PSK's hash function. No 0-RTT and no TLS 1.2 over an external PSK.
//!
//! ## Importer (RFC 9258, decisions.md §1.35)
//!
//! An [`ImporterPsk`] (external PSK "EPSK" with its external identity, an
//! application context and the target KDFs) is never used as is: for each
//! target KDF, the importer derives an imported PSK ("IPSK") bound to the
//! protocol (TLS 1.3 `0x0304`, DTLS 1.3 `0xfefc`) and to the KDF:
//!
//! ```text
//!   epskx = HKDF-Extract(0, epsk)
//!   ipskx = HKDF-Expand-Label(epskx, "derived psk", Hash(ImportedIdentity), L)
//! ```
//!
//! with the EPSK's hash function (SHA-256 by default) for HKDF and
//! `Hash`, `L` the output length of the target KDF and the label prefix
//! of the target protocol (`"tls13 "` or `"dtls13"`, RFC 9258 §5.1). The
//! wire identity is the encoded [`ImportedIdentity`]; the binder uses
//! `imp binder` (§5.2), so an imported PSK is accepted only if both peers
//! import it. Client: [`crate::config::ClientConfig::with_imported_psk`]
//! offers one IPSK per target KDF for which a TLS 1.3 suite is offered
//! (§5.1: "a compatible ipskx for each target ciphersuite"). Server:
//! [`ImportedPskStore`] (a [`PskStore`]) recomputes the IPSK of a received
//! identity whose external identity, context, target protocol and target
//! KDF all match a configured importer; anything else is an unknown
//! identity (the handshake falls back to certificates). The same rules as
//! for external PSKs apply (decisions.md §1.22: `psk_dhe_ke` only, TLS 1.3
//! / DTLS 1.3 only, no 0-RTT). RFC 9258 has no test vectors: the
//! derivation is checked against an independent computation from the
//! `crypto-core` HKDF primitives (tests of this module).
//!
//! Validation: `tests/external_psk.rs`, `tests/psk_importer.rs`.

use crate::Error;
use crypto_core::digest::DigestAlgorithm;
use crypto_core::secret::SecretBytes;

/// Smallest accepted key (128 bits of entropy, RFC 9257 §6).
pub const MIN_PSK_LEN: usize = 16;
/// Largest accepted key.
pub const MAX_PSK_LEN: usize = 256;
/// Longest accepted identity (anti-DoS; 2^16 - 1 on the wire).
pub const MAX_IDENTITY_LEN: usize = 1024;

/// External PSK: identity, key and associated hash function.
pub struct ExternalPsk {
    /// Identity (not secret, sent in plaintext).
    identity: Vec<u8>,
    /// Key (wiped on release).
    pub(crate) secret: SecretBytes,
    /// Associated hash function (SHA-256 or SHA-384).
    hash: DigestAlgorithm,
    /// Imported per RFC 9258 (`imp binder` binder) rather than used as is
    /// (`ext binder`).
    imported: bool,
}

impl ExternalPsk {
    /// PSK `secret` under the identity `identity`, associated with `hash`
    /// (SHA-256 by default in RFC 8446 §4.2.11; SHA-384 for the
    /// AES-256-GCM suites).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: empty or too long identity, key of
    /// fewer than 16 bytes or more than 256, hash function other than
    /// SHA-256 or SHA-384.
    pub fn new(identity: &[u8], secret: &[u8], hash: DigestAlgorithm) -> Result<Self, Error> {
        if identity.is_empty() || identity.len() > MAX_IDENTITY_LEN {
            return Err(Error::InvalidConfig("empty or too long PSK identity"));
        }
        if !(MIN_PSK_LEN..=MAX_PSK_LEN).contains(&secret.len()) {
            return Err(Error::InvalidConfig(
                "PSK of fewer than 16 bytes or more than 256",
            ));
        }
        if !matches!(hash, DigestAlgorithm::Sha256 | DigestAlgorithm::Sha384) {
            return Err(Error::InvalidConfig(
                "PSK: hash function SHA-256 or SHA-384",
            ));
        }
        Ok(Self {
            identity: identity.to_vec(),
            secret: SecretBytes::from_slice(secret),
            hash,
            imported: false,
        })
    }

    /// Is this a PSK imported per RFC 9258 (`imp binder` binder)?
    #[must_use]
    pub const fn is_imported(&self) -> bool {
        self.imported
    }

    /// Binder kind of this PSK (RFC 8446 §7.1, RFC 9258 §5.2).
    pub(crate) const fn kind(&self) -> crate::key_schedule::PskKind {
        if self.imported {
            crate::key_schedule::PskKind::Imported
        } else {
            crate::key_schedule::PskKind::External
        }
    }

    /// Identity.
    #[must_use]
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    /// Associated hash function.
    #[must_use]
    pub const fn hash(&self) -> DigestAlgorithm {
        self.hash
    }
}

impl Clone for ExternalPsk {
    fn clone(&self) -> Self {
        Self {
            identity: self.identity.clone(),
            secret: SecretBytes::from_slice(self.secret.expose_secret()),
            hash: self.hash,
            imported: self.imported,
        }
    }
}

impl core::fmt::Debug for ExternalPsk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExternalPsk")
            .field("identity_len", &self.identity.len())
            .field("hash", &self.hash)
            .field("imported", &self.imported)
            .finish_non_exhaustive()
    }
}

/// Lookup of the server's external PSKs by identity (database,
/// device directory…).
pub trait PskStore: Send + Sync {
    /// PSK of the identity `identity`, if it is known.
    fn find(&self, identity: &[u8]) -> Option<ExternalPsk>;

    /// PSK of the identity `identity` on a DTLS 1.3 (`dtls`) or TLS 1.3
    /// connection. The server calls this method; the default ignores the
    /// protocol and calls [`Self::find`]. An importer store
    /// ([`ImportedPskStore`]) uses it to check the `target_protocol` of an
    /// imported identity (RFC 9258 §5.1).
    fn find_for(&self, identity: &[u8], dtls: bool) -> Option<ExternalPsk> {
        let _ = dtls;
        self.find(identity)
    }
}

impl PskStore for Vec<ExternalPsk> {
    fn find(&self, identity: &[u8]) -> Option<ExternalPsk> {
        self.iter().find(|p| p.identity == identity).cloned()
    }
}

/// Longest accepted importer context (anti-DoS; it travels in plaintext
/// in every `ClientHello`, RFC 9258 §9).
pub const MAX_IMPORT_CONTEXT_LEN: usize = 1024;

/// Target protocol of an imported PSK (`ImportedIdentity.target_protocol`,
/// RFC 9258 §5.1): the (D)TLS `ProtocolVersion` the PSK is imported for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetProtocol {
    /// TLS 1.3 (`0x0304`).
    Tls13,
    /// DTLS 1.3 (`0xfefc`).
    Dtls13,
}

impl TargetProtocol {
    /// Wire value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::Tls13 => 0x0304,
            Self::Dtls13 => 0xfefc,
        }
    }

    /// Protocol of the wire value `v`, if it is supported (TLS 1.2 and
    /// earlier are never targets, RFC 9258 §5.1).
    #[must_use]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x0304 => Some(Self::Tls13),
            0xfefc => Some(Self::Dtls13),
            _ => None,
        }
    }

    /// Protocol of a DTLS (`dtls`) or TLS connection.
    #[must_use]
    pub const fn for_dtls(dtls: bool) -> Self {
        if dtls { Self::Dtls13 } else { Self::Tls13 }
    }

    /// Is this DTLS 1.3 (`"dtls13"` label prefix)?
    const fn is_dtls(self) -> bool {
        matches!(self, Self::Dtls13)
    }
}

/// Target KDF of an imported PSK (`ImportedIdentity.target_kdf`, IANA
/// "TLS KDF Identifiers" registry, RFC 9258 §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKdf {
    /// `HKDF_SHA256` (`0x0001`): TLS 1.3 suites with SHA-256.
    HkdfSha256,
    /// `HKDF_SHA384` (`0x0002`): TLS 1.3 suites with SHA-384.
    HkdfSha384,
}

impl TargetKdf {
    /// Both KDFs of the TLS 1.3 suites, SHA-256 first.
    pub const ALL: [Self; 2] = [Self::HkdfSha256, Self::HkdfSha384];

    /// Wire value.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::HkdfSha256 => 0x0001,
            Self::HkdfSha384 => 0x0002,
        }
    }

    /// KDF of the wire value `v`, if it is known.
    #[must_use]
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x0001 => Some(Self::HkdfSha256),
            0x0002 => Some(Self::HkdfSha384),
            _ => None,
        }
    }

    /// Hash function of the KDF (that of the imported PSK and of the
    /// suites it can be used with).
    #[must_use]
    pub const fn hash(self) -> DigestAlgorithm {
        match self {
            Self::HkdfSha256 => DigestAlgorithm::Sha256,
            Self::HkdfSha384 => DigestAlgorithm::Sha384,
        }
    }
}

/// `ImportedIdentity` (RFC 9258 §5.1), sent as the PSK identity:
///
/// ```text
/// struct {
///    opaque external_identity<1...2^16-1>;
///    opaque context<0..2^16-1>;
///    uint16 target_protocol;
///    uint16 target_kdf;
/// } ImportedIdentity;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedIdentity {
    /// External identity of the EPSK.
    pub external_identity: Vec<u8>,
    /// Application context (in plaintext on the wire, RFC 9258 §9).
    pub context: Vec<u8>,
    /// Target protocol (raw value, see [`TargetProtocol`]).
    pub target_protocol: u16,
    /// Target KDF (raw value, see [`TargetKdf`]).
    pub target_kdf: u16,
}

impl ImportedIdentity {
    /// Encoding (the wire PSK identity).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty external identity or a field
    /// longer than 2^16 - 1 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        use crate::codec::{LenPrefix, Writer};
        if self.external_identity.is_empty() {
            return Err(Error::InvalidConfig("empty external identity"));
        }
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.vec(LenPrefix::U16, &self.external_identity)
            .and_then(|()| w.vec(LenPrefix::U16, &self.context))
            .map_err(|_| Error::InvalidConfig("ImportedIdentity field too long"))?;
        w.u16(self.target_protocol);
        w.u16(self.target_kdf);
        Ok(out)
    }

    /// Decodes a wire PSK identity.
    ///
    /// # Errors
    ///
    /// `decode_error` for a malformed structure (empty external identity,
    /// trailing bytes, truncated fields).
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        use crate::codec::{LenPrefix, Reader};
        let mut r = Reader::new(data);
        let external_identity = r.bytes(LenPrefix::U16, 1, 0xffff)?.to_vec();
        let context = r.bytes(LenPrefix::U16, 0, 0xffff)?.to_vec();
        let target_protocol = r.u16()?;
        let target_kdf = r.u16()?;
        r.finish()?;
        Ok(Self {
            external_identity,
            context,
            target_protocol,
            target_kdf,
        })
    }
}

/// External PSK given to the importer (RFC 9258 §5): EPSK, external
/// identity, associated hash function (one at most, §4), context and
/// target KDFs. The EPSK is never used directly in a handshake (§4: "MUST
/// NOT use the keys that are input to the import process for any purpose
/// other than the importer"); it is wiped on release and its `Debug`
/// does not show it.
pub struct ImporterPsk {
    /// External identity.
    external_identity: Vec<u8>,
    /// EPSK (wiped on release).
    epsk: SecretBytes,
    /// EPSK's hash function (HKDF of the importer).
    hash: DigestAlgorithm,
    /// `ImportedIdentity.context`.
    context: Vec<u8>,
    /// Target KDFs, without duplicates, in offer order.
    kdfs: Vec<TargetKdf>,
}

impl ImporterPsk {
    /// EPSK `epsk` under the external identity `external_identity`,
    /// associated with `hash` (SHA-256 when the EPSK has none, RFC 9258
    /// §5.1); empty context, both target KDFs.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`]: empty or too long identity (1024 bytes),
    /// key of fewer than 16 bytes or more than 256, hash function other
    /// than SHA-256 or SHA-384.
    pub fn new(
        external_identity: &[u8],
        epsk: &[u8],
        hash: DigestAlgorithm,
    ) -> Result<Self, Error> {
        // Same bounds as an external PSK used as is.
        ExternalPsk::new(external_identity, epsk, hash)?;
        Ok(Self {
            external_identity: external_identity.to_vec(),
            epsk: SecretBytes::from_slice(epsk),
            hash,
            context: Vec::new(),
            kdfs: TargetKdf::ALL.to_vec(),
        })
    }

    /// Sets the `ImportedIdentity.context` (RFC 9258 §5.1: the context used
    /// to determine the EPSK, a channel binding, …; sent in plaintext).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] beyond [`MAX_IMPORT_CONTEXT_LEN`] bytes.
    pub fn with_context(mut self, context: &[u8]) -> Result<Self, Error> {
        if context.len() > MAX_IMPORT_CONTEXT_LEN {
            return Err(Error::InvalidConfig("PSK importer context too long"));
        }
        self.context = context.to_vec();
        Ok(self)
    }

    /// Restricts the target KDFs (order kept, duplicates removed).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] for an empty list.
    pub fn with_target_kdfs(mut self, kdfs: &[TargetKdf]) -> Result<Self, Error> {
        if kdfs.is_empty() {
            return Err(Error::InvalidConfig("PSK importer without target KDF"));
        }
        self.kdfs.clear();
        for k in kdfs {
            if !self.kdfs.contains(k) {
                self.kdfs.push(*k);
            }
        }
        Ok(self)
    }

    /// External identity.
    #[must_use]
    pub fn external_identity(&self) -> &[u8] {
        &self.external_identity
    }

    /// Context.
    #[must_use]
    pub fn context(&self) -> &[u8] {
        &self.context
    }

    /// EPSK's hash function.
    #[must_use]
    pub const fn hash(&self) -> DigestAlgorithm {
        self.hash
    }

    /// Target KDFs.
    #[must_use]
    pub fn target_kdfs(&self) -> &[TargetKdf] {
        &self.kdfs
    }

    /// `ImportedIdentity` for `protocol` and `kdf`.
    #[must_use]
    pub fn identity(&self, protocol: TargetProtocol, kdf: TargetKdf) -> ImportedIdentity {
        ImportedIdentity {
            external_identity: self.external_identity.clone(),
            context: self.context.clone(),
            target_protocol: protocol.to_u16(),
            target_kdf: kdf.to_u16(),
        }
    }

    /// Imported PSK for `protocol` and `kdf` (RFC 9258 §5.1): identity =
    /// encoded `ImportedIdentity`, key = `ipskx`, hash function = the
    /// KDF's, binder `imp binder`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidConfig`] if `kdf` is not one of the target KDFs;
    /// `crypto-core` error.
    pub fn import(&self, protocol: TargetProtocol, kdf: TargetKdf) -> Result<ExternalPsk, Error> {
        if !self.kdfs.contains(&kdf) {
            return Err(Error::InvalidConfig("KDF not among the importer's targets"));
        }
        let identity = self.identity(protocol, kdf).encode()?;
        let digest = crate::transcript::HashValue::of(self.hash, &identity)?;
        let ipskx = crate::key_schedule::import_psk(
            self.hash,
            self.epsk.expose_secret(),
            digest.as_slice(),
            kdf.hash().output_len(),
            protocol.is_dtls(),
        )?;
        Ok(ExternalPsk {
            identity,
            secret: ipskx,
            hash: kdf.hash(),
            imported: true,
        })
    }

    /// Imported PSKs for `protocol`, one per target KDF, in order.
    ///
    /// # Errors
    ///
    /// Like [`Self::import`].
    pub fn import_all(&self, protocol: TargetProtocol) -> Result<Vec<ExternalPsk>, Error> {
        self.kdfs
            .iter()
            .map(|k| self.import(protocol, *k))
            .collect()
    }
}

impl Clone for ImporterPsk {
    fn clone(&self) -> Self {
        Self {
            external_identity: self.external_identity.clone(),
            epsk: self.epsk.duplicate(),
            hash: self.hash,
            context: self.context.clone(),
            kdfs: self.kdfs.clone(),
        }
    }
}

impl core::fmt::Debug for ImporterPsk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ImporterPsk")
            .field("identity_len", &self.external_identity.len())
            .field("context_len", &self.context.len())
            .field("hash", &self.hash)
            .field("kdfs", &self.kdfs)
            .finish_non_exhaustive()
    }
}

/// Server store of imported PSKs (RFC 9258), optionally together with
/// external PSKs used as is.
///
/// Lookup of a received identity: first an exact match among the
/// non-imported PSKs (`ext binder`); otherwise, decoded as an
/// [`ImportedIdentity`], an importer whose external identity **and**
/// context match, for the connection's protocol (TLS 1.3 / DTLS 1.3) and
/// one of its target KDFs, gives the imported PSK (`imp binder`). A
/// mismatching context, protocol or KDF, or an unknown identity, is not
/// found: the PSK is not selected and the handshake falls back to
/// certificates.
#[derive(Debug, Clone, Default)]
pub struct ImportedPskStore {
    /// Importers.
    importers: Vec<ImporterPsk>,
    /// External PSKs used as is.
    external: Vec<ExternalPsk>,
}

impl ImportedPskStore {
    /// Empty store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            importers: Vec::new(),
            external: Vec::new(),
        }
    }

    /// Adds an importer.
    #[must_use]
    pub fn with_importer(mut self, importer: ImporterPsk) -> Self {
        self.importers.push(importer);
        self
    }

    /// Adds an external PSK used as is (`ext binder`).
    #[must_use]
    pub fn with_external(mut self, psk: ExternalPsk) -> Self {
        self.external.push(psk);
        self
    }

    /// Imported PSK of the wire identity `identity` for `protocol`.
    fn find_imported(&self, identity: &[u8], protocol: TargetProtocol) -> Option<ExternalPsk> {
        let id = ImportedIdentity::decode(identity).ok()?;
        if TargetProtocol::from_u16(id.target_protocol) != Some(protocol) {
            return None;
        }
        let kdf = TargetKdf::from_u16(id.target_kdf)?;
        self.importers
            .iter()
            .find(|i| {
                i.external_identity == id.external_identity
                    && i.context == id.context
                    && i.kdfs.contains(&kdf)
            })
            .and_then(|i| i.import(protocol, kdf).ok())
    }
}

impl PskStore for ImportedPskStore {
    fn find(&self, identity: &[u8]) -> Option<ExternalPsk> {
        self.find_for(identity, false)
    }

    fn find_for(&self, identity: &[u8], dtls: bool) -> Option<ExternalPsk> {
        if let Some(p) = self.external.iter().find(|p| p.identity == identity) {
            return Some(p.clone());
        }
        self.find_imported(identity, TargetProtocol::for_dtls(dtls))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crypto_core::kdf::{hkdf_expand, hkdf_extract};

    /// Independent `HKDF-Expand-Label` (RFC 8446 §7.1 `HkdfLabel`), built
    /// byte by byte from `crypto-core`'s plain HKDF.
    fn expand_label(
        alg: DigestAlgorithm,
        prk: &[u8],
        prefix: &[u8],
        label: &[u8],
        ctx: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let mut info = Vec::new();
        info.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        info.push(u8::try_from(prefix.len() + label.len()).unwrap());
        info.extend_from_slice(prefix);
        info.extend_from_slice(label);
        info.push(u8::try_from(ctx.len()).unwrap());
        info.extend_from_slice(ctx);
        let mut out = vec![0u8; len];
        hkdf_expand(alg, prk, &info, &mut out).unwrap();
        out
    }

    /// RFC 9258 §5.1 recomputed independently.
    fn reference(
        alg: DigestAlgorithm,
        epsk: &[u8],
        identity: &[u8],
        prefix: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let mut prk = vec![0u8; alg.output_len()];
        hkdf_extract(alg, &vec![0u8; alg.output_len()], epsk, &mut prk).unwrap();
        let mut h = vec![0u8; alg.output_len()];
        crypto_core::digest::hash(alg, identity, &mut h).unwrap();
        expand_label(alg, &prk, prefix, b"derived psk", &h, len)
    }

    const EPSK: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn imported_identity_encoding() {
        let imp = ImporterPsk::new(b"id", EPSK, DigestAlgorithm::Sha256)
            .unwrap()
            .with_context(b"ctx")
            .unwrap();
        let id = imp.identity(TargetProtocol::Tls13, TargetKdf::HkdfSha384);
        let enc = id.encode().unwrap();
        assert_eq!(
            enc,
            [0, 2, b'i', b'd', 0, 3, b'c', b't', b'x', 0x03, 0x04, 0, 2]
        );
        assert_eq!(ImportedIdentity::decode(&enc).unwrap(), id);
        let d = imp.identity(TargetProtocol::Dtls13, TargetKdf::HkdfSha256);
        assert_eq!(d.encode().unwrap()[9..], [0xfe, 0xfc, 0, 1]);
        // Malformed: empty external identity, trailing byte, truncated.
        assert!(ImportedIdentity::decode(&[0, 0, 0, 0, 3, 4, 0, 1]).is_err());
        let mut long = enc.clone();
        long.push(0);
        assert!(ImportedIdentity::decode(&long).is_err());
        assert!(ImportedIdentity::decode(&enc[..enc.len() - 1]).is_err());
    }

    #[test]
    fn derivation_matches_independent_computation() {
        for hash in [DigestAlgorithm::Sha256, DigestAlgorithm::Sha384] {
            let imp = ImporterPsk::new(b"sensor", EPSK, hash)
                .unwrap()
                .with_context(b"app-v1")
                .unwrap();
            for (proto, prefix) in [
                (TargetProtocol::Tls13, &b"tls13 "[..]),
                (TargetProtocol::Dtls13, &b"dtls13"[..]),
            ] {
                for kdf in TargetKdf::ALL {
                    let p = imp.import(proto, kdf).unwrap();
                    let id = imp.identity(proto, kdf).encode().unwrap();
                    assert_eq!(p.identity(), id.as_slice());
                    assert_eq!(p.hash(), kdf.hash());
                    assert!(p.is_imported());
                    let want = reference(hash, EPSK, &id, prefix, kdf.hash().output_len());
                    assert_eq!(p.secret.expose_secret(), want.as_slice());
                }
            }
        }
    }

    #[test]
    fn derivation_known_answer() {
        // Fixed regression value, computed once by the independent
        // `reference` above (RFC 9258 has no test vectors): EPSK =
        // 0x00..0x1f, SHA-256, external identity "id", empty context,
        // TLS 1.3, HKDF_SHA256.
        let epsk: Vec<u8> = (0u8..32).collect();
        let imp = ImporterPsk::new(b"id", &epsk, DigestAlgorithm::Sha256).unwrap();
        let p = imp
            .import(TargetProtocol::Tls13, TargetKdf::HkdfSha256)
            .unwrap();
        let id = [0, 2, b'i', b'd', 0, 0, 3, 4, 0, 1];
        let want = reference(DigestAlgorithm::Sha256, &epsk, &id, b"tls13 ", 32);
        assert_eq!(p.identity(), id);
        assert_eq!(p.secret.expose_secret(), want.as_slice());
        // Bound to every field: protocol, KDF, context, identity.
        let other = [
            imp.import(TargetProtocol::Dtls13, TargetKdf::HkdfSha256)
                .unwrap(),
            imp.clone()
                .with_context(b"x")
                .unwrap()
                .import(TargetProtocol::Tls13, TargetKdf::HkdfSha256)
                .unwrap(),
            ImporterPsk::new(b"id2", &epsk, DigestAlgorithm::Sha256)
                .unwrap()
                .import(TargetProtocol::Tls13, TargetKdf::HkdfSha256)
                .unwrap(),
        ];
        for o in &other {
            assert_ne!(o.secret.expose_secret(), want.as_slice());
        }
        // SHA-384 target from a SHA-256 EPSK: 48-byte key.
        let p384 = imp
            .import(TargetProtocol::Tls13, TargetKdf::HkdfSha384)
            .unwrap();
        assert_eq!(p384.secret.expose_secret().len(), 48);
    }

    #[test]
    fn importer_checks() {
        assert!(ImporterPsk::new(b"", EPSK, DigestAlgorithm::Sha256).is_err());
        assert!(ImporterPsk::new(b"id", &[0; 15], DigestAlgorithm::Sha256).is_err());
        assert!(ImporterPsk::new(b"id", EPSK, DigestAlgorithm::Sha512).is_err());
        let imp = ImporterPsk::new(b"id", EPSK, DigestAlgorithm::Sha256).unwrap();
        assert!(imp.clone().with_context(&[0; 1025]).is_err());
        assert!(imp.clone().with_target_kdfs(&[]).is_err());
        let only = imp
            .with_target_kdfs(&[TargetKdf::HkdfSha384, TargetKdf::HkdfSha384])
            .unwrap();
        assert_eq!(only.target_kdfs(), [TargetKdf::HkdfSha384]);
        assert!(
            only.import(TargetProtocol::Tls13, TargetKdf::HkdfSha256)
                .is_err()
        );
        assert!(!format!("{only:?}").contains("0123"));
    }

    #[test]
    fn store_lookup() {
        let imp = ImporterPsk::new(b"id", EPSK, DigestAlgorithm::Sha256)
            .unwrap()
            .with_context(b"c1")
            .unwrap()
            .with_target_kdfs(&[TargetKdf::HkdfSha256])
            .unwrap();
        let plain = ExternalPsk::new(b"plain", EPSK, DigestAlgorithm::Sha256).unwrap();
        let store = ImportedPskStore::new()
            .with_importer(imp.clone())
            .with_external(plain);
        let tls = imp
            .import(TargetProtocol::Tls13, TargetKdf::HkdfSha256)
            .unwrap();
        let got = store.find_for(tls.identity(), false).unwrap();
        assert!(got.is_imported());
        assert_eq!(got.secret.expose_secret(), tls.secret.expose_secret());
        // Wrong protocol for the connection.
        assert!(store.find_for(tls.identity(), true).is_none());
        let dtls = imp
            .import(TargetProtocol::Dtls13, TargetKdf::HkdfSha256)
            .unwrap();
        assert!(store.find_for(dtls.identity(), true).is_some());
        // Other context, KDF not configured, unknown external identity.
        let mut id = imp.identity(TargetProtocol::Tls13, TargetKdf::HkdfSha256);
        id.context = b"c2".to_vec();
        assert!(store.find(&id.encode().unwrap()).is_none());
        let id = imp.identity(TargetProtocol::Tls13, TargetKdf::HkdfSha384);
        assert!(store.find(&id.encode().unwrap()).is_none());
        let mut id = imp.identity(TargetProtocol::Tls13, TargetKdf::HkdfSha256);
        id.external_identity = b"other".to_vec();
        assert!(store.find(&id.encode().unwrap()).is_none());
        // Plain PSK as is.
        let p = store.find(b"plain").unwrap();
        assert!(!p.is_imported());
        // The raw external identity is never an identity by itself.
        assert!(store.find(b"id").is_none());
    }
}
