//! Handshake signature schemes (RFC 8446 §4.2.3,
//! draft-ietf-tls-mldsa, draft-reddy-tls-slhdsa (expired individual draft,
//! codepoints registered at IANA, not an IETF standard); decisions.md §1.18).
//!
//! Accepted: ECDSA P-256/SHA-256 and P-384/SHA-384, RSA-PSS (`rsae` and
//! `pss`, SHA-256/384/512), Ed25519, Ed448, ML-DSA-44/65/87, the twelve
//! SLH-DSA sets (pure version, empty context, IANA codes 0x0911 to 0x091C;
//! TLS 1.3 only, like ML-DSA). Refused
//! (unknown): RSA PKCS#1 v1.5, any scheme with SHA-1 or SHA-224, ECDSA
//! P-521, DSA (CLAUDE.md §0.2, decisions.md §1.12).
//!
//! **Composite ML-DSA (RFC 10073) — experimental** (decisions.md §1.35):
//! the schemes of draft-ietf-tls-composite-mldsa-01 (21 December 2026), with
//! the code points printed in its §2 and §7, `0x0A04` to `0x0A13`
//! ([`composite_code_point`]), but one. The draft *requests* them: the IANA
//! registry still lists `0x0A04`-`0x0AFF` as unassigned (checked
//! 2026-12-30), so they may change until IANA assigns them. The exception is
//! `mldsa65_ed25519_sha512`: the draft's `0x0A0A` is a GREASE signature
//! algorithm value (RFC 8701 §2), which clients send at random and servers
//! MUST NOT negotiate (§3.2), so OpenTLS keeps the private-use value
//! `0xFE07` ([`COMPOSITE_MLDSA65_ED25519`]) until the draft changes it.
//! (Revision -00 had no values; the other private-use values OpenTLS used
//! for it, `0xFE01` to `0xFE10`, are no longer recognised.)
//! They are in no default list ([`SignatureScheme::DEFAULT`]) and are
//! negotiated only when configured explicitly
//! (`ClientConfig::with_signature_schemes`,
//! `ServerConfig::with_client_signature_schemes`); a server whose
//! certificate carries a composite key signs with it only when the client
//! offered the scheme. TLS 1.3 only (the draft's §2 forbids TLS 1.2), empty
//! composite context (§2: the RFC 8446 §4.4.3 context string already
//! separates the domains). The three RSASSA-PKCS1-v1_5 composites are for
//! `signature_algorithms_cert` only: never offered, chosen nor accepted in a
//! `CertificateVerify` (`illegal_parameter`, §3). `0x0A08`
//! (`mldsa87_ecdsa_secp521r1_sha512`) is not implemented (P-521 removed,
//! decisions.md §1.12).
//!
//! **FN-DSA — experimental, provisional, non-interoperable** (decisions.md
//! §1.36): `draft-song-tls-fndsa-00` leaves `fndsa512` / `fndsa1024` as
//! `TBD`; OpenTLS uses the private-use values `0xFE20` / `0xFE21`, defined
//! once in [`formats_store::experimental`]. Same rules as the composites:
//! in no default list, negotiated only when configured explicitly
//! ([`FN_DSA_SCHEMES`]), TLS 1.3 only, pure FN-DSA over the RFC 8446 §4.4.3
//! signed content. The peer's FN-DSA certificate chain additionally needs
//! `VerifyParams::experimental_fn_dsa` (`WebPkiVerifier::experimental_fn_dsa`).
//!
//! Validation: this module's tests, `tests/composite_tls.rs`,
//! `tests/fndsa_tls.rs`.

use crate::Error;
use crate::alert::AlertDescription;
use crypto_core::digest::DigestAlgorithm;
use crypto_core::ec::EcCurve;
use crypto_core::pqc::{CompositeMlDsaParams, FnDsaParams, MlDsaParams, SlhDsaParams};
use formats_store::key::PublicKey;
use formats_store::signature::{PssParams, SignatureAlgorithm};

/// Accepted signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureScheme {
    /// `ecdsa_secp256r1_sha256` (`0x0403`).
    EcdsaP256Sha256,
    /// `ecdsa_secp384r1_sha384` (`0x0503`).
    EcdsaP384Sha384,
    /// `rsa_pss_rsae_sha256` (`0x0804`).
    RsaPssRsaeSha256,
    /// `rsa_pss_rsae_sha384` (`0x0805`).
    RsaPssRsaeSha384,
    /// `rsa_pss_rsae_sha512` (`0x0806`).
    RsaPssRsaeSha512,
    /// `ed25519` (`0x0807`).
    Ed25519,
    /// `ed448` (`0x0808`).
    Ed448,
    /// `rsa_pss_pss_sha256` (`0x0809`).
    RsaPssPssSha256,
    /// `rsa_pss_pss_sha384` (`0x080a`).
    RsaPssPssSha384,
    /// `rsa_pss_pss_sha512` (`0x080b`).
    RsaPssPssSha512,
    /// `mldsa44` (`0x0904`).
    MlDsa44,
    /// `mldsa65` (`0x0905`).
    MlDsa65,
    /// `mldsa87` (`0x0906`).
    MlDsa87,
    /// `slhdsa_*` (`0x0911` to `0x091c`, SLH-DSA parameter set).
    SlhDsa(SlhDsaParams),
    /// Composite ML-DSA (RFC 10073) scheme of
    /// draft-ietf-tls-composite-mldsa-01, **experimental** code point
    /// ([`composite_code_point`]); never in a default list.
    CompositeMlDsa(CompositeMlDsaParams),
    /// FN-DSA, **experimental** provisional private-use code point
    /// (`0xFE20` / `0xFE21`, [`formats_store::experimental`],
    /// decisions.md §1.36); never in a default list.
    FnDsa(FnDsaParams),
}

/// Experimental FN-DSA schemes (provisional code points, decisions.md
/// §1.36). To be added explicitly to the configured lists; never offered by
/// default.
pub const FN_DSA_SCHEMES: [SignatureScheme; 2] = [
    SignatureScheme::FnDsa(FnDsaParams::FnDsa512),
    SignatureScheme::FnDsa(FnDsaParams::FnDsa1024),
];

/// Experimental composite ML-DSA schemes usable in a `CertificateVerify`
/// (the twelve non-PKCS#1 v1.5 composites), in a suggested preference
/// order (draft-beck-tls-hybrid-codepoints-00 short list first). To be
/// added explicitly to the configured lists; never offered by default.
pub const COMPOSITE_SCHEMES: [SignatureScheme; 12] = [
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa44Ed25519),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa44EcdsaP256),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa65Rsa3072Pss),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa65EcdsaP256),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa65Ed25519),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa87EcdsaP384),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa65EcdsaP384),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa87Ed448),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa44Rsa2048Pss),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa65Rsa4096Pss),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa87Rsa3072Pss),
    SignatureScheme::CompositeMlDsa(CompositeMlDsaParams::MlDsa87Rsa4096Pss),
];

/// Private-use code point (RFC 8446 §4.2.3) of `mldsa65_ed25519_sha512`:
/// draft-ietf-tls-composite-mldsa-01 prints `0x0A0A`, a GREASE value (RFC
/// 8701 §2) that no implementation may negotiate. Interoperates only with
/// OpenTLS.
pub const COMPOSITE_MLDSA65_ED25519: u16 = 0xFE07;

/// Experimental code point of the composite variant `p`, as printed in
/// draft-ietf-tls-composite-mldsa-01 §2 and §7 (not assigned by IANA yet)
/// except [`COMPOSITE_MLDSA65_ED25519`]; `None` for a variant without a TLS
/// scheme.
#[must_use]
pub const fn composite_code_point(p: CompositeMlDsaParams) -> Option<u16> {
    Some(match p {
        CompositeMlDsaParams::MlDsa44EcdsaP256 => 0x0A04,
        CompositeMlDsaParams::MlDsa65EcdsaP256 => 0x0A05,
        CompositeMlDsaParams::MlDsa65EcdsaP384 => 0x0A06,
        CompositeMlDsaParams::MlDsa87EcdsaP384 => 0x0A07,
        // 0x0A08: mldsa87_ecdsa_secp521r1_sha512, P-521 removed (§1.12).
        CompositeMlDsaParams::MlDsa44Ed25519 => 0x0A09,
        CompositeMlDsaParams::MlDsa65Ed25519 => COMPOSITE_MLDSA65_ED25519,
        CompositeMlDsaParams::MlDsa87Ed448 => 0x0A0B,
        CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15 => 0x0A0C,
        CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15 => 0x0A0D,
        CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15 => 0x0A0E,
        CompositeMlDsaParams::MlDsa44Rsa2048Pss => 0x0A0F,
        CompositeMlDsaParams::MlDsa65Rsa3072Pss => 0x0A10,
        CompositeMlDsaParams::MlDsa87Rsa3072Pss => 0x0A11,
        CompositeMlDsaParams::MlDsa65Rsa4096Pss => 0x0A12,
        CompositeMlDsaParams::MlDsa87Rsa4096Pss => 0x0A13,
        _ => return None,
    })
}

/// Composite variant whose experimental code point is `v`.
fn composite_from_u16(v: u16) -> Option<CompositeMlDsaParams> {
    CompositeMlDsaParams::ALL
        .iter()
        .copied()
        .find(|p| composite_code_point(*p) == Some(v))
}

/// Is `p` a composite whose classical component is RSASSA-PKCS1-v1_5?
/// (`signature_algorithms_cert` only, draft-ietf-tls-composite-mldsa-01
/// §3.)
const fn composite_is_pkcs15(p: CompositeMlDsaParams) -> bool {
    matches!(
        p,
        CompositeMlDsaParams::MlDsa44Rsa2048Pkcs15
            | CompositeMlDsaParams::MlDsa65Rsa3072Pkcs15
            | CompositeMlDsaParams::MlDsa65Rsa4096Pkcs15
    )
}

/// SLH-DSA codes in the order of [`SlhDsaParams::ALL`] (0x0911 to 0x091c:
/// SHA2 128s, 128f, 192s, 192f, 256s, 256f, then SHAKE in the same
/// order).
const SLH_DSA_FIRST: u16 = 0x0911;

impl SignatureScheme {
    /// Default preference (advertised in `signature_algorithms`).
    pub const DEFAULT: [Self; 25] = [
        Self::Ed25519,
        Self::EcdsaP256Sha256,
        Self::EcdsaP384Sha384,
        Self::Ed448,
        Self::RsaPssRsaeSha256,
        Self::RsaPssRsaeSha384,
        Self::RsaPssRsaeSha512,
        Self::RsaPssPssSha256,
        Self::RsaPssPssSha384,
        Self::RsaPssPssSha512,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::MlDsa44,
        Self::SlhDsa(SlhDsaParams::Sha2_128s),
        Self::SlhDsa(SlhDsaParams::Sha2_128f),
        Self::SlhDsa(SlhDsaParams::Sha2_192s),
        Self::SlhDsa(SlhDsaParams::Sha2_192f),
        Self::SlhDsa(SlhDsaParams::Sha2_256s),
        Self::SlhDsa(SlhDsaParams::Sha2_256f),
        Self::SlhDsa(SlhDsaParams::Shake128s),
        Self::SlhDsa(SlhDsaParams::Shake128f),
        Self::SlhDsa(SlhDsaParams::Shake192s),
        Self::SlhDsa(SlhDsaParams::Shake192f),
        Self::SlhDsa(SlhDsaParams::Shake256s),
        Self::SlhDsa(SlhDsaParams::Shake256f),
    ];

    /// Scheme associated with `v`, if it is accepted (composite
    /// experimental code points included: they are matched against the
    /// configured lists, which hold them only when set explicitly).
    #[must_use]
    pub fn from_u16(v: u16) -> Option<Self> {
        if let Some(p) = formats_store::experimental::fn_dsa_from_tls_scheme(v) {
            return Some(Self::FnDsa(p));
        }
        Some(match v {
            0x0403 => Self::EcdsaP256Sha256,
            0x0503 => Self::EcdsaP384Sha384,
            0x0804 => Self::RsaPssRsaeSha256,
            0x0805 => Self::RsaPssRsaeSha384,
            0x0806 => Self::RsaPssRsaeSha512,
            0x0807 => Self::Ed25519,
            0x0808 => Self::Ed448,
            0x0809 => Self::RsaPssPssSha256,
            0x080a => Self::RsaPssPssSha384,
            0x080b => Self::RsaPssPssSha512,
            0x0904 => Self::MlDsa44,
            0x0905 => Self::MlDsa65,
            0x0906 => Self::MlDsa87,
            0x0911 => Self::SlhDsa(SlhDsaParams::Sha2_128s),
            0x0912 => Self::SlhDsa(SlhDsaParams::Sha2_128f),
            0x0913 => Self::SlhDsa(SlhDsaParams::Sha2_192s),
            0x0914 => Self::SlhDsa(SlhDsaParams::Sha2_192f),
            0x0915 => Self::SlhDsa(SlhDsaParams::Sha2_256s),
            0x0916 => Self::SlhDsa(SlhDsaParams::Sha2_256f),
            0x0917 => Self::SlhDsa(SlhDsaParams::Shake128s),
            0x0918 => Self::SlhDsa(SlhDsaParams::Shake128f),
            0x0919 => Self::SlhDsa(SlhDsaParams::Shake192s),
            0x091a => Self::SlhDsa(SlhDsaParams::Shake192f),
            0x091b => Self::SlhDsa(SlhDsaParams::Shake256s),
            0x091c => Self::SlhDsa(SlhDsaParams::Shake256f),
            _ => return composite_from_u16(v).map(Self::CompositeMlDsa),
        })
    }

    /// Wire value (`0` for a composite variant without a TLS scheme, which
    /// [`Self::from_u16`] never produces).
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::CompositeMlDsa(p) => match composite_code_point(p) {
                Some(v) => v,
                None => 0,
            },
            Self::FnDsa(p) => formats_store::experimental::fn_dsa_tls_scheme(p),
            Self::EcdsaP256Sha256 => 0x0403,
            Self::EcdsaP384Sha384 => 0x0503,
            Self::RsaPssRsaeSha256 => 0x0804,
            Self::RsaPssRsaeSha384 => 0x0805,
            Self::RsaPssRsaeSha512 => 0x0806,
            Self::Ed25519 => 0x0807,
            Self::Ed448 => 0x0808,
            Self::RsaPssPssSha256 => 0x0809,
            Self::RsaPssPssSha384 => 0x080a,
            Self::RsaPssPssSha512 => 0x080b,
            Self::MlDsa44 => 0x0904,
            Self::MlDsa65 => 0x0905,
            Self::MlDsa87 => 0x0906,
            Self::SlhDsa(p) => SLH_DSA_FIRST + slh_index(p),
        }
    }

    /// Associated hash function (ECDSA, RSA-PSS); `None` for the
    /// schemes that sign the whole message (EdDSA, ML-DSA).
    #[must_use]
    pub const fn digest(self) -> Option<DigestAlgorithm> {
        match self {
            Self::EcdsaP256Sha256 | Self::RsaPssRsaeSha256 | Self::RsaPssPssSha256 => {
                Some(DigestAlgorithm::Sha256)
            }
            Self::EcdsaP384Sha384 | Self::RsaPssRsaeSha384 | Self::RsaPssPssSha384 => {
                Some(DigestAlgorithm::Sha384)
            }
            Self::RsaPssRsaeSha512 | Self::RsaPssPssSha512 => Some(DigestAlgorithm::Sha512),
            Self::Ed25519
            | Self::Ed448
            | Self::MlDsa44
            | Self::MlDsa65
            | Self::MlDsa87
            | Self::SlhDsa(_)
            | Self::CompositeMlDsa(_)
            | Self::FnDsa(_) => None,
        }
    }

    /// Usable in the hardened TLS 1.2 handshake? (ML-DSA, SLH-DSA and the
    /// composites are excluded there, decisions.md §1.18,
    /// draft-ietf-tls-composite-mldsa-01 §2.)
    #[must_use]
    pub const fn allowed_in_tls12(self) -> bool {
        !matches!(
            self,
            Self::MlDsa44
                | Self::MlDsa65
                | Self::MlDsa87
                | Self::SlhDsa(_)
                | Self::CompositeMlDsa(_)
                | Self::FnDsa(_)
        )
    }

    /// Is this an experimental composite ML-DSA scheme?
    #[must_use]
    pub const fn is_composite(self) -> bool {
        matches!(self, Self::CompositeMlDsa(_))
    }

    /// Is this an experimental FN-DSA scheme (provisional code point)?
    #[must_use]
    pub const fn is_fn_dsa(self) -> bool {
        matches!(self, Self::FnDsa(_))
    }

    /// May the scheme sign a TLS 1.3 `CertificateVerify`? Every scheme but
    /// the RSASSA-PKCS1-v1_5 composites, which the draft reserves for
    /// `signature_algorithms_cert` (draft-ietf-tls-composite-mldsa-01 §3).
    #[must_use]
    pub const fn allowed_in_certificate_verify(self) -> bool {
        match self {
            Self::CompositeMlDsa(p) => !composite_is_pkcs15(p) && composite_code_point(p).is_some(),
            _ => true,
        }
    }

    /// TLS 1.2 authentication the scheme belongs to (`None` for ML-DSA
    /// and SLH-DSA).
    #[must_use]
    pub const fn tls12_auth(self) -> Option<crate::suites::Tls12Auth> {
        use crate::suites::Tls12Auth;
        match self {
            Self::EcdsaP256Sha256 | Self::EcdsaP384Sha384 | Self::Ed25519 | Self::Ed448 => {
                Some(Tls12Auth::Ecdsa)
            }
            Self::RsaPssRsaeSha256
            | Self::RsaPssRsaeSha384
            | Self::RsaPssRsaeSha512
            | Self::RsaPssPssSha256
            | Self::RsaPssPssSha384
            | Self::RsaPssPssSha512 => Some(Tls12Auth::Rsa),
            Self::MlDsa44
            | Self::MlDsa65
            | Self::MlDsa87
            | Self::SlhDsa(_)
            | Self::CompositeMlDsa(_)
            | Self::FnDsa(_) => None,
        }
    }
}

impl SignatureScheme {
    /// `formats-store` signature algorithm (RSA-PSS: MGF1 with the
    /// same function, salt the size of the digest, RFC 8446 §4.2.3).
    #[must_use]
    pub const fn algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::EcdsaP256Sha256 => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
            Self::EcdsaP384Sha384 => SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
            Self::RsaPssRsaeSha256 | Self::RsaPssPssSha256 => {
                SignatureAlgorithm::RsaPss(PssParams::for_digest(DigestAlgorithm::Sha256))
            }
            Self::RsaPssRsaeSha384 | Self::RsaPssPssSha384 => {
                SignatureAlgorithm::RsaPss(PssParams::for_digest(DigestAlgorithm::Sha384))
            }
            Self::RsaPssRsaeSha512 | Self::RsaPssPssSha512 => {
                SignatureAlgorithm::RsaPss(PssParams::for_digest(DigestAlgorithm::Sha512))
            }
            Self::Ed25519 => SignatureAlgorithm::Ed25519,
            Self::Ed448 => SignatureAlgorithm::Ed448,
            Self::MlDsa44 => SignatureAlgorithm::MlDsa(MlDsaParams::MlDsa44),
            Self::MlDsa65 => SignatureAlgorithm::MlDsa(MlDsaParams::MlDsa65),
            Self::MlDsa87 => SignatureAlgorithm::MlDsa(MlDsaParams::MlDsa87),
            Self::SlhDsa(p) => SignatureAlgorithm::SlhDsa(p),
            // Empty context (draft-ietf-tls-composite-mldsa-01 §2), as the
            // X.509 form of `SignatureAlgorithm::CompositeMlDsa`.
            Self::CompositeMlDsa(p) => SignatureAlgorithm::CompositeMlDsa(p),
            // Pure FN-DSA over the signed content (draft-song-tls-fndsa-00).
            Self::FnDsa(p) => SignatureAlgorithm::FnDsa(p),
        }
    }

    /// Does the scheme suit the key `key`? (ECDSA bound to its curve in
    /// TLS 1.3; `rsae` for `rsaEncryption`, `pss` for `id-RSASSA-PSS`;
    /// ML-DSA bound to its parameter set.)
    #[must_use]
    pub fn matches_key(self, key: &PublicKey) -> bool {
        match (self, key) {
            (Self::EcdsaP256Sha256, PublicKey::Ec(k)) => k.curve() == EcCurve::P256,
            (Self::EcdsaP384Sha384, PublicKey::Ec(k)) => k.curve() == EcCurve::P384,
            (
                Self::RsaPssRsaeSha256 | Self::RsaPssRsaeSha384 | Self::RsaPssRsaeSha512,
                PublicKey::Rsa(_),
            )
            | (
                Self::RsaPssPssSha256 | Self::RsaPssPssSha384 | Self::RsaPssPssSha512,
                PublicKey::RsaPss { .. },
            )
            | (Self::Ed25519, PublicKey::Ed25519(_))
            | (Self::Ed448, PublicKey::Ed448(_)) => true,
            (Self::MlDsa44, PublicKey::MlDsa(k)) => k.params() == MlDsaParams::MlDsa44,
            (Self::MlDsa65, PublicKey::MlDsa(k)) => k.params() == MlDsaParams::MlDsa65,
            (Self::MlDsa87, PublicKey::MlDsa(k)) => k.params() == MlDsaParams::MlDsa87,
            (Self::SlhDsa(p), PublicKey::SlhDsa(k)) => k.params() == p,
            (Self::FnDsa(p), PublicKey::FnDsa(k)) => k.params() == p,
            // Composite: key-type side of `formats-store`
            // (`SignatureAlgorithm::matches_key`), PKCS#1 v1.5 composites
            // excluded from `CertificateVerify`.
            (Self::CompositeMlDsa(_), _) => {
                self.allowed_in_certificate_verify() && self.algorithm().matches_key(key)
            }
            _ => false,
        }
    }

    /// Like [`Self::matches_key`] for TLS 1.2, where an ECDSA scheme
    /// designates only the hash function and holds for any accepted curve
    /// (RFC 5246 §7.4.1.4.1, RFC 8446 §4.2.3): a P-384 server may
    /// sign with ECDSA-SHA-256.
    #[must_use]
    pub fn matches_key_tls12(self, key: &PublicKey) -> bool {
        match (self, key) {
            (Self::EcdsaP256Sha256 | Self::EcdsaP384Sha384, PublicKey::Ec(k)) => {
                matches!(k.curve(), EcCurve::P256 | EcCurve::P384)
            }
            _ => self.allowed_in_tls12() && self.matches_key(key),
        }
    }

    /// Schemes accepted for `key`, in the order of [`Self::DEFAULT`], then
    /// the experimental composite scheme of a composite key
    /// ([`COMPOSITE_SCHEMES`]) and the experimental FN-DSA scheme of an
    /// FN-DSA key ([`FN_DSA_SCHEMES`]): a signing key can produce it, but it
    /// is negotiated only when the peer offers it.
    #[must_use]
    pub fn for_key(key: &PublicKey) -> Vec<Self> {
        Self::DEFAULT
            .into_iter()
            .chain(COMPOSITE_SCHEMES)
            .chain(FN_DSA_SCHEMES)
            .filter(|s| s.matches_key(key))
            .collect()
    }
}

/// Rank of `p` in [`SlhDsaParams::ALL`].
const fn slh_index(p: SlhDsaParams) -> u16 {
    match p {
        SlhDsaParams::Sha2_128s => 0,
        SlhDsaParams::Sha2_128f => 1,
        SlhDsaParams::Sha2_192s => 2,
        SlhDsaParams::Sha2_192f => 3,
        SlhDsaParams::Sha2_256s => 4,
        SlhDsaParams::Sha2_256f => 5,
        SlhDsaParams::Shake128s => 6,
        SlhDsaParams::Shake128f => 7,
        SlhDsaParams::Shake192s => 8,
        SlhDsaParams::Shake192f => 9,
        SlhDsaParams::Shake256s => 10,
        SlhDsaParams::Shake256f => 11,
    }
}

/// Verifies the signature `signature` of `message` with the DER certificate
/// `cert` according to `scheme`.
///
/// # Errors
///
/// `bad_certificate` for an unreadable certificate, `illegal_parameter` if
/// the scheme does not suit the key, `decrypt_error` if the signature is
/// wrong.
pub fn verify_with_certificate(
    cert: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    verify_cert_sig(
        cert,
        scheme,
        message,
        signature,
        SignatureScheme::matches_key,
    )
}

/// Like [`verify_with_certificate`] for TLS 1.2
/// ([`SignatureScheme::matches_key_tls12`]).
///
/// # Errors
///
/// Like [`verify_with_certificate`].
pub fn verify_with_certificate_tls12(
    cert: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    verify_cert_sig(
        cert,
        scheme,
        message,
        signature,
        SignatureScheme::matches_key_tls12,
    )
}

/// Common verification, with the matching rule `matches`.
fn verify_cert_sig(
    cert: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
    matches: fn(SignatureScheme, &PublicKey) -> bool,
) -> Result<(), Error> {
    let c = pki_x509::Certificate::parse(cert)
        .map_err(|_| Error::protocol(AlertDescription::BadCertificate, "unreadable certificate"))?;
    let key = c.public_key().map_err(|_| {
        Error::protocol(
            AlertDescription::UnsupportedCertificate,
            "unsupported certificate public key",
        )
    })?;
    verify_key_sig(&key, scheme, message, signature, matches)
}

/// Verifies a TLS 1.3 `CertificateVerify` signature with the raw public
/// key `spki` (DER `SubjectPublicKeyInfo`, RFC 7250).
///
/// # Errors
///
/// `bad_certificate` for an unreadable key, `illegal_parameter` if the
/// scheme does not suit the key, `decrypt_error` if the signature is wrong.
pub fn verify_with_raw_public_key(
    spki: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let key = crate::rpk::parse_raw_public_key(spki)?;
    verify_key_sig(
        &key,
        scheme,
        message,
        signature,
        SignatureScheme::matches_key,
    )
}

/// Like [`verify_with_raw_public_key`] for a TLS 1.2 handshake signature
/// (`ServerKeyExchange` or `CertificateVerify`,
/// [`SignatureScheme::matches_key_tls12`]).
///
/// # Errors
///
/// Like [`verify_with_raw_public_key`].
pub fn verify_with_raw_public_key_tls12(
    spki: &[u8],
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let key = crate::rpk::parse_raw_public_key(spki)?;
    verify_key_sig(
        &key,
        scheme,
        message,
        signature,
        SignatureScheme::matches_key_tls12,
    )
}

/// Verifies a TLS 1.3 `CertificateVerify` signature with the public key
/// `key` (delegated credential key, RFC 9345).
///
/// # Errors
///
/// `illegal_parameter` if the scheme does not suit the key, `decrypt_error`
/// if the signature is wrong.
pub fn verify_with_public_key(
    key: &PublicKey,
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    verify_key_sig(
        key,
        scheme,
        message,
        signature,
        SignatureScheme::matches_key,
    )
}

/// Signature check with `key`, under the matching rule `matches`.
fn verify_key_sig(
    key: &PublicKey,
    scheme: SignatureScheme,
    message: &[u8],
    signature: &[u8],
    matches: fn(SignatureScheme, &PublicKey) -> bool,
) -> Result<(), Error> {
    if !matches(scheme, key) {
        return Err(Error::illegal("signature scheme incompatible with the key"));
    }
    key.verify(&scheme.algorithm(), message, signature)
        .map_err(|_| Error::protocol(AlertDescription::DecryptError, "invalid signature"))
}

/// Content signed by `CertificateVerify` in TLS 1.3 (RFC 8446 §4.4.3):
/// 64 spaces, the context string, a zero byte, then the transcript
/// digest.
#[must_use]
pub fn tls13_signed_content(server: bool, transcript_hash: &[u8]) -> Vec<u8> {
    let context: &[u8] = if server {
        b"TLS 1.3, server CertificateVerify"
    } else {
        b"TLS 1.3, client CertificateVerify"
    };
    let mut m = Vec::with_capacity(64 + context.len() + 1 + transcript_hash.len());
    m.resize(64, 0x20);
    m.extend_from_slice(context);
    m.push(0);
    m.extend_from_slice(transcript_hash);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheme_table() {
        for s in SignatureScheme::DEFAULT {
            assert_eq!(SignatureScheme::from_u16(s.to_u16()), Some(s));
        }
        // rsa_pkcs1_sha256, ecdsa_sha1, ecdsa_secp521r1_sha512: refused.
        for v in [0x0401, 0x0203, 0x0603, 0x0201] {
            assert_eq!(SignatureScheme::from_u16(v), None);
        }
        assert!(!SignatureScheme::MlDsa65.allowed_in_tls12());
        // SLH-DSA: IANA codes (draft-reddy-tls-slhdsa, expired individual
        // draft, not an IETF standard), TLS 1.3 only.
        assert_eq!(
            SignatureScheme::SlhDsa(SlhDsaParams::Sha2_128s).to_u16(),
            0x0911
        );
        assert_eq!(
            SignatureScheme::from_u16(0x0916),
            Some(SignatureScheme::SlhDsa(SlhDsaParams::Sha2_256f))
        );
        assert_eq!(
            SignatureScheme::from_u16(0x091c),
            Some(SignatureScheme::SlhDsa(SlhDsaParams::Shake256f))
        );
        assert_eq!(SignatureScheme::from_u16(0x091d), None);
        assert_eq!(SignatureScheme::from_u16(0x0910), None);
        for p in SlhDsaParams::ALL {
            let s = SignatureScheme::SlhDsa(p);
            assert!(!s.allowed_in_tls12());
            assert_eq!(s.digest(), None);
        }
    }

    #[test]
    fn signed_content_layout() {
        let m = tls13_signed_content(true, &[0xaa; 32]);
        assert_eq!(m.len(), 64 + 33 + 1 + 32);
        assert!(m[..64].iter().all(|&b| b == 0x20));
        assert_eq!(&m[64..97], b"TLS 1.3, server CertificateVerify");
        assert_eq!(m[97], 0);
    }
}
