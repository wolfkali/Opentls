//! Experimental IETF drafts (decisions.md §1.35): **no semver promise**,
//! hidden from the documentation, each item pinned to a cited draft
//! revision until it becomes an RFC.
//!
//! Nothing here is reached implicitly: path validation ([`crate::verify`])
//! does not know these formats, and a caller opts in by calling the
//! functions of this module explicitly.
//!
//! - [`mtc`]: Merkle Tree Certificates,
//!   `draft-ietf-plants-merkle-tree-certs-09` (2 December 2026): subtree
//!   hashing, inclusion and consistency proofs, issuance logs, cosigned
//!   subtrees, landmarks, certificate assembly (CA side) and verification
//!   (relying party side). No network access; the TLS integration is
//!   `tls-proto`'s experimental `trust_anchors` module.
//! - [`chameleon`]: paired certificates through the Delta Certificate
//!   Descriptor extension, `draft-bonnell-lamps-chameleon-certs-07`:
//!   descriptor parsing, delta certificate reconstruction, base certificate
//!   issuance, verification of both signatures, paired certificate
//!   requests (§5 CSR attributes).
//!
//! Both work on certificates parsed in strict DER: the elements they copy
//! byte for byte (names, validity, extensions) are read by the private `raw` module, which
//! also refuses the two non-DER forms that [`crate::Certificate::parse`]
//! tolerates for OpenSSL compatibility (explicit v1 version, explicit
//! `critical FALSE`).

pub mod chameleon;
pub mod mtc;
pub(crate) mod raw;
