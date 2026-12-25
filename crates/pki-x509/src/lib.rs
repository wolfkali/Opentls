//! # pki-x509
//!
//! OpenTLS identity and trust (`docs/specs/pki-x509.md`): X.509 v3
//! certificates, distinguished names, extensions, PKCS#10 CSRs, certificate
//! issuance, path validation, CRLs and OCSP (parsing and local
//! verification), peer identity checks (RFC 9525) and OpenSSL-identical text
//! output.
//!
//! ## Layout
//!
//! - [`certificate`]: strict certificate parsing, signature verification,
//!   fingerprints.
//! - [`crl`]: revocation lists (parsing, signature, lookup).
//! - [`csr`]: PKCS#10 signing requests (parsing, proof of possession,
//!   building; requested extensions read in isolation, other PKCS#9
//!   attributes not interpreted).
//! - [`ocsp`]: OCSP requests and responses (RFC 6960), verification.
//! - [`ct`]: Certificate Transparency (RFC 6962, decisions.md §1.32): SCT
//!   lists from the certificate, the TLS extension and the stapled OCSP
//!   response, verification against an application log list, policy.
//! - [`name`]: distinguished names (DN) and their construction.
//! - [`general_name`]: alternative names (`GeneralName`).
//! - [`extension`]: v3 extensions and their typed decoders.
//! - [`hostname`]: peer identity checks (`X509_check_host`,
//!   `X509_check_email`, `X509_check_ip`), RFC 9525.
//! - [`issue`]: certificate issuance (`req -x509`, `x509 -req`).
//! - [`v3conf`]: extensions described by a text value (`X509V3_EXT_nconf`
//!   without configuration, `-addext` form).
//! - [`verify`]: path validation (RFC 5280 §6), trust store, name
//!   constraints, policies, revocation checks.
//! - [`dane`]: DANE TLSA records (RFC 6698, RFC 7671) supplied by the
//!   application, applied by [`verify`] (decisions.md §1.32).
//! - [`punycode`]: A-label decoding (RFC 3492).
//! - `experimental` (hidden, no semver promise, decisions.md §1.35): IETF
//!   drafts pinned to a cited revision, used only when called explicitly:
//!   Merkle Tree Certificates (`draft-ietf-plants-merkle-tree-certs-09`)
//!   and chameleon / paired certificates
//!   (`draft-bonnell-lamps-chameleon-certs-07`).
//! - [`display`]: C API text output (`X509_print_ex`, `X509_NAME_print_ex`,
//!   `X509_NAME_hash_ex`…), identical to OpenSSL.
//!
//! ## Dependencies
//!
//! `crypto-core` (primitives) and `formats-store` (DER, PEM, keys, signature
//! algorithms, OpenSSL object names); no third-party dependency
//! (decisions.md §1.3). No network access (CLAUDE.md §0.1): online OCSP /
//! CRL fetching (AIA) is deferred (CLAUDE.md §0.4) and belongs to upper
//! layers.
//!
//! ## Guarantees
//!
//! - **No `unsafe`** (`forbid`); **zero panics** (workspace lints).
//! - Zero-copy parsing: parsed structures are views into the caller's DER.
//! - Errors never carry input bytes.

#![forbid(unsafe_code)]

pub mod certificate;
pub mod crl;
pub mod csr;
pub mod ct;
pub mod dane;
pub mod display;
mod error;
#[doc(hidden)]
pub mod experimental;
pub mod extension;
pub mod general_name;
pub mod hostname;
pub mod issue;
pub mod name;
pub mod ocsp;
pub mod punycode;
pub mod revocation_status;
#[cfg(test)]
mod testpki;
pub mod v3conf;
pub mod verify;

pub use certificate::{Certificate, X509};
pub use crl::{CertificateList, Crl};
pub use csr::{CertificationRequest, Csr};
pub use error::Error;

/// DER element with tag `tag` and content `content` (size bounded by
/// `formats-store`, never panics).
pub(crate) fn encode_tlv(tag: formats_store::der::Tag, content: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(formats_store::der::to_vec(
        &formats_store::der::Primitive { tag, content },
    )?)
}
