//! # formats-store
//!
//! OpenTLS encodings and containers (`docs/specs/formats-store.md`,
//! base: `docs/specs/socle-actif.md` §7): strict ASN.1 DER, Base64, PEM,
//! SPKI, PKCS#1, SEC 1, PKCS#8, PKCS#5 (PBES2), PKCS#12 (PBMAC1),
//! EC parameters and storage of secrets at rest.
//!
//! Removed (`docs/specs/decisions.md` §1.12): BER, PKCS#7 / CMS, PKCS#9,
//! OpenSSH, JWK / JWKS, MSBLOB / PVK, SPKAC, `asn1gen`, `conf`, zlib,
//! DH parameters. Their PEM labels and OIDs are refused (`Prohibited`)
//! wherever they are recognisable.
//!
//! ## Organisation
//!
//! - [`der`]: zero-copy reader and strict DER writer (X.690 §10),
//!   times (`UTCTime`, `GeneralizedTime`) and ASN.1 character strings.
//! - [`oid`]: object identifiers, validation and registry of OpenSSL
//!   names (`OBJ_nid2sn` / `OBJ_nid2ln`).
//! - [`base64`]: RFC 4648 (Base64 and base64url), decoding and encoding
//!   **in constant time**.
//! - [`pem`]: RFC 7468 envelopes, with OpenSSL's tolerance.
//! - [`spki`], [`pkcs1`], [`sec1`], [`pkcs8`]: key structures
//!   (SubjectPublicKeyInfo, RSA, EC, PKCS#8).
//! - [`params`]: standalone domain parameters (`EC PARAMETERS`).
//! - [`pkcs5`]: PBES2 (PBKDF2-HMAC-SHA-2 + AES-CBC, bounded exception) and
//!   encrypted PKCS#8.
//! - [`pkcs12`]: PKCS#12 / PFX (reading, writing, PBMAC1 MAC).
//! - [`signature`]: signature algorithms, signing and verification
//!   with the keys of [`key`] (shared with `pki-x509`).
//! - [`display`]: C API printing (`EVP_PKEY_print_*`,
//!   `ASN1_parse_dump`).
//! - [`decoder`]: generic recognition and decoding (`OSSL_DECODER`,
//!   `OSSL_STORE`).
//! - [`store`]: atomic file writing, secrets in `0600` from
//!   creation.
//! - [`tpm`]: secrets at rest sealed by a TPM 2.0 (own client, no TSS
//!   library).
//! - [`password`]: OpenSSL password sources (`pass:`, `env:`,
//!   `file:`, `fd:`, `stdin`).
//! - [`key`]: public and private keys of every `crypto-core` family,
//!   read and written in DER and PEM.
//! - [`composite`]: composite ML-DSA OIDs (RFC 10073).
//! - [`experimental`]: provisional, non-interoperable identifiers (FN-DSA
//!   OIDs and TLS code points, decisions.md §1.36), behind opt-ins upstream.
//!
//! ## Guarantees
//!
//! - **No `unsafe`** (`forbid`): protected memory and guaranteed wiping
//!   come from `crypto-core` ([`crypto_core::secret`]).
//! - **Zero panics**: workspace lints (no `unwrap`, no direct
//!   indexing), checked length arithmetic.
//! - **Secrets**: anything that may carry a private key (PEM body of a
//!   non-public label, DER produced from a key) is decoded or
//!   encoded directly into a [`SecretBytes`], allocated once at the
//!   exact size: no intermediate `Vec` that, while growing, would
//!   leave old unwiped copies on the heap.
//! - **Errors**: public positions and ASN.1 labels only, never
//!   bytes of the input.
//!
//! Validation: `scripts/check.sh`; differential tests against
//! `openssl asn1parse` / `openssl pkey` in `tests/`; constant time of
//! Base64: `examples/formats_ct_audit`.
//!
//! [`SecretBytes`]: crypto_core::secret::SecretBytes

#![forbid(unsafe_code)]

pub mod base64;
mod cbc;
mod certref;
pub mod composite;
pub mod decoder;
pub mod der;
pub mod display;
mod error;
pub mod experimental;
pub mod key;
pub mod oid;
mod oid_names;
pub mod params;
pub mod paseto;
pub mod password;
pub mod pem;
pub mod pkcs1;
pub mod pkcs12;
pub mod pkcs5;
pub mod pkcs8;
pub mod sec1;
pub mod signature;
pub mod spki;
pub mod store;
pub mod tpm;

pub use error::{Asn1Error, Error};
