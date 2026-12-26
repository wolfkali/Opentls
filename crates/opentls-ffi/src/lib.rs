//! # opentls-ffi: C ABI of the native OpenTLS API
//!
//! `libopentls.so.0` and `include/opentls.h` (decisions.md §1.34,
//! `docs/specs/opentls-ffi.md`): the `opentls` crate for other programming
//! languages. Symbols are prefixed `otls_`; objects are opaque handles freed
//! by their own `otls_*_free`; functions return an `otls_status` (0 = OK)
//! with a per-thread last error; variable-length results come back as
//! `otls_buffer` objects.
//!
//! ## Layout
//!
//! - [`ffi`], panic guard, pointer / length / C string checks, handles;
//! - [`error`], status codes, last error, version;
//! - [`batch`], batch AEAD sealing / opening and hashing (decisions.md
//!   §1.38);
//! - [`buffer`], `otls_buffer`;
//! - [`pki`], certificates, trust stores, identities;
//! - [`config`], client and server configurations;
//! - [`conn`], I/O-free connections;
//! - [`info`], negotiated parameters (`otls_connection_info`);
//! - [`stream`], blocking stream over a caller-owned file descriptor;
//! - [`keys`], key pairs, public keys, signatures;
//! - [`seal`], sealing keys, envelopes, password hashes and KDF;
//! - [`pqc`], key encapsulation (ML-KEM, HQC, Classic McEliece), FN-DSA
//!   raw keys, signatures made elsewhere (decisions.md §1.35);
//! - [`chain`], chain verification, certificate requests, CRL, OCSP,
//!   revocation;
//! - [`dtls`], I/O-free DTLS connections;
//! - [`quic`], TLS for an external QUIC stack;
//! - [`session`], resumable sessions (`otls_session`) and resumption;
//! - [`settings`], DTLS and early data configuration settings;
//! - [`extras`], exporters, key updates, DTLS server bound to a peer
//!   address, QUIC transport parameters responder, verified chain end
//!   entity and anchor;
//! - [`tls_ext`], Exported Authenticators, PSK importer, Delegated
//!   Credentials, DTLS connection IDs, experimental composite signatures.
//!
//! ## `unsafe`
//!
//! Allowed in this crate only, with `compat-openssl` (CLAUDE.md §0.1,
//! decisions.md §1.34): every entry point receives raw pointers. Access to
//! caller memory goes through [`ffi`], which checks nullness and lengths
//! (cap [`ffi::MAX_INPUT`]) and bounds C strings ([`ffi::MAX_CSTRING`]); one
//! unsafe operation per block, each with a `// SAFETY:` comment. Every entry
//! point is wrapped in `catch_unwind` (`ffi::call`, `ffi::guard`): no
//! panic crosses the C boundary (checked by `scripts/check-ffi-guard.py`).
//! No cryptographic, PKI or protocol logic: everything is `opentls`.
//!
//! Building the shared library: `scripts/build-opentls-ffi.sh`; C and
//! Python tests: `scripts/opentls-ffi-tests.sh`.

// The C ABI requires raw pointers (CLAUDE.md §0.1, decisions.md §1.34).
#![allow(unsafe_code)]

pub mod batch;
pub mod buffer;
pub mod chain;
pub mod config;
pub mod conn;
pub mod dtls;
pub mod error;
pub mod extras;
pub mod ffi;
pub mod info;
pub mod keys;
pub mod pki;
pub mod pqc;
pub mod quic;
pub mod seal;
pub mod session;
pub mod settings;
pub mod stream;
pub mod tls_ext;
