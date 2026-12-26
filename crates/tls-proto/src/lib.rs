//! # tls-proto
//!
//! OpenTLS's TLS stack, written within the project without an external TLS
//! library (`docs/specs/tls-proto.md`, `docs/specs/decisions.md` §1.18):
//! **TLS 1.3** (RFC 8446) by default and **hardened TLS 1.2** on explicit
//! request, **DTLS 1.3** and hardened DTLS 1.2, on `crypto-core`'s
//! primitives only; TLS interface for an external QUIC stack, without
//! QUIC transport (decisions.md §1.21).
//!
//! ## I/O-free model
//!
//! The library opens no socket and never waits: the caller
//! passes it the bytes received and collects the bytes to send. This model
//! plugs equally well into blocking I/O (the future `libssl` of
//! `compat-openssl`) and into any asynchronous executor, without imposing
//! one (no dependency, §1.3). Operations that may be long
//! or offloaded (certificate verification, signature by an HSM) are
//! steps the caller can complete later ([`step`]); blocking and
//! asynchronous adapters are provided ([`stream`]).
//!
//! ## Organisation
//!
//! - [`client`], [`server`]: TLS 1.3 and hardened TLS 1.2 connections
//!   (separate state machines, the TLS 1.2 ones in an internal `tls12`
//!   module; common I/O-free core: bounded buffers, alerts,
//!   `KeyUpdate`).
//! - [`config`]: immutable shared configurations (≈ `SSL_CTX`).
//! - [`ticket`]: session tickets, PSK resumption (`psk_dhe_ke`), 0-RTT and
//!   anti-replay registry.
//! - [`dtls`]: I/O-free DTLS 1.3 and hardened DTLS 1.2.
//! - [`ech`]: Encrypted Client Hello (bounded HPKE from `crypto-core`).
//! - [`exported_auth`]: Exported Authenticators (RFC 9261) on an
//!   established TLS 1.3 (including QUIC), hardened TLS 1.2, DTLS 1.3 or
//!   hardened DTLS 1.2 connection.
//! - [`quic`]: TLS interface for an external QUIC stack (RFC 9001 §4).
//! - [`hooks`]: application hooks (`ClientHello` inspection, message
//!   observation).
//! - [`keylog`]: secret log (`SSLKEYLOGFILE`), disabled by
//!   default.
//! - [`step`]: suspendable steps (verification, signature).
//! - [`stream`]: blocking (`std::io`) and asynchronous (`Poll`) streams.
//! - [`verify`], [`sign`]: verification of the peer's certificates
//!   (`pki-x509` by default) and signing keys / certificate choice,
//!   through replaceable traits.
//! - [`codec`]: reading and writing TLS structures (checked
//!   lengths, zero-copy).
//! - [`alert`], [`Error`]: TLS alerts and typed errors.
//! - [`suites`]: negotiable versions, suites and algorithms.
//! - [`record`]: record layer (headers, AEAD protection).
//! - [`handshake`]: handshake messages and extensions.
//! - [`sigs`]: accepted signature schemes.
//! - [`rpk`]: raw public keys (RFC 7250, TLS 1.3).
//! - [`delegated_credential`]: delegated credentials (RFC 9345, TLS 1.3).
//! - `trust_anchors` (hidden, experimental): trust anchor IDs and Merkle
//!   Tree certificates in TLS 1.3 (`draft-ietf-tls-trust-anchor-ids-08`,
//!   `draft-ietf-plants-merkle-tree-certs-09` §8), off by default.
//! - [`ktls`]: export of an established connection to Linux kernel TLS
//!   (decisions.md §1.38).
//! - [`kx`]: key exchange groups, classical and hybrid.
//! - [`key_schedule`], [`transcript`]: TLS 1.3 key schedule and
//!   transcript digest.
//!
//! Validation: RFC 8448 traces (`tests/rfc8448.rs`); in-memory
//! handshakes (`tests/handshake.rs`); interoperability with OpenSSL
//! 4.x (`tests/openssl_interop.rs`); unit tests of each module.

#![forbid(unsafe_code)]

// Unit tests sharing the integration tests' PKI helpers (`tests/common`).
#[cfg(test)]
extern crate self as tls_proto;

pub mod alert;
pub mod client;
pub mod codec;
pub mod config;
mod conn;
mod ct;
pub mod delegated_credential;
pub mod dtls;
pub mod ech;
mod error;
pub mod exported_auth;
mod grease;
pub mod handshake;
pub mod hooks;
pub mod key_schedule;
pub mod keylog;
pub mod ktls;
#[cfg(test)]
mod ktls_tests;
pub mod kx;
pub mod psk;
pub mod quic;
pub mod record;
pub mod rpk;
pub mod server;
pub mod sign;
pub mod sigs;
pub mod step;
pub mod stream;
pub mod suites;
/// In-memory test PKI and helpers shared by the in-crate handshake tests.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::expect_used,
    missing_docs
)]
pub(crate) mod test_common;
pub mod ticket;
mod tls12;
pub mod transcript;
#[doc(hidden)]
pub mod trust_anchors;
pub mod verify;

pub use conn::{ConnectionState, EarlyDataStatus};
pub use error::{CertificateError, Error};
