//! # opentls
//!
//! The native Rust API of OpenTLS (decisions.md §1.38): TLS 1.3 clients and
//! servers (hardened TLS 1.2 on explicit request), identities, trust anchors
//! and certificate chain verification, with strong types and one error type.
//!
//! This crate is a thin façade: the protocol, PKI and cryptography live in
//! the OpenTLS core crates (`tls-proto`, `pki-x509`, `formats-store`,
//! `crypto-core`), written in Rust without third-party dependencies and
//! without `unsafe` outside audited `crypto-core` modules. Their policy
//! applies unchanged: TLS 1.3 by default, post-quantum hybrid key exchange
//! first, no legacy algorithm (MD5, SHA-1 signatures, RSA key exchange, CBC,
//! TLS 1.1 and older…), the peer's chain always verified with the RFC 9525
//! host name rules. No option relaxes it.
//!
//! ## Quick start: client
//!
//! ```no_run
//! use std::io::{Read, Write};
//! use std::net::TcpStream;
//!
//! fn main() -> opentls::Result<()> {
//!     let anchors = opentls::TrustStore::from_pem_file("ca.pem")?;
//!     let config = opentls::ClientConfig::builder()
//!         .trust_anchors(anchors)
//!         .alpn_protocols(["http/1.1"])
//!         .build()?;
//!     let tcp = TcpStream::connect("example.org:443")?;
//!     let mut tls = opentls::TlsStream::connect(&config, "example.org", tcp)?;
//!     tls.write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")?;
//!     let mut response = Vec::new();
//!     tls.read_to_end(&mut response)?;
//!     println!("{:?}", tls.connection().protocol_version());
//!     Ok(())
//! }
//! ```
//!
//! ## Quick start: server
//!
//! ```no_run
//! use std::io::{Read, Write};
//! use std::net::TcpListener;
//!
//! fn main() -> opentls::Result<()> {
//!     let identity = opentls::Identity::from_pem_files("chain.pem", "key.pem", None)?;
//!     let config = opentls::ServerConfig::builder(identity)
//!         .alpn_protocols(["http/1.1"])
//!         .build()?;
//!     let listener = TcpListener::bind("127.0.0.1:8443")?;
//!     for tcp in listener.incoming() {
//!         let mut tls = opentls::TlsStream::accept(&config, tcp?)?;
//!         let mut buf = [0u8; 1024];
//!         let n = tls.read(&mut buf)?;
//!         tls.write_all(&buf[..n])?;
//!         tls.shutdown()?;
//!     }
//!     Ok(())
//! }
//! ```
//!
//! ## Organisation
//!
//! - [`ClientConfig`], [`ServerConfig`] and their builders: immutable,
//!   shared configurations.
//! - [`TrustStore`], [`SharedTrustStore`] (hot reload), [`Identity`],
//!   [`Certificate`]: PKI inputs (PEM, DER, PKCS#8 including PBES2-encrypted
//!   keys); [`RawPublicKey`]: keys trusted without certificate (RFC 7250).
//! - [`TlsStream`] (blocking, `std::io`), [`AsyncTlsStream`] (`Poll` based,
//!   no executor dependency), [`ClientConnection`] / [`ServerConnection`]
//!   (I/O-free core for event loops and custom transports).
//! - [`DtlsClientConnection`], [`DtlsServerConnection`]: I/O-free DTLS 1.3
//!   (hardened DTLS 1.2 on request) over datagrams supplied by the
//!   application.
//! - [`QuicTlsClient`], [`QuicTlsServer`]: the TLS 1.3 handshake for an
//!   external QUIC stack (RFC 9001), with [`EncryptionLevel`] and
//!   [`QuicKeys`].
//! - [`SecurityProfile`], [`KeyPair`], [`PublicKey`]: keys generated for a
//!   security intent; exported only encrypted.
//! - [`Signer`], [`Verifier`], [`Signature`]; [`SealingKey`], [`Envelope`],
//!   [`PasswordHash`], [`PasswordKdf`], [`Secret`]: signatures, encryption at
//!   rest and passwords in the self-describing OpenTLS envelope
//!   (`docs/specs/envelope.md`).
//! - [`DecapsulationKey`], [`EncapsulationKey`], [`KemAlgorithm`]: key
//!   encapsulation (ML-KEM, HQC, Classic McEliece) outside TLS.
//! - [`CtLog`], [`CtPolicy`], [`SignedCertificateTimestamp`]: Certificate
//!   Transparency (RFC 6962) without network access.
//! - TLS extensions with their own API (decisions.md §1.35):
//!   [`ExportedAuthenticator`] / [`ExportedAuthenticatorRequest`]
//!   (RFC 9261), [`ImportedPsk`] (external PSK importer, RFC 9258),
//!   [`DelegatedCredential`] (RFC 9345), DTLS connection IDs
//!   ([`ConnectionIdUsage`], RFC 9146 / RFC 9147 §9) and the experimental
//!   composite ML-DSA signature schemes
//!   ([`ClientConfigBuilder::enable_experimental_composite_signatures`]).
//! - [`CertificateChain`] (verified for a [`Purpose`] into a
//!   [`VerifiedChain`]), [`CsrBuilder`] / [`CertificateRequest`], [`Crl`],
//!   [`OcspResponse`] and [`RevocationStatus::check`]: PKI validation
//!   outside TLS (chain, host name, revocation).
//! - [`verify`]: deprecated chain verification functions.
//! - [`SecurityProfile`]: the security level asked for (Standard,
//!   post-quantum hybrid, sovereign post-quantum) instead of algorithm
//!   names; a profile that cannot be met is [`ErrorKind::Policy`].
//! - [`ConnectionInfo`], [`PeerIdentity`], [`AuditHook`], [`version`]:
//!   diagnostics of what was negotiated.
//! - [`Error`], [`ErrorKind`], [`Result`]: the single error type, with
//!   stable numeric codes ([`Error::code`]).
//!
//! ## Stability
//!
//! The public API follows semver. Public enums that may grow are
//! `#[non_exhaustive]`; no type of the internal crates appears in a public
//! signature (`docs/specs/opentls-api.md`). Features that need a new API
//! are added here first, each by its own decision (decisions.md §1.38).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod batch;
mod chain;
mod composite;
mod config;
mod conn;
mod csr;
mod ct;
mod dane;
mod delegated;
mod dtls;
mod dtls_cid;
mod envelope;
mod error;
#[doc(hidden)]
pub mod experimental;
mod exported_auth;
mod info;
mod kem;
mod keys;
mod params;
mod pki;
mod profile;
mod psk_import;
mod quic;
mod revocation;
mod seal;
mod sign;
mod stream;
pub mod verify;

pub use chain::{CertificateChain, Purpose, SubjectAltName};
pub use composite::CompositeAlgorithm;
pub use config::{
    ClientAuth, ClientConfig, ClientConfigBuilder, EchKey, ServerConfig, ServerConfigBuilder,
};
pub use conn::{
    ClientConnection, Connection, EarlyDataStatus, EchStatus, ServerConnection, Session,
};
pub use csr::{CertificateRequest, CsrBuilder};
pub use ct::{CtLog, CtPolicy, SctSource, SctStatus, SignedCertificateTimestamp};
pub use dane::{TlsaMatchingType, TlsaRecord, TlsaSelector, TlsaUsage};
pub use delegated::{DelegatedCredential, DelegationRole};
pub use dtls::{DtlsClientConnection, DtlsServerConnection};
pub use dtls_cid::ConnectionIdUsage;
pub use envelope::{Envelope, EnvelopeKind};
pub use error::{CertificateError, Error, ErrorKind, Result};
pub use exported_auth::{ExportedAuthenticator, ExportedAuthenticatorRequest};
pub use info::{AuditHook, ConnectionInfo, PeerIdentity, version};
pub use kem::{DecapsulationKey, EncapsulationKey, KemAlgorithm};
pub use keys::{KeyPair, PublicKey};
pub use params::{
    CertificateType, CipherSuite, HandshakeParallelism, KeyExchangeGroup, MaxFragmentLength,
    ProtocolVersion, ProtocolVersions,
};
#[allow(deprecated)]
pub use pki::{
    Certificate, Identity, RawPublicKey, SharedTrustAnchors, SharedTrustStore, TrustAnchors,
    TrustStore,
};
pub use profile::SecurityProfile;
pub use psk_import::{ImportedPsk, PskHash};
pub use quic::{EncryptionLevel, QuicKeys, QuicTlsClient, QuicTlsServer};
pub use revocation::{Crl, OcspResponse, RevocationReason, RevocationSource, RevocationStatus};
pub use seal::{PasswordHash, PasswordKdf, SealingKey, Secret};
pub use sign::{Signature, Signer, Verifier};
pub use stream::{AsyncTlsStream, AsyncTransport, KernelTls, TlsStream};
pub use verify::VerifiedChain;

#[cfg(test)]
mod tests {
    /// Compiles only for `Send + Sync` types.
    fn send_sync<T: Send + Sync>() {}

    /// Configurations, identities and connections can move between threads;
    /// configurations are shared.
    #[test]
    fn public_types_are_send_and_sync() {
        send_sync::<crate::ClientConfig>();
        send_sync::<crate::ServerConfig>();
        send_sync::<crate::Identity>();
        send_sync::<crate::KeyPair>();
        send_sync::<crate::PublicKey>();
        send_sync::<crate::SealingKey>();
        send_sync::<crate::Secret>();
        send_sync::<crate::Envelope>();
        send_sync::<crate::Signature>();
        send_sync::<crate::PasswordHash>();
        send_sync::<crate::TrustStore>();
        send_sync::<crate::SharedTrustStore>();
        send_sync::<crate::Certificate>();
        send_sync::<crate::RawPublicKey>();
        send_sync::<crate::EchKey>();
        send_sync::<crate::Error>();
        send_sync::<crate::Session>();
        send_sync::<crate::TlsaRecord>();
        send_sync::<crate::CertificateChain>();
        send_sync::<crate::CertificateRequest>();
        send_sync::<crate::Crl>();
        send_sync::<crate::OcspResponse>();
        send_sync::<crate::ClientConnection>();
        send_sync::<crate::ServerConnection>();
        send_sync::<crate::DtlsClientConnection>();
        send_sync::<crate::DtlsServerConnection>();
        send_sync::<crate::QuicTlsClient>();
        send_sync::<crate::QuicTlsServer>();
        send_sync::<crate::QuicKeys>();
        send_sync::<crate::ConnectionInfo>();
        send_sync::<crate::SecurityProfile>();
        send_sync::<crate::ImportedPsk>();
        send_sync::<crate::DelegatedCredential>();
        send_sync::<crate::ExportedAuthenticator>();
        send_sync::<crate::ExportedAuthenticatorRequest>();
        send::<crate::TlsStream<std::net::TcpStream>>();
    }

    /// Compiles only for `Send` types.
    fn send<T: Send>() {}
}
