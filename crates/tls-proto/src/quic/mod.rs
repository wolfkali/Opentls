//! TLS 1.3 interface for an external QUIC stack (RFC 9001 §4, §8;
//! decisions.md §1.19, §1.21).
//!
//! `tls-proto` provides no QUIC transport (packets, streams, loss,
//! congestion): like BoringSSL, it provides the TLS 1.3 handshake in
//! QUIC mode, which the application's QUIC stack (ngtcp2, quiche, a web
//! server's own…) carries in its CRYPTO frames ([`tls`];
//! `ClientConnection::new_quic`, `ServerConnection::new_quic`): messages
//! per encryption level, traffic secrets handed over in order,
//! transport parameters in the `quic_transport_parameters` extension,
//! alert returned for `CRYPTO_ERROR`, 0-RTT secret kept separate.
//!
//! The same "messages" mode serves DTLS 1.3 ([`crate::dtls`]).
//!
//! Validation: `tests/quic_tls.rs`.

pub mod tls;
