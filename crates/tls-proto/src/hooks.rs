//! Application hooks called while a handshake is processed: inspection of
//! the received `ClientHello` (before any negotiation) and observation of
//! the protocol messages sent and received.
//!
//! Both are optional and installed in the configurations
//! ([`ServerConfig::with_client_hello_hook`](crate::config::ServerConfig::with_client_hello_hook),
//! `with_message_observer` on both sides). They see only what crosses the
//! wire (never a secret); a hook may abort the handshake with an alert.
//!
//! Validation: `tests/hooks.rs`.

use crate::Error;
use crate::handshake::msgs::ClientHello;

/// `ContentType` of a handshake message, for [`MessageObserver`].
pub const CONTENT_HANDSHAKE: u8 = 22;
/// `ContentType` of an alert, for [`MessageObserver`].
pub const CONTENT_ALERT: u8 = 21;
/// `ContentType` of `change_cipher_spec`, for [`MessageObserver`].
pub const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;

/// Called by the server on each received `ClientHello` (the inner one when
/// ECH is accepted; again after a `HelloRetryRequest`), before the version,
/// suite or certificate is chosen.
pub trait ClientHelloHook: Send + Sync {
    /// Inspects `hello`; an error aborts the handshake with its alert.
    ///
    /// # Errors
    ///
    /// Refusal by the application (its alert is sent to the client).
    fn client_hello(&self, hello: &ClientHello<'_>) -> Result<(), Error>;
}

/// Observes the protocol messages exchanged (handshake messages with their
/// 4-byte header, alerts, `change_cipher_spec`), in plaintext, as they are
/// sent or once they are received complete. Application data is not
/// reported.
pub trait MessageObserver: Send + Sync {
    /// `sent`: emitted by this side; `content_type`: `CONTENT_*`;
    /// `message`: the message.
    fn message(&self, sent: bool, content_type: u8, message: &[u8]);
}
