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
use crate::config::ServerConfig;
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

    /// Replaces the configuration for the rest of this connection, when an
    /// application callback changed it (`libssl`'s `SSL_set_verify` or
    /// `SSL_set_SSL_CTX` in a `ClientHello` or server name callback).
    /// Called at each [`ReconfigureStage`]; `None` (the default): unchanged.
    ///
    /// The certificate resolver and the hooks of the new configuration are
    /// used from then on; its key log, message observer and size limits are
    /// not (fixed when the connection is created).
    ///
    /// # Errors
    ///
    /// Configuration impossible to apply: the handshake is aborted (never
    /// continued with the previous settings).
    fn reconfigure(
        &self,
        _stage: ReconfigureStage,
        _current: &ServerConfig,
    ) -> Result<Option<ServerConfig>, Error> {
        Ok(None)
    }
}

/// When [`ClientHelloHook::reconfigure`] is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconfigureStage {
    /// After [`ClientHelloHook::client_hello`]: nothing negotiated yet,
    /// every setting counts.
    ClientHello,
    /// Full handshake, once the certificate is chosen (hence after a server
    /// name callback run by the resolver) and before the client certificate
    /// request and ALPN: only those settings still count.
    Certificate,
    /// After the ALPN, OCSP and early data callbacks, full handshake or
    /// resumption: only the client certificate request still counts. A
    /// resumed session without the certificate now mandatory is refused.
    Negotiated,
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
