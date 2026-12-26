//! Exported Authenticators (RFC 9261, decisions.md §1.35): proof, on an
//! established TLS 1.3 connection, that the peer holds the key of an
//! additional certificate (for example another host name served on the
//! same connection), carried by the application protocol rather than by
//! TLS records.
//!
//! One side creates a request (`exported_authenticator_request`), the
//! application carries its bytes to the peer, which answers with an
//! authenticator (`exported_authenticator`: its certificate chain, a
//! signature over the connection's exporter secret and a MAC), or with an
//! empty authenticator to decline. The requesting side validates it
//! (`validate_exported_authenticator`): the signature and the MAC bind it
//! to this connection and to this request, and each request is answered
//! once. A server may also send a spontaneous authenticator (no request).
//!
//! The validated chain is **not** trusted yet: the application decides
//! which identity it expected and verifies the chain with
//! [`ExportedAuthenticator::verify`] (or [`CertificateChain::verify`]).
//! A failure never affects the TLS connection. TLS 1.3 only (also not on
//! DTLS connections); X.509 identities only.
//!
//! Validation: this module's tests; `tests/tls_extensions.rs`.

use crate::chain::{CertificateChain, Purpose};
use crate::conn::{ClientConnection, ServerConnection};
use crate::error::{CertificateError, Error, ErrorKind, Facade, Result};
use crate::pki::{Certificate, Identity, TrustStore};
use crate::verify::VerifiedChain;
use std::time::SystemTime;
use tls_proto::exported_auth::{AuthenticatorRequest, ValidatedAuthenticator};

/// A received authenticator request (RFC 9261 §4), read so that the
/// application can choose the certificate to answer with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedAuthenticatorRequest {
    /// Request of the core.
    inner: AuthenticatorRequest,
}

impl ExportedAuthenticatorRequest {
    /// Decodes a request (as produced by `exported_authenticator_request`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Protocol`](crate::ErrorKind::Protocol) for a malformed
    /// request.
    pub fn parse(request: &[u8]) -> Result<Self> {
        Ok(Self {
            inner: AuthenticatorRequest::parse(request).facade()?,
        })
    }

    /// Sent by a client (asking the server for an authenticator)?
    #[must_use]
    pub const fn is_from_client(&self) -> bool {
        self.inner.is_from_client()
    }

    /// The request's `certificate_request_context` (random, unique on the
    /// connection).
    #[must_use]
    pub fn context(&self) -> &[u8] {
        self.inner.context()
    }

    /// Host name the client expects the server's authenticator to prove,
    /// if it named one.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.inner.server_name()
    }
}

/// A validated authenticator.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExportedAuthenticator {
    /// The peer proved possession of the end-entity key of `chain`. The
    /// chain is **not verified**: check it with [`Self::verify`].
    Certificate {
        /// `certificate_request_context` of the request (or of the
        /// spontaneous authenticator).
        context: Vec<u8>,
        /// Certificate chain presented, end entity first.
        chain: CertificateChain,
    },
    /// The peer declined the request (empty authenticator, RFC 9261 §6).
    Declined {
        /// `certificate_request_context` of the declined request.
        context: Vec<u8>,
    },
}

impl ExportedAuthenticator {
    /// From the core's outcome.
    pub(crate) fn from_core(v: ValidatedAuthenticator) -> Result<Self> {
        Ok(match v {
            ValidatedAuthenticator::Certificate { context, chain, .. } => {
                let certificates = chain
                    .iter()
                    .map(|der| Certificate::from_der(der.clone()))
                    .collect::<Result<Vec<_>>>()?;
                Self::Certificate {
                    context,
                    chain: CertificateChain::new(certificates)?,
                }
            }
            ValidatedAuthenticator::Empty { context } => Self::Declined { context },
        })
    }

    /// `certificate_request_context` of the authenticator.
    #[must_use]
    pub fn context(&self) -> &[u8] {
        match self {
            Self::Certificate { context, .. } | Self::Declined { context } => context,
        }
    }

    /// Verifies the presented chain against `anchors` for `purpose` (for
    /// a server authenticator, [`Purpose::server`] with the name the
    /// application expects), at `time` (now if `None`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Certificate`](crate::ErrorKind::Certificate) with
    /// [`CertificateError::Required`] for a declined request, otherwise as
    /// [`CertificateChain::verify`].
    pub fn verify(
        &self,
        anchors: &TrustStore,
        purpose: &Purpose,
        time: Option<SystemTime>,
    ) -> Result<VerifiedChain> {
        match self {
            Self::Certificate { chain, .. } => chain.verify(anchors, purpose, time),
            Self::Declined { .. } => Err(Error::new(
                ErrorKind::Certificate(CertificateError::Required),
                "the peer declined the authenticator request",
            )),
        }
    }

    /// `certificate_request_context` read from an authenticator before
    /// validating it (RFC 9261 §7 `get_context`), to find the matching
    /// request; `None` for an empty authenticator (its context is the
    /// request's).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Protocol`](crate::ErrorKind::Protocol) for a malformed
    /// authenticator.
    pub fn context_of(authenticator: &[u8]) -> Result<Option<Vec<u8>>> {
        tls_proto::exported_auth::authenticator_context(authenticator).facade()
    }
}

impl ClientConnection {
    /// Creates a request asking the server for an authenticator
    /// (`ClientCertificateRequest`, RFC 9261 §4), optionally naming the
    /// host name it should prove. Carry the bytes to the server and keep
    /// them for [`Self::validate_exported_authenticator`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput): not an
    /// established TLS 1.3 connection, invalid host name, too many
    /// requests on the connection (1024).
    pub fn exported_authenticator_request(&mut self, server_name: Option<&str>) -> Result<Vec<u8>> {
        self.inner
            .exported_authenticator_request(server_name)
            .facade()
    }

    /// Answers the server's request `request` with an authenticator for
    /// `identity`, or declines it (`None`, or an identity whose key suits
    /// none of the request's schemes).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Protocol`](crate::ErrorKind::Protocol) for a malformed
    /// request, one sent by a client, or one already answered;
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput): not an
    /// established TLS 1.3 connection, identity without certificate.
    pub fn exported_authenticator(
        &mut self,
        request: &[u8],
        identity: Option<&Identity>,
    ) -> Result<Vec<u8>> {
        let cert = identity.map(|i| &*i.certified);
        self.inner.exported_authenticator(request, cert).facade()
    }

    /// Validates the server's `authenticator`, answering our `request`
    /// (from [`Self::exported_authenticator_request`]) or spontaneous
    /// (`None`). The request cannot be used again afterwards.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Protocol`](crate::ErrorKind::Protocol): request not
    /// issued on this connection or already answered, malformed
    /// authenticator, context mismatch or replay, scheme not offered, bad
    /// signature or MAC; [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput):
    /// not an established TLS 1.3 connection.
    pub fn validate_exported_authenticator(
        &mut self,
        request: Option<&[u8]>,
        authenticator: &[u8],
    ) -> Result<ExportedAuthenticator> {
        let v = self
            .inner
            .validate_exported_authenticator(request, authenticator)
            .facade()?;
        ExportedAuthenticator::from_core(v)
    }
}

impl ServerConnection {
    /// Creates a request asking the client for an authenticator
    /// (`CertificateRequest`, RFC 9261 §4), naming the subjects of
    /// `authorities` (if given) to help the client choose its certificate.
    /// Carry the bytes to the client and keep them for
    /// [`Self::validate_exported_authenticator`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput): not an
    /// established TLS 1.3 connection, too many authorities or requests.
    pub fn exported_authenticator_request(
        &mut self,
        authorities: Option<&TrustStore>,
    ) -> Result<Vec<u8>> {
        let names = match authorities {
            Some(a) => crate::config::anchor_subjects(a)?,
            None => Vec::new(),
        };
        let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        self.inner.exported_authenticator_request(&refs).facade()
    }

    /// Server authenticator for `identity`: an answer to the client's
    /// `request` (declined if `identity` is `None` or its key suits none of
    /// the request's schemes), or spontaneous (`request` `None`; an
    /// identity is then required). The name the client asked for is given
    /// by [`ExportedAuthenticatorRequest::server_name`].
    ///
    /// # Errors
    ///
    /// As [`ClientConnection::exported_authenticator`]; a spontaneous
    /// authenticator without a usable identity is
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput).
    pub fn exported_authenticator(
        &mut self,
        request: Option<&[u8]>,
        identity: Option<&Identity>,
    ) -> Result<Vec<u8>> {
        let cert = identity.map(|i| &*i.certified);
        self.inner.exported_authenticator(request, cert).facade()
    }

    /// Validates the client's `authenticator` answering our `request`
    /// (clients never send spontaneous ones). The request cannot be used
    /// again afterwards.
    ///
    /// # Errors
    ///
    /// As [`ClientConnection::validate_exported_authenticator`].
    pub fn validate_exported_authenticator(
        &mut self,
        request: &[u8],
        authenticator: &[u8],
    ) -> Result<ExportedAuthenticator> {
        let v = self
            .inner
            .validate_exported_authenticator(request, authenticator)
            .facade()?;
        ExportedAuthenticator::from_core(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_inputs_are_protocol_errors() {
        let e = ExportedAuthenticatorRequest::parse(&[13, 0, 0, 1, 0]).err();
        assert!(e.is_some_and(|e| e.kind() == ErrorKind::Protocol));
        assert!(ExportedAuthenticator::context_of(&[0xff]).is_err());
        let declined = ExportedAuthenticator::Declined {
            context: vec![1, 2],
        };
        assert_eq!(declined.context(), &[1, 2]);
        let e = declined
            .verify(&TrustStore::new(), &Purpose::Any, None)
            .err();
        assert_eq!(
            e.map(|e| e.kind()),
            Some(ErrorKind::Certificate(CertificateError::Required))
        );
    }
}
