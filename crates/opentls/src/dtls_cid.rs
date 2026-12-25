//! DTLS connection IDs (RFC 9146 for DTLS 1.2, RFC 9147 §9 for DTLS 1.3;
//! decisions.md §1.35).
//!
//! With connection IDs, every protected record names the connection it
//! belongs to, so a server can find the connection of a datagram even
//! when the client's address changed (NAT rebinding, mobile networks):
//! route by [`DtlsServerConnection::datagram_connection_id`] instead of
//! by address. Opt-in on both sides with
//! [`ClientConfigBuilder::dtls_connection_ids`] /
//! [`ServerConfigBuilder::dtls_connection_ids`]: each connection then
//! picks a random connection ID of that length for the records it
//! receives (length 0: it receives none but sends the peer's). They are
//! used when both sides asked for them.
//!
//! In DTLS 1.3 an established connection may announce new connection IDs
//! (`send_new_connection_ids`), ask for spare ones
//! (`request_connection_ids`) and switch to a spare one on a new path
//! (`use_spare_connection_id`), so that two paths cannot be linked. Move a
//! peer's address only after [`DtlsClientConnection::last_datagram_is_newest`]
//! (RFC 9146 §6).
//!
//! Validation: `tests/tls_extensions.rs`.

use crate::config::{ClientConfigBuilder, ServerConfigBuilder};
use crate::dtls::{DtlsClientConnection, DtlsServerConnection};
use crate::error::{Error, ErrorKind, Facade, Result};
use tls_proto::dtls::{CidUsage, DtlsConnection};

/// Longest connection ID (RFC 9146 §3: `opaque cid<0..2^8-1>`).
pub(crate) const MAX_CONNECTION_ID_LEN: usize = 255;

/// New random connection ID of `len` bytes.
pub(crate) fn random_connection_id(len: usize) -> Result<Vec<u8>> {
    let mut cid = vec![0u8; len];
    crypto_core::rand::bytes(&mut cid)
        .map_err(|_| Error::new(ErrorKind::Crypto, "random generator failure"))?;
    Ok(cid)
}

/// How the peer uses the connection IDs announced by
/// `send_new_connection_ids` (RFC 9147 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConnectionIdUsage {
    /// The peer switches to the first new connection ID at once.
    Immediate,
    /// Spare connection IDs, for a later new path.
    Spare,
}

impl ConnectionIdUsage {
    /// The core's usage.
    const fn to_core(self) -> CidUsage {
        match self {
            Self::Immediate => CidUsage::Immediate,
            Self::Spare => CidUsage::Spare,
        }
    }
}

impl ClientConfigBuilder {
    /// Uses DTLS connection IDs (RFC 9146, RFC 9147 §9): each DTLS
    /// connection picks a random connection ID of `length` bytes (0 to 255;
    /// 0: receive records without one, but send the server's) for the
    /// records it receives. Used when the server also enables them. Off by
    /// default; no effect on TLS and QUIC. `build()` refuses a length over
    /// 255 or a maximum datagram size below 256 bytes plus the length.
    pub const fn dtls_connection_ids(mut self, length: usize) -> Self {
        self.dtls.connection_id_len = Some(length);
        self
    }
}

impl ServerConfigBuilder {
    /// Uses DTLS connection IDs, as
    /// [`ClientConfigBuilder::dtls_connection_ids`]. A server connection
    /// keeps the same connection ID from its first `ClientHello` on:
    /// register [`DtlsServerConnection::local_connection_ids`] in the
    /// routing table once the handshake is established.
    pub const fn dtls_connection_ids(mut self, length: usize) -> Self {
        self.dtls.connection_id_len = Some(length);
        self
    }
}

impl DtlsServerConnection {
    /// Connection ID carried by the first record of `datagram`, for a
    /// server whose connection IDs are `length` bytes long (the length is
    /// not on the wire): the key to find the datagram's connection in a
    /// routing table filled with [`Self::local_connection_ids`]. `None` for
    /// a datagram without connection ID (a `ClientHello`, a record of a
    /// connection without them), a truncated one or `length` 0.
    #[must_use]
    pub fn datagram_connection_id(datagram: &[u8], length: usize) -> Option<&[u8]> {
        tls_proto::dtls::datagram_connection_id(datagram, length)
    }
}

/// Methods shared by both DTLS sides; the type has `conn()` and
/// `conn_mut()`.
macro_rules! cid_api {
    ($t:ty) => {
        impl $t {
            /// Were connection IDs negotiated (both sides enabled them)?
            #[must_use]
            pub fn connection_id_negotiated(&self) -> bool {
                self.conn()
                    .is_some_and(DtlsConnection::connection_id_negotiated)
            }

            /// Connection ID put in the records sent to the peer (empty if
            /// the peer receives none); `None` when not negotiated.
            #[must_use]
            pub fn peer_connection_id(&self) -> Option<Vec<u8>> {
                self.conn()?.peer_connection_id().map(<[u8]>::to_vec)
            }

            /// This side's connection IDs accepted in received records
            /// (the first one, then those announced since, at most 16):
            /// the keys of a routing table. Empty when not negotiated or
            /// when this side receives none.
            #[must_use]
            pub fn local_connection_ids(&self) -> Vec<Vec<u8>> {
                self.conn()
                    .map(|c| c.local_connection_ids().to_vec())
                    .unwrap_or_default()
            }

            /// Spare connection IDs announced by the peer and not used yet.
            #[must_use]
            pub fn spare_peer_connection_ids(&self) -> usize {
                self.conn()
                    .map_or(0, DtlsConnection::spare_peer_connection_ids)
            }

            /// Sends from now on with the next spare connection ID of the
            /// peer (for a new path); `false` if none is left.
            pub fn use_spare_connection_id(&mut self) -> bool {
                self.conn_mut()
                    .is_some_and(DtlsConnection::use_spare_connection_id)
            }

            /// Number of connection IDs the peer asked for and not served
            /// yet (reading clears the request); answer with
            /// [`Self::send_new_connection_ids`] and
            /// [`ConnectionIdUsage::Spare`].
            pub fn take_connection_id_request(&mut self) -> Option<u8> {
                self.conn_mut()
                    .and_then(DtlsConnection::take_connection_id_request)
            }

            /// DTLS 1.3: announces `count` (1 to 8) new random connection
            /// IDs of this side's length (`NewConnectionId`); they are
            /// accepted at once and returned for the routing table. Then
            /// call `take_datagrams`.
            ///
            /// # Errors
            ///
            /// [`ErrorKind::InvalidInput`]: DTLS 1.2 (RFC 9146 has no
            /// update), connection IDs not negotiated or empty on this
            /// side, `count` out of range, previous post-handshake message
            /// not acknowledged yet.
            pub fn send_new_connection_ids(
                &mut self,
                count: usize,
                usage: ConnectionIdUsage,
            ) -> Result<Vec<Vec<u8>>> {
                let len = self.local_connection_ids().first().map_or(0, Vec::len);
                if len == 0 || count == 0 || count > 8 {
                    return Err(Error::invalid(
                        "NewConnectionId: 1 to 8 IDs, with non-empty connection IDs negotiated",
                    ));
                }
                let cids = (0..count)
                    .map(|_| random_connection_id(len))
                    .collect::<Result<Vec<_>>>()?;
                let refs: Vec<&[u8]> = cids.iter().map(Vec::as_slice).collect();
                match self.conn_mut() {
                    Some(c) => c.send_new_connection_ids(&refs, usage.to_core()).facade()?,
                    None => return Err(Error::invalid("DTLS: connection not established")),
                }
                Ok(cids)
            }

            /// DTLS 1.3: asks the peer for `count` spare connection IDs
            /// (`RequestConnectionId`); then call `take_datagrams`.
            ///
            /// # Errors
            ///
            /// [`ErrorKind::InvalidInput`]: DTLS 1.2, connection IDs not
            /// negotiated or the peer's empty, a previous request not
            /// answered yet, previous post-handshake message not
            /// acknowledged yet.
            pub fn request_connection_ids(&mut self, count: u8) -> Result<()> {
                match self.conn_mut() {
                    Some(c) => c.request_connection_ids(count).facade(),
                    None => Err(Error::invalid("DTLS: connection not established")),
                }
            }

            /// Did the last datagram passed to `read_datagram` carry an
            /// authenticated record newer than every earlier one? Only then
            /// may the application move the peer's address to the
            /// datagram's source (RFC 9146 §6), after checking that the new
            /// address answers.
            #[must_use]
            pub fn last_datagram_is_newest(&self) -> bool {
                self.conn()
                    .is_some_and(DtlsConnection::last_datagram_is_newest)
            }
        }
    };
}

cid_api!(DtlsClientConnection);
cid_api!(DtlsServerConnection);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_ids_have_the_length() {
        assert_eq!(random_connection_id(0).ok(), Some(Vec::new()));
        assert_eq!(random_connection_id(8).map(|c| c.len()).ok(), Some(8));
        assert_eq!(ConnectionIdUsage::Spare.to_core(), CidUsage::Spare);
        assert!(DtlsServerConnection::datagram_connection_id(&[0x30, 1, 2], 0).is_none());
        assert_eq!(
            DtlsServerConnection::datagram_connection_id(&[0x30, 1, 2], 2),
            Some(&[1u8, 2][..])
        );
    }
}
