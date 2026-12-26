//! Linux kernel TLS (kTLS) offload of an established connection
//! (decisions.md §1.38, `docs/specs/tls-proto.md` §2.4).
//!
//! The I/O-free connection never makes a system call: it **exports** the
//! record protection state of one direction ([`KtlsKeys`]: AEAD, key, IV,
//! sequence number of the next record), the caller hands it to the kernel
//! (`crypto_core::ktls`), then **commits** the offload: the connection drops
//! its own key for that direction and from then on
//!
//! - sending (TX offloaded): handshake messages and alerts produced by the
//!   connection (`KeyUpdate`, `NewSessionTicket`, post-handshake
//!   authentication, `close_notify`, fatal alerts) are queued as plaintext
//!   records ([`KtlsTx::Record`], to send with their content type); a key
//!   update queues the `KeyUpdate` record then the new key
//!   ([`KtlsTx::Rekey`]), in that order; application data is written straight
//!   to the socket by the caller;
//! - receiving (RX offloaded): application data is read straight from the
//!   socket; any other record the kernel delivers (with its content type) is
//!   passed back to the connection, and a `KeyUpdate` received leaves the next
//!   receive key to install (the kernel pauses reception until then).
//!
//! Export is refused (the caller keeps the user-space record layer) when the
//! direction cannot be handed over exactly: handshake not finished, early
//! data in progress, bytes still to emit, received bytes not yet processed or
//! a partial record (complete it first: `ktls_record_boundary_gap`), DTLS or
//! QUIC, connection closed or failed, a negotiated record size limit below
//! 2^14 bytes for sending (the kernel always fills 2^14-byte records).
//!
//! Secrets: [`KtlsKeys`] and the kernel structure built from it are wiped on
//! drop and never printed.
//!
//! Validation: tests of this module (exported state = state of the
//! user-space record layer, checked by sealing a record with it), loopback
//! tests `tests/ktls.rs` (skipped when the kernel module is not available).

use crate::Error;
use crate::record::ContentType;
use crate::suites::AeadAlgorithm;
use crypto_core::secret::SecretArray;

/// Direction of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KtlsDirection {
    /// Sending.
    Tx,
    /// Receiving.
    Rx,
}

/// Record protection state of one direction, as the kernel needs it.
pub struct KtlsKeys {
    /// TLS 1.2 records (otherwise TLS 1.3).
    tls12: bool,
    /// AEAD.
    aead: AeadAlgorithm,
    /// Key (first `aead.key_len()` bytes).
    key: SecretArray<32>,
    /// Nonce base as the kernel uses it: AES-GCM salt (4) then the next
    /// TLS 1.2 explicit nonce or the rest of the TLS 1.3 IV (8);
    /// ChaCha20-Poly1305: the IV (12).
    iv: SecretArray<12>,
    /// Sequence number of the next record.
    seq: u64,
}

impl core::fmt::Debug for KtlsKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "KtlsKeys({:?}, {}, seq {}, redacted)",
            self.aead,
            if self.tls12 { "TLS 1.2" } else { "TLS 1.3" },
            self.seq
        )
    }
}

impl KtlsKeys {
    /// State from the record layer's values: `iv` is the 12-byte traffic IV
    /// (TLS 1.3, TLS 1.2 ChaCha20-Poly1305) or starts with the 4-byte salt
    /// (TLS 1.2 AES-GCM, whose explicit nonce is the sequence number).
    pub(crate) fn new(
        tls12: bool,
        aead: AeadAlgorithm,
        key: &[u8],
        iv: &[u8; 12],
        seq: u64,
    ) -> Result<Self, Error> {
        let mut k = SecretArray::<32>::zeroed();
        k.expose_secret_mut()
            .get_mut(..aead.key_len())
            .filter(|_| key.len() == aead.key_len())
            .ok_or(Error::internal("kTLS key size"))?
            .copy_from_slice(key);
        let mut nonce = SecretArray::new(*iv);
        if tls12 && aead != AeadAlgorithm::ChaCha20Poly1305 {
            // TLS 1.2 AES-GCM: salt ‖ explicit nonce = sequence number
            // (decisions.md §1.18), which the kernel increments per record.
            nonce
                .expose_secret_mut()
                .get_mut(4..)
                .ok_or(Error::internal("kTLS nonce"))?
                .copy_from_slice(&seq.to_be_bytes());
        }
        Ok(Self {
            tls12,
            aead,
            key: k,
            iv: nonce,
            seq,
        })
    }

    /// TLS 1.2 records (otherwise TLS 1.3)?
    #[must_use]
    pub const fn is_tls12(&self) -> bool {
        self.tls12
    }

    /// AEAD.
    #[must_use]
    pub const fn aead(&self) -> AeadAlgorithm {
        self.aead
    }

    /// Sequence number of the next record.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.seq
    }

    /// Key (secret).
    #[must_use]
    pub fn expose_key(&self) -> &[u8] {
        self.key
            .expose_secret()
            .get(..self.aead.key_len())
            .unwrap_or_default()
    }

    /// Nonce base in the kernel's layout (secret, see the field).
    #[must_use]
    pub fn expose_iv(&self) -> &[u8; 12] {
        self.iv.expose_secret()
    }

    /// The kernel structure (`tls12_crypto_info_*`) for `setsockopt`.
    ///
    /// # Errors
    ///
    /// `internal_error` on an inconsistent key size (never with an exported
    /// state).
    #[cfg(unix)]
    pub fn crypto_info(&self) -> Result<crypto_core::ktls::CryptoInfo, Error> {
        use crypto_core::ktls::{Cipher, CryptoInfo, Version};
        let cipher = match self.aead {
            AeadAlgorithm::Aes128Gcm => Cipher::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm => Cipher::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305 => Cipher::ChaCha20Poly1305,
        };
        let version = if self.tls12 {
            Version::Tls12
        } else {
            Version::Tls13
        };
        CryptoInfo::new(
            version,
            cipher,
            self.expose_key(),
            self.iv.expose_secret(),
            self.seq,
        )
        .map_err(|_| Error::internal("kTLS key size"))
    }
}

/// Directions handed to the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KtlsStatus {
    /// Sending in the kernel.
    pub tx: bool,
    /// Receiving in the kernel.
    pub rx: bool,
}

/// Next action on a socket whose sending direction is in the kernel.
#[derive(Debug)]
pub enum KtlsTx {
    /// Send `data` as records of type `content_type` (handshake, alert).
    Record {
        /// Content type.
        content_type: ContentType,
        /// Record content (at most 2^14 bytes).
        data: Vec<u8>,
    },
    /// Hand the new sending key to the kernel (TLS 1.3 key update, after the
    /// `KeyUpdate` record that precedes it in the queue).
    Rekey(KtlsKeys),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_schedule::TrafficKeys;
    use crate::record::RecordCipher;
    use crypto_core::aead::{AesGcm, ChaCha20Poly1305};
    use crypto_core::cipher::Aes;

    /// Seals `payload` (type `typ`) with the exported state alone, as the
    /// kernel would: TLS 1.3 inner type, TLS 1.2 explicit nonce.
    fn seal_like_kernel(k: &KtlsKeys, typ: ContentType, payload: &[u8]) -> Vec<u8> {
        let mut nonce = *k.expose_iv();
        if !(k.is_tls12() && k.aead() != AeadAlgorithm::ChaCha20Poly1305) {
            for (n, s) in nonce[4..].iter_mut().zip(k.sequence().to_be_bytes()) {
                *n ^= s;
            }
        }
        let explicit = k.is_tls12() && k.aead() != AeadAlgorithm::ChaCha20Poly1305;
        let mut body = payload.to_vec();
        let (outer, aad) = if k.is_tls12() {
            let mut aad = k.sequence().to_be_bytes().to_vec();
            aad.extend_from_slice(&[typ.to_u8(), 3, 3]);
            aad.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            (typ.to_u8(), aad)
        } else {
            body.push(typ.to_u8());
            let len = (body.len() + 16) as u16;
            let mut h = vec![23, 3, 3];
            h.extend_from_slice(&len.to_be_bytes());
            (23, h)
        };
        let tag = match k.aead() {
            AeadAlgorithm::ChaCha20Poly1305 => {
                ChaCha20Poly1305::new(k.expose_key().try_into().unwrap())
                    .seal_in_place(&nonce, &aad, &mut body)
                    .unwrap()
            }
            _ => AesGcm::new(Aes::new(k.expose_key()).unwrap())
                .seal_in_place(&nonce, &aad, &mut body)
                .unwrap(),
        };
        let mut rec_body = Vec::new();
        if explicit {
            rec_body.extend_from_slice(&nonce[4..]);
        }
        rec_body.extend_from_slice(&body);
        rec_body.extend_from_slice(&tag);
        let mut rec = vec![outer, 3, 3];
        rec.extend_from_slice(&(rec_body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&rec_body);
        rec
    }

    /// The exported state is what the user-space record layer would use
    /// next: a record sealed with it alone is identical to the record layer's
    /// own, for the three AEADs, TLS 1.2 and 1.3, after a few records.
    #[test]
    fn export_matches_the_record_layer() {
        for alg in [
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305,
        ] {
            for tls12 in [false, true] {
                let key: Vec<u8> = (0..alg.key_len() as u8).collect();
                let mut w = if tls12 {
                    let iv_len = if alg == AeadAlgorithm::ChaCha20Poly1305 {
                        12
                    } else {
                        4
                    };
                    RecordCipher::tls12(alg, &key, &[0x5a; 12][..iv_len]).unwrap()
                } else {
                    RecordCipher::tls13(&TrafficKeys::from_parts(alg, &key, [0x3c; 12]).unwrap())
                        .unwrap()
                };
                let mut sink = Vec::new();
                for _ in 0..3 {
                    w.seal(ContentType::ApplicationData, b"before", 0, &mut sink)
                        .unwrap();
                }
                let k = w.ktls_keys().unwrap();
                assert_eq!((k.sequence(), k.is_tls12(), k.aead()), (3, tls12, alg));
                assert_eq!(k.expose_key(), &key[..]);
                for typ in [ContentType::ApplicationData, ContentType::Handshake] {
                    let mut ours = Vec::new();
                    w.seal(typ, b"after export", 0, &mut ours).unwrap();
                    let k =
                        KtlsKeys::new(tls12, alg, &key, k.expose_iv(), w.sequence() - 1).unwrap();
                    assert_eq!(seal_like_kernel(&k, typ, b"after export"), ours, "{alg:?}");
                }
                #[cfg(unix)]
                {
                    let info = k.crypto_info().unwrap();
                    let b = info.expose_secret();
                    assert_eq!(&b[b.len() - 8..], &3u64.to_be_bytes());
                }
                assert!(format!("{k:?}").contains("redacted"));
            }
        }
    }
}
