//! AEAD protection of TLS 1.3 records (RFC 8446 §5.2–5.5) and of the
//! hardened TLS 1.2 profile (RFC 5246 §6.2.3.3, RFC 5288, RFC 7905).
//!
//! TLS 1.2: the content type stays in the header; associated data
//! `seq ‖ type ‖ version ‖ plaintext length`. AES-GCM: nonce
//! `salt(4) ‖ explicit(8)`, the explicit part sent is the sequence
//! number (never random, decisions.md §1.18) and the one received is
//! used as is (the sequence number stays authenticated by the
//! associated data); ChaCha20-Poly1305: nonce = IV ⊕ seq, as in
//! TLS 1.3.
//!
//! - Nonce: traffic IV ⊕ sequence number (64 bits, big-endian,
//!   right-aligned); never reused, the sequence number never goes
//!   backwards nor wraps, and the key is refused for sending beyond its
//!   confidentiality limit (a key update must happen before, RFC 9846
//!   §5.5). TLS 1.3 receivers do not enforce that limit (RFC 9846 §5.5:
//!   SHOULD NOT, future analyses may change it); TLS 1.2, which has no key
//!   update, refuses it in both directions (fail-closed).
//! - Associated data: the header of the protected record.
//! - Content: `TLSInnerPlaintext` = data ‖ real type ‖ zero
//!   padding; the outer type is always `application_data`.
//! - Decryption **in place** in the caller's buffer, tag verified
//!   in constant time (in `crypto-core`) before any plaintext is output;
//!   any failure is fatal (`bad_record_mac`).
//!
//! Validation: RFC 8448 records (`tests/rfc8448.rs`);
//! tests of this module (tampering, padding, limits).

use super::{
    ContentType, HEADER_LEN, LEGACY_RECORD_VERSION, MAX_CIPHERTEXT_LEN_TLS12,
    MAX_CIPHERTEXT_LEN_TLS13, MAX_PLAINTEXT_LEN,
};
use crate::Error;
use crate::alert::AlertDescription;
use crate::key_schedule::TrafficKeys;
use crate::suites::AeadAlgorithm;
use crypto_core::aead::{AesGcm, ChaCha20Poly1305};
use crypto_core::cipher::Aes;
use crypto_core::secret::SecretArray;

/// AEAD tag size.
const TAG_LEN: usize = AeadAlgorithm::TAG_LEN;

/// AEAD context for one direction of communication.
enum AeadKey {
    /// AES-GCM (128 or 256 bits).
    Gcm(Box<AesGcm>),
    /// ChaCha20-Poly1305.
    ChaCha(ChaCha20Poly1305),
}

/// Record protection for one direction of communication.
pub struct RecordCipher {
    /// AEAD context (key wiped on release by `crypto-core`).
    key: AeadKey,
    /// AEAD algorithm.
    alg: AeadAlgorithm,
    /// Traffic IV.
    iv: SecretArray<12>,
    /// Raw key (first `alg.key_len()` bytes), kept for the kernel TLS export
    /// (`crate::ktls`); boxed to keep the record path compact.
    raw_key: Box<SecretArray<32>>,
    /// Sequence number of the next record.
    seq: u64,
    /// TLS 1.2 format (otherwise TLS 1.3).
    tls12: bool,
}

/// Size of the explicit part of the AES-GCM nonce in TLS 1.2.
const EXPLICIT_NONCE_LEN: usize = 8;

/// `tls12_cid` content type (RFC 9146 §4).
pub(crate) const TLS12_CID: u8 = 25;

impl core::fmt::Debug for RecordCipher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "RecordCipher({:?}, seq {}, redacted)",
            self.alg, self.seq
        )
    }
}

impl RecordCipher {
    /// TLS 1.3 protection with the keys `keys` (sequence number at 0).
    ///
    /// # Errors
    ///
    /// `crypto-core` error (key size).
    pub fn tls13(keys: &TrafficKeys) -> Result<Self, Error> {
        let alg = keys.aead();
        let mut raw_key = Box::new(SecretArray::<32>::zeroed());
        raw_key
            .expose_secret_mut()
            .get_mut(..keys.expose_key().len())
            .ok_or(Error::internal("key size"))?
            .copy_from_slice(keys.expose_key());
        let key = match alg {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => {
                AeadKey::Gcm(Box::new(AesGcm::new(Aes::new(keys.expose_key())?)))
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let k = <&[u8; 32]>::try_from(keys.expose_key())
                    .map_err(|_| Error::internal("ChaCha20 key size"))?;
                AeadKey::ChaCha(ChaCha20Poly1305::new(k))
            }
        };
        Ok(Self {
            key,
            alg,
            iv: SecretArray::new(*keys.expose_iv()),
            raw_key,
            seq: 0,
            tls12: false,
        })
    }

    /// TLS 1.2 protection with the key `key` and the IV `iv` from the key block
    /// (4 salt bytes for AES-GCM, 12 for ChaCha20-Poly1305).
    ///
    /// # Errors
    ///
    /// `internal_error` for inconsistent sizes.
    pub fn tls12(alg: AeadAlgorithm, key: &[u8], iv: &[u8]) -> Result<Self, Error> {
        let mut full = [0u8; 12];
        let expected = match alg {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => 4,
            AeadAlgorithm::ChaCha20Poly1305 => 12,
        };
        if iv.len() != expected || key.len() != alg.key_len() {
            return Err(Error::internal("inconsistent TLS 1.2 key block"));
        }
        full.get_mut(..expected)
            .ok_or(Error::internal("IV"))?
            .copy_from_slice(iv);
        let keys = TrafficKeys::from_parts(alg, key, full)?;
        let mut c = Self::tls13(&keys)?;
        c.tls12 = true;
        Ok(c)
    }

    /// Record layer rebuilt from an exported kernel TLS state (tests: a
    /// user-space stand-in for the kernel).
    #[cfg(test)]
    pub(crate) fn from_ktls(k: &crate::ktls::KtlsKeys) -> Result<Self, Error> {
        let iv = k.expose_iv();
        let mut c = if k.is_tls12() {
            let n = if k.aead() == AeadAlgorithm::ChaCha20Poly1305 {
                12
            } else {
                4
            };
            Self::tls12(k.aead(), k.expose_key(), iv.get(..n).unwrap_or_default())?
        } else {
            Self::tls13(&TrafficKeys::from_parts(k.aead(), k.expose_key(), *iv)?)?
        };
        c.seq = k.sequence();
        Ok(c)
    }

    /// Explicit nonce part present (AES-GCM in TLS 1.2)?
    const fn explicit_nonce(&self) -> bool {
        self.tls12 && !matches!(self.alg, AeadAlgorithm::ChaCha20Poly1305)
    }

    /// TLS 1.2 associated data.
    fn aad12(seq: u64, typ: ContentType, len: usize) -> Result<[u8; 13], Error> {
        let len = u16::try_from(len).map_err(|_| Error::internal("longueur"))?;
        let mut aad = [0u8; 13];
        let parts = seq
            .to_be_bytes()
            .into_iter()
            .chain([typ.to_u8()])
            .chain(LEGACY_RECORD_VERSION.to_be_bytes())
            .chain(len.to_be_bytes());
        for (d, s) in aad.iter_mut().zip(parts) {
            *d = s;
        }
        Ok(aad)
    }

    /// Sequence number of the next record.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.seq
    }

    /// AEAD algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> AeadAlgorithm {
        self.alg
    }

    /// State of this direction for the kernel (`crate::ktls`): what the
    /// next record would be protected with.
    ///
    /// # Errors
    ///
    /// `internal_error` on an inconsistent key size.
    pub(crate) fn ktls_keys(&self) -> Result<crate::ktls::KtlsKeys, Error> {
        let key = self
            .raw_key
            .expose_secret()
            .get(..self.alg.key_len())
            .ok_or(Error::internal("key size"))?;
        crate::ktls::KtlsKeys::new(self.tls12, self.alg, key, self.iv.expose_secret(), self.seq)
    }

    /// The key is approaching its limit (7/8 of the confidentiality limit):
    /// a key update is recommended.
    #[must_use]
    pub const fn needs_key_update(&self) -> bool {
        let limit = self.alg.confidentiality_limit();
        self.seq >= limit - (limit >> 3)
    }

    /// Refuses a key that reached its confidentiality limit (sending; TLS
    /// 1.2 receiving).
    const fn check_limit(&self) -> Result<(), Error> {
        if self.seq >= self.alg.confidentiality_limit() {
            return Err(Error::internal("traffic key exhausted"));
        }
        Ok(())
    }

    /// Nonce of the next record; refuses a sequence number that would wrap.
    fn next_nonce(&self) -> Result<SecretArray<12>, Error> {
        if self.seq == u64::MAX {
            return Err(Error::internal("sequence number exhausted"));
        }
        let mut nonce = self.iv.duplicate();
        for (n, s) in nonce
            .expose_secret_mut()
            .iter_mut()
            .skip(4)
            .zip(self.seq.to_be_bytes())
        {
            *n ^= s;
        }
        Ok(nonce)
    }

    /// Protects `payload` (at most 2^14 bytes) of type `content_type`, and
    /// appends the complete record to the end of `out`. `padding` zero bytes
    /// of padding are added (length hiding).
    ///
    /// # Errors
    ///
    /// `internal_error` for content too long, an exhausted key or an
    /// encryption failure (`out` is then restored to its initial state).
    pub fn seal(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
        padding: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.check_limit()?;
        if self.tls12 {
            return self.seal12(content_type, payload, out);
        }
        let inner_len = payload.len() + 1 + padding;
        if inner_len > MAX_PLAINTEXT_LEN + 1 {
            return Err(Error::internal("content too long for a record"));
        }
        let nonce = self.next_nonce()?;
        let len = u16::try_from(inner_len + TAG_LEN).map_err(|_| Error::internal("longueur"))?;
        let start = out.len();
        let mut header = [ContentType::ApplicationData.to_u8(), 0, 0, 0, 0];
        header
            .get_mut(1..3)
            .ok_or(Error::internal("header"))?
            .copy_from_slice(&LEGACY_RECORD_VERSION.to_be_bytes());
        header
            .get_mut(3..5)
            .ok_or(Error::internal("header"))?
            .copy_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(payload);
        out.push(content_type.to_u8());
        out.resize(out.len() + padding, 0);
        let result = match out.get_mut(start + HEADER_LEN..) {
            Some(body) => self.seal_in_place(&nonce, &header, body),
            None => Err(Error::internal("tampon")),
        };
        match result {
            Ok(tag) => {
                out.extend_from_slice(&tag);
                self.seq += 1;
                Ok(())
            }
            Err(e) => {
                out.truncate(start);
                Err(e)
            }
        }
    }

    /// TLS 1.2 protection (no inner type and no padding).
    fn seal12(
        &mut self,
        content_type: ContentType,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if payload.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::internal("content too long for a record"));
        }
        let nonce = self.next_nonce()?;
        let explicit = if self.explicit_nonce() {
            EXPLICIT_NONCE_LEN
        } else {
            0
        };
        let len = u16::try_from(explicit + payload.len() + TAG_LEN)
            .map_err(|_| Error::internal("longueur"))?;
        let aad = Self::aad12(self.seq, content_type, payload.len())?;
        let start = out.len();
        out.push(content_type.to_u8());
        out.extend_from_slice(&LEGACY_RECORD_VERSION.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        if explicit > 0 {
            out.extend_from_slice(&self.seq.to_be_bytes());
        }
        out.extend_from_slice(payload);
        let result = match out.get_mut(start + HEADER_LEN + explicit..) {
            Some(body) => self.seal_in_place(&nonce, &aad, body),
            None => Err(Error::internal("tampon")),
        };
        match result {
            Ok(tag) => {
                out.extend_from_slice(&tag);
                self.seq += 1;
                Ok(())
            }
            Err(e) => {
                out.truncate(start);
                Err(e)
            }
        }
    }

    /// TLS 1.2 verification: returns the type (that of the header) and the
    /// plaintext.
    fn open12<'b>(&mut self, record: &'b mut [u8]) -> Result<(ContentType, &'b mut [u8]), Error> {
        self.check_limit()?;
        let (header, body) = record
            .split_at_mut_checked(HEADER_LEN)
            .ok_or(Error::decode("truncated record"))?;
        let typ = header
            .first()
            .copied()
            .and_then(ContentType::from_u8)
            .filter(|t| *t != ContentType::ChangeCipherSpec)
            .ok_or(Error::unexpected("invalid protected record type"))?;
        let declared = usize::from(u16::from_be_bytes([
            header.get(3).copied().unwrap_or(0),
            header.get(4).copied().unwrap_or(0),
        ]));
        if declared != body.len() {
            return Err(Error::decode("inconsistent record length"));
        }
        if body.len() > MAX_CIPHERTEXT_LEN_TLS12 {
            return Err(Error::protocol(
                AlertDescription::RecordOverflow,
                "protected record too long",
            ));
        }
        let explicit = if self.explicit_nonce() {
            EXPLICIT_NONCE_LEN
        } else {
            0
        };
        let ct_len = body
            .len()
            .checked_sub(explicit + TAG_LEN)
            .ok_or(Error::protocol(
                AlertDescription::BadRecordMac,
                "protected record too short",
            ))?;
        if ct_len > MAX_PLAINTEXT_LEN {
            return Err(Error::protocol(
                AlertDescription::RecordOverflow,
                "decrypted content too long",
            ));
        }
        let mut nonce = self.next_nonce()?;
        let (prefix, rest) = body
            .split_at_mut_checked(explicit)
            .ok_or(Error::internal("split"))?;
        if explicit > 0 {
            // Nonce = salt ‖ received explicit part.
            nonce
                .expose_secret_mut()
                .get_mut(4..)
                .ok_or(Error::internal("nonce"))?
                .copy_from_slice(prefix);
            let salt = self.iv.expose_secret().get(..4).unwrap_or_default();
            nonce
                .expose_secret_mut()
                .get_mut(..4)
                .ok_or(Error::internal("nonce"))?
                .copy_from_slice(salt);
        }
        let aad = Self::aad12(self.seq, typ, ct_len)?;
        let (ct, tag) = rest
            .split_at_mut_checked(ct_len)
            .ok_or(Error::internal("split"))?;
        let ok = match &self.key {
            AeadKey::Gcm(g) => g.open_in_place(nonce.expose_secret(), &aad, ct, tag),
            AeadKey::ChaCha(c) => match <&[u8; TAG_LEN]>::try_from(&*tag) {
                Ok(t) => c.open_in_place(nonce.expose_secret(), &aad, ct, t),
                Err(_) => Err(crypto_core::Error::InvalidLength),
            },
        };
        if ok.is_err() {
            return Err(Error::protocol(
                AlertDescription::BadRecordMac,
                "unauthenticated record",
            ));
        }
        self.seq += 1;
        Ok((typ, ct))
    }

    /// DTLS 1.2 nonce for the number `seq` (epoch ‖ sequence number):
    /// `salt ‖ seq` with AES-GCM, `IV ⊕ seq` with ChaCha20-Poly1305 (RFC 6347,
    /// RFC 7905); refuses an exhausted key (record count).
    fn dtls12_nonce(&self, seq: u64) -> Result<SecretArray<12>, Error> {
        if self.seq >= self.alg.confidentiality_limit() {
            return Err(Error::internal("traffic key exhausted"));
        }
        let mut nonce = self.iv.duplicate();
        for (n, s) in nonce
            .expose_secret_mut()
            .iter_mut()
            .skip(4)
            .zip(seq.to_be_bytes())
        {
            *n ^= s;
        }
        Ok(nonce)
    }

    /// DTLS 1.2 associated data: `seq ‖ type ‖ 0xfefd ‖ length`.
    fn dtls12_aad(seq: u64, typ: u8, len: usize) -> Result<[u8; 13], Error> {
        let len = u16::try_from(len).map_err(|_| Error::internal("longueur"))?;
        let mut aad = [0u8; 13];
        let parts = seq
            .to_be_bytes()
            .into_iter()
            .chain([typ])
            .chain(0xfefd_u16.to_be_bytes())
            .chain(len.to_be_bytes());
        for (d, s) in aad.iter_mut().zip(parts) {
            *d = s;
        }
        Ok(aad)
    }

    /// DTLS 1.2: protects `payload` of type `typ` under the number `seq`
    /// (epoch ‖ number); returns the record body (explicit
    /// nonce part ‖ ciphertext ‖ tag).
    ///
    /// # Errors
    ///
    /// Content too long, exhausted key, TLS 1.3 protection.
    pub(crate) fn seal_dtls12(
        &mut self,
        seq: u64,
        typ: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let aad = Self::dtls12_aad(seq, typ, payload.len())?;
        self.seal_dtls12_aad(seq, &aad, payload)
    }

    /// DTLS 1.2 associated data of a record carrying the connection ID
    /// `cid` (RFC 9146 §5.3): `seq_num_placeholder` (8 × 0xff) ‖
    /// `tls12_cid` ‖ `cid_length` ‖ `tls12_cid` ‖ version ‖ epoch ‖
    /// sequence number ‖ `cid` ‖ length of the `DTLSInnerPlaintext`.
    pub(crate) fn dtls12_cid_aad(seq: u64, cid: &[u8], len: usize) -> Result<Vec<u8>, Error> {
        let cid_len = u8::try_from(cid.len()).map_err(|_| Error::internal("CID length"))?;
        let len = u16::try_from(len)
            .ok()
            .filter(|&l| usize::from(l) <= MAX_PLAINTEXT_LEN)
            .ok_or(Error::internal("DTLSInnerPlaintext length"))?;
        let mut aad = Vec::with_capacity(23 + cid.len());
        aad.extend_from_slice(&[0xff; 8]);
        aad.extend_from_slice(&[TLS12_CID, cid_len, TLS12_CID]);
        aad.extend_from_slice(&0xfefd_u16.to_be_bytes());
        aad.extend_from_slice(&seq.to_be_bytes());
        aad.extend_from_slice(cid);
        aad.extend_from_slice(&len.to_be_bytes());
        Ok(aad)
    }

    /// DTLS 1.2 with a connection ID (RFC 9146 §4, §5.3): protects the
    /// serialised `DTLSInnerPlaintext` `inner` under the number `seq`
    /// (epoch ‖ number); returns the record body.
    ///
    /// # Errors
    ///
    /// Content too long, exhausted key, TLS 1.3 protection.
    pub(crate) fn seal_dtls12_cid(
        &mut self,
        seq: u64,
        cid: &[u8],
        inner: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let aad = Self::dtls12_cid_aad(seq, cid, inner.len())?;
        self.seal_dtls12_aad(seq, &aad, inner)
    }

    /// DTLS 1.2 with a connection ID: verifies and decrypts `body`;
    /// returns the `DTLSInnerPlaintext` (RFC 9146 §5.3).
    ///
    /// # Errors
    ///
    /// `bad_record_mac` if the record does not authenticate.
    pub(crate) fn open_dtls12_cid(
        &mut self,
        seq: u64,
        cid: &[u8],
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.open_dtls12_aad(seq, body, |n| Self::dtls12_cid_aad(seq, cid, n))
    }

    /// DTLS 1.2 sealing with the associated data `aad`.
    fn seal_dtls12_aad(&mut self, seq: u64, aad: &[u8], payload: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.tls12 || payload.len() > MAX_PLAINTEXT_LEN {
            return Err(Error::internal("protection DTLS 1.2"));
        }
        let nonce = self.dtls12_nonce(seq)?;
        let mut out = Vec::with_capacity(EXPLICIT_NONCE_LEN + payload.len() + TAG_LEN);
        let explicit = if self.explicit_nonce() {
            out.extend_from_slice(&seq.to_be_bytes());
            EXPLICIT_NONCE_LEN
        } else {
            0
        };
        out.extend_from_slice(payload);
        let tag = self.seal_in_place(
            &nonce,
            aad,
            out.get_mut(explicit..).ok_or(Error::internal("tampon"))?,
        )?;
        out.extend_from_slice(&tag);
        self.seq += 1;
        Ok(out)
    }

    /// DTLS 1.2: verifies and decrypts the body `body` of a record
    /// of type `typ` and number `seq`.
    ///
    /// # Errors
    ///
    /// `bad_record_mac` if the record does not authenticate.
    pub(crate) fn open_dtls12(&mut self, seq: u64, typ: u8, body: &[u8]) -> Result<Vec<u8>, Error> {
        self.open_dtls12_aad(seq, body, |n| {
            Self::dtls12_aad(seq, typ, n).map(|a| a.to_vec())
        })
    }

    /// DTLS 1.2 opening; `aad` builds the associated data from the
    /// plaintext length.
    fn open_dtls12_aad(
        &mut self,
        seq: u64,
        body: &[u8],
        aad: impl FnOnce(usize) -> Result<Vec<u8>, Error>,
    ) -> Result<Vec<u8>, Error> {
        let explicit = if self.explicit_nonce() {
            EXPLICIT_NONCE_LEN
        } else {
            0
        };
        let ct_len = body
            .len()
            .checked_sub(explicit + TAG_LEN)
            .filter(|&n| n <= MAX_PLAINTEXT_LEN)
            .ok_or(Error::protocol(
                AlertDescription::BadRecordMac,
                "DTLS record of invalid size",
            ))?;
        let mut nonce = self.dtls12_nonce(seq)?;
        if explicit > 0 {
            nonce
                .expose_secret_mut()
                .get_mut(4..)
                .ok_or(Error::internal("nonce"))?
                .copy_from_slice(body.get(..explicit).unwrap_or_default());
        }
        let aad = aad(ct_len)?;
        let mut ct = body
            .get(explicit..explicit + ct_len)
            .unwrap_or_default()
            .to_vec();
        let tag = body.get(explicit + ct_len..).unwrap_or_default();
        let ok = match &self.key {
            AeadKey::Gcm(g) => g.open_in_place(nonce.expose_secret(), &aad, &mut ct, tag),
            AeadKey::ChaCha(c) => match <&[u8; TAG_LEN]>::try_from(tag) {
                Ok(t) => c.open_in_place(nonce.expose_secret(), &aad, &mut ct, t),
                Err(_) => Err(crypto_core::Error::InvalidLength),
            },
        };
        if ok.is_err() {
            return Err(Error::protocol(
                AlertDescription::BadRecordMac,
                "unauthenticated DTLS record",
            ));
        }
        Ok(ct)
    }

    /// Encrypts `body` in place and returns the tag.
    fn seal_in_place(
        &self,
        nonce: &SecretArray<12>,
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<[u8; TAG_LEN], Error> {
        Ok(match &self.key {
            AeadKey::Gcm(g) => g.seal_in_place(nonce.expose_secret(), aad, body)?,
            AeadKey::ChaCha(c) => c.seal_in_place(nonce.expose_secret(), aad, body)?,
        })
    }

    /// Verifies and decrypts in place the complete record `record`
    /// (header included, as split by [`super::split_record`]).
    /// Returns the real type and the plaintext content (sub-slice of
    /// `record`). In TLS 1.2, the type is that of the header and the content
    /// may be empty.
    ///
    /// # Errors
    ///
    /// `bad_record_mac` if the record does not authenticate,
    /// `record_overflow` for an excessive length, `unexpected_message`
    /// for an outer type other than `application_data` or content
    /// without a real type, `internal_error` for an exhausted sequence
    /// number (TLS 1.3) or key (TLS 1.2).
    pub fn open<'b>(&mut self, record: &'b mut [u8]) -> Result<(ContentType, &'b mut [u8]), Error> {
        if self.tls12 {
            return self.open12(record);
        }
        let (header, body) = record
            .split_at_mut_checked(HEADER_LEN)
            .ok_or(Error::decode("truncated record"))?;
        if header.first() != Some(&ContentType::ApplicationData.to_u8()) {
            return Err(Error::unexpected("unprotected record"));
        }
        let declared = usize::from(u16::from_be_bytes([
            header.get(3).copied().unwrap_or(0),
            header.get(4).copied().unwrap_or(0),
        ]));
        if declared != body.len() {
            return Err(Error::decode("inconsistent record length"));
        }
        if body.len() > MAX_CIPHERTEXT_LEN_TLS13 {
            return Err(Error::protocol(
                AlertDescription::RecordOverflow,
                "protected record too long",
            ));
        }
        let ct_len = body
            .len()
            .checked_sub(TAG_LEN)
            .filter(|&n| n > 0)
            .ok_or(Error::protocol(
                AlertDescription::BadRecordMac,
                "protected record too short",
            ))?;
        let nonce = self.next_nonce()?;
        let (ct, tag) = body
            .split_at_mut_checked(ct_len)
            .ok_or(Error::internal("split"))?;
        let ok = match &self.key {
            AeadKey::Gcm(g) => g.open_in_place(nonce.expose_secret(), header, ct, tag),
            AeadKey::ChaCha(c) => match <&[u8; TAG_LEN]>::try_from(&*tag) {
                Ok(t) => c.open_in_place(nonce.expose_secret(), header, ct, t),
                Err(_) => Err(crypto_core::Error::InvalidLength),
            },
        };
        if ok.is_err() {
            return Err(Error::protocol(
                AlertDescription::BadRecordMac,
                "unauthenticated record",
            ));
        }
        self.seq += 1;
        // The real type is the last non-zero byte (RFC 8446 §5.4).
        let type_at = ct
            .iter()
            .rposition(|&b| b != 0)
            .ok_or(Error::unexpected("record without a content type"))?;
        if type_at > MAX_PLAINTEXT_LEN {
            return Err(Error::protocol(
                AlertDescription::RecordOverflow,
                "decrypted content too long",
            ));
        }
        let content_type = ct
            .get(type_at)
            .copied()
            .and_then(ContentType::from_u8)
            .filter(|t| *t != ContentType::ChangeCipherSpec)
            .ok_or(Error::unexpected("invalid protected content type"))?;
        let plain = ct.get_mut(..type_at).ok_or(Error::internal("split"))?;
        Ok((content_type, plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::split_record;

    fn pair(alg: AeadAlgorithm) -> (RecordCipher, RecordCipher) {
        let key = vec![0x42; alg.key_len()];
        let k = TrafficKeys::from_parts(alg, &key, [7; 12]).unwrap();
        (
            RecordCipher::tls13(&k).unwrap(),
            RecordCipher::tls13(&k).unwrap(),
        )
    }

    #[test]
    fn round_trip_all_aeads_with_padding() {
        for alg in [
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305,
        ] {
            let (mut w, mut r) = pair(alg);
            let mut wire = Vec::new();
            w.seal(ContentType::Handshake, b"bonjour", 0, &mut wire)
                .unwrap();
            w.seal(ContentType::ApplicationData, b"", 10, &mut wire)
                .unwrap();
            let (_, n) = split_record(&wire, MAX_CIPHERTEXT_LEN_TLS13)
                .unwrap()
                .unwrap();
            let (first, second) = wire.split_at_mut(n);
            let (t, p) = r.open(first).unwrap();
            assert_eq!((t, &*p), (ContentType::Handshake, &b"bonjour"[..]));
            let (t, p) = r.open(second).unwrap();
            assert_eq!((t, p.len()), (ContentType::ApplicationData, 0));
            assert_eq!(r.sequence(), 2);
        }
    }

    #[test]
    fn tampering_and_replay_are_fatal() {
        let (mut w, mut r) = pair(AeadAlgorithm::Aes128Gcm);
        let mut wire = Vec::new();
        w.seal(ContentType::ApplicationData, b"abc", 0, &mut wire)
            .unwrap();
        let mut bad = wire.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            r.open(&mut bad).unwrap_err().alert(),
            Some(AlertDescription::BadRecordMac)
        );
        // Wrong sequence number (replay): different nonce.
        let (_, mut r2) = pair(AeadAlgorithm::Aes128Gcm);
        r2.seq = 1;
        assert!(r2.open(&mut wire.clone()).is_err());
        // Tampered header: different associated data.
        let mut hdr = wire.clone();
        hdr[2] = 1;
        assert!(r.open(&mut hdr).is_err());
        assert!(r.open(&mut wire).is_ok());
    }

    #[test]
    fn inner_plaintext_rules() {
        let (mut w, mut r) = pair(AeadAlgorithm::ChaCha20Poly1305);
        // Entirely zero content (no type): refused.
        let mut wire = Vec::new();
        let nonce = w.next_nonce().unwrap();
        let mut body = vec![0u8; 4];
        let mut header = [23, 3, 3, 0, 20];
        let tag = w.seal_in_place(&nonce, &header, &mut body).unwrap();
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&body);
        wire.extend_from_slice(&tag);
        assert_eq!(
            r.open(&mut wire).unwrap_err().alert(),
            Some(AlertDescription::UnexpectedMessage)
        );
        // Outer type other than application_data.
        header[0] = 22;
        let mut rec = header.to_vec();
        rec.extend_from_slice(&[0; 20]);
        assert!(r.open(&mut rec).is_err());
        // Too long on sending.
        let mut out = Vec::new();
        assert!(
            w.seal(
                ContentType::ApplicationData,
                &vec![0; MAX_PLAINTEXT_LEN],
                1,
                &mut out
            )
            .is_err()
        );
        assert!(out.is_empty());
    }

    /// RFC 9146 §5.3: associated data of a `tls12_cid` record, byte by
    /// byte, and an AES-GCM record recomputed independently with it.
    #[test]
    fn dtls12_cid_additional_data() {
        let seq = (1u64 << 48) | 5;
        let cid = [0xaa, 0xbb];
        let aad = RecordCipher::dtls12_cid_aad(seq, &cid, 10).unwrap();
        let mut want = vec![0xff; 8];
        want.extend_from_slice(&[
            25, 2, 25, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 5, 0xaa, 0xbb, 0, 10,
        ]);
        assert_eq!(aad, want);

        let key = [0x11; 16];
        let salt = [0x22; 4];
        let mut w = RecordCipher::tls12(AeadAlgorithm::Aes128Gcm, &key, &salt).unwrap();
        let mut r = RecordCipher::tls12(AeadAlgorithm::Aes128Gcm, &key, &salt).unwrap();
        // DTLSInnerPlaintext: content ‖ real type (application data).
        let inner = b"datagram\x17";
        let body = w.seal_dtls12_cid(seq, &cid, inner).unwrap();
        // Independent computation: nonce salt ‖ epoch ‖ number, explicit part
        // on the wire, the RFC 9146 associated data.
        let gcm = crypto_core::aead::AesGcm::new(crypto_core::cipher::Aes::new(&key).unwrap());
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&salt);
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        let aad = RecordCipher::dtls12_cid_aad(seq, &cid, inner.len()).unwrap();
        let mut ct = inner.to_vec();
        let tag = gcm.seal_in_place(&nonce, &aad, &mut ct).unwrap();
        let mut expect = seq.to_be_bytes().to_vec();
        expect.extend_from_slice(&ct);
        expect.extend_from_slice(&tag);
        assert_eq!(body, expect);
        // Another CID, or the ordinary associated data: refused.
        assert!(r.open_dtls12_cid(seq, &[0xaa, 0xbc], &body).is_err());
        assert!(r.open_dtls12(seq, 23, &body).is_err());
        assert_eq!(r.open_dtls12_cid(seq, &cid, &body).unwrap(), inner);
    }

    #[test]
    fn tls12_round_trip_and_layout() {
        for (alg, iv_len, overhead) in [
            (AeadAlgorithm::Aes128Gcm, 4, 8 + 16),
            (AeadAlgorithm::Aes256Gcm, 4, 8 + 16),
            (AeadAlgorithm::ChaCha20Poly1305, 12, 16),
        ] {
            let key = vec![0x11; alg.key_len()];
            let iv = vec![0x22; iv_len];
            let mut w = RecordCipher::tls12(alg, &key, &iv).unwrap();
            let mut r = RecordCipher::tls12(alg, &key, &iv).unwrap();
            let mut wire = Vec::new();
            w.seal(ContentType::Handshake, b"fin", 0, &mut wire)
                .unwrap();
            assert_eq!(wire.len(), HEADER_LEN + 3 + overhead);
            assert_eq!(wire[0], 22);
            if overhead == 24 {
                // Explicit part = sequence number.
                assert_eq!(&wire[5..13], &[0; 8]);
            }
            w.seal(ContentType::ApplicationData, b"", 0, &mut wire)
                .unwrap();
            if overhead == 24 {
                assert_eq!(
                    &wire[HEADER_LEN + 3 + overhead + 5..][..8],
                    &1u64.to_be_bytes()
                );
            }
            let (_, n) = split_record(&wire, MAX_CIPHERTEXT_LEN_TLS12)
                .unwrap()
                .unwrap();
            let (first, second) = wire.split_at_mut(n);
            let (t, p) = r.open(first).unwrap();
            assert_eq!((t, &*p), (ContentType::Handshake, &b"fin"[..]));
            let mut altered = second.to_vec();
            let (t, p) = r.open(second).unwrap();
            assert_eq!((t, p.len()), (ContentType::ApplicationData, 0));
            // Replay: different sequence number in the associated
            // data.
            assert!(r.open(&mut altered).is_err());
        }
        assert!(RecordCipher::tls12(AeadAlgorithm::Aes128Gcm, &[0; 16], &[0; 12]).is_err());
    }

    /// RFC 9846 §5.5: the sender never exceeds the limit, the TLS 1.3
    /// receiver does not enforce it.
    #[test]
    fn receiver_does_not_enforce_the_confidentiality_limit() {
        let (mut w, mut r) = pair(AeadAlgorithm::Aes128Gcm);
        let limit = AeadAlgorithm::Aes128Gcm.confidentiality_limit();
        // Record forged at the limit (a sender ignoring it).
        w.seq = limit;
        let mut out = Vec::new();
        assert!(
            w.seal(ContentType::ApplicationData, b"x", 0, &mut out)
                .is_err()
        );
        let nonce = w.next_nonce().unwrap();
        let mut body = b"late\x17".to_vec();
        let header = [23, 3, 3, 0, 21];
        let tag = w.seal_in_place(&nonce, &header, &mut body).unwrap();
        let mut wire = header.to_vec();
        wire.extend_from_slice(&body);
        wire.extend_from_slice(&tag);
        r.seq = limit;
        let (t, p) = r.open(&mut wire).unwrap();
        assert_eq!((t, &*p), (ContentType::ApplicationData, &b"late"[..]));
        assert_eq!(r.sequence(), limit + 1);
        // The sequence number itself never wraps.
        r.seq = u64::MAX;
        assert!(
            r.open(&mut [
                23, 3, 3, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_err()
        );
    }

    #[test]
    fn exhausted_key_is_refused() {
        let (mut w, _) = pair(AeadAlgorithm::Aes128Gcm);
        w.seq = AeadAlgorithm::Aes128Gcm.confidentiality_limit() - 1;
        assert!(w.needs_key_update());
        let mut out = Vec::new();
        w.seal(ContentType::ApplicationData, b"x", 0, &mut out)
            .unwrap();
        assert!(
            w.seal(ContentType::ApplicationData, b"x", 0, &mut out)
                .is_err()
        );
    }
}
