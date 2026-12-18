//! AES-SIV (RFC 5297): deterministic authenticated encryption, resistant to
//! nonce reuse. Double key (CMAC ‖ CTR) of 32, 48 or 64 bytes.
//!
//! Associated data is a **list** of components (the nonce, if any, is simply
//! the last one), as in the RFC and OpenSSL.
//!
//! Implementation choices (§1.7): RFC 5297 (S2V over CMAC); buffer wiped if
//! verification fails. Accelerated paths: CMAC's CBC-MAC with keys in
//! registers (`BlockCipher::cbc_mac`, AES-NI) and encryption via the GCM
//! CTR32 keystream (AES-NI / VAES), exact because counter bits 31 and 63 are
//! zero (see `ctr`).
//!
//! Validation: `tests/aes_aead.rs` (`aead_modes_match_cryptography`,
//! `parameter_validation`).

use crate::Error;
use crate::cipher::modes::Ctr;
use crate::cipher::{Aes, BlockCipher};
use crate::ct;
use crate::mac::Cmac;
use crate::mac::cmac_dbl as dbl;
use crate::secret::Wiped;
use crate::sys::zeroize;
use crate::util::SliceExt;

/// AES-SIV context.
pub struct AesSiv {
    /// S2V/CMAC key `K1` (RFC 5297 §2.6).
    mac_key: Aes,
    /// CTR-mode key `K2`.
    ctr_key: Aes,
}

impl AesSiv {
    /// Explicit copy of the keyed context (no implicit `Clone` on
    /// key-dependent states, decisions.md §1.1).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            mac_key: self.mac_key.duplicate(),
            ctr_key: self.ctr_key.duplicate(),
        }
    }

    /// Creates a context from a 32-, 48- or 64-byte key
    /// (AES-SIV-CMAC-256/384/512).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] for any other size.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if !matches!(key.len(), 32 | 48 | 64) {
            return Err(Error::InvalidLength);
        }
        let (k1, k2) = key.split_at_clamped(key.len() / 2);
        Ok(Self {
            mac_key: Aes::new(k1)?,
            ctr_key: Aes::new(k2)?,
        })
    }

    /// CMAC under key `K1` (S2V, RFC 5297 §2.4).
    fn cmac(&self, data: &[u8]) -> [u8; 16] {
        let mut m = Cmac::new(&self.mac_key);
        m.update(data);
        m.finalize()
    }

    /// S2V (RFC 5297 §2.4).
    fn s2v(&self, aad: &[&[u8]], msg: &[u8]) -> [u8; 16] {
        let mut d = self.cmac(&[0u8; 16]);
        for a in aad {
            let c = self.cmac(a);
            d = dbl(&d);
            for (x, y) in d.iter_mut().zip(c) {
                *x ^= y;
            }
        }
        let mut m = Cmac::new(&self.mac_key);
        if msg.len() >= 16 {
            // T = Sn xorend D.
            let (head, last) = msg.split_at_clamped(msg.len() - 16);
            m.update(head);
            let mut t = Wiped::new([0u8; 16]);
            for ((ti, l), di) in t.iter_mut().zip(last).zip(d) {
                *ti = l ^ di;
            }
            m.update(&t);
        } else {
            // T = dbl(D) xor pad(Sn).
            let mut t = dbl(&d);
            for (ti, l) in t.iter_mut().zip(msg) {
                *ti ^= l;
            }
            if let Some(b) = t.get_mut(msg.len()) {
                *b ^= 0x80;
            }
            m.update(&t);
        }
        zeroize(&mut d);
        m.finalize()
    }

    /// CTR from `V` with bits 31 and 63 cleared (RFC 5297 §2.6).
    ///
    /// With bit 31 clear, the counter's low word starts below 2³¹: the 32-bit
    /// increment of the accelerated CTR32 keystream (GCM's) is therefore exact
    /// for any message under 2³¹ blocks (32 GiB), which is why the RFC clears
    /// these bits (§2.5); beyond that, 128-bit CTR.
    fn ctr(&self, v: &[u8; 16], buf: &mut [u8]) {
        let mut q = *v;
        q[8] &= 0x7f;
        q[12] &= 0x7f;
        let mut c = q;
        if (buf.len() as u64) < (1u64 << 35)
            && self.ctr_key.ctr32_xor(crate::cipher::RAW, &mut c, buf)
        {
            return;
        }
        Ctr::new(&self.ctr_key, &q).apply_keystream(buf);
    }

    /// Encrypts `buf` in place and returns the synthetic vector V (16 bytes, to
    /// be sent with the ciphertext).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if more than 126 AAD components are given.
    pub fn seal_in_place(&self, aad: &[&[u8]], buf: &mut [u8]) -> Result<[u8; 16], Error> {
        crate::selftest::gate(crate::selftest::Family::AeadSiv)?;
        if aad.len() > 126 {
            return Err(Error::InvalidLength);
        }
        let v = self.s2v(aad, buf);
        self.ctr(&v, buf);
        Ok(v)
    }

    /// Decrypts `buf` in place and verifies V; on failure the buffer is zeroed.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if V does not match.
    pub fn open_in_place(&self, aad: &[&[u8]], buf: &mut [u8], v: &[u8; 16]) -> Result<(), Error> {
        crate::selftest::gate(crate::selftest::Family::AeadSiv)?;
        if aad.len() > 126 {
            return Err(Error::InvalidLength);
        }
        self.ctr(v, buf);
        let t = self.s2v(aad, buf);
        let ok = ct::eq(&t, v);
        if ok {
            Ok(())
        } else {
            zeroize(buf);
            Err(Error::VerificationFailed)
        }
    }
}

impl core::fmt::Debug for AesSiv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesSiv { .. }")
    }
}
