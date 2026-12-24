//! LMS and HSS signature verification: RFC 8554 (April 2019) §4 (LM-OTS,
//! Algorithm 4b), §5 (LMS, Algorithm 6a) and §6 (HSS, Algorithm 7), with the
//! parameter sets of RFC 8554 §4–§5 and RFC 9858 (October 2025) §3–§4, which
//! are those of NIST SP 800-208 §4.
//!
//! Formats (RFC 8554 §3.3 XDR, Appendix C):
//! - LMS public key: `u32 lms_type ‖ u32 lmots_type ‖ I[16] ‖ T[1][m]`;
//! - LMS signature: `u32 q ‖ (u32 lmots_type ‖ C[n] ‖ y[p][n]) ‖ u32
//!   lms_type ‖ path[h][m]`;
//! - HSS public key: `u32 L ‖ LMS public key`;
//! - HSS signature: `u32 Nspk ‖ (LMS signature ‖ LMS public key) × Nspk ‖
//!   LMS signature`.

use super::{Cursor, Hasher, HbsHash, MAX_N, Node, check_root};
use crate::Error;

/// Largest number of HSS levels (RFC 8554 §6: `L` from 1 to 8).
pub const HSS_MAX_LEVELS: u32 = 8;

/// Size of the longest LMS signature: LM-OTS `w = 1` with `n = 32`
/// (`p = 265`) and `h = 25`.
const LMS_MAX_SIGNATURE_LEN: usize = 4 + (4 + 32 * (265 + 1)) + 4 + 32 * 25;

/// Size of the longest LMS public key (`m = 32`).
const LMS_MAX_PUBLIC_KEY_LEN: usize = 24 + 32;

/// Size of the longest HSS signature (8 levels of the largest LMS
/// signature): longer inputs are refused before any parsing.
pub const HSS_MAX_SIGNATURE_LEN: usize = 4
    + HSS_MAX_LEVELS as usize * LMS_MAX_SIGNATURE_LEN
    + (HSS_MAX_LEVELS as usize - 1) * LMS_MAX_PUBLIC_KEY_LEN;

/// Domain separator of the message hash (RFC 8554 §4.3 `D_MESG`).
const D_MESG: [u8; 2] = [0x81, 0x81];
/// Domain separator of the LM-OTS public key (`D_PBLC`).
const D_PBLC: [u8; 2] = [0x80, 0x80];
/// Domain separator of a leaf (`D_LEAF`).
const D_LEAF: [u8; 2] = [0x82, 0x82];
/// Domain separator of an interior node (`D_INTR`).
const D_INTR: [u8; 2] = [0x83, 0x83];

/// Names of the LMS types `0x05`–`0x18` (IANA "Leighton-Micali Signatures
/// (LMS)" registry).
const LMS_NAMES: [&str; 20] = [
    "LMS_SHA256_M32_H5",
    "LMS_SHA256_M32_H10",
    "LMS_SHA256_M32_H15",
    "LMS_SHA256_M32_H20",
    "LMS_SHA256_M32_H25",
    "LMS_SHA256_M24_H5",
    "LMS_SHA256_M24_H10",
    "LMS_SHA256_M24_H15",
    "LMS_SHA256_M24_H20",
    "LMS_SHA256_M24_H25",
    "LMS_SHAKE_M32_H5",
    "LMS_SHAKE_M32_H10",
    "LMS_SHAKE_M32_H15",
    "LMS_SHAKE_M32_H20",
    "LMS_SHAKE_M32_H25",
    "LMS_SHAKE_M24_H5",
    "LMS_SHAKE_M24_H10",
    "LMS_SHAKE_M24_H15",
    "LMS_SHAKE_M24_H20",
    "LMS_SHAKE_M24_H25",
];

/// Names of the LM-OTS types `0x01`–`0x10` (IANA "LM-OTS Signatures"
/// registry).
const LMOTS_NAMES: [&str; 16] = [
    "LMOTS_SHA256_N32_W1",
    "LMOTS_SHA256_N32_W2",
    "LMOTS_SHA256_N32_W4",
    "LMOTS_SHA256_N32_W8",
    "LMOTS_SHA256_N24_W1",
    "LMOTS_SHA256_N24_W2",
    "LMOTS_SHA256_N24_W4",
    "LMOTS_SHA256_N24_W8",
    "LMOTS_SHAKE_N32_W1",
    "LMOTS_SHAKE_N32_W2",
    "LMOTS_SHAKE_N32_W4",
    "LMOTS_SHAKE_N32_W8",
    "LMOTS_SHAKE_N24_W1",
    "LMOTS_SHAKE_N24_W2",
    "LMOTS_SHAKE_N24_W4",
    "LMOTS_SHAKE_N24_W8",
];

/// LMS parameter set (RFC 8554 Table 2, RFC 9858 Table 2).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct LmsParams {
    /// Type code.
    code: u32,
    /// Hash function `H`.
    hash: HbsHash,
    /// Tree height `h`.
    h: u32,
}

impl LmsParams {
    /// Parameter set of type code `code`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a reserved, unassigned or private-use
    /// code.
    pub fn from_code(code: u32) -> Result<Self, Error> {
        let i = code.checked_sub(5).ok_or(Error::Unsupported)?;
        let hash = HbsHash::from_index(i / 5).ok_or(Error::Unsupported)?;
        Ok(Self {
            code,
            hash,
            h: 5 * (i % 5 + 1),
        })
    }

    /// Type code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self.code
    }

    /// Hash function.
    #[must_use]
    pub const fn hash(self) -> HbsHash {
        self.hash
    }

    /// Output size `m` of the hash function, in bytes.
    #[must_use]
    pub const fn m(self) -> usize {
        self.hash.output_len()
    }

    /// Tree height `h`.
    #[must_use]
    pub const fn height(self) -> u32 {
        self.h
    }

    /// IANA name (`LMS_SHA256_M32_H10`…).
    #[must_use]
    pub fn name(self) -> &'static str {
        self.code
            .checked_sub(5)
            .and_then(|i| LMS_NAMES.get(i as usize))
            .copied()
            .unwrap_or("LMS")
    }
}

/// LM-OTS parameter set (RFC 8554 Table 1, RFC 9858 Table 1).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct LmOtsParams {
    /// Type code.
    code: u32,
    /// Hash function `H`.
    hash: HbsHash,
    /// Winternitz parameter `w` (bits per coefficient).
    w: u32,
    /// Number of `n`-byte elements `p` of the signature.
    p: u32,
    /// Left shift `ls` of the checksum.
    ls: u32,
}

impl LmOtsParams {
    /// Parameter set of type code `code`; `p` and `ls` are derived as in
    /// RFC 8554 Appendix B.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a reserved, unassigned or private-use
    /// code.
    pub fn from_code(code: u32) -> Result<Self, Error> {
        let i = code.checked_sub(1).ok_or(Error::Unsupported)?;
        let hash = HbsHash::from_index(i / 4).ok_or(Error::Unsupported)?;
        let w = 1u32 << (i % 4);
        // RFC 8554 Appendix B: u = ⌈8n/w⌉, v = ⌈(⌊lg((2^w − 1)·u)⌋ + 1)/w⌉,
        // ls = 16 − v·w, p = u + v (all small: n ≤ 32, w ≤ 8).
        let n = hash.output_len() as u32;
        let u = (8 * n).div_ceil(w);
        let max = ((1u32 << w) - 1) * u;
        let bits = u32::BITS - max.leading_zeros();
        let v = bits.div_ceil(w);
        Ok(Self {
            code,
            hash,
            w,
            p: u + v,
            ls: 16 - v * w,
        })
    }

    /// Type code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self.code
    }

    /// Hash function.
    #[must_use]
    pub const fn hash(self) -> HbsHash {
        self.hash
    }

    /// Output size `n` of the hash function, in bytes.
    #[must_use]
    pub const fn n(self) -> usize {
        self.hash.output_len()
    }

    /// Winternitz parameter `w`.
    #[must_use]
    pub const fn w(self) -> u32 {
        self.w
    }

    /// Number `p` of `n`-byte elements in a signature.
    #[must_use]
    pub const fn p(self) -> u32 {
        self.p
    }

    /// Checksum left shift `ls`.
    #[must_use]
    pub const fn ls(self) -> u32 {
        self.ls
    }

    /// LM-OTS signature size: `4 + n·(p + 1)`.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        4 + self.n() * (self.p as usize + 1)
    }

    /// IANA name (`LMOTS_SHA256_N32_W8`…).
    #[must_use]
    pub fn name(self) -> &'static str {
        self.code
            .checked_sub(1)
            .and_then(|i| LMOTS_NAMES.get(i as usize))
            .copied()
            .unwrap_or("LMOTS")
    }

    /// `coef(S, i, w)` (RFC 8554 §3.1.3); 0 past the end of `s`.
    fn coef(self, s: &[u8], i: u32) -> u32 {
        let per_byte = 8 / self.w;
        let byte = s.get((i * self.w / 8) as usize).copied().unwrap_or(0);
        let shift = 8 - (self.w * (i % per_byte) + self.w);
        (u32::from(byte) >> shift) & ((1 << self.w) - 1)
    }

    /// Candidate public key `Kc` from an LM-OTS signature (Algorithm 4b,
    /// steps 3 and 4). `sig` is the LM-OTS signature without its type code
    /// (`C ‖ y[0] ‖ … ‖ y[p−1]`, length already checked).
    fn candidate(self, id: &[u8], q: u32, sig: &[u8], msg: &[&[u8]]) -> Node {
        let n = self.n();
        let mut sig = Cursor::new(sig, Error::VerificationFailed);
        let c = sig.take(n).unwrap_or(&[]);
        let qb = q.to_be_bytes();
        // Q = H(I ‖ u32str(q) ‖ u16str(D_MESG) ‖ C ‖ message).
        let mut h = Hasher::new(self.hash);
        for part in [id, &qb, &D_MESG, c] {
            h.update(part);
        }
        for part in msg {
            h.update(part);
        }
        let digest = h.finish();
        // Q ‖ Cksm(Q).
        let mut qa = [0u8; MAX_N + 2];
        crate::util::copy_at(&mut qa, 0, crate::util::prefix(&digest, n));
        let top = (1u32 << self.w) - 1;
        let mut sum = 0u32;
        for i in 0..(8 * n as u32 / self.w) {
            sum += top - self.coef(&qa, i);
        }
        let ck = ((sum << self.ls) as u16).to_be_bytes();
        crate::util::copy_at(&mut qa, n, &ck);
        let qa = crate::util::prefix(&qa, n + 2);
        // Kc = H(I ‖ u32str(q) ‖ u16str(D_PBLC) ‖ z[0] ‖ … ‖ z[p−1]).
        let mut kc = Hasher::new(self.hash);
        kc.update(id);
        kc.update(&qb);
        kc.update(&D_PBLC);
        for i in 0..self.p {
            let mut tmp = [0u8; MAX_N];
            crate::util::copy_at(&mut tmp, 0, sig.take(n).unwrap_or(&[]));
            let ib = (i as u16).to_be_bytes();
            for j in self.coef(qa, i)..top {
                let mut h = Hasher::new(self.hash);
                h.update(id);
                h.update(&qb);
                h.update(&ib);
                h.update(&[j as u8]);
                h.update(crate::util::prefix(&tmp, n));
                tmp = h.finish();
            }
            kc.update(crate::util::prefix(&tmp, n));
        }
        kc.finish()
    }
}

/// Refuses an LMS type and an LM-OTS type with different hash functions
/// (SP 800-208 §4: "the hash function used for the LMS system shall be the
/// same as the hash function used in the LM-OTS keys").
fn same_hash(lms: LmsParams, ots: LmOtsParams, err: Error) -> Result<(), Error> {
    if lms.hash == ots.hash {
        Ok(())
    } else {
        Err(err)
    }
}

/// LMS public key (RFC 8554 §5.3).
#[derive(Clone, PartialEq, Eq)]
pub struct LmsPublicKey {
    /// LMS parameter set.
    lms: LmsParams,
    /// LM-OTS parameter set.
    ots: LmOtsParams,
    /// Key pair identifier `I`.
    id: [u8; 16],
    /// Encoded key (`u32 type ‖ u32 otstype ‖ I ‖ T[1]`).
    bytes: Vec<u8>,
}

impl core::fmt::Debug for LmsPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "LmsPublicKey({}, {})", self.lms.name(), self.ots.name())
    }
}

impl LmsPublicKey {
    /// Imports an encoded LMS public key.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an unknown LMS or LM-OTS type;
    /// [`Error::InvalidParameter`] if they use different hash functions;
    /// [`Error::InvalidLength`] if the size does not match the type.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut r = Cursor::new(b, Error::InvalidLength);
        let lms = LmsParams::from_code(r.u32()?)?;
        let ots = LmOtsParams::from_code(r.u32()?)?;
        same_hash(lms, ots, Error::InvalidParameter)?;
        let id: [u8; 16] = r.take(16)?.try_into().map_err(|_| Error::InvalidLength)?;
        r.take(lms.m())?;
        r.finish()?;
        Ok(Self {
            lms,
            ots,
            id,
            bytes: b.to_vec(),
        })
    }

    /// LMS parameter set.
    #[must_use]
    pub const fn lms_params(&self) -> LmsParams {
        self.lms
    }

    /// LM-OTS parameter set.
    #[must_use]
    pub const fn lmots_params(&self) -> LmOtsParams {
        self.ots
    }

    /// Encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Root `T[1]`.
    fn root(&self) -> &[u8] {
        self.bytes.get(24..).unwrap_or(&[])
    }

    /// Verifies the LMS signature `sig` (exactly) of `msg`.
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is malformed or
    /// invalid.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        if sig.len() > LMS_MAX_SIGNATURE_LEN {
            return Err(Error::VerificationFailed);
        }
        let mut r = Cursor::new(sig, Error::VerificationFailed);
        self.verify_next(&[msg], &mut r)?;
        r.finish()
    }

    /// Verifies the LMS signature at the start of `r` (Algorithm 6a),
    /// consuming it.
    fn verify_next(&self, msg: &[&[u8]], r: &mut Cursor<'_>) -> Result<(), Error> {
        let bad = Error::VerificationFailed;
        let q = r.u32()?;
        // LM-OTS signature: its type must be the key's (Algorithm 6a step
        // 2c), then C and y[p].
        if r.u32()? != self.ots.code {
            return Err(bad);
        }
        let ots_sig = r.take_n(self.ots.p as usize + 1, self.ots.n())?;
        if r.u32()? != self.lms.code {
            return Err(bad);
        }
        let m = self.lms.m();
        let path = r.take_n(self.lms.h as usize, m)?;
        // q < 2^h (h ≤ 25).
        if q >= 1u32 << self.lms.h {
            return Err(bad);
        }
        let kc = self.ots.candidate(&self.id, q, ots_sig, msg);
        // Algorithm 6a step 4: climb from leaf 2^h + q to the root.
        let mut node_num = (1u32 << self.lms.h) + q;
        let mut h = Hasher::new(self.lms.hash);
        h.update(&self.id);
        h.update(&node_num.to_be_bytes());
        h.update(&D_LEAF);
        h.update(crate::util::prefix(&kc, self.ots.n()));
        let mut tmp = h.finish();
        let mut path = Cursor::new(path, bad);
        while node_num > 1 {
            let sibling = path.take(m)?;
            let parent = (node_num / 2).to_be_bytes();
            let mut h = Hasher::new(self.lms.hash);
            h.update(&self.id);
            h.update(&parent);
            h.update(&D_INTR);
            if node_num % 2 == 1 {
                h.update(sibling);
                h.update(crate::util::prefix(&tmp, m));
            } else {
                h.update(crate::util::prefix(&tmp, m));
                h.update(sibling);
            }
            tmp = h.finish();
            node_num /= 2;
        }
        path.finish()?;
        check_root(&tmp, self.root())
    }
}

/// HSS public key (RFC 8554 §6.1): number of levels and top-level LMS
/// public key. LMS (one tree) is HSS with `L = 1` (RFC 9802 §5.1).
#[derive(Clone, PartialEq, Eq)]
pub struct HssPublicKey {
    /// Number of levels `L` (1 to [`HSS_MAX_LEVELS`]).
    levels: u32,
    /// Top-level LMS public key.
    top: LmsPublicKey,
    /// Encoded key (`u32 L ‖ LMS public key`).
    bytes: Vec<u8>,
}

impl core::fmt::Debug for HssPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "HssPublicKey(L={}, {}, {})",
            self.levels,
            self.top.lms.name(),
            self.top.ots.name()
        )
    }
}

impl HssPublicKey {
    /// Imports an encoded HSS public key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] if `L` is 0 or above
    /// [`HSS_MAX_LEVELS`]; as [`LmsPublicKey::from_bytes`] otherwise.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut r = Cursor::new(b, Error::InvalidLength);
        let levels = r.u32()?;
        if levels == 0 || levels > HSS_MAX_LEVELS {
            return Err(Error::InvalidParameter);
        }
        let top = LmsPublicKey::from_bytes(b.get(4..).unwrap_or(&[]))?;
        Ok(Self {
            levels,
            top,
            bytes: b.to_vec(),
        })
    }

    /// Number of levels `L`.
    #[must_use]
    pub const fn levels(&self) -> u32 {
        self.levels
    }

    /// Top-level LMS public key.
    #[must_use]
    pub const fn top(&self) -> &LmsPublicKey {
        &self.top
    }

    /// Encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Verifies the HSS signature `sig` (exactly) of `msg` (Algorithm 7).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is malformed or
    /// invalid.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let bad = Error::VerificationFailed;
        if sig.len() > HSS_MAX_SIGNATURE_LEN {
            return Err(bad);
        }
        let mut r = Cursor::new(sig, bad);
        // Nspk + 1 must equal L (Algorithm 7 step 2).
        let nspk = r.u32()?;
        if nspk.checked_add(1) != Some(self.levels) {
            return Err(bad);
        }
        let mut lower: Option<LmsPublicKey> = None;
        for _ in 0..nspk {
            let key = lower.as_ref().unwrap_or(&self.top);
            // The signed public key follows the signature: parse the
            // signature first, then read the key (its length depends on
            // its LMS type).
            let mut ahead = Cursor::new(r.rest, bad);
            skip_lms_signature(&mut ahead)?;
            let sig_len = r.rest.len().saturating_sub(ahead.rest.len());
            let sig_i = r.take(sig_len)?;
            let lms = LmsParams::from_code(ahead.peek_u32()?).map_err(|_| bad)?;
            let pub_bytes = r.take(24usize.saturating_add(lms.m()))?;
            let next = LmsPublicKey::from_bytes(pub_bytes).map_err(|_| bad)?;
            // Every level uses the top-level hash function (SP 800-208 §4).
            if next.lms.hash != self.top.lms.hash {
                return Err(bad);
            }
            let mut s = Cursor::new(sig_i, bad);
            key.verify_next(&[pub_bytes], &mut s)?;
            s.finish()?;
            lower = Some(next);
        }
        let key = lower.as_ref().unwrap_or(&self.top);
        key.verify_next(&[msg], &mut r)?;
        r.finish()
    }
}

/// Skips one LMS signature at the start of `r`, reading only the type codes
/// that fix its length.
fn skip_lms_signature(r: &mut Cursor<'_>) -> Result<(), Error> {
    let bad = Error::VerificationFailed;
    r.u32()?;
    let ots = LmOtsParams::from_code(r.u32()?).map_err(|_| bad)?;
    r.take_n(ots.p as usize + 1, ots.n())?;
    let lms = LmsParams::from_code(r.u32()?).map_err(|_| bad)?;
    r.take_n(lms.h as usize, lms.m())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn lmots_parameters_match_rfc_tables() {
        // (code, n, w, p, ls): RFC 8554 Table 1 and RFC 9858 Table 1.
        let table = [
            (1, 32, 1, 265, 7),
            (2, 32, 2, 133, 6),
            (3, 32, 4, 67, 4),
            (4, 32, 8, 34, 0),
            (5, 24, 1, 200, 8),
            (6, 24, 2, 101, 6),
            (7, 24, 4, 51, 4),
            (8, 24, 8, 26, 0),
            (9, 32, 1, 265, 7),
            (10, 32, 2, 133, 6),
            (11, 32, 4, 67, 4),
            (12, 32, 8, 34, 0),
            (13, 24, 1, 200, 8),
            (14, 24, 2, 101, 6),
            (15, 24, 4, 51, 4),
            (16, 24, 8, 26, 0),
        ];
        for (code, n, w, p, ls) in table {
            let o = LmOtsParams::from_code(code).unwrap();
            assert_eq!((o.n(), o.w(), o.p(), o.ls()), (n, w, p, ls), "{code}");
            assert_eq!(o.code(), code);
        }
        assert_eq!(
            LmOtsParams::from_code(9).unwrap().name(),
            "LMOTS_SHAKE_N32_W1"
        );
        for bad in [0, 17, 0xDDDD_DDDD, u32::MAX] {
            assert_eq!(LmOtsParams::from_code(bad), Err(Error::Unsupported));
        }
    }

    #[test]
    fn lms_parameters_match_rfc_tables() {
        for code in 5..=0x18u32 {
            let p = LmsParams::from_code(code).unwrap();
            assert_eq!(p.height(), 5 * ((code - 5) % 5 + 1));
            let m = if matches!((code - 5) / 5, 1 | 3) {
                24
            } else {
                32
            };
            assert_eq!(p.m(), m);
            assert!(p.name().contains(&format!("_M{m}_H{}", p.height())));
        }
        assert_eq!(
            LmsParams::from_code(0x0F).unwrap().name(),
            "LMS_SHAKE_M32_H5"
        );
        for bad in [0, 4, 0x19, u32::MAX] {
            assert_eq!(LmsParams::from_code(bad), Err(Error::Unsupported));
        }
        assert_eq!(
            LMS_MAX_SIGNATURE_LEN,
            4 + LmOtsParams::from_code(1).unwrap().signature_len() + 4 + 32 * 25
        );
    }

    #[test]
    fn public_keys_are_parsed_strictly() {
        let mut pk = vec![0, 0, 0, 5, 0, 0, 0, 4];
        pk.extend_from_slice(&[7; 16 + 32]);
        assert!(LmsPublicKey::from_bytes(&pk).is_ok());
        assert_eq!(
            LmsPublicKey::from_bytes(&pk[..pk.len() - 1]),
            Err(Error::InvalidLength)
        );
        let mut long = pk.clone();
        long.push(0);
        assert_eq!(LmsPublicKey::from_bytes(&long), Err(Error::InvalidLength));
        // SHA-256 LMS tree with SHAKE LM-OTS keys.
        let mut mixed = pk.clone();
        mixed[7] = 0x0C;
        assert_eq!(
            LmsPublicKey::from_bytes(&mixed),
            Err(Error::InvalidParameter)
        );
        let mut hss = vec![0, 0, 0, 9];
        hss.extend_from_slice(&pk);
        assert_eq!(HssPublicKey::from_bytes(&hss), Err(Error::InvalidParameter));
        hss[3] = 0;
        assert_eq!(HssPublicKey::from_bytes(&hss), Err(Error::InvalidParameter));
        hss[3] = 8;
        assert_eq!(HssPublicKey::from_bytes(&hss).unwrap().levels(), 8);
    }
}
