//! XMSS and XMSS^MT signature verification: RFC 8391 (May 2018) §2.5
//! (addresses), §3.1 (WOTS+, `w = 16`), §4.1.10 (`XMSS_verify`), §4.2.5
//! (`XMSSMT_verify`), §5.1 (SHA-256 functions), Appendices B and C
//! (formats); NIST SP 800-208 (October 2020) §5.2–§5.4 for the SHA-256/192,
//! SHAKE256/256 and SHAKE256/192 functions (`toByte(x, 4)` domain prefix for
//! the 192-bit sets).
//!
//! Formats:
//! - public key: `u32 oid ‖ root[n] ‖ SEED[n]` (RFC 8391 B.3, C.3);
//! - XMSS signature: `u32 idx ‖ r[n] ‖ sig_ots[len][n] ‖ auth[h][n]` (B.2);
//! - XMSS^MT signature: `idx[⌈h/8⌉] ‖ r[n] ‖ (sig_ots ‖ auth[h/d]) × d`
//!   (C.2).

use super::{Cursor, Hasher, HbsHash, MAX_N, Node, check_root};
use crate::Error;

/// WOTS+ `len` for `n = 32` and `w = 16`: `len_1 = 64`, `len_2 = 3`.
const MAX_LEN: usize = 67;

/// Size of the longest signature: XMSS^MT-60/12 with `n = 32`
/// (`8 + 32 + 12·(67·32 + 5·32)`); longer inputs are refused at once.
pub const XMSS_MAX_SIGNATURE_LEN: usize = 8 + 32 + 12 * (MAX_LEN * 32 + 5 * 32);

/// Domain prefix of `F` (RFC 8391 §5.1).
const PAD_F: u8 = 0;
/// Domain prefix of `H`.
const PAD_H: u8 = 1;
/// Domain prefix of `H_msg`.
const PAD_HMSG: u8 = 2;
/// Domain prefix of `PRF`.
const PAD_PRF: u8 = 3;

/// Address type of a WOTS+ hash (RFC 8391 §2.5).
const TYPE_OTS: u32 = 0;
/// Address type of an L-tree hash.
const TYPE_LTREE: u32 = 1;
/// Address type of a hash tree node.
const TYPE_TREE: u32 = 2;

/// Instantiation shared by XMSS and XMSS^MT.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
struct Inst {
    /// Hash function (`n` = its output size).
    hash: HbsHash,
    /// Total tree height `h`.
    h: u32,
    /// Number of layers `d` (1 for XMSS).
    d: u32,
}

impl Inst {
    /// Hash size `n`.
    const fn n(self) -> usize {
        self.hash.output_len()
    }

    /// Size of the domain prefix `toByte(x, ·)`: `n` for the 256-bit sets
    /// (RFC 8391 §5.1, SP 800-208 §5.3), 4 for the 192-bit sets (SP 800-208
    /// §5.2, §5.4).
    const fn pad_len(self) -> usize {
        match self.hash {
            HbsHash::Sha256 | HbsHash::Shake256 => 32,
            HbsHash::Sha256_192 | HbsHash::Shake256_192 => 4,
        }
    }

    /// WOTS+ `len = 2n + 3` (`w = 16`).
    const fn len(self) -> usize {
        2 * self.n() + 3
    }

    /// Height of one tree `h/d`.
    const fn tree_height(self) -> u32 {
        self.h / self.d
    }

    /// Size of the index field.
    const fn idx_len(self) -> usize {
        if self.d == 1 {
            4
        } else {
            self.h.div_ceil(8) as usize
        }
    }

    /// Size of one reduced XMSS signature (`sig_ots ‖ auth`).
    const fn reduced_len(self) -> usize {
        (self.len() + self.tree_height() as usize) * self.n()
    }

    /// Signature size.
    const fn signature_len(self) -> usize {
        self.idx_len() + self.n() + self.d as usize * self.reduced_len()
    }

    /// Hash prefixed by `toByte(x, pad_len)`.
    fn hash_with(self, x: u8) -> Hasher {
        let mut h = Hasher::new(self.hash);
        let mut pad = [0u8; 32];
        let len = self.pad_len();
        if let Some(last) = pad.get_mut(len.saturating_sub(1)) {
            *last = x;
        }
        h.update(crate::util::prefix(&pad, len));
        h
    }
}

/// Hash address `ADRS` (RFC 8391 §2.5): eight 32-bit words.
#[derive(Clone, Copy, Default)]
struct Adrs([u32; 8]);

impl Adrs {
    /// Address of type `ty` in tree `tree` of layer `layer`, other words 0.
    fn new(layer: u32, tree: u64, ty: u32) -> Self {
        Self([layer, (tree >> 32) as u32, tree as u32, ty, 0, 0, 0, 0])
    }

    /// Big-endian encoding.
    fn bytes(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for (chunk, w) in b.chunks_exact_mut(4).zip(self.0) {
            chunk.copy_from_slice(&w.to_be_bytes());
        }
        b
    }
}

/// Verification context: instantiation and public `SEED`.
struct Ctx<'a> {
    /// Instantiation.
    inst: Inst,
    /// Public seed.
    seed: &'a [u8],
}

impl Ctx<'_> {
    /// `PRF(SEED, ADRS)`.
    fn prf(&self, adrs: &Adrs) -> Node {
        let mut h = self.inst.hash_with(PAD_PRF);
        h.update(self.seed);
        h.update(&adrs.bytes());
        h.finish()
    }

    /// Key and bitmask(s) of a keyed hash: `PRF` with `keyAndMask` 0, 1
    /// (and 2).
    fn key_masks(&self, adrs: &mut Adrs, masks: usize) -> [Node; 3] {
        let mut out = [[0u8; MAX_N]; 3];
        for (i, o) in out.iter_mut().enumerate().take(masks + 1) {
            adrs.0[7] = i as u32;
            *o = self.prf(adrs);
        }
        out
    }

    /// One WOTS+ chain step `F(KEY, X ⊕ BM)` at hash address `adrs`.
    fn f(&self, adrs: &mut Adrs, x: &Node) -> Node {
        let [key, bm, _] = self.key_masks(adrs, 1);
        let n = self.inst.n();
        let mut m = [0u8; MAX_N];
        for ((o, a), b) in m.iter_mut().zip(x).zip(&bm) {
            *o = a ^ b;
        }
        let mut h = self.inst.hash_with(PAD_F);
        h.update(crate::util::prefix(&key, n));
        h.update(crate::util::prefix(&m, n));
        h.finish()
    }

    /// `RAND_HASH(LEFT, RIGHT, SEED, ADRS)` (RFC 8391 §4.1.4).
    fn rand_hash(&self, adrs: &mut Adrs, left: &Node, right: &Node) -> Node {
        let [key, bm0, bm1] = self.key_masks(adrs, 2);
        let n = self.inst.n();
        let mut l = [0u8; MAX_N];
        let mut r = [0u8; MAX_N];
        for (((lo, ro), (a, b)), (c, d)) in l
            .iter_mut()
            .zip(r.iter_mut())
            .zip(left.iter().zip(&bm0))
            .zip(right.iter().zip(&bm1))
        {
            *lo = a ^ b;
            *ro = c ^ d;
        }
        let mut h = self.inst.hash_with(PAD_H);
        h.update(crate::util::prefix(&key, n));
        h.update(crate::util::prefix(&l, n));
        h.update(crate::util::prefix(&r, n));
        h.finish()
    }

    /// `XMSS_rootFromSig` (RFC 8391 §4.1.10) for leaf `idx` of tree `tree`
    /// in layer `layer`: `sig` is the reduced signature `sig_ots ‖ auth`
    /// (length already checked), `msg` the `n`-byte value signed by WOTS+.
    fn root_from_sig(&self, layer: u32, tree: u64, idx: u32, sig: &[u8], msg: &Node) -> Node {
        let n = self.inst.n();
        let len = self.inst.len();
        let mut r = Cursor::new(sig, Error::VerificationFailed);
        // WOTS_pkFromSig (§3.1.6): base-16 digits of M, then of the
        // checksum shifted left by 4 (len_2 = 3, 12 bits in 2 bytes).
        let mut digits = [0u8; MAX_LEN];
        let mut csum = 0u32;
        for (i, d) in digits.iter_mut().take(2 * n).enumerate() {
            let byte = msg.get(i / 2).copied().unwrap_or(0);
            *d = if i % 2 == 0 { byte >> 4 } else { byte & 15 };
            csum += 15 - u32::from(*d);
        }
        csum <<= 4;
        for (k, d) in digits.iter_mut().skip(2 * n).take(3).enumerate() {
            *d = ((csum >> (12 - 4 * k)) & 15) as u8;
        }
        let mut pk = [[0u8; MAX_N]; MAX_LEN];
        let mut ots = Adrs::new(layer, tree, TYPE_OTS);
        ots.0[4] = idx;
        for (i, (p, d)) in pk.iter_mut().zip(digits).take(len).enumerate() {
            ots.0[5] = i as u32;
            crate::util::copy_at(p, 0, r.take(n).unwrap_or(&[]));
            for j in u32::from(d)..15 {
                ots.0[6] = j;
                *p = self.f(&mut ots, p);
            }
        }
        // L-tree (§4.1.5) over the len WOTS+ public key elements, in place.
        let mut lt = Adrs::new(layer, tree, TYPE_LTREE);
        lt.0[4] = idx;
        let mut l = len;
        while l > 1 {
            for i in 0..l / 2 {
                lt.0[6] = i as u32;
                let left = pk.get(2 * i).copied().unwrap_or_default();
                let right = pk.get(2 * i + 1).copied().unwrap_or_default();
                if let Some(o) = pk.get_mut(i) {
                    *o = self.rand_hash(&mut lt, &left, &right);
                }
            }
            if l % 2 == 1 {
                let last = pk.get(l - 1).copied().unwrap_or_default();
                if let Some(o) = pk.get_mut(l / 2) {
                    *o = last;
                }
            }
            l = l.div_ceil(2);
            lt.0[5] += 1;
        }
        // Authentication path up the tree of height h/d.
        let mut node = pk[0];
        let mut tr = Adrs::new(layer, tree, TYPE_TREE);
        let mut index = idx;
        for k in 0..self.inst.tree_height() {
            let mut sib = [0u8; MAX_N];
            crate::util::copy_at(&mut sib, 0, r.take(n).unwrap_or(&[]));
            tr.0[5] = k;
            tr.0[6] = index >> 1;
            node = if index.is_multiple_of(2) {
                self.rand_hash(&mut tr, &node, &sib)
            } else {
                self.rand_hash(&mut tr, &sib, &node)
            };
            index >>= 1;
        }
        node
    }

    /// `H_msg(r ‖ root ‖ toByte(idx, n), M)`.
    fn h_msg(&self, r: &[u8], root: &[u8], idx: u64, msg: &[u8]) -> Node {
        let mut h = self.inst.hash_with(PAD_HMSG);
        h.update(r);
        h.update(root);
        let mut ib = [0u8; MAX_N];
        let n = self.inst.n();
        crate::util::copy_at(&mut ib, n.saturating_sub(8), &idx.to_be_bytes());
        h.update(crate::util::prefix(&ib, n));
        h.update(msg);
        h.finish()
    }
}

/// Common public key: instantiation, OID and bytes.
#[derive(Clone, PartialEq, Eq)]
struct Key {
    /// Instantiation.
    inst: Inst,
    /// Encoded key `oid ‖ root ‖ SEED`.
    bytes: Vec<u8>,
}

impl Key {
    /// Parses `oid ‖ root ‖ SEED` with the instantiation given by `lookup`.
    fn parse(b: &[u8], lookup: impl FnOnce(u32) -> Result<Inst, Error>) -> Result<Self, Error> {
        let mut r = Cursor::new(b, Error::InvalidLength);
        let inst = lookup(r.u32()?)?;
        r.take_n(2, inst.n())?;
        r.finish()?;
        Ok(Self {
            inst,
            bytes: b.to_vec(),
        })
    }

    /// `root`.
    fn root(&self) -> &[u8] {
        self.bytes.get(4..4 + self.inst.n()).unwrap_or(&[])
    }

    /// `SEED`.
    fn seed(&self) -> &[u8] {
        self.bytes.get(4 + self.inst.n()..).unwrap_or(&[])
    }

    /// `XMSS_verify` / `XMSSMT_verify`.
    fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let bad = Error::VerificationFailed;
        let inst = self.inst;
        if sig.len() != inst.signature_len() {
            return Err(bad);
        }
        let mut r = Cursor::new(sig, bad);
        let mut idx = 0u64;
        for b in r.take(inst.idx_len())? {
            idx = (idx << 8) | u64::from(*b);
        }
        // Leaf index below 2^h (h ≤ 60).
        if idx >> inst.h != 0 {
            return Err(bad);
        }
        let n = inst.n();
        let rand = r.take(n)?;
        let ctx = Ctx {
            inst,
            seed: self.seed(),
        };
        let mut node = ctx.h_msg(rand, self.root(), idx, msg);
        let th = inst.tree_height();
        let mut tree = idx;
        for layer in 0..inst.d {
            let leaf = (tree & ((1u64 << th) - 1)) as u32;
            tree >>= th;
            let reduced = r.take(inst.reduced_len())?;
            node = ctx.root_from_sig(layer, tree, leaf, reduced, &node);
        }
        r.finish()?;
        check_root(&node, self.root())
    }
}

/// XMSS parameter set (RFC 8391 §5.3, SP 800-208 §5).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct XmssParams {
    /// OID (IANA "XMSS Signatures").
    oid: u32,
    /// Instantiation.
    inst: Inst,
}

/// Names of the supported XMSS OIDs.
const XMSS_NAMES: [(u32, &str); 12] = [
    (0x01, "XMSS-SHA2_10_256"),
    (0x02, "XMSS-SHA2_16_256"),
    (0x03, "XMSS-SHA2_20_256"),
    (0x0D, "XMSS-SHA2_10_192"),
    (0x0E, "XMSS-SHA2_16_192"),
    (0x0F, "XMSS-SHA2_20_192"),
    (0x10, "XMSS-SHAKE256_10_256"),
    (0x11, "XMSS-SHAKE256_16_256"),
    (0x12, "XMSS-SHAKE256_20_256"),
    (0x13, "XMSS-SHAKE256_10_192"),
    (0x14, "XMSS-SHAKE256_16_192"),
    (0x15, "XMSS-SHAKE256_20_192"),
];

impl XmssParams {
    /// Parameter set of OID `oid`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an OID outside SP 800-208 (RFC 8391
    /// SHA2_*_512 and SHAKE128 sets included) or unassigned.
    pub fn from_oid(oid: u32) -> Result<Self, Error> {
        let (family, i) = match oid {
            0x01..=0x03 => (0, oid - 0x01),
            0x0D..=0x15 => ((oid - 0x0D) / 3 + 1, (oid - 0x0D) % 3),
            _ => return Err(Error::Unsupported),
        };
        let hash = HbsHash::from_index(family).ok_or(Error::Unsupported)?;
        let h = [10, 16, 20]
            .get(i as usize)
            .copied()
            .ok_or(Error::Unsupported)?;
        Ok(Self {
            oid,
            inst: Inst { hash, h, d: 1 },
        })
    }

    /// OID.
    #[must_use]
    pub const fn oid(self) -> u32 {
        self.oid
    }

    /// Hash function.
    #[must_use]
    pub const fn hash(self) -> HbsHash {
        self.inst.hash
    }

    /// Tree height `h`.
    #[must_use]
    pub const fn height(self) -> u32 {
        self.inst.h
    }

    /// Signature size.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        self.inst.signature_len()
    }

    /// IANA name (`XMSS-SHA2_10_256`…).
    #[must_use]
    pub fn name(self) -> &'static str {
        XMSS_NAMES
            .iter()
            .find(|(o, _)| *o == self.oid)
            .map_or("XMSS", |(_, s)| *s)
    }
}

/// `(h, d)` of the eight XMSS^MT sets of each hash function, in OID order
/// (RFC 8391 §5.4, SP 800-208 §5).
const MT_SHAPES: [(u32, u32); 8] = [
    (20, 2),
    (20, 4),
    (40, 2),
    (40, 4),
    (40, 8),
    (60, 3),
    (60, 6),
    (60, 12),
];

/// XMSS^MT parameter set (RFC 8391 §5.4, SP 800-208 §5).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct XmssMtParams {
    /// OID (IANA "XMSS^MT Signatures").
    oid: u32,
    /// Instantiation.
    inst: Inst,
}

impl XmssMtParams {
    /// Parameter set of OID `oid`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an OID outside SP 800-208 (RFC 8391
    /// SHA2_*_512 and SHAKE128 sets included) or unassigned.
    pub fn from_oid(oid: u32) -> Result<Self, Error> {
        let (family, i) = match oid {
            0x01..=0x08 => (0, oid - 0x01),
            0x21..=0x38 => ((oid - 0x21) / 8 + 1, (oid - 0x21) % 8),
            _ => return Err(Error::Unsupported),
        };
        let hash = HbsHash::from_index(family).ok_or(Error::Unsupported)?;
        let (h, d) = MT_SHAPES
            .get(i as usize)
            .copied()
            .ok_or(Error::Unsupported)?;
        Ok(Self {
            oid,
            inst: Inst { hash, h, d },
        })
    }

    /// OID.
    #[must_use]
    pub const fn oid(self) -> u32 {
        self.oid
    }

    /// Hash function.
    #[must_use]
    pub const fn hash(self) -> HbsHash {
        self.inst.hash
    }

    /// Total height `h`.
    #[must_use]
    pub const fn height(self) -> u32 {
        self.inst.h
    }

    /// Number of layers `d`.
    #[must_use]
    pub const fn layers(self) -> u32 {
        self.inst.d
    }

    /// Signature size.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        self.inst.signature_len()
    }

    /// IANA name (`XMSSMT-SHA2_20/2_256`…).
    #[must_use]
    pub fn name(self) -> &'static str {
        /// Names in OID order within each hash function.
        const NAMES: [[&str; 8]; 4] = [
            [
                "XMSSMT-SHA2_20/2_256",
                "XMSSMT-SHA2_20/4_256",
                "XMSSMT-SHA2_40/2_256",
                "XMSSMT-SHA2_40/4_256",
                "XMSSMT-SHA2_40/8_256",
                "XMSSMT-SHA2_60/3_256",
                "XMSSMT-SHA2_60/6_256",
                "XMSSMT-SHA2_60/12_256",
            ],
            [
                "XMSSMT-SHA2_20/2_192",
                "XMSSMT-SHA2_20/4_192",
                "XMSSMT-SHA2_40/2_192",
                "XMSSMT-SHA2_40/4_192",
                "XMSSMT-SHA2_40/8_192",
                "XMSSMT-SHA2_60/3_192",
                "XMSSMT-SHA2_60/6_192",
                "XMSSMT-SHA2_60/12_192",
            ],
            [
                "XMSSMT-SHAKE256_20/2_256",
                "XMSSMT-SHAKE256_20/4_256",
                "XMSSMT-SHAKE256_40/2_256",
                "XMSSMT-SHAKE256_40/4_256",
                "XMSSMT-SHAKE256_40/8_256",
                "XMSSMT-SHAKE256_60/3_256",
                "XMSSMT-SHAKE256_60/6_256",
                "XMSSMT-SHAKE256_60/12_256",
            ],
            [
                "XMSSMT-SHAKE256_20/2_192",
                "XMSSMT-SHAKE256_20/4_192",
                "XMSSMT-SHAKE256_40/2_192",
                "XMSSMT-SHAKE256_40/4_192",
                "XMSSMT-SHAKE256_40/8_192",
                "XMSSMT-SHAKE256_60/3_192",
                "XMSSMT-SHAKE256_60/6_192",
                "XMSSMT-SHAKE256_60/12_192",
            ],
        ];
        let (family, i) = match self.oid {
            0x01..=0x08 => (0, self.oid - 0x01),
            o => ((o.saturating_sub(0x21)) / 8 + 1, o.saturating_sub(0x21) % 8),
        };
        NAMES
            .get(family as usize)
            .and_then(|row| row.get(i as usize))
            .copied()
            .unwrap_or("XMSSMT")
    }
}

/// XMSS public key (RFC 8391 Appendix B.3).
#[derive(Clone, PartialEq, Eq)]
pub struct XmssPublicKey {
    /// Parameter set.
    params: XmssParams,
    /// Key.
    key: Key,
}

impl core::fmt::Debug for XmssPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "XmssPublicKey({})", self.params.name())
    }
}

impl XmssPublicKey {
    /// Imports an encoded XMSS public key (`oid ‖ root ‖ SEED`).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an OID outside SP 800-208;
    /// [`Error::InvalidLength`] if the size does not match the OID.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut params = None;
        let key = Key::parse(b, |oid| {
            let p = XmssParams::from_oid(oid)?;
            params = Some(p);
            Ok(p.inst)
        })?;
        Ok(Self {
            params: params.ok_or(Error::Unsupported)?,
            key,
        })
    }

    /// Parameter set.
    #[must_use]
    pub const fn params(&self) -> XmssParams {
        self.params
    }

    /// Encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.key.bytes
    }

    /// Verifies the XMSS signature `sig` of `msg` (RFC 8391 §4.1.10).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is malformed or
    /// invalid.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.key.verify(msg, sig)
    }
}

/// XMSS^MT public key (RFC 8391 Appendix C.3).
#[derive(Clone, PartialEq, Eq)]
pub struct XmssMtPublicKey {
    /// Parameter set.
    params: XmssMtParams,
    /// Key.
    key: Key,
}

impl core::fmt::Debug for XmssMtPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "XmssMtPublicKey({})", self.params.name())
    }
}

impl XmssMtPublicKey {
    /// Imports an encoded XMSS^MT public key (`oid ‖ root ‖ SEED`).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an OID outside SP 800-208;
    /// [`Error::InvalidLength`] if the size does not match the OID.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let mut params = None;
        let key = Key::parse(b, |oid| {
            let p = XmssMtParams::from_oid(oid)?;
            params = Some(p);
            Ok(p.inst)
        })?;
        Ok(Self {
            params: params.ok_or(Error::Unsupported)?,
            key,
        })
    }

    /// Parameter set.
    #[must_use]
    pub const fn params(&self) -> XmssMtParams {
        self.params
    }

    /// Encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.key.bytes
    }

    /// Verifies the XMSS^MT signature `sig` of `msg` (RFC 8391 §4.2.5).
    ///
    /// # Errors
    ///
    /// [`Error::VerificationFailed`] if the signature is malformed or
    /// invalid.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.key.verify(msg, sig)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn parameter_sets_match_sp800_208() {
        // (oid, n, h, signature size): RFC 8391 §5.3 / SP 800-208 Tables.
        let p = XmssParams::from_oid(0x01).unwrap();
        assert_eq!((p.height(), p.signature_len()), (10, 2500));
        assert_eq!(p.name(), "XMSS-SHA2_10_256");
        let p = XmssParams::from_oid(0x0F).unwrap();
        assert_eq!((p.hash(), p.height()), (HbsHash::Sha256_192, 20));
        assert_eq!(p.signature_len(), 4 + 24 + 51 * 24 + 20 * 24);
        assert_eq!(
            XmssParams::from_oid(0x14).unwrap().name(),
            "XMSS-SHAKE256_16_192"
        );
        for o in [0, 4, 7, 0x0C, 0x16, u32::MAX] {
            assert_eq!(XmssParams::from_oid(o), Err(Error::Unsupported), "{o}");
        }
        let p = XmssMtParams::from_oid(0x01).unwrap();
        assert_eq!((p.height(), p.layers(), p.signature_len()), (20, 2, 4963));
        let p = XmssMtParams::from_oid(0x38).unwrap();
        assert_eq!(
            (p.hash(), p.height(), p.layers()),
            (HbsHash::Shake256_192, 60, 12)
        );
        assert_eq!(p.name(), "XMSSMT-SHAKE256_60/12_192");
        assert_eq!(
            XmssMtParams::from_oid(0x08).unwrap().signature_len(),
            XMSS_MAX_SIGNATURE_LEN
        );
        for o in [0, 9, 0x20, 0x39, u32::MAX] {
            assert_eq!(XmssMtParams::from_oid(o), Err(Error::Unsupported), "{o}");
        }
    }

    #[test]
    fn public_keys_are_parsed_strictly() {
        let mut pk = vec![0, 0, 0, 1];
        pk.extend_from_slice(&[3; 64]);
        assert!(XmssPublicKey::from_bytes(&pk).is_ok());
        assert_eq!(
            XmssPublicKey::from_bytes(&pk[..67]).unwrap_err(),
            Error::InvalidLength
        );
        pk[3] = 0x0D;
        assert_eq!(
            XmssPublicKey::from_bytes(&pk).unwrap_err(),
            Error::InvalidLength
        );
        pk[3] = 0x04;
        assert_eq!(
            XmssPublicKey::from_bytes(&pk).unwrap_err(),
            Error::Unsupported
        );
        pk[3] = 0x02;
        assert!(XmssMtPublicKey::from_bytes(&pk).is_ok());
    }
}
