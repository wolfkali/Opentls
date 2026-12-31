//! RSA encodings (RFC 8017): EMSA-PKCS1-v1_5 (signature), OAEP, PSS, MGF1,
//! following OpenSSL's rules. EME-PKCS1-v1_5 encryption does not exist:
//! it is proscribed (Bleichenbacher attacks, decisions.md §1.9).
//!
//! Validation: `tests/rsa_oracles.rs` (encodings compared byte for
//! byte); constant time of OAEP decoding: `examples/ct_audit` (section
//! `rsa`).

use crate::Error;
use crate::ct;
use crate::digest::{DigestAlgorithm, Hasher, MAX_OUTPUT_LEN, hash};
use crate::secret::SecretBuf;
use crate::secret::Wiped;
use crate::util::SliceExt;
use crate::util::{copy_at, prefix};
use core::hint::black_box;

/// Mask `0xFF` if `a == b`. The result goes through a `black_box` value
/// barrier, so that LLVM cannot prove it is all-zero / all-one and turn
/// the selects that use it back into branches (see [`ct_extract`]).
#[inline]
fn eq8(a: u8, b: u8) -> u8 {
    let x = u32::from(a ^ b);
    black_box((((x.wrapping_sub(1)) >> 8) & 0xff) as u8)
}

/// `a` if `mask`, otherwise `b`.
#[inline]
fn sel32(mask: u32, a: u32, b: u32) -> u32 {
    (a & mask) | (b & !mask)
}

/// Mask `0xFF` if `a < b`, else `0`, without a comparison instruction the
/// compiler could turn into a branch (`a`, `b` < 2^63, true for buffer
/// lengths and indexes).
#[inline]
fn lt8(a: usize, b: usize) -> u8 {
    black_box((0u64.wrapping_sub((a as u64).wrapping_sub(b as u64) >> 63)) as u8)
}

// ---------------------------------------------------------------------------
// DigestInfo (EMSA-PKCS1-v1_5)
// ---------------------------------------------------------------------------

/// DER OID (contents) of the hash algorithm, for DigestInfo.
fn digest_oid(alg: DigestAlgorithm) -> Option<&'static [u8]> {
    use DigestAlgorithm as D;
    Some(match alg {
        D::Sha256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
        D::Sha384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
        D::Sha512 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        D::Sha3_256 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08],
        D::Sha3_384 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09],
        D::Sha3_512 => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a],
        _ => return None,
    })
}

/// Writes `DigestInfo(alg, digest)` into `out` and returns its length.
fn digest_info(alg: DigestAlgorithm, digest: &[u8], out: &mut [u8; 128]) -> Result<usize, Error> {
    if digest.len() != alg.output_len() {
        return Err(Error::InvalidLength);
    }
    let oid = digest_oid(alg).ok_or(Error::Unsupported)?;
    let alg_len = 2 + oid.len() + 2;
    // SEQUENCE { SEQUENCE { OID, NULL }, OCTET STRING }: headers included.
    let total = 2 + (2 + alg_len) + (2 + digest.len());
    let header = [
        0x30,
        (total - 2) as u8,
        0x30,
        (alg_len) as u8,
        0x06,
        oid.len() as u8,
    ];
    let mut at = copy_at(out, 0, &header);
    at += copy_at(out, at, oid);
    at += copy_at(out, at, &[0x05, 0x00, 0x04, digest.len() as u8]);
    at += copy_at(out, at, digest);
    Ok(at)
}

/// EMSA-PKCS1-v1_5: `00 01 FF…FF 00 T` over `em.len()` bytes, `T` being
/// DigestInfo (or the raw data if `alg` is `None`, like
/// `pkeyutl -sign` without a digest).
pub(crate) fn emsa_pkcs1_encode(
    alg: Option<DigestAlgorithm>,
    digest: &[u8],
    em: &mut [u8],
) -> Result<(), Error> {
    let mut t = [0u8; 128];
    let t: &[u8] = match alg {
        Some(a) => {
            let n = digest_info(a, digest, &mut t)?;
            prefix(&t, n)
        }
        None => digest,
    };
    type1_encode(t, em)
}

/// EMSA-PKCS1-v1_5 type 1 padding (RFC 8017 §9.2, step 5).
fn type1_encode(t: &[u8], em: &mut [u8]) -> Result<(), Error> {
    let k = em.len();
    if t.len() + 11 > k {
        return Err(Error::InvalidLength);
    }
    em.fill(0xff);
    let ps_end = k - t.len() - 1;
    copy_at(em, 0, &[0x00, 0x01]);
    copy_at(em, ps_end, &[0x00]);
    copy_at(em, ps_end + 1, t);
    Ok(())
}

/// Strips a type 1 (signature) encoding; returns `T` (used by
/// `verifyrecover`). Public data: variable time allowed.
pub(crate) fn type1_decode(em: &[u8]) -> Result<&[u8], Error> {
    let rest = match em {
        [0x00, 0x01, rest @ ..] => rest,
        _ => return Err(Error::VerificationFailed),
    };
    let ps = rest.iter().take_while(|&&b| b == 0xff).count();
    match rest.get(ps..) {
        Some([0x00, t @ ..]) if ps >= 8 => Ok(t),
        _ => Err(Error::VerificationFailed),
    }
}

/// 32-bit mask from a byte mask (`0xFF` → `u32::MAX`).
#[inline]
fn m32(x: u8) -> u32 {
    0u32.wrapping_sub(u32::from(x >> 7))
}

/// Copies `src[from..]` to the start of `dst` without branches or memory
/// accesses depending on `from` (masked logarithmic shift). Returns the
/// message length (revealed by the result anyway).
///
/// Every mask goes through a `black_box` barrier: without it, LLVM saw that
/// the per-pass mask is `0` or `0xFF` (derived from one bit of `from`) and
/// compiled `(moved & m) | (b & !m)` into "skip the pass if the bit is
/// clear", a branch on the separator position (secret plaintext length, and
/// a failure-cause oracle on invalid ciphertexts), found by the
/// `rsa::ct_probes` audit.
fn ct_extract(src: &[u8], from: usize, good: u8, dst: &mut [u8]) -> usize {
    let len = src.len();
    let mut buf = SecretBuf::from_slice(src);
    let shift = from.min(len);
    let mut k = 0;
    while (1usize << k) < len {
        let step = 1usize << k;
        let m = black_box(0u8.wrapping_sub(((shift >> k) & 1) as u8));
        for i in 0..len {
            let moved = buf.get(i + step).copied().unwrap_or(0);
            if let Some(b) = buf.get_mut(i) {
                *b = (moved & m) | (*b & !m);
            }
        }
        k += 1;
    }
    let n = len - shift;
    for (i, d) in dst.iter_mut().enumerate() {
        let keep = lt8(i, n) & good;
        *d = buf.get(i).copied().unwrap_or(0) & keep;
    }
    n
}

// ---------------------------------------------------------------------------
// MGF1, OAEP, PSS
// ---------------------------------------------------------------------------

/// `mask ⊕= MGF1(seed, mask.len())`.
pub(crate) fn mgf1_xor(alg: DigestAlgorithm, seed: &[u8], mask: &mut [u8]) -> Result<(), Error> {
    let mut block = Wiped::new([0u8; MAX_OUTPUT_LEN]);
    for (i, chunk) in mask.chunks_mut(alg.output_len().max(1)).enumerate() {
        let mut h = Hasher::new(alg);
        h.update(seed);
        h.update(&(i as u32).to_be_bytes());
        h.finalize_into(&mut block)?;
        for (m, b) in chunk.iter_mut().zip(block.iter()) {
            *m ^= b;
        }
    }
    Ok(())
}

/// Digest size; refuses XOFs (undefined for PSS/OAEP).
fn reject_xof(alg: DigestAlgorithm) -> Result<usize, Error> {
    if alg.is_xof() {
        Err(Error::Unsupported)
    } else {
        Ok(alg.output_len())
    }
}

/// EME-OAEP: `00 ‖ maskedSeed ‖ maskedDB`.
pub(crate) fn oaep_encode(
    alg: DigestAlgorithm,
    mgf1: DigestAlgorithm,
    label: &[u8],
    msg: &[u8],
    em: &mut [u8],
) -> Result<(), Error> {
    let h = reject_xof(alg)?;
    reject_xof(mgf1)?;
    let k = em.len();
    if k < 2 * h + 2 || msg.len() > k - 2 * h - 2 {
        return Err(Error::InvalidLength);
    }
    em.fill(0);
    let (first, rest) = em.split_at_mut_clamped(1);
    first.fill(0);
    let (seed, db) = rest.split_at_mut_clamped(h);
    hash(alg, label, db)?;
    let db_len = db.len();
    copy_at(db, db_len - msg.len() - 1, &[0x01]);
    copy_at(db, db_len - msg.len(), msg);
    crate::rand::bytes(seed)?;
    mgf1_xor(mgf1, seed, db)?;
    mgf1_xor(mgf1, db, seed)?;
    Ok(())
}

/// Constant-time OAEP decoding; a single error on failure.
///
/// The only branch on the content is the final one, on the outcome, which the
/// caller learns anyway; everything before it is [`oaep_decode_masked`].
pub(crate) fn oaep_decode(
    alg: DigestAlgorithm,
    mgf1: DigestAlgorithm,
    label: &[u8],
    em: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let (good, n) = oaep_decode_masked(alg, mgf1, label, em, out)?;
    if good == 0xff {
        Ok(n)
    } else {
        Err(Error::VerificationFailed)
    }
}

/// OAEP decoding without any branch on the content: `(0xFF, message length)`,
/// or `(0, meaningless value)` with `out` zeroed when the encoded message is
/// invalid. `Err` depends on public sizes and algorithms only.
#[inline(never)]
pub(crate) fn oaep_decode_masked(
    alg: DigestAlgorithm,
    mgf1: DigestAlgorithm,
    label: &[u8],
    em: &[u8],
    out: &mut [u8],
) -> Result<(u8, usize), Error> {
    let h = reject_xof(alg)?;
    reject_xof(mgf1)?;
    let k = em.len();
    if k < 2 * h + 2 {
        return Err(Error::VerificationFailed);
    }
    let mut buf = SecretBuf::from_slice(em);
    let (first, rest) = buf.split_at_mut_clamped(1);
    let (seed, db) = rest.split_at_mut_clamped(h);
    mgf1_xor(mgf1, db, seed)?;
    mgf1_xor(mgf1, seed, db)?;
    let mut lhash = [0u8; MAX_OUTPUT_LEN];
    hash(alg, label, &mut lhash)?;
    let mut good = eq8(first.first().copied().unwrap_or(1), 0);
    // lHash' == lHash, accumulated as a mask (no early exit, no branch).
    let mut diff = 0u8;
    for (x, y) in prefix(db, h).iter().zip(prefix(&lhash, h)) {
        diff |= x ^ y;
    }
    good &= eq8(diff, 0);
    let mut found = 0u8;
    let mut one_index = 0u32;
    for (i, &b) in db.iter().enumerate().skip(h) {
        let is_one = eq8(b, 1);
        let is_zero = eq8(b, 0);
        let take = m32(!found & is_one);
        one_index = sel32(take, i as u32, one_index);
        // A byte that is neither zero nor 1 before the separator invalidates the padding.
        good &= found | is_zero | is_one;
        found |= is_one;
    }
    good &= found;
    let msg_index = one_index as usize + 1;
    let mlen = db.len().wrapping_sub(msg_index);
    // mlen <= out.len(), i.e. !(out.len() < mlen); `mlen` wraps to a huge
    // value only when `found == 0` (then `good` is already 0).
    good &= !lt8(out.len(), mlen.min(db.len()));
    // `ct_extract` writes every byte of `out`, masked by `good`: on failure
    // `out` is already all zero, and the same work is done on both paths.
    let n = ct_extract(db, msg_index.min(db.len()), good, out);
    Ok((good, n))
}

/// PSS salt length (OpenSSL's `rsa_pss_saltlen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PssSaltLen {
    /// Digest size (`digest`, −1).
    Digest,
    /// Maximum (`max`, −3; −2 when signing).
    Max,
    /// Verification: recovered from the signature (`auto`, −2).
    Auto,
    /// Signing: min(digest, max); verification: like `Auto`
    /// (`auto-digestmax`, −4, OpenSSL ≥ 3.1 default when signing).
    AutoDigestMax,
    /// Explicit length.
    Len(usize),
}

/// EMSA-PSS-ENCODE (port of `ossl_rsa_padding_add_PKCS1_PSS_mgf1_ex`).
/// `em` has the modulus size in bytes, `mod_bits` its bit count.
pub(crate) fn pss_encode(
    alg: DigestAlgorithm,
    mgf1: DigestAlgorithm,
    m_hash: &[u8],
    salt_len: PssSaltLen,
    mod_bits: usize,
    em: &mut [u8],
) -> Result<(), Error> {
    let h = reject_xof(alg)?;
    reject_xof(mgf1)?;
    if m_hash.len() != h {
        return Err(Error::InvalidLength);
    }
    let ms_bits = (mod_bits - 1) & 7;
    let (em_body, em_len) = if ms_bits == 0 {
        let (z, body) = em.split_at_mut_clamped(1);
        z.fill(0);
        let l = body.len();
        (body, l)
    } else {
        let l = em.len();
        (&mut *em, l)
    };
    if em_len < h + 2 {
        return Err(Error::InvalidLength);
    }
    let max = em_len - h - 2;
    let s_len = match salt_len {
        PssSaltLen::Digest => h,
        PssSaltLen::Max | PssSaltLen::Auto => max,
        PssSaltLen::AutoDigestMax => h.min(max),
        PssSaltLen::Len(n) => n,
    };
    if s_len > max {
        return Err(Error::InvalidLength);
    }
    let mut salt = SecretBuf::zeroed(s_len);
    crate::rand::bytes(&mut salt)?;
    let db_len = em_len - h - 1;
    let mut hh = [0u8; MAX_OUTPUT_LEN];
    let mut hs = Hasher::new(alg);
    hs.update(&[0u8; 8]);
    hs.update(m_hash);
    hs.update(&salt);
    hs.finalize_into(&mut hh)?;
    em_body.fill(0);
    let (db, tail) = em_body.split_at_mut_clamped(db_len);
    copy_at(tail, 0, prefix(&hh, h));
    copy_at(tail, h, &[0xbc]);
    copy_at(db, db_len - s_len - 1, &[0x01]);
    copy_at(db, db_len - s_len, &salt);
    mgf1_xor(mgf1, prefix(&hh, h), db)?;
    if ms_bits != 0
        && let Some(b) = db.first_mut()
    {
        *b &= 0xff >> (8 - ms_bits);
    }
    Ok(())
}

/// EMSA-PSS-VERIFY (port of `ossl_rsa_verify_PKCS1_PSS_mgf1`). Returns the
/// effective salt length.
pub(crate) fn pss_verify(
    alg: DigestAlgorithm,
    mgf1: DigestAlgorithm,
    m_hash: &[u8],
    salt_len: PssSaltLen,
    mod_bits: usize,
    em: &[u8],
) -> Result<usize, Error> {
    let fail = Error::VerificationFailed;
    let h = reject_xof(alg)?;
    reject_xof(mgf1)?;
    if m_hash.len() != h {
        return Err(Error::InvalidLength);
    }
    let ms_bits = (mod_bits - 1) & 7;
    let first = em.first().copied().ok_or(fail)?;
    if u32::from(first) & (0xffu32 << ms_bits) & 0xff != 0 {
        return Err(fail);
    }
    let em = if ms_bits == 0 {
        em.get(1..).ok_or(fail)?
    } else {
        em
    };
    let em_len = em.len();
    if em_len < h + 2 {
        return Err(fail);
    }
    let max = em_len - h - 2;
    let expected = match salt_len {
        PssSaltLen::Digest => Some(h),
        PssSaltLen::Max => Some(max),
        PssSaltLen::Auto | PssSaltLen::AutoDigestMax => None,
        PssSaltLen::Len(n) => Some(n),
    };
    if expected.is_some_and(|s| s > max) {
        return Err(fail);
    }
    if em.last() != Some(&0xbc) {
        return Err(fail);
    }
    let db_len = em_len - h - 1;
    let mut db = em.get(..db_len).ok_or(fail)?.to_vec();
    let hh = em.get(db_len..db_len + h).ok_or(fail)?;
    mgf1_xor(mgf1, hh, &mut db)?;
    if ms_bits != 0
        && let Some(b) = db.first_mut()
    {
        *b &= 0xff >> (8 - ms_bits);
    }
    let mut i = db.iter().take(db_len - 1).take_while(|&&b| b == 0).count();
    if db.get(i) != Some(&0x01) {
        return Err(fail);
    }
    i += 1;
    let s = db_len - i;
    if expected.is_some_and(|e| e != s) {
        return Err(fail);
    }
    let mut h2 = [0u8; MAX_OUTPUT_LEN];
    let mut hs = Hasher::new(alg);
    hs.update(&[0u8; 8]);
    hs.update(m_hash);
    hs.update(db.get(i..).unwrap_or(&[]));
    hs.finalize_into(&mut h2)?;
    if ct::eq(prefix(&h2, h), hh) {
        Ok(s)
    } else {
        Err(fail)
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn masks() {
        for (a, b) in [
            (0usize, 0usize),
            (0, 1),
            (1, 0),
            (5, 255),
            (255, 5),
            (222, 223),
        ] {
            assert_eq!(lt8(a, b), if a < b { 0xff } else { 0 });
        }
        for a in 0..=255u8 {
            assert_eq!(eq8(a, 0), if a == 0 { 0xff } else { 0 });
        }
    }

    /// Round trip at every message length, `out` exact or one byte short
    /// (failure), and `out` all zero after any failure.
    #[test]
    fn oaep_round_trip_and_failures() {
        let alg = DigestAlgorithm::Sha256;
        let k = 256;
        for len in 0..=k - 66 {
            let msg: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
            let mut em = vec![0u8; k];
            oaep_encode(alg, alg, b"L", &msg, &mut em).unwrap();
            let mut out = vec![0xaau8; len];
            assert_eq!(oaep_decode(alg, alg, b"L", &em, &mut out).unwrap(), len);
            assert_eq!(out, msg);
            if len > 0 {
                let mut short = vec![0xaau8; len - 1];
                assert!(oaep_decode(alg, alg, b"L", &em, &mut short).is_err());
                assert!(short.iter().all(|&b| b == 0));
            }
            let mut out = vec![0xaau8; k];
            assert!(oaep_decode(alg, alg, b"M", &em, &mut out).is_err());
            assert!(out.iter().all(|&b| b == 0));
            em[0] = 1;
            assert!(oaep_decode(alg, alg, b"L", &em, &mut out).is_err());
            assert!(out.iter().all(|&b| b == 0));
        }
    }
}
