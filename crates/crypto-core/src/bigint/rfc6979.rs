//! RFC 6979 deterministic nonces (DSA, ECDSA), port of
//! `ossl_gen_deterministic_nonce_rfc6979`.
//!
//! Validation: nonces identical to OpenSSL: `tests/ec_oracles.rs`
//! (`deterministic_ecdsa_is_identical_to_openssl`).

use super::{bit_len_vartime, from_be_bytes, lt_mask, sub_assign, to_be_bytes};
use crate::Error;
use crate::digest::DigestAlgorithm;
use crate::rand::HmacDrbg;
use crate::secret::{SecretBuf, SecretLimbs};

/// `bits2int`: the leading `qlen` bits of `input`.
pub(crate) fn bits2int(input: &[u8], qlen: usize, out: &mut [u64]) -> Result<(), Error> {
    let mut wide = SecretLimbs::zeroed(input.len().div_ceil(8) + 1);
    from_be_bytes(input, &mut wide)?;
    let blen = input.len() * 8;
    if blen > qlen {
        for _ in 0..blen - qlen {
            super::shr1(&mut wide, 0);
        }
    }
    out.fill(0);
    for (o, w) in out.iter_mut().zip(&wide) {
        *o = *w;
    }
    Ok(())
}

/// Computes `k` (RFC 6979 §3.2) for the subgroup of order `q` (limbs), the
/// private key `x` and the digest `digest` (computed with `alg`). Like
/// OpenSSL, `k ∈ [2, q − 1]`.
pub(crate) fn rfc6979_k(
    q: &[u64],
    x: &[u64],
    digest: &[u8],
    alg: DigestAlgorithm,
) -> Result<SecretLimbs, Error> {
    let qlen = bit_len_vartime(q);
    let rlen = qlen.div_ceil(8);
    let len = q.len();
    let mut entropy = SecretBuf::zeroed(rlen);
    to_be_bytes(x, &mut entropy)?;
    // bits2octets(h) = int2octets(bits2int(h) mod q).
    let mut z = SecretLimbs::zeroed(len);
    bits2int(digest, qlen, &mut z)?;
    let mut t = z.clone();
    let borrow = sub_assign(&mut t, q);
    super::select(&mut z, &t, !super::mask_bit(borrow));
    let mut nonce = SecretBuf::zeroed(rlen);
    to_be_bytes(&z, &mut nonce)?;
    let mut drbg = HmacDrbg::new_unchecked(alg, &entropy, &nonce, &[])?;
    let mut tbuf = SecretBuf::zeroed(rlen);
    let mut k = SecretLimbs::zeroed(len);
    loop {
        drbg.generate_unbounded(&mut tbuf, &[])?;
        bits2int(&tbuf, qlen, &mut k)?;
        if lt_mask(&k, &[2]) == 0 && lt_mask(&k, q) != 0 {
            return Ok(k);
        }
    }
}
