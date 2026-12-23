//! TLS derivations: `TLS13-KDF` (RFC 8446 §7.1) and the TLS 1.2 PRF
//! (RFC 5246 §5), the latter restored solely for the `tls-proto` hardened
//! TLS 1.2 profile (`docs/specs/decisions.md` §1.18): `P_SHA256` and
//! `P_SHA384` only (SHA-1, MD5 and the TLS 1.0/1.1 PRF stay refused), not
//! exposed through the C ABI (`TLS1-PRF` stays forbidden).
//!
//! Tests: `tests/kdf_oracles.rs` (`tls_kdfs_match_openssl`,
//! `tls12_prf_matches_openssl`).

use super::{HkdfPrk, hkdf_expand, hkdf_extract};
use crate::Error;
use crate::digest::{DigestAlgorithm, MAX_OUTPUT_LEN, hash};
use crate::mac::HmacAny;
use crate::secret::Wiped;
use crate::util::{copy_at, prefix};

/// TLS 1.3 HKDF-Expand-Label (`EXPAND_ONLY` mode of `TLS13-KDF`):
/// `HKDF-Expand(secret, HkdfLabel(len, prefix ‖ label, context), len)`.
/// For TLS 1.3, `prefix` is `b"tls13 "`.
///
/// # Errors
///
/// [`Error::InvalidLength`] if `prefix ‖ label` or `context` exceeds 255
/// bytes, or if `out` is empty or exceeds 255 × HashLen.
pub fn tls13_expand_label(
    alg: DigestAlgorithm,
    secret: &[u8],
    prefix_: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut info = [0u8; 514];
    let n = hkdf_label(out.len(), prefix_, label, context, &mut info)?;
    hkdf_expand(alg, secret, prefix(&info, n), out)
}

/// [`tls13_expand_label`] with a secret already keyed ([`HkdfPrk`]): same
/// output, without hashing the HMAC pad blocks again.
///
/// # Errors
///
/// As [`tls13_expand_label`].
pub fn tls13_expand_label_with(
    secret: &HkdfPrk,
    prefix_: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    crate::selftest::gate(crate::selftest::Family::Kdf)?;
    let mut info = [0u8; 514];
    let n = hkdf_label(out.len(), prefix_, label, context, &mut info)?;
    secret.expand(prefix(&info, n), out)
}

/// `HkdfLabel` (RFC 8446 §7.1) for an output of `len` bytes, written to
/// `info` (at most 2 + 1 + 255 + 1 + 255 bytes); returns its length.
fn hkdf_label(
    len: usize,
    prefix_: &[u8],
    label: &[u8],
    context: &[u8],
    info: &mut [u8; 514],
) -> Result<usize, Error> {
    let len = u16::try_from(len).map_err(|_| Error::InvalidLength)?;
    let label_len = u8::try_from(prefix_.len() + label.len()).map_err(|_| Error::InvalidLength)?;
    let ctx_len = u8::try_from(context.len()).map_err(|_| Error::InvalidLength)?;
    let mut at = copy_at(info, 0, &len.to_be_bytes());
    at += copy_at(info, at, &[label_len]);
    at += copy_at(info, at, prefix_);
    at += copy_at(info, at, label);
    at += copy_at(info, at, &[ctx_len]);
    at += copy_at(info, at, context);
    Ok(at)
}

/// TLS 1.3 extraction (`EXTRACT_ONLY` mode of `TLS13-KDF`), as in OpenSSL:
/// `key` absent ⇒ HashLen zeros; `salt` present ⇒ it is first replaced by
/// `Expand-Label(salt, prefix, label, Hash(""))` (the "derived" step of the
/// key schedule). Writes HashLen bytes to `out` and returns that length.
///
/// # Errors
///
/// [`Error::OutputTooSmall`] if `out` is too short; see also
/// [`tls13_expand_label`].
pub fn tls13_extract(
    alg: DigestAlgorithm,
    salt: Option<&[u8]>,
    key: Option<&[u8]>,
    prefix_: &[u8],
    label: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    if alg.is_xof() {
        return Err(Error::Unsupported);
    }
    let n = alg.output_len();
    let zeros = [0u8; MAX_OUTPUT_LEN];
    let mut derived = Wiped::new([0u8; MAX_OUTPUT_LEN]);
    let salt = match salt {
        Some(prev) => {
            let mut empty_hash = [0u8; MAX_OUTPUT_LEN];
            hash(alg, b"", &mut empty_hash)?;
            tls13_expand_label(
                alg,
                prev,
                prefix_,
                label,
                prefix(&empty_hash, n),
                crate::util::prefix_mut(&mut derived, n),
            )?;
            prefix(&derived, n)
        }
        None => prefix(&zeros, n),
    };

    hkdf_extract(alg, salt, key.unwrap_or(prefix(&zeros, n)), out)
}

/// TLS 1.2 PRF (RFC 5246 §5): `P_hash(secret, label ‖ seed)` written to
/// `out` (any length), with
/// `A(0) = label ‖ seed`, `A(i) = HMAC(secret, A(i-1))`,
/// output = `HMAC(secret, A(1) ‖ label ‖ seed) ‖ HMAC(secret, A(2) ‖ …) ‖ …`.
///
/// Intermediate values `A(i)` and each block are held in wiping guards; the
/// keyed HMAC context is computed once, then cloned.
///
/// # Errors
///
/// [`Error::Unsupported`] for a hash other than SHA-256 or SHA-384 (the only
/// ones allowed by the hardened profile, decisions.md §1.18).
pub fn tls12_prf(
    alg: DigestAlgorithm,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    crate::selftest::gate(crate::selftest::Family::Tls12Prf)?;
    if !matches!(alg, DigestAlgorithm::Sha256 | DigestAlgorithm::Sha384) {
        return Err(Error::Unsupported);
    }
    let n = alg.output_len();
    let keyed = HmacAny::new(alg, secret)?;
    // A(1) = HMAC(secret, label ‖ seed).
    let mut a = Wiped::new([0u8; MAX_OUTPUT_LEN]);
    let mut h = keyed.duplicate();
    h.update(label);
    h.update(seed);
    h.finalize_into(&mut a[..])?;
    let mut block = Wiped::new([0u8; MAX_OUTPUT_LEN]);
    for chunk in out.chunks_mut(n) {
        let mut h = keyed.duplicate();
        h.update(prefix(&a, n));
        h.update(label);
        h.update(seed);
        h.finalize_into(&mut block[..])?;
        chunk.copy_from_slice(prefix(&block, chunk.len()));
        let mut next = keyed.duplicate();
        next.update(prefix(&a, n));
        next.finalize_into(&mut a[..])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Common TLS 1.2 PRF test vector with SHA-256 (IETF TLS working group
    /// list), confirmed by `openssl kdf`.
    #[test]
    fn tls12_prf_sha256_vector() {
        let secret = [
            0x9b, 0xbe, 0x43, 0x6b, 0xa9, 0x40, 0xf0, 0x17, 0xb1, 0x76, 0x52, 0x84, 0x9a, 0x71,
            0xdb, 0x35,
        ];
        let seed = [
            0xa0, 0xba, 0x9f, 0x93, 0x6c, 0xda, 0x31, 0x18, 0x27, 0xa6, 0xf7, 0x96, 0xff, 0xd5,
            0x19, 0x8c,
        ];
        let mut out = [0u8; 100];
        tls12_prf(
            DigestAlgorithm::Sha256,
            &secret,
            b"test label",
            &seed,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out[..16],
            [
                0xe3, 0xf2, 0x29, 0xba, 0x72, 0x7b, 0xe1, 0x7b, 0x8d, 0x12, 0x26, 0x20, 0x55, 0x7c,
                0xd4, 0x53
            ]
        );
        assert_eq!(out[96..], [0x87, 0x34, 0x7b, 0x66]);
        assert!(tls12_prf(DigestAlgorithm::Sha512, &secret, b"x", &seed, &mut out).is_err());
    }
}
