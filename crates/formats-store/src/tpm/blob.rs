//! Sealed blob, version 1 (`docs/specs/formats-store.md` §1.6): strict
//! framing only, no cryptography.
//!
//! ```text
//! magic         4   "OTPM"
//! version       1   0x01
//! primary       1   0x01: ECC P-256 storage template, owner hierarchy
//! aead          1   0x01: AES-256-GCM
//! flags         1   bit 0: authorization value; bit 1: PCR policy
//! primary name 34   0x000B ‖ SHA-256(public area of the primary key)
//! pcrs          3   SHA-256 bank bitmap, zero without PCR policy
//! public        2 + n   TPMT_PUBLIC of the sealed key, fixed form
//! private       2 + n   TPM2B_PRIVATE contents, 1 to 1024 bytes
//! nonce        12
//! ciphertext    4 + n   ciphertext and tag, 17 to 2²⁰ + 16 bytes
//! ```
//!
//! Integers are big-endian. One byte string has one meaning: unknown
//! values, spare bits, inconsistent fields and trailing bytes are refused.
//!
//! Validation: tests of this module (truncations, every header byte,
//! bounds), `swtpm_tests`, fuzz target `fs-tpm`.

use super::error::TpmError;
use super::wire::{ALG_SHA256, Reader, check_sealed_public, put_sized};
use super::{MAX_SECRET_LEN, NAME_LEN, PcrSelection, PrimaryName};
use crate::Error;

/// Magic number.
const MAGIC: [u8; 4] = *b"OTPM";
/// Format version.
const VERSION: u8 = 1;
/// Primary key template: ECC P-256 storage key of the owner hierarchy.
const PRIMARY_ECC_P256: u8 = 1;
/// Payload encryption: AES-256-GCM.
const AEAD_AES_256_GCM: u8 = 1;
/// Flag: the sealed key has an authorization value.
const FLAG_AUTH: u8 = 1;
/// Flag: the sealed key is bound to PCR values.
const FLAG_PCRS: u8 = 2;
/// Bound of the private area.
const MAX_PRIVATE: usize = 1024;
/// AEAD nonce length.
pub(super) const NONCE_LEN: usize = 12;
/// AEAD tag length.
pub(super) const TAG_LEN: usize = 16;

/// Fixed bytes before the length of the public area.
const FIXED_LEN: usize = 8 + NAME_LEN + 3;
/// Largest public area of the sealed key (with a policy).
const MAX_PUBLIC: usize = 78;

/// Largest blob.
pub const MAX_BLOB_LEN: usize =
    FIXED_LEN + 2 + MAX_PUBLIC + 2 + MAX_PRIVATE + NONCE_LEN + 4 + MAX_SECRET_LEN + TAG_LEN;

/// Parsed blob (public data only: the secret is encrypted in it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedBlob<'a> {
    /// Authorization value required.
    pub(super) auth: bool,
    /// PCR policy.
    pub(super) pcrs: Option<PcrSelection>,
    /// Name of the primary key.
    pub(super) primary: PrimaryName,
    /// Public area of the sealed key.
    pub(super) public: &'a [u8],
    /// Private area of the sealed key, encrypted by the TPM.
    pub(super) private: &'a [u8],
    /// AEAD nonce.
    pub(super) nonce: [u8; NONCE_LEN],
    /// Everything before the ciphertext: authenticated data.
    pub(super) header: &'a [u8],
    /// Ciphertext and tag.
    pub(super) ciphertext: &'a [u8],
}

impl<'a> SealedBlob<'a> {
    /// Parses `data`, which must be exactly one blob.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedVersion`] for another version,
    /// [`TpmError::InvalidBlob`] for any other defect.
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        match data {
            [a, b, c, d, v, ..] if [*a, *b, *c, *d] == MAGIC && *v != VERSION => {
                Err(Error::UnsupportedVersion(u64::from(*v)))
            }
            _ => Self::read(data).ok_or(TpmError::InvalidBlob.into()),
        }
    }

    /// [`Self::parse`] without the kind of error.
    fn read(data: &'a [u8]) -> Option<Self> {
        let mut r = Reader::new(data);
        if *r.take(7)? != [&MAGIC[..], &[VERSION, PRIMARY_ECC_P256, AEAD_AES_256_GCM]].concat()[..]
        {
            return None;
        }
        let flags = r.u8()?;
        if flags & !(FLAG_AUTH | FLAG_PCRS) != 0 {
            return None;
        }
        let (auth, bound) = (flags & FLAG_AUTH != 0, flags & FLAG_PCRS != 0);
        let name: [u8; NAME_LEN] = r.array()?;
        name.starts_with(&ALG_SHA256.to_be_bytes()).then_some(())?;
        let pcrs = PcrSelection::from_bytes(r.array()?);
        (pcrs.is_some() == bound).then_some(())?;
        let public = r.sized(MAX_PUBLIC)?;
        check_sealed_public(public, auth, bound)?;
        let private = r.sized(MAX_PRIVATE)?;
        (!private.is_empty()).then_some(())?;
        let nonce = r.array()?;
        let len = usize::try_from(r.u32()?).ok()?;
        (len > TAG_LEN && len <= MAX_SECRET_LEN + TAG_LEN).then_some(())?;
        let ciphertext = r.take(len)?;
        r.finish()?;
        Some(Self {
            auth,
            pcrs,
            primary: PrimaryName(name),
            public,
            private,
            nonce,
            header: data.get(..data.len().checked_sub(len)?)?,
            ciphertext,
        })
    }

    /// Whether opening needs the authorization value given when sealing.
    #[must_use]
    pub const fn requires_auth(&self) -> bool {
        self.auth
    }

    /// PCRs whose values must be those of the sealing.
    #[must_use]
    pub const fn pcrs(&self) -> Option<PcrSelection> {
        self.pcrs
    }

    /// Name of the primary key of the TPM that sealed the blob. Not
    /// authenticated until the blob is opened.
    #[must_use]
    pub const fn primary_name(&self) -> PrimaryName {
        self.primary
    }
}

/// Header of a blob whose payload has `secret_len` bytes: everything up to
/// the ciphertext.
pub(super) fn header(
    auth: bool,
    pcrs: Option<PcrSelection>,
    primary: &PrimaryName,
    public: &[u8],
    private: &[u8],
    nonce: &[u8; NONCE_LEN],
    secret_len: usize,
) -> Result<Vec<u8>, Error> {
    let mut out = MAGIC.to_vec();
    let flags = if auth { FLAG_AUTH } else { 0 } | if pcrs.is_some() { FLAG_PCRS } else { 0 };
    out.extend_from_slice(&[VERSION, PRIMARY_ECC_P256, AEAD_AES_256_GCM, flags]);
    out.extend_from_slice(&primary.0);
    out.extend_from_slice(&pcrs.map_or([0; 3], PcrSelection::to_bytes));
    put_sized(&mut out, public)?;
    put_sized(&mut out, private)?;
    out.extend_from_slice(nonce);
    let len = secret_len
        .checked_add(TAG_LEN)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Error::TooLarge)?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::wire::sealed_public_prefix;
    use super::*;

    /// Well-formed blob with arbitrary contents.
    fn sample(auth: bool, pcrs: Option<PcrSelection>, private: usize, secret: usize) -> Vec<u8> {
        let mut public = sealed_public_prefix(auth, pcrs.map(|_| &[0x44; 32][..])).unwrap();
        put_sized(&mut public, &[0x55; 32]).unwrap();
        let mut name = [0x66; NAME_LEN];
        name[..2].copy_from_slice(&[0, 0x0B]);
        let name = PrimaryName(name);
        let private = vec![0x77; private];
        let mut b = header(auth, pcrs, &name, &public, &private, &[0x88; 12], secret).unwrap();
        b.extend(vec![0x99; secret + TAG_LEN]);
        b
    }

    #[test]
    fn layout_is_exact() {
        let b = sample(true, PcrSelection::new(&[7]), 3, 1);
        assert_eq!(b[..8], *b"OTPM\x01\x01\x01\x03");
        assert_eq!(b[8..10], [0, 0x0B]);
        assert_eq!(b[42..45], [0x80, 0, 0]);
        assert_eq!(b[45..47], [0, 78]);
        assert_eq!(b[125..130], [0, 3, 0x77, 0x77, 0x77]);
        assert_eq!(b[142..146], [0, 0, 0, 17]);
        assert_eq!(b.len(), 146 + 17);
        let p = SealedBlob::parse(&b).unwrap();
        assert!(p.requires_auth());
        assert_eq!(p.pcrs(), PcrSelection::new(&[7]));
        assert_eq!((p.header, p.ciphertext), (&b[..146], &b[146..]));
    }

    #[test]
    fn parsing_is_strict() {
        for pcrs in [None, PcrSelection::new(&[0, 23])] {
            for auth in [false, true] {
                let b = sample(auth, pcrs, 100, 32);
                assert!(SealedBlob::parse(&b).is_ok());
                for n in 0..b.len() {
                    assert!(SealedBlob::parse(&b[..n]).is_err(), "length {n}");
                }
                let mut long = b.clone();
                long.push(0);
                assert_eq!(SealedBlob::parse(&long), Err(TpmError::InvalidBlob.into()));
                // Magic, version, algorithms, flags.
                for (i, bit) in (0..8).flat_map(|i| (0..8).map(move |b| (i, b))) {
                    let mut bad = b.clone();
                    bad[i] ^= 1 << bit;
                    assert!(SealedBlob::parse(&bad).is_err(), "byte {i} bit {bit}");
                }
            }
        }
        let mut v2 = sample(false, None, 1, 1);
        v2[4] = 2;
        assert_eq!(SealedBlob::parse(&v2), Err(Error::UnsupportedVersion(2)));
    }

    #[test]
    fn sizes_are_bounded() {
        let ok = |private, secret| SealedBlob::parse(&sample(false, None, private, secret)).is_ok();
        assert!(ok(1, 1) && ok(1024, MAX_SECRET_LEN));
        assert!(!ok(0, 1) && !ok(1025, 1) && !ok(1, 0) && !ok(1, MAX_SECRET_LEN + 1));
        let largest = sample(true, PcrSelection::new(&[1]), 1024, MAX_SECRET_LEN);
        assert_eq!(largest.len(), MAX_BLOB_LEN);
        // Declared length larger than the data.
        let mut b = sample(false, None, 1, 1);
        let at = b.len() - 17 - 4;
        b[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(SealedBlob::parse(&b).is_err());
    }
}
