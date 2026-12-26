//! ASN.1 object identifiers (X.660, X.690 §8.19 encoding).
//!
//! - [`ObjectIdentifier`]: borrowed view over the DER content of a read OID,
//!   validated (non-empty, minimal and complete sub-identifiers).
//! - [`Oid`]: constant OID, encoded **at compile time** from its dotted
//!   form ([`Oid::from_dotted`]): the table contains no byte
//!   copied by hand.
//! - [`REGISTRY`]: OpenSSL short and long names (`OBJ_nid2sn`,
//!   `OBJ_nid2ln`), which fix observable bytes (`asn1parse`,
//!   `-text`, names accepted on the command line).
//!
//! Arcs are not limited to 64 bits (`2.25.<UUID>` OIDs of 128 bits
//! and more): decimal display and dotted-form parsing go through
//! a small arbitrary-precision decimal arithmetic, like OpenSSL's
//! `OBJ_obj2txt` (which uses a `BIGNUM`).
//!
//! Validation: module tests; `tests/der_oracles.rs`
//! (`registry_matches_openssl`: encoding and names of every entry compared
//! with `openssl asn1parse -genstr OID:…`).

use core::fmt;

use crate::der::{Encode, Tag, Writer, tlv_len};
use crate::{Asn1Error, Error};

/// Maximum content size of a constant [`Oid`].
pub const MAX_CONST_OID_LEN: usize = 24;

/// OID read from DER: validated, borrowed content.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectIdentifier<'a>(&'a [u8]);

impl<'a> ObjectIdentifier<'a> {
    /// Validates the DER content of an OID.
    ///
    /// # Errors
    ///
    /// [`Asn1Error::InvalidOid`]: empty content, sub-identifier
    /// starting with `0x80` (non-minimal) or last byte with the
    /// continuation bit set.
    pub fn from_content(bytes: &'a [u8]) -> Result<Self, Asn1Error> {
        let complete = bytes.last().is_some_and(|b| b & 0x80 == 0);
        // A 0x80 byte cannot open a sub-identifier.
        let mut start = true;
        let mut minimal = true;
        for &b in bytes {
            if start && b == 0x80 {
                minimal = false;
            }
            start = b & 0x80 == 0;
        }
        if complete && minimal {
            Ok(Self(bytes))
        } else {
            Err(Asn1Error::InvalidOid)
        }
    }

    /// DER content (without header).
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Matching registry entry, if any.
    #[must_use]
    pub fn info(&self) -> Option<&'static OidInfo> {
        lookup(*self)
    }
}

impl PartialEq<Oid> for ObjectIdentifier<'_> {
    fn eq(&self, other: &Oid) -> bool {
        self.0 == other.as_bytes()
    }
}

/// Largest OID content (bytes) rendered in full by `Display`: OpenSSL's
/// own `OBJ_obj2txt` limit (586 bytes). Beyond it, only the arcs that
/// fit in this many bytes are rendered, followed by `.…`: the decimal
/// conversion is quadratic in the arc length, and OIDs come from
/// untrusted input.
pub const MAX_DISPLAY_OID_LEN: usize = 586;

impl<'a> ObjectIdentifier<'a> {
    /// Writes the dotted form of the whole arcs contained in the first
    /// `max` content bytes, then `.…` if arcs were left out.
    fn write_dotted(&self, f: &mut impl fmt::Write, max: usize) -> fmt::Result {
        let mut first = true;
        let mut used = 0usize;
        for sub in self.0.split_inclusive(|b| b & 0x80 == 0) {
            used = used.saturating_add(sub.len());
            if used > max {
                if first {
                    // The first arc alone is too long: its value is
                    // ≥ 80, hence first arc 2.
                    f.write_str("2")?;
                }
                return f.write_str(".…");
            }
            let mut d = Decimal::zero();
            for &b in sub {
                d.mul_add(128, u32::from(b & 0x7F));
            }
            if first {
                // First sub-identifier = 40·X + Y (X ∈ {0, 1, 2}).
                let x = if d.lt_small(40) {
                    0
                } else if d.lt_small(80) {
                    1
                } else {
                    2
                };
                d.sub_small(40 * x);
                write!(f, "{x}.{d}")?;
                first = false;
            } else {
                write!(f, ".{d}")?;
            }
        }
        Ok(())
    }

    /// Name submitted to `crypto_core::policy::check_name` for an OID read
    /// from untrusted input: dotted form of the arcs held in the first
    /// [`MAX_CONST_OID_LEN`] bytes (`.…` beyond). Every proscribed OID
    /// of the policy, exact or prefix, fits in that many bytes, so the
    /// verdict is the one of the full dotted form, at bounded cost.
    pub(crate) fn policy_name(&self) -> String {
        let mut s = String::new();
        // Writing into a `String` cannot fail.
        let _ = self.write_dotted(&mut s, MAX_CONST_OID_LEN);
        s
    }

    /// `crypto_core::policy::check_name` on [`Self::policy_name`].
    pub(crate) fn check_policy(&self) -> Result<(), crate::Error> {
        crypto_core::policy::check_name(&self.policy_name())?;
        Ok(())
    }
}

impl fmt::Display for ObjectIdentifier<'_> {
    /// Dotted form; contents longer than [`MAX_DISPLAY_OID_LEN`] are
    /// truncated (whole arcs, then `.…`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_dotted(f, MAX_DISPLAY_OID_LEN)
    }
}

impl fmt::Debug for ObjectIdentifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectIdentifier({self})")
    }
}

impl Encode for ObjectIdentifier<'_> {
    fn encoded_len(&self) -> Result<usize, Error> {
        tlv_len(self.0.len())
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.header(Tag::OID, self.0.len())?;
        w.bytes(self.0)
    }
}

/// Constant OID, encoded at compile time.
#[derive(Clone, Copy)]
pub struct Oid {
    /// DER content, padded with zeros.
    bytes: [u8; MAX_CONST_OID_LEN],
    /// Useful length (0: invalid dotted form, see the
    /// `registry_is_well_formed` test).
    len: u8,
}

impl Oid {
    /// OID from a read (validated) DER content, if it fits in
    /// [`MAX_CONST_OID_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Asn1`] ([`Asn1Error::InvalidOid`]) for invalid
    /// or too long content.
    pub fn from_der_content(content: &[u8]) -> Result<Self, crate::Error> {
        let bad = crate::Error::asn1(Asn1Error::InvalidOid, 0);
        ObjectIdentifier::from_content(content).map_err(|_| bad)?;
        let mut bytes = [0u8; MAX_CONST_OID_LEN];
        bytes
            .get_mut(..content.len())
            .ok_or(bad)?
            .copy_from_slice(content);
        Ok(Self {
            bytes,
            len: u8::try_from(content.len()).map_err(|_| bad)?,
        })
    }

    /// Encodes a dotted form at compile time (arcs ≤ `u128::MAX`, enough
    /// for `2.25.<UUID>` arcs).
    ///
    /// Intended for constants: an invalid form gives an empty OID (which
    /// the registry tests detect), never a panic. Indexing
    /// is explicitly bounded before each access.
    #[must_use]
    #[allow(clippy::indexing_slicing)]
    pub const fn from_dotted(s: &str) -> Self {
        const INVALID: Oid = Oid {
            bytes: [0; MAX_CONST_OID_LEN],
            len: 0,
        };
        let s = s.as_bytes();
        let mut out = [0u8; MAX_CONST_OID_LEN];
        let mut len = 0usize;
        let mut i = 0usize;
        let mut arc_index = 0usize;
        let mut first = 0u128;
        while i <= s.len() {
            // Reading of a decimal arc.
            let mut v: u128 = 0;
            let mut digits = 0;
            while i < s.len() && s[i] != b'.' {
                let c = s[i];
                if !c.is_ascii_digit() {
                    return INVALID;
                }
                v = match v.checked_mul(10) {
                    Some(x) => match x.checked_add((c - b'0') as u128) {
                        Some(y) => y,
                        None => return INVALID,
                    },
                    None => return INVALID,
                };
                digits += 1;
                i += 1;
            }
            if digits == 0 {
                return INVALID;
            }
            i += 1; // skip the dot (or go past the end)
            let sub = if arc_index == 0 {
                if v > 2 {
                    return INVALID;
                }
                first = v;
                arc_index = 1;
                continue;
            } else if arc_index == 1 {
                if first < 2 && v >= 40 {
                    return INVALID;
                }
                match (first * 40).checked_add(v) {
                    Some(x) => x,
                    None => return INVALID,
                }
            } else {
                v
            };
            arc_index += 1;
            // Base 128, most significant groups first.
            let mut groups = 1;
            while groups < 19 && (sub >> (7 * groups)) != 0 {
                groups += 1;
            }
            if len + groups > MAX_CONST_OID_LEN {
                return INVALID;
            }
            let mut g = groups;
            while g > 0 {
                g -= 1;
                let cont = if g == 0 { 0 } else { 0x80 };
                out[len] = ((sub >> (7 * g)) & 0x7F) as u8 | cont;
                len += 1;
            }
        }
        if arc_index < 2 {
            return INVALID;
        }
        Oid {
            bytes: out,
            len: len as u8,
        }
    }

    /// DER content (empty if the dotted form was invalid).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Borrowed view.
    #[must_use]
    pub fn as_oid(&self) -> ObjectIdentifier<'_> {
        ObjectIdentifier(self.as_bytes())
    }
}

impl PartialEq for Oid {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Oid {}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({})", self.as_oid())
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.as_oid(), f)
    }
}

impl Encode for Oid {
    fn encoded_len(&self) -> Result<usize, Error> {
        self.as_oid().encoded_len()
    }
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.as_oid().encode(w)
    }
}

/// Encodes an arbitrary dotted form (arcs of arbitrary size) as
/// DER content.
///
/// # Errors
///
/// [`Asn1Error::InvalidOid`] (position 0): non-decimal character, empty
/// arc, fewer than two arcs, first arc > 2, or second arc ≥ 40 under 0 / 1.
pub fn encode_dotted(s: &str) -> Result<Vec<u8>, Error> {
    let bad = Error::asn1(Asn1Error::InvalidOid, 0);
    let arcs: Vec<&str> = s.split('.').collect();
    if arcs.len() < 2
        || arcs
            .iter()
            .any(|a| a.is_empty() || !a.bytes().all(|c| c.is_ascii_digit()))
    {
        return Err(bad);
    }
    let mut out = Vec::new();
    let mut iter = arcs.iter();
    let x = match iter.next().copied() {
        Some("0") => 0u32,
        Some("1") => 1,
        Some("2") => 2,
        _ => return Err(bad),
    };
    for (k, arc) in iter.enumerate() {
        let mut d = Decimal::parse(arc);
        if k == 0 {
            if x < 2 && !d.lt_small(40) {
                return Err(bad);
            }
            d.add_small(40 * x);
        }
        d.push_base128(&mut out);
    }
    Ok(out)
}

/// Arbitrary-precision non-negative decimal integer (base 10⁹ digits,
/// least significant first): just what is needed for OID arcs.
struct Decimal(Vec<u32>);

impl Decimal {
    /// Base of the "digits".
    const BASE: u64 = 1_000_000_000;

    /// Zero.
    fn zero() -> Self {
        Self(vec![0])
    }

    /// Parses an already validated decimal string.
    fn parse(s: &str) -> Self {
        let mut d = Self::zero();
        for c in s.bytes() {
            d.mul_add(10, u32::from(c.wrapping_sub(b'0')));
        }
        d
    }

    /// `self = self·m + a`.
    fn mul_add(&mut self, m: u32, a: u32) {
        let mut carry = u64::from(a);
        for limb in &mut self.0 {
            let t = u64::from(*limb) * u64::from(m) + carry;
            *limb = (t % Self::BASE) as u32;
            carry = t / Self::BASE;
        }
        while carry > 0 {
            self.0.push((carry % Self::BASE) as u32);
            carry /= Self::BASE;
        }
    }

    /// `self += a`.
    fn add_small(&mut self, a: u32) {
        self.mul_add(1, a);
    }

    /// `self -= a` (assumed ≤ self, a < BASE).
    fn sub_small(&mut self, a: u32) {
        let mut borrow = u64::from(a);
        for limb in &mut self.0 {
            let l = u64::from(*limb);
            if l >= borrow {
                *limb = (l - borrow) as u32;
                return;
            }
            *limb = (l + Self::BASE - borrow) as u32;
            borrow = 1;
        }
    }

    /// True if `self < a`.
    fn lt_small(&self, a: u32) -> bool {
        self.0.iter().skip(1).all(|&l| l == 0) && self.0.first().is_some_and(|&l| l < a)
    }

    /// Divides by `m` and returns the remainder.
    fn divmod(&mut self, m: u32) -> u32 {
        let mut rem = 0u64;
        for limb in self.0.iter_mut().rev() {
            let cur = rem * Self::BASE + u64::from(*limb);
            *limb = (cur / u64::from(m)) as u32;
            rem = cur % u64::from(m);
        }
        rem as u32
    }

    /// True if zero.
    fn is_zero(&self) -> bool {
        self.0.iter().all(|&l| l == 0)
    }

    /// Appends the base-128 encoding (continuation bit) to `out`.
    fn push_base128(mut self, out: &mut Vec<u8>) {
        let mut groups = vec![self.divmod(128) as u8];
        while !self.is_zero() {
            groups.push(self.divmod(128) as u8 | 0x80);
        }
        out.extend(groups.iter().rev());
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut limbs = self.0.iter().rev().skip_while(|&&l| l == 0);
        match limbs.next() {
            None => f.write_str("0"),
            Some(top) => {
                write!(f, "{top}")?;
                limbs.try_for_each(|l| write!(f, "{l:09}"))
            }
        }
    }
}

/// Registry entry: OID and OpenSSL names.
#[derive(Debug)]
pub struct OidInfo {
    /// OID.
    pub oid: Oid,
    /// Short name (`OBJ_nid2sn`).
    pub short_name: &'static str,
    /// Long name (`OBJ_nid2ln`), shown by `asn1parse` and `-text`.
    pub long_name: &'static str,
}

/// Declares the OID constants and the [`REGISTRY`] table in one go.
macro_rules! registry {
    ($( $(#[$doc:meta])* $name:ident = $dotted:literal, $sn:literal, $ln:literal; )*) => {
        $( $(#[$doc])* pub const $name: Oid = Oid::from_dotted($dotted); )*

        /// Table of known OIDs, with their OpenSSL names.
        pub static REGISTRY: &[OidInfo] = &[
            $( OidInfo { oid: $name, short_name: $sn, long_name: $ln }, )*
        ];
    };
}

registry! {
    // --- RSA public keys and signatures (RFC 8017) -------------------------
    /// `rsaEncryption`.
    RSA_ENCRYPTION = "1.2.840.113549.1.1.1", "rsaEncryption", "rsaEncryption";
    /// `id-RSAES-OAEP`.
    RSAES_OAEP = "1.2.840.113549.1.1.7", "RSAES-OAEP", "rsaesOaep";
    /// `id-mgf1`.
    MGF1 = "1.2.840.113549.1.1.8", "MGF1", "mgf1";
    /// `id-RSASSA-PSS`.
    RSASSA_PSS = "1.2.840.113549.1.1.10", "RSASSA-PSS", "rsassaPss";
    /// `sha1WithRSAEncryption` (recognised in order to be refused, §1.9).
    SHA1_WITH_RSA = "1.2.840.113549.1.1.5", "RSA-SHA1", "sha1WithRSAEncryption";
    /// `sha256WithRSAEncryption`.
    SHA256_WITH_RSA = "1.2.840.113549.1.1.11", "RSA-SHA256", "sha256WithRSAEncryption";
    /// `sha384WithRSAEncryption`.
    SHA384_WITH_RSA = "1.2.840.113549.1.1.12", "RSA-SHA384", "sha384WithRSAEncryption";
    /// `sha512WithRSAEncryption`.
    SHA512_WITH_RSA = "1.2.840.113549.1.1.13", "RSA-SHA512", "sha512WithRSAEncryption";
    /// `sha224WithRSAEncryption`.
    SHA224_WITH_RSA = "1.2.840.113549.1.1.14", "RSA-SHA224", "sha224WithRSAEncryption";

    // --- Elliptic curves (RFC 5480, SEC 2, RFC 5639) -----------------------
    /// `id-ecPublicKey`.
    EC_PUBLIC_KEY = "1.2.840.10045.2.1", "id-ecPublicKey", "id-ecPublicKey";
    /// `ecdsa-with-SHA1` (recognised in order to be refused, §1.9).
    ECDSA_WITH_SHA1 = "1.2.840.10045.4.1", "ecdsa-with-SHA1", "ecdsa-with-SHA1";
    /// `ecdsa-with-SHA224`.
    ECDSA_WITH_SHA224 = "1.2.840.10045.4.3.1", "ecdsa-with-SHA224", "ecdsa-with-SHA224";
    /// `ecdsa-with-SHA256`.
    ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2", "ecdsa-with-SHA256", "ecdsa-with-SHA256";
    /// `ecdsa-with-SHA384`.
    ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3", "ecdsa-with-SHA384", "ecdsa-with-SHA384";
    /// `ecdsa-with-SHA512`.
    ECDSA_WITH_SHA512 = "1.2.840.10045.4.3.4", "ecdsa-with-SHA512", "ecdsa-with-SHA512";
    /// P-256.
    PRIME256V1 = "1.2.840.10045.3.1.7", "prime256v1", "prime256v1";
    /// P-224.
    SECP224R1 = "1.3.132.0.33", "secp224r1", "secp224r1";
    /// P-384.
    SECP384R1 = "1.3.132.0.34", "secp384r1", "secp384r1";
    /// P-521.
    SECP521R1 = "1.3.132.0.35", "secp521r1", "secp521r1";
    /// secp256k1.
    SECP256K1 = "1.3.132.0.10", "secp256k1", "secp256k1";
    /// brainpoolP256r1.
    BRAINPOOL_P256R1 = "1.3.36.3.3.2.8.1.1.7", "brainpoolP256r1", "brainpoolP256r1";
    /// brainpoolP384r1.
    BRAINPOOL_P384R1 = "1.3.36.3.3.2.8.1.1.11", "brainpoolP384r1", "brainpoolP384r1";
    /// brainpoolP512r1.
    BRAINPOOL_P512R1 = "1.3.36.3.3.2.8.1.1.13", "brainpoolP512r1", "brainpoolP512r1";
    /// SM2 (GB/T 32918).
    SM2 = "1.2.156.10197.1.301", "SM2", "sm2";

    // --- Montgomery / Edwards (RFC 8410) -----------------------------------
    /// X25519.
    X25519 = "1.3.101.110", "X25519", "X25519";
    /// X448.
    X448 = "1.3.101.111", "X448", "X448";
    /// Ed25519.
    ED25519 = "1.3.101.112", "ED25519", "ED25519";
    /// Ed448.
    ED448 = "1.3.101.113", "ED448", "ED448";

    // --- Finite-field Diffie-Hellman ---------------------------------------
    /// PKCS#3 `dhKeyAgreement`.
    DH_KEY_AGREEMENT = "1.2.840.113549.1.3.1", "dhKeyAgreement", "dhKeyAgreement";
    /// X9.42 `dhpublicnumber`.
    DH_PUBLIC_NUMBER = "1.2.840.10046.2.1", "X9.42 DH", "X9.42 DH";

    /// DSA (FIPS 186-4): recognised in order to be **refused** (§1.9).
    DSA = "1.2.840.10040.4.1", "DSA", "dsaEncryption";

    // --- Post-quantum (FIPS 203 / 204 / 205) --------------------------------
    /// ML-KEM-512.
    ML_KEM_512 = "2.16.840.1.101.3.4.4.1", "id-alg-ml-kem-512", "ML-KEM-512";
    /// ML-KEM-768.
    ML_KEM_768 = "2.16.840.1.101.3.4.4.2", "id-alg-ml-kem-768", "ML-KEM-768";
    /// ML-KEM-1024.
    ML_KEM_1024 = "2.16.840.1.101.3.4.4.3", "id-alg-ml-kem-1024", "ML-KEM-1024";
    /// ML-DSA-44.
    ML_DSA_44 = "2.16.840.1.101.3.4.3.17", "id-ml-dsa-44", "ML-DSA-44";
    /// ML-DSA-65.
    ML_DSA_65 = "2.16.840.1.101.3.4.3.18", "id-ml-dsa-65", "ML-DSA-65";
    /// ML-DSA-87.
    ML_DSA_87 = "2.16.840.1.101.3.4.3.19", "id-ml-dsa-87", "ML-DSA-87";
    /// SLH-DSA-SHA2-128s.
    SLH_DSA_SHA2_128S = "2.16.840.1.101.3.4.3.20", "id-slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s";
    /// SLH-DSA-SHA2-128f.
    SLH_DSA_SHA2_128F = "2.16.840.1.101.3.4.3.21", "id-slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f";
    /// SLH-DSA-SHA2-192s.
    SLH_DSA_SHA2_192S = "2.16.840.1.101.3.4.3.22", "id-slh-dsa-sha2-192s", "SLH-DSA-SHA2-192s";
    /// SLH-DSA-SHA2-192f.
    SLH_DSA_SHA2_192F = "2.16.840.1.101.3.4.3.23", "id-slh-dsa-sha2-192f", "SLH-DSA-SHA2-192f";
    /// SLH-DSA-SHA2-256s.
    SLH_DSA_SHA2_256S = "2.16.840.1.101.3.4.3.24", "id-slh-dsa-sha2-256s", "SLH-DSA-SHA2-256s";
    /// SLH-DSA-SHA2-256f.
    SLH_DSA_SHA2_256F = "2.16.840.1.101.3.4.3.25", "id-slh-dsa-sha2-256f", "SLH-DSA-SHA2-256f";
    /// SLH-DSA-SHAKE-128s.
    SLH_DSA_SHAKE_128S = "2.16.840.1.101.3.4.3.26", "id-slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s";
    /// SLH-DSA-SHAKE-128f.
    SLH_DSA_SHAKE_128F = "2.16.840.1.101.3.4.3.27", "id-slh-dsa-shake-128f", "SLH-DSA-SHAKE-128f";
    /// SLH-DSA-SHAKE-192s.
    SLH_DSA_SHAKE_192S = "2.16.840.1.101.3.4.3.28", "id-slh-dsa-shake-192s", "SLH-DSA-SHAKE-192s";
    /// SLH-DSA-SHAKE-192f.
    SLH_DSA_SHAKE_192F = "2.16.840.1.101.3.4.3.29", "id-slh-dsa-shake-192f", "SLH-DSA-SHAKE-192f";
    /// SLH-DSA-SHAKE-256s.
    SLH_DSA_SHAKE_256S = "2.16.840.1.101.3.4.3.30", "id-slh-dsa-shake-256s", "SLH-DSA-SHAKE-256s";
    /// SLH-DSA-SHAKE-256f.
    SLH_DSA_SHAKE_256F = "2.16.840.1.101.3.4.3.31", "id-slh-dsa-shake-256f", "SLH-DSA-SHAKE-256f";
    /// `id-alg-hss-lms-hashsig` (RFC 9708, RFC 9802 §4.1): HSS / LMS public
    /// keys and signatures (verification only, decisions.md §1.35).
    HSS_LMS_HASHSIG = "1.2.840.113549.1.9.16.3.17", "id-alg-hss-lms-hashsig", "id-alg-hss-lms-hashsig";

    // --- Signatures with SHA-3 (NIST CSOR) -----------------------------------
    /// ECDSA with SHA3-224.
    ECDSA_WITH_SHA3_224 = "2.16.840.1.101.3.4.3.9", "id-ecdsa-with-sha3-224", "ecdsa_with_SHA3-224";
    /// ECDSA with SHA3-256.
    ECDSA_WITH_SHA3_256 = "2.16.840.1.101.3.4.3.10", "id-ecdsa-with-sha3-256", "ecdsa_with_SHA3-256";
    /// ECDSA with SHA3-384.
    ECDSA_WITH_SHA3_384 = "2.16.840.1.101.3.4.3.11", "id-ecdsa-with-sha3-384", "ecdsa_with_SHA3-384";
    /// ECDSA with SHA3-512.
    ECDSA_WITH_SHA3_512 = "2.16.840.1.101.3.4.3.12", "id-ecdsa-with-sha3-512", "ecdsa_with_SHA3-512";
    /// RSA PKCS#1 v1.5 with SHA3-224.
    RSA_WITH_SHA3_224 = "2.16.840.1.101.3.4.3.13", "id-rsassa-pkcs1-v1_5-with-sha3-224", "RSA-SHA3-224";
    /// RSA PKCS#1 v1.5 with SHA3-256.
    RSA_WITH_SHA3_256 = "2.16.840.1.101.3.4.3.14", "id-rsassa-pkcs1-v1_5-with-sha3-256", "RSA-SHA3-256";
    /// RSA PKCS#1 v1.5 with SHA3-384.
    RSA_WITH_SHA3_384 = "2.16.840.1.101.3.4.3.15", "id-rsassa-pkcs1-v1_5-with-sha3-384", "RSA-SHA3-384";
    /// RSA PKCS#1 v1.5 with SHA3-512.
    RSA_WITH_SHA3_512 = "2.16.840.1.101.3.4.3.16", "id-rsassa-pkcs1-v1_5-with-sha3-512", "RSA-SHA3-512";

    // --- Hashing (FIPS 180-4, FIPS 202) -------------------------------------
    /// SHA-1 (identifiers and HMAC only, §1.9).
    SHA1 = "1.3.14.3.2.26", "SHA1", "sha1";
    /// SHA-256.
    SHA256 = "2.16.840.1.101.3.4.2.1", "SHA256", "sha256";
    /// SHA-384.
    SHA384 = "2.16.840.1.101.3.4.2.2", "SHA384", "sha384";
    /// SHA-512.
    SHA512 = "2.16.840.1.101.3.4.2.3", "SHA512", "sha512";
    /// SHA-224.
    SHA224 = "2.16.840.1.101.3.4.2.4", "SHA224", "sha224";
    /// SHA-512/224.
    SHA512_224 = "2.16.840.1.101.3.4.2.5", "SHA512-224", "sha512-224";
    /// SHA-512/256.
    SHA512_256 = "2.16.840.1.101.3.4.2.6", "SHA512-256", "sha512-256";
    /// SHA3-224.
    SHA3_224 = "2.16.840.1.101.3.4.2.7", "SHA3-224", "sha3-224";
    /// SHA3-256.
    SHA3_256 = "2.16.840.1.101.3.4.2.8", "SHA3-256", "sha3-256";
    /// SHA3-384.
    SHA3_384 = "2.16.840.1.101.3.4.2.9", "SHA3-384", "sha3-384";
    /// SHA3-512.
    SHA3_512 = "2.16.840.1.101.3.4.2.10", "SHA3-512", "sha3-512";
    /// SHAKE128.
    SHAKE128 = "2.16.840.1.101.3.4.2.11", "SHAKE128", "shake128";
    /// SHAKE256.
    SHAKE256 = "2.16.840.1.101.3.4.2.12", "SHAKE256", "shake256";

    // --- HMAC (RFC 8018 appendix B.1) ----------------------------------------
    /// HMAC-SHA1.
    HMAC_WITH_SHA1 = "1.2.840.113549.2.7", "hmacWithSHA1", "hmacWithSHA1";
    /// HMAC-SHA224.
    HMAC_WITH_SHA224 = "1.2.840.113549.2.8", "hmacWithSHA224", "hmacWithSHA224";
    /// HMAC-SHA256.
    HMAC_WITH_SHA256 = "1.2.840.113549.2.9", "hmacWithSHA256", "hmacWithSHA256";
    /// HMAC-SHA384.
    HMAC_WITH_SHA384 = "1.2.840.113549.2.10", "hmacWithSHA384", "hmacWithSHA384";
    /// HMAC-SHA512.
    HMAC_WITH_SHA512 = "1.2.840.113549.2.11", "hmacWithSHA512", "hmacWithSHA512";
    /// HMAC-SHA512/224.
    HMAC_WITH_SHA512_224 = "1.2.840.113549.2.12", "hmacWithSHA512-224", "hmacWithSHA512-224";
    /// HMAC-SHA512/256.
    HMAC_WITH_SHA512_256 = "1.2.840.113549.2.13", "hmacWithSHA512-256", "hmacWithSHA512-256";

    // --- Password-based encryption (RFC 8018, RFC 7914, RFC 9579) ------------
    /// PBKDF2.
    PBKDF2 = "1.2.840.113549.1.5.12", "PBKDF2", "PBKDF2";
    /// PBES2.
    PBES2 = "1.2.840.113549.1.5.13", "PBES2", "PBES2";
    /// PBMAC1.
    PBMAC1 = "1.2.840.113549.1.5.14", "PBMAC1", "PBMAC1";
    /// scrypt.
    SCRYPT = "1.3.6.1.4.1.11591.4.11", "id-scrypt", "scrypt";

    // --- AES (NIST CSOR) -------------------------------------------------------
    /// AES-128-CBC.
    AES_128_CBC = "2.16.840.1.101.3.4.1.2", "AES-128-CBC", "aes-128-cbc";
    /// AES-128-GCM.
    AES_128_GCM = "2.16.840.1.101.3.4.1.6", "id-aes128-GCM", "aes-128-gcm";
    /// AES-192-CBC.
    AES_192_CBC = "2.16.840.1.101.3.4.1.22", "AES-192-CBC", "aes-192-cbc";
    /// AES-192-GCM.
    AES_192_GCM = "2.16.840.1.101.3.4.1.26", "id-aes192-GCM", "aes-192-gcm";
    /// AES-256-CBC.
    AES_256_CBC = "2.16.840.1.101.3.4.1.42", "AES-256-CBC", "aes-256-cbc";
    /// AES-256-GCM.
    AES_256_GCM = "2.16.840.1.101.3.4.1.46", "id-aes256-GCM", "aes-256-gcm";

    // --- Camellia, ARIA, SM4 in CBC (RFC 3657, RFC 5794, GB/T 32907) ---------
    /// Camellia-128-CBC.
    CAMELLIA_128_CBC = "1.2.392.200011.61.1.1.1.2", "CAMELLIA-128-CBC", "camellia-128-cbc";
    /// Camellia-192-CBC.
    CAMELLIA_192_CBC = "1.2.392.200011.61.1.1.1.3", "CAMELLIA-192-CBC", "camellia-192-cbc";
    /// Camellia-256-CBC.
    CAMELLIA_256_CBC = "1.2.392.200011.61.1.1.1.4", "CAMELLIA-256-CBC", "camellia-256-cbc";
    /// ARIA-128-CBC.
    ARIA_128_CBC = "1.2.410.200046.1.1.2", "ARIA-128-CBC", "aria-128-cbc";
    /// ARIA-192-CBC.
    ARIA_192_CBC = "1.2.410.200046.1.1.7", "ARIA-192-CBC", "aria-192-cbc";
    /// ARIA-256-CBC.
    ARIA_256_CBC = "1.2.410.200046.1.1.12", "ARIA-256-CBC", "aria-256-cbc";
    /// SM4-CBC.
    SM4_CBC = "1.2.156.10197.1.104.2", "SM4-CBC", "sm4-cbc";

    // --- PKCS#7 / CMS (RFC 5652) ----------------------------------------------
    /// `id-data`.
    PKCS7_DATA = "1.2.840.113549.1.7.1", "pkcs7-data", "pkcs7-data";
    /// `id-signedData`.
    PKCS7_SIGNED_DATA = "1.2.840.113549.1.7.2", "pkcs7-signedData", "pkcs7-signedData";
    /// `id-envelopedData`.
    PKCS7_ENVELOPED_DATA = "1.2.840.113549.1.7.3", "pkcs7-envelopedData", "pkcs7-envelopedData";
    /// `id-digestedData`.
    PKCS7_DIGESTED_DATA = "1.2.840.113549.1.7.5", "pkcs7-digestData", "pkcs7-digestData";
    /// `id-encryptedData`.
    PKCS7_ENCRYPTED_DATA = "1.2.840.113549.1.7.6", "pkcs7-encryptedData", "pkcs7-encryptedData";

    /// `id-signedAndEnvelopedData` (PKCS#7 v1.5, RFC 2315 §11).
    PKCS7_SIGNED_AND_ENVELOPED_DATA = "1.2.840.113549.1.7.4", "pkcs7-signedAndEnvelopedData", "pkcs7-signedAndEnvelopedData";
    /// `id-ct-receipt` (RFC 2634).
    RECEIPT = "1.2.840.113549.1.9.16.1.1", "id-smime-ct-receipt", "id-smime-ct-receipt";
    /// `id-ct-compressedData` (RFC 3274).
    COMPRESSED_DATA = "1.2.840.113549.1.9.16.1.9", "id-smime-ct-compressedData", "id-smime-ct-compressedData";
    /// `id-alg-zlibCompress` (RFC 3274).
    ZLIB_COMPRESS = "1.2.840.113549.1.9.16.3.8", "ZLIB", "zlib compression";
    /// `id-aa-msgSigDigest` (RFC 2634).
    MSG_SIG_DIGEST = "1.2.840.113549.1.9.16.2.5", "id-smime-aa-msgSigDigest", "id-smime-aa-msgSigDigest";
    /// `id-aa-receiptRequest` (RFC 2634).
    RECEIPT_REQUEST = "1.2.840.113549.1.9.16.2.1", "id-smime-aa-receiptRequest", "id-smime-aa-receiptRequest";
    /// `id-ct-authEnvelopedData` (RFC 5083).
    AUTH_ENVELOPED_DATA = "1.2.840.113549.1.9.16.1.23", "id-smime-ct-authEnvelopedData", "id-smime-ct-authEnvelopedData";

    // --- CMS recipients (RFC 3565, 3211, 5753, 8418, 9629) -------------------
    /// AES-128 Key Wrap (RFC 3394).
    AES_128_WRAP = "2.16.840.1.101.3.4.1.5", "id-aes128-wrap", "id-aes128-wrap";
    /// AES-192 Key Wrap.
    AES_192_WRAP = "2.16.840.1.101.3.4.1.25", "id-aes192-wrap", "id-aes192-wrap";
    /// AES-256 Key Wrap.
    AES_256_WRAP = "2.16.840.1.101.3.4.1.45", "id-aes256-wrap", "id-aes256-wrap";
    /// AES-128 Key Wrap with Padding (RFC 5649).
    AES_128_WRAP_PAD = "2.16.840.1.101.3.4.1.8", "id-aes128-wrap-pad", "id-aes128-wrap-pad";
    /// AES-192 Key Wrap with Padding.
    AES_192_WRAP_PAD = "2.16.840.1.101.3.4.1.28", "id-aes192-wrap-pad", "id-aes192-wrap-pad";
    /// AES-256 Key Wrap with Padding.
    AES_256_WRAP_PAD = "2.16.840.1.101.3.4.1.48", "id-aes256-wrap-pad", "id-aes256-wrap-pad";
    /// `id-alg-PWRI-KEK` (RFC 3211).
    PWRI_KEK = "1.2.840.113549.1.9.16.3.9", "id-alg-PWRI-KEK", "id-alg-PWRI-KEK";
    /// Standard ECDH, KDF X9.63 SHA-1 (RFC 5753; reading only).
    DH_SINGLE_PASS_STD_SHA1 = "1.3.133.16.840.63.0.2", "dhSinglePass-stdDH-sha1kdf-scheme", "dhSinglePass-stdDH-sha1kdf-scheme";
    /// Standard ECDH, KDF X9.63 SHA-224.
    DH_SINGLE_PASS_STD_SHA224 = "1.3.132.1.11.0", "dhSinglePass-stdDH-sha224kdf-scheme", "dhSinglePass-stdDH-sha224kdf-scheme";
    /// Standard ECDH, KDF X9.63 SHA-256.
    DH_SINGLE_PASS_STD_SHA256 = "1.3.132.1.11.1", "dhSinglePass-stdDH-sha256kdf-scheme", "dhSinglePass-stdDH-sha256kdf-scheme";
    /// Standard ECDH, KDF X9.63 SHA-384.
    DH_SINGLE_PASS_STD_SHA384 = "1.3.132.1.11.2", "dhSinglePass-stdDH-sha384kdf-scheme", "dhSinglePass-stdDH-sha384kdf-scheme";
    /// Standard ECDH, KDF X9.63 SHA-512.
    DH_SINGLE_PASS_STD_SHA512 = "1.3.132.1.11.3", "dhSinglePass-stdDH-sha512kdf-scheme", "dhSinglePass-stdDH-sha512kdf-scheme";
    /// Cofactor ECDH, KDF X9.63 SHA-1 (reading only).
    DH_SINGLE_PASS_COFACTOR_SHA1 = "1.3.133.16.840.63.0.3", "dhSinglePass-cofactorDH-sha1kdf-scheme", "dhSinglePass-cofactorDH-sha1kdf-scheme";
    /// Cofactor ECDH, KDF X9.63 SHA-224.
    DH_SINGLE_PASS_COFACTOR_SHA224 = "1.3.132.1.14.0", "dhSinglePass-cofactorDH-sha224kdf-scheme", "dhSinglePass-cofactorDH-sha224kdf-scheme";
    /// Cofactor ECDH, KDF X9.63 SHA-256.
    DH_SINGLE_PASS_COFACTOR_SHA256 = "1.3.132.1.14.1", "dhSinglePass-cofactorDH-sha256kdf-scheme", "dhSinglePass-cofactorDH-sha256kdf-scheme";
    /// Cofactor ECDH, KDF X9.63 SHA-384.
    DH_SINGLE_PASS_COFACTOR_SHA384 = "1.3.132.1.14.2", "dhSinglePass-cofactorDH-sha384kdf-scheme", "dhSinglePass-cofactorDH-sha384kdf-scheme";
    /// Cofactor ECDH, KDF X9.63 SHA-512.
    DH_SINGLE_PASS_COFACTOR_SHA512 = "1.3.132.1.14.3", "dhSinglePass-cofactorDH-sha512kdf-scheme", "dhSinglePass-cofactorDH-sha512kdf-scheme";
    /// `id-ori-kem` (RFC 9629).
    ORI_KEM = "1.2.840.113549.1.9.16.13.3", "id-smime-ori-kem", "id-smime-ori-kem";
    /// HKDF-SHA256 (RFC 8619).
    HKDF_SHA256 = "1.2.840.113549.1.9.16.3.28", "id-alg-hkdf-with-sha256", "HKDF-SHA256";
    /// HKDF-SHA384.
    HKDF_SHA384 = "1.2.840.113549.1.9.16.3.29", "id-alg-hkdf-with-sha384", "HKDF-SHA384";
    /// HKDF-SHA512.
    HKDF_SHA512 = "1.2.840.113549.1.9.16.3.30", "id-alg-hkdf-with-sha512", "HKDF-SHA512";
    /// `pSpecified` (RFC 8017, source of the OAEP label).
    P_SPECIFIED = "1.2.840.113549.1.1.9", "PSPECIFIED", "pSpecified";

    // --- PKCS#9 / PKCS#12 (RFC 2985, RFC 7292) ---------------------------------
    /// `emailAddress`.
    EMAIL_ADDRESS = "1.2.840.113549.1.9.1", "emailAddress", "emailAddress";
    /// `unstructuredName`.
    UNSTRUCTURED_NAME = "1.2.840.113549.1.9.2", "unstructuredName", "unstructuredName";
    /// `contentType`.
    CONTENT_TYPE = "1.2.840.113549.1.9.3", "contentType", "contentType";
    /// `messageDigest`.
    MESSAGE_DIGEST = "1.2.840.113549.1.9.4", "messageDigest", "messageDigest";
    /// `signingTime`.
    SIGNING_TIME = "1.2.840.113549.1.9.5", "signingTime", "signingTime";
    /// `countersignature`.
    COUNTERSIGNATURE = "1.2.840.113549.1.9.6", "countersignature", "countersignature";
    /// `challengePassword`.
    CHALLENGE_PASSWORD = "1.2.840.113549.1.9.7", "challengePassword", "challengePassword";
    /// `unstructuredAddress`.
    UNSTRUCTURED_ADDRESS = "1.2.840.113549.1.9.8", "unstructuredAddress", "unstructuredAddress";
    /// `extensionRequest`.
    EXTENSION_REQUEST = "1.2.840.113549.1.9.14", "extReq", "Extension Request";
    /// `smimeCapabilities`.
    SMIME_CAPABILITIES = "1.2.840.113549.1.9.15", "SMIME-CAPS", "S/MIME Capabilities";
    /// `id-aa-signingCertificate` (RFC 2634).
    SIGNING_CERTIFICATE = "1.2.840.113549.1.9.16.2.12", "id-smime-aa-signingCertificate", "id-smime-aa-signingCertificate";
    /// `id-aa-signingCertificateV2` (RFC 5035).
    SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47", "id-smime-aa-signingCertificateV2", "id-smime-aa-signingCertificateV2";
    /// `id-aa-CMSAlgorithmProtection` (RFC 6211).
    CMS_ALGORITHM_PROTECTION = "1.2.840.113549.1.9.52", "id-aa-CMSAlgorithmProtection", "id-aa-CMSAlgorithmProtection";
    /// `friendlyName`.
    FRIENDLY_NAME = "1.2.840.113549.1.9.20", "friendlyName", "friendlyName";
    /// `localKeyID`.
    LOCAL_KEY_ID = "1.2.840.113549.1.9.21", "localKeyID", "localKeyID";
    /// `x509Certificate` (type of `certBag`).
    X509_CERTIFICATE = "1.2.840.113549.1.9.22.1", "x509Certificate", "x509Certificate";
    /// `x509Crl` (type of `crlBag`).
    X509_CRL = "1.2.840.113549.1.9.23.1", "x509Crl", "x509Crl";
    /// `keyBag`.
    KEY_BAG = "1.2.840.113549.1.12.10.1.1", "keyBag", "keyBag";
    /// `pkcs8ShroudedKeyBag`.
    PKCS8_SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2", "pkcs8ShroudedKeyBag", "pkcs8ShroudedKeyBag";
    /// `certBag`.
    CERT_BAG = "1.2.840.113549.1.12.10.1.3", "certBag", "certBag";
    /// `crlBag`.
    CRL_BAG = "1.2.840.113549.1.12.10.1.4", "crlBag", "crlBag";
    /// `secretBag`.
    SECRET_BAG = "1.2.840.113549.1.12.10.1.5", "secretBag", "secretBag";
    /// `safeContentsBag`.
    SAFE_CONTENTS_BAG = "1.2.840.113549.1.12.10.1.6", "safeContentsBag", "safeContentsBag";
}

/// `id-alg-AEADChaCha20Poly1305` (RFC 8103): outside the registry, since OpenSSL
/// gives it no name (CMS encryption that it does not support).
pub const AEAD_CHACHA20_POLY1305: Oid = Oid::from_dotted("1.2.840.113549.1.9.16.3.18");

/// `id-alg-xmss-hashsig` (RFC 9802 §4.2): XMSS public keys and signatures
/// (verification only, decisions.md §1.35). Outside the registry: OpenSSL
/// 4.0 gives it no name.
pub const XMSS_HASHSIG: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.34");

/// `id-alg-xmssmt-hashsig` (RFC 9802 §4.3): XMSS^MT public keys and
/// signatures (verification only, decisions.md §1.35). Outside the
/// registry: OpenSSL 4.0 gives it no name.
pub const XMSSMT_HASHSIG: Oid = Oid::from_dotted("1.3.6.1.5.5.7.6.35");

/// OpenSSL `(short, long)` names of an OID given by its DER content, in
/// OpenSSL's full table (`oid_names`, generated, more than 1,300
/// objects), for printing.
#[must_use]
pub fn openssl_names(content: &[u8]) -> Option<(&'static str, &'static str)> {
    crate::oid_names::NAMES
        .binary_search_by(|(k, _, _)| (*k).cmp(content))
        .ok()
        .and_then(|i| crate::oid_names::NAMES.get(i))
        .map(|(_, s, l)| (*s, *l))
}

/// DER content of the OID designated by `name`, as `OBJ_txt2obj(name, 0)`:
/// OpenSSL short name first (`OBJ_sn2nid`), then long name (`OBJ_ln2nid`),
/// otherwise dotted form (any length). Case-sensitive, like
/// OpenSSL. [`Oid::from_der_content`] makes a constant of it when the
/// content fits in [`MAX_CONST_OID_LEN`] bytes.
///
/// # Errors
///
/// [`Error::Asn1`] (`InvalidOid`) for an unknown name and an invalid dotted
/// form.
pub fn from_openssl_name(name: &str) -> Result<Vec<u8>, Error> {
    let names = &crate::oid_names::NAMES;
    let found = names
        .iter()
        .find(|(_, sn, _)| *sn == name)
        .or_else(|| names.iter().find(|(_, _, ln)| *ln == name));
    match found {
        Some((content, _, _)) => Ok(content.to_vec()),
        None => encode_dotted(name),
    }
}

/// Text of an OID as `OBJ_obj2txt(…, 0)`: long name if known
/// to OpenSSL, dotted form otherwise.
#[must_use]
pub fn display_name(oid: ObjectIdentifier<'_>) -> String {
    openssl_names(oid.as_bytes()).map_or_else(|| oid.to_string(), |(_, l)| l.to_owned())
}

/// Registry entry for `oid`.
#[must_use]
pub fn lookup(oid: ObjectIdentifier<'_>) -> Option<&'static OidInfo> {
    REGISTRY.iter().find(|e| e.oid.as_bytes() == oid.as_bytes())
}

/// Registry entry by short or long name (case-sensitive, like
/// `OBJ_txt2nid`).
#[must_use]
pub fn by_name(name: &str) -> Option<&'static OidInfo> {
    REGISTRY
        .iter()
        .find(|e| e.short_name == name || e.long_name == name)
}

/// Error from [`openssl_a2d`]: OpenSSL `ASN1_R_*` reason.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum A2dError {
    /// First arc missing or greater than 2 (`first num too large`).
    FirstNumTooLarge,
    /// A single arc (`missing second number`).
    MissingSecondNumber,
    /// Separator other than `.` or space (`invalid separator`).
    InvalidSeparator,
    /// Non-decimal character (`invalid digit`).
    InvalidDigit,
    /// Second arc ≥ 40 under arcs 0 and 1 (`second number too large`).
    SecondNumberTooLarge,
}

/// Big decimal integer (least significant digits first).
struct Decimal128(Vec<u8>);

impl Decimal128 {
    /// `self = self × m + a`.
    fn mul_add(&mut self, m: u32, a: u32) {
        let mut carry = a;
        for d in &mut self.0 {
            let v = u32::from(*d) * m + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            self.0.push((carry % 10) as u8);
            carry /= 10;
        }
    }

    /// Divides by `m` (≤ 256), returns the remainder.
    fn div_rem(&mut self, m: u32) -> u32 {
        let mut rem = 0u32;
        for d in self.0.iter_mut().rev() {
            let v = rem * 10 + u32::from(*d);
            *d = (v / m) as u8;
            rem = v % m;
        }
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
        rem
    }

    /// Zero?
    fn is_zero(&self) -> bool {
        self.0.iter().all(|&d| d == 0)
    }

    /// Comparison with a small integer: `self ≥ v`?
    fn ge(&self, v: u32) -> bool {
        let mut small = Self(Vec::new());
        small.mul_add(1, v);
        let a: Vec<u8> = self
            .0
            .iter()
            .rev()
            .skip_while(|&&d| d == 0)
            .copied()
            .collect();
        let b: Vec<u8> = small
            .0
            .iter()
            .rev()
            .skip_while(|&&d| d == 0)
            .copied()
            .collect();
        a.len() > b.len() || (a.len() == b.len() && a >= b)
    }

    /// `self -= v` (`self ≥ v`).
    fn sub_small(&mut self, mut v: u32) {
        for d in &mut self.0 {
            let x = u32::from(*d);
            let digit = v % 10;
            v /= 10;
            if x >= digit {
                *d = (x - digit) as u8;
            } else {
                *d = (x + 10 - digit) as u8;
                v += 1;
            }
            if v == 0 {
                break;
            }
        }
    }

    /// Decimal writing.
    fn to_text(&self) -> String {
        let s: String = self
            .0
            .iter()
            .rev()
            .skip_while(|&&d| d == 0)
            .map(|&d| char::from(b'0' + d))
            .collect();
        if s.is_empty() { "0".into() } else { s }
    }
}

/// Encodes a textual OID form exactly like OpenSSL's `a2d_ASN1_OBJECT`:
/// separators `.` or space, empty arc read as 0 (`1..2` =
/// `1.0.2`), arcs of any size. Returns the DER content.
///
/// # Errors
///
/// OpenSSL's reason ([`A2dError`]).
pub fn openssl_a2d(text: &[u8]) -> Result<Vec<u8>, A2dError> {
    let first = match text.first().copied() {
        Some(c @ b'0'..=b'2') => u32::from(c - b'0'),
        _ => return Err(A2dError::FirstNumTooLarge),
    };
    let mut rest: &[u8] = text.get(1..).unwrap_or_default();
    if rest.is_empty() {
        return Err(A2dError::MissingSecondNumber);
    }
    let mut out = Vec::new();
    let mut first_arc = true;
    // OpenSSL's loop: `c` is the separator read, `rest` what follows.
    let mut c = rest.first().copied().unwrap_or(0);
    rest = rest.get(1..).unwrap_or_default();
    loop {
        if rest.is_empty() {
            break;
        }
        if c != b'.' && c != b' ' {
            return Err(A2dError::InvalidSeparator);
        }
        let mut value = Decimal128(Vec::new());
        while let Some((&ch, tail)) = rest.split_first() {
            rest = tail;
            c = ch;
            if ch == b' ' || ch == b'.' {
                break;
            }
            if !ch.is_ascii_digit() {
                return Err(A2dError::InvalidDigit);
            }
            value.mul_add(10, u32::from(ch - b'0'));
        }
        if first_arc {
            if first < 2 && value.ge(40) {
                return Err(A2dError::SecondNumberTooLarge);
            }
            value.mul_add(1, first * 40);
            first_arc = false;
        }
        let mut groups = Vec::new();
        loop {
            groups.push(value.div_rem(128) as u8);
            if value.is_zero() {
                break;
            }
        }
        let n = groups.len();
        for (i, g) in groups.iter().rev().enumerate() {
            out.push(if i + 1 < n { g | 0x80 } else { *g });
        }
    }
    Ok(out)
}

/// Dotted form of an OID DER content as OpenSSL's `OBJ_obj2txt(…, 1)`
/// (arcs of any size); `None`: truncated encoding or
/// more than 586 bytes (OpenSSL then returns -1).
#[must_use]
pub fn openssl_obj2txt(der: &[u8]) -> Option<String> {
    if der.len() > 586 {
        return None;
    }
    let mut out = String::new();
    let mut first = true;
    let mut rest = der;
    while !rest.is_empty() {
        let mut value = Decimal128(Vec::new());
        loop {
            let (&c, tail) = rest.split_first()?;
            rest = tail;
            if rest.is_empty() && c & 0x80 != 0 {
                return None;
            }
            value.mul_add(128, u32::from(c & 0x7F));
            if c & 0x80 == 0 {
                break;
            }
        }
        if first {
            first = false;
            let head = if value.ge(80) {
                value.sub_small(80);
                2
            } else {
                let mut v = Decimal128(value.0.clone());
                let rem = v.div_rem(40);
                let q = v.to_text();
                value = Decimal128(Vec::new());
                value.mul_add(1, rem);
                q.parse::<u32>().unwrap_or(0)
            };
            out.push(char::from(b'0' + head as u8));
        }
        out.push('.');
        out.push_str(&value.to_text());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every registry entry was encoded at compile time, and its
    /// OID is unique.
    #[test]
    fn registry_is_well_formed() {
        for (i, e) in REGISTRY.iter().enumerate() {
            assert!(!e.oid.as_bytes().is_empty(), "{}", e.long_name);
            assert!(ObjectIdentifier::from_content(e.oid.as_bytes()).is_ok());
            // Constant encoding = dynamic encoding.
            let dotted = e.oid.to_string();
            assert_eq!(encode_dotted(&dotted).unwrap(), e.oid.as_bytes());
            for other in REGISTRY.iter().skip(i + 1) {
                assert_ne!(e.oid, other.oid, "{}", e.long_name);
            }
        }
        assert_eq!(by_name("RSA-SHA256").map(|e| e.oid), Some(SHA256_WITH_RSA));
        assert_eq!(by_name("sha256").map(|e| e.oid), Some(SHA256));
    }

    /// Known encodings (X.690 §8.19.5) and large arcs.
    #[test]
    fn encodings() {
        assert_eq!(
            RSA_ENCRYPTION.as_bytes(),
            [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1]
        );
        assert_eq!(ED25519.as_bytes(), [0x2B, 0x65, 0x70]);
        assert_eq!(Oid::from_dotted("2.999.3").as_bytes(), [0x88, 0x37, 0x03]);
        assert_eq!(Oid::from_dotted("2.999.3").to_string(), "2.999.3");
        // 128-bit UUID (2.25.x): beyond u64.
        let big = "2.25.329800735698586629295641978511506172918";
        let enc = encode_dotted(big).unwrap();
        let oid = ObjectIdentifier::from_content(&enc).unwrap();
        assert_eq!(oid.to_string(), big);
        // Constant form: arcs up to u128 (UUID arcs), beyond: invalid.
        assert_eq!(Oid::from_dotted(big).as_bytes(), enc.as_slice());
        let too_big = "2.25.340282366920938463463374607431768211456";
        assert_eq!(Oid::from_dotted(too_big).as_bytes(), [] as [u8; 0]);
    }

    /// Invalid dotted forms and contents.
    #[test]
    fn invalid() {
        for s in [
            "", "1", "3.1", "1.40", "0.40", "1..2", "1.2.", "a.b", "1.2.-3",
        ] {
            assert!(Oid::from_dotted(s).as_bytes().is_empty(), "{s}");
            assert!(encode_dotted(s).is_err(), "{s}");
        }
        assert!(encode_dotted("2.40").is_ok());
        for c in [&[][..], &[0x2A, 0x86], &[0x2A, 0x80, 0x01], &[0x80, 0x01]] {
            assert_eq!(
                ObjectIdentifier::from_content(c),
                Err(Asn1Error::InvalidOid)
            );
        }
    }

    /// Anti-DoS: `Display` and the policy name stay bounded on a huge
    /// arc (quadratic decimal conversion), and the policy verdict on a
    /// proscribed prefix survives the truncation.
    #[test]
    fn huge_arcs_are_bounded() {
        let mut content = vec![0x2A];
        content.extend(core::iter::repeat_n(0xFF, 1 << 20));
        content.push(0x7F);
        let oid = ObjectIdentifier::from_content(&content).unwrap();
        assert_eq!(oid.to_string(), "1.2.…");
        assert_eq!(oid.policy_name(), "1.2.…");
        assert!(oid.check_policy().is_ok());
        // Huge first arc.
        let first = [0xFF; 600];
        let mut c = first.to_vec();
        c.push(0x01);
        assert_eq!(
            ObjectIdentifier::from_content(&c).unwrap().to_string(),
            "2.…"
        );
        // Many small arcs: whole arcs up to the limit.
        let mut many = vec![0x2A];
        many.extend(core::iter::repeat_n(0x01, 1000));
        let text = ObjectIdentifier::from_content(&many).unwrap().to_string();
        assert!(text.ends_with(".…"));
        assert_eq!(text.matches('.').count(), MAX_DISPLAY_OID_LEN + 1);
        // PKCS#12 PBE prefix (proscribed) followed by a huge arc.
        let mut pbe = Oid::from_dotted("1.2.840.113549.1.12.1")
            .as_bytes()
            .to_vec();
        pbe.extend(core::iter::repeat_n(0x81, 10_000));
        pbe.push(0x01);
        let oid = ObjectIdentifier::from_content(&pbe).unwrap();
        assert_eq!(oid.policy_name(), "1.2.840.113549.1.12.1.…");
        assert!(matches!(
            oid.check_policy(),
            Err(crate::Error::Crypto(crypto_core::Error::Prohibited { .. }))
        ));
    }

    #[test]
    fn openssl_compatible_text_forms() {
        let enc = |t: &str| openssl_a2d(t.as_bytes());
        assert_eq!(
            enc("1.2.840.113549").unwrap(),
            [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D]
        );
        assert_eq!(enc("1..2").unwrap(), enc("1.0.2").unwrap());
        assert_eq!(enc("1 2 3").unwrap(), enc("1.2.3").unwrap());
        assert_eq!(enc("1.2.3 ").unwrap(), enc("1.2.3").unwrap());
        assert_eq!(enc("2.40").unwrap(), [0x78]);
        assert_eq!(enc("3.1"), Err(A2dError::FirstNumTooLarge));
        assert_eq!(enc(""), Err(A2dError::FirstNumTooLarge));
        assert_eq!(enc("1"), Err(A2dError::MissingSecondNumber));
        assert_eq!(enc("0.40.1"), Err(A2dError::SecondNumberTooLarge));
        assert_eq!(enc("1.2.x"), Err(A2dError::InvalidDigit));
        assert_eq!(enc("1x2"), Err(A2dError::InvalidSeparator));
        // 128-bit arc (UUID, 2.25.x) and beyond.
        let big = "2.25.340282366920938463463374607431768211455";
        assert_eq!(openssl_obj2txt(&enc(big).unwrap()).unwrap(), big);
        for t in [
            "1.2.840.10045.3.1.7",
            "2.999.1",
            "0.0",
            "2.16.840.1.101.3.4.2.1",
        ] {
            assert_eq!(openssl_obj2txt(&enc(t).unwrap()).unwrap(), t);
        }
        assert_eq!(openssl_obj2txt(&[0x2A, 0x86]), None);
    }
}
