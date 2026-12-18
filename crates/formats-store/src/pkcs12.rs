//! PKCS#12 / PFX (RFC 7292), with the PBMAC1 MAC (RFC 9579).
//!
//! ```text
//! PFX ::= SEQUENCE { version INTEGER {v3(3)}, authSafe ContentInfo,
//!                    macData MacData OPTIONAL }
//! AuthenticatedSafe ::= SEQUENCE OF ContentInfo   -- data | encryptedData
//! SafeContents ::= SEQUENCE OF SafeBag
//! SafeBag ::= SEQUENCE { bagId, bagValue [0] EXPLICIT, bagAttributes SET OPTIONAL }
//! ```
//!
//! ## Reading ([`parse`])
//!
//! 1. **Strict DER**: a BER-encoded PFX (indefinite lengths, segmented
//!    contents, produced by old Windows/Java tools) is refused
//!    (BER removed, `docs/specs/decisions.md` §1.12).
//! 2. **Integrity first**: the **PBMAC1** MAC (RFC 9579: PBKDF2 over
//!    SHA-2, UTF-8 password) is verified in constant time before any
//!    decryption. The classic MAC (RFC 7292 B.2, PKCS12KDF) is removed
//!    and refused (`Prohibited`): a PFX from `openssl pkcs12 -export` is
//!    readable only if it was produced with `-pbmac1_pbkdf2`. A PFX **without
//!    a MAC is refused by default** ([`Error::MacMissing`]); the caller
//!    may accept it ([`ParseOptions::allow_no_mac`]).
//! 3. `encryptedData`: PBES2 from [`crate::pkcs5`] (same
//!    [`DecryptLimits`] bounds). The PKCS#12 PBEs (3DES, RC2, RC4) are
//!    proscribed (§1.9): a PFX from an old tool encrypted that way is not
//!    readable (`Prohibited`).
//! 4. Bags: `keyBag`, `pkcs8ShroudedKeyBag`, `certBag` (X.509), `crlBag`
//!    (X.509), `secretBag`, `safeContentsBag` (bounded nesting); unknown
//!    bags are ignored, as in OpenSSL.
//! 5. Bag attributes (`docs/specs/decisions.md` section 1.14): **isolated**
//!    reading of `friendlyName` (a single `BMPString`) and of
//!    `localKeyID` (a single `OCTET STRING`), without a PKCS#9 module (removed,
//!    §1.12); structural parsing (`SEQUENCE { type, SET OF value }`),
//!    duplicate type, empty set or wrongly typed value refused; other
//!    attributes ignored, as in OpenSSL.
//!
//! Certificates and CRLs are returned as DER **without being parsed**:
//! their validation belongs to `pki-x509`.
//!
//! ## Writing ([`export`])
//!
//! Layout of `openssl pkcs12 -export`: `AuthenticatedSafe` =
//! `[encryptedData(certificates), data(key)]`, key bag
//! `pkcs8ShroudedKeyBag`, attributes `friendlyName` (optional) and
//! `localKeyID` on the key and on its certificate, after checking that the
//! key matches the certificate (`X509_check_private_key`). Deliberate
//! deviation (decisions, section 1.14): `localKeyID` is the **SHA-256** of the certificate (32
//! bytes) and not its SHA-1 as in OpenSSL: it is only a matching
//! label, compared for equality, and SHA-1 is not an allowed case of
//! §1.11. Default
//! parameters ([`ExportParams::default`], `docs/specs/decisions.md` §1.10):
//! PBES2 with 600,000 iterations for keys and certificates, and a **PBMAC1** MAC
//! (PBKDF2-HMAC-SHA256, 600,000 iterations), read by OpenSSL ≥ 3.4.
//!
//! The output is a [`SecretBytes`]: it may contain a
//! plaintext key (`key_pbe: None`, equivalent of `-keypbe NONE`).
//!
//! ## Password
//!
//! Borrowed, never copied outside protected memory (UTF-8, as in PBMAC1).
//!
//! Validation: module tests; `tests/pkcs12_oracles.rs` (PFX
//! from `openssl pkcs12 -export -pbmac1_pbkdf2` read back; PFX produced here
//! verified and opened by OpenSSL; refusal of the classic MAC, of proscribed
//! PBEs, of BER and of a missing MAC).

use core::fmt;

use crypto_core::digest::DigestAlgorithm;
use crypto_core::kdf::pbkdf2_hmac;
use crypto_core::mac::HmacAny;
use crypto_core::secret::SecretBytes;

use crate::Error;
use crate::certref::CertRef;
use crate::der::{self, Constructed, Encode, OctetString, Primitive, Raw, Reader, SmallUint, Tag};
use crate::key::PrivateKey;
use crate::oid::{self, Oid};
use crate::pkcs5::{self, DecryptLimits, Kdf, Pbes2, Pbes2Params, Prf};
use crate::spki::{AlgId, AlgParams, AlgorithmIdentifier};

/// Maximum nesting depth of `safeContentsBag`.
const MAX_NESTED_BAGS: u8 = 4;

/// `friendlyName` attribute (PKCS#9, RFC 2985 §5.5.1).
const FRIENDLY_NAME: Oid = Oid::from_dotted("1.2.840.113549.1.9.20");
/// `localKeyID` attribute (PKCS#9, RFC 2985 §5.5.2).
const LOCAL_KEY_ID: Oid = Oid::from_dotted("1.2.840.113549.1.9.21");
/// Maximum length of a `friendlyName`, in UTF-16 units (anti-DoS bound,
/// RFC 2985: `pkcs-9-ub-friendlyName` = 255).
const MAX_FRIENDLY_NAME: usize = 255;

/// Retained bag attributes (`friendlyName`, `localKeyID`), read in
/// isolation (decisions, section 1.14).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Attributes {
    /// `friendlyName` (decoded BMPString).
    pub friendly_name: Option<String>,
    /// `localKeyID` (key ↔ certificate matching label).
    pub local_key_id: Option<Vec<u8>>,
}

/// Private key and its attributes.
pub struct KeyEntry {
    /// Key (`crypto-core` types, wiped on release).
    pub key: PrivateKey,
    /// Attributes.
    pub attributes: Attributes,
}

impl fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyEntry({:?}, {:?})", self.key, self.attributes)
    }
}

/// Certificate (unparsed DER) and its attributes.
#[derive(Clone, PartialEq, Eq)]
pub struct CertEntry {
    /// X.509 certificate (DER).
    pub der: Vec<u8>,
    /// Attributes.
    pub attributes: Attributes,
}

impl fmt::Debug for CertEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CertEntry({} bytes, {:?})",
            self.der.len(),
            self.attributes
        )
    }
}

/// Generic secret (`secretBag`) and its attributes.
pub struct SecretEntry {
    /// Secret type (OID, dotted form).
    pub secret_type: String,
    /// Value (`secretValue` DER element), in protected memory.
    pub value: SecretBytes,
    /// Attributes.
    pub attributes: Attributes,
}

impl fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretEntry({}, {:?})",
            self.secret_type, self.attributes
        )
    }
}

/// Decodes a `BMPString` (UTF-16BE); surrogate pairs, odd or excessive
/// length refused (only the Basic Multilingual Plane is
/// allowed, as when writing).
fn bmp_decode(b: &[u8]) -> Result<String, Error> {
    let (units, rest) = b.as_chunks::<2>();
    if !rest.is_empty() || units.len() > MAX_FRIENDLY_NAME {
        return Err(Error::InvalidAttribute);
    }
    units
        .iter()
        .map(|u| char::from_u32(u32::from(u16::from_be_bytes(*u))).ok_or(Error::InvalidAttribute))
        .collect()
}

/// Encodes `s` as a `BMPString`; character outside the Basic Multilingual
/// Plane or name too long: [`Error::InvalidAttribute`].
fn bmp_encode(s: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(2 * s.len());
    for c in s.chars() {
        let u = u16::try_from(u32::from(c)).map_err(|_| Error::InvalidAttribute)?;
        out.extend_from_slice(&u.to_be_bytes());
    }
    if out.len() / 2 > MAX_FRIENDLY_NAME {
        return Err(Error::InvalidAttribute);
    }
    Ok(out)
}

/// Single value of a `SET OF`: its element, of type `tag`.
fn single_value(set: &[u8], tag: Tag) -> Result<&[u8], Error> {
    let mut r = Reader::new(set);
    let t = r.read_tlv()?;
    if !r.is_empty() || t.tag != tag {
        return Err(Error::InvalidAttribute);
    }
    Ok(t.value)
}

/// Isolated reading of `bagAttributes` (decisions, section 1.14): structural parsing,
/// only `friendlyName` and `localKeyID` interpreted.
fn read_attributes(r: &mut Reader<'_>) -> Result<Attributes, Error> {
    let Some(t) = r.read_optional(Tag::SET)? else {
        return Ok(Attributes::default());
    };
    let mut set = r.enter(&t)?;
    // Ordered set: duplicate detection in O(log n) per attribute
    // (the count is bounded by `der::MAX_ELEMENTS`).
    let mut seen: std::collections::BTreeSet<&[u8]> = std::collections::BTreeSet::new();
    let mut out = Attributes::default();
    while !set.is_empty() {
        let mut a = set.sequence()?;
        let id = a.oid()?;
        let values = a.read(Tag::SET)?;
        a.finish()?;
        if values.value.is_empty() {
            return Err(Error::InvalidAttribute);
        }
        if !seen.insert(id.as_bytes()) {
            return Err(Error::DuplicateAttribute);
        }
        if id == FRIENDLY_NAME {
            out.friendly_name = Some(bmp_decode(single_value(values.value, Tag(0x1E))?)?);
        } else if id == LOCAL_KEY_ID {
            out.local_key_id = Some(single_value(values.value, Tag::OCTET_STRING)?.to_vec());
        }
    }
    Ok(out)
}

/// Encoded `bagAttributes` (DER: elements of the `SET OF` sorted, X.690
/// §11.6), or `None` without attributes.
fn encode_attributes(attrs: &Attributes) -> Result<Option<Vec<u8>>, Error> {
    let attr = |id: Oid, value: Vec<u8>| -> Result<Vec<u8>, Error> {
        let set = Constructed {
            tag: Tag::SET,
            items: &[&Raw(&value)],
        };
        der::to_vec(&Constructed {
            tag: Tag::SEQUENCE,
            items: &[&id, &set],
        })
    };
    let mut list = Vec::new();
    if let Some(name) = &attrs.friendly_name {
        let v = der::to_vec(&Primitive {
            tag: Tag(0x1E),
            content: &bmp_encode(name)?,
        })?;
        list.push(attr(FRIENDLY_NAME, v)?);
    }
    if let Some(id) = &attrs.local_key_id {
        list.push(attr(LOCAL_KEY_ID, der::to_vec(&OctetString(id))?)?);
    }
    if list.is_empty() {
        return Ok(None);
    }
    list.sort();
    let raws: Vec<Raw<'_>> = list.iter().map(|x| Raw(x)).collect();
    let items: Vec<&dyn Encode> = raws.iter().map(|x| x as &dyn Encode).collect();
    der::to_vec(&Constructed {
        tag: Tag::SET,
        items: &items,
    })
    .map(Some)
}

/// Integrity protection observed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Integrity {
    /// PBMAC1 (PBKDF2 + HMAC).
    Pbmac1,
    /// No MAC (accepted only on request).
    None,
}

/// Contents of a PKCS#12.
#[derive(Debug)]
pub struct Pkcs12 {
    /// Private keys.
    pub keys: Vec<KeyEntry>,
    /// Certificates, in file order.
    pub certs: Vec<CertEntry>,
    /// CRLs (DER).
    pub crls: Vec<Vec<u8>>,
    /// Generic secrets.
    pub secrets: Vec<SecretEntry>,
    /// Verified integrity protection.
    pub integrity: Integrity,
}

/// Reading options.
#[derive(Clone, Copy, Debug, Default)]
pub struct ParseOptions {
    /// Derivation bounds (MAC and PBES2).
    pub limits: DecryptLimits,
    /// Accept a PFX without a MAC (refused by default).
    pub allow_no_mac: bool,
}

/// HMAC-`md` of `data` under `key`, into `out` (digest size).
fn hmac(md: DigestAlgorithm, key: &[u8], data: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let mut h = HmacAny::new(md, key)?;
    h.update(data);
    h.finalize_into(out)?;
    Ok(())
}

/// Verifies `tag` = HMAC-`md`(`key`, `data`) in constant time.
fn hmac_verify(md: DigestAlgorithm, key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    HmacAny::new(md, key).is_ok_and(|mut h| {
        h.update(data);
        h.verify(tag).is_ok()
    })
}

/// `MacData` read.
struct MacData<'a> {
    /// Algorithm (digest or PBMAC1).
    algorithm: AlgorithmIdentifier<'a>,
    /// MAC value.
    digest: &'a [u8],
}

/// Reads `MacData`.
fn read_mac_data<'a>(r: &mut Reader<'a>) -> Result<MacData<'a>, Error> {
    let mut s = r.sequence()?;
    let mut di = s.sequence()?;
    let algorithm = AlgorithmIdentifier::read(&mut di)?;
    let digest = di.octet_string()?;
    di.finish()?;
    // macSalt and iterations: ignored by PBMAC1 (RFC 9579 §3); only the
    // classic MAC, removed, used them.
    s.octet_string()?;
    if !s.is_empty() {
        s.u64()?;
    }
    s.finish()?;
    Ok(MacData { algorithm, digest })
}

/// PBMAC1 parameters (RFC 9579 §3): PBKDF2 (salt, iterations, key
/// length, PRF) and HMAC of the MAC.
struct Pbmac1<'a> {
    /// PBKDF2 salt.
    salt: &'a [u8],
    /// PBKDF2 iterations.
    iterations: u64,
    /// Key length.
    key_len: usize,
    /// PBKDF2 PRF.
    prf: DigestAlgorithm,
    /// HMAC of the MAC.
    mac: DigestAlgorithm,
}

/// Digest of an `hmacWithSHA*`.
fn hmac_digest(alg: &AlgorithmIdentifier<'_>) -> Result<DigestAlgorithm, Error> {
    if !alg.params_absent_or_null() {
        return Err(Error::UnsupportedParameters);
    }
    // SHA-1 (§1.11) and removed digests (§1.12): explicit refusal.
    for (o, name) in [
        (oid::HMAC_WITH_SHA1, "HMAC-SHA1"),
        (oid::HMAC_WITH_SHA224, "SHA2-224"),
        (oid::HMAC_WITH_SHA512_224, "SHA2-512/224"),
        (oid::HMAC_WITH_SHA512_256, "SHA2-512/256"),
    ] {
        if alg.oid == o {
            crypto_core::policy::check_name(name)?;
        }
    }
    let table = [
        (oid::HMAC_WITH_SHA256, DigestAlgorithm::Sha256),
        (oid::HMAC_WITH_SHA384, DigestAlgorithm::Sha384),
        (oid::HMAC_WITH_SHA512, DigestAlgorithm::Sha512),
    ];
    table
        .iter()
        .find(|(o, _)| alg.oid == *o)
        .map(|(_, d)| *d)
        .ok_or(Error::UnsupportedParameters)
}

/// Reads the PBMAC1 parameters.
fn read_pbmac1<'a>(alg: &AlgorithmIdentifier<'a>) -> Result<Pbmac1<'a>, Error> {
    let t = alg.params.ok_or(Error::UnsupportedParameters)?;
    let mut r = Reader::new(t.raw);
    let mut s = r.sequence()?;
    let kdf = AlgorithmIdentifier::read(&mut s)?;
    let mac = AlgorithmIdentifier::read(&mut s)?;
    s.finish()?;
    if kdf.oid != oid::PBKDF2 {
        return Err(Error::UnsupportedParameters);
    }
    let kp = kdf.params.ok_or(Error::UnsupportedParameters)?;
    let mut r = Reader::new(kp.raw);
    let mut k = r.sequence()?;
    let salt = k.octet_string()?;
    if salt.len() < pkcs5::MIN_SALT_LEN {
        return Err(Error::KdfLimit);
    }
    let iterations = k.u64()?;
    // keyLength is mandatory in PBMAC1 (RFC 9579 §3).
    let key_len = usize::try_from(k.u64()?).map_err(|_| Error::UnsupportedParameters)?;
    let prf = if k.is_empty() {
        // Absent PRF = HMAC-SHA1 (PBKDF2 default value): refused.
        crypto_core::policy::check_name("HMAC-SHA1")?;
        return Err(Error::UnsupportedParameters);
    } else {
        hmac_digest(&AlgorithmIdentifier::read(&mut k)?)?
    };
    k.finish()?;
    if key_len == 0 || key_len > 64 {
        return Err(Error::UnsupportedParameters);
    }
    Ok(Pbmac1 {
        salt,
        iterations,
        key_len,
        prf,
        mac: hmac_digest(&mac)?,
    })
}

/// Verifies the MAC of `auth_safe`; returns the observed protection.
fn verify_mac(
    mac: &MacData<'_>,
    auth_safe: &[u8],
    password: &[u8],
    limits: &DecryptLimits,
    budget: &mut u64,
) -> Result<Integrity, Error> {
    if mac.algorithm.oid == oid::PBMAC1 {
        let p = read_pbmac1(&mac.algorithm)?;
        limits.charge(budget, p.iterations)?;
        let mut key = SecretBytes::zeroed(p.key_len);
        pbkdf2_hmac(
            p.prf,
            password,
            p.salt,
            p.iterations,
            key.expose_secret_mut(),
        )?;
        return if hmac_verify(p.mac, key.expose_secret(), auth_safe, mac.digest) {
            Ok(Integrity::Pbmac1)
        } else {
            Err(Error::MacVerifyFailed)
        };
    }
    if mac.algorithm.oid == oid::Oid::from_dotted("1.2.840.113549.2.5") {
        crypto_core::policy::check_name("MD5")?;
    }
    // Classic MAC (RFC 7292 B.2: PKCS12KDF): removed (§1.12).
    crypto_core::policy::check_name("PKCS12KDF")?;
    Err(Error::UnsupportedParameters)
}

/// Reads `[0] EXPLICIT` containing an OCTET STRING (`data` content).
fn explicit_octets<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], Error> {
    let mut e = r.explicit(0)?.ok_or(Error::asn1(
        crate::Asn1Error::UnexpectedTag {
            expected: 0xA0,
            found: r.peek_tag().map(|t| t.0),
        },
        r.offset(),
    ))?;
    let v = e.octet_string()?;
    e.finish()?;
    Ok(v)
}

/// Encrypted content `[0] IMPLICIT OCTET STRING`, primitive (DER; the
/// segmented BER form is refused).
fn encrypted_content<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], Error> {
    let t = r.read_tlv()?;
    match t.tag.0 {
        0x80 => Ok(t.value),
        _ => Err(Error::asn1(crate::Asn1Error::InvalidConstruction, t.offset)),
    }
}

/// Reads `CertBag` / `CRLBag`: `SEQUENCE { id, [0] EXPLICIT OCTET STRING }`.
fn read_typed_bag(value: &[u8], expected: Oid) -> Result<Option<Vec<u8>>, Error> {
    let mut r = Reader::new(value);
    let mut s = r.sequence()?;
    let id = s.oid()?;
    let v = explicit_octets(&mut s)?;
    s.finish()?;
    r.finish()?;
    // Non-X.509 types (SDSI…): ignored, as in OpenSSL.
    Ok((id == expected).then(|| v.to_vec()))
}

/// Parses a `SafeContents` (DER) and fills `out`.
fn read_safe_contents(
    bytes: &[u8],
    password: &[u8],
    opts: &ParseOptions,
    depth: u8,
    budget: &mut u64,
    out: &mut Pkcs12,
) -> Result<(), Error> {
    if depth > MAX_NESTED_BAGS {
        return Err(Error::asn1(crate::Asn1Error::TooDeep, 0));
    }
    let mut r = Reader::new(bytes);
    let mut seq = r.sequence()?;
    r.finish()?;
    while !seq.is_empty() {
        let mut bag = seq.sequence()?;
        let id = bag.oid()?;
        let value_t = bag.read(Tag::context(0, true))?;
        let mut vr = bag.enter(&value_t)?;
        let value = vr.read_tlv()?.raw;
        vr.finish()?;
        let attributes = read_attributes(&mut bag)?;
        bag.finish()?;
        if id == oid::KEY_BAG {
            out.keys.push(KeyEntry {
                key: PrivateKey::from_der(value)?,
                attributes,
            });
        } else if id == oid::PKCS8_SHROUDED_KEY_BAG {
            // Iterations charged to the file's budget before derivation.
            let info = pkcs5::EncryptedPrivateKeyInfo::parse(value)?;
            let Kdf::Pbkdf2 { iterations, .. } = Pbes2::from_algorithm(&info.algorithm)?.kdf;
            opts.limits.charge(budget, iterations)?;
            out.keys.push(KeyEntry {
                key: PrivateKey::from_encrypted_der_with_limits(value, password, &opts.limits)?,
                attributes,
            });
        } else if id == oid::CERT_BAG {
            if let Some(der) = read_typed_bag(value, oid::X509_CERTIFICATE)? {
                out.certs.push(CertEntry { der, attributes });
            }
        } else if id == oid::CRL_BAG {
            if let Some(der) = read_typed_bag(value, oid::X509_CRL)? {
                out.crls.push(der);
            }
        } else if id == oid::SECRET_BAG {
            let mut sr = Reader::new(value);
            let mut s = sr.sequence()?;
            let secret_oid = s.oid()?;
            // Bounded text form (`Display` truncates beyond this size,
            // which would make the type ambiguous).
            if secret_oid.as_bytes().len() > crate::oid::MAX_DISPLAY_OID_LEN {
                return Err(Error::asn1(crate::Asn1Error::InvalidOid, 0));
            }
            let secret_type = secret_oid.to_string();
            let vt = s.read(Tag::context(0, true))?;
            let mut inner = s.enter(&vt)?;
            let v = SecretBytes::from_slice(inner.read_tlv()?.raw);
            inner.finish()?;
            s.finish()?;
            out.secrets.push(SecretEntry {
                secret_type,
                value: v,
                attributes,
            });
        } else if id == oid::SAFE_CONTENTS_BAG {
            read_safe_contents(value, password, opts, depth + 1, budget, out)?;
        }
    }
    Ok(())
}

/// Outer `PFX`: version 3, `authSafe` (`data` content) and optional
/// `macData`.
fn read_pfx(data: &[u8]) -> Result<(&[u8], Option<MacData<'_>>), Error> {
    let mut r = Reader::new(data);
    let mut pfx = r.sequence()?;
    r.finish()?;
    let version = pfx.u64()?;
    if version != 3 {
        return Err(Error::UnsupportedVersion(version));
    }
    let mut ci = pfx.sequence()?;
    if ci.oid()? != oid::PKCS7_DATA {
        // signedData: public-key integrity, not supported.
        return Err(Error::Unsupported);
    }
    let auth_safe = explicit_octets(&mut ci)?;
    ci.finish()?;
    let mac = if pfx.is_empty() {
        None
    } else {
        Some(read_mac_data(&mut pfx)?)
    };
    pfx.finish()?;
    Ok((auth_safe, mac))
}

/// Does the PKCS#12 carry a MAC (`PKCS12_mac_present`)?
///
/// # Errors
///
/// DER errors of the outer structure, unsupported version or content.
pub fn has_mac(data: &[u8]) -> Result<bool, Error> {
    Ok(read_pfx(data)?.1.is_some())
}

/// Verifies only the integrity protection with `password`, decrypting
/// nothing (`PKCS12_verify_mac`).
///
/// # Errors
///
/// As [`parse`] for the outer structure and the MAC:
/// [`Error::MacVerifyFailed`], [`Error::MacMissing`] (even with
/// `allow_no_mac`: there is nothing to verify), `Prohibited` for a classic
/// MAC.
pub fn verify_mac_only(
    data: &[u8],
    password: &[u8],
    opts: &ParseOptions,
) -> Result<Integrity, Error> {
    let (auth_safe, mac) = read_pfx(data)?;
    let mac = mac.ok_or(Error::MacMissing)?;
    let mut budget = opts.limits.max_total_pbkdf2_iterations;
    verify_mac(&mac, auth_safe, password, &opts.limits, &mut budget)
}

/// Reads a PKCS#12 (DER) with `password`.
///
/// # Errors
///
/// - [`Error::MacVerifyFailed`]: wrong password or tampered file;
/// - [`Error::MacMissing`]: no MAC and `allow_no_mac` false;
/// - `Prohibited`: classic MAC (PKCS12KDF) or MD5, SHA-1 PRF, PKCS#12
///   PBEs (3DES, RC2, RC4), PBES1;
/// - [`Error::KdfLimit`], [`Error::DecryptionFailed`],
///   [`Error::Unsupported`] (public-key integrity, `envelopedData`),
///   DER errors and errors of the contained keys.
pub fn parse(data: &[u8], password: &[u8], opts: &ParseOptions) -> Result<Pkcs12, Error> {
    let (auth_safe, mac) = read_pfx(data)?;
    // PBKDF2 iterations left for the whole file (MAC and bags).
    let mut budget = opts.limits.max_total_pbkdf2_iterations;
    let integrity = match mac {
        None if !opts.allow_no_mac => return Err(Error::MacMissing),
        None => Integrity::None,
        Some(mac) => verify_mac(&mac, auth_safe, password, &opts.limits, &mut budget)?,
    };

    let mut out = Pkcs12 {
        keys: Vec::new(),
        certs: Vec::new(),
        crls: Vec::new(),
        secrets: Vec::new(),
        integrity,
    };
    let mut ar = Reader::new(auth_safe);
    let mut list = ar.sequence()?;
    ar.finish()?;
    while !list.is_empty() {
        let mut ci = list.sequence()?;
        let ct = ci.oid()?;
        if ct == oid::PKCS7_DATA {
            let contents = explicit_octets(&mut ci)?;
            read_safe_contents(contents, password, opts, 0, &mut budget, &mut out)?;
        } else if ct == oid::PKCS7_ENCRYPTED_DATA {
            let mut e = ci.explicit(0)?.ok_or(Error::Unsupported)?;
            let mut ed = e.sequence()?;
            e.finish()?;
            let _version = ed.u64()?;
            let mut eci = ed.sequence()?;
            if eci.oid()? != oid::PKCS7_DATA {
                return Err(Error::Unsupported);
            }
            let alg = AlgorithmIdentifier::read(&mut eci)?;
            let ciphertext = encrypted_content(&mut eci)?;
            eci.finish()?;
            // unprotectedAttrs [1] ignored.
            ed.read_optional(Tag::context(1, true))?;
            ed.finish()?;
            let params = Pbes2::from_algorithm(&alg)?;
            let Kdf::Pbkdf2 { iterations, .. } = params.kdf;
            opts.limits.charge(&mut budget, iterations)?;
            let plain = pkcs5::decrypt(&params, password, ciphertext, &opts.limits)?;
            read_safe_contents(
                plain.expose_secret(),
                password,
                opts,
                0,
                &mut budget,
                &mut out,
            )
            .map_err(|e| match e {
                // Unreadable structure after decryption: same error
                // as a wrong password (no oracle).
                Error::Asn1 { .. } => Error::DecryptionFailed,
                other => other,
            })?;
        } else {
            // envelopedData (public-key encryption): out of scope.
            return Err(Error::Unsupported);
        }
        ci.finish()?;
    }
    Ok(out)
}

// ------------------------------------------------------------------- writing

/// Integrity protection when writing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MacParams {
    /// PBMAC1 (RFC 9579): PBKDF2 with `prf`, HMAC with the same function.
    Pbmac1 {
        /// PBKDF2 PRF and HMAC of the MAC.
        prf: Prf,
        /// Iterations.
        iterations: u64,
        /// Salt size.
        salt_len: usize,
    },
}

/// Writing parameters.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExportParams {
    /// Key encryption (`None`: plaintext `keyBag`, `-keypbe NONE`).
    pub key_pbe: Option<Pbes2Params>,
    /// Certificate encryption (`None`: plaintext, `-certpbe NONE`).
    pub cert_pbe: Option<Pbes2Params>,
    /// MAC (`None`: no MAC, `-nomac`; not recommended).
    pub mac: Option<MacParams>,
}

impl Default for ExportParams {
    /// [`ExportParams::recommended`] (decisions.md §1.10).
    fn default() -> Self {
        Self::recommended()
    }
}

impl ExportParams {
    /// OpenTLS default: PBES2 [`Pbes2Params::recommended`] (600,000
    /// iterations) for keys and certificates, PBMAC1 MAC
    /// (PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte salt): same
    /// cost per password guess as the encryption.
    #[must_use]
    pub const fn recommended() -> Self {
        Self {
            key_pbe: Some(Pbes2Params::recommended()),
            cert_pbe: Some(Pbes2Params::recommended()),
            mac: Some(MacParams::Pbmac1 {
                prf: Prf::HmacSha256,
                iterations: pkcs5::DEFAULT_PBKDF2_ITERATIONS,
                salt_len: 16,
            }),
        }
    }
}

/// Encodes a `SafeBag`: `bagId`, `[0] EXPLICIT value`, attributes.
fn safe_bag(id: Oid, value: &dyn Encode, attrs: &Attributes) -> Result<SecretBytes, Error> {
    let explicit = Constructed {
        tag: Tag::context(0, true),
        items: &[value],
    };
    let attrs = encode_attributes(attrs)?;
    let attrs_raw = attrs.as_deref().map(Raw);
    let mut items: Vec<&dyn Encode> = vec![&id, &explicit];
    if let Some(a) = &attrs_raw {
        items.push(a);
    }
    der::to_secret(&Constructed {
        tag: Tag::SEQUENCE,
        items: &items,
    })
}

/// `SEQUENCE OF` the already encoded elements `bags`.
fn sequence_of(bags: &[SecretBytes]) -> Result<SecretBytes, Error> {
    let raws: Vec<Raw<'_>> = bags.iter().map(|b| Raw(b.expose_secret())).collect();
    let items: Vec<&dyn Encode> = raws.iter().map(|r| r as &dyn Encode).collect();
    der::to_secret(&Constructed {
        tag: Tag::SEQUENCE,
        items: &items,
    })
}

/// `data` or `encryptedData` `ContentInfo` containing `safe_contents`.
fn content_info(
    safe_contents: &[u8],
    pbe: Option<&Pbes2Params>,
    password: &[u8],
) -> Result<SecretBytes, Error> {
    match pbe {
        None => {
            let octets = OctetString(safe_contents);
            let explicit = Constructed {
                tag: Tag::context(0, true),
                items: &[&octets],
            };
            der::to_secret(&Constructed {
                tag: Tag::SEQUENCE,
                items: &[&oid::PKCS7_DATA, &explicit],
            })
        }
        Some(params) => {
            let (alg, ct) = pkcs5::encrypt(params, password, safe_contents)?;
            let alg_raw = Raw(&alg);
            let content = Primitive {
                tag: Tag::context(0, false),
                content: &ct,
            };
            let eci = Constructed {
                tag: Tag::SEQUENCE,
                items: &[&oid::PKCS7_DATA, &alg_raw, &content],
            };
            let ed = Constructed {
                tag: Tag::SEQUENCE,
                items: &[&SmallUint(0), &eci],
            };
            let explicit = Constructed {
                tag: Tag::context(0, true),
                items: &[&ed],
            };
            der::to_secret(&Constructed {
                tag: Tag::SEQUENCE,
                items: &[&oid::PKCS7_ENCRYPTED_DATA, &explicit],
            })
        }
    }
}

/// Encodes `MacData` for `auth_safe`.
fn mac_data(params: &MacParams, password: &[u8], auth_safe: &[u8]) -> Result<Vec<u8>, Error> {
    match *params {
        MacParams::Pbmac1 {
            prf,
            iterations,
            salt_len,
        } => {
            if !(8..=1024).contains(&salt_len) || iterations == 0 {
                return Err(Error::KdfLimit);
            }
            let (prf_oid, md) = prf.entry();
            let key_len = md.output_len();
            let mut salt = vec![0u8; salt_len];
            crypto_core::rand::bytes(&mut salt)?;
            let mut key = SecretBytes::zeroed(key_len);
            pbkdf2_hmac(md, password, &salt, iterations, key.expose_secret_mut())?;
            let mut tag = vec![0u8; md.output_len()];
            hmac(md, key.expose_secret(), auth_safe, &mut tag)?;
            let prf_alg = AlgId {
                oid: prf_oid,
                params: AlgParams::Null,
            };
            let kdf_params = Constructed {
                tag: Tag::SEQUENCE,
                items: &[
                    &OctetString(&salt),
                    &SmallUint(iterations),
                    &SmallUint(key_len as u64),
                    &prf_alg,
                ],
            };
            let kdf = AlgId {
                oid: oid::PBKDF2,
                params: AlgParams::Der(&kdf_params),
            };
            let pbmac1_params = Constructed {
                tag: Tag::SEQUENCE,
                items: &[&kdf, &prf_alg],
            };
            let alg = AlgId {
                oid: oid::PBMAC1,
                params: AlgParams::Der(&pbmac1_params),
            };
            let di = Constructed {
                tag: Tag::SEQUENCE,
                items: &[&alg, &OctetString(&tag)],
            };
            // macSalt and iterations: ignored by PBMAC1 (RFC 9579 §3),
            // written as OpenSSL does.
            der::to_vec(&Constructed {
                tag: Tag::SEQUENCE,
                items: &[&di, &OctetString(&salt), &SmallUint(iterations)],
            })
        }
    }
}

/// Creates a PKCS#12 the way `openssl pkcs12 -export` does.
///
/// - `key` and `cert`: key and certificate of the entity (at least one of
///   the two); if both are present, they must match and
///   receive `localKeyID` = SHA-256 of the certificate (decisions, section 1.14);
/// - `chain`: additional certificates (without attributes);
/// - `friendly_name`: on the key and on its certificate.
///
/// # Errors
///
/// [`Error::InvalidKey`] (mismatched key and certificate),
/// [`Error::InvalidAttribute`] (name outside the Basic Multilingual Plane or
/// longer than 255 characters),
/// [`Error::Unsupported`] if there is nothing to export, encoding,
/// encryption or random generator errors.
pub fn export(
    key: Option<&PrivateKey>,
    cert: Option<&[u8]>,
    chain: &[&[u8]],
    friendly_name: Option<&str>,
    password: &[u8],
    params: &ExportParams,
) -> Result<SecretBytes, Error> {
    if key.is_none() && cert.is_none() && chain.is_empty() {
        return Err(Error::Unsupported);
    }
    let local_key_id = match (key, cert) {
        (Some(k), Some(c)) => {
            if CertRef::parse(c)?.spki != k.public_key().to_der()?.as_slice() {
                return Err(Error::InvalidKey);
            }
            let mut id = vec![0u8; 32];
            crypto_core::digest::hash(DigestAlgorithm::Sha256, c, &mut id)?;
            Some(id)
        }
        _ => None,
    };
    let entity_attrs = Attributes {
        friendly_name: friendly_name.map(str::to_owned),
        local_key_id,
    };

    let mut parts: Vec<SecretBytes> = Vec::new();
    // Certificates: entity then chain.
    let mut cert_bags = Vec::new();
    for (i, c) in cert.into_iter().chain(chain.iter().copied()).enumerate() {
        let explicit = Constructed {
            tag: Tag::context(0, true),
            items: &[&OctetString(c)],
        };
        let value = Constructed {
            tag: Tag::SEQUENCE,
            items: &[&oid::X509_CERTIFICATE, &explicit],
        };
        let attrs = if i == 0 && cert.is_some() {
            entity_attrs.clone()
        } else {
            Attributes::default()
        };
        cert_bags.push(safe_bag(oid::CERT_BAG, &value, &attrs)?);
    }
    if !cert_bags.is_empty() {
        let sc = sequence_of(&cert_bags)?;
        parts.push(content_info(
            sc.expose_secret(),
            params.cert_pbe.as_ref(),
            password,
        )?);
    }
    // Key.
    if let Some(k) = key {
        let bag = match &params.key_pbe {
            Some(pbe) => {
                let enc = k.to_encrypted_der(password, pbe)?;
                safe_bag(oid::PKCS8_SHROUDED_KEY_BAG, &Raw(&enc), &entity_attrs)?
            }
            None => {
                let plain = k.to_der()?;
                safe_bag(oid::KEY_BAG, &Raw(plain.expose_secret()), &entity_attrs)?
            }
        };
        let sc = sequence_of(core::slice::from_ref(&bag))?;
        parts.push(content_info(sc.expose_secret(), None, password)?);
    }
    let auth_safe = sequence_of(&parts)?;
    let mac = match &params.mac {
        Some(m) => Some(mac_data(m, password, auth_safe.expose_secret())?),
        None => None,
    };
    let octets = OctetString(auth_safe.expose_secret());
    let explicit = Constructed {
        tag: Tag::context(0, true),
        items: &[&octets],
    };
    let ci = Constructed {
        tag: Tag::SEQUENCE,
        items: &[&oid::PKCS7_DATA, &explicit],
    };
    let mac_raw = mac.as_deref().map(Raw);
    let mut items: Vec<&dyn Encode> = vec![&SmallUint(3), &ci];
    if let Some(m) = &mac_raw {
        items.push(m);
    }
    der::to_secret(&Constructed {
        tag: Tag::SEQUENCE,
        items: &items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_core::curve25519::Ed25519PrivateKey;

    /// Fast parameters for the tests.
    fn quick() -> ExportParams {
        let pbe = Pbes2Params {
            kdf: pkcs5::Kdf::Pbkdf2 {
                prf: Prf::HmacSha256,
                iterations: 2,
            },
            cipher: pkcs5::Cipher::Aes128Cbc,
            salt_len: 8,
        };
        ExportParams {
            key_pbe: Some(pbe),
            cert_pbe: Some(pbe),
            mac: Some(MacParams::Pbmac1 {
                prf: Prf::HmacSha256,
                iterations: 2,
                salt_len: 8,
            }),
        }
    }

    /// MAC checked alone (`PKCS12_verify_mac`, `PKCS12_mac_present`).
    #[test]
    fn mac_only_checks() {
        let key = PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::from_seed(&[5; 32])));
        let o = ParseOptions::default();
        let p12 = export(Some(&key), None, &[], None, b"pw", &quick()).unwrap();
        assert_eq!(has_mac(p12.expose_secret()), Ok(true));
        assert_eq!(
            verify_mac_only(p12.expose_secret(), b"pw", &o),
            Ok(Integrity::Pbmac1)
        );
        assert_eq!(
            verify_mac_only(p12.expose_secret(), b"other", &o),
            Err(Error::MacVerifyFailed)
        );
        let bare = ExportParams {
            mac: None,
            ..quick()
        };
        let p12 = export(Some(&key), None, &[], None, b"pw", &bare).unwrap();
        assert_eq!(has_mac(p12.expose_secret()), Ok(false));
        assert_eq!(
            verify_mac_only(p12.expose_secret(), b"pw", &o),
            Err(Error::MacMissing)
        );
        assert!(has_mac(&[0x30, 0x00]).is_err());
    }

    /// Key only: round trip, wrong password, missing MAC.
    #[test]
    fn key_only_round_trip() {
        let key = PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::from_seed(&[4; 32])));
        for mac in [
            quick().mac,
            Some(MacParams::Pbmac1 {
                prf: Prf::HmacSha512,
                iterations: 2,
                salt_len: 16,
            }),
        ] {
            for key_pbe in [quick().key_pbe, None] {
                let params = ExportParams {
                    mac,
                    key_pbe,
                    ..quick()
                };
                let p12 = export(Some(&key), None, &[], Some("clé"), b"pw", &params).unwrap();
                let got = parse(p12.expose_secret(), b"pw", &ParseOptions::default()).unwrap();
                assert_eq!(got.keys.len(), 1);
                let entry = got.keys.first().unwrap();
                assert!(
                    entry
                        .key
                        .to_der()
                        .unwrap()
                        .ct_eq(key.to_der().unwrap().expose_secret())
                );
                assert_eq!(entry.attributes.friendly_name.as_deref(), Some("clé"));
                // Key only: no certificate, hence no `localKeyID`.
                assert_eq!(entry.attributes.local_key_id, None);
                assert_eq!(
                    parse(p12.expose_secret(), b"PW", &ParseOptions::default()).err(),
                    Some(Error::MacVerifyFailed)
                );
            }
        }
        let params = ExportParams {
            mac: None,
            ..quick()
        };
        let p12 = export(Some(&key), None, &[], None, b"pw", &params).unwrap();
        assert_eq!(
            parse(p12.expose_secret(), b"pw", &ParseOptions::default()).err(),
            Some(Error::MacMissing)
        );
        let opts = ParseOptions {
            allow_no_mac: true,
            ..ParseOptions::default()
        };
        let got = parse(p12.expose_secret(), b"pw", &opts).unwrap();
        assert_eq!(got.integrity, Integrity::None);
    }

    /// DER TLV with a definite length (tests).
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(u8::try_from(n).unwrap());
        } else {
            let b = u32::try_from(n).unwrap().to_be_bytes();
            let skip = b.iter().take_while(|&&x| x == 0).count();
            out.push(0x80 | u8::try_from(4 - skip).unwrap());
            out.extend_from_slice(&b[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    /// MAC-less PFX holding `n` copies of a shrouded key bag.
    fn pfx_with_shrouded_bags(epki: &[u8], n: usize) -> Vec<u8> {
        let bag = tlv(
            0x30,
            &[
                tlv(0x06, oid::PKCS8_SHROUDED_KEY_BAG.as_bytes()),
                tlv(0xA0, epki),
            ]
            .concat(),
        );
        let safe_contents = tlv(0x30, &bag.repeat(n));
        let content_info = tlv(
            0x30,
            &[
                tlv(0x06, oid::PKCS7_DATA.as_bytes()),
                tlv(0xA0, &tlv(0x04, &safe_contents)),
            ]
            .concat(),
        );
        let auth_safe = tlv(0x30, &content_info);
        let outer = tlv(
            0x30,
            &[
                tlv(0x06, oid::PKCS7_DATA.as_bytes()),
                tlv(0xA0, &tlv(0x04, &auth_safe)),
            ]
            .concat(),
        );
        tlv(0x30, &[vec![0x02, 0x01, 0x03], outer].concat())
    }

    /// Anti-DoS: the PBKDF2 iterations are summed over the whole file
    /// (MAC and every encrypted bag) and bounded.
    #[test]
    fn pbkdf2_budget_is_global() {
        let key = PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::from_seed(&[9; 32])));
        // Encrypted key (2 iterations) + PBMAC1 (2 iterations) = 4.
        let p12 = export(Some(&key), None, &[], None, b"pw", &quick()).unwrap();
        let with_total = |t| ParseOptions {
            limits: DecryptLimits {
                max_total_pbkdf2_iterations: t,
                ..DecryptLimits::default()
            },
            ..ParseOptions::default()
        };
        assert!(parse(p12.expose_secret(), b"pw", &with_total(4)).is_ok());
        assert_eq!(
            parse(p12.expose_secret(), b"pw", &with_total(3)).err(),
            Some(Error::KdfLimit)
        );
        // Many encrypted bags: each one is within the per-derivation
        // bound, their sum is not.
        let pbe = quick().key_pbe.unwrap();
        let epki = key.to_encrypted_der(b"pw", &pbe).unwrap();
        let opts = ParseOptions {
            allow_no_mac: true,
            ..with_total(20)
        };
        let ten = pfx_with_shrouded_bags(&epki, 10);
        assert_eq!(parse(&ten, b"pw", &opts).unwrap().keys.len(), 10);
        let many = pfx_with_shrouded_bags(&epki, 1000);
        assert_eq!(parse(&many, b"pw", &opts).err(), Some(Error::KdfLimit));
    }

    /// PBMAC1 salt shorter than 8 bytes: refused when reading (RFC 8018
    /// §4.1); 8 bytes accepted.
    #[test]
    fn pbmac1_salt_floor() {
        let hmac = tlv(
            0x30,
            &[
                tlv(0x06, oid::HMAC_WITH_SHA256.as_bytes()),
                vec![0x05, 0x00],
            ]
            .concat(),
        );
        let alg = |salt_len: usize| {
            let kdf_params = tlv(
                0x30,
                &[
                    tlv(0x04, &vec![0x11; salt_len]),
                    vec![0x02, 0x01, 0x01, 0x02, 0x01, 0x20],
                    hmac.clone(),
                ]
                .concat(),
            );
            let kdf = tlv(
                0x30,
                &[tlv(0x06, oid::PBKDF2.as_bytes()), kdf_params].concat(),
            );
            tlv(
                0x30,
                &[
                    tlv(0x06, oid::PBMAC1.as_bytes()),
                    tlv(0x30, &[kdf, hmac.clone()].concat()),
                ]
                .concat(),
            )
        };
        for (len, ok) in [(0, false), (7, false), (8, true), (16, true)] {
            let der = alg(len);
            let a = AlgorithmIdentifier::read(&mut Reader::new(&der)).unwrap();
            match read_pbmac1(&a) {
                Ok(p) => assert!(ok && p.salt.len() == len),
                Err(e) => assert!(!ok && e == Error::KdfLimit, "{len}: {e:?}"),
            }
        }
    }

    /// PFX version other than 3: `UnsupportedVersion`.
    #[test]
    fn bad_version() {
        let key = PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::from_seed(&[7; 32])));
        let p12 = export(Some(&key), None, &[], None, b"pw", &quick()).unwrap();
        let mut bytes = p12.expose_secret().to_vec();
        // Header `30 82 LL LL`, then `version INTEGER` = `02 01 03`.
        assert_eq!(bytes.get(4..7), Some(&[0x02, 0x01, 0x03][..]));
        if let Some(v) = bytes.get_mut(6) {
            *v = 4;
        }
        assert_eq!(
            parse(&bytes, b"pw", &ParseOptions::default()).err(),
            Some(Error::UnsupportedVersion(4))
        );
    }

    /// Empty password.
    #[test]
    fn empty_password() {
        let key = PrivateKey::Ed25519(Box::new(Ed25519PrivateKey::from_seed(&[5; 32])));
        let p12 = export(Some(&key), None, &[], None, b"", &quick()).unwrap();
        assert!(parse(p12.expose_secret(), b"", &ParseOptions::default()).is_ok());
    }

    /// Classic MAC (PKCS12KDF): refused with `Prohibited`.
    #[test]
    fn classic_mac_is_prohibited() {
        let alg_der = der::to_vec(&AlgId {
            oid: oid::SHA256,
            params: AlgParams::Null,
        })
        .unwrap();
        let mac = MacData {
            algorithm: AlgorithmIdentifier::read(&mut Reader::new(&alg_der)).unwrap(),
            digest: &[0; 32],
        };
        let mut budget = u64::MAX;
        assert!(matches!(
            verify_mac(&mac, b"x", b"pw", &DecryptLimits::default(), &mut budget),
            Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
        ));
    }

    /// Bag attributes (decisions, section 1.14): round trip, DER sort, refusal of
    /// ambiguous or wrongly typed forms.
    #[test]
    fn bag_attributes_are_read_strictly() {
        let attrs = Attributes {
            friendly_name: Some("Clé été".to_owned()),
            local_key_id: Some(vec![1, 2, 3]),
        };
        let der = encode_attributes(&attrs).unwrap().unwrap();
        let back = read_attributes(&mut Reader::new(&der)).unwrap();
        assert_eq!(back, attrs);
        assert_eq!(encode_attributes(&Attributes::default()).unwrap(), None);
        // Outside the BMP, name too long: refused when writing.
        for bad in ["😀".to_owned(), "x".repeat(256)] {
            let a = Attributes {
                friendly_name: Some(bad),
                local_key_id: None,
            };
            assert_eq!(encode_attributes(&a).err(), Some(Error::InvalidAttribute));
        }
        // Builds a `bagAttributes` from encoded attributes.
        let set = |items: &[Vec<u8>]| {
            let raws: Vec<Raw<'_>> = items.iter().map(|x| Raw(x)).collect();
            let refs: Vec<&dyn Encode> = raws.iter().map(|x| x as &dyn Encode).collect();
            der::to_vec(&Constructed {
                tag: Tag::SET,
                items: &refs,
            })
            .unwrap()
        };
        let one = |id: Oid, values: &[u8]| {
            der::to_vec(&Constructed {
                tag: Tag::SEQUENCE,
                items: &[
                    &id,
                    &Primitive {
                        tag: Tag::SET,
                        content: values,
                    },
                ],
            })
            .unwrap()
        };
        let kid = der::to_vec(&OctetString(&[7])).unwrap();
        // Duplicate attribute.
        let dup = set(&[one(LOCAL_KEY_ID, &kid), one(LOCAL_KEY_ID, &kid)]);
        assert_eq!(
            read_attributes(&mut Reader::new(&dup)).err(),
            Some(Error::DuplicateAttribute)
        );
        // Two values, empty set, wrong type, odd BMPString.
        for bad in [
            set(&[one(LOCAL_KEY_ID, &[kid.clone(), kid.clone()].concat())]),
            set(&[one(LOCAL_KEY_ID, &[])]),
            set(&[one(FRIENDLY_NAME, &kid)]),
            set(&[one(FRIENDLY_NAME, &[0x1E, 0x01, 0x41])]),
        ] {
            assert_eq!(
                read_attributes(&mut Reader::new(&bad)).err(),
                Some(Error::InvalidAttribute)
            );
        }
        // Unknown attribute: ignored.
        let other = set(&[one(Oid::from_dotted("1.2.3.4"), &kid)]);
        assert_eq!(
            read_attributes(&mut Reader::new(&other)).unwrap(),
            Attributes::default()
        );
    }
}
