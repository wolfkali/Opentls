//! Generic decoder: recognition and decoding of every object in a
//! PEM, DER or binary input (equivalent of `OSSL_DECODER` and of the
//! `OSSL_STORE` file loader, basis of `openssl storeutl`).
//!
//! | Form | Objects |
//! |---|---|
//! | PEM | each recognised block, in order (keys, EC parameters, certificates, CRLs, CSRs) |
//! | DER | PKCS#12, PKCS#8 (encrypted or not), SPKI, certificate, CRL, CSR, traditional keys, EC parameters |
//!
//! PKCS#7 / CMS, OpenSSH keys, MSBLOB / PVK and DH parameters are removed
//! (`docs/specs/decisions.md` §1.12): their PEM blocks are refused
//! (`Prohibited`), the binary formats are no longer recognised.
//!
//! ## Choices
//!
//! - Certificates, CRLs and CSRs are recognised **structurally** and
//!   returned as DER without validation (their parsing belongs to `pki-x509`).
//! - An encrypted object without a password gives [`Error::PasswordRequired`];
//!   unknown PEM blocks are ignored (as in `storeutl`).
//! - The decryption bounds ([`DecryptLimits`]) apply to PKCS#8
//!   and PKCS#12.
//!
//! Validation: module tests; `tests/key_oracles.rs` (OpenSSL
//! multi-object files: same object list as `openssl storeutl`).

use crate::Error;
use crate::der::{Reader, Tag};
use crate::key::{PrivateKey, PublicKey};
use crate::params::DomainParams;
use crate::pem::{self, Label};
use crate::pkcs5::DecryptLimits;
use crate::pkcs12::{self, ParseOptions};

/// Decoded object.
#[non_exhaustive]
pub enum Object {
    /// Private key (boxed: a move copies only a pointer).
    PrivateKey(Box<PrivateKey>),
    /// Public key.
    PublicKey(PublicKey),
    /// Domain parameters.
    Params(DomainParams),
    /// X.509 certificate (DER, not validated).
    Certificate(Vec<u8>),
    /// CRL (DER, not validated).
    Crl(Vec<u8>),
    /// PKCS#10 certificate request (DER, not validated).
    CertificateRequest(Vec<u8>),
}

impl Object {
    /// Type name, as in `storeutl` (`Certificate`, `Pkey`, `Public key`,
    /// `Parameters`, `CRL`; `Name` is not produced).
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::PrivateKey(_) => "Pkey",
            Self::PublicKey(_) => "Public key",
            Self::Params(_) => "Parameters",
            Self::Certificate(_) => "Certificate",
            Self::Crl(_) => "CRL",
            Self::CertificateRequest(_) => "Certificate request",
        }
    }
}

impl core::fmt::Debug for Object {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PrivateKey(k) => write!(f, "Object::PrivateKey({k:?})"),
            Self::PublicKey(k) => write!(f, "Object::PublicKey({k:?})"),
            Self::Params(p) => write!(f, "Object::Params({p:?})"),
            Self::Certificate(d) => write!(f, "Object::Certificate({} bytes)", d.len()),
            Self::Crl(d) => write!(f, "Object::Crl({} bytes)", d.len()),
            Self::CertificateRequest(d) => {
                write!(f, "Object::CertificateRequest({} bytes)", d.len())
            }
        }
    }
}

/// Loading options.
#[derive(Clone, Copy, Debug, Default)]
pub struct LoadOptions<'a> {
    /// Password (encrypted PKCS#8, PKCS#12).
    pub password: Option<&'a [u8]>,
    /// Decryption bounds.
    pub limits: DecryptLimits,
}

/// Form of an X.509 `SIGNED{…}`: `SEQUENCE { tbs SEQUENCE, AlgId, BIT
/// STRING }`; returns the reader over `tbs`.
fn signed_tbs(der: &[u8]) -> Option<Reader<'_>> {
    let mut r = Reader::new(der);
    let mut s = r.sequence().ok()?;
    r.finish().ok()?;
    let tbs = s.sequence().ok()?;
    s.read(Tag::SEQUENCE).ok()?;
    s.read(Tag::BIT_STRING).ok()?;
    s.finish().ok()?;
    Some(tbs)
}

/// Structurally classifies an X.509 signed object.
fn classify_signed(der: &[u8]) -> Option<Object> {
    let mut tbs = signed_tbs(der)?;
    // Certificate: optional [0] version, INTEGER, AlgId, Name, Validity
    // (SEQUENCE of two times).
    let mut probe = tbs.clone();
    probe.explicit(0).ok()?;
    if probe.read(Tag::INTEGER).is_ok()
        && probe.read(Tag::SEQUENCE).is_ok()
        && probe.read(Tag::SEQUENCE).is_ok()
        && probe
            .read(Tag::SEQUENCE)
            .is_ok_and(|v| v.value.first().is_some_and(|&t| t == 0x17 || t == 0x18))
    {
        return Some(Object::Certificate(der.to_vec()));
    }
    // CSR: INTEGER 0, Name, SPKI, [0] attributes.
    let mut probe = tbs.clone();
    if probe.u64().is_ok_and(|v| v == 0)
        && probe.read(Tag::SEQUENCE).is_ok()
        && probe.read(Tag::SEQUENCE).is_ok()
        && probe.peek_tag() == Some(Tag::context(0, true))
    {
        return Some(Object::CertificateRequest(der.to_vec()));
    }
    // CRL: optional INTEGER, AlgId, Name, time.
    tbs.read_optional(Tag::INTEGER).ok()?;
    if tbs.read(Tag::SEQUENCE).is_ok()
        && tbs.read(Tag::SEQUENCE).is_ok()
        && matches!(tbs.peek_tag(), Some(Tag::UTC_TIME | Tag::GENERALIZED_TIME))
    {
        return Some(Object::Crl(der.to_vec()));
    }
    None
}

/// `Ok(Some(v))` on success, `Ok(None)` if the attempt does not
/// recognise the input, `Err` for a policy refusal (`Prohibited`): a
/// recognised but proscribed object is reported as such, never as
/// "unrecognised".
fn attempt<T>(r: Result<T, Error>) -> Result<Option<T>, Error> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.is_prohibited() => Err(e),
        Err(_) => Ok(None),
    }
}

/// Decodes a standalone DER.
fn from_der(der: &[u8], opts: &LoadOptions<'_>, out: &mut Vec<Object>) -> Result<(), Error> {
    // PKCS#12: SEQUENCE { INTEGER 3, ContentInfo, … }.
    let looks_p12 = {
        let mut r = Reader::new(der);
        r.sequence()
            .is_ok_and(|mut s| s.u64().is_ok_and(|v| v == 3))
    };
    if looks_p12 {
        let pw = opts.password.ok_or(Error::PasswordRequired)?;
        let p = pkcs12::parse(
            der,
            pw,
            &ParseOptions {
                limits: opts.limits,
                ..ParseOptions::default()
            },
        )?;
        out.extend(
            p.keys
                .into_iter()
                .map(|k| Object::PrivateKey(Box::new(k.key))),
        );
        out.extend(p.certs.into_iter().map(|c| Object::Certificate(c.der)));
        out.extend(p.crls.into_iter().map(Object::Crl));
        return Ok(());
    }
    if let Some(k) = attempt(PrivateKey::from_der(der))? {
        out.push(Object::PrivateKey(Box::new(k)));
        return Ok(());
    }
    if crate::pkcs5::EncryptedPrivateKeyInfo::parse(der).is_ok() {
        let pw = opts.password.ok_or(Error::PasswordRequired)?;
        out.push(Object::PrivateKey(Box::new(
            PrivateKey::from_encrypted_der_with_limits(der, pw, &opts.limits)?,
        )));
        return Ok(());
    }
    if let Some(k) = attempt(PublicKey::from_der(der))? {
        out.push(Object::PublicKey(k));
        return Ok(());
    }
    if let Some(o) = classify_signed(der) {
        out.push(o);
        return Ok(());
    }
    if let Some(k) = attempt(crate::pkcs1::decode_private(der))? {
        out.push(Object::PrivateKey(Box::new(PrivateKey::Rsa(k))));
        return Ok(());
    }
    if let Some(k) = attempt(crate::sec1::decode_private(der, None))? {
        out.push(Object::PrivateKey(Box::new(PrivateKey::Ec(k))));
        return Ok(());
    }
    // Bare `RSAPublicKey` guess: any SEQUENCE of two INTEGERs (ECDSA
    // signature…) matches, so a small-modulus refusal here would be
    // misleading: unrecognised instead.
    if let Ok(k) = crate::pkcs1::decode_public(der) {
        out.push(Object::PublicKey(PublicKey::Rsa(k)));
        return Ok(());
    }
    if let Some(p) = attempt(DomainParams::ec_from_der(der))? {
        out.push(Object::Params(p));
        return Ok(());
    }
    Err(Error::Unsupported)
}

/// Loads every recognised object of `data`.
///
/// # Errors
///
/// [`Error::PasswordRequired`] for an encrypted object without a password;
/// [`Error::Unsupported`] if nothing is recognised; errors of objects
/// recognised but invalid.
pub fn load(data: &[u8], opts: &LoadOptions<'_>) -> Result<Vec<Object>, Error> {
    let mut out = Vec::new();
    let is_pem = data.windows(11).any(|w| w == b"-----BEGIN ");
    if !is_pem {
        from_der(data, opts, &mut out)?;
        return Ok(out);
    }
    for block in pem::iter(data) {
        let block = block?;
        let label = block.label();
        match label {
            Label::Certificate | Label::X509Certificate => {
                out.push(Object::Certificate(block.decode_public()?));
            }
            Label::TrustedCertificate => {
                // Certificate followed by OpenSSL trust data.
                let raw = block.decode_public()?;
                let mut r = Reader::new(&raw);
                out.push(Object::Certificate(r.read(Tag::SEQUENCE)?.raw.to_vec()));
            }
            Label::X509Crl => out.push(Object::Crl(block.decode_public()?)),
            Label::CertificateRequest | Label::NewCertificateRequest => {
                out.push(Object::CertificateRequest(block.decode_public()?));
            }
            Label::Pkcs7 | Label::Cms => {
                // PKCS#7 / CMS removed (§1.12).
                crypto_core::policy::check_name("CMS")?;
                return Err(Error::Unsupported);
            }
            // Blocks are read directly, without re-encoding them as a
            // standalone PEM for the per-type readers.
            Label::PublicKey => {
                out.push(Object::PublicKey(PublicKey::from_der(
                    &block.decode_public()?,
                )?));
            }
            Label::RsaPublicKey => out.push(Object::PublicKey(PublicKey::Rsa(
                crate::pkcs1::decode_public(&block.decode_public()?)?,
            ))),
            Label::DhParameters | Label::X942DhParameters => {
                crypto_core::policy::check_name("DH")?;
                return Err(Error::UnsupportedParameters);
            }
            Label::EcParameters => out.push(Object::Params(DomainParams::ec_from_der(
                &block.decode_public()?,
            )?)),
            Label::PrivateKey
            | Label::EncryptedPrivateKey
            | Label::RsaPrivateKey
            | Label::EcPrivateKey
            | Label::DsaPrivateKey => {
                // Read from the block itself (legacy encryption headers
                // included), with the caller's decryption bounds.
                out.push(Object::PrivateKey(Box::new(PrivateKey::from_pem_block(
                    &block,
                    opts.password,
                    &opts.limits,
                )?)));
            }
            other if other.as_str() == "OPENSSH PRIVATE KEY" => {
                // OpenSSH format removed (§1.12).
                crypto_core::policy::check_name("OPENSSH")?;
                return Err(Error::Unsupported);
            }
            _ => {}
        }
    }
    if out.is_empty() {
        return Err(Error::Unsupported);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> LoadOptions<'static> {
        LoadOptions::default()
    }

    /// Historical PEM encryption, with or without `Proc-Type`: refused
    /// as `Prohibited` by `load` (which re-encodes the body) and by
    /// `PrivateKey::from_pem`.
    #[test]
    fn legacy_pem_encryption_is_prohibited() {
        let dek = "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n";
        for headers in [format!("Proc-Type: 4,ENCRYPTED\n{dek}"), dek.to_owned()] {
            for label in ["RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY"] {
                let pem =
                    format!("-----BEGIN {label}-----\n{headers}\nAAAA\n-----END {label}-----\n");
                let e = load(pem.as_bytes(), &opts()).err().unwrap();
                assert!(e.is_prohibited(), "load {label}: {e:?}");
                let e = PrivateKey::from_pem(pem.as_bytes()).err().unwrap();
                assert!(e.is_prohibited(), "from_pem {label}: {e:?}");
                let e = PrivateKey::from_pem_with_password(pem.as_bytes(), b"pw")
                    .err()
                    .unwrap();
                assert!(e.is_prohibited(), "from_pem_with_password {label}: {e:?}");
            }
        }
    }

    /// OpenSSH private keys: `Prohibited` everywhere.
    #[test]
    fn openssh_is_prohibited() {
        let pem = b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
        assert!(load(pem, &opts()).err().unwrap().is_prohibited());
        assert!(PrivateKey::from_pem(pem).err().unwrap().is_prohibited());
    }

    /// DER TLV (tests).
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(u8::try_from(content.len()).unwrap());
        } else {
            let b = u32::try_from(content.len()).unwrap().to_be_bytes();
            let skip = b.iter().take_while(|&&x| x == 0).count();
            out.push(0x80 | u8::try_from(4 - skip).unwrap());
            out.extend_from_slice(&b[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    /// Anti-DoS: a key whose curve OID has a 1 MiB arc is refused
    /// quickly (no quadratic decimal conversion), through the generic
    /// decoder and `PrivateKey::from_der`.
    #[test]
    fn huge_oid_in_key_is_cheap() {
        let mut arc = vec![0x2A];
        arc.extend(core::iter::repeat_n(0xFF, 1 << 20));
        arc.push(0x01);
        let alg = tlv(
            0x30,
            &[
                tlv(0x06, crate::oid::EC_PUBLIC_KEY.as_bytes()),
                tlv(0x06, &arc),
            ]
            .concat(),
        );
        let pkcs8 = tlv(
            0x30,
            &[vec![0x02, 0x01, 0x00], alg, tlv(0x04, &[0x30, 0x00])].concat(),
        );
        let start = std::time::Instant::now();
        assert!(PrivateKey::from_der(&pkcs8).is_err());
        assert!(load(&pkcs8, &opts()).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    /// A DER object recognised but proscribed (DSA PKCS#8) is reported as
    /// `Prohibited`, not as unrecognised.
    #[test]
    fn der_refusals_are_not_swallowed() {
        // PrivateKeyInfo { 0, { id-dsa }, OCTET STRING { INTEGER 1 } }.
        let dsa = [
            0x30, 0x14, 0x02, 0x01, 0x00, 0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x38,
            0x04, 0x01, 0x04, 0x04, 0x02, 0x02, 0x01, 0x01,
        ];
        let e = load(&dsa, &opts()).err().unwrap();
        assert!(e.is_prohibited(), "{e:?}");
        // Unrecognised input: still `Unsupported`.
        assert_eq!(
            load(&[0x30, 0x03, 0x02, 0x01, 0x05], &opts()).err(),
            Some(Error::Unsupported)
        );
    }
}
