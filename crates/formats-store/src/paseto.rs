//! PASETO tokens (decisions.md §1.24): **`v5.local`** (AES-256-CTR +
//! HMAC-SHA-384), **`v5.public`** (ML-DSA-87) and **`v6.public`**
//! (ML-DSA-44), according to `paseto-standard/paseto-spec` (merged on
//! 2026-12-04).
//!
//! - Refused with `Error::Prohibited`: PASETO v1 to v4 and `v6.local`
//!   (XChaCha20 + BLAKE2b, removed from the project).
//! - Algorithm lucidity: the algorithm is carried by the key type
//!   ([`LocalKey`], [`SecretKey`], [`PublicKey`], or an identifier from the
//!   `crypto_core::vault` vault); a token of another version or for
//!   another purpose than the key is refused.
//! - Strict structure: three or four components, non-empty payload,
//!   non-empty footer if present, base64url without padding or
//!   superfluous bits; the actual footer is always authenticated; an
//!   expected footer is compared in constant time.
//! - The payload is returned as bytes (no interpretation of the
//!   JSON claims); `v5.local` returns it in protected memory.
//!
//! The cryptographic construction of `v5.local` (including the inner AES-CTR)
//! is in `crypto_core::paseto`.
//!
//! Validation: official `v5.json` and `v6.json` vectors (files
//! `tests/vectors/paseto/`), module tests.

use crate::Error;
use crate::base64::{url_decode_to_vec, url_encode_to_string};
use crypto_core::paseto::{
    V5_KEY_LEN, V5_NONCE_LEN, V5_TAG_LEN, pae, v5_local_open, v5_local_seal,
};
use crypto_core::pqc::{MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey};
use crypto_core::secret::SecretBytes;
use crypto_core::vault::{SecretId, SecretVault, Signing, Symmetric};

/// Version of a signed token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// v5 (ML-DSA-87).
    V5,
    /// v6 (ML-DSA-44).
    V6,
}

impl Version {
    /// Version bound to ML-DSA parameters `p` (algorithm lucidity: the
    /// version follows the key): ML-DSA-87 → v5, ML-DSA-44 → v6; `None`
    /// for ML-DSA-65, which no PASETO version uses.
    #[must_use]
    pub const fn for_params(p: MlDsaParams) -> Option<Self> {
        match p {
            MlDsaParams::MlDsa87 => Some(Self::V5),
            MlDsaParams::MlDsa44 => Some(Self::V6),
            MlDsaParams::MlDsa65 => None,
        }
    }

    /// Version prefix (`v5`, `v6`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V5 => "v5",
            Self::V6 => "v6",
        }
    }

    /// ML-DSA parameters of `public`.
    const fn params(self) -> MlDsaParams {
        match self {
            Self::V5 => MlDsaParams::MlDsa87,
            Self::V6 => MlDsaParams::MlDsa44,
        }
    }

    /// `public` header.
    const fn public_header(self) -> &'static str {
        match self {
            Self::V5 => "v5.public.",
            Self::V6 => "v6.public.",
        }
    }

    /// Signature size.
    const fn sig_len(self) -> usize {
        match self {
            Self::V5 => 4627,
            Self::V6 => 2420,
        }
    }

    /// Public key size.
    const fn pk_len(self) -> usize {
        match self {
            Self::V5 => 2592,
            Self::V6 => 1312,
        }
    }
}

/// `v5.local` symmetric key (32 bytes, protected memory).
pub struct LocalKey(SecretBytes);

impl core::fmt::Debug for LocalKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LocalKey(v5.local)")
    }
}

impl LocalKey {
    /// Supplied key (32 bytes).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for any other size.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if key.len() != V5_KEY_LEN {
            return Err(Error::InvalidKey);
        }
        Ok(Self(SecretBytes::from_slice(key)))
    }

    /// Random key.
    ///
    /// # Errors
    ///
    /// Random generator unavailable.
    pub fn generate() -> Result<Self, Error> {
        let mut k = SecretBytes::zeroed(V5_KEY_LEN);
        crypto_core::rand::bytes(k.expose_secret_mut())?;
        Ok(Self(k))
    }
}

/// `v5.public` / `v6.public` secret key (32-byte ML-DSA seed).
pub struct SecretKey {
    /// Version.
    version: Version,
    /// Expanded ML-DSA key.
    key: MlDsaPrivateKey,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretKey({:?}.public)", self.version)
    }
}

impl SecretKey {
    /// Key of `version` expanded from its seed (32 bytes).
    #[must_use]
    pub fn from_seed(version: Version, seed: &[u8; 32]) -> Self {
        Self {
            version,
            key: MlDsaPrivateKey::from_seed(version.params(), seed),
        }
    }

    /// Random key of `version`.
    ///
    /// # Errors
    ///
    /// Random generator unavailable.
    pub fn generate(version: Version) -> Result<Self, Error> {
        Ok(Self {
            version,
            key: MlDsaPrivateKey::generate(version.params())?,
        })
    }

    /// Key from an existing ML-DSA private key (seed or expanded form, as
    /// read from PKCS#8: `opentls genpkey -algorithm ML-DSA-87`); the
    /// version follows the key's parameters ([`Version::for_params`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`]: ML-DSA-65 (no PASETO version).
    pub fn from_ml_dsa(key: MlDsaPrivateKey) -> Result<Self, Error> {
        let version = Version::for_params(key.params()).ok_or(Error::InvalidKey)?;
        Ok(Self { version, key })
    }

    /// Version of the tokens this key signs.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.version
    }

    /// Associated public key.
    ///
    /// # Errors
    ///
    /// Encoding impossible (does not happen with a valid key).
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        PublicKey::from_bytes(self.version, self.key.public_key().as_bytes())
    }
}

/// `v5.public` / `v6.public` public key.
#[derive(Debug, Clone)]
pub struct PublicKey {
    /// Version.
    version: Version,
    /// ML-DSA key.
    key: MlDsaPublicKey,
}

impl PublicKey {
    /// Key of `version` (2592 bytes in v5, 1312 in v6).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`]: invalid size or encoding.
    pub fn from_bytes(version: Version, pk: &[u8]) -> Result<Self, Error> {
        if pk.len() != version.pk_len() {
            return Err(Error::InvalidKey);
        }
        let key =
            MlDsaPublicKey::from_bytes(version.params(), pk).map_err(|_| Error::InvalidKey)?;
        Ok(Self { version, key })
    }

    /// Key from an ML-DSA public key (as read from an SPKI); the version
    /// follows its parameters ([`Version::for_params`]).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`]: ML-DSA-65 (no PASETO version).
    pub fn from_ml_dsa(key: &MlDsaPublicKey) -> Result<Self, Error> {
        let version = Version::for_params(key.params()).ok_or(Error::InvalidKey)?;
        Ok(Self {
            version,
            key: key.clone(),
        })
    }

    /// Version of the tokens this key verifies.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.version
    }

    /// Encoding of the key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.key.as_bytes()
    }
}

/// Decoded token: payload and actual footer.
#[derive(Debug)]
pub struct Opened<P> {
    /// Payload (`v5.local`: in protected memory).
    pub payload: P,
    /// Actual footer (empty if absent).
    pub footer: Vec<u8>,
}

/// Refusal of a version or purpose outside the policy.
fn prohibited(algorithm: &'static str, reason: &'static str) -> Error {
    Error::Crypto(crypto_core::Error::Prohibited { algorithm, reason })
}

/// Components of a token: expected header, decoded payload and
/// footer. Refused versions are refused with an explicit text.
fn parse(token: &str, header: &str) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let parts: Vec<&str> = token.split('.').collect();
    let (version, purpose) = match parts.as_slice() {
        [v, p, ..] => (*v, *p),
        _ => return Err(Error::InvalidToken),
    };
    match (version, purpose) {
        ("v1" | "v2" | "v3" | "v4", _) => {
            return Err(prohibited(
                "PASETO v1-v4",
                "only PASETO v5 and v6.public are accepted by OpenTLS (decisions.md §1.24)",
            ));
        }
        ("v6", "local") => {
            return Err(prohibited(
                "PASETO v6.local",
                "XChaCha20 and BLAKE2b are removed from OpenTLS; use v5.local",
            ));
        }
        _ => {}
    }
    if !token.starts_with(header) {
        return Err(Error::InvalidToken);
    }
    let (body, footer) = match parts.as_slice() {
        [_, _, b] => (*b, None),
        [_, _, b, f] => (*b, Some(*f)),
        _ => return Err(Error::InvalidToken),
    };
    if body.is_empty() || footer.is_some_and(str::is_empty) {
        return Err(Error::InvalidToken);
    }
    let body = url_decode_to_vec(body.as_bytes()).map_err(|_| Error::InvalidToken)?;
    let footer = match footer {
        Some(f) => url_decode_to_vec(f.as_bytes()).map_err(|_| Error::InvalidToken)?,
        None => Vec::new(),
    };
    Ok((body, footer))
}

/// Expected footer (constant-time comparison).
fn check_footer(actual: &[u8], expected: Option<&[u8]>) -> Result<(), Error> {
    match expected {
        Some(e) if !crypto_core::ct::eq(actual, e) => Err(Error::InvalidToken),
        _ => Ok(()),
    }
}

/// Token: `header ‖ base64url(body) [‖ . ‖ base64url(footer)]`.
fn assemble(header: &str, body: &[u8], footer: &[u8]) -> String {
    let mut t = String::from(header);
    t.push_str(&url_encode_to_string(body));
    if !footer.is_empty() {
        t.push('.');
        t.push_str(&url_encode_to_string(footer));
    }
    t
}

/// `v5.local` with a given nonce.
fn encrypt_with_nonce(
    key: &[u8],
    n: &[u8; V5_NONCE_LEN],
    m: &[u8],
    footer: &[u8],
    implicit: &[u8],
) -> Result<String, Error> {
    let (c, t) = v5_local_seal(key, n, m, footer, implicit)?;
    let mut body = Vec::with_capacity(V5_NONCE_LEN + c.len() + V5_TAG_LEN);
    body.extend_from_slice(n);
    body.extend_from_slice(&c);
    body.extend_from_slice(&t);
    Ok(assemble("v5.local.", &body, footer))
}

/// Opens a `v5.local` with the key `key` (bytes).
fn decrypt_raw(
    key: &[u8],
    token: &str,
    expected_footer: Option<&[u8]>,
    implicit: &[u8],
) -> Result<Opened<SecretBytes>, Error> {
    let (body, footer) = parse(token, "v5.local.")?;
    check_footer(&footer, expected_footer)?;
    if body.len() < V5_NONCE_LEN + V5_TAG_LEN {
        return Err(Error::InvalidToken);
    }
    let (n, rest) = body.split_at(V5_NONCE_LEN);
    let (c, t) = rest.split_at(rest.len() - V5_TAG_LEN);
    let n: &[u8; V5_NONCE_LEN] = n.try_into().map_err(|_| Error::InvalidToken)?;
    let payload = v5_local_open(key, n, c, t, &footer, implicit).map_err(|e| match e {
        crypto_core::Error::VerificationFailed => Error::DecryptionFailed,
        e => Error::Crypto(e),
    })?;
    Ok(Opened { payload, footer })
}

/// Encrypts `m` as `v5.local` (random nonce).
///
/// # Errors
///
/// Random generator unavailable.
pub fn encrypt(key: &LocalKey, m: &[u8], footer: &[u8], implicit: &[u8]) -> Result<String, Error> {
    let mut n = [0u8; V5_NONCE_LEN];
    crypto_core::rand::bytes(&mut n)?;
    encrypt_with_nonce(key.0.expose_secret(), &n, m, footer, implicit)
}

/// Decrypts a `v5.local`.
///
/// # Errors
///
/// [`Error::Crypto`] (`Prohibited`): refused version;
/// [`Error::InvalidToken`]: malformed token, other version or purpose, footer
/// different from the expected one; [`Error::DecryptionFailed`]:
/// authentication failed.
pub fn decrypt(
    key: &LocalKey,
    token: &str,
    expected_footer: Option<&[u8]>,
    implicit: &[u8],
) -> Result<Opened<SecretBytes>, Error> {
    decrypt_raw(key.0.expose_secret(), token, expected_footer, implicit)
}

/// Encrypts as `v5.local` with a symmetric key from the vault (32 bytes).
///
/// # Errors
///
/// See [`encrypt`]; invalid identifier or key of the wrong size.
pub fn encrypt_with_vault(
    vault: &SecretVault,
    key: SecretId<Symmetric>,
    m: &[u8],
    footer: &[u8],
    implicit: &[u8],
) -> Result<String, Error> {
    let mut n = [0u8; V5_NONCE_LEN];
    crypto_core::rand::bytes(&mut n)?;
    vault.with_secret(key, |k| encrypt_with_nonce(k, &n, m, footer, implicit))?
}

/// Decrypts a `v5.local` with a symmetric key from the vault.
///
/// # Errors
///
/// See [`decrypt`]; invalid identifier.
pub fn decrypt_with_vault(
    vault: &SecretVault,
    key: SecretId<Symmetric>,
    token: &str,
    expected_footer: Option<&[u8]>,
    implicit: &[u8],
) -> Result<Opened<SecretBytes>, Error> {
    vault.with_secret(key, |k| decrypt_raw(k, token, expected_footer, implicit))?
}

/// Signed body `PAE(pk, h, m, f, i)`.
fn signed_message(pk: &[u8], header: &str, m: &[u8], footer: &[u8], implicit: &[u8]) -> Vec<u8> {
    pae(&[pk, header.as_bytes(), m, footer, implicit])
}

/// Assembles a signed token.
fn signed_token(version: Version, m: &[u8], sig: &[u8], footer: &[u8]) -> Result<String, Error> {
    if sig.len() != version.sig_len() {
        return Err(Error::InvalidKey);
    }
    let mut body = m.to_vec();
    body.extend_from_slice(sig);
    Ok(assemble(version.public_header(), &body, footer))
}

/// Signs `m` (`v5.public` or `v6.public`, randomised ML-DSA signature).
///
/// # Errors
///
/// Signing failed.
pub fn sign(key: &SecretKey, m: &[u8], footer: &[u8], implicit: &[u8]) -> Result<String, Error> {
    sign_inner(key, m, footer, implicit, false)
}

/// Signature (deterministic for the vectors).
fn sign_inner(
    key: &SecretKey,
    m: &[u8],
    footer: &[u8],
    implicit: &[u8],
    deterministic: bool,
) -> Result<String, Error> {
    let v = key.version;
    let m2 = signed_message(
        key.key.public_key().as_bytes(),
        v.public_header(),
        m,
        footer,
        implicit,
    );
    let sig = key.key.sign(&m2, &[], deterministic)?;
    signed_token(v, m, &sig, footer)
}

/// Signs with an ML-DSA key from the vault (ML-DSA-87 for v5, ML-DSA-44 for
/// v6).
///
/// # Errors
///
/// [`Error::InvalidKey`]: key of a different kind from that of `version`;
/// invalid identifier.
pub fn sign_with_vault(
    vault: &SecretVault,
    key: SecretId<Signing>,
    version: Version,
    m: &[u8],
    footer: &[u8],
    implicit: &[u8],
) -> Result<String, Error> {
    let pk = vault.public_key(key)?;
    if pk.len() != version.pk_len() {
        return Err(Error::InvalidKey);
    }
    let m2 = signed_message(&pk, version.public_header(), m, footer, implicit);
    let sig = vault.sign(key, &m2)?;
    signed_token(version, m, &sig, footer)
}

/// Verifies a `v5.public` / `v6.public` token of the key's version.
///
/// # Errors
///
/// [`Error::Crypto`]: refused version (`Prohibited`), invalid signature
/// (`VerificationFailed`); [`Error::InvalidToken`]: malformed token,
/// other version or purpose, footer different from the expected one.
pub fn verify(
    key: &PublicKey,
    token: &str,
    expected_footer: Option<&[u8]>,
    implicit: &[u8],
) -> Result<Opened<Vec<u8>>, Error> {
    let v = key.version;
    let (body, footer) = parse(token, v.public_header())?;
    check_footer(&footer, expected_footer)?;
    let split = body
        .len()
        .checked_sub(v.sig_len())
        .ok_or(Error::InvalidToken)?;
    let (m, sig) = body.split_at(split);
    let m2 = signed_message(key.key.as_bytes(), v.public_header(), m, &footer, implicit);
    key.key.verify(&m2, &[], sig)?;
    Ok(Opened {
        payload: m.to_vec(),
        footer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes of a vector field (`-` absent, `=` empty).
    fn field(s: &str) -> Option<Vec<u8>> {
        match s {
            "-" => None,
            "=" => Some(Vec::new()),
            h => Some(
                (0..h.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                    .collect(),
            ),
        }
    }

    /// Replays a vector file; returns the number of cases.
    fn replay(text: &str, version: Version) -> usize {
        let mut n = 0;
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = line.split('\t').collect();
            let (name, ok) = (f[0], f[1] == "ok");
            let (token, payload, footer, implicit) = (
                f[7],
                field(f[8]),
                field(f[9]).unwrap(),
                field(f[10]).unwrap(),
            );
            let expected_footer = (!footer.is_empty()).then_some(footer.as_slice());
            if let Some(key) = field(f[2]) {
                // local
                let r = decrypt_raw(&key, token, expected_footer, &implicit);
                if version == Version::V6 && ok {
                    assert!(
                        matches!(r, Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))),
                        "{name}: v6.local must be refused"
                    );
                } else if version == Version::V6 {
                    assert!(r.is_err(), "{name}: must fail");
                } else if ok {
                    let o = r.unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!(Some(o.payload.expose_secret().to_vec()), payload, "{name}");
                    // Reproducible encryption with the vector's nonce.
                    let nonce: [u8; 32] = field(f[3]).unwrap().try_into().unwrap();
                    let t = encrypt_with_nonce(
                        &key,
                        &nonce,
                        &payload.clone().unwrap(),
                        &footer,
                        &implicit,
                    )
                    .unwrap();
                    assert_eq!(t, token, "{name}");
                } else {
                    assert!(r.is_err(), "{name}: must fail");
                }
            } else {
                let pk = PublicKey::from_bytes(version, &field(f[4]).unwrap()).unwrap();
                let r = verify(&pk, token, expected_footer, &implicit);
                if ok {
                    let o = r.unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!(Some(o.payload.clone()), payload, "{name}");
                    // Deterministic signature (zero randomness): identical token.
                    let seed: [u8; 32] = field(f[5]).unwrap().try_into().unwrap();
                    let sk = SecretKey::from_seed(version, &seed);
                    assert_eq!(sk.public_key().unwrap().as_bytes(), pk.as_bytes(), "{name}");
                    let t = sign_inner(&sk, &o.payload, &footer, &implicit, true).unwrap();
                    assert_eq!(t, token, "{name}");
                } else {
                    assert!(r.is_err(), "{name}: must fail");
                }
            }
            n += 1;
        }
        n
    }

    #[test]
    fn official_vectors_v5() {
        assert_eq!(
            replay(include_str!("../tests/vectors/paseto/v5.txt"), Version::V5),
            30
        );
    }

    #[test]
    fn official_vectors_v6_public_and_local_refused() {
        assert_eq!(
            replay(include_str!("../tests/vectors/paseto/v6.txt"), Version::V6),
            30
        );
    }

    #[test]
    fn refused_versions_and_lucidity() {
        let k = LocalKey::generate().unwrap();
        for t in [
            "v4.local.AAAA",
            "v4.public.AAAA",
            "v2.local.AAAA",
            "v6.local.AAAA",
        ] {
            assert!(
                matches!(
                    decrypt(&k, t, None, b""),
                    Err(Error::Crypto(crypto_core::Error::Prohibited { .. }))
                ),
                "{t}"
            );
        }
        let sk = SecretKey::generate(Version::V6).unwrap();
        let pk5 = SecretKey::generate(Version::V5)
            .unwrap()
            .public_key()
            .unwrap();
        let token = sign(&sk, b"donnees", b"kid", b"ctx").unwrap();
        // Right key: accepted; key of another version: refused.
        let o = verify(&sk.public_key().unwrap(), &token, Some(b"kid"), b"ctx").unwrap();
        assert_eq!(o.payload, b"donnees");
        assert!(matches!(
            verify(&pk5, &token, None, b"ctx"),
            Err(Error::InvalidToken)
        ));
        // Different expected footer, different implicit assertion.
        assert!(verify(&sk.public_key().unwrap(), &token, Some(b"x"), b"ctx").is_err());
        assert!(verify(&sk.public_key().unwrap(), &token, None, b"autre").is_err());
        // A public token is not decrypted by a local key.
        assert!(matches!(
            decrypt(&k, &token, None, b"ctx"),
            Err(Error::InvalidToken)
        ));
        // Structure: extra components, empty footer, padding.
        let t = encrypt(&k, b"m", b"", b"").unwrap();
        assert!(decrypt(&k, &format!("{t}."), None, b"").is_err());
        assert!(decrypt(&k, &format!("{t}.a.b"), None, b"").is_err());
        assert!(decrypt(&k, &format!("{t}="), None, b"").is_err());
        assert_eq!(
            decrypt(&k, &t, None, b"").unwrap().payload.expose_secret(),
            b"m"
        );
    }

    /// Keys built from ML-DSA keys: the version follows the parameters,
    /// seed and expanded forms sign identically, ML-DSA-65 is refused.
    #[test]
    fn keys_from_ml_dsa() {
        let seed = [7u8; 32];
        let k87 = MlDsaPrivateKey::from_seed(MlDsaParams::MlDsa87, &seed);
        let pk = PublicKey::from_ml_dsa(k87.public_key()).unwrap();
        assert_eq!(pk.version(), Version::V5);
        let expanded =
            MlDsaPrivateKey::from_bytes(MlDsaParams::MlDsa87, k87.to_bytes().expose_secret())
                .unwrap();
        let from_seed = SecretKey::from_ml_dsa(k87).unwrap();
        let from_expanded = SecretKey::from_ml_dsa(expanded).unwrap();
        assert_eq!(from_seed.version(), Version::V5);
        let t1 = sign_inner(&from_seed, b"m", b"f", b"i", true).unwrap();
        let t2 = sign_inner(&from_expanded, b"m", b"f", b"i", true).unwrap();
        assert_eq!(t1, t2);
        assert!(t1.starts_with("v5.public."));
        assert_eq!(verify(&pk, &t1, Some(b"f"), b"i").unwrap().payload, b"m");
        let k44 = MlDsaPrivateKey::from_seed(MlDsaParams::MlDsa44, &seed);
        assert_eq!(SecretKey::from_ml_dsa(k44).unwrap().version().name(), "v6");
        let k65 = MlDsaPrivateKey::from_seed(MlDsaParams::MlDsa65, &seed);
        assert!(PublicKey::from_ml_dsa(k65.public_key()).is_err());
        assert!(matches!(
            SecretKey::from_ml_dsa(k65),
            Err(Error::InvalidKey)
        ));
    }

    #[test]
    fn vault_keys() {
        use crypto_core::vault::{Export, SigningAlgorithm};
        let mut v = SecretVault::new().unwrap();
        let lk = v.generate_symmetric(32, Export::Never).unwrap();
        let t = encrypt_with_vault(&v, lk, b"secret", b"", b"").unwrap();
        let o = decrypt_with_vault(&v, lk, &t, None, b"").unwrap();
        assert_eq!(o.payload.expose_secret(), b"secret");
        let sk = v
            .generate_signing(SigningAlgorithm::MlDsa(MlDsaParams::MlDsa44))
            .unwrap();
        let t = sign_with_vault(&v, sk, Version::V6, b"jeton", b"", b"").unwrap();
        let pk = PublicKey::from_bytes(Version::V6, &v.public_key(sk).unwrap()).unwrap();
        assert_eq!(verify(&pk, &t, None, b"").unwrap().payload, b"jeton");
        // ML-DSA-44 key for a v5 token: refused.
        assert!(matches!(
            sign_with_vault(&v, sk, Version::V5, b"x", b"", b""),
            Err(Error::InvalidKey)
        ));
    }
}
