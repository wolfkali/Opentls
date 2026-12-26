//! Key loading and signature algorithm selection, shared by `dgst`, `req`,
//! `x509` and `pkcs12`.

use crate::CliError;
use crate::args::Form;
use crate::io;
use crypto_core::digest::DigestAlgorithm;
use crypto_core::vault::{Password, SecretId, SecretVault};
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::signature::{PssParams, SignatureAlgorithm};

/// Reads a private key (PEM or DER, encrypted or not); the password, if any,
/// is stored in `vault` for the duration of decryption.
///
/// # Errors
///
/// Unreadable file, refused key or wrong password.
pub(crate) fn load_private(
    path: &str,
    form: Form,
    passin: Option<&str>,
    vault: &mut SecretVault,
) -> Result<PrivateKey, CliError> {
    let id = passin.map(|src| io::password(src, vault)).transpose()?;
    load_private_id(Some(path), form, id, vault)
}

/// Reads a private key from `path` (standard input if `None`) with the
/// password `passin` already in `vault`, removed from it afterwards.
///
/// # Errors
///
/// Unreadable input, refused key or wrong password.
pub(crate) fn load_private_id(
    path: Option<&str>,
    form: Form,
    passin: Option<SecretId<Password>>,
    vault: &mut SecretVault,
) -> Result<PrivateKey, CliError> {
    let data = io::read_secret_input(path)?;
    let raw = data.expose_secret();
    let key = match passin {
        Some(id) => {
            let r = vault.with_secret(id, |pw| match form {
                Form::Pem => PrivateKey::from_pem_with_password(raw, pw),
                Form::Der => PrivateKey::from_encrypted_der(raw, pw),
            })?;
            vault.remove(id)?;
            r?
        }
        None => match form {
            Form::Pem => PrivateKey::from_pem(raw)?,
            Form::Der => PrivateKey::from_der(raw)?,
        },
    };
    // Experimental algorithms (FN-DSA, §1.36): `-experimental` only.
    crate::experimental::check_key(&key.public_key())?;
    Ok(key)
}

/// Signature algorithm for key `pk` and the requested digest (`-sha256`…):
/// OpenSSL's default for the key if `md` is absent; otherwise RSA PKCS#1
/// v1.5, RSA-PSS and ECDSA with `md` (RSA-PSS: MGF1 with `md` and a salt of
/// the digest size, or the key's restrictions when they name `md`). EdDSA, ML-DSA, SLH-DSA and composite ML-DSA (RFC 10073) sign the
/// whole message: an explicit digest is refused, as by OpenSSL.
///
/// # Errors
///
/// Key cannot sign; explicit digest for a key without one.
pub(crate) fn signature_algorithm(
    pk: &PublicKey,
    md: Option<DigestAlgorithm>,
) -> Result<SignatureAlgorithm, CliError> {
    let default = SignatureAlgorithm::default_for(pk)?;
    let Some(md) = md else {
        return Ok(default);
    };
    Ok(match default {
        SignatureAlgorithm::RsaPkcs1(_) => SignatureAlgorithm::RsaPkcs1(md),
        SignatureAlgorithm::Ecdsa(_) => SignatureAlgorithm::Ecdsa(md),
        // A restricted key keeps its own parameters for its digest; any
        // other digest is refused by the key at signing time.
        SignatureAlgorithm::RsaPss(p) if p.digest == md => SignatureAlgorithm::RsaPss(p),
        SignatureAlgorithm::RsaPss(_) => SignatureAlgorithm::RsaPss(PssParams::for_digest(md)),
        _ => {
            return Err(CliError::new(
                "explicit digest forbidden with this key (whole-message signature)",
            ));
        }
    })
}

/// True if `name` names a digest (allowed or prohibited): option `-sha256`,
/// `-md5`… of the signing commands. A prohibited name is recognised so that
/// it is refused with the policy text.
pub(crate) fn is_digest_option(name: &str) -> bool {
    match DigestAlgorithm::from_name(name) {
        Ok(_) => true,
        Err(e) => matches!(e, crypto_core::Error::Prohibited { .. }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_core::ec::EcCurve;
    use formats_store::key::KeySpec;

    fn public(spec: KeySpec) -> PublicKey {
        PrivateKey::generate(spec).unwrap().public_key()
    }

    #[test]
    fn signature_algorithm_selection() {
        let md = DigestAlgorithm::Sha384;
        let ec = public(KeySpec::Ec(EcCurve::P256));
        assert_eq!(
            signature_algorithm(&ec, None).unwrap(),
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256)
        );
        assert_eq!(
            signature_algorithm(&ec, Some(md)).unwrap(),
            SignatureAlgorithm::Ecdsa(md)
        );
        let ed = public(KeySpec::Ed25519);
        assert_eq!(
            signature_algorithm(&ed, None).unwrap(),
            SignatureAlgorithm::Ed25519
        );
        assert!(signature_algorithm(&ed, Some(md)).is_err());
        assert!(signature_algorithm(&public(KeySpec::X25519), None).is_err());
        // RSA-PSS: explicit digest honoured (unrestricted key), restricted
        // key keeps its own parameters for its digest.
        let PublicKey::Rsa(rsa) = public(KeySpec::Rsa {
            bits: 2048,
            pss: false,
        }) else {
            panic!("RSA key expected");
        };
        assert_eq!(
            signature_algorithm(&PublicKey::Rsa(rsa.clone()), Some(md)).unwrap(),
            SignatureAlgorithm::RsaPkcs1(md)
        );
        let free = PublicKey::RsaPss {
            key: rsa.clone(),
            params: None,
        };
        assert_eq!(
            signature_algorithm(&free, Some(md)).unwrap(),
            SignatureAlgorithm::RsaPss(PssParams::for_digest(md))
        );
        let restricted_params = PssParams {
            salt_len: 20,
            ..PssParams::for_digest(md)
        };
        let restricted = PublicKey::RsaPss {
            key: rsa,
            params: Some(restricted_params.to_der().unwrap()),
        };
        assert_eq!(
            signature_algorithm(&restricted, Some(md)).unwrap(),
            SignatureAlgorithm::RsaPss(restricted_params)
        );
        assert_eq!(
            signature_algorithm(&restricted, None).unwrap(),
            SignatureAlgorithm::RsaPss(restricted_params)
        );
    }

    #[test]
    fn digest_options() {
        assert!(is_digest_option("sha256"));
        assert!(is_digest_option("sha3-512"));
        // Prohibited names are recognised (then refused by the policy).
        assert!(is_digest_option("md5"));
        assert!(is_digest_option("sha1"));
        assert!(!is_digest_option("text"));
        assert!(!is_digest_option("x509"));
    }
}
