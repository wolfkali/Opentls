//! `opentls genpkey`: private key generation (PKCS#8, PEM or DER).
//!
//! Options: `-algorithm name` (RSA, RSA-PSS, EC, X25519, X448, ED25519,
//! ED448, ML-KEM-*, ML-DSA-*, SLH-DSA-*, the 15 composite ML-DSA variants of
//! RFC 10073 under their RFC names with or without `id-` (for example
//! `MLDSA65-ECDSA-P256-SHA512`; OpenSSL 4.0 has no names for them),
//! or their OIDs; DSA, DH, SM2, the Brainpool and P-521 composites… refused
//! by the policy), `-pkeyopt rsa_keygen_bits:n` (≥ 2048, default 2048),
//! `-pkeyopt ec_paramgen_curve:P-256|P-384`, `-out f` (mode `0600`),
//! `-outform PEM|DER`, `-aes256` / `-aes128` with `-pass src` (PBES2,
//! PBKDF2-HMAC-SHA256 600 000 iterations, decisions.md §1.10), `-text`,
//! `-quiet` (no effect: nothing is printed during generation).
//!
//! `-experimental` (decisions.md §1.36): allows FN-DSA (`FN-DSA-512`,
//! `FN-DSA-1024`) keys, certificates and requests, whose OIDs are
//! provisional private values (not interoperable); refused without it.

use crate::args::{self, Form, Item};
use crate::io::{SecretArg, secret_str, write_parts};
use crate::pkey::encode_private;
use crate::{CliError, CliResult};
use crypto_core::ec::EcCurve;
use crypto_core::pqc::{CompositeMlDsaParams, FnDsaParams, MlDsaParams, MlKemParams, SlhDsaParams};
use crypto_core::secret::SecretBytes;
use formats_store::key::{KeySpec, PrivateKey};

/// Options reconnues.
fn spec(name: &str) -> Option<bool> {
    match name {
        "algorithm" | "pkeyopt" | "out" | "outform" | "pass" => Some(true),
        "text" | "quiet" | crate::experimental::OPTION => Some(false),
        n if args::cipher_option(n).is_some() => Some(false),
        _ => None,
    }
}

/// Applies `-pkeyopt name:value` (`rsa_keygen_bits`, `ec_paramgen_curve`
/// or `group`).
///
/// # Errors
///
/// Unsupported option, invalid value or refused curve.
pub(crate) fn pkeyopt(
    o: &str,
    bits: &mut Option<usize>,
    curve: &mut Option<EcCurve>,
) -> Result<(), CliError> {
    match o.split_once(':') {
        Some(("rsa_keygen_bits", b)) => {
            *bits = Some(
                b.parse()
                    .map_err(|_| CliError::new("rsa_keygen_bits: integer expected"))?,
            );
        }
        Some(("ec_paramgen_curve" | "group", c)) => {
            crypto_core::policy::check_name(c)?;
            *curve = Some(EcCurve::from_name(c)?);
        }
        _ => return Err(CliError::new(format!("-pkeyopt not supported: {o}"))),
    }
    Ok(())
}

/// Key type named by `-algorithm` (or by `req`'s `-newkey`).
///
/// # Errors
///
/// Algorithm refused by the policy or unknown; missing EC curve.
pub(crate) fn key_spec(
    name: &str,
    bits: Option<usize>,
    curve: Option<EcCurve>,
) -> Result<KeySpec, CliError> {
    crypto_core::policy::check_name(name)?;
    let up = name.to_ascii_uppercase();
    // A `-pkeyopt` foreign to the key type is an error, as in OpenSSL.
    let rsa = matches!(
        up.as_str(),
        "RSA" | "RSAENCRYPTION" | "RSA-PSS" | "RSASSA-PSS"
    );
    if bits.is_some() && !rsa {
        return Err(CliError::new(format!(
            "-pkeyopt rsa_keygen_bits: not supported for {name}"
        )));
    }
    if curve.is_some() && up != "EC" {
        return Err(CliError::new(format!(
            "-pkeyopt ec_paramgen_curve: not supported for {name}"
        )));
    }
    let rsa_bits = bits.unwrap_or(2048);
    Ok(match up.as_str() {
        "RSA" | "RSAENCRYPTION" => KeySpec::Rsa {
            bits: rsa_bits,
            pss: false,
        },
        "RSA-PSS" | "RSASSA-PSS" => KeySpec::Rsa {
            bits: rsa_bits,
            pss: true,
        },
        "EC" => KeySpec::Ec(curve.ok_or_else(|| {
            CliError::new("EC: -pkeyopt ec_paramgen_curve:P-256 (or P-384) required")
        })?),
        "X25519" => KeySpec::X25519,
        "X448" => KeySpec::X448,
        "ED25519" => KeySpec::Ed25519,
        "ED448" => KeySpec::Ed448,
        _ => {
            if let Some(p) = [
                MlKemParams::MlKem512,
                MlKemParams::MlKem768,
                MlKemParams::MlKem1024,
            ]
            .into_iter()
            .find(|p| p.name().eq_ignore_ascii_case(name))
            {
                KeySpec::MlKem(p)
            } else if let Some(p) = [
                MlDsaParams::MlDsa44,
                MlDsaParams::MlDsa65,
                MlDsaParams::MlDsa87,
            ]
            .into_iter()
            .find(|p| p.name().eq_ignore_ascii_case(name))
            {
                KeySpec::MlDsa(p)
            } else if let Some(p) = SlhDsaParams::ALL
                .into_iter()
                .find(|p| p.name().eq_ignore_ascii_case(name))
            {
                KeySpec::SlhDsa(p)
            } else if let Ok(p) = CompositeMlDsaParams::from_name(name) {
                KeySpec::CompositeMlDsa(p)
            } else if let Some(p) = fn_dsa_by_name(name) {
                // Experimental (provisional identifiers, §1.36).
                if !crate::experimental::enabled() {
                    return Err(CliError::new(format!(
                        "{name}: experimental algorithm with provisional, non-interoperable \
                         identifiers (decisions.md §1.36); add -experimental to use it"
                    )));
                }
                KeySpec::FnDsa(p)
            } else {
                return Err(CliError::new(format!("unknown algorithm: {name}")));
            }
        }
    })
}

/// FN-DSA parameter set named `name` (`FN-DSA-512`, `FN-DSA-1024`, or the
/// provisional OID in dotted form).
fn fn_dsa_by_name(name: &str) -> Option<FnDsaParams> {
    [FnDsaParams::FnDsa512, FnDsaParams::FnDsa1024]
        .into_iter()
        .find(|p| {
            p.name().eq_ignore_ascii_case(name)
                || formats_store::experimental::fn_dsa_oid(*p).to_string() == name
        })
}

/// Runs `genpkey`.
///
/// # Errors
///
/// Refused or unknown algorithm, invalid option, write failure.
pub(crate) fn run(argv: Vec<String>) -> CliResult {
    let mut algorithm: Option<String> = None;
    let mut bits = None;
    let mut curve = None;
    let mut out: Option<String> = None;
    let mut form = Form::Pem;
    let mut cipher = None;
    let mut pass: Option<SecretArg> = None;
    let mut text = false;
    let mut experimental = false;
    for item in args::parse(argv, spec)? {
        match item {
            Item::Pos(p) => return Err(CliError::new(format!("unexpected argument: {p}"))),
            Item::Opt(n, v) => match (n.as_str(), v) {
                ("algorithm", Some(a)) => algorithm = Some(a),
                ("pkeyopt", Some(o)) => pkeyopt(&o, &mut bits, &mut curve)?,
                ("out", Some(o)) => out = Some(o),
                ("outform", Some(f)) => form = Form::parse(&f)?,
                ("pass", Some(p)) => pass = Some(SecretArg::new(p)),
                ("text", None) => text = true,
                (crate::experimental::OPTION, None) => experimental = true,
                ("quiet", None) => {}
                (c, None) => cipher = args::cipher_option(c),
                (name, Some(_)) => return Err(CliError::new(format!("unknown option: -{name}"))),
            },
        }
    }
    let _experimental = crate::experimental::enable(experimental);
    let name = algorithm.ok_or_else(|| CliError::new("-algorithm required"))?;
    let key = PrivateKey::generate(key_spec(&name, bits, curve)?)?;
    let enc = encode_private(&key, form, cipher, secret_str(pass.as_ref()), false)?;
    let txt = if text {
        Some(formats_store::display::private_key_text(&key, 0)?)
    } else {
        None
    };
    let mut parts = vec![enc.expose_secret()];
    parts.extend(txt.as_ref().map(SecretBytes::expose_secret));
    write_parts(out.as_deref(), &parts, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(matches!(
            key_spec("ml-dsa-65", None, None).unwrap(),
            KeySpec::MlDsa(MlDsaParams::MlDsa65)
        ));
        assert!(matches!(
            key_spec("RSA", None, None).unwrap(),
            KeySpec::Rsa {
                bits: 2048,
                pss: false
            }
        ));
        assert!(key_spec("DSA", None, None).is_err());
        assert!(key_spec("SM2", None, None).is_err());
        assert!(key_spec("EC", None, None).is_err());
        // -pkeyopt foreign to the key type.
        assert!(key_spec("ED25519", Some(2048), None).is_err());
        assert!(key_spec("RSA", None, Some(EcCurve::P256)).is_err());
        assert!(key_spec("EC", Some(2048), Some(EcCurve::P256)).is_err());
        assert!(key_spec("rsa-pss", Some(3072), None).is_ok());
        // Composite ML-DSA (RFC 10073 names, `id-` optional, OID).
        for n in [
            "MLDSA65-ECDSA-P256-SHA512",
            "id-MLDSA65-ECDSA-P256-SHA512",
            "mldsa65-ecdsa-p256-sha512",
            "1.3.6.1.5.5.7.6.45",
        ] {
            assert!(matches!(
                key_spec(n, None, None).unwrap(),
                KeySpec::CompositeMlDsa(CompositeMlDsaParams::MlDsa65EcdsaP256)
            ));
        }
        assert!(key_spec("MLDSA87-ECDSA-P521-SHA512", None, None).is_err());
        assert!(key_spec("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", None, None).is_err());
        assert!(key_spec("MLDSA44-Ed25519-SHA512", Some(2048), None).is_err());
    }
}
