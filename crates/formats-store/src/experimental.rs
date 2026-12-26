//! **Experimental, provisional, non-interoperable** identifiers
//! (`docs/specs/decisions.md` §1.36): the single place where OpenTLS
//! defines values that no standards body has assigned yet.
//!
//! No semver promise: every value here is replaced by the official one as
//! soon as it is assigned, and data produced with these values (keys,
//! certificates, TLS handshakes) will then stop being recognised.
//!
//! ## FN-DSA (FIPS 206, not published)
//!
//! `draft-ietf-lamps-fn-dsa-certificates-00` (latest revision, checked
//! 2026-12-26) leaves the OIDs as `TBD` (under NIST's `sigAlgs` arc, still
//! unassigned in the NIST CSOR registry), and `draft-song-tls-fndsa-00`
//! leaves the TLS `SignatureScheme` values as `TBD`. OpenTLS therefore uses
//! **private** values:
//!
//! | Item | Provisional value |
//! |---|---|
//! | Arc | `2.25.24361394971048676516136515358588443976` |
//! | `id-fn-dsa-512` | arc `.1.1` |
//! | `id-fn-dsa-1024` | arc `.1.2` |
//! | TLS `fndsa512` | `0xFE20` |
//! | TLS `fndsa1024` | `0xFE21` |
//!
//! **Why this arc**: `2.25` is the ITU-T X.667 / ISO/IEC 9834-8 arc for
//! UUID-derived OIDs; a randomly generated (version 4) UUID —
//! `1253d581-6dce-4ac9-adb7-694ebb1c9d48`, generated for this purpose on
//! 2026-12-26 — gives an arc nobody else owns, with no registration needed
//! and no risk of squatting a registered arc (in particular not NIST's
//! `2.16.840.1.101.3.4.3`, where the real values will appear). Sub-arc `.1`
//! holds signature algorithms.
//!
//! **TLS code points**: the private-use range `0xFE00`–`0xFFFF` of
//! `SignatureScheme` (RFC 8446 §4.2.3), after the experimental composite
//! ML-DSA schemes (`0xFE01`–`0xFE10`, `tls-proto` `sigs.rs`).
//!
//! Encodings follow the draft where it is specific:
//!
//! | Structure | Encoding |
//! |---|---|
//! | `AlgorithmIdentifier` (key, signature) | provisional OID, parameters **absent** |
//! | `subjectPublicKey` | raw public key (897 / 1793 bytes, Falcon header `0x00 + logn`) |
//! | `signatureValue` | raw signature, pure mode over the message (666 / 1280 bytes, padded format) |
//! | `privateKey` (PKCS#8) | raw Falcon `f ‖ g ‖ F` encoding (1281 / 2305 bytes) |
//!
//! The private key deviates from the draft's planned 32-byte seed (itself
//! marked "Hope the following is true!"): `crypto-core` implements Falcon
//! round 3, whose key generation takes a 48-byte seed and whose keys are
//! exchanged as `f ‖ g ‖ F`; until FIPS 206 fixes the seed and its
//! expansion, the expanded form is the only one this implementation can
//! reproduce exactly.
//!
//! ## Opt-in
//!
//! This crate only **encodes and decodes** (pure functions, distinct
//! [`crate::key::PublicKey::FnDsa`] / [`crate::key::PrivateKey::FnDsa`]
//! variants, [`is_experimental_key`]). Every layer that *trusts* or *uses*
//! such a key refuses it unless the caller opted in explicitly: chain
//! verification in `pki-x509` (`VerifyParams::experimental_fn_dsa`), TLS
//! signature schemes in `tls-proto` (listed explicitly, never in a default
//! list), the `-experimental` flag of the CLI, the hidden
//! `opentls::experimental::fn_dsa` module.

use crypto_core::pqc::FnDsaParams;

use crate::oid::{ObjectIdentifier, Oid};

/// Private arc (`2.25.<UUID>`) of OpenTLS's provisional identifiers.
pub const OPENTLS_PRIVATE_ARC: &str = "2.25.24361394971048676516136515358588443976";

/// `id-fn-dsa-512`, **provisional** private value (not interoperable).
pub const ID_FN_DSA_512_PROVISIONAL: Oid =
    Oid::from_dotted("2.25.24361394971048676516136515358588443976.1.1");
/// `id-fn-dsa-1024`, **provisional** private value (not interoperable).
pub const ID_FN_DSA_1024_PROVISIONAL: Oid =
    Oid::from_dotted("2.25.24361394971048676516136515358588443976.1.2");

/// TLS 1.3 `SignatureScheme` `fndsa512`, **provisional** private-use value.
pub const TLS_FN_DSA_512_PROVISIONAL: u16 = 0xFE20;
/// TLS 1.3 `SignatureScheme` `fndsa1024`, **provisional** private-use value.
pub const TLS_FN_DSA_1024_PROVISIONAL: u16 = 0xFE21;

/// Parameter sets and their provisional OIDs.
const FN_DSA: [(Oid, FnDsaParams); 2] = [
    (ID_FN_DSA_512_PROVISIONAL, FnDsaParams::FnDsa512),
    (ID_FN_DSA_1024_PROVISIONAL, FnDsaParams::FnDsa1024),
];

/// FN-DSA parameter set designated by `oid` (provisional OIDs), if any.
#[must_use]
pub fn fn_dsa_from_oid(oid: ObjectIdentifier<'_>) -> Option<FnDsaParams> {
    crate::key::find(&FN_DSA, oid)
}

/// Provisional OID of the FN-DSA parameter set `params`.
#[must_use]
pub fn fn_dsa_oid(params: FnDsaParams) -> Oid {
    match params {
        FnDsaParams::FnDsa512 => ID_FN_DSA_512_PROVISIONAL,
        FnDsaParams::FnDsa1024 => ID_FN_DSA_1024_PROVISIONAL,
    }
}

/// Provisional TLS `SignatureScheme` value of `params`.
#[must_use]
pub const fn fn_dsa_tls_scheme(params: FnDsaParams) -> u16 {
    match params {
        FnDsaParams::FnDsa512 => TLS_FN_DSA_512_PROVISIONAL,
        FnDsaParams::FnDsa1024 => TLS_FN_DSA_1024_PROVISIONAL,
    }
}

/// FN-DSA parameter set of the provisional TLS `SignatureScheme` `v`.
#[must_use]
pub const fn fn_dsa_from_tls_scheme(v: u16) -> Option<FnDsaParams> {
    match v {
        TLS_FN_DSA_512_PROVISIONAL => Some(FnDsaParams::FnDsa512),
        TLS_FN_DSA_1024_PROVISIONAL => Some(FnDsaParams::FnDsa1024),
        _ => None,
    }
}

/// Whether `key` uses an experimental algorithm with provisional
/// identifiers (today: FN-DSA), which every consumer must refuse without
/// an explicit opt-in.
#[must_use]
pub fn is_experimental_key(key: &crate::key::PublicKey) -> bool {
    matches!(key, crate::key::PublicKey::FnDsa(_))
}

/// Whether the signature algorithm `alg` is experimental (see
/// [`is_experimental_key`]).
#[must_use]
pub fn is_experimental_signature(alg: &crate::signature::SignatureAlgorithm) -> bool {
    matches!(alg, crate::signature::SignatureAlgorithm::FnDsa(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids_and_code_points_are_consistent() {
        for p in [FnDsaParams::FnDsa512, FnDsaParams::FnDsa1024] {
            let o = fn_dsa_oid(p);
            assert!(o.to_string().starts_with(OPENTLS_PRIVATE_ARC));
            let read = ObjectIdentifier::from_content(o.as_bytes()).unwrap();
            assert_eq!(fn_dsa_from_oid(read), Some(p));
            let v = fn_dsa_tls_scheme(p);
            assert!((0xFE00..=0xFFFF).contains(&v));
            // Not in the experimental composite range (0xFE01..=0xFE10).
            assert!(!(0xFE01..=0xFE10).contains(&v));
            assert_eq!(fn_dsa_from_tls_scheme(v), Some(p));
        }
        assert_eq!(
            ID_FN_DSA_512_PROVISIONAL.to_string(),
            "2.25.24361394971048676516136515358588443976.1.1"
        );
    }

    #[test]
    fn fn_dsa_keys_round_trip_and_sign() {
        use crate::key::{KeySpec, PrivateKey, PublicKey};
        use crate::signature::SignatureAlgorithm;
        let key = PrivateKey::generate(KeySpec::FnDsa(FnDsaParams::FnDsa512)).unwrap();
        assert_eq!(key.algorithm(), "FN-DSA-512");
        let der = key.to_der().unwrap();
        let back = PrivateKey::from_der(der.expose_secret()).unwrap();
        assert!(back.to_der().unwrap().ct_eq(der.expose_secret()));
        let spki = key.public_key().to_der().unwrap();
        let pk = PublicKey::from_der(&spki).unwrap();
        assert!(is_experimental_key(&pk));
        assert_eq!(pk.to_der().unwrap(), spki);
        let pem = key.to_pem().unwrap();
        assert!(PrivateKey::from_pem(pem.expose_secret()).is_ok());
        assert!(!format!("{back:?}").contains('['));

        let alg = SignatureAlgorithm::default_for(&pk).unwrap();
        assert_eq!(alg, SignatureAlgorithm::FnDsa(FnDsaParams::FnDsa512));
        assert!(is_experimental_signature(&alg));
        // AlgorithmIdentifier round trip (parameters absent).
        let alg_der = alg.to_der().unwrap();
        let mut r = crate::der::Reader::new(&alg_der);
        let read = crate::spki::AlgorithmIdentifier::read(&mut r).unwrap();
        assert_eq!(SignatureAlgorithm::from_algorithm(&read).unwrap(), alg);
        let sig = key.sign(&alg, b"tbs").unwrap();
        assert_eq!(sig.len(), FnDsaParams::FnDsa512.sig_len());
        pk.verify(&alg, b"tbs", &sig).unwrap();
        assert_eq!(
            pk.verify(&alg, b"other", &sig).err(),
            Some(crate::Error::SignatureInvalid)
        );
        let other = SignatureAlgorithm::FnDsa(FnDsaParams::FnDsa1024);
        assert!(!other.matches_key(&pk));
        assert_eq!(
            key.sign(&other, b"tbs").err(),
            Some(crate::Error::UnsupportedParameters)
        );
        // Text form flags the key as experimental.
        let text = crate::display::public_key_text(&pk, 0).unwrap();
        assert!(text.contains("experimental"), "{text}");
    }

    #[test]
    fn fn_dsa_rejects_parameters_and_wrong_sizes() {
        use crate::key::PublicKey;
        use crate::spki::{AlgId, AlgParams};
        let with_null = AlgId {
            oid: ID_FN_DSA_512_PROVISIONAL,
            params: AlgParams::Null,
        };
        let pk = vec![9u8; FnDsaParams::FnDsa512.pk_len()];
        let der = crate::spki::encode(&with_null, &pk).unwrap();
        assert!(PublicKey::from_der(&der).is_err());
        let bare = AlgId {
            oid: ID_FN_DSA_512_PROVISIONAL,
            params: AlgParams::Absent,
        };
        let der = crate::spki::encode(&bare, &pk[1..]).unwrap();
        assert!(PublicKey::from_der(&der).is_err());
    }
}
