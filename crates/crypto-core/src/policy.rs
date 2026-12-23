//! Security policy: **prohibited** primitives (decisions.md §1.9).
//!
//! Broken or obsolete algorithms are not implemented in OpenTLS, even when
//! OpenSSL still accepts them (MD2, MD4, MD5, SHA-0, RIPEMD-128/160, PBKDF1,
//! DES/3DES, RC2, RC4, IDEA, Blowfish, CAST5, ECB, DSA, SSLv2/v3,
//! TLS 1.0/1.1). This module recognizes their OpenSSL names and returns an
//! [`Error::Prohibited`] explaining the refusal, rather than an
//! [`Error::UnknownAlgorithm`] that would suggest a mere typo. Upper layers
//! (`cli`, `compat-openssl`) use it to produce a clear error message.
//!
//! Primitives **retired** on 2026-11-30 (`docs/specs/decisions.md` §1.12:
//! SM2/SM3/SM4, Camellia, ARIA, SEED, unauthenticated modes, CCM, OCB,
//! SHA-224 and truncated variants, SHA3-224, Keccak, cSHAKE, BLAKE2, CMAC,
//! GMAC, KMAC, SipHash, scrypt, specialized KDFs, P-224, P-521, secp256k1,
//! Brainpool, Ed25519ctx/ph, Ed448ph, finite-field DH, HPKE) are refused the
//! same way: they are not broken, but outside the active set
//! (`docs/specs/socle-actif.md`).
//!
//! TLS 1.2 itself is **not** prohibited: the hardened profile (ECDHE +
//! AEAD, Extended Master Secret, no renegotiation) is allowed on explicit
//! request (decisions.md §1.18) and its PRF lives in
//! [`crate::kdf::tls12_prf`], used only by `tls-proto`. What stays refused is
//! the generic `TLS1-PRF` KDF of OpenSSL's EVP interface, so the PRF cannot
//! be driven outside a hardened handshake.
//!
//! RIPEMD-160 and PBKDF1 are deleted and refused likewise. The raw RSA
//! operation (no padding) stays **crate-internal** (`pub(crate)`), never
//! exposed by the API or the ABI.
//!
//! SHA-1 is not a generic digest: only the identifier API
//! [`crate::sha1_id`] reaches it (§1.11); its name is refused here.
//!
//! Refusals based on **parameters** (RSA < 2048 bits, RSA PKCS#1 v1.5
//! encryption) are made where the parameters are known, with the same error
//! and the reason constants defined here.
//!
//! Deliberate deviation from OpenSSL (§1.7, item 5): documented, tested by
//! `policy::tests` and by the integration tests that check refusals.
//!
//! The **bounded exceptions** to these refusals (SHA-1 identifiers, AES-CBC
//! in PBES2, hardened TLS 1.2, …) are named and traced in [`exception`]
//! (`docs/specs/exceptions.md`).

pub mod exception;

use crate::Error;

/// Reason: practical collisions.
pub(crate) const BROKEN_HASH: &str =
    "broken hash function (practical collisions); use SHA-256/384/512 or SHA3-256/384/512";
/// Reason: output too short.
pub(crate) const SHORT_HASH: &str =
    "hash output too short; use SHA-256/384/512 or SHA3-256/384/512";
/// Reason: 56-bit key or 64-bit blocks.
pub(crate) const WEAK_BLOCK_CIPHER: &str = "weak block cipher (56-bit key or 64-bit block, \
     Sweet32); use AES-GCM, AES-GCM-SIV or ChaCha20-Poly1305";
/// Reason: RC4.
pub(crate) const BROKEN_STREAM_CIPHER: &str =
    "broken stream cipher (keystream biases); use an AEAD";
/// Reason: ECB.
pub(crate) const ECB_MODE: &str = "ECB leaks plaintext patterns; use an AEAD";
/// Reason: DSA.
pub(crate) const DSA: &str = "DSA is withdrawn for signature generation by FIPS 186-5; \
     use ECDSA, EdDSA or ML-DSA";
/// Reason: obsolete protocols (SSLv2/v3, TLS 1.0/1.1).
pub(crate) const OLD_PROTOCOL: &str = "obsolete protocol version; use TLS 1.3";
/// Reason: the TLS 1.2 PRF is not exposed as a generic KDF (§1.18).
pub(crate) const TLS12_PRF_KDF: &str = "the TLS 1.2 PRF is not exposed as a generic KDF \
     (used only inside hardened TLS 1.2, decisions.md §1.18); use HKDF or TLS13-KDF";
/// Reason: obsolete password KDF.
pub(crate) const OBSOLETE_KDF: &str =
    "obsolete password-based KDF; use Argon2id or PBKDF2-HMAC-SHA-256";

/// Reason: retired block cipher (§1.12).
pub(crate) const RETIRED_CIPHER: &str = "block cipher removed from OpenTLS (out of scope); \
     use AES-GCM, AES-GCM-SIV or ChaCha20-Poly1305";
/// Reason: retired unauthenticated or fragile mode (§1.12).
pub(crate) const RETIRED_MODE: &str = "unauthenticated or fragile cipher mode removed from \
     OpenTLS; use AES-GCM, AES-GCM-SIV or ChaCha20-Poly1305";
/// Reason: retired hash function (§1.12).
pub(crate) const RETIRED_HASH: &str = "hash function removed from OpenTLS (out of scope); \
     use SHA-256/384/512, SHA3-256/384/512 or SHAKE128/256";
/// Reason: retired MAC (§1.12).
pub(crate) const RETIRED_MAC: &str =
    "MAC removed from OpenTLS (out of scope); use HMAC-SHA-256/384/512 or an AEAD";
/// Reason: retired KDF (§1.12).
pub(crate) const RETIRED_KDF: &str = "key derivation function removed from OpenTLS \
     (out of scope); use HKDF, Argon2id or PBKDF2-HMAC-SHA-256";
/// Reason: retired curve or signature variant (§1.12).
pub(crate) const RETIRED_CURVE: &str = "curve or signature variant removed from OpenTLS \
     (out of scope); use P-256, P-384, X25519, X448, Ed25519 or Ed448";
/// Reason: retired finite-field Diffie-Hellman (§1.12).
pub(crate) const RETIRED_FFDH: &str = "finite-field Diffie-Hellman removed from OpenTLS; \
     use X25519, X448, ECDH P-256/384 or a hybrid ML-KEM group";
/// Reason: retired format (§1.12).
pub(crate) const RETIRED_FORMAT: &str = "format removed from OpenTLS (out of scope); \
     use DER, PEM, SPKI, PKCS#8 or PKCS#12 with PBMAC1";
/// Reason: HPKE retired (§1.12); only the ECH-internal `hpke` remains
/// (§1.20), never exposed by name.
pub(crate) const RETIRED_HPKE: &str = "HPKE removed from OpenTLS (out of scope)";
/// Reason: SHA-1 requested as a generic digest (§1.11).
pub(crate) const SHA1_GENERIC: &str = "SHA-1 is broken (chosen-prefix collisions) and is only \
     available as an identifier through crypto_core::sha1_id; use SHA-256 or stronger";
/// Reason: HMAC, KDF or PRF over SHA-1 (§1.11).
pub(crate) const SHA1_MAC: &str = "SHA-1 is only allowed as an identifier (CApath hash, \
     SKI, OCSP CertID, fingerprints); use HMAC-SHA-256 or stronger";
/// Reason: RSA with more than two factors (§1.12).
pub(crate) const RSA_MULTIPRIME: &str =
    "multi-prime RSA (more than two factors) removed from OpenTLS";

/// Reason: short RSA.
pub(crate) const SHORT_RSA: &str = "RSA keys shorter than 2048 bits are too weak";

/// Minimum accepted RSA modulus size (generation, import, use).
pub const MIN_RSA_BITS: usize = 2048;

/// Kind of name pattern.
#[derive(Clone, Copy)]
enum Pattern {
    /// Exact name (case-insensitive).
    Exact(&'static str),
    /// Prefix (case-insensitive): cipher families (`des-ede3-cbc`,
    /// `rc2-40-cbc`, `bf-cbc`…).
    Prefix(&'static str),
    /// Suffix (case-insensitive): modes (`aes-128-ecb`).
    Suffix(&'static str),
}

/// One table entry: patterns, displayed name, reason.
struct Rule {
    /// Recognised OpenSSL name patterns.
    patterns: &'static [Pattern],
    /// Name shown in the error message.
    algorithm: &'static str,
    /// Reason for the refusal.
    reason: &'static str,
}

use Pattern::{Exact, Prefix, Suffix};

/// Table of prohibited primitives (OpenSSL 4.0 names, aliases and OIDs).
const RULES: &[Rule] = &[
    Rule {
        patterns: &[Exact("MD2"), Exact("1.2.840.113549.2.2")],
        algorithm: "MD2",
        reason: BROKEN_HASH,
    },
    Rule {
        patterns: &[Exact("MD4"), Exact("1.2.840.113549.2.4")],
        algorithm: "MD4",
        reason: BROKEN_HASH,
    },
    Rule {
        patterns: &[Exact("MD5"), Exact("SSL3-MD5"), Exact("1.2.840.113549.2.5")],
        algorithm: "MD5",
        reason: BROKEN_HASH,
    },
    Rule {
        patterns: &[Exact("MD5-SHA1")],
        algorithm: "MD5-SHA1",
        reason: BROKEN_HASH,
    },
    Rule {
        patterns: &[Exact("SHA0"), Exact("SHA-0")],
        algorithm: "SHA-0",
        reason: BROKEN_HASH,
    },
    Rule {
        patterns: &[Exact("RIPEMD128"), Exact("RIPEMD-128"), Exact("RMD128")],
        algorithm: "RIPEMD-128",
        reason: SHORT_HASH,
    },
    Rule {
        patterns: &[
            Exact("RIPEMD160"),
            Exact("RIPEMD-160"),
            Exact("RIPEMD"),
            Exact("RMD160"),
            Exact("1.3.36.3.2.1"),
        ],
        algorithm: "RIPEMD-160",
        reason: SHORT_HASH,
    },
    Rule {
        patterns: &[Exact("PBKDF1")],
        algorithm: "PBKDF1",
        reason: OBSOLETE_KDF,
    },
    Rule {
        // PKCS#12 PBE (RFC 7292 appendix C) and PBES1 (PKCS#5 v1.5): OpenSSL
        // short names, long names and OIDs (§0.2).
        patterns: &[
            Prefix("PBE-SHA1-"),
            Prefix("PBE-MD2-"),
            Prefix("PBE-MD5-"),
            Prefix("pbeWithSHA1And"),
            Prefix("pbeWithMD2And"),
            Prefix("pbeWithMD5And"),
            Prefix("1.2.840.113549.1.12.1."),
            Exact("1.2.840.113549.1.5.1"),
            Exact("1.2.840.113549.1.5.3"),
            Exact("1.2.840.113549.1.5.4"),
            Exact("1.2.840.113549.1.5.6"),
            Exact("1.2.840.113549.1.5.10"),
            Exact("1.2.840.113549.1.5.11"),
            Exact("PBES1"),
        ],
        algorithm: "PKCS#12 PBE / PBES1",
        reason: OBSOLETE_KDF,
    },
    Rule {
        patterns: &[Exact("MDC2"), Exact("MDC-2")],
        algorithm: "MDC-2",
        reason: WEAK_BLOCK_CIPHER,
    },
    Rule {
        patterns: &[Prefix("DES"), Exact("id-smime-alg-CMS3DESwrap")],
        algorithm: "DES / 3DES",
        reason: WEAK_BLOCK_CIPHER,
    },
    Rule {
        patterns: &[Prefix("RC2")],
        algorithm: "RC2",
        reason: WEAK_BLOCK_CIPHER,
    },
    Rule {
        patterns: &[Prefix("RC4")],
        algorithm: "RC4",
        reason: BROKEN_STREAM_CIPHER,
    },
    Rule {
        patterns: &[Prefix("RC5")],
        algorithm: "RC5",
        reason: WEAK_BLOCK_CIPHER,
    },
    Rule {
        patterns: &[Prefix("IDEA")],
        algorithm: "IDEA",
        reason: WEAK_BLOCK_CIPHER,
    },
    Rule {
        patterns: &[Exact("BF"), Prefix("BF-"), Prefix("BLOWFISH")],
        algorithm: "Blowfish",
        reason: WEAK_BLOCK_CIPHER,
    },
    Rule {
        patterns: &[Prefix("CAST"), Exact("1.2.840.113533.7.66.10")],
        algorithm: "CAST5 (CAST-128)",
        reason: WEAK_BLOCK_CIPHER,
    },
    Rule {
        patterns: &[Suffix("-ECB")],
        algorithm: "ECB mode",
        reason: ECB_MODE,
    },
    Rule {
        patterns: &[
            Exact("DSA"),
            Prefix("DSA-"),
            Exact("dsaEncryption"),
            Exact("1.2.840.10040.4.1"),
        ],
        algorithm: "DSA",
        reason: DSA,
    },
    Rule {
        patterns: &[
            Exact("SSLv2"),
            Exact("SSLv3"),
            Exact("TLSv1"),
            Exact("TLSv1.0"),
            Exact("TLSv1.1"),
        ],
        algorithm: "SSLv2 / SSLv3 / TLS 1.0 / TLS 1.1",
        reason: OLD_PROTOCOL,
    },
    Rule {
        patterns: &[Exact("TLS1-PRF")],
        algorithm: "TLS 1.2 PRF (generic KDF)",
        reason: TLS12_PRF_KDF,
    },
    // --- Retired on 2026-11-30 (docs/specs/decisions.md §1.12) ---
    Rule {
        patterns: &[Prefix("SM4"), Exact("1.2.156.10197.1.104")],
        algorithm: "SM4",
        reason: RETIRED_CIPHER,
    },
    Rule {
        patterns: &[Prefix("CAMELLIA"), Prefix("1.2.392.200011.61.1.1")],
        algorithm: "Camellia",
        reason: RETIRED_CIPHER,
    },
    Rule {
        patterns: &[Prefix("ARIA"), Prefix("1.2.410.200046.1.1")],
        algorithm: "ARIA",
        reason: RETIRED_CIPHER,
    },
    Rule {
        patterns: &[Prefix("SEED"), Prefix("1.2.410.200004.1.")],
        algorithm: "SEED",
        reason: RETIRED_CIPHER,
    },
    Rule {
        patterns: &[
            Suffix("-CBC"),
            Suffix("-CTS"),
            Suffix("-CTR"),
            Suffix("-CFB"),
            Suffix("-CFB1"),
            Suffix("-CFB8"),
            Suffix("-OFB"),
            Suffix("-XTS"),
        ],
        algorithm: "unauthenticated cipher mode (CBC, CTS, CTR, CFB, OFB, XTS)",
        reason: RETIRED_MODE,
    },
    Rule {
        patterns: &[Suffix("-CCM"), Suffix("-OCB")],
        algorithm: "CCM / OCB",
        reason: RETIRED_MODE,
    },
    // EVP ciphers without their own authentication (bare ChaCha20) or with
    // stitched "MAC-then-encrypt" for TLS 1.0–1.2 (AES-CBC-HMAC).
    Rule {
        patterns: &[
            Exact("ChaCha20"),
            Suffix("-CBC-HMAC-SHA1"),
            Suffix("-CBC-HMAC-SHA256"),
        ],
        algorithm: "raw ChaCha20 / AES-CBC-HMAC (MAC-then-encrypt)",
        reason: RETIRED_MODE,
    },
    Rule {
        patterns: &[Exact("SM3"), Exact("1.2.156.10197.1.401")],
        algorithm: "SM3",
        reason: RETIRED_HASH,
    },
    Rule {
        patterns: &[Exact("SM2"), Prefix("SM2-"), Exact("1.2.156.10197.1.301")],
        algorithm: "SM2",
        reason: RETIRED_CURVE,
    },
    Rule {
        patterns: &[
            Exact("SHA224"),
            Exact("SHA-224"),
            Exact("SHA2-224"),
            Exact("2.16.840.1.101.3.4.2.4"),
            Exact("SHA512-224"),
            Exact("SHA-512/224"),
            Exact("SHA2-512/224"),
            Exact("2.16.840.1.101.3.4.2.5"),
            Exact("SHA512-256"),
            Exact("SHA-512/256"),
            Exact("SHA2-512/256"),
            Exact("2.16.840.1.101.3.4.2.6"),
            Exact("SHA256-192"),
            Exact("SHA-256/192"),
            Exact("SHA2-256/192"),
            Exact("SHA3-224"),
            Exact("2.16.840.1.101.3.4.2.7"),
            Prefix("KECCAK"),
            Prefix("CSHAKE"),
            Prefix("BLAKE2"),
            Prefix("1.3.6.1.4.1.1722.12.2."),
        ],
        algorithm: "SHA-224 / truncated SHA-2 / SHA3-224 / Keccak / cSHAKE / BLAKE2",
        reason: RETIRED_HASH,
    },
    Rule {
        patterns: &[
            Exact("CMAC"),
            Exact("GMAC"),
            Prefix("KMAC"),
            Exact("SIPHASH"),
            Exact("POLY1305"),
        ],
        algorithm: "CMAC / GMAC / KMAC / SipHash / standalone Poly1305",
        reason: RETIRED_MAC,
    },
    Rule {
        patterns: &[
            Exact("SCRYPT"),
            Exact("id-scrypt"),
            Exact("1.3.6.1.4.1.11591.4.11"),
            Exact("KBKDF"),
            Exact("SSKDF"),
            Exact("X963KDF"),
            Prefix("X942KDF"),
            Exact("SSHKDF"),
            Exact("KRB5KDF"),
            Exact("SRTPKDF"),
            Exact("SRTCPKDF"),
            Exact("HMAC-DRBG-KDF"),
            Exact("PKCS12KDF"),
            Exact("SNMPKDF"),
            Exact("PVKKDF"),
        ],
        algorithm: "scrypt / specialised KDF",
        reason: RETIRED_KDF,
    },
    Rule {
        patterns: &[
            Exact("P-224"),
            Exact("secp224r1"),
            Exact("1.3.132.0.33"),
            Exact("P-521"),
            Exact("secp521r1"),
            Exact("1.3.132.0.35"),
            Exact("secp256k1"),
            Exact("1.3.132.0.10"),
            Prefix("brainpool"),
            Prefix("1.3.36.3.3.2.8.1.1."),
            Exact("Ed25519ctx"),
            Exact("Ed25519ph"),
            Exact("Ed448ph"),
        ],
        algorithm: "P-224 / P-521 / secp256k1 / Brainpool / Ed25519ctx / Ed25519ph / Ed448ph",
        reason: RETIRED_CURVE,
    },
    // Composite signatures (RFC 10073) whose classical component is a retired
    // curve: only these three variants are refused (decisions.md §1.15).
    Rule {
        patterns: &[
            Exact("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512"),
            Exact("MLDSA65-ECDSA-brainpoolP256r1-SHA512"),
            Exact("1.3.6.1.5.5.7.6.47"),
            Exact("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512"),
            Exact("MLDSA87-ECDSA-brainpoolP384r1-SHA512"),
            Exact("1.3.6.1.5.5.7.6.50"),
            Exact("id-MLDSA87-ECDSA-P521-SHA512"),
            Exact("MLDSA87-ECDSA-P521-SHA512"),
            Exact("1.3.6.1.5.5.7.6.54"),
        ],
        algorithm: "composite ML-DSA with Brainpool or P-521",
        reason: RETIRED_CURVE,
    },
    Rule {
        patterns: &[
            Exact("DH"),
            Exact("DHX"),
            Exact("dhKeyAgreement"),
            Exact("X9.42 DH"),
            Exact("1.2.840.113549.1.3.1"),
            Exact("1.2.840.10046.2.1"),
            Prefix("ffdhe"),
            Prefix("modp_"),
            Prefix("dh_"),
        ],
        algorithm: "finite-field Diffie-Hellman",
        reason: RETIRED_FFDH,
    },
    Rule {
        patterns: &[
            Exact("SHA1"),
            Exact("SHA-1"),
            Exact("SSL3-SHA1"),
            Exact("1.3.14.3.2.26"),
            Exact("RSA-SHA1"),
            Exact("sha1WithRSAEncryption"),
            Exact("1.2.840.113549.1.1.5"),
            Exact("ecdsa-with-SHA1"),
            Exact("1.2.840.10045.4.1"),
        ],
        algorithm: "SHA-1",
        reason: SHA1_GENERIC,
    },
    Rule {
        patterns: &[
            Exact("HMAC-SHA1"),
            Exact("hmacWithSHA1"),
            Exact("1.2.840.113549.2.7"),
        ],
        algorithm: "HMAC-SHA1",
        reason: SHA1_MAC,
    },
    Rule {
        patterns: &[Exact("RSA-MULTIPRIME"), Exact("rsa_keygen_primes")],
        algorithm: "multi-prime RSA",
        reason: RSA_MULTIPRIME,
    },
    Rule {
        patterns: &[
            Exact("CMS"),
            Exact("PKCS7"),
            Exact("OPENSSH"),
            Exact("JWK"),
            Exact("MSBLOB"),
            Exact("PVK"),
            Exact("SPKAC"),
            Exact("BER"),
        ],
        algorithm: "CMS / PKCS#7 / OpenSSH / JWK / MSBLOB / PVK / SPKAC / BER",
        reason: RETIRED_FORMAT,
    },
    Rule {
        patterns: &[Exact("HPKE")],
        algorithm: "HPKE",
        reason: RETIRED_HPKE,
    },
];

/// `true` if `name` matches the pattern (ASCII case-insensitive comparison,
/// no allocation).
fn matches(p: Pattern, name: &str) -> bool {
    let (n, k) = (name.as_bytes(), |s: &str| s.len());
    match p {
        Exact(s) => name.eq_ignore_ascii_case(s),
        Prefix(s) => n
            .get(..k(s))
            .is_some_and(|h| h.eq_ignore_ascii_case(s.as_bytes())),
        Suffix(s) => n
            .len()
            .checked_sub(k(s))
            .and_then(|i| n.get(i..))
            .is_some_and(|t| t.eq_ignore_ascii_case(s.as_bytes())),
    }
}

/// Checks that an algorithm name (OpenSSL name, alias or OID) is not
/// prohibited.
///
/// # Errors
///
/// [`Error::Prohibited`] with the family name and the reason for refusal.
pub fn check_name(name: &str) -> Result<(), Error> {
    for rule in RULES {
        if rule.patterns.iter().any(|&p| matches(p, name)) {
            return Err(Error::Prohibited {
                algorithm: rule.algorithm,
                reason: rule.reason,
            });
        }
    }
    Ok(())
}

/// Refusal error for a parameter (internal use).
pub(crate) const fn prohibited(algorithm: &'static str, reason: &'static str) -> Error {
    Error::Prohibited { algorithm, reason }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TLS 1.2 is allowed in the hardened profile (§1.18): its name is not
    /// prohibited; only the generic `TLS1-PRF` KDF is, with its own reason.
    #[test]
    fn tls12_is_not_prohibited_but_its_generic_prf_is() {
        assert!(!matches!(
            check_name("TLSv1.2"),
            Err(Error::Prohibited { .. })
        ));
        assert_eq!(
            check_name("TLS1-PRF"),
            Err(Error::Prohibited {
                algorithm: "TLS 1.2 PRF (generic KDF)",
                reason: TLS12_PRF_KDF,
            })
        );
        assert!(matches!(
            check_name("TLSv1.1"),
            Err(Error::Prohibited {
                reason: OLD_PROTOCOL,
                ..
            })
        ));
    }

    #[test]
    fn prohibited_names_are_recognised() {
        for n in [
            "md5",
            "MD4",
            "md5-sha1",
            "des-ede3-cbc",
            "DES3",
            "desx",
            "rc2-40-cbc",
            "rc4",
            "idea-cbc",
            "bf-cbc",
            "cast5-cbc",
            "aes-128-ecb",
            "DSA",
            "dsa-sha256",
            "TLSv1.1",
            "SSLv3",
            "1.2.840.113549.2.5",
            "RIPEMD160",
            "rmd160",
            "PBKDF1",
            "PBE-SHA1-3DES",
            "PBE-SHA1-RC2-40",
            "pbeWithMD5AndDES-CBC",
            "1.2.840.113549.1.12.1.3",
            "1.2.840.113549.1.5.3",
            "PBES1",
            "TLS1-PRF",
            "camellia-128-cbc",
            "aria-256-gcm",
            "sm4-cbc",
            "seed-cbc",
            "aes-128-cbc",
            "aes-256-ctr",
            "aes-128-xts",
            "aes-128-ccm",
            "aes-128-ocb",
            "ChaCha20",
            "AES-128-CBC-HMAC-SHA256",
            "RC5-CBC",
            "SM3",
            "SHA2-224",
            "SHA2-512/256",
            "SHA3-224",
            "KECCAK-256",
            "BLAKE2b512",
            "KMAC128",
            "CMAC",
            "SIPHASH",
            "scrypt",
            "SSHKDF",
            "PKCS12KDF",
            "P-521",
            "secp256k1",
            "brainpoolP256r1",
            "Ed25519ph",
            "ffdhe2048",
            "DH",
            "HPKE",
            "HMAC-SHA1",
            "hmacWithSHA1",
            "sha1",
            "SHA-1",
            "1.3.14.3.2.26",
            "sha1WithRSAEncryption",
            "CMS",
            "OPENSSH",
            "PVK",
        ] {
            assert!(
                matches!(check_name(n), Err(Error::Prohibited { .. })),
                "{n} should be refused"
            );
        }
        for n in [
            "SHA2-256",
            "SHA2-384",
            "SHA2-512",
            "SHA3-256",
            "SHAKE256",
            "aes-256-gcm",
            "aes-128-gcm-siv",
            "chacha20-poly1305",
            "ECDSA",
            "ed25519",
            "Ed448",
            "P-256",
            "P-384",
            "X25519",
            "TLSv1.3",
            "HKDF",
            "PBKDF2",
            "PBES2",
            "1.2.840.113549.1.5.12",
            "1.2.840.113549.1.5.13",
            "ARGON2ID",
            "ML-KEM-768",
            "X25519MLKEM768",
        ] {
            assert!(check_name(n).is_ok(), "{n} must not be refused");
        }
        let msg = check_name("md5")
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(msg.contains("MD5") && msg.contains("prohibited"));
    }
}
