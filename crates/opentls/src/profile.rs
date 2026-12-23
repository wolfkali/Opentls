//! Security profiles (decisions.md §1.34): an intent instead of an
//! algorithm name.
//!
//! Validation: this module's tests; `tests/profiles.rs` (TLS).

/// Security level an application asks for; the algorithms behind it are
/// chosen by OpenTLS.
///
/// The algorithms of a profile may change in a minor release when a
/// stronger standard is adopted; a profile never weakens. A requirement of
/// the profile that cannot be met is an error
/// ([`ErrorKind::Policy`](crate::ErrorKind::Policy) during a handshake),
/// never a silent downgrade.
///
/// | Profile | Identities | TLS key exchange | TLS suites |
/// | :--- | :--- | :--- | :--- |
/// | [`Standard`](Self::Standard) | ECDSA P-256 | hybrid post-quantum groups preferred, classical groups allowed | the three TLS 1.3 suites |
/// | [`PostQuantumHybrid`](Self::PostQuantumHybrid) | ML-DSA-65 | hybrid post-quantum groups only | the three TLS 1.3 suites |
/// | [`SovereignPqc`](Self::SovereignPqc) | ML-DSA-87 | `SecP384r1MLKEM1024`, `MLKEM1024X448` only | AES-256 only |
///
/// ```
/// use opentls::SecurityProfile;
///
/// assert_eq!(SecurityProfile::default(), SecurityProfile::Standard);
/// assert!(SecurityProfile::PostQuantumHybrid.is_post_quantum());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum SecurityProfile {
    /// Current defaults: post-quantum hybrid key exchange preferred,
    /// classical algorithms still accepted.
    #[default]
    Standard,
    /// Post-quantum hybrid key exchange required.
    PostQuantumHybrid,
    /// Strongest parameters only (category 5 post-quantum key exchange,
    /// AES-256).
    SovereignPqc,
}

impl SecurityProfile {
    /// Does the profile require post-quantum algorithms?
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        match self {
            Self::Standard => false,
            Self::PostQuantumHybrid | Self::SovereignPqc => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_standard_and_classical_compatible() {
        assert_eq!(SecurityProfile::default(), SecurityProfile::Standard);
        assert!(!SecurityProfile::Standard.is_post_quantum());
        assert!(SecurityProfile::PostQuantumHybrid.is_post_quantum());
        assert!(SecurityProfile::SovereignPqc.is_post_quantum());
    }
}
