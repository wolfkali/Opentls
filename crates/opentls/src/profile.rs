//! Security profiles (`docs/specs/opentls-api.md` §6.1, decisions.md §1.34).
//!
//! A program states an intent ([`SecurityProfile`]) instead of naming an
//! algorithm. The algorithms behind a profile may change in a minor release
//! when a stronger standard is adopted; a profile never weakens.
//!
//! Validation: this module's tests; `keys.rs` (generation per profile).

/// Security level requested by the application.
///
/// | Profile | Identity keys | Key exchange (TLS) |
/// | :--- | :--- | :--- |
/// | `Standard` | ECDSA P-256 | hybrid groups preferred, classical allowed |
/// | `PostQuantumHybrid` | ML-DSA-65 | post-quantum hybrid groups required |
/// | `SovereignPqc` | ML-DSA-87 | `SecP384r1MLKEM1024` / `MLKEM1024X448`, AES-256 suites |
///
/// ```
/// use opentls::SecurityProfile;
///
/// assert_eq!(SecurityProfile::default(), SecurityProfile::Standard);
/// assert!(SecurityProfile::SovereignPqc.is_post_quantum());
/// assert!(!SecurityProfile::Standard.is_post_quantum());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum SecurityProfile {
    /// Widely interoperable classical identities (ECDSA P-256); TLS prefers
    /// the post-quantum hybrid groups and still accepts classical ones.
    #[default]
    Standard,
    /// Post-quantum identities (ML-DSA-65); TLS requires a post-quantum
    /// hybrid key exchange.
    PostQuantumHybrid,
    /// Highest post-quantum level (ML-DSA-87); TLS requires
    /// `SecP384r1MLKEM1024` or `MLKEM1024X448` and AES-256 suites.
    SovereignPqc,
}

impl SecurityProfile {
    /// Does the profile require post-quantum algorithms (identities and key
    /// exchange)?
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::PostQuantumHybrid | Self::SovereignPqc)
    }

    /// Stable name, for logs and configuration files: `standard`,
    /// `post-quantum-hybrid`, `sovereign-pqc`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::PostQuantumHybrid => "post-quantum-hybrid",
            Self::SovereignPqc => "sovereign-pqc",
        }
    }
}

impl core::fmt::Display for SecurityProfile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::SecurityProfile;

    #[test]
    fn names_and_levels() {
        assert_eq!(SecurityProfile::default(), SecurityProfile::Standard);
        assert_eq!(SecurityProfile::Standard.to_string(), "standard");
        assert_eq!(
            SecurityProfile::PostQuantumHybrid.name(),
            "post-quantum-hybrid"
        );
        assert_eq!(SecurityProfile::SovereignPqc.name(), "sovereign-pqc");
        assert!(SecurityProfile::PostQuantumHybrid.is_post_quantum());
    }
}
