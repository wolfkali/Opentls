//! TPM errors, carried by [`crate::Error::Tpm`].
//!
//! Response codes are public status values (Part 2 §6.6): none of them
//! carries data of a command or of a response.
//!
//! Validation: test `response_codes_are_decoded`.

use core::fmt;

/// Failure of a TPM operation or of a TPM-sealed blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TpmError {
    /// No TPM at the path given by the caller.
    DeviceMissing,
    /// The path given by the caller is not a character device.
    NotADevice,
    /// Response that is truncated, oversized or not what the command
    /// returns (a TPM 1.2 answers this way too).
    MalformedResponse,
    /// The HMAC of a response is wrong: the answer does not come from the
    /// TPM that holds the primary key, or was changed on the bus.
    ResponseAuthentication,
    /// Wrong authorization value of the sealed key. Each failure counts
    /// towards the TPM's dictionary-attack lockout.
    AuthFailed,
    /// Wrong authorization value of the owner hierarchy.
    OwnerAuthFailed,
    /// The TPM is in dictionary-attack lockout: no authorization is tried
    /// until its recovery time has passed.
    Lockout,
    /// The PCR values differ from those of the sealing.
    PolicyFailed,
    /// The TPM has no SHA-256 bank for a requested PCR.
    PcrUnavailable,
    /// No free object or session slot in the TPM.
    OutOfHandles,
    /// The TPM asks to try again later (self-test, NV rate limit…).
    Busy,
    /// The object was refused by the TPM's own integrity check.
    Integrity,
    /// The primary key is not the expected one: other TPM, or owner
    /// hierarchy cleared since the sealing.
    WrongTpm,
    /// Malformed sealed blob.
    InvalidBlob,
    /// An authorization value was given for a blob sealed without one.
    AuthNotExpected,
    /// Any other response code, as sent by the TPM.
    Refused(u32),
}

impl TpmError {
    /// Decodes a non-zero response code (Part 2 §6.6.2 and §6.6.3).
    pub(super) const fn from_code(code: u32) -> Self {
        // Format one (bit 7): bits 8 to 11 number the handle, session or
        // parameter at fault and bit 6 tells which kind; both are dropped.
        let base = if code & 0x80 != 0 { code & 0xBF } else { code };
        match base {
            // TPM_RC_AUTH_FAIL (dictionary-attack protected), TPM_RC_BAD_AUTH.
            0x08E | 0x0A2 => Self::AuthFailed,
            // TPM_RC_POLICY_FAIL, TPM_RC_PCR_CHANGED.
            0x09D | 0x128 => Self::PolicyFailed,
            // TPM_RC_INTEGRITY, TPM_RC_BINDING.
            0x09F | 0x0A5 => Self::Integrity,
            // TPM_RC_LOCKOUT.
            0x921 => Self::Lockout,
            // TPM_RC_OBJECT_MEMORY, SESSION_MEMORY, MEMORY, SESSION_HANDLES,
            // OBJECT_HANDLES.
            0x902..=0x906 => Self::OutOfHandles,
            // TPM_RC_YIELDED, TESTING, NV_RATE, RETRY, NV_UNAVAILABLE.
            0x908 | 0x90A | 0x920 | 0x922 | 0x923 => Self::Busy,
            _ => Self::Refused(code),
        }
    }
}

impl fmt::Display for TpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceMissing => f.write_str("no TPM at this path"),
            Self::NotADevice => f.write_str("not a TPM character device"),
            Self::MalformedResponse => f.write_str("malformed TPM response"),
            Self::ResponseAuthentication => f.write_str("TPM response not authentic"),
            Self::AuthFailed => f.write_str("wrong authorization value of the sealed key"),
            Self::OwnerAuthFailed => f.write_str("wrong TPM owner authorization value"),
            Self::Lockout => f.write_str("TPM in dictionary-attack lockout"),
            Self::PolicyFailed => f.write_str("PCR values differ from the sealing policy"),
            Self::PcrUnavailable => f.write_str("PCR not available in the SHA-256 bank"),
            Self::OutOfHandles => f.write_str("no free object or session slot in the TPM"),
            Self::Busy => f.write_str("TPM busy: try again later"),
            Self::Integrity => f.write_str("sealed object refused by the TPM"),
            Self::WrongTpm => f.write_str("not the TPM (or owner hierarchy) of the sealing"),
            Self::InvalidBlob => f.write_str("malformed TPM-sealed blob"),
            Self::AuthNotExpected => f.write_str("blob sealed without authorization value"),
            Self::Refused(c) => write!(f, "TPM response code 0x{c:03x}"),
        }
    }
}

impl From<TpmError> for crate::Error {
    fn from(e: TpmError) -> Self {
        Self::Tpm(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Part 2 §6.6: format-one codes keep their meaning whatever the
    /// position bits.
    #[test]
    fn response_codes_are_decoded() {
        for (code, e) in [
            (0x98E, TpmError::AuthFailed), // RC_AUTH_FAIL + RC_S + RC_1
            (0x9A2, TpmError::AuthFailed),
            (0x99D, TpmError::PolicyFailed),
            (0x128, TpmError::PolicyFailed),
            (0x1DF, TpmError::Integrity), // RC_INTEGRITY + RC_P + RC_1
            (0x921, TpmError::Lockout),
            (0x902, TpmError::OutOfHandles),
            (0x922, TpmError::Busy),
            (0x18B, TpmError::Refused(0x18B)),
            (0x101, TpmError::Refused(0x101)),
        ] {
            assert_eq!(TpmError::from_code(code), e, "{code:03x}");
        }
        assert_eq!(
            TpmError::Refused(0x18B).to_string(),
            "TPM response code 0x18b"
        );
    }
}
