//! OpenTLS envelope parsing (`docs/specs/envelope.md` §4): never panics,
//! and every accepted input re-encodes to itself; the typed readers
//! (signature, password hash) agree with the generic parser on the kind.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opentls::{Envelope, EnvelopeKind, PasswordHash, Signature};

fuzz_target!(|data: &[u8]| {
    let parsed = Envelope::from_bytes(data);
    if let Ok(e) = &parsed {
        assert_eq!(e.to_bytes(), data);
        let _ = e.key_id();
    }
    let kind = parsed.as_ref().ok().map(Envelope::kind);
    assert_eq!(
        Signature::from_bytes(data).is_ok(),
        kind == Some(EnvelopeKind::Signature)
    );
    // Parsing only: verifying would run Argon2id.
    assert_eq!(
        PasswordHash::from_bytes(data).is_ok(),
        kind == Some(EnvelopeKind::PasswordHash)
    );
});
