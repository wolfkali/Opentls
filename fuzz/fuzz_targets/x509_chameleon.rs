//! Chameleon certificates (experimental, draft-bonnell-lamps-chameleon-certs-07):
//! Delta Certificate Descriptor parsing (re-encoding of what parses) and
//! delta certificate reconstruction from arbitrary certificates must
//! terminate without panicking; a rebuilt delta certificate is never a
//! base certificate.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::experimental::chameleon::{self, DeltaCertificateDescriptor};

fuzz_target!(|data: &[u8]| {
    if let Ok(d) = DeltaCertificateDescriptor::parse(data) {
        assert_eq!(d.encode().ok().as_deref(), Some(data));
    }
    let _ = chameleon::is_base_certificate(data);
    if let Ok(delta) = chameleon::reconstruct_delta(data) {
        assert_eq!(chameleon::is_base_certificate(delta.der()).ok(), Some(false));
    }
});
