//! Chameleon certificates (experimental, draft-bonnell-lamps-chameleon-certs-07):
//! Delta Certificate Descriptor parsing (re-encoding of what parses) and
//! delta certificate reconstruction from arbitrary certificates must
//! terminate without panicking; a rebuilt delta certificate is never a
//! base certificate. Paired certificate request attributes (draft-07 §5):
//! the delta request value re-encodes byte for byte, and verification of
//! an arbitrary CSR terminates.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::csr::Csr;
use pki_x509::experimental::chameleon::{self, DeltaCertificateDescriptor, DeltaCertificateRequest};

fuzz_target!(|data: &[u8]| {
    if let Ok(d) = DeltaCertificateDescriptor::parse(data) {
        assert_eq!(d.encode().ok().as_deref(), Some(data));
    }
    if let Ok(r) = DeltaCertificateRequest::parse(data) {
        assert_eq!(r.encode().ok().as_deref(), Some(data));
    }
    if let Ok(csr) = Csr::from_der(data.to_vec()) {
        let _ = chameleon::verify_paired_request(&csr);
    }
    let _ = chameleon::is_base_certificate(data);
    if let Ok(delta) = chameleon::reconstruct_delta(data) {
        assert_eq!(chameleon::is_base_certificate(delta.der()).ok(), Some(false));
    }
});
