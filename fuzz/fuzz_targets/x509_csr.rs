//! PKCS#10 certification requests: strict parsing and display.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::csr::CertificationRequest;
use pki_x509::display;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = CertificationRequest::parse(data) {
        let _ = display::req_text(&r, display::flags::DEFAULT);
    }
});
