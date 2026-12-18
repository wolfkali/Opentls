//! Certificate revocation lists: strict parsing, display and lookups.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::crl::CertificateList;
use pki_x509::display;

fuzz_target!(|data: &[u8]| {
    if let Ok(c) = CertificateList::parse(data) {
        let _ = display::crl_text(&c, display::flags::DEFAULT);
        let _ = display::name_canonical(&c.issuer);
    }
});
