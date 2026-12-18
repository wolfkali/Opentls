//! X.509 certificates: strict parsing, then every reader of a parsed
//! certificate (extensions, names, display, identity matching, key) must
//! terminate without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::certificate::Certificate;
use pki_x509::extension::{NameConstraints, oids};
use pki_x509::{display, hostname};

fuzz_target!(|data: &[u8]| {
    let Ok(c) = Certificate::parse(data) else {
        return;
    };
    let _ = c.serial_hex();
    let _ = c.public_key();
    let _ = c.basic_constraints();
    let _ = c.key_usage();
    let _ = c.subject_alt_names();
    let _ = c.subject_key_id();
    let _ = c.authority_key_id();
    let _ = c.ext_key_usage();
    if let Some(e) = c.extension(oids::NAME_CONSTRAINTS) {
        let _ = NameConstraints::parse(e.value);
    }
    let _ = display::x509_text(&c, display::flags::DEFAULT);
    let _ = display::name_canonical(&c.subject);
    let _ = hostname::check_dns(&c, b"www.example.com", 0);
    let _ = hostname::check_dns(&c, b"xn--bcher-kva.example", 0);
    let _ = hostname::check_email(&c, b"user@example.com");
    let _ = hostname::check_ip(&c, &[192, 0, 2, 1]);
    // Owned form and self-verification (fixed time: reproducible).
    if let Ok(x) = pki_x509::X509::from_der(data.to_vec()) {
        let mut store = pki_x509::verify::TrustStore::new();
        let _ = store.try_add(x.clone());
        let params = pki_x509::verify::VerifyParams {
            time: formats_store::der::Time::from_unix(1_800_000_000).ok(),
            ..pki_x509::verify::VerifyParams::default()
        };
        let _ = pki_x509::verify::verify(&x, &[], &store, &params);
    }
});
