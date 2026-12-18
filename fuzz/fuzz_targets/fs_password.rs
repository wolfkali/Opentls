//! `-passin` / `-passout` argument parsing (never read: no I/O).
#![no_main]

use formats_store::password::PasswordSource;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = PasswordSource::parse(s);
    }
});
