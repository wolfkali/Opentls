//! PKCS#12 reading with low PBKDF2 bounds (per derivation and per file),
//! with and without a MAC.
#![no_main]

use formats_store::pkcs5::DecryptLimits;
use formats_store::pkcs12::{self, ParseOptions};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let opts = ParseOptions {
        limits: DecryptLimits {
            max_pbkdf2_iterations: 16,
            max_total_pbkdf2_iterations: 64,
        },
        allow_no_mac: true,
    };
    let _ = pkcs12::parse(data, b"pw", &opts);
});
