//! Generic decoder (`storeutl`): PEM and DER, every format, low PBKDF2
//! bounds.
#![no_main]

use formats_store::decoder::{self, LoadOptions};
use formats_store::pkcs5::DecryptLimits;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = DecryptLimits {
        max_pbkdf2_iterations: 16,
        max_total_pbkdf2_iterations: 64,
    };
    let _ = decoder::load(data, &LoadOptions { password: None, limits });
    let _ = decoder::load(
        data,
        &LoadOptions {
            password: Some(b"pw"),
            limits,
        },
    );
});
