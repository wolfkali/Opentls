//! Kernel TLS control messages (`crypto_core::ktls`, decisions.md §1.38):
//! the `recvmsg` control buffer walk that finds the `TLS_GET_RECORD_TYPE`
//! byte, on arbitrary bytes. Must never panic nor read out of bounds; a
//! type found must be a byte of the input right after a well-formed
//! `SOL_TLS` / `TLS_GET_RECORD_TYPE` header.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(t) = crypto_core::ktls::record_type_from_control(data) {
        assert!(data.contains(&t));
        assert!(data.len() > 16);
    }
});
