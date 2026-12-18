//! `dtls::client_hello_version` on an arbitrary first datagram: no panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = tls_proto::dtls::client_hello_version(data);
});
