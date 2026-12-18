//! OCSP requests, responses and basic responses: strict parsing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::ocsp::{BasicResponse, Request, Response};

fuzz_target!(|data: &[u8]| {
    let _ = Request::parse(data);
    let _ = Response::parse(data);
    let _ = BasicResponse::parse(data);
});
