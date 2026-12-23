//! Certificate Transparency: SCT lists (RFC 6962 §3.3), single SCTs, the
//! certificate and OCSP extension values, and log list files; strict
//! parsing, re-encoding of what parses.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::ct;

fuzz_target!(|data: &[u8]| {
    if let Ok(list) = ct::parse_sct_list(data) {
        if let Ok(enc) = ct::encode_sct_list(&list) {
            assert_eq!(ct::parse_sct_list(&enc).map(|l| l.len()).ok(), Some(list.len()));
        }
    }
    let _ = ct::Sct::parse(data);
    let _ = ct::ocsp_response_scts(data);
    if let Ok(c) = pki_x509::Certificate::parse(data) {
        let _ = ct::certificate_scts(&c);
        let _ = ct::precert_tbs(&c);
    }
    let _ = ct::parse_log_list_file(data);
});
