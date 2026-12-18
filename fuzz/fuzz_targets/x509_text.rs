//! Text inputs: Punycode decoding, IDNA display, IP address parsing,
//! `X509V3_parse_list` and `-addext` extension values (`name=value`,
//! test context: no issuer needed).
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::{hostname, punycode, v3conf};

fuzz_target!(|data: &[u8]| {
    let _ = punycode::decode(data);
    let _ = punycode::to_unicode(data, 256);
    let _ = hostname::parse_ip(data);
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let _ = v3conf::parse_list(text);
    let _ = v3conf::integer_content(text);
    let _ = v3conf::diagnose("subjectAltName", text);
    if let Some((name, value)) = text.split_once('=') {
        let ctx = v3conf::V3Context {
            test: true,
            ..v3conf::V3Context::default()
        };
        let _ = v3conf::build_extension(name, value, &ctx);
    }
});
