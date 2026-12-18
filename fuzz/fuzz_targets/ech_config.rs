//! ECH parsers: `EchConfigList::decode` (DNS / `retry_configs` input,
//! re-encoded when accepted) and `EchKey::from_pem` (`openssl ech`
//! files): no panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tls_proto::ech::{EchConfigList, EchKey};

fuzz_target!(|data: &[u8]| {
    if let Ok(list) = EchConfigList::decode(data) {
        let _ = list.encode();
    }
    let _ = EchKey::from_pem(data);
});
