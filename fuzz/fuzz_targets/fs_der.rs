//! formats-store DER reader and `asn1parse` (BER header reader): any
//! input is walked to the bottom without panic, within the depth, width
//! and size bounds.
#![no_main]

use formats_store::der::Reader;
use formats_store::display;
use libfuzzer_sys::fuzz_target;

/// Walks every element, entering the constructed ones.
fn walk(mut r: Reader<'_>) {
    while !r.is_empty() {
        let Ok(t) = r.read_tlv() else { return };
        if t.tag.is_constructed() {
            if let Ok(inner) = r.enter(&t) {
                walk(inner);
            }
        } else {
            let _ = t.as_integer().map(|i| (i.to_u64(), i.to_i64()));
            let _ = t.as_bit_string();
            if let Ok(oid) = t.as_oid() {
                let _ = oid.to_string();
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    walk(Reader::new(data));
    let _ = display::asn1parse(data, true, Some(64));
});
