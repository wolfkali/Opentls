//! DANE TLSA (RFC 6698, RFC 7671): record parsing and matching on arbitrary
//! input. The input is a sequence of `u16` big-endian length-prefixed
//! blobs: while the low bit of the length is clear, each blob is TLSA
//! RDATA added to the set (parsed records must re-encode to the same
//! bytes); the first blob with the bit set and the following ones are
//! certificates (leaf first), verified with the set at a fixed time. Every
//! outcome must be reached without panic, in bounded time.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::X509;
use pki_x509::dane::{Dane, TlsaRecord};
use pki_x509::verify::{TrustStore, VerifyParams, verify};
use std::sync::Arc;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let mut dane = Dane::new();
    let mut certs = Vec::new();
    while let [hi, lo, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*hi, *lo]));
        let Some((blob, next)) = tail.split_at_checked(n.min(tail.len())) else {
            break;
        };
        rest = next;
        if n & 1 == 0 && certs.is_empty() {
            if let Ok(r) = TlsaRecord::from_rdata(blob) {
                assert_eq!(r.to_rdata(), blob, "TLSA re-encoding differs");
                let _ = dane.add_record(&r);
            }
        } else if let Ok(x) = X509::from_der(blob.to_vec()) {
            certs.push(x);
        }
    }
    // Raw public key matching on the first blob's bytes as an SPKI.
    let _ = dane.match_raw_public_key(data.get(2..).unwrap_or_default());
    let Some((leaf, untrusted)) = certs.split_first() else {
        return;
    };
    let _ = dane.matches_end_entity(leaf);
    if dane.is_empty() {
        return;
    }
    let params = VerifyParams {
        time: formats_store::der::Time::from_unix(1_800_000_000).ok(),
        dane: Some(Arc::new(dane)),
        ..VerifyParams::default()
    };
    let _ = verify(leaf, untrusted, &TrustStore::new(), &params);
});
