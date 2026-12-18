//! Path validation on arbitrary certificate sets at a fixed time: the input
//! is a sequence of `u16` big-endian length-prefixed DER blobs; the first
//! parsable one is the leaf, the next ones are trusted if the low bit of
//! their length is set, untrusted otherwise. Every outcome must be reached
//! without panic, in bounded time.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::X509;
use pki_x509::verify::{TrustStore, VerifyParams, verify};

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let mut leaf = None;
    let mut untrusted = Vec::new();
    let mut store = TrustStore::new();
    while let [hi, lo, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*hi, *lo]));
        let Some((blob, next)) = tail.split_at_checked(n.min(tail.len())) else {
            break;
        };
        rest = next;
        let Ok(x) = X509::from_der(blob.to_vec()) else {
            continue;
        };
        if leaf.is_none() {
            leaf = Some(x);
        } else if n & 1 == 1 {
            let _ = store.try_add(x);
        } else {
            untrusted.push(x);
        }
    }
    let Some(leaf) = leaf else { return };
    let mut params = VerifyParams {
        time: formats_store::der::Time::from_unix(1_800_000_000).ok(),
        ..VerifyParams::default()
    };
    params.flags.policy_check = data.len() & 1 == 1;
    params.flags.x509_strict = data.len() & 2 == 2;
    let _ = verify(&leaf, &untrusted, &store, &params);
});
