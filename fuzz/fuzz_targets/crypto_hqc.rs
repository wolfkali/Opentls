//! HQC KEM (specification v5.1, decisions.md §1.35) on arbitrary inputs:
//! no panic; an accepted encapsulation key re-encodes identically and
//! encapsulates deterministically; decapsulation returns `InvalidLength`
//! exactly for a ciphertext of the wrong size and otherwise always a key
//! (implicit rejection), the same one for the same ciphertext.
//!
//! Layout: byte 0 = parameter set (`% 3`), byte 1 = mode (`& 1`):
//! - mode 0: encapsulation key (zero-padded to the exact size);
//! - mode 1: 32-byte `seed_KEM`, then the ciphertext (rest, any length).
#![no_main]

use crypto_core::Error;
use crypto_core::pqc::{HqcDecapsKey, HqcEncapsKey, HqcParams};
use libfuzzer_sys::fuzz_target;

const SETS: [HqcParams; 3] = [HqcParams::Hqc1, HqcParams::Hqc3, HqcParams::Hqc5];

/// Splits `n` bytes off the front of `d` (fewer if short).
fn take<'a>(d: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (a, b) = d.split_at(n.min(d.len()));
    *d = b;
    a
}

fuzz_target!(|data: &[u8]| {
    let mut d = data;
    let head = take(&mut d, 2);
    let p = SETS[usize::from(head.first().copied().unwrap_or(0)) % 3];
    if head.get(1).copied().unwrap_or(0) & 1 == 0 {
        let mut ek = take(&mut d, p.ek_len()).to_vec();
        ek.resize(p.ek_len(), 0);
        if let Ok(k) = HqcEncapsKey::from_bytes(p, &ek) {
            assert_eq!(k.as_bytes(), &ek[..], "ek re-encoded differently");
            let m = vec![0x5a; p.msg_len()];
            let (c1, s1) = k.encapsulate_deterministic(&m, &[7; 16]).unwrap();
            let (c2, s2) = k.encapsulate_deterministic(&m, &[7; 16]).unwrap();
            assert_eq!(c1, c2);
            assert_eq!(s1.expose_secret(), s2.expose_secret());
            assert_eq!(c1.len(), p.ct_len());
        }
    } else {
        let mut seed = [0u8; 32];
        let s = take(&mut d, 32);
        seed[..s.len()].copy_from_slice(s);
        let dk = HqcDecapsKey::from_seed(p, &seed);
        match dk.decapsulate(d) {
            Ok(k) => {
                assert_eq!(d.len(), p.ct_len());
                let again = dk.decapsulate(d).unwrap();
                assert_eq!(
                    again.expose_secret(),
                    k.expose_secret(),
                    "non-deterministic decapsulation"
                );
            }
            Err(e) => {
                assert_eq!(e, Error::InvalidLength);
                assert_ne!(d.len(), p.ct_len());
            }
        }
    }
});
