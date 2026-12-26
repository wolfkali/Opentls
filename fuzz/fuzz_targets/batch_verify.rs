//! Batch signature verification (decisions.md §1.38).
//!
//! 1. `crypto-core`, **differential**: Ed25519 items built from the input
//!    (raw 32-byte keys and 64-byte signatures, so arbitrary points:
//!    small order, mixed order, non-canonical encodings; plus valid
//!    signatures of fixed keys with input-chosen bit flips), verified by
//!    both batch methods (shared one-by-one, random linear combination)
//!    and one by one: any difference aborts. Same for ML-DSA-44 items
//!    (valid signatures with input-chosen corruption).
//! 2. The C entry point `otls_verify_many` on the same items (fixed
//!    native keys, envelope bytes from the input or from valid
//!    signatures), every verdict compared with `otls_public_key_verify`.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use crypto_core::curve25519::{
    Ed25519PrivateKey, Ed25519PublicKey, Ed25519Variant, ed25519_verify_batch_with,
};
use crypto_core::pqc::{MlDsaParams, MlDsaPrivateKey, mldsa_verify_batch};
use libfuzzer_sys::fuzz_target;
use opentls::{KeyPair, Signer};
use opentls_ffi::{batch, keys};
use std::sync::OnceLock;

/// Fixed keys: two Ed25519, one ML-DSA-44 (core), and native key pairs.
struct Fixed {
    ed: [Ed25519PrivateKey; 2],
    ml: MlDsaPrivateKey,
    native: Vec<(KeyPair, Vec<u8>)>,
}

fn fixed() -> &'static Fixed {
    static F: OnceLock<Fixed> = OnceLock::new();
    F.get_or_init(|| {
        let ed_der = |seed: u8| {
            let mut der = vec![
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ];
            der.extend_from_slice(&[seed; 32]);
            KeyPair::from_pkcs8_der(&der).expect("Ed25519 PKCS#8")
        };
        let native = [
            ed_der(1),
            KeyPair::generate(opentls::SecurityProfile::PostQuantumHybrid).expect("ML-DSA"),
            KeyPair::generate(opentls::SecurityProfile::Standard).expect("P-256"),
        ]
        .into_iter()
        .map(|k| {
            let der = k.public_key().to_der();
            (k, der)
        })
        .collect();
        Fixed {
            ed: [
                Ed25519PrivateKey::from_seed(&[1; 32]),
                Ed25519PrivateKey::from_seed(&[2; 32]),
            ],
            ml: MlDsaPrivateKey::from_seed(MlDsaParams::MlDsa44, &[3; 32]),
            native,
        }
    })
}

/// Input reader.
struct R<'a>(&'a [u8]);

impl R<'_> {
    fn byte(&mut self) -> u8 {
        let (b, rest) = self.0.split_first().map_or((0, &[][..]), |(b, r)| (*b, r));
        self.0 = rest;
        b
    }
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for o in &mut out {
            *o = self.byte();
        }
        out
    }
}

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let f = fixed();
    let mut r = R(data);
    let n = usize::from(r.byte() % 24);
    // 1. Ed25519, differential.
    let mut eds: Vec<(Ed25519PublicKey, Vec<u8>, [u8; 64])> = Vec::with_capacity(n);
    for _ in 0..n {
        let mode = r.byte();
        let msg = vec![r.byte(); usize::from(r.byte() % 8)];
        if mode & 1 == 0 {
            // Raw key and signature from the input.
            let pk = Ed25519PublicKey::from_bytes(&r.take::<32>());
            eds.push((pk, msg, r.take::<64>()));
        } else {
            let k = &f.ed[usize::from(mode >> 1 & 1)];
            let mut sig = k.sign(&msg, Ed25519Variant::Pure).expect("sign");
            if mode & 4 != 0 {
                let at = usize::from(r.byte() % 64);
                sig[at] ^= r.byte();
            }
            eds.push((k.public_key(), msg, sig));
        }
    }
    // Repeated so that every key reaches the batch equation.
    let items: Vec<_> = (0..4)
        .flat_map(|_| eds.iter().map(|(k, m, s)| (k, m.as_slice(), s)))
        .collect();
    let single: Vec<bool> = items
        .iter()
        .map(|(k, m, s)| k.verify(m, s, Ed25519Variant::Pure).is_ok())
        .collect();
    for comb in [false, true] {
        let batch = ed25519_verify_batch_with(&items, comb).expect("self-test");
        assert_eq!(batch, single, "Ed25519 batch (combination {comb}) differs");
    }
    // ML-DSA-44, differential (corrupted valid signatures).
    let m = usize::from(r.byte() % 10);
    let pk = f.ml.public_key();
    let mut mls = Vec::with_capacity(m);
    for i in 0..m {
        let msg = vec![i as u8; usize::from(r.byte())];
        let mut sig = f.ml.sign(&msg, &[], true).expect("sign");
        let at = usize::from(u16::from_le_bytes(r.take::<2>())) % (sig.len() + 1);
        let x = r.byte();
        if let Some(b) = sig.get_mut(at) {
            *b ^= x;
        } else {
            sig.pop();
        }
        mls.push((msg, sig));
    }
    let ml_items: Vec<_> = mls
        .iter()
        .map(|(m, s)| (pk, m.as_slice(), s.as_slice()))
        .collect();
    let single: Vec<bool> = ml_items
        .iter()
        .map(|(k, m, s)| k.verify(m, &[], s).is_ok())
        .collect();
    assert_eq!(
        mldsa_verify_batch(&ml_items).expect("self-test"),
        single,
        "ML-DSA batch differs"
    );
    // 2. otls_verify_many against otls_public_key_verify.
    let mut handles = Vec::with_capacity(f.native.len());
    for (_, der) in &f.native {
        let mut h = std::ptr::null_mut();
        // SAFETY: `der` is live; `h` a local output slot.
        unsafe { keys::otls_public_key_from_der(der.as_ptr(), der.len(), &mut h) };
        handles.push(h);
    }
    let c = usize::from(r.byte() % 12);
    let mut msgs = Vec::with_capacity(c);
    let mut sigs = Vec::with_capacity(c);
    let mut kptrs = Vec::with_capacity(c);
    for _ in 0..c {
        let sel = r.byte();
        let ki = usize::from(sel) % f.native.len();
        let kp = &f.native[ki].0;
        let msg = vec![r.byte(); usize::from(r.byte() % 16)];
        let mut sig = if sel & 0x80 != 0 {
            let l = usize::from(r.byte());
            (0..l).map(|_| r.byte()).collect()
        } else {
            kp.sign(&msg).expect("sign").to_bytes()
        };
        if sel & 0x40 != 0 {
            let at = usize::from(r.byte()) % (sig.len() + 1);
            if let Some(b) = sig.get_mut(at) {
                *b ^= 1;
            }
        }
        kptrs.push(handles[ki].cast_const());
        msgs.push(msg);
        sigs.push(sig);
    }
    let dptr: Vec<*const u8> = msgs.iter().map(|m| m.as_ptr()).collect();
    let dlen: Vec<usize> = msgs.iter().map(Vec::len).collect();
    let sptr: Vec<*const u8> = sigs.iter().map(|s| s.as_ptr()).collect();
    let slen: Vec<usize> = sigs.iter().map(Vec::len).collect();
    let mut verdicts = vec![-1; c];
    // SAFETY: every array has `c` elements of live local data; the keys
    // are live handles; `verdicts` is a separate writable array.
    let st = unsafe {
        batch::otls_verify_many(
            kptrs.as_ptr(),
            dptr.as_ptr(),
            dlen.as_ptr(),
            sptr.as_ptr(),
            slen.as_ptr(),
            c,
            verdicts.as_mut_ptr(),
        )
    };
    for (i, v) in verdicts.iter().enumerate() {
        // SAFETY: as above, one item.
        let one =
            unsafe { keys::otls_public_key_verify(kptrs[i], dptr[i], dlen[i], sptr[i], slen[i]) };
        assert_eq!(*v, one, "otls_verify_many item {i}");
    }
    assert_eq!(st == 0, verdicts.iter().all(|&v| v == 0));
    for h in handles {
        // SAFETY: handles returned above, freed once.
        unsafe { keys::otls_public_key_free(h) };
    }
});
