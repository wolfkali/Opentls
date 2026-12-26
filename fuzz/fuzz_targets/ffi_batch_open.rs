//! Batch opening of the native C ABI (`otls_aead_open_many`, decisions.md
//! §1.38): the input is cut into items (algorithm, length of the AAD and
//! the ciphertext, nonce, tag, then the bytes), opened in one call over
//! fixed keys; each item's status must be OK or a refusal, and an item
//! whose tag fails must keep its ciphertext. The same items are then
//! sealed and opened back, which must give the input bytes. Also
//! `otls_hash_many` over the item bodies.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use opentls_ffi::batch::{
    OtlsAeadItem, OtlsAeadKey, OtlsHashInput, otls_aead_key_free, otls_aead_key_new,
    otls_aead_open_many, otls_aead_seal_many, otls_hash_many,
};
use std::ptr::{null, null_mut};

/// One parsed item: owned buffers.
struct Item {
    alg: usize,
    nonce: [u8; 12],
    tag: [u8; 16],
    aad: Vec<u8>,
    buf: Vec<u8>,
}

fn parse(mut data: &[u8]) -> Vec<Item> {
    let mut items = Vec::new();
    while items.len() < 40 {
        let Some((head, rest)) = data.split_first_chunk::<31>() else {
            break;
        };
        let alg = usize::from(head[0] % 3);
        let aad_len = usize::from(head[1] % 32);
        let len = usize::from(head[2]) * 4;
        let nonce: [u8; 12] = head[3..15].try_into().unwrap_or_default();
        let tag: [u8; 16] = head[15..31].try_into().unwrap_or_default();
        let (aad, rest) = rest.split_at(aad_len.min(rest.len()));
        let (buf, rest) = rest.split_at(len.min(rest.len()));
        items.push(Item { alg, nonce, tag, aad: aad.to_vec(), buf: buf.to_vec() });
        data = rest;
    }
    items
}

fn c_items(keys: &[*mut OtlsAeadKey; 3], items: &mut [Item]) -> Vec<OtlsAeadItem> {
    items
        .iter_mut()
        .map(|it| OtlsAeadItem {
            key: keys[it.alg],
            nonce: it.nonce.as_ptr(),
            aad: it.aad.as_ptr(),
            aad_len: it.aad.len(),
            buf: it.buf.as_mut_ptr(),
            len: it.buf.len(),
            tag: it.tag.as_mut_ptr(),
            status: -1,
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let mut items = parse(data);
    let original: Vec<Vec<u8>> = items.iter().map(|i| i.buf.clone()).collect();
    // SAFETY: every pointer is a live local buffer of the stated length
    // (items own disjoint vectors and arrays); each key handle is freed once.
    unsafe {
        let mut keys = [null_mut(); 3];
        for (alg, (k, len)) in keys.iter_mut().zip([16usize, 32, 32]).enumerate() {
            let bytes = [0x42u8; 32];
            assert_eq!(otls_aead_key_new(alg as i32 + 1, bytes.as_ptr(), len, k), 0);
        }
        let mut c = c_items(&keys, &mut items);
        otls_aead_open_many(c.as_mut_ptr(), c.len());
        for (i, it) in c.iter().enumerate() {
            assert!(it.status == 0 || it.status == 8, "status {}", it.status);
            if it.status != 0 {
                assert_eq!(items[i].buf, original[i], "failed item released bytes");
            }
        }
        // Seal then open the original bodies: round trip.
        for (it, o) in items.iter_mut().zip(&original) {
            it.buf.clone_from(o);
        }
        let mut c = c_items(&keys, &mut items);
        assert_eq!(otls_aead_seal_many(c.as_mut_ptr(), c.len()), 0);
        let mut c = c_items(&keys, &mut items);
        assert_eq!(otls_aead_open_many(c.as_mut_ptr(), c.len()), 0);
        for (it, o) in items.iter().zip(&original) {
            assert_eq!(&it.buf, o);
        }
        let inputs: Vec<OtlsHashInput> = original
            .iter()
            .map(|m| OtlsHashInput { data: m.as_ptr(), len: m.len() })
            .collect();
        let mut out = vec![0u8; inputs.len() * 32];
        let p = if inputs.is_empty() { null() } else { inputs.as_ptr() };
        assert_eq!(
            otls_hash_many(1, p, inputs.len(), 32, out.as_mut_ptr(), out.len()),
            0
        );
        for k in keys {
            otls_aead_key_free(k);
        }
    }
});
