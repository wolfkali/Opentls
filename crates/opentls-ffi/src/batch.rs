//! Batch operations of the native API (`docs/specs/opentls-ffi.md` §15,
//! decisions.md §1.38): `otls_verify_many`, batch signature verification
//! over `opentls::batch::verify_many`; batch AEAD and hashing in [`aead`]
//! (`otls_aead_seal_many`, `otls_aead_open_many`, `otls_hash_many`).
//!
//! Inputs are parallel arrays (keys, data, data lengths, signature
//! envelopes, signature lengths) of `count` items, at most
//! `OTLS_MAX_BATCH`; every pointer and length is checked before any
//! verification, and the verdict array may not overlap the input arrays
//! (CLAUDE.md §0.3).

pub mod aead;

pub use aead::{
    OtlsAeadItem, OtlsAeadKey, OtlsHashInput, otls_aead_key_free, otls_aead_key_new,
    otls_aead_open_many, otls_aead_seal_many, otls_hash_many,
};

use crate::error::{self, Failure};
use crate::ffi;
use crate::keys::OtlsPublicKey;
use core::ffi::c_int;
use opentls::{PublicKey, Signature};

/// Largest batch (`OTLS_MAX_BATCH` in `opentls.h`): 65 536 items.
pub const MAX_BATCH: usize = 1 << 16;

/// Verifies `count` signatures: item `i` is `keys[i]`, `data[i]` over
/// `data_lens[i]` bytes, and the signature envelope `signatures[i]` over
/// `signature_lens[i]` bytes. `verdicts[i]` receives the status
/// `otls_public_key_verify` would return for the item (`OTLS_OK`,
/// `OTLS_ERR_BAD_SIGNATURE`, `OTLS_ERR_INVALID_INPUT` for malformed
/// envelope bytes, …). Returns `OTLS_OK` when every item verified (also
/// for `count == 0`, where every array may be NULL),
/// `OTLS_ERR_BAD_SIGNATURE` when at least one did not (see `verdicts`),
/// and an argument error (NULL array, key or data pointer, `count` above
/// `OTLS_MAX_BATCH`, `verdicts` overlapping an input array) with
/// `verdicts` untouched.
///
/// # Safety
///
/// Each array readable (or, for `verdicts`, writable) for `count`
/// elements; each `keys[i]` NULL or live; each `data[i]` /
/// `signatures[i]` readable over its length; nothing modified during the
/// call, and no input (array or data) overlapping `verdicts`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_verify_many(
    keys: *const *const OtlsPublicKey,
    data: *const *const u8,
    data_lens: *const usize,
    signatures: *const *const u8,
    signature_lens: *const usize,
    count: usize,
    verdicts: *mut c_int,
) -> c_int {
    ffi::call(|| {
        if count == 0 {
            return Ok(());
        }
        if count > MAX_BATCH {
            return Err(Failure::too_large("count"));
        }
        if verdicts.is_null() {
            return Err(Failure::null("verdicts"));
        }
        let out_span = ffi::span(verdicts.cast_const(), count);
        let inputs = [
            ffi::span(keys.cast::<u8>(), count * size_of::<usize>()),
            ffi::span(data.cast::<u8>(), count * size_of::<usize>()),
            ffi::span(data_lens.cast::<u8>(), count * size_of::<usize>()),
            ffi::span(signatures.cast::<u8>(), count * size_of::<usize>()),
            ffi::span(signature_lens.cast::<u8>(), count * size_of::<usize>()),
        ];
        if inputs.iter().any(|r| ffi::overlaps(r, &out_span)) {
            return Err(Failure::invalid("verdicts", "overlaps an input array"));
        }
        // SAFETY: `keys` readable for `count` pointers (contract).
        let keys = unsafe { ffi::array(keys, count, MAX_BATCH, "keys") }?;
        // SAFETY: idem.
        let data = unsafe { ffi::array(data, count, MAX_BATCH, "data") }?;
        // SAFETY: idem.
        let data_lens = unsafe { ffi::array(data_lens, count, MAX_BATCH, "data_lens") }?;
        // SAFETY: idem.
        let sigs = unsafe { ffi::array(signatures, count, MAX_BATCH, "signatures") }?;
        // SAFETY: idem.
        let sig_lens = unsafe { ffi::array(signature_lens, count, MAX_BATCH, "signature_lens") }?;
        // Every argument checked before any verification.
        let mut keyrefs: Vec<&PublicKey> = Vec::with_capacity(count);
        let mut msgs: Vec<&[u8]> = Vec::with_capacity(count);
        let mut parsed: Vec<Option<Signature>> = Vec::with_capacity(count);
        let mut status = vec![error::OK; count];
        for (i, st) in status.iter_mut().enumerate() {
            let (Some(&k), Some(&d), Some(&dl), Some(&s), Some(&sl)) = (
                keys.get(i),
                data.get(i),
                data_lens.get(i),
                sigs.get(i),
                sig_lens.get(i),
            ) else {
                return Err(Failure::invalid("count", "arrays shorter than count"));
            };
            // SAFETY: `keys[i]` NULL (refused) or live, read only (contract).
            keyrefs.push(&unsafe { ffi::handle(k, "keys[i]") }?.inner);
            // SAFETY: `data[i]` readable over `data_lens[i]` bytes (contract).
            msgs.push(unsafe { ffi::bytes(d, dl, "data[i]") }?);
            // SAFETY: `signatures[i]` readable over `signature_lens[i]` bytes
            // (contract).
            let raw = unsafe { ffi::bytes(s, sl, "signatures[i]") }?;
            match Signature::from_bytes(raw) {
                Ok(sig) => parsed.push(Some(sig)),
                Err(e) => {
                    *st = e.code();
                    parsed.push(None);
                }
            }
        }
        // Items with a parsed envelope go through the batch.
        let mut idx = Vec::with_capacity(count);
        let mut items = Vec::with_capacity(count);
        for (i, ((k, d), s)) in keyrefs.iter().zip(&msgs).zip(&parsed).enumerate() {
            if let Some(s) = s {
                idx.push(i);
                items.push((*k, *d, s));
            }
        }
        let verdict = opentls::batch::verify_many(&items);
        for (j, &i) in idx.iter().enumerate() {
            if let (Some(e), Some(st)) = (verdict.error(j), status.get_mut(i)) {
                *st = e.code();
            }
        }
        // No reference into the caller's memory survives the write.
        drop((items, verdict));
        drop((keyrefs, msgs, parsed));
        // SAFETY: (a) `verdicts` non-null (checked); alignment checked by
        // `array_out` below; (b) writable for `count` ints (contract);
        // (c) no overlap with the input arrays (checked), exclusive access
        // during the write (contract).
        let out = unsafe { array_out(verdicts, count) }?;
        out.copy_from_slice(&status);
        let failed = status.iter().filter(|&&s| s != error::OK).count();
        if failed == 0 {
            Ok(())
        } else {
            Err(Failure::bad_signatures(failed, count))
        }
    })
}

/// Writable `int` array of `count` elements (`count ≤ MAX_BATCH`).
///
/// # Safety
///
/// `ptr` non-null, writable for `count` ints, exclusive during `'a`.
unsafe fn array_out<'a>(ptr: *mut c_int, count: usize) -> Result<&'a mut [c_int], Failure> {
    if count > MAX_BATCH {
        return Err(Failure::too_large("verdicts"));
    }
    if !ptr.is_aligned() {
        return Err(Failure::invalid("verdicts", "misaligned array"));
    }
    // SAFETY: (a) non-null (caller checked) and aligned (checked); (b)
    // `count` ≤ MAX_BATCH ints, writable (contract); (c) exclusive access
    // (contract), no overlap with the inputs (caller checked).
    Ok(unsafe { core::slice::from_raw_parts_mut(ptr, count) })
}
