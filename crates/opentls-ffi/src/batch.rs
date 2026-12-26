//! Batch API (decisions.md §1.38, `opentls::batch`,
//! `docs/specs/opentls-ffi.md` §6.6): AEAD keys (`otls_aead_key`), batch
//! sealing and opening over an array of `otls_aead_item`, batch hashing
//! over an array of `otls_hash_input`.
//!
//! Every item carries its own status. The call returns `OTLS_OK` only if
//! every item succeeded; otherwise the status of the first failed item
//! (its message is the thread's last error), the other items being
//! processed all the same. A structural error (NULL array, overlapping
//! buffers, bad length) fails the whole call before any item is touched.
//!
//! Memory rules (CLAUDE.md §0.3): every pointer is checked before use; the
//! regions written by the call (item array, buffers, tags written by
//! sealing, hash output) must not overlap each other nor any region it
//! reads (nonces, AAD, tags read by opening, messages): overlaps are refused
//! with `OTLS_ERR_INVALID_INPUT` before any slice is built.

use crate::error::{self, Failure};
use crate::ffi::{self, out_handle};
use core::ffi::c_int;
use opentls::batch::{
    AeadAlgorithm, AeadKey, HashAlgorithm, NONCE_LEN, OpenRequest, SealRequest, TAG_LEN,
};

/// Most items of one batch call.
pub const MAX_ITEMS: usize = 1 << 20;

/// Opaque `otls_aead_key`: a keyed AEAD context (wiped when freed).
#[derive(Debug)]
pub struct OtlsAeadKey {
    /// Key of the native API.
    inner: AeadKey,
}

/// `otls_aead_item`: one message of a batch (C layout).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct OtlsAeadItem {
    /// Key (live `otls_aead_key`).
    pub key: *const OtlsAeadKey,
    /// Nonce, 12 bytes.
    pub nonce: *const u8,
    /// Associated data (NULL allowed if `aad_len` is 0).
    pub aad: *const u8,
    /// Length of `aad`.
    pub aad_len: usize,
    /// Buffer encrypted or decrypted in place (NULL allowed if `len` is 0).
    pub buf: *mut u8,
    /// Length of `buf`.
    pub len: usize,
    /// Tag, 16 bytes: written by sealing, read by opening.
    pub tag: *mut u8,
    /// Result of this item (`otls_status`), written by the call.
    pub status: c_int,
}

/// `otls_hash_input`: one message of [`otls_hash_many`] (C layout).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct OtlsHashInput {
    /// Message (NULL allowed if `len` is 0).
    pub data: *const u8,
    /// Length of `data`.
    pub len: usize,
}

/// AEAD algorithm of an `OTLS_AEAD_*` value.
fn aead_algorithm(a: c_int) -> Result<AeadAlgorithm, Failure> {
    match a {
        1 => Ok(AeadAlgorithm::Aes128Gcm),
        2 => Ok(AeadAlgorithm::Aes256Gcm),
        3 => Ok(AeadAlgorithm::ChaCha20Poly1305),
        _ => Err(Failure::invalid("algorithm", "unknown OTLS_AEAD_* value")),
    }
}

/// Hash algorithm of an `OTLS_HASH_*` value.
fn hash_algorithm(a: c_int) -> Result<HashAlgorithm, Failure> {
    match a {
        1 => Ok(HashAlgorithm::Sha256),
        2 => Ok(HashAlgorithm::Sha384),
        3 => Ok(HashAlgorithm::Sha512),
        4 => Ok(HashAlgorithm::Sha3_256),
        5 => Ok(HashAlgorithm::Sha3_384),
        6 => Ok(HashAlgorithm::Sha3_512),
        7 => Ok(HashAlgorithm::Shake128),
        8 => Ok(HashAlgorithm::Shake256),
        _ => Err(Failure::invalid("algorithm", "unknown OTLS_HASH_* value")),
    }
}

/// Address range `[start, end)` of `len` bytes at `p` (empty if `len` is
/// 0); `None` if it wraps around the address space.
fn range(p: *const u8, len: usize) -> Option<(usize, usize)> {
    let start = p as usize;
    start.checked_add(len).map(|end| (start, end))
}

/// Checks that the `written` ranges are pairwise disjoint and that no
/// `read` range overlaps a written one (empty ranges ignored).
fn check_disjoint(
    mut written: Vec<(usize, usize)>,
    read: &[(usize, usize)],
) -> Result<(), Failure> {
    written.retain(|(s, e)| s < e);
    written.sort_unstable();
    let overlap = || Failure::invalid("items", "overlapping buffers");
    for w in written.windows(2) {
        if let [(_, e0), (s1, _)] = w
            && s1 < e0
        {
            return Err(overlap());
        }
    }
    for &(s, e) in read.iter().filter(|(s, e)| s < e) {
        // Last written range starting before `e`: the only candidate, the
        // written ranges being sorted and disjoint.
        let i = written.partition_point(|(ws, _)| *ws < e);
        if let Some(i) = i.checked_sub(1)
            && let Some((_, we)) = written.get(i)
            && *we > s
        {
            return Err(overlap());
        }
    }
    Ok(())
}

/// New AEAD key: `algorithm` is `OTLS_AEAD_*`, `key` its key bytes (16 for
/// AES-128-GCM, 32 otherwise).
///
/// # Safety
///
/// `key` readable over `key_len` bytes; `out` writable for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_aead_key_new(
    algorithm: c_int,
    key: *const u8,
    key_len: usize,
    out: *mut *mut OtlsAeadKey,
) -> c_int {
    ffi::call(|| {
        let alg = aead_algorithm(algorithm)?;
        // SAFETY: `key` readable over `key_len` bytes (contract).
        let k = unsafe { ffi::bytes(key, key_len, "key") }?;
        // SAFETY: `out` writable for one pointer (contract).
        unsafe {
            out_handle(out, || {
                Ok(OtlsAeadKey {
                    inner: AeadKey::new(alg, k)?,
                })
            })
        }
    })
}

/// Frees `key` (wiped); nothing if NULL.
///
/// # Safety
///
/// `key` NULL or an AEAD key of this library, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_aead_key_free(key: *mut OtlsAeadKey) {
    ffi::guard((), || {
        // SAFETY: NULL or a live handle given up by the caller (contract).
        unsafe { ffi::free(key) }
    });
}

/// Item array checked and copied: `count` items at `items`.
///
/// # Safety
///
/// `items` readable and writable over `count` items (contract).
unsafe fn read_items(items: *mut OtlsAeadItem, count: usize) -> Result<Vec<OtlsAeadItem>, Failure> {
    if items.is_null() {
        return Err(Failure::null("items"));
    }
    if count > MAX_ITEMS {
        return Err(Failure::too_large("items"));
    }
    if !items.is_aligned() {
        return Err(Failure::invalid("items", "misaligned array"));
    }
    (0..count)
        .map(|i| {
            // SAFETY: (a) non-null and aligned (checked); (b) `i < count`,
            // inside the caller's array (contract); (c) plain read of a
            // `Copy` value, no reference kept.
            Ok(unsafe { items.wrapping_add(i).read() })
        })
        .collect()
}

/// Memory ranges of a batch: written (item array, buffers, tags if
/// `tag_written`) and read (nonces, AAD, tags otherwise). Also checks
/// lengths and NULL pointers.
fn item_ranges(
    items: *mut OtlsAeadItem,
    list: &[OtlsAeadItem],
    tag_written: bool,
) -> Result<(), Failure> {
    let bad = || Failure::invalid("items", "address range overflow");
    let array_len = core::mem::size_of_val(list);
    let mut written = vec![range(items.cast::<u8>(), array_len).ok_or_else(bad)?];
    let mut read = Vec::with_capacity(3 * list.len());
    for it in list {
        if it.key.is_null() {
            return Err(Failure::null("key"));
        }
        if it.nonce.is_null() {
            return Err(Failure::null("nonce"));
        }
        if it.tag.is_null() {
            return Err(Failure::null("tag"));
        }
        if (it.aad.is_null() && it.aad_len > 0) || (it.buf.is_null() && it.len > 0) {
            return Err(Failure::null("buf"));
        }
        if it.aad_len > ffi::MAX_INPUT || it.len > ffi::MAX_INPUT {
            return Err(Failure::too_large("buf"));
        }
        read.push(range(it.nonce, NONCE_LEN).ok_or_else(bad)?);
        read.push(range(it.aad, it.aad_len).ok_or_else(bad)?);
        written.push(range(it.buf, it.len).ok_or_else(bad)?);
        let tag = range(it.tag, TAG_LEN).ok_or_else(bad)?;
        if tag_written {
            written.push(tag);
        } else {
            read.push(tag);
        }
    }
    check_disjoint(written, &read)
}

/// Writes the statuses into the caller's items and returns the call's
/// status (first failure recorded as the last error).
///
/// # Safety
///
/// `items` writable over `results.len()` items, no live reference into it.
unsafe fn finish(items: *mut OtlsAeadItem, results: Vec<Result<(), opentls::Error>>) -> c_int {
    let mut first: Option<Failure> = None;
    for (i, r) in results.into_iter().enumerate() {
        let status = match r {
            Ok(()) => error::OK,
            Err(e) => {
                let f = Failure::from(e);
                let s = f.status();
                first.get_or_insert(f);
                s
            }
        };
        let field = items
            .wrapping_add(i)
            .cast::<u8>()
            .wrapping_add(core::mem::offset_of!(OtlsAeadItem, status))
            .cast::<c_int>();
        // SAFETY: (a) non-null, and aligned: the array is aligned (checked
        // by `read_items`) and `status` is a field of item `i`; (b) `i` <
        // count, inside the array (contract); (c) no reference into the
        // array is alive (the item copies are values), one `c_int` written.
        unsafe { field.write(status) };
    }
    match first {
        None => error::OK,
        Some(f) => error::record(f),
    }
}

/// Seals `count` items (`otls_aead_item`): each `buf` is encrypted in place
/// and its 16-byte tag written to `tag`; each item's `status` is set.
/// Returns `OTLS_OK` if every item was sealed, else the first failed item's
/// status.
///
/// # Safety
///
/// `items` readable and writable over `count` items; in each item, `key` a
/// live AEAD key, `nonce` readable over 12 bytes, `aad` readable over
/// `aad_len` bytes, `buf` writable over `len` bytes, `tag` writable over 16
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_aead_seal_many(items: *mut OtlsAeadItem, count: usize) -> c_int {
    ffi::guard(error::INTERNAL, || {
        error::clear();
        if count == 0 {
            return error::OK;
        }
        // SAFETY: `items` readable over `count` items (contract).
        let list = match unsafe { read_items(items, count) } {
            Ok(l) => l,
            Err(f) => return error::record(f),
        };
        if let Err(f) = item_ranges(items, &list, true) {
            return error::record(f);
        }
        let results = match seal_items(&list) {
            Ok(r) => r,
            Err(f) => return error::record(f),
        };
        // SAFETY: `items` writable (contract); no slice into it exists.
        unsafe { finish(items, results) }
    })
}

/// Builds the requests of checked items and seals them.
fn seal_items(list: &[OtlsAeadItem]) -> Result<Vec<Result<(), opentls::Error>>, Failure> {
    let mut reqs = Vec::with_capacity(list.len());
    let mut tags: Vec<&mut [u8]> = Vec::with_capacity(list.len());
    for it in list {
        // SAFETY: `key` non-null (checked) and live (contract).
        let key = unsafe { ffi::handle(it.key, "key") }?;
        // SAFETY: `nonce` non-null (checked), readable over 12 bytes
        // (contract), disjoint from every written range (checked).
        let nonce = unsafe { ffi::bytes(it.nonce, NONCE_LEN, "nonce") }?;
        let nonce: &[u8; NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| Failure::invalid("nonce", "12 bytes"))?;
        // SAFETY: `aad` readable over `aad_len` bytes (contract), disjoint
        // from every written range (checked).
        let aad = unsafe { ffi::bytes(it.aad, it.aad_len, "aad") }?;
        // SAFETY: `buf` writable over `len` bytes (contract), disjoint from
        // every other range of the call (checked).
        let buf = unsafe { ffi::bytes_mut(it.buf, it.len, "buf") }?;
        // SAFETY: `tag` writable over 16 bytes (contract), disjoint from
        // every other range of the call (checked).
        let tag = unsafe { ffi::bytes_mut(it.tag, TAG_LEN, "tag") }?;
        tags.push(tag);
        reqs.push(SealRequest {
            key: &key.inner,
            nonce,
            aad,
            buf,
        });
    }
    let res = opentls::batch::seal_many(&mut reqs);
    Ok(res
        .into_iter()
        .zip(tags)
        .map(|(r, t)| {
            r.map(|tag| {
                t.copy_from_slice(&tag);
            })
        })
        .collect())
}

/// Opens `count` items (`otls_aead_item`): each tag is verified in constant
/// time, then the `buf` of a valid item is decrypted in place; an item
/// whose tag is wrong keeps its ciphertext and gets `OTLS_ERR_DECRYPTION`.
/// Each item's `status` is set. Returns `OTLS_OK` if every item was opened,
/// else the first failed item's status.
///
/// # Safety
///
/// As [`otls_aead_seal_many`], with `tag` readable over 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_aead_open_many(items: *mut OtlsAeadItem, count: usize) -> c_int {
    ffi::guard(error::INTERNAL, || {
        error::clear();
        if count == 0 {
            return error::OK;
        }
        // SAFETY: `items` readable over `count` items (contract).
        let list = match unsafe { read_items(items, count) } {
            Ok(l) => l,
            Err(f) => return error::record(f),
        };
        if let Err(f) = item_ranges(items, &list, false) {
            return error::record(f);
        }
        let results = match open_items(&list) {
            Ok(r) => r,
            Err(f) => return error::record(f),
        };
        // SAFETY: `items` writable (contract); no slice into it exists.
        unsafe { finish(items, results) }
    })
}

/// Builds the requests of checked items and opens them.
fn open_items(list: &[OtlsAeadItem]) -> Result<Vec<Result<(), opentls::Error>>, Failure> {
    let mut reqs = Vec::with_capacity(list.len());
    for it in list {
        // SAFETY: `key` non-null (checked) and live (contract).
        let key = unsafe { ffi::handle(it.key, "key") }?;
        // SAFETY: `nonce` readable over 12 bytes (contract), disjoint from
        // every written range (checked).
        let nonce = unsafe { ffi::bytes(it.nonce, NONCE_LEN, "nonce") }?;
        let nonce: &[u8; NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| Failure::invalid("nonce", "12 bytes"))?;
        // SAFETY: `aad` readable over `aad_len` bytes (contract), disjoint
        // from every written range (checked).
        let aad = unsafe { ffi::bytes(it.aad, it.aad_len, "aad") }?;
        // SAFETY: `tag` readable over 16 bytes (contract), disjoint from
        // every written range (checked).
        let tag = unsafe { ffi::bytes(it.tag.cast_const(), TAG_LEN, "tag") }?;
        let tag: &[u8; TAG_LEN] = tag
            .try_into()
            .map_err(|_| Failure::invalid("tag", "16 bytes"))?;
        // SAFETY: `buf` writable over `len` bytes (contract), disjoint from
        // every other range of the call (checked).
        let buf = unsafe { ffi::bytes_mut(it.buf, it.len, "buf") }?;
        reqs.push(OpenRequest {
            key: &key.inner,
            nonce,
            aad,
            buf,
            tag,
        });
    }
    Ok(opentls::batch::open_many(&mut reqs))
}

/// Hashes `count` messages with `algorithm` (`OTLS_HASH_*`); digest `i` is
/// written to `out + i·output_len`. `output_len` must be the digest size
/// of a fixed-length hash (32, 48 or 64), any length for SHAKE;
/// `out_len` must be exactly `count · output_len`. `out` must not overlap
/// the messages nor the `messages` array.
///
/// # Safety
///
/// `messages` readable over `count` inputs, each `data` readable over its
/// `len`; `out` writable over `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_hash_many(
    algorithm: c_int,
    messages: *const OtlsHashInput,
    count: usize,
    output_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    ffi::call(|| {
        let alg = hash_algorithm(algorithm)?;
        if count > MAX_ITEMS {
            return Err(Failure::too_large("messages"));
        }
        if count.checked_mul(output_len) != Some(out_len) {
            return Err(Failure::invalid("out_len", "must be count * output_len"));
        }
        if count > 0 && (messages.is_null() || !messages.is_aligned()) {
            return Err(Failure::null("messages"));
        }
        let inputs: Vec<OtlsHashInput> = (0..count)
            .map(|i| {
                // SAFETY: (a) non-null and aligned (checked); (b) `i <
                // count`, inside the caller's array (contract); (c) plain
                // read of a `Copy` value.
                unsafe { messages.wrapping_add(i).read() }
            })
            .collect();
        let bad = || Failure::invalid("messages", "address range overflow");
        let mut read = vec![
            range(
                messages.cast::<u8>(),
                core::mem::size_of_val(inputs.as_slice()),
            )
            .ok_or_else(bad)?,
        ];
        let mut msgs: Vec<&[u8]> = Vec::with_capacity(count);
        for m in &inputs {
            read.push(range(m.data, m.len).ok_or_else(bad)?);
            // SAFETY: `data` readable over `len` bytes (contract); NULL
            // with a non-zero length and oversize lengths are refused.
            msgs.push(unsafe { ffi::bytes(m.data, m.len, "data") }?);
        }
        check_disjoint(vec![range(out, out_len).ok_or_else(bad)?], &read)?;
        let digests = opentls::batch::hash_many(alg, &msgs, output_len)?;
        // SAFETY: `out` writable over `out_len` bytes (contract), disjoint
        // from every input (checked).
        let dst = unsafe { ffi::bytes_mut(out, out_len, "out") }?;
        dst.copy_from_slice(digests.get(..out_len).unwrap_or(&[]));
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::check_disjoint;

    #[test]
    fn disjoint_ranges() {
        assert!(check_disjoint(vec![(0, 10), (10, 20)], &[(20, 30)]).is_ok());
        assert!(check_disjoint(vec![(0, 10), (9, 20)], &[]).is_err());
        assert!(check_disjoint(vec![(0, 10), (20, 30)], &[(15, 21)]).is_err());
        assert!(check_disjoint(vec![(0, 10), (20, 30)], &[(10, 20)]).is_ok());
        assert!(check_disjoint(vec![(5, 5), (0, 10)], &[(3, 3)]).is_ok());
    }
}
