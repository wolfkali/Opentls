//! Base64 (RFC 4648 §4, standard alphabet) **in constant time**.
//!
//! ## Why constant time
//!
//! A private-key PEM is Base64: a decoder with a table indexed by the
//! character leaks information about the key through the cache
//! (Sieck, "Util::Lookup: Exploiting key decoding in cryptographic
//! libraries", CCS 2021). As in BoringSSL and libsodium, the
//! character ↔ value conversion is done here by **arithmetic comparisons on
//! masks**, with no table and no branch on the value; validity is
//! accumulated and checked only once at the end.
//!
//! What remains observable is public by nature: the position of whitespace
//! (PEM layout) and of the `=` padding (data length).
//!
//! ## Compatibility
//!
//! Like OpenSSL's `EVP_DecodeUpdate`: ASCII whitespace ignored (space, `\t`,
//! `\r`, `\n`), padding mandatory (number of characters a multiple of 4),
//! nothing after the padding. Stricter than OpenSSL on one point: the
//! unused bits of the last group (before `=`) must be zero (RFC 4648
//! §3.5), otherwise one byte string would have several encodings
//! (malleability); every encoder, OpenSSL's included, writes zeros.
//!
//! Validation: module tests (RFC 4648 §10 vectors, exhaustive round trip
//! over lengths, refusals); `examples/formats_ct_audit` (decoding of
//! two classes of contents).

use core::hint::black_box;

use crypto_core::secret::SecretBytes;

use crate::Error;

/// Mask `0xFF` if `lo <= c <= hi`, otherwise `0`, without branching.
#[inline(always)]
fn in_range(c: u8, lo: u8, hi: u8) -> u8 {
    let c = u32::from(c);
    // Bit 31 set if c < lo or c > hi (32-bit subtractions).
    let out = (c.wrapping_sub(u32::from(lo)) | u32::from(hi).wrapping_sub(c)) >> 31;
    // `black_box`: prevents LLVM from turning the mask back into a branch.
    black_box((out as u8 ^ 1).wrapping_neg())
}

/// Mask `0xFF` if `a == b`, otherwise `0`.
#[inline(always)]
fn eq_mask(a: u8, b: u8) -> u8 {
    in_range(a, b, b)
}

/// Value (0..63) of a character and validity mask, without a table.
#[inline(always)]
fn decode_char(c: u8) -> (u8, u8) {
    let upper = in_range(c, b'A', b'Z');
    let lower = in_range(c, b'a', b'z');
    let digit = in_range(c, b'0', b'9');
    let plus = eq_mask(c, b'+');
    let slash = eq_mask(c, b'/');
    let v = (upper & c.wrapping_sub(b'A'))
        | (lower & c.wrapping_sub(b'a' - 26))
        | (digit & c.wrapping_add(52 - b'0'))
        | (plus & 62)
        | (slash & 63);
    (v, upper | lower | digit | plus | slash)
}

/// Character of a value 0..63, without a table.
#[inline(always)]
fn encode_char(v: u8) -> u8 {
    let upper = in_range(v, 0, 25);
    let lower = in_range(v, 26, 51);
    let digit = in_range(v, 52, 61);
    let plus = eq_mask(v, 62);
    let slash = eq_mask(v, 63);
    (upper & v.wrapping_add(b'A'))
        | (lower & v.wrapping_add(b'a' - 26))
        | (digit & v.wrapping_sub(52 - b'0'))
        | (plus & b'+')
        | (slash & b'/')
}

/// Mask `0xFF` for whitespace ignored by the decoder (space, `\t`,
/// `\r`, `\n`), otherwise `0`.
///
/// Computed with masks, like the alphabet characters: written with
/// `matches!` and `==`, LLVM merged this test with the `=` test into a
/// single branch `c > 61`, which separates digits, `+` and `/` from letters
/// (leak measured by `examples/formats_ct_audit`). Only the public result
/// (layout) is then used for branching.
#[inline(always)]
fn space_mask(c: u8) -> u8 {
    eq_mask(c, b' ') | eq_mask(c, b'\t') | eq_mask(c, b'\r') | eq_mask(c, b'\n')
}

/// Size of the encoding (with padding) of `n` bytes.
#[must_use]
pub const fn encoded_len(n: usize) -> Option<usize> {
    n.div_ceil(3).checked_mul(4)
}

/// Encodes `input` into `out`, which must be exactly
/// [`encoded_len`]`(input.len())` bytes (no line breaks).
///
/// # Errors
///
/// [`Error::OutputSize`] if `out` does not have the right size.
pub fn encode(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if encoded_len(input.len()) != Some(out.len()) {
        return Err(Error::OutputSize);
    }
    let (out_chunks, _) = out.as_chunks_mut::<4>();
    for (chunk, o) in input.chunks(3).zip(out_chunks) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        *o = [
            encode_char(b0 >> 2),
            encode_char(((b0 & 3) << 4) | (b1 >> 4)),
            encode_char(((b1 & 0x0F) << 2) | (b2 >> 6)),
            encode_char(b2 & 0x3F),
        ];
        // Padding: depends on the length only.
        if chunk.len() < 3 {
            o[3] = b'=';
        }
        if chunk.len() < 2 {
            o[2] = b'=';
        }
    }
    Ok(())
}

/// Encodes into a `String` (public data).
#[must_use]
pub fn encode_to_string(input: &[u8]) -> String {
    let mut out = vec![0u8; encoded_len(input.len()).unwrap_or(0)];
    // The size is exact by construction.
    let _ = encode(input, &mut out);
    // ASCII alphabet: lossless conversion.
    out.into_iter().map(char::from).collect()
}

/// Exact size of the decoded data, computed from the **structure**
/// only (number of non-whitespace characters and of trailing `=`).
///
/// # Errors
///
/// [`Error::Base64`] if the number of characters is not a multiple of 4 or
/// if the padding exceeds 2.
pub fn decoded_len(input: &[u8]) -> Result<usize, Error> {
    // Counting without branching on the characters.
    let count: usize = input.iter().map(|&c| usize::from(!space_mask(c) & 1)).sum();
    // Trailing `=`: scan back from the end; the branches depend
    // only on public results (whitespace, padding).
    let mut pad = 0usize;
    for &c in input.iter().rev() {
        if space_mask(c) != 0 {
            continue;
        }
        if eq_mask(c, b'=') == 0 {
            break;
        }
        pad += 1;
    }
    if !count.is_multiple_of(4) || pad > 2 {
        return Err(Error::Base64);
    }
    Ok(count / 4 * 3 - pad)
}

/// Decodes `input` into `out`, which must be exactly
/// [`decoded_len`]`(input)` bytes.
///
/// Character conversion is constant time; the error gives
/// no position. On error, `out` is zeroed.
///
/// # Errors
///
/// [`Error::OutputSize`] if `out` does not have the right size;
/// [`Error::Base64`] for a character outside the alphabet, a `=` not at the
/// end, or an invalid length.
pub fn decode(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let n = decoded_len(input)?;
    if n != out.len() {
        return Err(Error::OutputSize);
    }
    let mut valid = 0xFFu8;
    let mut acc: u32 = 0;
    let mut sextets = 0usize;
    let mut pos = 0usize;
    let mut pad = 0usize;
    for &c in input {
        // Whitespace: layout, public.
        if space_mask(c) != 0 {
            continue;
        }
        let (v, ok) = decode_char(c);
        let eq = eq_mask(c, b'=');
        // After a first `=`, only further `=` are allowed. `pad` counts
        // only the padding: public (data length).
        let after_pad = if pad == 0 { 0 } else { 0xFF };
        valid &= (ok | eq) & !(after_pad & !eq);
        pad += usize::from(eq & 1);
        acc = (acc << 6) | u32::from(v & !eq);
        sextets += 1;
        if sextets == 4 {
            // Group of 4 characters → 3 bytes, minus the padding.
            let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
            // Unused bits before the padding (the `=` sextets are zero):
            // must be zero. The mask depends on `pad` only (public).
            let unused_mask: u32 = match pad {
                0 => 0,
                1 => 0xFF,
                _ => 0xFFFF,
            };
            let u = acc & unused_mask;
            valid &= eq_mask((u | (u >> 8)) as u8, 0);
            let take = 3 - pad.min(2);
            for &b in bytes.iter().take(take) {
                if let Some(slot) = out.get_mut(pos) {
                    *slot = b;
                }
                pos += 1;
            }
            acc = 0;
            sextets = 0;
        }
    }
    // Number of characters a multiple of 4: the accumulator was reset to
    // zero after the last group and keeps no bit of the data.
    if black_box(valid) == 0xFF && pos == n {
        Ok(())
    } else {
        wipe_output(out);
        Err(Error::Base64)
    }
}

/// Zeroing of an output buffer after an error (the partial content
/// could reflect the secret). Ordinary writes followed by a
/// `black_box` barrier, sufficient here because the buffer stays alive and
/// belongs to the caller (a `SecretBytes` is in any case wiped with
/// a guarantee on release).
fn wipe_output(out: &mut [u8]) {
    out.fill(0);
    black_box(out);
}

/// Decodes public data into a `Vec` of the exact size.
///
/// # Errors
///
/// As [`decode`].
pub fn decode_to_vec(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut v = vec![0u8; decoded_len(input)?];
    decode(input, &mut v)?;
    Ok(v)
}

/// Table of [`decode_public_to_vec`]: value 0..63, or one of the markers
/// below. Built at compile time; every index is a `u8` value, hence
/// below 256 (and a const out-of-bounds index would not compile).
#[allow(clippy::indexing_slicing)]
const PUBLIC_TABLE: [u8; 256] = {
    let mut t = [T_INVALID; 256];
    let mut i = 0u8;
    while i < 26 {
        t[(b'A' + i) as usize] = i;
        t[(b'a' + i) as usize] = 26 + i;
        i += 1;
    }
    let mut d = 0u8;
    while d < 10 {
        t[(b'0' + d) as usize] = 52 + d;
        d += 1;
    }
    t[b'+' as usize] = 62;
    t[b'/' as usize] = 63;
    t[b'=' as usize] = T_PAD;
    t[b' ' as usize] = T_SPACE;
    t[b'\t' as usize] = T_SPACE;
    t[b'\r' as usize] = T_SPACE;
    t[b'\n' as usize] = T_SPACE;
    t
};
/// Marker: character outside the alphabet.
const T_INVALID: u8 = 0xFF;
/// Marker: ignored whitespace.
const T_SPACE: u8 = 0xFE;
/// Marker: padding `=`.
const T_PAD: u8 = 0xFD;

/// Decodes **public** data (certificates, CRLs, public keys) with a
/// lookup table: same language and errors as [`decode_to_vec`]
/// (whitespace ignored, mandatory padding, nothing after it, zero unused
/// bits), several times faster, but **not constant time**: never for a
/// body that may carry a secret ([`decode_secret`]).
///
/// # Errors
///
/// [`Error::Base64`] as [`decode`].
pub fn decode_public_to_vec(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut sextets = 0usize;
    let mut pad = 0usize;
    for &c in input {
        let v = PUBLIC_TABLE
            .get(usize::from(c))
            .copied()
            .unwrap_or(T_INVALID);
        let v = match v {
            T_SPACE => continue,
            T_INVALID => return Err(Error::Base64),
            T_PAD => {
                pad += 1;
                0
            }
            // Data after a `=`.
            _ if pad > 0 => return Err(Error::Base64),
            _ => v,
        };
        acc = (acc << 6) | u32::from(v);
        sextets += 1;
        if sextets == 4 {
            let (take, unused): (usize, u32) = match pad {
                0 => (3, 0),
                1 => (2, 0xFF),
                2 => (1, 0xFFFF),
                _ => return Err(Error::Base64),
            };
            if acc & unused != 0 {
                return Err(Error::Base64);
            }
            let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
            out.extend_from_slice(bytes.get(..take).unwrap_or(&[]));
            acc = 0;
            sextets = 0;
        }
    }
    if sextets != 0 {
        return Err(Error::Base64);
    }
    Ok(out)
}

/// Decodes directly into a [`SecretBytes`] of the exact size: the
/// decoded bytes never exist outside the protected area.
///
/// # Errors
///
/// As [`decode`].
pub fn decode_secret(input: &[u8]) -> Result<SecretBytes, Error> {
    let mut s = SecretBytes::zeroed(decoded_len(input)?);
    decode(input, s.expose_secret_mut())?;
    Ok(s)
}

// ------------------------------------------------------------- base64url

/// Value (0..63) of a base64url character (RFC 4648 §5: `-` and `_`
/// instead of `+` and `/`) and validity mask, without a table.
#[inline(always)]
fn decode_char_url(c: u8) -> (u8, u8) {
    let upper = in_range(c, b'A', b'Z');
    let lower = in_range(c, b'a', b'z');
    let digit = in_range(c, b'0', b'9');
    let minus = eq_mask(c, b'-');
    let under = eq_mask(c, b'_');
    let v = (upper & c.wrapping_sub(b'A'))
        | (lower & c.wrapping_sub(b'a' - 26))
        | (digit & c.wrapping_add(52 - b'0'))
        | (minus & 62)
        | (under & 63);
    (v, upper | lower | digit | minus | under)
}

/// base64url character of a value 0..63, without a table.
#[inline(always)]
fn encode_char_url(v: u8) -> u8 {
    let c = encode_char(v);
    // `+` → `-`, `/` → `_`, with masks.
    let plus = eq_mask(c, b'+');
    let slash = eq_mask(c, b'/');
    (c & !(plus | slash)) | (plus & b'-') | (slash & b'_')
}

/// Size of the base64url encoding **without padding** of `n` bytes
/// (RFC 7515 §2, JOSE).
#[must_use]
pub const fn url_encoded_len(n: usize) -> usize {
    n / 3 * 4
        + match n % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        }
}

/// Encodes as base64url without padding into `out` (exact
/// [`url_encoded_len`] size), in constant time.
///
/// # Errors
///
/// [`Error::OutputSize`] if `out` does not have the right size.
pub fn url_encode(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if url_encoded_len(input.len()) != out.len() {
        return Err(Error::OutputSize);
    }
    let mut pos = 0usize;
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let chars = [
            encode_char_url(b0 >> 2),
            encode_char_url(((b0 & 3) << 4) | (b1 >> 4)),
            encode_char_url(((b1 & 0x0F) << 2) | (b2 >> 6)),
            encode_char_url(b2 & 0x3F),
        ];
        // Number of characters: depends on the length only.
        for &c in chars.iter().take(chunk.len() + 1) {
            if let Some(slot) = out.get_mut(pos) {
                *slot = c;
            }
            pos += 1;
        }
    }
    Ok(())
}

/// Encodes as base64url without padding (public data).
#[must_use]
pub fn url_encode_to_string(input: &[u8]) -> String {
    let mut out = vec![0u8; url_encoded_len(input.len())];
    // Exact size by construction.
    let _ = url_encode(input, &mut out);
    out.into_iter().map(char::from).collect()
}

/// Decoded size of an unpadded base64url (structure only).
///
/// # Errors
///
/// [`Error::Base64`] for an impossible length (remainder 1 modulo 4).
pub const fn url_decoded_len(input: &[u8]) -> Result<usize, Error> {
    let n = input.len();
    match n % 4 {
        1 => Err(Error::Base64),
        r => Ok(n / 4 * 3 + if r == 0 { 0 } else { r - 1 }),
    }
}

/// Decodes a base64url **without padding or whitespace** (strict JOSE form)
/// into `out` (size [`url_decoded_len`]), in constant time. The unused
/// bits of the last group must be zero (canonical form, no encoding
/// malleability). On error, `out` is zeroed.
///
/// # Errors
///
/// [`Error::OutputSize`]; [`Error::Base64`] (character outside the alphabet,
/// `=`, whitespace, non-zero unused bits, length).
pub fn url_decode(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let n = url_decoded_len(input)?;
    if n != out.len() {
        return Err(Error::OutputSize);
    }
    let mut valid = 0xFFu8;
    let mut pos = 0usize;
    for group in input.chunks(4) {
        let mut acc: u32 = 0;
        for &c in group {
            let (v, ok) = decode_char_url(c);
            valid &= ok;
            acc = (acc << 6) | u32::from(v);
        }
        // Partial group, aligned on 24 bits: 2 characters → 1 byte and 4
        // unused bits (bits 12 to 15), 3 → 2 bytes and 2 unused bits
        // (bits 6 and 7).
        let (bytes, unused_mask): (usize, u32) = match group.len() {
            4 => (3, 0),
            3 => {
                acc <<= 6;
                (2, 0xC0)
            }
            _ => {
                acc <<= 12;
                (1, 0xF000)
            }
        };
        let u = acc & unused_mask;
        let unused = (u | (u >> 8)) as u8;
        valid &= eq_mask(unused, 0);
        let b = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
        for &x in b.iter().take(bytes) {
            if let Some(slot) = out.get_mut(pos) {
                *slot = x;
            }
            pos += 1;
        }
    }
    if black_box(valid) == 0xFF && pos == n {
        Ok(())
    } else {
        wipe_output(out);
        Err(Error::Base64)
    }
}

/// Decodes a public base64url into a `Vec`.
///
/// # Errors
///
/// As [`url_decode`].
pub fn url_decode_to_vec(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut v = vec![0u8; url_decoded_len(input)?];
    url_decode(input, &mut v)?;
    Ok(v)
}

/// Decodes a base64url directly into protected memory.
///
/// # Errors
///
/// As [`url_decode`].
pub fn url_decode_secret(input: &[u8]) -> Result<SecretBytes, Error> {
    let mut s = SecretBytes::zeroed(url_decoded_len(input)?);
    url_decode(input, s.expose_secret_mut())?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// base64url: RFC 4648 §10 vectors without padding, `-_` alphabet,
    /// refusal of non-canonical forms.
    #[test]
    fn base64url() {
        for (plain, enc) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(url_encode_to_string(plain.as_bytes()), enc);
            assert_eq!(url_decode_to_vec(enc.as_bytes()).unwrap(), plain.as_bytes());
        }
        assert_eq!(url_encode_to_string(&[0xFB, 0xFF]), "-_8");
        assert_eq!(url_decode_to_vec(b"-_8").unwrap(), [0xFB, 0xFF]);
        for bad in [
            &b"Zh"[..],
            b"Zm9",
            b"Z",
            b"Zg==",
            b"Zm 9v",
            b"Zm+v",
            b"Zm/v",
        ] {
            assert!(url_decode_to_vec(bad).is_err(), "{bad:?}");
        }
        for n in 0..70usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let e = url_encode_to_string(&data);
            assert_eq!(e.len(), url_encoded_len(n));
            assert_eq!(url_decode_to_vec(e.as_bytes()).unwrap(), data);
        }
    }

    /// RFC 4648 §10 vectors.
    #[test]
    fn rfc4648_vectors() {
        let v = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, enc) in v {
            assert_eq!(encode_to_string(plain.as_bytes()), enc);
            assert_eq!(decode_to_vec(enc.as_bytes()).unwrap(), plain.as_bytes());
            assert!(
                decode_secret(enc.as_bytes())
                    .unwrap()
                    .ct_eq(plain.as_bytes())
            );
        }
    }

    /// The table decoder (public data) accepts exactly the language of the
    /// constant-time decoder, with the same result.
    #[test]
    fn public_decoder_matches_constant_time_decoder() {
        let alphabet = b"AZaz09+/=  \r\n\t-_.QgEw";
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for round in 0..200_000usize {
            let len = round % 13;
            let mut input = Vec::with_capacity(len);
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                input.push(alphabet[(x % alphabet.len() as u64) as usize]);
            }
            assert_eq!(
                decode_public_to_vec(&input).ok(),
                decode_to_vec(&input).ok(),
                "{:?}",
                String::from_utf8_lossy(&input)
            );
        }
        for n in 0..70usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 89 + 7) as u8).collect();
            let e = encode_to_string(&data);
            assert_eq!(decode_public_to_vec(e.as_bytes()).unwrap(), data);
        }
    }

    /// Non-zero unused bits before the padding: refused (malleability).
    #[test]
    fn non_zero_padding_bits_are_refused() {
        // "f" = "Zg==": "Zh==" … "Zv==" differ only in the unused bits.
        for bad in [&b"Zh=="[..], b"Zv==", b"Zm9=", b"Zm8/Zm9vYh=="] {
            assert_eq!(decode_to_vec(bad).err(), Some(Error::Base64), "{bad:?}");
        }
        assert_eq!(decode_to_vec(b"Zg==").unwrap(), b"f");
        assert_eq!(decode_to_vec(b"Zm8=").unwrap(), b"fo");
    }

    /// All 256 byte values and every length up to 70.
    #[test]
    fn round_trip_all_bytes() {
        let all: Vec<u8> = (0..=255u8).collect();
        let enc = encode_to_string(&all);
        assert_eq!(decode_to_vec(enc.as_bytes()).unwrap(), all);
        for n in 0..70 {
            let d = all.get(..n).unwrap();
            let e = encode_to_string(d);
            assert_eq!(decode_to_vec(e.as_bytes()).unwrap(), d, "{n}");
        }
        // The 64 characters of the alphabet, in order.
        let alphabet: String = (0..64u8).map(|v| char::from(encode_char(v))).collect();
        assert_eq!(
            alphabet,
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        );
        for c in 0..=255u8 {
            let (v, ok) = decode_char(c);
            if ok == 0xFF {
                assert_eq!(encode_char(v), c);
            } else {
                assert_eq!(ok, 0);
            }
        }
    }

    /// Whitespace ignored, as in a PEM body.
    #[test]
    fn whitespace_is_ignored() {
        assert_eq!(decode_to_vec(b"Zm9v\r\nYmFy\n").unwrap(), b"foobar");
        assert_eq!(decode_to_vec(b" Zm 9v Yg= =\t").unwrap(), b"foob");
    }

    /// Refusals: alphabet, padding, length.
    #[test]
    fn rejects() {
        for bad in [
            &b"Zm9"[..],
            b"Zm9v-mFy",
            b"Zm9vYmF_",
            b"Z===",
            b"Zg==Zg==",
            b"Zm=v",
            b"=Zm9",
            b"Zm9v\x00mFy",
            b"Zm9v\xC3\xA9mF",
        ] {
            assert_eq!(decode_to_vec(bad), Err(Error::Base64), "{bad:?}");
        }
        let mut out = [0u8; 2];
        assert_eq!(decode(b"Zm9v", &mut out), Err(Error::OutputSize));
        let mut out = [0u8; 3];
        assert_eq!(encode(b"abc", &mut out), Err(Error::OutputSize));
    }
}
