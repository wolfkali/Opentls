//! `BIO_f_base64` filter (`crypto/evp/bio_b64.c`): writing encodes to the
//! next BIO (lines of 64 characters, or none with
//! `BIO_FLAGS_BASE64_NO_NL`; the end is written by `BIO_flush`), reading
//! decodes what the next BIO delivers (whitespace ignored). The Base64
//! conversion is that of `formats-store` (constant time).
//!
//! Deviation: on reading, the input must be well-formed Base64 (groups of
//! four characters, padding only at the end); OpenSSL's line-skipping
//! heuristics (garbage lines before the data) are not reproduced.

use core::ffi::{c_int, c_long, c_void};

use formats_store::base64;

use super::meth::{ctrl_any, read_any, write_any};
use super::{
    Bio, BioMethod, CTRL_EOF, CTRL_FLUSH, CTRL_PENDING, CTRL_RESET, CTRL_WPENDING, FLAGS_RWS,
    FLAGS_SHOULD_RETRY, Io, Kind,
};

/// `BIO_FLAGS_BASE64_NO_NL`.
const FLAGS_NO_NL: c_int = 0x100;
/// `BIO_CTRL_DUP`.
const CTRL_DUP: c_int = 12;
/// Bytes encoded per output line (64 characters).
const LINE: usize = 48;
/// Size of the reads from the next BIO.
const CHUNK: usize = 1024;

/// `BIO_f_base64` method.
pub(super) static BASE64: BioMethod = BioMethod {
    type_: 11 | 0x0200,
    name: c"base64 encoding",
    kind: Kind::Base64,
    cbs: super::meth::Callbacks::new(),
};

/// `BIO_f_base64`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_f_base64() -> *const BioMethod {
    crate::ffi::guard(core::ptr::null(), || &BASE64)
}

/// Filter state (every buffer is wiped: the data is often a key).
#[derive(Default)]
pub(super) struct B64 {
    /// Bytes to encode (fewer than [`LINE`]).
    enc_in: Vec<u8>,
    /// Encoded text not yet accepted by the next BIO.
    enc_out: Vec<u8>,
    /// Base64 characters not yet decoded (fewer than four).
    dec_in: Vec<u8>,
    /// Decoded bytes not yet returned.
    dec_out: Vec<u8>,
    /// End of the Base64 data (padding, error or end of the next BIO).
    done: bool,
}

impl B64 {
    /// Wipes every buffer.
    pub(super) fn wipe(&mut self) {
        for v in [
            &mut self.enc_in,
            &mut self.enc_out,
            &mut self.dec_in,
            &mut self.dec_out,
        ] {
            super::wipe(v);
        }
        self.done = false;
    }
}

/// Filter state of `b`.
fn state(b: &mut Bio) -> Option<&mut B64> {
    match &mut b.io {
        Io::B64(s) => Some(s),
        _ => None,
    }
}

/// Encodes `data` and appends it to `out`, with a line feed unless
/// `no_nl`.
fn encode_into(out: &mut Vec<u8>, data: &[u8], no_nl: bool) {
    if data.is_empty() {
        return;
    }
    out.extend_from_slice(base64::encode_to_string(data).as_bytes());
    if !no_nl {
        out.push(b'\n');
    }
}

/// Writes the pending encoded text to `next`: `Ok(())` when everything is
/// written, `Err(retry)` otherwise.
fn drain(b: &mut Bio, next: *mut Bio) -> Result<(), bool> {
    loop {
        let Some(st) = state(b) else {
            return Ok(());
        };
        if st.enc_out.is_empty() {
            return Ok(());
        }
        let pending = core::mem::take(&mut st.enc_out);
        // SAFETY: `next` is the next BIO of the chain, a live object distinct
        // from `b`.
        let (r, n) = unsafe { write_any(next, Some(&pending), pending.len()) };
        let rest = pending
            .get(n.min(pending.len())..)
            .unwrap_or_default()
            .to_vec();
        let mut pending = pending;
        super::wipe(&mut pending);
        if let Some(st) = state(b) {
            st.enc_out = rest;
        }
        if r <= 0 {
            // SAFETY: live next BIO.
            let retry = unsafe { super::BIO_test_flags(next, FLAGS_SHOULD_RETRY) } != 0;
            if retry {
                b.flags |= super::FLAGS_WRITE | FLAGS_SHOULD_RETRY;
            }
            return Err(retry);
        }
    }
}

/// `b64_write`.
pub(super) fn write(b: &mut Bio, src: Option<&[u8]>, inl: c_int) -> c_int {
    let next = b.next;
    if next.is_null() {
        return 0;
    }
    b.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
    let no_nl = b.flags & FLAGS_NO_NL != 0;
    let Some(src) = src.filter(|_| inl > 0) else {
        return 0;
    };
    let Some(st) = state(b) else {
        return 0;
    };
    st.enc_in.extend_from_slice(src);
    while st.enc_in.len() >= LINE {
        let rest = st.enc_in.split_off(LINE);
        let line = core::mem::replace(&mut st.enc_in, rest);
        encode_into(&mut st.enc_out, &line, no_nl);
        let mut line = line;
        super::wipe(&mut line);
    }
    match drain(b, next) {
        Err(false) => -1,
        Ok(()) | Err(true) => inl,
    }
}

/// `b64_read`.
///
/// # Safety
///
/// `out`: null or writable over `outl` bytes.
pub(super) unsafe fn read(b: &mut Bio, out: *mut u8, outl: c_int) -> c_int {
    let next = b.next;
    if next.is_null() || out.is_null() || outl <= 0 {
        return 0;
    }
    b.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
    let want = usize::try_from(outl).unwrap_or(0);
    loop {
        let Some(st) = state(b) else {
            return 0;
        };
        if !st.dec_out.is_empty() {
            let n = want.min(st.dec_out.len());
            // SAFETY: `out` writable over `outl ≥ n` bytes (contract).
            unsafe { crate::ffi::write(out, st.dec_out.get(..n).unwrap_or_default()) };
            let rest = st.dec_out.split_off(n);
            super::wipe(&mut st.dec_out);
            st.dec_out = rest;
            return c_int::try_from(n).unwrap_or(c_int::MAX);
        }
        if st.done {
            return 0;
        }
        let mut buf = [0u8; CHUNK];
        // SAFETY: `next` is a live BIO distinct from `b`; `buf` writable.
        let (r, n) = unsafe { read_any(next, buf.as_mut_ptr(), buf.len()) };
        if r <= 0 {
            // SAFETY: live next BIO.
            if unsafe { super::BIO_test_flags(next, FLAGS_SHOULD_RETRY) } != 0 {
                b.flags |= super::FLAGS_READ | FLAGS_SHOULD_RETRY;
                return -1;
            }
            let Some(st) = state(b) else {
                return 0;
            };
            st.done = true;
            return if st.dec_in.is_empty() { 0 } else { -1 };
        }
        let ok = state(b).is_some_and(|st| feed(st, buf.get(..n).unwrap_or_default()));
        buf.fill(0);
        if !ok {
            if let Some(st) = state(b) {
                st.done = true;
            }
            return -1;
        }
    }
}

/// Decodes the complete groups of `input`; `false` on invalid Base64.
fn feed(st: &mut B64, input: &[u8]) -> bool {
    for &c in input {
        if st.done {
            break;
        }
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        st.dec_in.push(c);
        if st.dec_in.len() == 4 {
            let Ok(d) = base64::decode_secret(&st.dec_in) else {
                return false;
            };
            st.dec_out.extend_from_slice(d.expose_secret());
            if st.dec_in.contains(&b'=') {
                st.done = true;
            }
            super::wipe(&mut st.dec_in);
        }
    }
    true
}

/// `b64_ctrl`.
pub(super) fn ctrl(b: &mut Bio, cmd: c_int, num: c_long, ptr: *mut c_void) -> c_long {
    let next = b.next;
    if next.is_null() {
        return 0;
    }
    let no_nl = b.flags & FLAGS_NO_NL != 0;
    // SAFETY: `next` is a live BIO distinct from `b`.
    let forward = || unsafe { ctrl_any(next, cmd, num, ptr) };
    let Some(st) = state(b) else {
        return 0;
    };
    let long = |v: usize| c_long::try_from(v).unwrap_or(c_long::MAX);
    match cmd {
        CTRL_RESET => {
            st.wipe();
            forward()
        }
        CTRL_EOF => {
            if !st.dec_out.is_empty() {
                0
            } else if st.done {
                1
            } else {
                forward()
            }
        }
        CTRL_PENDING if !st.dec_out.is_empty() => long(st.dec_out.len()),
        CTRL_WPENDING if !st.enc_out.is_empty() || !st.enc_in.is_empty() => {
            long(st.enc_out.len().max(1))
        }
        CTRL_FLUSH => {
            let rest = core::mem::take(&mut st.enc_in);
            encode_into(&mut st.enc_out, &rest, no_nl);
            let mut rest = rest;
            super::wipe(&mut rest);
            match drain(b, next) {
                Ok(()) => forward(),
                Err(_) => 0,
            }
        }
        CTRL_DUP => 1,
        _ => forward(),
    }
}
