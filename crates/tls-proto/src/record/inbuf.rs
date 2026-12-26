//! Input buffer of a TLS connection with in-place plaintext.
//!
//! Received records are decrypted in place ([`super::RecordCipher::open`])
//! and the application data they carry **stays where it was decrypted**:
//! the buffer keeps the ranges of plaintext not read yet, which
//! [`InBuffer::read`] copies once into the caller's buffer and
//! [`InBuffer::peek`] / [`InBuffer::consume`] lend without any copy. The
//! transport can write straight into the free space ([`InBuffer::spare`],
//! [`InBuffer::commit`]), so the bytes of a record are copied at most once
//! between the socket and the application.
//!
//! Layout of `buf`: `[dead | retained records | unprocessed | free]`.
//! `proc` starts the unprocessed bytes, `end` ends the received ones; the
//! plaintext ranges lie before `proc`. `buf.len()` is the initialised
//! size (at least `end`): bytes beyond `end` are never interpreted, they
//! only spare a zero fill on each transport read.
//!
//! Bounds: at most [`MAX_UNPROCESSED`] unprocessed bytes; processing pauses
//! ([`InBuffer::backpressure`]) while the retained span (first unread
//! plaintext byte to `proc`) reaches [`MAX_RETAINED`] or
//! [`MAX_RANGES`] ranges are unread; the dead prefix is reclaimed (one
//! `copy_within`) when nothing is retained or when it is at least half the
//! buffer, so the buffer never exceeds about
//! `2 × (MAX_RETAINED + MAX_UNPROCESSED + one record)` bytes and each
//! byte is moved a bounded number of times (amortised).
//!
//! Validation: tests of this module; `conn` tests (fragmented records,
//! short reads, `close_notify`, `KeyUpdate` between records).

use super::{HEADER_LEN, MAX_CIPHERTEXT_LEN_TLS13, MAX_PLAINTEXT_LEN};
use std::collections::VecDeque;

/// Maximum number of received bytes not processed yet (two protected
/// records).
pub(crate) const MAX_UNPROCESSED: usize = 2 * (HEADER_LEN + MAX_CIPHERTEXT_LEN_TLS13);

/// Span of retained records (first unread plaintext byte to the first
/// unprocessed byte) beyond which processing pauses.
pub(crate) const MAX_RETAINED: usize = 4 * MAX_PLAINTEXT_LEN;

/// Number of unread plaintext ranges beyond which processing pauses (many
/// tiny records left unread).
pub(crate) const MAX_RANGES: usize = 64;

/// Input buffer (see the module documentation).
#[derive(Default)]
pub(crate) struct InBuffer {
    /// Storage; `buf.len() >= end`.
    buf: Vec<u8>,
    /// End of the received bytes.
    end: usize,
    /// Start of the unprocessed bytes.
    proc: usize,
    /// Unread plaintext: `(start, end)` ranges of `buf`, before `proc`, in
    /// order.
    plain: VecDeque<(usize, usize)>,
    /// Total length of the ranges.
    plain_len: usize,
}

impl core::fmt::Debug for InBuffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InBuffer")
            .field("unprocessed", &(self.end - self.proc))
            .field("plaintext", &self.plain_len)
            .finish_non_exhaustive()
    }
}

impl Drop for InBuffer {
    /// Decrypted application data may remain in the buffer: wiped, with the
    /// rest of it (received records), before the memory is freed.
    fn drop(&mut self) {
        crypto_core::ct::wipe(&mut self.buf);
    }
}

impl InBuffer {
    /// Start of the first byte still needed (unread plaintext, otherwise
    /// the unprocessed bytes).
    fn live(&self) -> usize {
        self.plain.front().map_or(self.proc, |r| r.0)
    }

    /// Reclaims the dead prefix when it is cheap or large (see the module
    /// documentation).
    fn compact(&mut self) {
        let live = self.live();
        if live == 0 || (!self.plain.is_empty() && live.saturating_mul(2) < self.end) {
            return;
        }
        if live < self.end {
            self.buf.copy_within(live..self.end, 0);
        }
        self.end -= live;
        self.proc -= live;
        for r in &mut self.plain {
            r.0 -= live;
            r.1 -= live;
        }
    }

    /// Free room for unprocessed bytes.
    fn room(&self) -> usize {
        MAX_UNPROCESSED.saturating_sub(self.end - self.proc)
    }

    /// Copies at most what fits of `data`; returns the number of bytes
    /// taken.
    pub(crate) fn push(&mut self, data: &[u8]) -> usize {
        self.compact();
        let n = data.len().min(self.room());
        let to = self.end + n;
        if self.buf.len() < to {
            self.buf.resize(to, 0);
        }
        if let (Some(dst), Some(src)) = (self.buf.get_mut(self.end..to), data.get(..n)) {
            dst.copy_from_slice(src);
            self.end = to;
            n
        } else {
            0
        }
    }

    /// Free space where the transport can write received bytes directly
    /// (then [`Self::commit`]); empty when the unprocessed bytes fill the
    /// buffer (process them first).
    pub(crate) fn spare(&mut self) -> &mut [u8] {
        self.compact();
        let to = self.end + self.room();
        if self.buf.len() < to {
            self.buf.resize(to, 0);
        }
        self.buf.get_mut(self.end..to).unwrap_or_default()
    }

    /// Records that the first `n` bytes of [`Self::spare`] were written
    /// (bounded by the free room).
    pub(crate) fn commit(&mut self, n: usize) {
        self.end = (self.end + n.min(self.room())).min(self.buf.len());
    }

    /// Unprocessed bytes.
    pub(crate) fn unprocessed(&self) -> &[u8] {
        self.buf.get(self.proc..self.end).unwrap_or_default()
    }

    /// The first `n` unprocessed bytes (a record), mutable for in-place
    /// decryption.
    pub(crate) fn record_mut(&mut self, n: usize) -> Option<&mut [u8]> {
        let to = self.proc.checked_add(n).filter(|&t| t <= self.end)?;
        self.buf.get_mut(self.proc..to)
    }

    /// Keeps `len` bytes of plaintext at offset `at` of the current record
    /// (the first unprocessed bytes) as unread application data.
    pub(crate) fn keep_plaintext(&mut self, at: usize, len: usize) {
        if len == 0 {
            return;
        }
        let start = self.proc + at;
        if start + len <= self.end {
            self.plain.push_back((start, start + len));
            self.plain_len += len;
        }
    }

    /// The current record (first `n` unprocessed bytes) has been handled.
    pub(crate) fn consume_record(&mut self, n: usize) {
        self.proc = (self.proc + n).min(self.end);
    }

    /// Should record processing pause until the application reads?
    pub(crate) fn backpressure(&self) -> bool {
        !self.plain.is_empty()
            && (self.proc - self.live() >= MAX_RETAINED || self.plain.len() >= MAX_RANGES)
    }

    /// Unread plaintext bytes.
    pub(crate) const fn pending(&self) -> usize {
        self.plain_len
    }

    /// Next contiguous unread plaintext (one record's worth at most),
    /// without copy; empty when there is none.
    pub(crate) fn peek(&self) -> &[u8] {
        self.plain
            .front()
            .and_then(|&(s, e)| self.buf.get(s..e))
            .unwrap_or_default()
    }

    /// Marks `n` bytes of plaintext as read (at most what is pending).
    pub(crate) fn consume(&mut self, mut n: usize) {
        while n > 0 {
            let Some(r) = self.plain.front_mut() else {
                break;
            };
            let k = n.min(r.1 - r.0);
            r.0 += k;
            n -= k;
            self.plain_len -= k;
            if r.0 == r.1 {
                self.plain.pop_front();
            }
        }
    }

    /// Copies unread plaintext into `out`; returns how many bytes.
    pub(crate) fn read(&mut self, out: &mut [u8]) -> usize {
        let mut done = 0;
        while done < out.len() {
            let src = self.peek();
            if src.is_empty() {
                break;
            }
            let k = src.len().min(out.len() - done);
            match (out.get_mut(done..done + k), src.get(..k)) {
                (Some(d), Some(s)) => d.copy_from_slice(s),
                _ => break,
            }
            done += k;
            self.consume(k);
        }
        done
    }

    /// Heap capacity held.
    pub(crate) fn capacity(&self) -> usize {
        self.buf.capacity() + self.plain.capacity() * core::mem::size_of::<(usize, usize)>()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// "Record" of `n` bytes whose plaintext is the bytes `at..at + len`.
    fn record(b: &mut InBuffer, data: &[u8], at: usize, len: usize) {
        assert_eq!(b.push(data), data.len());
        b.record_mut(data.len()).unwrap();
        b.keep_plaintext(at, len);
        b.consume_record(data.len());
    }

    #[test]
    fn plaintext_is_read_in_place_across_records() {
        let mut b = InBuffer::default();
        record(&mut b, b"hhhhhABCDEtt", 5, 5);
        record(&mut b, b"hhhhhFGtt", 5, 2);
        assert_eq!(b.pending(), 7);
        assert_eq!(b.peek(), b"ABCDE");
        let mut out = [0u8; 3];
        assert_eq!(b.read(&mut out), 3);
        assert_eq!(&out, b"ABC");
        let mut out = [0u8; 10];
        assert_eq!(b.read(&mut out), 4);
        assert_eq!(&out[..4], b"DEFG");
        assert_eq!(b.pending(), 0);
        assert!(b.peek().is_empty());
    }

    #[test]
    fn partial_records_survive_compaction() {
        let mut b = InBuffer::default();
        record(&mut b, b"hhhhhXYtt", 5, 2);
        // Half a record follows.
        assert_eq!(b.push(b"hhh"), 3);
        let mut out = [0u8; 2];
        assert_eq!(b.read(&mut out), 2);
        // Nothing retained: the next push moves the partial record first.
        assert_eq!(b.push(b"hhZtt"), 5);
        assert_eq!(b.unprocessed(), b"hhhhhZtt");
        assert_eq!(b.proc, 0);
    }

    #[test]
    fn spare_and_commit_bound_the_unprocessed_bytes() {
        let mut b = InBuffer::default();
        assert_eq!(b.spare().len(), MAX_UNPROCESSED);
        b.spare()[..4].copy_from_slice(b"abcd");
        b.commit(4);
        assert_eq!(b.unprocessed(), b"abcd");
        b.commit(usize::MAX);
        assert_eq!(b.unprocessed().len(), MAX_UNPROCESSED);
        assert!(b.spare().is_empty());
        assert_eq!(b.push(b"x"), 0);
    }

    #[test]
    fn many_unread_ranges_pause_processing() {
        let mut b = InBuffer::default();
        for _ in 0..MAX_RANGES {
            assert!(!b.backpressure());
            record(&mut b, b"hhhhhPtt", 5, 1);
        }
        assert!(b.backpressure());
        b.consume(1);
        assert!(!b.backpressure());
    }

    #[test]
    fn retained_span_pauses_processing_and_buffer_stays_bounded() {
        let mut b = InBuffer::default();
        let rec = vec![7u8; MAX_PLAINTEXT_LEN + 22];
        let mut out = vec![0u8; 100];
        // The reader keeps a little data pending: the dead prefix grows,
        // then is reclaimed.
        for _ in 0..200 {
            while !b.backpressure() {
                record(&mut b, &rec, 5, MAX_PLAINTEXT_LEN);
            }
            while b.backpressure() {
                b.consume(MAX_PLAINTEXT_LEN - 1);
                let _ = b.read(&mut out);
            }
            assert!(b.buf.len() <= 2 * (MAX_RETAINED + MAX_UNPROCESSED + rec.len()));
        }
    }
}
