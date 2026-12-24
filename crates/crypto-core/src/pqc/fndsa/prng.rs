//! Sampler PRNG (`rng.c` of the reference): ChaCha20 core seeded from
//! SHAKE256, eight blocks per refill with the AVX2 word interleaving that
//! the reference fixes for reproducible test vectors.

use crate::digest::XofReader;
use crate::sys::zeroize;

/// Output buffer size: eight 64-byte ChaCha20 blocks.
const BUF_LEN: usize = 512;

/// ChaCha20 constants ("expand 32-byte k").
const CW: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// PRNG state (secret: it drives the Gaussian sampler).
pub(super) struct Prng {
    /// Output buffer.
    buf: [u8; BUF_LEN],
    /// Read position in `buf`.
    ptr: usize,
    /// Key and IV words (12 × 32 bits, little-endian interpretation).
    st: [u32; 12],
    /// Block counter (XORed into the last two IV words).
    cc: u64,
}

impl Prng {
    /// Seeds from 56 bytes of the SHAKE256 output (`prng_init`).
    pub(super) fn new(src: &mut XofReader<136>) -> Self {
        let mut tmp = [0u8; 56];
        src.read(&mut tmp);
        let mut st = [0u32; 12];
        let (words, _) = tmp.as_chunks::<4>();
        for (s, w) in st.iter_mut().zip(words) {
            *s = u32::from_le_bytes(*w);
        }
        let tl = words.get(12).map_or(0, |w| u32::from_le_bytes(*w));
        let th = words.get(13).map_or(0, |w| u32::from_le_bytes(*w));
        zeroize(&mut tmp);
        let mut p = Self {
            buf: [0; BUF_LEN],
            ptr: 0,
            st,
            cc: u64::from(tl) | (u64::from(th) << 32),
        };
        p.refill();
        p
    }

    /// Eight ChaCha20 blocks into `buf` (`prng_refill`).
    fn refill(&mut self) {
        let mut cc = self.cc;
        for u in 0..8usize {
            let mut state = [0u32; 16];
            let mut init = [0u32; 16];
            for (d, s) in init.iter_mut().zip(CW.iter().chain(self.st.iter())) {
                *d = *s;
            }
            if let Some(x) = init.get_mut(14) {
                *x ^= cc as u32;
            }
            if let Some(x) = init.get_mut(15) {
                *x ^= (cc >> 32) as u32;
            }
            state.copy_from_slice(&init);
            for _ in 0..10 {
                qround(&mut state, 0, 4, 8, 12);
                qround(&mut state, 1, 5, 9, 13);
                qround(&mut state, 2, 6, 10, 14);
                qround(&mut state, 3, 7, 11, 15);
                qround(&mut state, 0, 5, 10, 15);
                qround(&mut state, 1, 6, 11, 12);
                qround(&mut state, 2, 7, 8, 13);
                qround(&mut state, 3, 4, 9, 14);
            }
            for (s, i) in state.iter_mut().zip(init.iter()) {
                *s = s.wrapping_add(*i);
            }
            cc = cc.wrapping_add(1);
            for (v, w) in state.iter().enumerate() {
                let off = (u << 2) + (v << 5);
                if let Some(d) = self.buf.get_mut(off..off + 4) {
                    d.copy_from_slice(&w.to_le_bytes());
                }
            }
            zeroize(&mut state);
            zeroize(&mut init);
        }
        self.cc = cc;
        self.ptr = 0;
    }

    /// Next 64-bit little-endian word (`prng_get_u64`): refills when fewer
    /// than 9 bytes remain (the reference's convention, needed for
    /// identical outputs).
    pub(super) fn get_u64(&mut self) -> u64 {
        let mut u = self.ptr;
        if u >= BUF_LEN - 9 {
            self.refill();
            u = 0;
        }
        self.ptr = u + 8;
        let mut b = [0u8; 8];
        if let Some(s) = self.buf.get(u..u + 8) {
            b.copy_from_slice(s);
        }
        u64::from_le_bytes(b)
    }

    /// Next byte (`prng_get_u8`).
    pub(super) fn get_u8(&mut self) -> u32 {
        let v = self.buf.get(self.ptr).copied().unwrap_or(0);
        self.ptr += 1;
        if self.ptr == BUF_LEN {
            self.refill();
        }
        u32::from(v)
    }
}

impl Drop for Prng {
    fn drop(&mut self) {
        zeroize(&mut self.buf);
        zeroize(&mut self.st);
        zeroize(core::slice::from_mut(&mut self.cc));
    }
}

/// ChaCha20 quarter round on state words `a, b, c, d`.
#[inline]
fn qround(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    let g = |s: &[u32; 16], i: usize| s.get(i).copied().unwrap_or(0);
    let (mut va, mut vb, mut vc, mut vd) = (g(s, a), g(s, b), g(s, c), g(s, d));
    va = va.wrapping_add(vb);
    vd = (vd ^ va).rotate_left(16);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_left(12);
    va = va.wrapping_add(vb);
    vd = (vd ^ va).rotate_left(8);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_left(7);
    for (i, v) in [(a, va), (b, vb), (c, vc), (d, vd)] {
        if let Some(x) = s.get_mut(i) {
            *x = v;
        }
    }
}
