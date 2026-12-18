//! crypto-core AEADs (AES-GCM, ChaCha20-Poly1305, AES-GCM-SIV, AES-SIV):
//! the input chooses the algorithm, key, nonce, AAD and message.
//! Properties: sealing then opening returns the plaintext; opening an
//! arbitrary ciphertext does not panic and, if it succeeds (forgery),
//! resealing the resulting plaintext gives exactly that ciphertext and tag;
//! any one-byte tampering with an authentic ciphertext is refused.
#![no_main]

use crypto_core::aead::{AesGcm, AesGcmSiv, AesSiv, ChaCha20Poly1305};
use crypto_core::cipher::Aes;
use libfuzzer_sys::fuzz_target;

/// Bounded byte reader (zeros past the end).
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn byte(&mut self) -> u8 {
        self.take(1).first().copied().unwrap_or(0)
    }
    fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        let s = self.take(N);
        a[..s.len()].copy_from_slice(s);
        a
    }
}

trait Aead {
    fn seal(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8]) -> Option<[u8; 16]>;
    fn open(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8], t: &[u8; 16]) -> bool;
}

impl Aead for AesGcm {
    fn seal(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8]) -> Option<[u8; 16]> {
        self.seal_in_place(n, aad, b).ok()
    }
    fn open(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8], t: &[u8; 16]) -> bool {
        self.open_in_place(n, aad, b, t).is_ok()
    }
}
impl Aead for ChaCha20Poly1305 {
    fn seal(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8]) -> Option<[u8; 16]> {
        self.seal_in_place(n, aad, b).ok()
    }
    fn open(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8], t: &[u8; 16]) -> bool {
        self.open_in_place(n, aad, b, t).is_ok()
    }
}
impl Aead for AesGcmSiv {
    fn seal(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8]) -> Option<[u8; 16]> {
        self.seal_in_place(n, aad, b).ok()
    }
    fn open(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8], t: &[u8; 16]) -> bool {
        self.open_in_place(n, aad, b, t).is_ok()
    }
}
/// AES-SIV: the nonce is passed as the second AAD component.
impl Aead for AesSiv {
    fn seal(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8]) -> Option<[u8; 16]> {
        self.seal_in_place(&[aad, n], b).ok()
    }
    fn open(&self, n: &[u8; 12], aad: &[u8], b: &mut [u8], t: &[u8; 16]) -> bool {
        self.open_in_place(&[aad, n], b, t).is_ok()
    }
}

fn check(a: &dyn Aead, r: &mut Rd<'_>) {
    let nonce = r.arr::<12>();
    let aad = r.take(usize::from(r.0.first().copied().unwrap_or(0) % 64)).to_vec();
    let tag = r.arr::<16>();
    let body = r.0.to_vec();
    // Opening an arbitrary input.
    let mut buf = body.clone();
    if a.open(&nonce, &aad, &mut buf, &tag) {
        let mut again = buf.clone();
        let t = a.seal(&nonce, &aad, &mut again).expect("resealing failed");
        assert_eq!((again, t), (body.clone(), tag), "inconsistent open");
    }
    // Round trip of the same content taken as plaintext.
    let mut ct = body.clone();
    let Some(t) = a.seal(&nonce, &aad, &mut ct) else { return };
    let mut pt = ct.clone();
    assert!(a.open(&nonce, &aad, &mut pt, &t), "authentic ciphertext refused");
    assert_eq!(pt, body, "round trip mismatch");
    if !ct.is_empty() {
        let i = usize::from(nonce[0]) % ct.len();
        let mut bad = ct.clone();
        bad[i] ^= 1 << (nonce[1] % 8);
        assert!(!a.open(&nonce, &aad, &mut bad, &t), "tampering accepted");
    }
    let mut bt = t;
    bt[usize::from(nonce[2] % 16)] ^= 1;
    let mut c2 = ct.clone();
    assert!(!a.open(&nonce, &aad, &mut c2, &bt), "tampered tag accepted");
}

fuzz_target!(|data: &[u8]| {
    let mut r = Rd(data);
    match r.byte() % 4 {
        0 => {
            let len = [16, 24, 32][usize::from(r.byte() % 3)];
            if let Ok(aes) = Aes::new(r.take(len)) {
                check(&AesGcm::new(aes), &mut r);
            }
        }
        1 => check(&ChaCha20Poly1305::new(&r.arr::<32>()), &mut r),
        2 => {
            let len = if r.byte() & 1 == 0 { 16 } else { 32 };
            if let Ok(g) = AesGcmSiv::new(r.take(len)) {
                check(&g, &mut r);
            }
        }
        _ => {
            let len = [32, 48, 64][usize::from(r.byte() % 3)];
            if let Ok(s) = AesSiv::new(r.take(len)) {
                check(&s, &mut r);
            }
        }
    }
});
