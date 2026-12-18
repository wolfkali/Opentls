//! AES-based AEADs against `cryptography` (OpenSSL EVP): GCM, SIV, GCM-SIV,
//! KW, KWP. Public CCM, OCB, CMAC and GMAC are retired
//! (`docs/specs/decisions.md` §1.12).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::type_complexity,
    missing_docs
)]

mod common;

use common::{PY_PRELUDE, cryptography_available, field, hex, python_batch, test_bytes};
use crypto_core::aead::{AesGcm, AesGcmSiv, AesSiv};
use crypto_core::cipher::Aes;
use crypto_core::cipher::keywrap::{
    aes_key_unwrap, aes_key_unwrap_pad, aes_key_wrap, aes_key_wrap_pad,
};

/// Python dispatcher: one operation per line.
const DISPATCH: &str = r#"
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV, AESGCMSIV
from cryptography.hazmat.primitives import keywrap
for line in sys.stdin:
    op, *a = line.split()
    if op == 'gcm':
        k, n, ad, m = map(f, a); print(AESGCM(k).encrypt(n, m, ad).hex())
    elif op == 'siv':
        k, m, ads = a
        lst = [] if ads == '-' else [f(x) for x in ads.split(',')]
        print(AESSIV(f(k)).encrypt(f(m), lst).hex())
    elif op == 'gcmsiv':
        k, n, ad, m = map(f, a); print(AESGCMSIV(k).encrypt(n, m, ad).hex())
    elif op == 'kw':
        k, m = map(f, a); print(keywrap.aes_key_wrap(k, m).hex())
    elif op == 'kwp':
        k, m = map(f, a); print(keywrap.aes_key_wrap_with_padding(k, m).hex())
"#;

struct Batch {
    input: String,
    checks: Vec<Box<dyn Fn(&str)>>,
}

impl Batch {
    fn new() -> Self {
        Self {
            input: String::new(),
            checks: Vec::new(),
        }
    }
    fn add(&mut self, line: String, check: impl Fn(&str) + 'static) {
        self.input += &line;
        self.input.push('\n');
        self.checks.push(Box::new(check));
    }
    fn run(self) {
        let out = python_batch(&format!("{PY_PRELUDE}{DISPATCH}"), &self.input);
        assert_eq!(out.len(), self.checks.len());
        for (check, line) in self.checks.iter().zip(&out) {
            check(line);
        }
    }
}

const KEYS: [usize; 3] = [16, 24, 32];

#[test]
fn aead_modes_match_cryptography() {
    if !cryptography_available() {
        return;
    }
    let mut b = Batch::new();
    for (i, klen) in KEYS.into_iter().cycle().take(30).enumerate() {
        let s = i as u64 * 10;
        let key = test_bytes(klen, s);
        let aad = test_bytes((i * 11) % 50, s + 1);
        let msg = test_bytes((i * 29) % 300, s + 2);

        // GCM: 12-byte nonces and unusual lengths (GHASH path).
        let nonce = test_bytes([12, 8, 16, 60, 13][i % 5], s + 3);
        let (k, n, a, m) = (key.clone(), nonce.clone(), aad.clone(), msg.clone());
        b.add(
            format!(
                "gcm {} {} {} {}",
                field(&key),
                field(&nonce),
                field(&aad),
                field(&msg)
            ),
            move |exp| {
                let gcm = AesGcm::new(Aes::new(&k).unwrap());
                let mut buf = m.clone();
                let tag = gcm.seal_in_place(&n, &a, &mut buf).unwrap();
                assert_eq!(format!("{}{}", hex(&buf), hex(&tag)), exp, "GCM");
                let mut bad = tag;
                bad[3] ^= 0x40;
                assert!(gcm.open_in_place(&n, &a, &mut buf, &bad).is_err());
                gcm.open_in_place(&n, &a, &mut buf, &tag[..12]).unwrap();
                assert_eq!(buf, m);
            },
        );

        // GCM-SIV (16-, 24- or 32-byte keys; 24 as OpenSSL's AES-192-GCM-SIV).
        {
            let nonce12 = test_bytes(12, s + 6);
            let (k, n, a, m) = (key.clone(), nonce12.clone(), aad.clone(), msg.clone());
            b.add(
                format!(
                    "gcmsiv {} {} {} {}",
                    field(&key),
                    field(&nonce12),
                    field(&aad),
                    field(&msg)
                ),
                move |exp| {
                    let g = AesGcmSiv::new(&k).unwrap();
                    let n: [u8; 12] = n.clone().try_into().unwrap();
                    let mut buf = m.clone();
                    let tag = g.seal_in_place(&n, &a, &mut buf).unwrap();
                    assert_eq!(format!("{}{}", hex(&buf), hex(&tag)), exp, "GCM-SIV");
                    g.open_in_place(&n, &a, &mut buf, &tag).unwrap();
                    assert_eq!(buf, m);
                },
            );
        }

        // SIV: 0 to 3 AAD components, double key.
        let siv_key = test_bytes(2 * klen, s + 7);
        let ads: Vec<Vec<u8>> = (0..i % 4)
            .map(|j| test_bytes((i + j * 7) % 40, s + 8 + j as u64))
            .collect();
        let ads_field = if ads.is_empty() {
            "-".to_owned()
        } else {
            ads.iter().map(|x| hex(x)).collect::<Vec<_>>().join(",")
        };
        if ads.iter().all(|x| !x.is_empty()) {
            let (k, m) = (siv_key.clone(), msg.clone());
            b.add(
                format!("siv {} {} {}", field(&siv_key), field(&msg), ads_field),
                move |exp| {
                    let siv = AesSiv::new(&k).unwrap();
                    let refs: Vec<&[u8]> = ads.iter().map(Vec::as_slice).collect();
                    let mut buf = m.clone();
                    let v = siv.seal_in_place(&refs, &mut buf).unwrap();
                    assert_eq!(format!("{}{}", hex(&v), hex(&buf)), exp, "SIV");
                    siv.open_in_place(&refs, &mut buf, &v).unwrap();
                    assert_eq!(buf, m);
                },
            );
        }

        // KW / KWP.
        let wrapped_len = 16 + 8 * (i % 4);
        let to_wrap = test_bytes(wrapped_len, s + 20);
        let k = key.clone();
        b.add(
            format!("kw {} {}", field(&key), field(&to_wrap)),
            move |exp| {
                let aes = Aes::new(&k).unwrap();
                let mut out = vec![0u8; to_wrap.len() + 8];
                aes_key_wrap(&aes, &to_wrap, &mut out).unwrap();
                assert_eq!(hex(&out), exp, "KW");
                let mut back = vec![0u8; to_wrap.len()];
                aes_key_unwrap(&aes, &out, &mut back).unwrap();
                assert_eq!(back, to_wrap);
                out[5] ^= 1;
                assert!(aes_key_unwrap(&aes, &out, &mut back).is_err());
            },
        );
        let pad_src = test_bytes(1 + (i * 5) % 40, s + 21);
        let k = key.clone();
        b.add(
            format!("kwp {} {}", field(&key), field(&pad_src)),
            move |exp| {
                let aes = Aes::new(&k).unwrap();
                let mut out = vec![0u8; pad_src.len().div_ceil(8) * 8 + 8];
                let n = aes_key_wrap_pad(&aes, &pad_src, &mut out).unwrap();
                assert_eq!(hex(&out[..n]), exp, "KWP len={}", pad_src.len());
                let mut back = vec![0u8; out.len()];
                let len = aes_key_unwrap_pad(&aes, &out[..n], &mut back).unwrap();
                assert_eq!(&back[..len], pad_src.as_slice());
                let mut bad = out.clone();
                bad[n - 1] ^= 0x80;
                assert!(aes_key_unwrap_pad(&aes, &bad[..n], &mut back).is_err());
            },
        );
    }
    b.run();
}

#[test]
fn parameter_validation() {
    let aes = || Aes::new(&[0u8; 16]).unwrap();
    assert!(AesSiv::new(&[0; 16]).is_err());
    assert!(AesGcmSiv::new(&[0; 24]).is_ok());
    assert!(AesGcmSiv::new(&[0; 20]).is_err());
    let gcm = AesGcm::new(aes());
    assert!(gcm.seal_in_place(&[], b"", &mut []).is_err());
}
