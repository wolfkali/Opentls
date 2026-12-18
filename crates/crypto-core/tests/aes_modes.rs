//! AES (FIPS 197), PBES2 AES-CBC exception (`docs/specs/decisions.md`
//! §1.12) and inverse key wrappers, against OpenSSL. The other
//! unauthenticated modes are retired and refused by name (`policy`).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::type_complexity,
    missing_docs
)]

mod common;

use common::{hex, openssl, openssl_available, test_bytes};
use crypto_core::cipher::Aes;
use crypto_core::cipher::pbes2_cbc;

fn blocks(v: &mut [u8]) -> &mut [[u8; 16]] {
    v.as_chunks_mut::<16>().0
}

/// FIPS 197, appendix C (key 00..1f, plaintext 00112233…ff).
#[test]
fn fips197_appendix_c() {
    let pt: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
    for (klen, expected) in [
        (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (32, "8ea2b7ca516745bfeafc49904b496089"),
    ] {
        let key: Vec<u8> = (0..klen as u8).collect();
        let aes = Aes::new(&key).unwrap();
        // A CBC block with a zero IV is the raw block encryption (the raw
        // primitive, i.e. ECB, is not exposed: decisions.md §1.9).
        let mut b = [pt];
        pbes2_cbc::encrypt(&aes, &mut [0u8; 16], &mut b);
        assert_eq!(hex(&b[0]), expected, "AES-{}", klen * 8);
        pbes2_cbc::decrypt(&aes, &mut [0u8; 16], &mut b);
        assert_eq!(b[0], pt);
    }
    assert!(Aes::new(&[0; 17]).is_err());
}

fn enc(cipher: &str, key: &[u8], iv: Option<&[u8]>, data: &[u8]) -> Vec<u8> {
    let mut args = vec![
        "enc".to_owned(),
        format!("-{cipher}"),
        "-nopad".to_owned(),
        "-K".to_owned(),
        hex(key),
    ];
    if let Some(iv) = iv {
        args.extend(["-iv".to_owned(), hex(iv)]);
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    openssl(&args, data)
}

#[test]
fn pbes2_cbc_matches_openssl_enc() {
    if !openssl_available() {
        return;
    }
    for klen in [16usize, 24, 32] {
        let bits = klen * 8;
        let key = test_bytes(klen, klen as u64);
        let iv: [u8; 16] = test_bytes(16, 99).try_into().unwrap();
        let aes = Aes::new(&key).unwrap();
        for nblocks in [1usize, 3, 4, 5, 17] {
            let data = test_bytes(16 * nblocks, (klen * 100 + nblocks) as u64);

            let mut cbc = data.clone();
            let mut chain = iv;
            pbes2_cbc::encrypt(&aes, &mut chain, blocks(&mut cbc));
            assert_eq!(
                hex(&cbc),
                hex(&enc(&format!("aes-{bits}-cbc"), &key, Some(&iv), &data)),
                "CBC"
            );
            let mut chain = iv;
            pbes2_cbc::decrypt(&aes, &mut chain, blocks(&mut cbc));
            assert_eq!(cbc, data, "CBC decryption");
        }
    }
}

#[test]
fn pkcs7_padding() {
    for len in 0..40 {
        let mut v = test_bytes(len, 1);
        let n = pbes2_cbc::pkcs7_pad(&mut v);
        assert!((1..=16).contains(&n) && v.len().is_multiple_of(16));
        assert_eq!(pbes2_cbc::pkcs7_unpad_len(&v).unwrap(), len);
    }
    for bad in [
        vec![0u8; 16],
        {
            let mut v = vec![3u8; 16];
            v[14] = 2;
            v
        },
        {
            let mut v = vec![0u8; 16];
            v[15] = 17;
            v
        },
        vec![1u8; 15],
    ] {
        assert!(pbes2_cbc::pkcs7_unpad_len(&bad).is_err());
    }
}

/// OpenSSL EVP oracle (Python `ctypes`): `*-WRAP-INV` wrappings,
/// not reachable through `openssl enc`.
const EVP_ORACLE: &str = r#"
import ctypes, ctypes.util, sys
lc = ctypes.CDLL(ctypes.util.find_library("crypto"))
V = ctypes.c_void_p; S = ctypes.c_size_t; B = ctypes.c_char_p; I = ctypes.c_int
class P(ctypes.Structure):
    _fields_ = [("key", B), ("data_type", ctypes.c_uint), ("data", V), ("data_size", S), ("return_size", S)]
def sig(n, r, a):
    f = getattr(lc, n); f.restype = r; f.argtypes = a
sig("OSSL_PARAM_construct_utf8_string", P, [B, B, S]); sig("OSSL_PARAM_construct_end", P, [])
sig("EVP_CIPHER_fetch", V, [V, B, B]); sig("EVP_CIPHER_CTX_new", V, [])
sig("EVP_CipherInit_ex2", I, [V, V, B, B, I, ctypes.POINTER(P)])
sig("EVP_CipherUpdate", I, [V, B, ctypes.POINTER(I), B, I]); sig("EVP_CipherFinal_ex", I, [V, B, ctypes.POINTER(I)])
sig("EVP_CIPHER_CTX_set_padding", I, [V, I]); sig("EVP_CIPHER_CTX_free", None, [V])
sig("EVP_CIPHER_CTX_ctrl", I, [V, I, I, V])
for line in sys.stdin:
    a = line.split()
    op, name, key, iv, data = a[0], a[1].encode(), bytes.fromhex(a[2]), (None if a[3] == "-" else bytes.fromhex(a[3])), bytes.fromhex(a[4]) if a[4] != "-" else b""
    c = lc.EVP_CIPHER_fetch(None, name, None); ctx = lc.EVP_CIPHER_CTX_new()
    ok = lc.EVP_CipherInit_ex2(ctx, c, key, iv, 1 if op == "enc" else 0, None) == 1
    lc.EVP_CIPHER_CTX_set_padding(ctx, 0)
    out = ctypes.create_string_buffer(len(data) + 64); ol = I(0); fl = I(0)
    ok = ok and lc.EVP_CipherUpdate(ctx, out, ctypes.byref(ol), data, len(data)) == 1
    ok = ok and lc.EVP_CipherFinal_ex(ctx, ctypes.cast(ctypes.addressof(out) + ol.value, B), ctypes.byref(fl)) == 1
    print(out.raw[:ol.value + fl.value].hex() if ok else "ERR")
    lc.EVP_CIPHER_CTX_free(ctx)
"#;

#[test]
fn inverse_wrap_matches_openssl_evp() {
    use crypto_core::cipher::keywrap::{
        aes_key_unwrap_inv, aes_key_unwrap_pad_inv, aes_key_wrap_inv, aes_key_wrap_pad_inv,
    };
    if !common::python_available() {
        return;
    }
    let mut input = String::new();
    let mut ours = Vec::new();
    let key = test_bytes(16, 99);
    let aes = Aes::new(&key).unwrap();
    for len in [16usize, 24, 40] {
        let k = test_bytes(len, 5);
        let mut w = vec![0u8; len + 8];
        aes_key_wrap_inv(&aes, &k, &mut w).unwrap();
        let mut back = vec![0u8; len];
        assert_eq!(aes_key_unwrap_inv(&aes, &w, &mut back).unwrap(), len);
        assert_eq!(back, k);
        input += &format!("enc AES-128-WRAP-INV {} - {}\n", hex(&key), hex(&k));
        ours.push(hex(&w));
    }
    for len in [1usize, 5, 8, 9, 20] {
        let k = test_bytes(len, 6);
        let mut w = vec![0u8; len.div_ceil(8) * 8 + 8];
        let n = aes_key_wrap_pad_inv(&aes, &k, &mut w).unwrap();
        let mut back = vec![0u8; n];
        let m = aes_key_unwrap_pad_inv(&aes, &w[..n], &mut back).unwrap();
        assert_eq!(&back[..m], &k[..]);
        input += &format!("enc AES-128-WRAP-PAD-INV {} - {}\n", hex(&key), hex(&k));
        ours.push(hex(&w[..n]));
    }
    assert_eq!(common::python_batch(EVP_ORACLE, &input), ours);
}
