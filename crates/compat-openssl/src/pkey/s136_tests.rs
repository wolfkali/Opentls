//! Tests of the `EVP_PKEY` types added by decisions.md §1.36 through
//! OpenSSL 4.0's generic by-name functions: HQC and Classic McEliece
//! (`EVP_PKEY_encapsulate` / `decapsulate`), FN-DSA and composite ML-DSA
//! (`EVP_DigestSign` / `EVP_DigestVerify`), LMS / HSS, XMSS and XMSS^MT
//! (verification only, `EVP_DigestVerify` with a null digest as OpenSSL's
//! `LMS`). The system OpenSSL 4.0 has none of these types (LMS is disabled
//! at compile time), so there is no differential oracle: the vectors are the
//! official ones of `crypto-core`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks
)]

use super::*;
use crate::digest::{EVP_MD_CTX_free, EVP_MD_CTX_new};
use crate::err::{ERR_clear_error, ERR_get_error};
use crate::params::{OSSL_PARAM_construct_end, OSSL_PARAM_construct_octet_string};
use core::ffi::CStr;
use core::ptr::{null, null_mut};

/// Fresh key of `name` (`EVP_PKEY_CTX_new_from_name` + `EVP_PKEY_generate`).
fn generate(name: &CStr) -> *mut EvpPkey {
    unsafe {
        let ctx = EVP_PKEY_CTX_new_from_name(null_mut(), name.as_ptr(), null());
        assert!(!ctx.is_null(), "{name:?}");
        assert_eq!(EVP_PKEY_keygen_init(ctx), 1);
        let mut k = null_mut();
        assert_eq!(EVP_PKEY_generate(ctx, &raw mut k), 1, "{name:?}");
        EVP_PKEY_CTX_free(ctx);
        k
    }
}

/// Raw key (`EVP_PKEY_get_raw_*_key`).
fn raw(k: *const EvpPkey, private: bool) -> Option<Vec<u8>> {
    unsafe {
        let f = if private {
            EVP_PKEY_get_raw_private_key
        } else {
            EVP_PKEY_get_raw_public_key
        };
        let mut n = 0usize;
        if f(k, null_mut(), &raw mut n) != 1 {
            return None;
        }
        let mut v = vec![0u8; n];
        assert_eq!(f(k, v.as_mut_ptr(), &raw mut n), 1);
        v.truncate(n);
        Some(v)
    }
}

/// Key from raw bytes (`EVP_PKEY_new_raw_*_key_ex`), null if refused.
fn from_raw(name: &CStr, b: &[u8], private: bool) -> *mut EvpPkey {
    unsafe {
        if private {
            EVP_PKEY_new_raw_private_key_ex(null_mut(), name.as_ptr(), null(), b.as_ptr(), b.len())
        } else {
            EVP_PKEY_new_raw_public_key_ex(null_mut(), name.as_ptr(), null(), b.as_ptr(), b.len())
        }
    }
}

/// Encapsulation with `pk`, decapsulation with `sk`: same secret.
fn kem_round_trip(sk: *mut EvpPkey, pk: *mut EvpPkey) {
    unsafe {
        let e = EVP_PKEY_CTX_new_from_pkey(null_mut(), pk, null());
        assert_eq!(EVP_PKEY_encapsulate_init(e, null()), 1);
        let (mut cl, mut sl) = (0usize, 0usize);
        assert_eq!(
            EVP_PKEY_encapsulate(e, null_mut(), &raw mut cl, null_mut(), &raw mut sl),
            1
        );
        assert_eq!(sl, 32);
        let (mut ct, mut ss) = (vec![0u8; cl], vec![0u8; sl]);
        assert_eq!(
            EVP_PKEY_encapsulate(
                e,
                ct.as_mut_ptr(),
                &raw mut cl,
                ss.as_mut_ptr(),
                &raw mut sl
            ),
            1
        );
        EVP_PKEY_CTX_free(e);
        let d = EVP_PKEY_CTX_new_from_pkey(null_mut(), sk, null());
        assert_eq!(EVP_PKEY_decapsulate_init(d, null()), 1);
        let mut out = vec![0u8; 32];
        let mut ol = out.len();
        assert_eq!(
            EVP_PKEY_decapsulate(d, out.as_mut_ptr(), &raw mut ol, ct.as_ptr(), ct.len()),
            1
        );
        assert_eq!(out, ss);
        // Wrong ciphertext length: refused.
        assert_eq!(
            EVP_PKEY_decapsulate(d, out.as_mut_ptr(), &raw mut ol, ct.as_ptr(), ct.len() - 1),
            0
        );
        EVP_PKEY_CTX_free(d);
        // A public-only key cannot decapsulate.
        let d = EVP_PKEY_CTX_new_from_pkey(null_mut(), pk, null());
        assert_eq!(EVP_PKEY_decapsulate_init(d, null()), 1);
        assert_eq!(
            EVP_PKEY_decapsulate(d, out.as_mut_ptr(), &raw mut ol, ct.as_ptr(), ct.len()),
            0
        );
        EVP_PKEY_CTX_free(d);
    }
}

/// `EVP_DigestSign` (null digest) with `ctx_string` as context.
fn sign(k: *mut EvpPkey, msg: &[u8], ctx_string: Option<&[u8]>) -> Option<Vec<u8>> {
    unsafe {
        let m = EVP_MD_CTX_new();
        let mut c = ctx_string.unwrap_or(&[]).to_vec();
        let params = [
            OSSL_PARAM_construct_octet_string(
                c"context-string".as_ptr(),
                c.as_mut_ptr().cast(),
                c.len(),
            ),
            OSSL_PARAM_construct_end(),
        ];
        let p = if ctx_string.is_some() {
            params.as_ptr()
        } else {
            null()
        };
        if EVP_DigestSignInit_ex(m, null_mut(), null(), null_mut(), null(), k, p) != 1 {
            EVP_MD_CTX_free(m);
            return None;
        }
        let mut n = 0usize;
        assert_eq!(
            EVP_DigestSign(m, null_mut(), &raw mut n, msg.as_ptr(), msg.len()),
            1
        );
        let mut s = vec![0u8; n];
        let ok = EVP_DigestSign(m, s.as_mut_ptr(), &raw mut n, msg.as_ptr(), msg.len());
        EVP_MD_CTX_free(m);
        (ok == 1).then(|| {
            s.truncate(n);
            s
        })
    }
}

/// `EVP_DigestVerify` (null digest): 1 valid, 0 invalid, -9 init refused.
fn verify(k: *mut EvpPkey, msg: &[u8], sig: &[u8], ctx_string: Option<&[u8]>) -> c_int {
    unsafe {
        let m = EVP_MD_CTX_new();
        let mut c = ctx_string.unwrap_or(&[]).to_vec();
        let params = [
            OSSL_PARAM_construct_octet_string(
                c"context-string".as_ptr(),
                c.as_mut_ptr().cast(),
                c.len(),
            ),
            OSSL_PARAM_construct_end(),
        ];
        let p = if ctx_string.is_some() {
            params.as_ptr()
        } else {
            null()
        };
        let r = if EVP_DigestVerifyInit_ex(m, null_mut(), null(), null_mut(), null(), k, p) == 1 {
            EVP_DigestVerify(m, sig.as_ptr(), sig.len(), msg.as_ptr(), msg.len())
        } else {
            -9
        };
        EVP_MD_CTX_free(m);
        r
    }
}

/// `EVP_PKEY_get0_type_name`.
fn type_name(k: *const EvpPkey) -> String {
    unsafe { CStr::from_ptr(EVP_PKEY_get0_type_name(k)) }
        .to_string_lossy()
        .into_owned()
}

/// Hash-based vector: name, public key, message, signature.
type HbsVector = (String, Vec<u8>, Vec<u8>, Vec<u8>);

/// `pk` / `msg` / `sig` vectors of `crypto-core/tests/data/hbs/file`.
fn hbs_vectors(file: &str) -> Vec<HbsVector> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crypto-core/tests/data/hbs")
        .join(file);
    let text = std::fs::read_to_string(path).unwrap();
    let unhex = |h: &str| {
        let h: Vec<u8> = h.bytes().filter(u8::is_ascii_hexdigit).collect();
        h.chunks(2)
            .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let mut out: Vec<HbsVector> = Vec::new();
    for line in text.lines() {
        if let Some(n) = line.strip_prefix('[') {
            out.push((n.trim_end_matches(']').to_string(), vec![], vec![], vec![]));
        } else if let Some((k, v)) = line.split_once(" = ") {
            let cur = out.last_mut().unwrap();
            match k {
                "pk" => cur.1 = unhex(v),
                "msg" => cur.2 = unhex(v),
                "sig" => cur.3 = unhex(v),
                _ => {}
            }
        }
    }
    out
}

#[test]
fn names_and_aliases() {
    let cases: &[(&CStr, &str)] = &[
        (c"HQC-1", "HQC-1"),
        (c"hqc128", "HQC-1"),
        (c"HQC-256", "HQC-5"),
        (c"mceliece348864f", "mceliece348864f"),
        (c"Classic-McEliece-6960119", "mceliece6960119"),
        (c"FN-DSA-512", "FN-DSA-512"),
        (c"falcon1024", "FN-DSA-1024"),
        (c"MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P256-SHA512"),
        (c"id-MLDSA44-Ed25519-SHA512", "MLDSA44-Ed25519-SHA512"),
        (c"1.3.6.1.5.5.7.6.37", "MLDSA44-RSA2048-PSS-SHA256"),
        (c"mldsa87_ed448", "MLDSA87-Ed448-SHAKE256"),
        (c"LMS", "LMS"),
        (c"HSS", "LMS"),
        (c"1.2.840.113549.1.9.16.3.17", "LMS"),
        (c"XMSS", "XMSS"),
        (c"XMSSMT", "XMSSMT"),
        (c"XMSS-MT", "XMSSMT"),
    ];
    for (name, canon) in cases {
        let k = Kind::from_name(name.to_str().unwrap());
        assert_eq!(
            k.map(|k| k.name().to_string_lossy().into_owned())
                .as_deref(),
            Some(*canon),
            "{name:?}"
        );
        // Every name opens a context.
        let ctx = unsafe { EVP_PKEY_CTX_new_from_name(null_mut(), name.as_ptr(), null()) };
        assert!(!ctx.is_null(), "{name:?}");
        unsafe { EVP_PKEY_CTX_free(ctx) };
    }
    // Brainpool / P-521 composites stay refused with a policy error.
    ERR_clear_error();
    let ctx = unsafe {
        EVP_PKEY_CTX_new_from_name(null_mut(), c"MLDSA87-ECDSA-P521-SHA512".as_ptr(), null())
    };
    assert!(ctx.is_null());
    assert_ne!(ERR_get_error(), 0);
    ERR_clear_error();
}

#[test]
fn hqc_by_name() {
    for (name, ct) in [(c"HQC-1", 4433usize), (c"HQC-3", 8978), (c"HQC-5", 14421)] {
        let k = generate(name);
        assert_eq!(type_name(k), name.to_str().unwrap());
        assert_eq!(unsafe { EVP_PKEY_get_id(k) }, -1);
        assert_eq!(
            unsafe { EVP_PKEY_get_size(k) },
            c_int::try_from(ct).unwrap()
        );
        let pk_raw = raw(k, false).unwrap();
        let sk_raw = raw(k, true).unwrap();
        let pk = from_raw(name, &pk_raw, false);
        assert!(!pk.is_null());
        kem_round_trip(k, pk);
        // Raw private key import: same public key.
        let sk2 = from_raw(name, &sk_raw, true);
        assert_eq!(raw(sk2, false).unwrap(), pk_raw);
        assert_eq!(unsafe { EVP_PKEY_eq(sk2, k) }, 1);
        // Truncated public key: refused.
        assert!(from_raw(name, &pk_raw[1..], false).is_null());
        ERR_clear_error();
        unsafe {
            EVP_PKEY_free(sk2);
            EVP_PKEY_free(pk);
            EVP_PKEY_free(k);
        }
    }
}

#[test]
fn mceliece_by_name() {
    let name = c"mceliece348864";
    let k = generate(name);
    assert_eq!(unsafe { EVP_PKEY_get_security_bits(k) }, 128);
    let pk_raw = raw(k, false).unwrap();
    assert_eq!(pk_raw.len(), 261_120);
    let pk = from_raw(c"Classic-McEliece-348864", &pk_raw, false);
    assert!(!pk.is_null());
    kem_round_trip(k, pk);
    // A KEM key cannot sign.
    assert!(sign(k, b"m", None).is_none());
    ERR_clear_error();
    unsafe {
        EVP_PKEY_free(pk);
        EVP_PKEY_free(k);
    }
}

#[test]
fn fn_dsa_raw_keys_sign_and_verify() {
    // Official Falcon-512 KAT key (round 3, count 0).
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crypto-core/tests/data/fndsa/falcon512-KAT-subset.rsp");
    let text = std::fs::read_to_string(path).unwrap();
    let block = text.split("count = 0").nth(1).unwrap();
    let field = |f: &str| {
        let line = block
            .lines()
            .find(|l| l.starts_with(&format!("{f} = ")))
            .unwrap();
        let h = &line[f.len() + 3..];
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let (pk_raw, sk_raw) = (field("pk"), field("sk"));
    let sk = from_raw(c"FN-DSA-512", &sk_raw, true);
    assert!(!sk.is_null());
    assert_eq!(raw(sk, false).unwrap(), pk_raw);
    let pk = from_raw(c"Falcon-512", &pk_raw, false);
    assert!(!pk.is_null());
    let sig = sign(sk, b"firmware image", None).unwrap();
    assert!(sig.len() <= 666);
    assert_eq!(verify(pk, b"firmware image", &sig, None), 1);
    assert_eq!(verify(pk, b"firmware imagf", &sig, None), 0);
    // FN-DSA takes no context string.
    assert!(sign(sk, b"m", Some(b"ctx")).is_none());
    ERR_clear_error();
    // Public-only key: no signing.
    assert!(sign(pk, b"m", None).is_none());
    ERR_clear_error();
    // Generation by name.
    let g = generate(c"FN-DSA-1024");
    assert_eq!(unsafe { EVP_PKEY_get_security_bits(g) }, 256);
    let s = sign(g, b"x", None).unwrap();
    assert_eq!(verify(g, b"x", &s, None), 1);
    unsafe {
        EVP_PKEY_free(g);
        EVP_PKEY_free(pk);
        EVP_PKEY_free(sk);
    }
}

#[test]
fn composite_by_name_sign_verify_and_encodings() {
    for name in [
        c"MLDSA44-Ed25519-SHA512",
        c"mldsa65_p256",
        c"MLDSA87-Ed448-SHAKE256",
    ] {
        let k = generate(name);
        let sig = sign(k, b"tbs", None).unwrap();
        assert!(sig.len() <= usize::try_from(unsafe { EVP_PKEY_get_size(k) }).unwrap());
        assert_eq!(verify(k, b"tbs", &sig, None), 1);
        assert_eq!(verify(k, b"tbs", &sig, Some(b"ctx")), 0);
        let sig2 = sign(k, b"tbs", Some(b"ctx")).unwrap();
        assert_eq!(verify(k, b"tbs", &sig2, Some(b"ctx")), 1);
        // Raw public key round trip.
        let pk = from_raw(name, &raw(k, false).unwrap(), false);
        assert!(!pk.is_null());
        assert_eq!(verify(pk, b"tbs", &sig, None), 1);
        assert!(sign(pk, b"tbs", None).is_none());
        ERR_clear_error();
        // Raw private key round trip.
        let sk2 = from_raw(name, &raw(k, true).unwrap(), true);
        assert!(!sk2.is_null());
        assert_eq!(unsafe { EVP_PKEY_eq(sk2, k) }, 1);
        // SubjectPublicKeyInfo (RFC 10073 OIDs) through i2d / d2i_PUBKEY.
        let n = unsafe { crate::pem::i2d_PUBKEY(k, null_mut()) };
        assert!(n > 0);
        let mut der = vec![0u8; usize::try_from(n).unwrap()];
        let mut p = der.as_mut_ptr();
        assert_eq!(unsafe { crate::pem::i2d_PUBKEY(k, &raw mut p) }, n);
        let mut q = der.as_ptr();
        let back =
            unsafe { crate::pem::d2i_PUBKEY(null_mut(), &raw mut q, core::ffi::c_long::from(n)) };
        assert!(!back.is_null());
        assert_eq!(unsafe { EVP_PKEY_eq(back, k) }, 1);
        assert_eq!(type_name(back), type_name(k));
        // PKCS#8 through i2d_PrivateKey / d2i_AutoPrivateKey.
        let n = unsafe { crate::pem::i2d_PrivateKey(k, null_mut()) };
        assert!(n > 0);
        let mut der = vec![0u8; usize::try_from(n).unwrap()];
        let mut p = der.as_mut_ptr();
        assert_eq!(unsafe { crate::pem::i2d_PrivateKey(k, &raw mut p) }, n);
        let mut q = der.as_ptr();
        let sk3 = unsafe {
            crate::pem::d2i_AutoPrivateKey(null_mut(), &raw mut q, core::ffi::c_long::from(n))
        };
        assert!(!sk3.is_null());
        let s3 = sign(sk3, b"tbs", None).unwrap();
        assert_eq!(verify(pk, b"tbs", &s3, None), 1);
        unsafe {
            EVP_PKEY_free(sk3);
            EVP_PKEY_free(back);
            EVP_PKEY_free(sk2);
            EVP_PKEY_free(pk);
            EVP_PKEY_free(k);
        }
    }
}

#[test]
fn lms_and_xmss_verification_only() {
    for (file, name) in [
        ("rfc8554-appendix-f.txt", c"LMS"),
        ("rfc9858-appendix-a.txt", c"LMS"),
        ("xmss-reference.txt", c"XMSS"),
    ] {
        for (vname, pk_raw, msg, sig) in hbs_vectors(file) {
            // XMSS^MT vectors of the reference file have their own type.
            let name = if name == c"XMSS" && vname.to_ascii_lowercase().contains("mt") {
                c"XMSSMT"
            } else {
                name
            };
            let pk = from_raw(name, &pk_raw, false);
            assert!(!pk.is_null(), "{vname}");
            assert_eq!(raw(pk, false).unwrap(), pk_raw);
            assert!(raw(pk, true).is_none());
            assert!(unsafe { EVP_PKEY_get_size(pk) } > 0);
            assert_eq!(verify(pk, &msg, &sig, None), 1, "{vname}");
            let mut bad = sig.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert_eq!(verify(pk, &msg, &bad, None), 0, "{vname}");
            // No signing, no context string.
            assert!(sign(pk, &msg, None).is_none());
            assert_eq!(verify(pk, &msg, &sig, Some(b"c")), -9);
            ERR_clear_error();
            unsafe { EVP_PKEY_free(pk) };
        }
    }
    // Stateful private keys and key generation are refused.
    assert!(from_raw(c"LMS", &[0u8; 64], true).is_null());
    let ctx = unsafe { EVP_PKEY_CTX_new_from_name(null_mut(), c"LMS".as_ptr(), null()) };
    assert_eq!(unsafe { EVP_PKEY_keygen_init(ctx) }, 1);
    let mut k = null_mut();
    assert_eq!(unsafe { EVP_PKEY_generate(ctx, &raw mut k) }, 0);
    assert!(k.is_null());
    unsafe { EVP_PKEY_CTX_free(ctx) };
    ERR_clear_error();
}

#[test]
fn lms_import_through_fromdata_encoded_pub_key() {
    let (_, mut pk_raw, msg, sig) = hbs_vectors("rfc8554-appendix-f.txt").remove(0);
    unsafe {
        let ctx = EVP_PKEY_CTX_new_from_name(null_mut(), c"LMS".as_ptr(), null());
        assert_eq!(EVP_PKEY_fromdata_init(ctx), 1);
        let params = [
            OSSL_PARAM_construct_octet_string(
                c"encoded-pub-key".as_ptr(),
                pk_raw.as_mut_ptr().cast(),
                pk_raw.len(),
            ),
            OSSL_PARAM_construct_end(),
        ];
        let mut k = null_mut();
        assert_eq!(EVP_PKEY_fromdata(ctx, &raw mut k, 0x86, params.as_ptr()), 1);
        assert_eq!(verify(k, &msg, &sig, None), 1);
        EVP_PKEY_free(k);
        EVP_PKEY_CTX_free(ctx);
    }
}

/// `i2d` into a fresh vector.
fn i2d(k: *const EvpPkey, public: bool) -> Vec<u8> {
    let f = if public {
        crate::pem::i2d_PUBKEY
    } else {
        crate::pem::i2d_PrivateKey
    };
    let n = unsafe { f(k, null_mut()) };
    assert!(n > 0);
    let mut der = vec![0u8; usize::try_from(n).unwrap()];
    let mut p = der.as_mut_ptr();
    assert_eq!(unsafe { f(k, &raw mut p) }, n);
    der
}

#[test]
fn fn_dsa_spki_and_pkcs8_with_provisional_oids() {
    use formats_store::key::{PrivateKey as SP, PublicKey as SK};
    const OPT_IN: &CStr = c"?opentls.experimental=yes";
    let len = |d: &[u8]| core::ffi::c_long::try_from(d.len()).unwrap();
    // Obtained by name: encodable, with the provisional OIDs that the rest
    // of OpenTLS reads (formats-store, CLI -experimental, opentls).
    let k = generate(c"FN-DSA-512");
    let spki = i2d(k, true);
    let SK::FnDsa(pk) = SK::from_der(&spki).unwrap() else {
        panic!("not FN-DSA");
    };
    assert_eq!(pk.as_bytes(), raw(k, false).unwrap().as_slice());
    let pkcs8 = i2d(k, false);
    assert!(matches!(SP::from_der(&pkcs8).unwrap(), SP::FnDsa(_)));

    // Generic decoders: refused without the property query.
    ERR_clear_error();
    let mut q = spki.as_ptr();
    assert!(unsafe { crate::pem::d2i_PUBKEY(null_mut(), &raw mut q, len(&spki)) }.is_null());
    assert_ne!(ERR_get_error(), 0);
    ERR_clear_error();
    let mut q = spki.as_ptr();
    let other = c"provider=default";
    let r = unsafe {
        crate::pem::d2i_PUBKEY_ex(
            null_mut(),
            &raw mut q,
            len(&spki),
            null_mut(),
            other.as_ptr(),
        )
    };
    assert!(r.is_null());
    let mut q = pkcs8.as_ptr();
    assert!(
        unsafe { crate::pem::d2i_AutoPrivateKey(null_mut(), &raw mut q, len(&pkcs8)) }.is_null()
    );
    ERR_clear_error();

    // With it: decoded.
    let mut q = spki.as_ptr();
    let pk = unsafe {
        crate::pem::d2i_PUBKEY_ex(
            null_mut(),
            &raw mut q,
            len(&spki),
            null_mut(),
            OPT_IN.as_ptr(),
        )
    };
    assert!(!pk.is_null());
    assert_eq!(unsafe { EVP_PKEY_eq(pk, k) }, 1);
    assert_eq!(type_name(pk), "FN-DSA-512");
    let mut q = pkcs8.as_ptr();
    let sk = unsafe {
        crate::pem::d2i_AutoPrivateKey_ex(
            null_mut(),
            &raw mut q,
            len(&pkcs8),
            null_mut(),
            OPT_IN.as_ptr(),
        )
    };
    assert!(!sk.is_null());
    let sig = sign(sk, b"tbs", None).unwrap();
    assert_eq!(verify(pk, b"tbs", &sig, None), 1);
    // The opt-in does not outlive the call.
    let mut q = spki.as_ptr();
    assert!(unsafe { crate::pem::d2i_PUBKEY(null_mut(), &raw mut q, len(&spki)) }.is_null());
    ERR_clear_error();

    // PEM, both directions.
    unsafe {
        let bio = crate::bio::BIO_new(crate::bio::BIO_s_mem());
        assert_eq!(crate::pem::PEM_write_bio_PUBKEY(bio, k), 1);
        assert_eq!(
            crate::pem::PEM_write_bio_PrivateKey(bio, k, null(), null(), 0, None, null_mut()),
            1
        );
        let back = crate::pem::PEM_read_bio_PUBKEY_ex(
            bio,
            null_mut(),
            None,
            null_mut(),
            null_mut(),
            OPT_IN.as_ptr(),
        );
        assert!(!back.is_null());
        assert_eq!(EVP_PKEY_eq(back, k), 1);
        let back_sk = crate::pem::PEM_read_bio_PrivateKey_ex(
            bio,
            null_mut(),
            None,
            null_mut(),
            null_mut(),
            OPT_IN.as_ptr(),
        );
        assert!(!back_sk.is_null());
        assert_eq!(EVP_PKEY_eq(back_sk, k), 1);
        crate::bio::BIO_free(bio);
        // Without the opt-in, the PEM readers refuse.
        let bio = crate::bio::BIO_new(crate::bio::BIO_s_mem());
        assert_eq!(crate::pem::PEM_write_bio_PUBKEY(bio, k), 1);
        assert!(crate::pem::PEM_read_bio_PUBKEY(bio, null_mut(), None, null_mut()).is_null());
        crate::bio::BIO_free(bio);
        ERR_clear_error();
        // Traditional form: none (PKCS#8 only), as composites.
        let bio = crate::bio::BIO_new(crate::bio::BIO_s_mem());
        assert_eq!(
            crate::pem::PEM_write_bio_PrivateKey_traditional(
                bio,
                k,
                null(),
                null(),
                0,
                None,
                null_mut()
            ),
            0
        );
        crate::bio::BIO_free(bio);
        ERR_clear_error();
        // Encrypted PKCS#8 (PBES2), read back with the password and the
        // property query.
        let bio = crate::bio::BIO_new(crate::bio::BIO_s_mem());
        let pw = c"fn-dsa password";
        assert_eq!(
            crate::pem::PEM_write_bio_PKCS8PrivateKey(
                bio,
                k,
                crate::cipher::EVP_aes_256_cbc(),
                pw.as_ptr(),
                c_int::try_from(pw.count_bytes()).unwrap(),
                None,
                null_mut()
            ),
            1
        );
        let enc_sk = crate::pem::PEM_read_bio_PrivateKey_ex(
            bio,
            null_mut(),
            None,
            pw.as_ptr().cast_mut().cast(),
            null_mut(),
            OPT_IN.as_ptr(),
        );
        assert!(!enc_sk.is_null());
        assert_eq!(EVP_PKEY_eq(enc_sk, k), 1);
        EVP_PKEY_free(enc_sk);
        crate::bio::BIO_free(bio);
        // X.509: no FN-DSA certificate request built through the C ABI.
        let req = crate::x509_req::X509_REQ_new();
        assert_eq!(crate::x509_req::X509_REQ_set_pubkey(req, k), 0);
        crate::x509_req::X509_REQ_free(req);
        ERR_clear_error();
        // PKCS#12: written (encoding), but refused by PKCS12_parse, which
        // has no property query.
        let p12 = crate::pkcs12::PKCS12_create(
            c"pw".as_ptr(),
            null(),
            k,
            null_mut(),
            null_mut(),
            0,
            0,
            0,
            0,
            0,
        );
        assert!(!p12.is_null());
        let mut out = null_mut();
        assert_eq!(
            crate::pkcs12::PKCS12_parse(p12, c"pw".as_ptr(), &raw mut out, null_mut(), null_mut()),
            0
        );
        assert!(out.is_null());
        crate::pkcs12::PKCS12_free(p12);
        ERR_clear_error();
        EVP_PKEY_free(back_sk);
        EVP_PKEY_free(back);
        EVP_PKEY_free(sk);
        EVP_PKEY_free(pk);
        EVP_PKEY_free(k);
    }
}

#[test]
fn experimental_property_query() {
    for yes in [
        &b"opentls.experimental=yes"[..],
        b"?opentls.experimental=yes",
        b"provider=default, ?opentls.experimental = yes",
        b"opentls.experimental",
        b"OpenTLS.Experimental=\"yes\"",
    ] {
        assert!(propq_selects_experimental(yes), "{yes:?}");
    }
    for no in [
        &b""[..],
        b"provider=default",
        b"opentls.experimental=no",
        b"-opentls.experimental",
        b"opentls.experimentalx=yes",
        b"fips=yes",
    ] {
        assert!(!propq_selects_experimental(no), "{no:?}");
    }
}
