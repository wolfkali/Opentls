//! Active-set HMAC, HKDF and PBKDF2: RFC vectors and differential tests
//! against `openssl mac` / `openssl kdf`. HMAC-SHA1 (hence PBKDF2/HKDF over
//! SHA-1) is refused (`docs/specs/decisions.md` §1.11); KMAC, SipHash and
//! BLAKE2-MAC are retired (§1.12).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{hex, openssl, openssl_available, test_bytes, try_openssl, unhex};
use crypto_core::digest::{DigestAlgorithm, Sha256, Sha512};
use crypto_core::kdf::{
    HkdfPrk, hkdf, hkdf_expand, hkdf_extract, pbkdf2_hmac, tls13_expand_label,
    tls13_expand_label_with,
};
use crypto_core::mac::{Hmac, HmacAny};

// ------------------------------------------------------------ RFC vectors

#[test]
fn hmac_rfc4231_case1() {
    let tag = Hmac::<Sha256>::mac(&[0x0b; 20], b"Hi There");
    assert_eq!(
        hex(&tag),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn hkdf_rfc5869_case1() {
    let ikm = [0x0b; 22];
    let salt: Vec<u8> = (0..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let mut okm = [0u8; 42];
    hkdf(DigestAlgorithm::Sha256, &salt, &ikm, &info, &mut okm).unwrap();
    assert_eq!(
        hex(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

/// A PRK keyed once ([`HkdfPrk`]) expands exactly as `hkdf_expand` and
/// `tls13_expand_label`, for every length class and repeated use.
#[test]
fn hkdf_prk_matches_one_shot_expand() {
    // RFC 5869 case 1 through the keyed form.
    let prk = unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let keyed = HkdfPrk::new(DigestAlgorithm::Sha256, &prk).unwrap();
    let mut okm = [0u8; 42];
    keyed.expand(&info, &mut okm).unwrap();
    assert_eq!(
        hex(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
    for alg in [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
    ] {
        let prk = test_bytes(alg.output_len(), 7);
        let keyed = HkdfPrk::new(alg, &prk).unwrap();
        for len in [1, 12, 16, 31, 32, 33, 48, 64, 65, 200] {
            for info in [&b""[..], b"label", &[0x5a; 300]] {
                let mut a = vec![0u8; len];
                let mut b = vec![0u8; len];
                hkdf_expand(alg, &prk, info, &mut a).unwrap();
                keyed.expand(info, &mut b).unwrap();
                assert_eq!(a, b, "{alg:?} {len}");
                let mut c = vec![0u8; len];
                let mut d = vec![0u8; len];
                tls13_expand_label(
                    alg,
                    &prk,
                    b"tls13 ",
                    b"key",
                    info.get(..32).unwrap_or(info),
                    &mut c,
                )
                .unwrap();
                tls13_expand_label_with(
                    &keyed,
                    b"tls13 ",
                    b"key",
                    info.get(..32).unwrap_or(info),
                    &mut d,
                )
                .unwrap();
                assert_eq!(c, d);
            }
        }
        let mut empty = [0u8; 0];
        assert!(keyed.expand(b"", &mut empty).is_err());
        let mut long = vec![0u8; 255 * alg.output_len() + 1];
        assert!(keyed.expand(b"", &mut long).is_err());
    }
    assert!(HkdfPrk::new(DigestAlgorithm::Shake128, b"k").is_err());
}

#[test]
fn pbkdf2_sha256_known_values() {
    for (iter, expected) in [
        (
            1,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
        ),
        (
            2,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
        ),
        (
            4096,
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
        ),
    ] {
        let mut out = [0u8; 32];
        pbkdf2_hmac(
            DigestAlgorithm::Sha256,
            b"password",
            b"salt",
            iter,
            &mut out,
        )
        .unwrap();
        assert_eq!(hex(&out), expected, "iter={iter}");
    }
}

// ------------------------------------------------------------ properties

#[test]
fn hmac_verify_and_static_dynamic_agree() {
    let key = test_bytes(100, 1);
    let msg = test_bytes(333, 2);
    let tag = Hmac::<Sha512>::mac(&key, &msg);
    let mut dynamic = HmacAny::new(DigestAlgorithm::Sha512, &key).unwrap();
    dynamic.update(&msg);
    let mut out = [0u8; 64];
    dynamic.duplicate().finalize_into(&mut out).unwrap();
    assert_eq!(out, tag);
    assert!(dynamic.duplicate().verify(&tag).is_ok());
    let mut bad = tag;
    bad[63] ^= 1;
    assert!(dynamic.duplicate().verify(&bad).is_err());
    assert!(dynamic.verify(&tag[..63]).is_err());
    assert!(HmacAny::new(DigestAlgorithm::Shake128, b"k").is_err());
}

/// SHA-1 is allowed only as an identifier (§1.11): it is not a
/// `DigestAlgorithm`, so neither HMAC, PBKDF2 nor HKDF can use it (the type
/// forbids it); requested by name, it is refused.
#[test]
fn sha1_is_not_a_generic_digest() {
    for name in ["sha1", "SHA-1", "SSL3-SHA1", "1.3.14.3.2.26", "HMAC-SHA1"] {
        assert!(
            matches!(
                DigestAlgorithm::from_name(name),
                Err(crypto_core::Error::Prohibited { .. })
            ),
            "{name}"
        );
    }
}

#[test]
fn kdf_parameter_errors() {
    let mut out = [0u8; 8];
    assert!(pbkdf2_hmac(DigestAlgorithm::Sha256, b"p", b"s", 0, &mut out).is_err());
    assert!(pbkdf2_hmac(DigestAlgorithm::Sha256, b"p", b"s", 1, &mut []).is_err());
    let mut big = vec![0u8; 255 * 32 + 1];
    assert!(hkdf_expand(DigestAlgorithm::Sha256, &[1; 32], b"", &mut big).is_err());
    let mut max = vec![0u8; 255 * 32];
    assert!(hkdf_expand(DigestAlgorithm::Sha256, &[1; 32], b"", &mut max).is_ok());
}

// ------------------------------------------------------------ differential

fn hmac_algorithms() -> Vec<DigestAlgorithm> {
    DigestAlgorithm::ALL
        .iter()
        .copied()
        .filter(|a| !a.is_xof())
        .collect()
}

#[test]
fn hmac_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for alg in hmac_algorithms() {
        let probe = "hexkey:01";
        if try_openssl(
            &["mac", "-digest", alg.name(), "-macopt", probe, "HMAC"],
            b"",
        )
        .is_none()
        {
            eprintln!("HMAC-{} absent: skipped", alg.name());
            continue;
        }
        for (i, klen) in [
            1usize, 20, 63, 64, 65, 72, 104, 128, 129, 136, 144, 145, 300,
        ]
        .into_iter()
        .enumerate()
        {
            let key = test_bytes(klen, i as u64);
            let msg = test_bytes(i * 37, i as u64 + 50);
            let mut mac = HmacAny::new(alg, &key).unwrap();
            mac.update(&msg);
            let mut ours = [0u8; 64];
            let n = mac.finalize_into(&mut ours).unwrap();
            let keyopt = format!("hexkey:{}", hex(&key));
            let theirs = openssl(
                &["mac", "-digest", alg.name(), "-macopt", &keyopt, "HMAC"],
                &msg,
            );
            assert_eq!(
                hex(&ours[..n]),
                hex(&unhex(&String::from_utf8_lossy(&theirs))),
                "{} klen={klen}",
                alg.name()
            );
        }
    }
}

#[test]
fn hkdf_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for (i, alg) in [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
        DigestAlgorithm::Sha3_256,
    ]
    .into_iter()
    .enumerate()
    {
        for (j, (ikm_len, salt_len, info_len, out_len)) in [
            (22, 13, 10, 42),
            (80, 0, 0, 1),
            (1, 80, 80, 200),
            (64, 64, 0, 255),
        ]
        .into_iter()
        .enumerate()
        {
            let seed = (i * 10 + j) as u64;
            let (ikm, salt, info) = (
                test_bytes(ikm_len, seed),
                test_bytes(salt_len, seed + 1),
                test_bytes(info_len, seed + 2),
            );
            let mut ours = vec![0u8; out_len];
            hkdf(alg, &salt, &ikm, &info, &mut ours).unwrap();

            let mut args = vec!["kdf".to_owned(), "-keylen".to_owned(), out_len.to_string()];
            for opt in [
                format!("digest:{}", alg.name()),
                format!("hexkey:{}", hex(&ikm)),
            ] {
                args.extend(["-kdfopt".to_owned(), opt]);
            }
            if !salt.is_empty() {
                args.extend(["-kdfopt".to_owned(), format!("hexsalt:{}", hex(&salt))]);
            }
            if !info.is_empty() {
                args.extend(["-kdfopt".to_owned(), format!("hexinfo:{}", hex(&info))]);
            }
            args.push("HKDF".to_owned());
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let theirs = unhex(&String::from_utf8_lossy(&openssl(&args, b"")));
            assert_eq!(hex(&ours), hex(&theirs), "{} case {j}", alg.name());

            // EXTRACT_ONLY: the PRK.
            let mut prk = [0u8; 64];
            let n = hkdf_extract(alg, &salt, &ikm, &mut prk).unwrap();
            let mut expanded = vec![0u8; out_len];
            hkdf_expand(alg, &prk[..n], &info, &mut expanded).unwrap();
            assert_eq!(expanded, ours);
        }
    }
}

#[test]
fn pbkdf2_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for (i, (alg, iter, plen, slen, out_len)) in [
        (DigestAlgorithm::Sha256, 1000u64, 0, 16, 64),
        (DigestAlgorithm::Sha512, 3, 200, 0, 129),
        (DigestAlgorithm::Sha3_512, 7, 72, 33, 100),
        (DigestAlgorithm::Sha384, 2, 65, 65, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let (pass, salt) = (test_bytes(plen, i as u64), test_bytes(slen, i as u64 + 9));
        let mut ours = vec![0u8; out_len];
        pbkdf2_hmac(alg, &pass, &salt, iter, &mut ours).unwrap();
        let mut args = vec!["kdf".to_owned(), "-keylen".to_owned(), out_len.to_string()];
        for opt in [
            format!("digest:{}", alg.name()),
            format!("hexpass:{}", hex(&pass)),
            format!("hexsalt:{}", hex(&salt)),
            format!("iter:{iter}"),
        ] {
            args.extend(["-kdfopt".to_owned(), opt]);
        }
        args.push("PBKDF2".to_owned());
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let Some(theirs) = try_openssl(&args, b"") else {
            eprintln!("PBKDF2 case {i} refused by openssl (empty password/salt): skipped");
            continue;
        };
        assert_eq!(
            hex(&ours),
            hex(&unhex(&String::from_utf8_lossy(&theirs))),
            "case {i}"
        );
    }
}

/// Reference PBKDF2 straight from RFC 8018 §5.2 over the public HMAC API.
fn pbkdf2_reference(alg: DigestAlgorithm, pass: &[u8], salt: &[u8], iter: u64, out: &mut [u8]) {
    let h_len = alg.output_len();
    for (i, chunk) in out.chunks_mut(h_len).enumerate() {
        let mut mac = HmacAny::new(alg, pass).unwrap();
        mac.update(salt);
        mac.update(&(i as u32 + 1).to_be_bytes());
        let mut u = vec![0u8; h_len];
        mac.finalize_into(&mut u).unwrap();
        let mut t = u.clone();
        for _ in 1..iter {
            let mut mac = HmacAny::new(alg, pass).unwrap();
            mac.update(&u);
            mac.finalize_into(&mut u).unwrap();
            t.iter_mut().zip(&u).for_each(|(a, b)| *a ^= b);
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
}

/// The dedicated SHA-2 loops (precomputed pad states, two compressions per
/// iteration) agree with a plain RFC 8018 implementation for key lengths
/// around the block size, multi-block and truncated outputs.
#[test]
fn pbkdf2_fast_path_matches_generic_hmac() {
    let algs = [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
        DigestAlgorithm::Sha3_256,
    ];
    for (a, alg) in algs.into_iter().enumerate() {
        for (k, plen) in [0usize, 1, 32, 63, 64, 65, 127, 128, 129, 300]
            .into_iter()
            .enumerate()
        {
            for iter in [1u64, 2, 3, 17] {
                for out_len in [1usize, 32, 48, 64, 65, 129] {
                    let seed = (a * 1000 + k * 10) as u64 + iter;
                    let pass = test_bytes(plen, seed);
                    let salt = test_bytes(k * 7, seed + 1);
                    let mut ours = vec![0u8; out_len];
                    let mut reference = vec![0u8; out_len];
                    pbkdf2_hmac(alg, &pass, &salt, iter, &mut ours).unwrap();
                    pbkdf2_reference(alg, &pass, &salt, iter, &mut reference);
                    assert_eq!(
                        ours,
                        reference,
                        "{} plen={plen} it={iter} out={out_len}",
                        alg.name()
                    );
                }
            }
        }
    }
}
