//! Registry of bounded exceptions (`crypto_core::policy::exception`,
//! `docs/specs/exceptions.md`): each exception is traced when, and only
//! when, its restricted construction is used, and the same primitive stays
//! refused outside that scope.
//!
//! Counts are read per thread ([`thread_count`]), so the assertions are
//! exact while other tests run in parallel.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use crypto_core::Error;
use crypto_core::aead::QuicHeaderProtection;
use crypto_core::cipher::{Aes, pbes2_cbc};
use crypto_core::digest::DigestAlgorithm;
use crypto_core::policy::check_name;
use crypto_core::policy::exception::{self, COUNT, Exception, thread_count, thread_snapshot};
use crypto_core::sha1_id::{Sha1IdHasher, Sha1Use, sha1_identifier};

/// Runs `f` and returns the per-thread grant deltas it caused.
fn deltas(f: impl FnOnce()) -> [u64; COUNT] {
    let before = thread_snapshot();
    f();
    let after = thread_snapshot();
    core::array::from_fn(|i| after[i].1 - before[i].1)
}

/// Asserts that `f` granted exactly `expected` (with multiplicity) and
/// nothing else.
fn granted_only(expected: &[(Exception, u64)], f: impl FnOnce()) {
    let d = deltas(f);
    for e in Exception::ALL {
        let want = expected
            .iter()
            .filter(|(x, _)| *x == e)
            .map(|(_, n)| n)
            .sum::<u64>();
        assert_eq!(d[e.index()], want, "{e} ({})", e.decision());
    }
}

fn prohibited(name: &str) -> bool {
    matches!(check_name(name), Err(Error::Prohibited { .. }))
}

#[test]
fn sha1_is_granted_per_use_case_and_refused_by_name() {
    for (usage, e) in [
        (Sha1Use::CapathIndex, Exception::Sha1CapathIndex),
        (Sha1Use::SubjectKeyId, Exception::Sha1SubjectKeyId),
        (Sha1Use::Ocsp, Exception::Sha1OcspId),
        (Sha1Use::Fingerprint, Exception::Sha1Fingerprint),
        (Sha1Use::CAbiDigest, Exception::Sha1CAbiDigest),
    ] {
        assert_eq!(usage.exception(), e);
        granted_only(&[(e, 1)], || {
            let _ = sha1_identifier(usage, &[b"abc"]);
        });
        granted_only(&[(e, 1)], || {
            let mut h = Sha1IdHasher::new(usage);
            h.update(b"abc");
            let _ = h.finalize();
        });
    }
    // Outside the identifier API, SHA-1 stays refused: as a generic digest,
    // in HMAC, and in signatures (it is not a `DigestAlgorithm`).
    granted_only(&[], || {
        for n in [
            "SHA1",
            "SHA-1",
            "1.3.14.3.2.26",
            "HMAC-SHA1",
            "sha1WithRSAEncryption",
        ] {
            assert!(prohibited(n), "{n}");
        }
        assert!(DigestAlgorithm::from_name("SHA1").is_err());
    });
}

#[test]
fn aes_cbc_only_through_pbes2() {
    let aes = Aes::new(&[7u8; 16]).unwrap();
    granted_only(&[(Exception::AesCbcInPbes2, 2)], || {
        let mut b = [[1u8; 16]; 2];
        pbes2_cbc::encrypt(&aes, &mut [0u8; 16], &mut b);
        pbes2_cbc::decrypt(&aes, &mut [0u8; 16], &mut b);
        assert_eq!(b, [[1u8; 16]; 2]);
    });
    granted_only(&[], || {
        for n in ["aes-128-cbc", "AES-256-CBC", "aes-128-cbc-hmac-sha256"] {
            assert!(prohibited(n), "{n}");
        }
    });
}

#[test]
fn aes_ctr_only_inside_paseto_v5_after_the_tag() {
    use crypto_core::paseto::{v5_local_open, v5_local_seal};
    let (k, n) = ([3u8; 32], [9u8; 32]);
    let mut sealed = (Vec::new(), [0u8; 48]);
    granted_only(&[(Exception::AesCtrInPasetoV5, 1)], || {
        sealed = v5_local_seal(&k, &n, b"payload", b"", b"").unwrap();
    });
    let (c, mut t) = sealed;
    granted_only(&[(Exception::AesCtrInPasetoV5, 1)], || {
        assert_eq!(
            v5_local_open(&k, &n, &c, &t, b"", b"")
                .unwrap()
                .expose_secret(),
            b"payload"
        );
    });
    // Wrong tag: refused before any CTR decryption, so no grant.
    t[0] ^= 1;
    granted_only(&[], || {
        assert!(v5_local_open(&k, &n, &c, &t, b"", b"").is_err());
        assert!(prohibited("aes-256-ctr"));
    });
}

#[test]
fn ecb_only_as_a_header_protection_mask() {
    granted_only(&[(Exception::HeaderProtectionMask, 2)], || {
        let hp = QuicHeaderProtection::aes(&[1u8; 16]).unwrap();
        let _ = hp.mask(&[0u8; 16]);
        let _ = QuicHeaderProtection::chacha20(&[1u8; 32]).mask(&[0u8; 16]);
    });
    granted_only(&[], || {
        assert!(QuicHeaderProtection::aes(&[1u8; 24]).is_err());
        assert!(prohibited("aes-128-ecb"));
        assert!(prohibited("ChaCha20"));
    });
}

#[test]
fn hpke_only_through_its_ech_entry_points() {
    use crypto_core::hpke::{
        Aead, Kdf, Kem, PrivateKey, Suite, setup_base_receiver, setup_base_sender,
    };
    let suite = Suite {
        kem: Kem::X25519Sha256,
        kdf: Kdf::HkdfSha256,
        aead: Aead::Aes128Gcm,
    };
    let sk = PrivateKey::generate(suite.kem).unwrap();
    granted_only(&[(Exception::HpkeForEch, 2)], || {
        let (enc, mut s) = setup_base_sender(suite, &sk.public_key(), b"info").unwrap();
        let ct = s.seal(b"", b"hello").unwrap();
        let mut r = setup_base_receiver(suite, &enc, &sk, b"info").unwrap();
        assert_eq!(r.open(b"", &ct).unwrap(), b"hello");
    });
    granted_only(&[], || assert!(prohibited("HPKE")));
}

#[test]
fn tls12_prf_is_not_a_generic_kdf() {
    // The PRF itself is reached only by `tls-proto`, which records
    // `Tls12Hardened` when TLS 1.2 is negotiated (tls-proto `tests/tls12.rs`);
    // its generic EVP name stays refused.
    granted_only(&[], || {
        assert!(prohibited("TLS1-PRF"));
        assert!(prohibited("TLSv1.1"));
        assert!(check_name("TLSv1.2").is_ok());
    });
}

#[test]
fn rsa_pkcs1v15_signature_scope() {
    use crypto_core::rsa::{PssSaltLen, RsaPrivateKey};
    // Key generation runs a PKCS#1 v1.5 pairwise test: not a grant.
    let mut key = None;
    granted_only(&[], || {
        key = Some(RsaPrivateKey::generate(2048, &[1, 0, 1]).unwrap());
    });
    let key = key.unwrap();
    let pk = key.public_key();
    let dg = [5u8; 32];
    let mut sig = vec![0u8; pk.size()];
    granted_only(&[(Exception::RsaPkcs1v15Signature, 2)], || {
        key.sign_pkcs1v15(Some(DigestAlgorithm::Sha256), &dg, &mut sig)
            .unwrap();
        pk.verify_pkcs1v15(Some(DigestAlgorithm::Sha256), &dg, &sig)
            .unwrap();
    });
    granted_only(&[(Exception::RsaPkcs1v15WithoutDigest, 3)], || {
        key.sign_pkcs1v15(None, b"raw", &mut sig).unwrap();
        pk.verify_pkcs1v15(None, b"raw", &sig).unwrap();
        assert_eq!(pk.verify_recover_pkcs1v15(&sig).unwrap(), b"raw");
    });
    // RSA-PSS is in the base without exception.
    granted_only(&[], || {
        let a = DigestAlgorithm::Sha256;
        key.sign_pss(a, a, &dg, PssSaltLen::Digest, &mut sig)
            .unwrap();
        pk.verify_pss(a, a, &dg, PssSaltLen::Digest, &sig).unwrap();
        // PKCS#1 v1.5 with SHA-1 cannot be expressed (no SHA-1
        // `DigestAlgorithm`); short keys and v1.5 encryption are refused.
        assert!(matches!(
            RsaPrivateKey::generate(1024, &[1, 0, 1]),
            Err(Error::Prohibited { .. })
        ));
    });
}

#[test]
fn global_counters_and_observer() {
    fn observer(e: Exception) {
        if e == Exception::Sha1Fingerprint {
            SEEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    static SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    // Only this test installs an observer in this binary.
    assert!(exception::set_observer(observer).is_ok());
    assert!(exception::set_observer(observer).is_err());
    let e = Exception::Sha1Fingerprint;
    let (g, s) = (
        exception::count(e),
        SEEN.load(core::sync::atomic::Ordering::Relaxed),
    );
    let _ = sha1_identifier(Sha1Use::Fingerprint, &[b"x"]);
    assert!(exception::count(e) > g);
    assert!(SEEN.load(core::sync::atomic::Ordering::Relaxed) > s);
    assert!(thread_count(e) >= 1);
    let snap = exception::snapshot();
    assert_eq!(snap.len(), Exception::ALL.len());
    assert!(snap[e.index()].1 >= 1);
}
