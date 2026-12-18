//! `OCSP_RESPONSE` through the C ABI. Input: up to two certificates (DER:
//! issuer, then subject), then the response (DER). The response is read
//! and re-encoded; its basic response is walked (singles, statuses,
//! freshness under several `nsec` / `maxsec`), searched with `CertID`s
//! (SHA-1 and SHA-256) built from the certificates, and verified with a
//! store holding the issuer under several flag combinations.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use std::ffi::{c_int, c_long, c_ulong};
use std::ptr::{null, null_mut};

use libfuzzer_sys::fuzz_target;
use opentls_crypto::{asn1, digest, err, mem, ocsp, stack, x509, x509_vfy};

/// `OCSP_basic_verify` flags: none, `NOINTERN`, `NOSIGS`, `NOCHAIN`,
/// `NOVERIFY`, `NOEXPLICIT`, `NOCHECKS`, `TRUSTOTHER`, `PARTIAL_CHAIN`, and
/// two combinations.
const FLAGS: [c_ulong; 11] = [
    0,
    0x2,
    0x4,
    0x8,
    0x10,
    0x20,
    0x100,
    0x200,
    0x1000,
    0x2 | 0x200,
    0x8 | 0x10 | 0x100,
];
/// `(nsec, maxsec)` for `OCSP_check_validity`.
const VALIDITY: [(c_long, c_long); 6] = [
    (0, -1),
    (300, -1),
    (300, 0),
    (-300, 3600),
    (c_long::MAX, c_long::MAX),
    (c_long::MIN, c_long::MIN),
];

/// Reads every byte of an ASN.1 string (catches out-of-bounds views).
unsafe fn touch(s: *const asn1::AsnString) {
    // SAFETY: `s` null or owned by a live object.
    unsafe {
        let n = asn1::ASN1_STRING_length(s);
        let d = asn1::ASN1_STRING_get0_data(s);
        if let (Ok(n), false) = (usize::try_from(n), d.is_null()) {
            let v = std::slice::from_raw_parts(d, n);
            std::hint::black_box(v.iter().fold(0u8, |a, b| a ^ b));
        }
    }
}

/// Status of one single response, and its freshness.
unsafe fn single(s: *mut ocsp::OcspSingle) {
    // SAFETY: `s` null or owned by a live basic response; the outputs are
    // locals.
    unsafe {
        let mut reason: c_int = -1;
        let (mut rev, mut this, mut next) = (null(), null(), null());
        let st = ocsp::OCSP_single_get0_status(
            s,
            &raw mut reason,
            &raw mut rev,
            &raw mut this,
            &raw mut next,
        );
        if st < 0 {
            return;
        }
        touch(rev);
        touch(this);
        touch(next);
        let _ = ocsp::OCSP_cert_status_str(c_long::from(st));
        let _ = ocsp::OCSP_crl_reason_str(c_long::from(reason));
        for (nsec, maxsec) in VALIDITY {
            let _ = ocsp::OCSP_check_validity(this, next, nsec, maxsec);
        }
        let _ = ocsp::OCSP_check_validity(this, null(), 0, -1);
    }
}

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    if c_long::try_from(data.len()).is_err() {
        return;
    }
    // SAFETY: `p` points into `data`, readable up to its end; every object
    // is freed by its own `*_free`; pointers returned by the `get0`
    // accessors are owned by the basic response, alive until
    // `OCSP_BASICRESP_free`.
    unsafe {
        let end = data.as_ptr().add(data.len());
        let mut p = data.as_ptr();
        let mut certs: Vec<*mut x509::X509> = Vec::new();
        for _ in 0..2 {
            let q = p;
            let x = x509::d2i_X509(null_mut(), &raw mut p, end.offset_from(p) as c_long);
            if x.is_null() {
                p = q;
                break;
            }
            certs.push(x);
        }
        let issuer = certs.first().copied().unwrap_or(null_mut());
        let subject = certs.get(1).copied().unwrap_or(null_mut());
        let start = p;
        let rest = &data[start.offset_from(data.as_ptr()) as usize..];
        let o = ocsp::d2i_OCSP_RESPONSE(null_mut(), &raw mut p, rest.len() as c_long);
        if !o.is_null() {
            let consumed = p.offset_from(start) as usize;
            let mut out = null_mut();
            let n = ocsp::i2d_OCSP_RESPONSE(o, &raw mut out);
            assert!(
                n >= 0 && n as usize == consumed,
                "re-encoding differs in length"
            );
            assert_eq!(
                std::slice::from_raw_parts(out, consumed),
                &rest[..consumed],
                "re-encoding differs"
            );
            mem::CRYPTO_free(out.cast(), null(), 0);
            let _ = ocsp::OCSP_response_status_str(c_long::from(ocsp::OCSP_response_status(o)));
            let b = ocsp::OCSP_response_get1_basic(o);
            if !b.is_null() {
                touch(ocsp::OCSP_resp_get0_produced_at(b));
                let count = ocsp::OCSP_resp_count(b);
                for i in -1..=count.min(64) {
                    single(ocsp::OCSP_resp_get0(b, i));
                }

                // Identifiers from the certificates (SHA-1 by default, SHA-256,
                // issuer only).
                let mut ids = Vec::new();
                if !issuer.is_null() {
                    let s = if subject.is_null() { issuer } else { subject };
                    ids.push(ocsp::OCSP_cert_to_id(null(), s, issuer));
                    ids.push(ocsp::OCSP_cert_to_id(digest::EVP_sha256(), s, issuer));
                    ids.push(ocsp::OCSP_cert_to_id(null(), null(), issuer));
                }
                for &id in &ids {
                    let (mut status, mut reason) = (-1, -1);
                    let (mut rev, mut this, mut next) = (null(), null(), null());
                    if ocsp::OCSP_resp_find_status(
                        b,
                        id,
                        &raw mut status,
                        &raw mut reason,
                        &raw mut rev,
                        &raw mut this,
                        &raw mut next,
                    ) == 1
                    {
                        touch(this);
                        let _ = ocsp::OCSP_check_validity(this, next, 300, -1);
                    }
                    let mut last = -1;
                    for _ in 0..=count.min(64) {
                        last = ocsp::OCSP_resp_find(b, id, last);
                        if last < 0 {
                            break;
                        }
                    }
                    for &other in &ids {
                        let _ = ocsp::OCSP_id_cmp(id, other);
                        let _ = ocsp::OCSP_id_issuer_cmp(id, other);
                    }
                }

                // Verification: with and without a store, extra certificates.
                let store = x509_vfy::X509_STORE_new();
                if !issuer.is_null() {
                    x509_vfy::X509_STORE_add_cert(store, issuer);
                }
                let extra = stack::OPENSSL_sk_new_null();
                for &c in &certs {
                    stack::OPENSSL_sk_push(extra, c.cast());
                }
                for flags in FLAGS {
                    let _ = ocsp::OCSP_basic_verify(b, null_mut(), store, flags);
                    let _ = ocsp::OCSP_basic_verify(b, extra, store, flags);
                }
                let _ = ocsp::OCSP_basic_verify(b, extra, null_mut(), 0);
                stack::OPENSSL_sk_free(extra);
                x509_vfy::X509_STORE_free(store);
                for id in ids {
                    ocsp::OCSP_CERTID_free(id);
                }
                ocsp::OCSP_BASICRESP_free(b);
            }
            ocsp::OCSP_RESPONSE_free(o);
        }
        for c in certs {
            x509::X509_free(c);
        }
        err::ERR_clear_error();
    }
});
