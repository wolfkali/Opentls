//! `X509_CRL` through the C ABI. Input: an optional issuer certificate
//! (DER, read by `d2i_X509`), then the CRL (DER). The CRL is read, every
//! accessor and entry is walked, it re-encodes to the bytes consumed, is
//! looked up by serial and by certificate, verified against the issuer's
//! key, added to a store and used by a `X509_V_FLAG_CRL_CHECK`
//! verification of the issuer.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use std::ffi::{c_int, c_long};
use std::ptr::{null, null_mut};

use libfuzzer_sys::fuzz_target;
use opentls_crypto::{asn1, bio, crl, err, mem, obj, stack, x509, x509_vfy};

/// `X509_V_FLAG_CRL_CHECK`.
const CRL_CHECK: std::ffi::c_ulong = 0x4;
/// `NID_crl_number`, `NID_crl_reason`, `NID_authority_key_identifier`.
const NIDS: [c_int; 3] = [88, 141, 90];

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

/// Walks an extension.
unsafe fn ext(e: *mut x509::X509Ext) {
    // SAFETY: `e` null or owned by a live CRL.
    unsafe {
        let _ = obj::OBJ_obj2nid(x509::X509_EXTENSION_get_object(e));
        let _ = x509::X509_EXTENSION_get_critical(e);
        touch(x509::X509_EXTENSION_get_data(e));
    }
}

/// Prints a time to a memory BIO.
unsafe fn time(t: *const asn1::AsnString) {
    // SAFETY: `t` null or owned by a live CRL; the BIO is freed here.
    unsafe {
        touch(t);
        let b = bio::BIO_new(bio::BIO_s_mem());
        let _ = asn1::ASN1_TIME_print(b, t);
        bio::BIO_free(b);
    }
}

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let Ok(len) = c_long::try_from(data.len()) else {
        return;
    };
    // SAFETY: `p` points into `data`, readable over the remaining length;
    // every object is freed by its own `*_free`; pointers returned by the
    // `get0` accessors are owned by the CRL, alive until `X509_CRL_free`.
    unsafe {
        let mut p = data.as_ptr();
        let issuer = x509::d2i_X509(null_mut(), &raw mut p, len);
        if issuer.is_null() {
            p = data.as_ptr();
        }
        let start = p;
        let used = p.offset_from(data.as_ptr()) as usize;
        let rest = &data[used..];
        let Ok(rlen) = c_long::try_from(rest.len()) else {
            return;
        };
        let c = crl::d2i_X509_CRL(null_mut(), &raw mut p, rlen);
        if c.is_null() {
            x509::X509_free(issuer);
            err::ERR_clear_error();
            return;
        }
        // Re-encoding: the bytes consumed.
        let consumed = p.offset_from(start) as usize;
        let mut out = null_mut();
        let n = crl::i2d_X509_CRL(c, &raw mut out);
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

        // Accessors.
        let _ = crl::X509_CRL_get_version(c);
        time(crl::X509_CRL_get0_lastUpdate(c));
        time(crl::X509_CRL_get0_nextUpdate(c));
        let name = x509::X509_NAME_oneline(crl::X509_CRL_get_issuer(c), null_mut(), 0);
        mem::CRYPTO_free(name.cast(), null(), 0);
        let (mut sig, mut alg) = (null(), null());
        crl::X509_CRL_get0_signature(c, &raw mut sig, &raw mut alg);
        touch(sig);
        let _ = crl::X509_CRL_get_signature_nid(c);
        let n = crl::X509_CRL_get_ext_count(c);
        for i in -1..=n {
            ext(crl::X509_CRL_get_ext(c, i));
        }
        for nid in NIDS {
            let mut last = -1;
            loop {
                let i = crl::X509_CRL_get_ext_by_NID(c, nid, last);
                if i < 0 {
                    break;
                }
                last = i;
            }
        }

        // Entries, then lookups by their serial numbers.
        let st = crl::X509_CRL_get_REVOKED(c);
        let count = stack::OPENSSL_sk_num(st);
        for i in 0..count.min(64) {
            let r = stack::OPENSSL_sk_value(st, i).cast::<crl::X509Revoked>();
            let serial = crl::X509_REVOKED_get0_serialNumber(r);
            touch(serial);
            time(crl::X509_REVOKED_get0_revocationDate(r));
            let k = crl::X509_REVOKED_get_ext_count(r);
            for j in -1..=k {
                ext(crl::X509_REVOKED_get_ext(r, j));
            }
            let mut found = null_mut();
            let got = crl::X509_CRL_get0_by_serial(c, &raw mut found, serial);
            assert!(
                got != 0 && !found.is_null(),
                "entry not found by its own serial"
            );
        }
        let probe = asn1::ASN1_INTEGER_new();
        for v in [0, 1, 2, 0x1234, -1] {
            asn1::ASN1_INTEGER_set(probe, v);
            let mut found = null_mut();
            let _ = crl::X509_CRL_get0_by_serial(c, &raw mut found, probe);
        }
        asn1::ASN1_INTEGER_free(probe);

        // Issuer: lookup, signature, store with a CRL check.
        if !issuer.is_null() {
            let mut found = null_mut();
            let _ = crl::X509_CRL_get0_by_cert(c, &raw mut found, issuer);
            let _ = crl::X509_CRL_verify(c, x509::X509_get0_pubkey(issuer));
            let store = x509_vfy::X509_STORE_new();
            x509_vfy::X509_STORE_add_cert(store, issuer);
            if x509_vfy::X509_STORE_add_crl(store, c) == 1 {
                // Duplicate: ignored.
                let _ = x509_vfy::X509_STORE_add_crl(store, c);
            }
            x509_vfy::X509_STORE_set_flags(store, CRL_CHECK);
            let ctx = x509_vfy::X509_STORE_CTX_new();
            if x509_vfy::X509_STORE_CTX_init(ctx, store, issuer, null_mut()) == 1 {
                let _ = x509_vfy::X509_verify_cert(ctx);
                let _ = x509_vfy::X509_STORE_CTX_get_error(ctx);
            }
            x509_vfy::X509_STORE_CTX_free(ctx);
            x509_vfy::X509_STORE_free(store);
        }
        let _ = crl::X509_CRL_verify(c, null_mut());

        // Reference counting.
        crl::X509_CRL_up_ref(c);
        crl::X509_CRL_free(c);
        crl::X509_CRL_free(c);
        x509::X509_free(issuer);
        err::ERR_clear_error();
    }
});
