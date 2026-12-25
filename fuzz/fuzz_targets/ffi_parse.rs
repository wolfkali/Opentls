//! Parsing entry points of the native C ABI (`opentls-ffi`,
//! decisions.md §1.34): certificate from PEM and DER, trust store PEM
//! bundle, identity from PEM (plain and password-protected key), each fed
//! the input; then every accessor of a parsed certificate. The first byte
//! splits the rest into chain and key for the identity calls. Also the
//! other parsers of the C ABI: public keys (PEM / DER), unencrypted PKCS#8
//! key pairs, envelope kind, certificate chains, certificate requests (with
//! their accessors and signature check), CRLs (DER / PEM) and OCSP
//! responses; and the decisions.md §1.35 parsers: FN-DSA raw keys, KEM
//! keys and ciphertexts of the fast sets (ML-KEM-768, HQC-1), signature
//! envelope values. Password-based parsers (encrypted PKCS#8, PKCS#12, password
//! hashes) are left out: their cost parameters come from the input.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use opentls_ffi::{buffer, chain, keys, pki, pqc, seal};
use std::ptr::null_mut;

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let split = data.first().map_or(0, |&b| usize::from(b)).min(data.len());
    let (chain_pem, key) = data.split_at(split);
    // SAFETY: every pointer is a live local slice or a handle just returned
    // by the library; each handle is freed once by its own `*_free`.
    unsafe {
        for parse in [pki::otls_certificate_from_pem, pki::otls_certificate_from_der] {
            let mut c = null_mut();
            if parse(data.as_ptr(), data.len(), &mut c) == 0 {
                let mut b = null_mut();
                for get in [
                    pki::otls_certificate_to_pem,
                    pki::otls_certificate_to_der,
                    pki::otls_certificate_subject,
                    pki::otls_certificate_issuer,
                    pki::otls_certificate_serial_hex,
                ] {
                    get(c, &mut b);
                    buffer::otls_buffer_free(b);
                    b = null_mut();
                }
                let mut t = 0i64;
                pki::otls_certificate_not_before(c, &mut t);
                pki::otls_certificate_not_after(c, &mut t);
                let mut n = 0usize;
                keys::otls_certificate_subject_alt_name_count(c, &mut n);
                for i in 0..n.min(64) {
                    let mut ty = 0;
                    keys::otls_certificate_subject_alt_name(c, i, &mut ty, &mut b);
                    buffer::otls_buffer_free(b);
                    b = null_mut();
                }
                let mut k = null_mut();
                keys::otls_certificate_public_key(c, &mut k);
                keys::otls_public_key_free(k);
            }
            pki::otls_certificate_free(c);
        }
        let mut s = null_mut();
        pki::otls_trust_store_new(&mut s);
        pki::otls_trust_store_add_pem(s, data.as_ptr(), data.len(), null_mut());
        pki::otls_trust_store_free(s);
        let mut id = null_mut();
        pki::otls_identity_from_pem(chain_pem.as_ptr(), chain_pem.len(), key.as_ptr(), key.len(), &mut id);
        pki::otls_identity_free(id);
        let mut id = null_mut();
        pki::otls_identity_from_pem_with_password(
            chain_pem.as_ptr(), chain_pem.len(), key.as_ptr(), key.len(), b"pw".as_ptr(), 2, &mut id,
        );
        pki::otls_identity_free(id);

        for parse in [keys::otls_public_key_from_pem, keys::otls_public_key_from_der] {
            let mut k = null_mut();
            if parse(data.as_ptr(), data.len(), &mut k) == 0 {
                let mut b = null_mut();
                keys::otls_public_key_to_pem(k, &mut b);
                buffer::otls_buffer_free(b);
                keys::otls_public_key_verify(k, b"m".as_ptr(), 1, key.as_ptr(), key.len());
            }
            keys::otls_public_key_free(k);
        }
        let mut kp = null_mut();
        keys::otls_key_pair_from_pkcs8_der(data.as_ptr(), data.len(), &mut kp);
        keys::otls_key_pair_free(kp);
        let mut kind = 0;
        seal::otls_envelope_kind(data.as_ptr(), data.len(), &mut kind);

        // §1.35: raw FN-DSA keys, KEM keys (sizes fixed by the algorithm),
        // signature values.
        let mut kp = null_mut();
        if pqc::otls_key_pair_from_raw_private_key(data.as_ptr(), data.len(), &mut kp) == 0 {
            let mut b = null_mut();
            keys::otls_key_pair_sign(kp, b"m".as_ptr(), 1, &mut b);
            buffer::otls_buffer_free(b);
        }
        keys::otls_key_pair_free(kp);
        let mut pk = null_mut();
        if pqc::otls_public_key_from_raw(data.as_ptr(), data.len(), &mut pk) == 0 {
            let mut b = null_mut();
            pqc::otls_signature_from_raw(pk, key.as_ptr(), key.len(), &mut b);
            if !b.is_null() {
                keys::otls_public_key_verify(
                    pk,
                    b"m".as_ptr(),
                    1,
                    buffer::otls_buffer_data(b),
                    buffer::otls_buffer_len(b),
                );
            }
            buffer::otls_buffer_free(b);
        }
        keys::otls_public_key_free(pk);
        for alg in [2, 4] {
            let mut ek = null_mut();
            if pqc::otls_encapsulation_key_from_bytes(alg, data.as_ptr(), data.len(), &mut ek) == 0 {
                let (mut ct, mut ss) = (null_mut(), null_mut());
                pqc::otls_encapsulation_key_encapsulate(ek, &mut ct, &mut ss);
                buffer::otls_buffer_free(ct);
                buffer::otls_buffer_free(ss);
            }
            pqc::otls_encapsulation_key_free(ek);
            let mut dk = null_mut();
            if pqc::otls_decapsulation_key_from_bytes(alg, data.as_ptr(), data.len(), &mut dk) == 0 {
                let mut ss = null_mut();
                pqc::otls_decapsulation_key_decapsulate(dk, key.as_ptr(), key.len(), &mut ss);
                buffer::otls_buffer_free(ss);
            }
            pqc::otls_decapsulation_key_free(dk);
        }
        let mut v = null_mut();
        pqc::otls_signature_raw_value(data.as_ptr(), data.len(), &mut v);
        buffer::otls_buffer_free(v);

        let mut ch = null_mut();
        if chain::otls_certificate_chain_from_pem(data.as_ptr(), data.len(), &mut ch) == 0 {
            let mut n = 0usize;
            chain::otls_certificate_chain_len(ch, &mut n);
            let mut b = null_mut();
            chain::otls_certificate_chain_to_pem(ch, &mut b);
            buffer::otls_buffer_free(b);
        }
        chain::otls_certificate_chain_free(ch);

        for parse in [
            chain::otls_certificate_request_from_pem,
            chain::otls_certificate_request_from_der,
        ] {
            let mut r = null_mut();
            if parse(data.as_ptr(), data.len(), &mut r) == 0 {
                let mut b = null_mut();
                chain::otls_certificate_request_subject(r, &mut b);
                buffer::otls_buffer_free(b);
                let mut n = 0usize;
                chain::otls_certificate_request_subject_alt_name_count(r, &mut n);
                for i in 0..n.min(64) {
                    let mut ty = 0;
                    let mut b = null_mut();
                    chain::otls_certificate_request_subject_alt_name(r, i, &mut ty, &mut b);
                    buffer::otls_buffer_free(b);
                }
                chain::otls_certificate_request_verify_signature(r);
            }
            chain::otls_certificate_request_free(r);
        }

        for parse in [chain::otls_crl_from_der, chain::otls_crl_from_pem] {
            let mut c = null_mut();
            if parse(data.as_ptr(), data.len(), &mut c) == 0 {
                let mut b = null_mut();
                chain::otls_crl_issuer(c, &mut b);
                buffer::otls_buffer_free(b);
                let (mut t, mut present) = (0i64, 0);
                chain::otls_crl_this_update(c, &mut t);
                chain::otls_crl_next_update(c, &mut t, &mut present);
            }
            chain::otls_crl_free(c);
        }
        let mut o = null_mut();
        chain::otls_ocsp_response_from_der(data.as_ptr(), data.len(), &mut o);
        chain::otls_ocsp_response_free(o);
    }
});
