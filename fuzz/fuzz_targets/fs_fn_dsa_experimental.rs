//! Experimental FN-DSA containers (provisional OIDs, decisions.md §1.36):
//! the input is wrapped in an SPKI or a PKCS#8 carrying the provisional
//! OIDs (a random input would practically never reach them), then decoded;
//! an accepted key re-encodes and reads back. The remainder also feeds the
//! signature algorithm, verification and TLS code point paths.
#![no_main]

use formats_store::der::Raw;
use formats_store::experimental::{
    ID_FN_DSA_512_PROVISIONAL, ID_FN_DSA_1024_PROVISIONAL, fn_dsa_from_tls_scheme,
};
use formats_store::key::{PrivateKey, PublicKey};
use formats_store::spki::{AlgId, AlgParams};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let oid = if selector & 1 == 0 {
        ID_FN_DSA_512_PROVISIONAL
    } else {
        ID_FN_DSA_1024_PROVISIONAL
    };
    let params = if selector & 2 == 0 {
        AlgParams::Absent
    } else {
        AlgParams::Null
    };
    let alg = AlgId { oid, params };
    if let Ok(spki) = formats_store::spki::encode(&alg, body)
        && let Ok(k) = PublicKey::from_der(&spki)
    {
        let der = k.to_der().expect("accepted key cannot be re-encoded");
        assert_eq!(der, spki, "SPKI not canonical");
        // Signature over a fixed message: must never panic.
        if let Ok(sa) = formats_store::signature::SignatureAlgorithm::default_for(&k) {
            let _ = k.verify(&sa, b"fuzz", body);
        }
    }
    if let Ok(pkcs8) = formats_store::pkcs8::encode(&alg, &Raw(body))
        && let Ok(k) = PrivateKey::from_der(pkcs8.expose_secret())
    {
        let der = k.to_der().expect("accepted key cannot be re-encoded");
        PrivateKey::from_der(der.expose_secret()).expect("re-encoding unreadable");
    }
    if let Some(v) = body.get(..2) {
        let _ = fn_dsa_from_tls_scheme(u16::from_be_bytes([v[0], v[1]]));
    }
});
