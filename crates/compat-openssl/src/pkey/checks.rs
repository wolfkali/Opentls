//! `EVP_PKEY` entry points used by OpenSSH: `EVP_PKEY_cmp` (former name of
//! `EVP_PKEY_eq`), `EVP_PKEY_public_check`, `EVP_PKEY_set_params`.
//!
//! Deviations from OpenSSL (`EVP_PKEY_set_params`): only the uncompressed
//! point format and named curves exist; another `point-format` or explicit
//! `encoding` fails with an error instead of being recorded.
//! `encoded-pub-key` is refused for an EC key that holds a private scalar
//! (OpenSSL would leave a pair whose halves do not match).

use core::ffi::{CStr, c_int};

use super::lowlevel::{Legacy, replace_material};
use super::{EVP_PKEY_eq, EvpPkey, EvpPkeyCtx, Key, Kind, ctx_mut, pkey};
use crate::err::{self, lib, raise, reason};
use crate::ffi;
use crate::params::{self, OsslParam, Param};

/// `EC_R_INVALID_FORM`.
const EC_R_INVALID_FORM: c_int = 104;
/// `EVP_R_INVALID_KEY`.
const EVP_R_INVALID_KEY: c_int = 163;

/// `EVP_PKEY_cmp`: [`EVP_PKEY_eq`].
///
/// # Safety
///
/// `a`, `b`: null or valid keys.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_cmp(a: *const EvpPkey, b: *const EvpPkey) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(-1, || unsafe { EVP_PKEY_eq(a, b) })
}

/// `EVP_PKEY_public_check`: 1 if the context's key has a public part.
/// Nothing left to compute: every public key is validated by `crypto-core`
/// (point on the curve, RSA modulus and exponent…) before it becomes an
/// `EVP_PKEY`.
///
/// # Safety
///
/// `ctx`: null or a valid context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_public_check(ctx: *mut EvpPkeyCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let key = unsafe { ctx_mut(ctx) }.and_then(|c| c.pkey.as_ref());
        match key.map(|k| k.get().key.public().is_some()) {
            Some(has) => c_int::from(has),
            None => {
                raise!(
                    lib::EVP,
                    reason::EVP_NO_KEY_SET,
                    c"evp_pkey_public_check_combined"
                );
                0
            }
        }
    })
}

/// Checks a `point-format` or `encoding` parameter of an EC key; `false`
/// (error recorded) if the form is not provided.
fn ec_form(p: &Param<'_>, func: &CStr) -> bool {
    match (p.key, p.utf8()) {
        (b"point-format", Some("uncompressed")) | (b"encoding", Some("named_curve")) => true,
        (b"point-format", Some(f @ ("compressed" | "hybrid"))) => {
            err::not_provided(func, &format!("point format {f}"));
            false
        }
        (b"encoding", Some("explicit")) => {
            let e = crypto_core::Error::Prohibited {
                algorithm: "explicit EC parameters",
                reason: "explicit curve parameters are refused (CLAUDE.md §0.2)",
            };
            err::prohibited(func, "explicit EC parameters", &e);
            false
        }
        (b"point-format" | b"encoding", _) => {
            raise!(lib::EC, EC_R_INVALID_FORM, func);
            false
        }
        _ => true,
    }
}

/// Public key of `k`'s type and curve from its encoding (validated).
fn encoded_public(k: &EvpPkey, raw: &[u8]) -> Option<Key> {
    let kind = k.key.kind()?;
    match (&*k.key, kind) {
        (Key::Ec { sk: Some(_), .. }, _) => None,
        (Key::Ec { .. } | Key::EcParams(_), _) => {
            Key::from_ec(k.key.curve()?, None, Some(raw)).ok()
        }
        (_, Kind::X25519 | Kind::X448) => Key::from_public(kind, raw),
        _ => None,
    }
}

/// `EVP_PKEY_set_params`: `point-format` and `encoding` (EC: the only forms
/// provided are accepted), `encoded-pub-key` (EC, X25519, X448: the point is
/// validated, a private X25519 / X448 key is dropped); other parameters are
/// ignored.
///
/// # Safety
///
/// `p`: null or a valid key, not used elsewhere during the call; `params`:
/// null or a terminated array.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn EVP_PKEY_set_params(p: *mut EvpPkey, params: *mut OsslParam) -> c_int {
    const FUNC: &CStr = c"EVP_PKEY_set_params";
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        let Some((k, kind)) = (unsafe { pkey(p) }).and_then(|k| Some((k, k.key.kind()?))) else {
            raise!(lib::EVP, EVP_R_INVALID_KEY, FUNC);
            return 0;
        };
        if params.is_null() {
            return 1;
        }
        // SAFETY: terminated array (contract).
        let Some(list) = (unsafe { params::parse(params) }) else {
            return 0;
        };
        if kind == Kind::Ec && !list.iter().all(|p| ec_form(p, FUNC)) {
            return 0;
        }
        let Some(encoded) = list.iter().find(|p| p.key == b"encoded-pub-key") else {
            return 1;
        };
        let new = encoded
            .octets()
            .flatten()
            .and_then(|raw| encoded_public(k, raw));
        let Some(new) = new else {
            raise!(lib::EVP, reason::EVP_KEY_SETUP_FAILED, FUNC);
            return 0;
        };
        // SAFETY: the key is not used elsewhere during the call (contract);
        // no reference to its material is alive (`new` owns its data).
        unsafe { replace_material(k, new, Legacy::default()) };
        1
    })
}
