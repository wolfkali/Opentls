//! Low-level `RSA` object (libfido2, libcurl; decisions.md §1.28): a
//! reference-counted container of `BIGNUM` components (`RSA_new`,
//! `RSA_set0_key`, `RSA_get0_key`, `RSA_bits`, `RSA_flags`, `RSA_free`;
//! OpenSSH's accessors: [`factors`]).
//!
//! No arithmetic here: an `RSA` becomes usable only through an `EVP_PKEY`
//! (`EVP_PKEY_assign`), where `crypto-core` checks it; keys below 2048
//! bits are refused at that point (CLAUDE.md §0.2). Private components are
//! wiped on free.

use core::ffi::c_int;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::bn::{Bignum, OwnedBn};
use crate::ffi;

pub mod factors;

/// `RSA_FLAG_FIPS_METHOD`: flags of the default method, as reported by
/// OpenSSL 4.0's `RSA_flags`.
const RSA_DEFAULT_FLAGS: c_int = 0x0400;

/// `RSA` object.
pub struct Rsa {
    /// References.
    refs: AtomicU32,
    /// Modulus.
    n: Option<OwnedBn>,
    /// Public exponent.
    e: Option<OwnedBn>,
    /// Private exponent.
    d: Option<OwnedBn>,
    /// CRT components `p`, `q`, `dP`, `dQ`, `qInv` (each optional: set by
    /// `RSA_set0_factors` / `RSA_set0_crt_params`, or all read from an
    /// `EVP_PKEY`).
    crt: [Option<OwnedBn>; 5],
}

/// Components (big-endian) of an `RSA` object.
pub(crate) struct RsaParts {
    /// Modulus.
    pub(crate) n: Vec<u8>,
    /// Public exponent.
    pub(crate) e: Vec<u8>,
    /// Private exponent, if any.
    pub(crate) d: Option<crypto_core::secret::SecretBytes>,
    /// CRT components `p`, `q`, `dP`, `dQ`, `qInv`, each if set.
    pub(crate) crt: [Option<crypto_core::secret::SecretBytes>; 5],
}

/// Secret copy of a component.
fn secret(b: &OwnedBn) -> crypto_core::secret::SecretBytes {
    let (mut v, _) = b.value();
    let s = crypto_core::secret::SecretBytes::from_slice(&v);
    crate::bn::wipe_vec(&mut v);
    s
}

impl Rsa {
    /// Object built from key components (crate use: `EVP_PKEY_get0_RSA`).
    pub(crate) fn from_parts(
        n: &[u8],
        e: &[u8],
        d: Option<&[u8]>,
        crt: Option<[&[u8]; 5]>,
    ) -> Self {
        Self {
            refs: AtomicU32::new(1),
            n: Some(OwnedBn::from_be(n)),
            e: Some(OwnedBn::from_be(e)),
            d: d.map(OwnedBn::from_be),
            crt: match crt {
                Some(c) => c.map(|v| Some(OwnedBn::from_be(v))),
                None => Default::default(),
            },
        }
    }

    /// Components; `None` without `n` or `e`.
    pub(crate) fn parts(&self) -> Option<RsaParts> {
        Some(RsaParts {
            n: self.n.as_ref()?.value().0,
            e: self.e.as_ref()?.value().0,
            d: self.d.as_ref().map(secret),
            crt: self.crt.each_ref().map(|c| c.as_ref().map(secret)),
        })
    }
}

/// Object from a C pointer.
///
/// # Safety
///
/// `r`: null or a valid `RSA`.
pub(crate) unsafe fn rsa<'a>(r: *const Rsa) -> Option<&'a Rsa> {
    // SAFETY: (a) null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid; (c) shared
    // borrow.
    unsafe { ffi::handle(r) }
}

/// Takes one more reference.
///
/// # Safety
///
/// `r`: valid `RSA`.
pub(crate) unsafe fn rsa_up_ref(r: *mut Rsa) {
    // SAFETY: contract forwarded; atomic counter.
    if let Some(x) = unsafe { rsa(r) } {
        x.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// `RSA_new`: empty object.
#[unsafe(no_mangle)]
pub extern "C" fn RSA_new() -> *mut Rsa {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(Rsa {
            refs: AtomicU32::new(1),
            n: None,
            e: None,
            d: None,
            crt: Default::default(),
        })
    })
}

/// `RSA_free`: gives back a reference (components wiped on the last one).
///
/// # Safety
///
/// `r`: null or a valid `RSA` of which the caller hands over a reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_free(r: *mut Rsa) {
    ffi::guard((), || {
        // SAFETY: contract forwarded.
        let Some(x) = (unsafe { rsa(r) }) else {
            return;
        };
        if x.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
            // SAFETY: last reference: no other access remains.
            unsafe { ffi::free(r) };
        }
    });
}

/// `RSA_bits`: size of the modulus in bits (0 without modulus; OpenSSL
/// dereferences a null modulus).
///
/// # Safety
///
/// `r`: null or a valid `RSA`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_bits(r: *const Rsa) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded.
        match unsafe { rsa(r) }.and_then(|x| x.n.as_ref()) {
            // SAFETY: owned, live `BIGNUM`.
            Some(n) => unsafe { crate::bn::BN_num_bits(n.as_ptr()) },
            None => 0,
        }
    })
}

/// `RSA_flags`: `RSA_FLAG_FIPS_METHOD` (the default method's flags, as
/// OpenSSL 4.0).
///
/// # Safety
///
/// `r`: null or a valid `RSA`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_flags(r: *const Rsa) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { rsa(r) }.map_or(0, |_| RSA_DEFAULT_FLAGS))
}

/// `RSA_get0_key`: `n`, `e`, `d` (owned by the object; outputs optional).
///
/// # Safety
///
/// `r`: valid `RSA`; `n`, `e`, `d`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_get0_key(
    r: *const Rsa,
    n: *mut *const Bignum,
    e: *mut *const Bignum,
    d: *mut *const Bignum,
) {
    ffi::guard((), || {
        // SAFETY: contract forwarded.
        let Some(x) = (unsafe { rsa(r) }) else {
            return;
        };
        let get = |b: &Option<OwnedBn>| {
            b.as_ref()
                .map_or(core::ptr::null(), |b| b.as_ptr().cast_const())
        };
        // SAFETY: outputs null or writable (contract).
        unsafe { ffi::set(n, get(&x.n)) };
        // SAFETY: as above.
        unsafe { ffi::set(e, get(&x.e)) };
        // SAFETY: as above.
        unsafe { ffi::set(d, get(&x.d)) };
    });
}

/// `RSA_set0_key`: takes ownership of the non-null components; `n` and
/// `e` must end up set (otherwise 0, nothing taken).
///
/// # Safety
///
/// `r`: valid `RSA`; `n`, `e`, `d`: null or `BIGNUM`s handed over.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn RSA_set0_key(
    r: *mut Rsa,
    n: *mut Bignum,
    e: *mut Bignum,
    d: *mut Bignum,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) null (gives `None`) or a live object (C contract); (b)
        // valid; (c) exclusive for the call.
        let Some(x) = (unsafe { ffi::handle_mut(r) }) else {
            return 0;
        };
        if (x.n.is_none() && n.is_null()) || (x.e.is_none() && e.is_null()) {
            return 0;
        }
        if let Some(b) = OwnedBn::adopt(n) {
            x.n = Some(b);
        }
        if let Some(b) = OwnedBn::adopt(e) {
            x.e = Some(b);
        }
        if let Some(b) = OwnedBn::adopt(d) {
            x.d = Some(b);
        }
        1
    })
}

#[cfg(test)]
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used
)]
mod tests {
    use super::*;

    #[test]
    fn components() {
        unsafe {
            let r = RSA_new();
            assert_eq!(RSA_flags(r), 0x400);
            assert_eq!(RSA_bits(r), 0);
            assert_eq!(
                RSA_set0_key(
                    r,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                0
            );
            let (n, e) = (crate::bn::BN_new(), crate::bn::BN_new());
            crate::bn::BN_set_word(n, 0xC5);
            crate::bn::BN_set_word(e, 3);
            assert_eq!(RSA_set0_key(r, n, e, core::ptr::null_mut()), 1);
            assert_eq!(RSA_bits(r), 8);
            let (mut pn, mut pe, mut pd) =
                (core::ptr::null(), core::ptr::null(), core::ptr::null());
            RSA_get0_key(r, &mut pn, &mut pe, &mut pd);
            assert_eq!(pn, n.cast_const());
            assert_eq!(pe, e.cast_const());
            assert!(pd.is_null());
            rsa_up_ref(r);
            RSA_free(r);
            assert_eq!((*r).parts().unwrap().n, vec![0xC5]);
            RSA_free(r);
        }
    }
}
