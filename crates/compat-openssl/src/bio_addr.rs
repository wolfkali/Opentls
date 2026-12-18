//! `BIO_ADDR`: socket address (IPv4, IPv6), in `struct sockaddr` format like
//! OpenSSL's union (`BIO_dgram_get_peer` writes into a caller's `struct
//! sockaddr_in`). No name resolution: host and service strings are always
//! numeric (no blocking network call, CLAUDE.md §0.1).

use crate::ffi;
use core::ffi::{c_char, c_int, c_ushort, c_void};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// `AF_UNSPEC`.
pub(crate) const AF_UNSPEC: c_int = 0;
/// `AF_INET`.
pub(crate) const AF_INET: c_int = 2;
/// `AF_INET6`.
pub(crate) const AF_INET6: c_int = 10;
/// Size of a `struct sockaddr_in`.
const SIN_LEN: usize = 16;
/// Size of a `struct sockaddr_in6`.
const SIN6_LEN: usize = 28;
/// Size of a `BIO_ADDR` (OpenSSL union: `sockaddr_un` included).
const ADDR_LEN: usize = 112;

/// `BIO_ADDR`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct BioAddr {
    /// `struct sockaddr_*` (family first, host byte order).
    raw: [u8; ADDR_LEN],
}

impl Default for BioAddr {
    fn default() -> Self {
        Self { raw: [0; ADDR_LEN] }
    }
}

impl BioAddr {
    /// Famille (`AF_*`).
    pub(crate) fn family(&self) -> c_int {
        let [a, b, ..] = self.raw;
        c_int::from(u16::from_ne_bytes([a, b]))
    }

    /// Size of the meaningful `struct sockaddr` (0: not set).
    pub(crate) fn sockaddr_len(&self) -> usize {
        match self.family() {
            AF_INET => SIN_LEN,
            AF_INET6 => SIN6_LEN,
            _ => 0,
        }
    }

    /// Bytes of the meaningful `struct sockaddr`.
    pub(crate) fn sockaddr(&self) -> &[u8] {
        self.raw.get(..self.sockaddr_len()).unwrap_or_default()
    }

    /// Address read from a `struct sockaddr` of `len` bytes (IPv4, IPv6).
    pub(crate) fn from_sockaddr(sa: &[u8]) -> Option<Self> {
        let mut a = Self::default();
        let fam = c_int::from(u16::from_ne_bytes(<[u8; 2]>::try_from(sa.get(..2)?).ok()?));
        let need = match fam {
            AF_INET => SIN_LEN,
            AF_INET6 => SIN6_LEN,
            _ => return None,
        };
        a.raw.get_mut(..need)?.copy_from_slice(sa.get(..need)?);
        Some(a)
    }

    /// Address and port.
    pub(crate) fn socket_addr(&self) -> Option<SocketAddr> {
        let r = &self.raw;
        let port = u16::from_be_bytes([*r.get(2)?, *r.get(3)?]);
        match self.family() {
            AF_INET => {
                let o: [u8; 4] = r.get(4..8)?.try_into().ok()?;
                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(o)), port))
            }
            AF_INET6 => {
                let o: [u8; 16] = r.get(8..24)?.try_into().ok()?;
                Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port))
            }
            _ => None,
        }
    }

    /// Raw address and port (network byte order) set.
    fn make(family: c_int, addr: &[u8], port_be: u16) -> Option<Self> {
        let mut a = Self::default();
        let fam = u16::try_from(family).ok()?.to_ne_bytes();
        let (len, at) = match (family, addr.len()) {
            (AF_INET, 4) => (SIN_LEN, 4),
            (AF_INET6, 16) => (SIN6_LEN, 8),
            _ => return None,
        };
        let r = a.raw.get_mut(..len)?;
        r.get_mut(..2)?.copy_from_slice(&fam);
        // Port already in network byte order (as OpenSSL).
        r.get_mut(2..4)?.copy_from_slice(&port_be.to_ne_bytes());
        r.get_mut(at..at + addr.len())?.copy_from_slice(addr);
        Some(a)
    }
}

/// `BIO_ADDR *` → `&BioAddr`.
///
/// # Safety
///
/// `p`: null or a valid address.
pub(crate) unsafe fn addr<'a>(p: *const BioAddr) -> Option<&'a BioAddr> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// `BIO_ADDR *` → `&mut BioAddr`.
///
/// # Safety
///
/// `p`: null or a valid, exclusive address.
pub(crate) unsafe fn addr_mut<'a>(p: *mut BioAddr) -> Option<&'a mut BioAddr> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// `BIO_ADDR_new`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_ADDR_new() -> *mut BioAddr {
    ffi::guard(core::ptr::null_mut(), || ffi::into_raw(BioAddr::default()))
}

/// `BIO_ADDR_free`.
///
/// # Safety
///
/// `a`: null or an address from `BIO_ADDR_new`, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_free(a: *mut BioAddr) {
    ffi::guard((), || {
        // SAFETY: (a)–(b) `a`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { ffi::free(a) };
    });
}

/// `BIO_ADDR_clear`.
///
/// # Safety
///
/// `a`: null or a valid address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_clear(a: *mut BioAddr) {
    ffi::guard((), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(a) = unsafe { addr_mut(a) } {
            *a = BioAddr::default();
        }
    });
}

/// `BIO_ADDR_family` (`AF_UNSPEC` without address).
///
/// # Safety
///
/// `a`: null or a valid address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_family(a: *const BioAddr) -> c_int {
    ffi::guard(AF_UNSPEC, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { addr(a) }.map_or(AF_UNSPEC, BioAddr::family)
    })
}

/// `BIO_ADDR_rawport`: port in network byte order.
///
/// # Safety
///
/// `a`: null or a valid address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_rawport(a: *const BioAddr) -> c_ushort {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { addr(a) }
            .and_then(BioAddr::socket_addr)
            .map_or(0, |s| s.port().to_be())
    })
}

/// `BIO_ADDR_rawaddress`: raw address (4 or 16 bytes) into `p` if non-null,
/// length into `*l`.
///
/// # Safety
///
/// `a`: null or a valid address; `p`: null or writable over 16 bytes; `l`:
/// null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_rawaddress(
    a: *const BioAddr,
    p: *mut c_void,
    l: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(sa) = (unsafe { addr(a) }).and_then(BioAddr::socket_addr) else {
            return 0;
        };
        let bytes: Vec<u8> = match sa.ip() {
            IpAddr::V4(v) => v.octets().to_vec(),
            IpAddr::V6(v) => v.octets().to_vec(),
        };
        if !p.is_null() {
            // SAFETY: `p` writable over at least 16 bytes (contract).
            unsafe { ffi::write(p.cast(), &bytes) };
        }
        // SAFETY: (a) `l`: nullness tested by `ffi::set`, unaligned write; (b)
        // writable for one value (C contract); (c) exclusive during the call.
        unsafe { ffi::set(l, bytes.len()) };
        1
    })
}

/// `BIO_ADDR_rawmake`: IPv4 (4 bytes) or IPv6 (16 bytes), port in network
/// byte order.
///
/// # Safety
///
/// `a`: null or a valid address; `where_` readable over `wherelen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_rawmake(
    a: *mut BioAddr,
    family: c_int,
    where_: *const c_void,
    wherelen: usize,
    port: c_ushort,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `addr_mut`, `bytes`.
        let (Some(a), Some(w)) = (unsafe { addr_mut(a) }, unsafe {
            ffi::bytes(where_.cast(), wherelen)
        }) else {
            return 0;
        };
        match BioAddr::make(family, w, port) {
            Some(n) => {
                *a = n;
                1
            }
            None => 0,
        }
    })
}

/// `BIO_ADDR_copy`.
///
/// # Safety
///
/// `dst`, `src`: null or valid addresses.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_copy(dst: *mut BioAddr, src: *const BioAddr) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `addr_mut`, `addr`.
        let (Some(d), Some(s)) = (unsafe { addr_mut(dst) }, unsafe { addr(src) }) else {
            return 0;
        };
        *d = *s;
        1
    })
}

/// `BIO_ADDR_dup`.
///
/// # Safety
///
/// `a`: null or a valid address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_dup(a: *const BioAddr) -> *mut BioAddr {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { addr(a) }.map_or(core::ptr::null_mut(), |a| ffi::into_raw(*a))
    })
}

/// Allocated string (`OPENSSL_free`).
fn c_string(s: &str) -> *mut c_char {
    crate::asn1::malloc_copy(s.as_bytes()).cast()
}

/// `BIO_ADDR_hostname_string`: always numeric (no resolution).
///
/// # Safety
///
/// `a`: null or a valid address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_hostname_string(
    a: *const BioAddr,
    _numeric: c_int,
) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { addr(a) }
            .and_then(BioAddr::socket_addr)
            .map_or(core::ptr::null_mut(), |s| c_string(&s.ip().to_string()))
    })
}

/// `BIO_ADDR_service_string`: port in decimal.
///
/// # Safety
///
/// `a`: null or a valid address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ADDR_service_string(
    a: *const BioAddr,
    _numeric: c_int,
) -> *mut c_char {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `a`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { addr(a) }
            .and_then(BioAddr::socket_addr)
            .map_or(core::ptr::null_mut(), |s| c_string(&s.port().to_string()))
    })
}
