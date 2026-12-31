//! `SSL_SESSION`: resumable client-side session (received ticket,
//! `tls-proto`'s `ticket` module), reference-counted.
//!
//! The resumption secret is wiped on release (`StoredSession`). A session
//! without a ticket (none received) exists, as in OpenSSL, but is not
//! resumable (`SSL_SESSION_is_resumable` = 0).
//!
//! A session built by the application (`SSL_SESSION_new`,
//! `SSL_SESSION_set1_master_key`, `SSL_SESSION_set_cipher`) carries a TLS 1.3
//! external PSK, handed over by the `SSL_CTX_set_psk_use_session_callback`
//! and `SSL_CTX_set_psk_find_session_callback` callbacks (`conn/psk.rs`):
//! 16- to 256-byte key, TLS 1.3 suite (its hash function is the PSK's),
//! neither TLS 1.2 nor 0-RTT (decisions.md §1.22).

use super::{SslCipher, cipher_of};
use crate::ffi;
use core::ffi::{CStr, c_int};
use crypto_core::secret::SecretBytes;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use tls_proto::suites::{CipherSuite, ProtocolVersion};
use tls_proto::ticket::StoredSession;

/// `SSL_SESSION`.
pub struct SslSession {
    /// References.
    refs: AtomicU32,
    /// Resumable session (ticket), if the server sent one.
    pub(crate) inner: Option<StoredSession>,
    /// Negotiated suite.
    pub(super) suite: Option<CipherSuite>,
    /// Application data.
    ex: crate::ex_data::Attached,
    /// Server verification result (`X509_V_*`), returned by
    /// `SSL_get_verify_result` after a resumption.
    pub(crate) verify_result: core::ffi::c_long,
    /// Discarded session (`ssl_clear_bad_session`: connection freed without
    /// sending `close_notify`): no longer offered for resumption.
    pub(crate) not_resumable: AtomicBool,
    /// External PSK set by the application (per-session lock: a session can be
    /// shared between threads).
    psk: Mutex<PskParts>,
    /// Identifier, dates, `sid_ctx`, server state (`session_v1.rs`).
    pub(crate) v1: super::session_v1::SessionV1,
    /// Peer raw public key (RFC 7250, `SSL_SESSION_get0_peer_rpk`).
    pub(crate) peer_rpk: super::conn::SessionRpk,
    /// `max_fragment_length` code negotiated by the connection that made
    /// the session (0: none; `SSL_SESSION_get_max_fragment_length`).
    pub(crate) max_fragment_len: core::sync::atomic::AtomicU8,
}

/// External PSK elements set on a session.
#[derive(Default)]
struct PskParts {
    /// Key (`SSL_SESSION_set1_master_key`), wiped on release.
    key: Option<SecretBytes>,
    /// Suite TLS 1.3 (`SSL_SESSION_set_cipher`).
    suite: Option<CipherSuite>,
}

impl Drop for SslSession {
    fn drop(&mut self) {
        let me: *mut Self = self;
        self.ex.release(me.cast());
    }
}

impl SslSession {
    /// Resumable: ticket received and session not discarded.
    pub(crate) fn resumable(&self) -> bool {
        (self.inner.is_some() || self.v1.is_server()) && !self.not_resumable.load(Ordering::Relaxed)
    }

    /// PSK elements (poisoned lock: recovered, the state stays consistent).
    fn psk(&self) -> std::sync::MutexGuard<'_, PskParts> {
        self.psk
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Calls `f` with the key of an external PSK session, if set.
    pub(crate) fn with_psk_key<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.psk().key.as_ref().map(|k| f(k.expose_secret()))
    }

    /// Session suite: negotiated, or set for an external PSK.
    fn suite(&self) -> Option<CipherSuite> {
        self.suite.or_else(|| self.psk().suite)
    }

    /// External PSK with identity `identity` carried by this session (key and
    /// TLS 1.3 suite set), or the reason for rejection.
    pub(crate) fn external_psk(
        &self,
        identity: &[u8],
    ) -> Result<tls_proto::psk::ExternalPsk, &'static str> {
        let p = self.psk();
        let key = p
            .key
            .as_ref()
            .ok_or("PSK session without a key (SSL_SESSION_set1_master_key)")?;
        let suite = p
            .suite
            .ok_or("PSK session without a suite (SSL_SESSION_set_cipher)")?;
        tls_proto::psk::ExternalPsk::new(identity, key.expose_secret(), suite.hash()).map_err(|e| {
            match e {
                tls_proto::Error::InvalidConfig(why) => why,
                _ => "external PSK refused",
            }
        })
    }
}

/// New session (one reference).
pub(crate) fn new_session(
    inner: Option<StoredSession>,
    suite: Option<CipherSuite>,
    verify_result: core::ffi::c_long,
) -> *mut SslSession {
    let v1 = super::session_v1::SessionV1::new(inner.as_ref());
    let p = ffi::into_raw(SslSession {
        v1,
        refs: AtomicU32::new(1),
        inner,
        suite,
        ex: crate::ex_data::Attached::empty(crate::ex_data::CLASS_SSL_SESSION),
        verify_result,
        not_resumable: AtomicBool::new(false),
        psk: Mutex::new(PskParts::default()),
        peer_rpk: super::conn::SessionRpk::default(),
        max_fragment_len: core::sync::atomic::AtomicU8::new(0),
    });
    // SAFETY: fresh session; application `new_func` callbacks.
    if let Some(r) = unsafe { p.as_mut() } {
        r.ex.created(p.cast());
    }
    p
}

/// `SSL_SESSION *` → `&SslSession`.
///
/// # Safety
///
/// `p`: null or a valid session.
pub(crate) unsafe fn session<'a>(p: *const SslSession) -> Option<&'a SslSession> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) shared borrow, no write to it during the call.
    unsafe { ffi::handle(p) }
}

/// `SSL_SESSION_free` (on the last reference).
///
/// # Safety
///
/// `s`: null or a valid session, no longer used by the caller.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_free")]
pub unsafe extern "C" fn SSL_SESSION_free(s: *mut SslSession) {
    ffi::guard((), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(r) = (unsafe { session(s) }) else {
            return;
        };
        if r.refs.fetch_sub(1, Ordering::AcqRel) == 1 {
            // SAFETY: last reference: ownership taken back.
            unsafe { ffi::free(s) };
        }
    });
}

/// `SSL_SESSION_up_ref`.
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_up_ref")]
pub unsafe extern "C" fn SSL_SESSION_up_ref(s: *mut SslSession) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(unsafe { session(s) }.is_some_and(|r| {
            r.refs.fetch_add(1, Ordering::Relaxed);
            true
        }))
    })
}

/// `SSL_SESSION_is_resumable`.
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_is_resumable")]
pub unsafe extern "C" fn SSL_SESSION_is_resumable(s: *const SslSession) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(unsafe { session(s) }.is_some_and(SslSession::resumable))
    })
}

/// `SSL_SESSION_get_protocol_version`.
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_protocol_version")]
pub unsafe extern "C" fn SSL_SESSION_get_protocol_version(s: *const SslSession) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        match unsafe { session(s) }
            .and_then(SslSession::suite)
            .map(CipherSuite::version)
        {
            Some(ProtocolVersion::Tls13) => 0x0304,
            Some(ProtocolVersion::Tls12) => 0x0303,
            None => 0,
        }
    })
}

/// `SSL_SESSION_get0_cipher`.
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get0_cipher")]
pub unsafe extern "C" fn SSL_SESSION_get0_cipher(s: *const SslSession) -> *const SslCipher {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { session(s) }
            .and_then(SslSession::suite)
            .map_or(core::ptr::null(), cipher_of)
    })
}

/// `SSL_SESSION_set_ex_data`.
///
/// # Safety
///
/// `s`: null or a valid session, with no concurrent access.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_set_ex_data")]
pub unsafe extern "C" fn SSL_SESSION_set_ex_data(
    s: *mut SslSession,
    idx: core::ffi::c_int,
    v: *mut core::ffi::c_void,
) -> core::ffi::c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { s.as_mut() }.map_or(0, |r| r.ex.set(idx, v))
    })
}

/// `SSL_SESSION_get_ex_data`.
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_ex_data")]
pub unsafe extern "C" fn SSL_SESSION_get_ex_data(
    s: *const SslSession,
    idx: core::ffi::c_int,
) -> *mut core::ffi::c_void {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { session(s) }.map_or(core::ptr::null_mut(), |r| r.ex.get(idx))
    })
}

// ---------------------------------------------------------------------------
// Serialization (`i2d`, `d2i`, PEM): OpenSSL's `SSL_SESSION` format
// (`tls_proto::ticket`, `StoredSession::to_der`).
// ---------------------------------------------------------------------------

/// PEM label of sessions.
const PEM_LABEL: &str = "SSL SESSION PARAMETERS";

/// DER of the session, or a recorded error (session without ticket: not
/// resumable, so nothing to save).
fn session_der(r: &SslSession, func: &core::ffi::CStr) -> Option<crypto_core::secret::SecretBytes> {
    if let Some(d) = r.v1.server_der() {
        return match d {
            Ok(d) => Some(d),
            Err(e) => {
                super::raise_tls(&e, func);
                None
            }
        };
    }
    let Some(inner) = r.inner.as_ref() else {
        super::raise_ssl(
            super::reason::BAD_DATA,
            func,
            Some("session without ticket: not resumable, nothing to serialize"),
        );
        return None;
    };
    match inner.to_der(r.verify_result) {
        Ok(d) => Some(d),
        Err(e) => {
            super::raise_tls(&e, func);
            None
        }
    }
}

/// New session decoded from `der`, or a recorded error.
fn session_from_der(der: &[u8], func: &core::ffi::CStr) -> *mut SslSession {
    if let Some(p) = super::session_v1::server_session_from_der(der) {
        return p;
    }
    match StoredSession::from_der(der) {
        Ok((s, verify)) => {
            let suite = s.cipher_suite();
            new_session(
                Some(s),
                Some(suite),
                core::ffi::c_long::try_from(verify).unwrap_or(0),
            )
        }
        Err(e @ tls_proto::Error::Prohibited { .. }) => {
            super::raise_tls(&e, func);
            core::ptr::null_mut()
        }
        Err(e) => {
            super::raise_ssl(super::reason::BAD_DATA, func, Some(&e.to_string()));
            core::ptr::null_mut()
        }
    }
}

/// `i2d_SSL_SESSION` (`i2d` conventions; 0 on failure).
///
/// # Safety
///
/// `s`: null or a valid session; `pp`: null or following the `i2d`
/// conventions.
#[unsafe(export_name = "opentls_libssl_i2d_SSL_SESSION")]
pub unsafe extern "C" fn i2d_SSL_SESSION(s: *const SslSession, pp: *mut *mut u8) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(r) = (unsafe { session(s) }) else {
            return 0;
        };
        let Some(der) = session_der(r, c"i2d_SSL_SESSION") else {
            return 0;
        };
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `emit_der`.
        unsafe { crate::pem::emit_der(der.expose_secret(), pp) }.max(0)
    })
}

/// Frees a session (`d2i_output` callback).
///
/// # Safety
///
/// `o`: null or a session whose reference the caller hands over.
unsafe fn free_session(o: *mut SslSession) {
    // SAFETY: (a)–(b) `o`: null or allocated by the matching constructor and
    // not yet freed (C contract); (c) ownership handed over, not used
    // afterwards.
    unsafe { SSL_SESSION_free(o) };
}

/// `d2i_SSL_SESSION`.
///
/// # Safety
///
/// `a`: null or writable; `pp`: `*pp` readable for `length` bytes.
#[unsafe(export_name = "opentls_libssl_d2i_SSL_SESSION")]
pub unsafe extern "C" fn d2i_SSL_SESSION(
    a: *mut *mut SslSession,
    pp: *mut *const u8,
    length: core::ffi::c_long,
) -> *mut SslSession {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `pp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(data) = (unsafe { crate::x509::d2i_input(pp, length) }) else {
            return core::ptr::null_mut();
        };
        let Ok(t) = formats_store::der::Reader::new(data).read_tlv() else {
            super::raise_ssl(super::reason::BAD_DATA, c"d2i_SSL_SESSION", None);
            return core::ptr::null_mut();
        };
        let p = session_from_der(t.raw, c"d2i_SSL_SESSION");
        if !p.is_null() {
            // SAFETY: (a)–(c) the pointer arguments come unchanged from this
            // function's caller: its `# Safety` contract (pointers null or
            // valid for their lengths, exclusive access for the call) covers
            // that of `d2i_output`.
            unsafe { crate::x509::d2i_output(a, pp, p, t.raw.len(), free_session) };
        }
        p
    })
}

/// `PEM_write_bio_SSL_SESSION`.
///
/// # Safety
///
/// `bp`: null or a valid BIO; `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_PEM_write_bio_SSL_SESSION")]
pub unsafe extern "C" fn PEM_write_bio_SSL_SESSION(
    bp: *mut crate::bio::Bio,
    s: *const SslSession,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(r) = (unsafe { session(s) }) else {
            return 0;
        };
        let Some(der) = session_der(r, c"PEM_write_bio_SSL_SESSION") else {
            return 0;
        };
        let Ok(pem) = formats_store::pem::encode_secret(PEM_LABEL, der.expose_secret()) else {
            return 0;
        };
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { crate::bio::bio_mut(bp) }
            .map_or(0, |b| c_int::from(b.write_all(pem.expose_secret())))
    })
}

/// `PEM_read_bio_SSL_SESSION`: first `SSL SESSION PARAMETERS` block
/// (password irrelevant: ignored).
///
/// # Safety
///
/// `bp`: null or a valid BIO; `x`: null or writable.
#[unsafe(export_name = "opentls_libssl_PEM_read_bio_SSL_SESSION")]
pub unsafe extern "C" fn PEM_read_bio_SSL_SESSION(
    bp: *mut crate::bio::Bio,
    x: *mut *mut SslSession,
    _cb: *mut core::ffi::c_void,
    _u: *mut core::ffi::c_void,
) -> *mut SslSession {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a) `bp`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(bio) = (unsafe { crate::bio::bio_mut(bp) }) else {
            return core::ptr::null_mut();
        };
        let got = bio.with_input(|input| {
            let mut rest = input;
            while let Ok((block, after)) = formats_store::pem::parse(rest) {
                let end = input.len() - after.len();
                rest = after;
                if block.label().as_str() != PEM_LABEL {
                    continue;
                }
                let p = match block.decode_secret() {
                    Ok(der) => session_from_der(der.expose_secret(), c"PEM_read_bio_SSL_SESSION"),
                    Err(_) => {
                        crate::err::raise!(crate::err::lib::PEM, 100, c"PEM_read_bio_ex");
                        core::ptr::null_mut()
                    }
                };
                return (end, p);
            }
            crate::err::raise!(
                crate::err::lib::PEM,
                108,
                c"get_name",
                &format!("Expecting: {PEM_LABEL}")
            );
            (input.len(), core::ptr::null_mut())
        });
        let p = got.unwrap_or(core::ptr::null_mut());
        if !p.is_null() && !x.is_null() {
            // SAFETY: `x` writable (contract), hence readable.
            let old = unsafe { x.read() };
            // SAFETY: old session handed over by the caller.
            unsafe { SSL_SESSION_free(old) };
            // SAFETY: `x` writable (contract).
            unsafe { x.write(p) };
        }
        p
    })
}

/// Non-owning BIO over an application `FILE *`.
fn fp_bio(fp: *mut crate::bio::CFile) -> Option<*mut crate::bio::Bio> {
    if fp.is_null() {
        return None;
    }
    // SAFETY: open application `FILE *`, not closed by the BIO
    // (`BIO_NOCLOSE`).
    let b = unsafe { crate::bio::BIO_new_fp(fp, 0) };
    (!b.is_null()).then_some(b)
}

/// `PEM_write_SSL_SESSION`.
///
/// # Safety
///
/// `fp`: null or a `FILE *` open for writing; `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_PEM_write_SSL_SESSION")]
pub unsafe extern "C" fn PEM_write_SSL_SESSION(
    fp: *mut crate::bio::CFile,
    s: *const SslSession,
) -> c_int {
    crate::ffi::guard(0, || {
        let Some(b) = fp_bio(fp) else {
            return 0;
        };
        // SAFETY: fresh BIO; contract forwarded.
        let r = unsafe { PEM_write_bio_SSL_SESSION(b, s) };
        // SAFETY: BIO owned here.
        unsafe { crate::bio::BIO_free(b) };
        r
    })
}

/// `PEM_read_SSL_SESSION`.
///
/// # Safety
///
/// `fp`: null or a `FILE *` open for reading; `x`: null or writable.
#[unsafe(export_name = "opentls_libssl_PEM_read_SSL_SESSION")]
pub unsafe extern "C" fn PEM_read_SSL_SESSION(
    fp: *mut crate::bio::CFile,
    x: *mut *mut SslSession,
    cb: *mut core::ffi::c_void,
    u: *mut core::ffi::c_void,
) -> *mut SslSession {
    crate::ffi::guard(core::ptr::null_mut(), || {
        let Some(b) = fp_bio(fp) else {
            return core::ptr::null_mut();
        };
        // SAFETY: fresh BIO; contract forwarded.
        let r = unsafe { PEM_read_bio_SSL_SESSION(b, x, cb, u) };
        // SAFETY: BIO owned here.
        unsafe { crate::bio::BIO_free(b) };
        r
    })
}

/// `SSL_SESSION_get_time` (seconds since the epoch: creation, or the
/// date set by `SSL_SESSION_set_time`; 0 for an empty session).
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_time")]
pub unsafe extern "C" fn SSL_SESSION_get_time(s: *const SslSession) -> core::ffi::c_long {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { session(s) }.map_or(0, |r| r.v1.time(r.inner.as_ref()))
    })
}

/// `SSL_SESSION_get_max_early_data`: early data (0-RTT) bytes allowed by
/// the ticket (0xffffffff for QUIC, RFC 9001 §4.6.1; 0 without ticket).
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_max_early_data")]
pub unsafe extern "C" fn SSL_SESSION_get_max_early_data(s: *const SslSession) -> u32 {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { session(s) }
            .and_then(|r| r.inner.as_ref())
            .map_or(0, StoredSession::max_early_data)
    })
}

/// `SSL_SESSION_get_timeout` (seconds).
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_timeout")]
pub unsafe extern "C" fn SSL_SESSION_get_timeout(s: *const SslSession) -> core::ffi::c_long {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { session(s) }.map_or(0, |r| r.v1.timeout(r.inner.as_ref()))
    })
}

/// `SSL_SESSION_get_ticket_lifetime_hint` (seconds).
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_get_ticket_lifetime_hint")]
pub unsafe extern "C" fn SSL_SESSION_get_ticket_lifetime_hint(
    s: *const SslSession,
) -> core::ffi::c_ulong {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { session(s) }
            .and_then(|r| r.inner.as_ref())
            .map_or(0, |i| core::ffi::c_ulong::from(i.lifetime()))
    })
}

/// `SSL_SESSION_has_ticket`.
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_has_ticket")]
pub unsafe extern "C" fn SSL_SESSION_has_ticket(s: *const SslSession) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(
            unsafe { session(s) }.is_some_and(|r| r.inner.as_ref().is_some_and(|i| i.has_ticket())),
        )
    })
}

// ---------------------------------------------------------------------------
// External PSK sessions (TLS 1.3)
// ---------------------------------------------------------------------------

/// Rejection of an out-of-policy PSK session setting, with the text.
#[track_caller]
fn psk_refused(func: &CStr, why: &str) -> c_int {
    super::raise_ssl(
        crate::err::reason::PASSED_INVALID_ARGUMENT,
        func,
        Some(&format!("OpenTLS: {why}")),
    );
    0
}

/// `SSL_SESSION_new`: empty session (one reference), to be filled for an
/// external PSK.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_new")]
pub extern "C" fn SSL_SESSION_new() -> *mut SslSession {
    ffi::guard(core::ptr::null_mut(), || new_session(None, None, 0))
}

/// `SSL_SESSION_set1_master_key`: external PSK key (copied). Only keys of
/// 16 to 256 bytes are accepted (RFC 9257 §6: at least 128 bits of
/// entropy).
///
/// # Safety
///
/// `s`: null or a valid session; `key` readable for `len` bytes.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_set1_master_key")]
pub unsafe extern "C" fn SSL_SESSION_set1_master_key(
    s: *mut SslSession,
    key: *const u8,
    len: usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `session`, `bytes`.
        let (Some(r), Some(k)) = (unsafe { session(s) }, unsafe { ffi::bytes(key, len) }) else {
            return 0;
        };
        let range = tls_proto::psk::MIN_PSK_LEN..=tls_proto::psk::MAX_PSK_LEN;
        if !range.contains(&k.len()) {
            return psk_refused(
                c"SSL_SESSION_set1_master_key",
                "PSK shorter than 16 bytes or longer than 256 refused",
            );
        }
        r.psk().key = Some(SecretBytes::from_slice(k));
        1
    })
}

/// `SSL_SESSION_set_cipher`: TLS 1.3 suite of the external PSK (TLS 1.2
/// over PSK refused).
///
/// # Safety
///
/// `s`: null or a valid session; `c` null or returned by this module.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_set_cipher")]
pub unsafe extern "C" fn SSL_SESSION_set_cipher(s: *mut SslSession, c: *const SslCipher) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract forwarded (static objects of `super`).
        let (Some(r), Some(c)) = (unsafe { session(s) }, unsafe { c.as_ref() }) else {
            return 0;
        };
        if c.suite.version() != ProtocolVersion::Tls13 {
            return psk_refused(
                c"SSL_SESSION_set_cipher",
                "external PSK: TLS 1.3 suite only",
            );
        }
        r.psk().suite = Some(c.suite);
        1
    })
}

/// `SSL_SESSION_set_protocol_version`: TLS 1.3 only for an external PSK.
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_set_protocol_version")]
pub unsafe extern "C" fn SSL_SESSION_set_protocol_version(
    s: *mut SslSession,
    version: c_int,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if unsafe { session(s) }.is_none() {
            return 0;
        }
        if core::ffi::c_long::from(version) != super::TLS1_3_VERSION {
            return psk_refused(
                c"SSL_SESSION_set_protocol_version",
                "external PSK: TLS 1.3 only",
            );
        }
        1
    })
}

/// `SSL_SESSION_set_max_early_data`: no 0-RTT over external PSK; only 0 is
/// accepted.
///
/// # Safety
///
/// `s`: null or a valid session.
#[unsafe(export_name = "opentls_libssl_SSL_SESSION_set_max_early_data")]
pub unsafe extern "C" fn SSL_SESSION_set_max_early_data(s: *mut SslSession, n: u32) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        if unsafe { session(s) }.is_none() {
            return 0;
        }
        if n != 0 {
            return psk_refused(
                c"SSL_SESSION_set_max_early_data",
                "no early data on an external PSK",
            );
        }
        1
    })
}
