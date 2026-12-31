//! DTLS through the C ABI (`DTLS_method`, `DTLS_client_method`,
//! `DTLS_server_method`) on top of `tls_proto::dtls`: DTLS 1.3 (RFC 9147) by
//! default, hardened DTLS 1.2 (RFC 6347, decisions.md §1.18 and §1.20) only
//! on explicit request (`SSL_CTX_set_min_proto_version` or `max` set to
//! `DTLS1_2_VERSION`); DTLS 1.0 refused (CLAUDE.md §0.2).
//!
//! Engine: each call (`SSL_connect`, `SSL_read`...) flushes the pending
//! datagrams (one `BIO_write` per datagram), completes peer certificate
//! verification if it is pending (same verification as TLS: `X509_STORE`,
//! callback, expected name), then reads one datagram (`BIO_read`). A
//! transport with no datagram gives `SSL_ERROR_WANT_READ`; an expired
//! retransmission deadline is handled along the way, and
//! `DTLSv1_handle_timeout` / `DTLSv1_get_timeout` drive it as with OpenSSL.
//!
//! Server accepting both versions: the connection is created on the first
//! datagram, in the version of its `ClientHello`
//! (`tls_proto::dtls::client_hello_version`). *Cookie* always requested
//! (`HelloVerifyRequest` in 1.2, `HelloRetryRequest` in 1.3): protection
//! against amplification, stateless until the client comes back.
//!
//! Intentional differences: a client accepting both versions offers DTLS 1.3
//! only (no fallback to DTLS 1.2); no 0-RTT, ECH or renegotiation in DTLS;
//! MTU set by `SSL_set_mtu` / `DTLS_set_link_mtu` (1200 by default), not
//! queried from the BIO; `DTLS_set_timer_cb` accepted with no effect
//! (`tls-proto` timeouts: 1 s doubled up to 60 s).

use super::{
    CB_HANDSHAKE_DONE, CB_HANDSHAKE_START, ERROR_NONE, ERROR_SSL, ERROR_ZERO_RETURN, Goal, Inner,
    IoOutcome, PURPOSE_SSL_CLIENT, PURPOSE_SSL_SERVER, Ssl, Stop, new_session, outer, ssl_ref,
};
use crate::bio_addr::BioAddr;
use crate::ffi;
use crate::ssl::{Role, raise_ssl, raise_tls, reason};
use core::ffi::{CStr, c_int, c_long, c_void};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;
use tls_proto::Error;
use tls_proto::dtls::{DtlsConfig, DtlsConnection, DtlsVersion, client_hello_version};
use tls_proto::step::PendingOperation;
use tls_proto::suites::ProtocolVersion;

/// `DTLS1_2_VERSION`.
pub(crate) const DTLS1_2_VERSION: c_long = 0xfefd;
/// DTLS 1.3 (no constant in OpenSSL 4.0; protocol value).
pub(crate) const DTLS1_3_VERSION: c_long = 0xfefc;

/// `SSL_CTRL_SET_MTU`.
const CTRL_SET_MTU: c_int = 17;
/// `DTLS_CTRL_GET_TIMEOUT`.
const CTRL_GET_TIMEOUT: c_int = 73;
/// `DTLS_CTRL_HANDLE_TIMEOUT`.
const CTRL_HANDLE_TIMEOUT: c_int = 74;
/// `DTLS_CTRL_SET_LINK_MTU`.
const CTRL_SET_LINK_MTU: c_int = 120;
/// `DTLS_CTRL_GET_LINK_MIN_MTU`.
const CTRL_GET_LINK_MIN_MTU: c_int = 121;

/// Default MTU (whole DTLS datagram).
const DEFAULT_MTU: usize = 1200;
/// Smallest accepted MTU.
const MIN_MTU: usize = 256;
/// IP and UDP headers removed from a link MTU (IPv4).
const LINK_OVERHEAD: usize = 28;
/// Largest datagram read.
const MAX_DATAGRAM: usize = 65_535;
/// Maximum datagrams pending transmission (anti-DoS).
const MAX_QUEUED: usize = 256;

/// DTLS state of a connection.
pub(super) struct Dtls {
    /// Connection (server: created on the first datagram).
    conn: Option<Box<DtlsConnection>>,
    /// Handshake started (`SSL_do_handshake`...).
    started: bool,
    /// MTU (0: default).
    mtu: usize,
    /// Datagrams produced but not yet accepted by the BIO.
    out: VecDeque<Vec<u8>>,
    /// Application data of a datagram being read.
    rx: Vec<u8>,
}

impl Dtls {
    /// Fresh state.
    pub(super) const fn new() -> Self {
        Self {
            conn: None,
            started: false,
            mtu: 0,
            out: VecDeque::new(),
            rx: Vec::new(),
        }
    }

    /// MTU effective.
    fn mtu(&self) -> usize {
        if self.mtu == 0 { DEFAULT_MTU } else { self.mtu }
    }

    /// `tls-proto` DTLS parameters.
    fn config(&self, version: DtlsVersion) -> DtlsConfig {
        DtlsConfig {
            version,
            mtu: self.mtu(),
            cookie: true,
            ..DtlsConfig::default()
        }
    }
}

/// `SSL_ctrl` command handled by this module?
pub(super) const fn is_dtls_ctrl(cmd: c_int) -> bool {
    matches!(
        cmd,
        CTRL_SET_MTU
            | CTRL_GET_TIMEOUT
            | CTRL_HANDLE_TIMEOUT
            | CTRL_SET_LINK_MTU
            | CTRL_GET_LINK_MIN_MTU
    )
}

/// `struct timeval` (Linux).
#[repr(C)]
struct Timeval {
    /// Secondes.
    tv_sec: i64,
    /// Microseconds.
    tv_usec: i64,
}

impl Inner {
    /// DTLS connection established or in progress.
    pub(super) fn dtls_conn(&self) -> Option<&DtlsConnection> {
        self.dtls.as_ref().and_then(|d| d.conn.as_deref())
    }

    /// DTLS connection, mutable.
    pub(super) fn dtls_conn_mut(&mut self) -> Option<&mut DtlsConnection> {
        self.dtls.as_mut().and_then(|d| d.conn.as_deref_mut())
    }

    /// DTLS versions allowed (1.3, 1.2) according to the requested bounds.
    fn dtls_allowed(&self) -> (bool, bool) {
        let (min, max) = (self.s.min, self.s.max);
        // DTLS 1.2: only on explicit request (bound set to DTLS1_2).
        let v13 = max != DTLS1_2_VERSION;
        let v12 = (min == DTLS1_2_VERSION || max == DTLS1_2_VERSION) && min != DTLS1_3_VERSION;
        (v13, v12)
    }

    /// TLS version of the DTLS connection (negotiated, otherwise the first
    /// allowed).
    pub(super) fn dtls_tls_version(&self) -> Option<ProtocolVersion> {
        if let Some(c) = self.dtls_conn() {
            return Some(match c.version() {
                DtlsVersion::Dtls13 => ProtocolVersion::Tls13,
                DtlsVersion::Dtls12 => ProtocolVersion::Tls12,
            });
        }
        match self.dtls_allowed() {
            (true, _) => Some(ProtocolVersion::Tls13),
            (false, true) => Some(ProtocolVersion::Tls12),
            (false, false) => None,
        }
    }

    /// Handshake start: client, connection created; server, connection created
    /// on the first datagram. `false` after a recorded error.
    pub(super) fn dtls_start(&mut self) -> bool {
        if self.dtls.as_ref().is_some_and(|d| d.started) {
            return true;
        }
        let (v13, v12) = self.dtls_allowed();
        if !v13 && !v12 {
            raise_ssl(
                reason::NO_PROTOCOLS_AVAILABLE,
                c"ssl_choose_client_version",
                None,
            );
            return false;
        }
        let role = self.sh().role.get();
        if role == Role::Client && super::custom_ext::refuse_client(self.sh().orig_ctx) {
            return false;
        }
        let certified = self.certified();
        if role == Role::Server && certified.is_none() && !self.s.psk.server_side() {
            raise_ssl(reason::NO_CERTIFICATE_ASSIGNED, c"tls_choose_sigalg", None);
            return false;
        }
        let r = match role {
            Role::Client => {
                let version = if v13 {
                    DtlsVersion::Dtls13
                } else {
                    DtlsVersion::Dtls12
                };
                let psk = match self.client_psk() {
                    Ok(p) => p,
                    Err(()) => return false,
                };
                self.events.push((CB_HANDSHAKE_START, 1));
                self.dtls_client(version, certified, psk)
            }
            Role::Server => {
                self.events.push((CB_HANDSHAKE_START, 1));
                Ok(())
            }
            Role::Any => {
                raise_ssl(reason::CONNECTION_TYPE_NOT_SET, c"SSL_do_handshake", None);
                return false;
            }
        };
        match r {
            Ok(()) => {
                if let Some(d) = self.dtls.as_mut() {
                    d.started = true;
                }
                true
            }
            Err(e) => {
                start_error(&e);
                false
            }
        }
    }

    /// Creates the client connection.
    fn dtls_client(
        &mut self,
        version: DtlsVersion,
        certified: Option<Arc<tls_proto::sign::CertifiedKey>>,
        psk: Option<tls_proto::psk::ExternalPsk>,
    ) -> Result<(), Error> {
        let versions = [tls_version(version)];
        let suites = super::late::suites_for(&self.s, &versions);
        let cfg = Arc::new(self.client_config(&versions, &suites, certified, psk)?);
        let host = self
            .host
            .as_ref()
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let session = self.session_to_resume();
        let dtls = self
            .dtls
            .as_ref()
            .map(|d| d.config(version))
            .unwrap_or_default();
        let c = DtlsConnection::client(cfg, &host, dtls, session, Instant::now())?;
        if let Some(d) = self.dtls.as_mut() {
            d.conn = Some(Box::new(c));
        }
        Ok(())
    }

    /// Server: creates the connection on the first datagram.
    fn dtls_server(&mut self, first: &[u8]) -> Result<(), Error> {
        let (v13, v12) = self.dtls_allowed();
        let version = match (v13, v12) {
            (true, true) => client_hello_version(first).unwrap_or(DtlsVersion::Dtls13),
            (true, false) => DtlsVersion::Dtls13,
            _ => DtlsVersion::Dtls12,
        };
        let versions = [tls_version(version)];
        let suites = super::late::suites_for(&self.s, &versions);
        let certified = self.certified();
        let cfg = Arc::new(self.server_config(&versions, &suites, certified)?);
        let dtls = self
            .dtls
            .as_ref()
            .map(|d| d.config(version))
            .unwrap_or_default();
        let c = DtlsConnection::server(cfg, dtls, Instant::now())?;
        if let Some(d) = self.dtls.as_mut() {
            d.conn = Some(Box::new(c));
        }
        Ok(())
    }

    /// Sends the pending datagrams.
    fn dtls_flush(&mut self) -> Result<(), Stop> {
        let now = Instant::now();
        let Some(d) = self.dtls.as_mut() else {
            return Ok(());
        };
        if let Some(c) = d.conn.as_mut() {
            let mut buf = Vec::new();
            while d.out.len() < MAX_QUEUED && c.poll_transmit(now, &mut buf).is_some() {
                d.out.push_back(core::mem::take(&mut buf));
            }
        }
        while let Some(dg) = d.out.front() {
            match self.wio.write(dg) {
                IoOutcome::Done(n) if n == dg.len() => {
                    d.out.pop_front();
                }
                // Datagram partially accepted: lost (UDP), carry on.
                IoOutcome::Done(n) if n > 0 => {
                    d.out.pop_front();
                }
                IoOutcome::Done(_) => return Err(Stop::Syscall(0)),
                IoOutcome::WouldBlock => return Err(Stop::WantWrite),
                IoOutcome::Failed(e) => return Err(Stop::Syscall(e)),
            }
        }
        Ok(())
    }

    /// Completes peer certificate verification if pending; `true` if an
    /// operation was completed.
    fn dtls_pending(&mut self, func: &CStr) -> Result<bool, Stop> {
        let job = match self.dtls_conn().and_then(DtlsConnection::pending_operation) {
            None => return Ok(false),
            Some(PendingOperation::VerifyServerRawPublicKey { spki, .. }) => (
                super::rpk::Job::Rpk(spki.to_vec()),
                Vec::new(),
                Vec::new(),
                PURPOSE_SSL_SERVER,
            ),
            Some(PendingOperation::VerifyClientRawPublicKey { spki }) => (
                super::rpk::Job::Rpk(spki.to_vec()),
                Vec::new(),
                Vec::new(),
                PURPOSE_SSL_CLIENT,
            ),
            Some(PendingOperation::VerifyServerCertificate {
                end_entity,
                intermediates,
                ocsp_response,
                ..
            }) => {
                self.keep_stapled(ocsp_response);
                (
                    super::rpk::Job::Chain,
                    end_entity.to_vec(),
                    intermediates.iter().map(|d| d.to_vec()).collect::<Vec<_>>(),
                    PURPOSE_SSL_SERVER,
                )
            }
            Some(PendingOperation::VerifyClientCertificate {
                end_entity,
                intermediates,
            }) => (
                super::rpk::Job::Chain,
                end_entity.to_vec(),
                intermediates.iter().map(|d| d.to_vec()).collect::<Vec<_>>(),
                PURPOSE_SSL_CLIENT,
            ),
            Some(_) => return Err(self.dtls_fatal(&Error::internal("unexpected operation"), func)),
        };
        let completion = match &job.0 {
            super::rpk::Job::Rpk(spki) => self.verify_peer_rpk(spki, job.3),
            super::rpk::Job::Chain => self.verify_peer(&job.1, &job.2, job.3),
        };
        let completion = self.defer_for_status(completion)?;
        let r = self
            .dtls
            .as_mut()
            .and_then(|d| d.conn.as_mut())
            .map_or(Ok(()), |c| c.complete_operation(Instant::now(), completion));
        match r {
            Ok(()) => Ok(true),
            Err(e) => Err(self.dtls_fatal(&e, func)),
        }
    }

    /// Fatal error: recorded (unless verification already reported it),
    /// alert sent best effort.
    pub(super) fn dtls_fatal(&mut self, e: &Error, func: &CStr) -> Stop {
        if !core::mem::take(&mut self.verify_reported) {
            raise_tls(e, func);
        }
        let _ = self.dtls_flush();
        Stop::Fatal
    }

    /// Advances the connection up to `goal`.
    fn dtls_drive(&mut self, goal: Goal, func: &CStr) -> Result<(), Stop> {
        loop {
            self.dtls_flush()?;
            if self.dtls_pending(func)? {
                continue;
            }
            if let Some(e) = self.dtls_conn().and_then(|c| c.error().copied()) {
                return Err(self.dtls_fatal(&e, func));
            }
            let done = self.dtls.as_mut().is_some_and(|d| {
                let rx = !d.rx.is_empty();
                d.conn.as_mut().is_some_and(|c| match goal {
                    Goal::Handshake => c.is_established(),
                    Goal::Read => {
                        if !rx
                            && c.is_established()
                            && let Some(data) = c.recv_datagram()
                        {
                            d.rx = data;
                        }
                        !d.rx.is_empty() || c.peer_has_closed()
                    }
                    Goal::Shutdown => {
                        while c.recv_datagram().is_some() {}
                        c.peer_has_closed()
                    }
                })
            });
            if done {
                self.collect_dtls_sessions();
                return Ok(());
            }
            let mut buf = vec![0u8; MAX_DATAGRAM];
            match self.rio.read(&mut buf) {
                IoOutcome::Done(0) => return Err(Stop::Eof),
                IoOutcome::Done(n) => {
                    let dg = buf.get(..n).unwrap_or_default();
                    if self.dtls_conn().is_none()
                        && self.sh().role.get() == Role::Server
                        && let Err(e) = self.dtls_server(dg)
                    {
                        start_error(&e);
                        return Err(Stop::Fatal);
                    }
                    self.lend_settings();
                    if let Some(c) = self.dtls.as_mut().and_then(|d| d.conn.as_mut()) {
                        c.recv(Instant::now(), dg);
                    }
                    self.take_settings();
                    self.collect_dtls_sessions();
                }
                IoOutcome::WouldBlock => {
                    // Deadline expired: retransmit, then retry; otherwise wait for
                    // the peer.
                    let now = Instant::now();
                    let c = self.dtls.as_mut().and_then(|d| d.conn.as_mut());
                    match c {
                        Some(c) if c.timeout().is_some_and(|t| t <= now) => c.handle_timeout(now),
                        _ => return Err(Stop::WantRead),
                    }
                }
                IoOutcome::Failed(e) => return Err(Stop::Syscall(e)),
            }
        }
    }

    /// Received sessions (client): the most recent becomes the connection's
    /// session.
    fn collect_dtls_sessions(&mut self) {
        let suite = self.cipher_suite();
        let latest = self
            .dtls
            .as_mut()
            .and_then(|d| d.conn.as_mut())
            .and_then(|c| c.take_sessions().pop());
        if let Some(latest) = latest {
            let old = core::mem::replace(
                &mut self.session,
                new_session(Some(latest), suite, self.verify_result),
            );
            // SAFETY: reference held by the connection until now.
            unsafe { super::super::session::SSL_SESSION_free(old) };
        }
    }

    /// `SSL_do_handshake` in DTLS.
    pub(super) fn dtls_handshake(&mut self, func: &CStr) -> c_int {
        if !self.dtls_start() {
            self.last_error = ERROR_SSL;
            return -1;
        }
        match self.dtls_drive(Goal::Handshake, func) {
            Ok(()) => {
                self.last_error = ERROR_NONE;
                if !core::mem::replace(&mut self.handshake_done, true) {
                    if self.resumed() && self.sh().role.get() == Role::Client {
                        self.verify_result = self.resume_verify;
                        if self.session.is_null()
                            && let Some(offer) = self.resume_offer.take()
                        {
                            self.session =
                                new_session(Some(offer), self.cipher_suite(), self.verify_result);
                        }
                    }
                    // Negotiated max_fragment_length (RFC 6066 §4), as in
                    // TLS.
                    let mfl = self.negotiated_mfl();
                    crate::ssl::mfl::stamp(self.session, mfl);
                    crate::ssl::mfl::stamp(self.sh().v1.session(), mfl);
                    self.resume_offer = None;
                    self.events.push((CB_HANDSHAKE_DONE, 1));
                }
                1
            }
            Err(s) => self.stop(s, func),
        }
    }

    /// DTLS `SSL_read`: data of one datagram (the rest on the next call).
    pub(super) fn dtls_read(&mut self, buf: &mut [u8], peek: bool) -> Result<usize, c_int> {
        let func = c"ssl3_read_bytes";
        if !self.dtls_conn().is_some_and(DtlsConnection::is_established) {
            let r = self.dtls_handshake(func);
            if r <= 0 {
                return Err(r);
            }
        }
        if let Err(s) = self.dtls_drive(Goal::Read, func) {
            return Err(self.stop(s, func));
        }
        let Some(d) = self.dtls.as_mut() else {
            return Err(-1);
        };
        if d.rx.is_empty() {
            // `close_notify` received.
            self.last_error = ERROR_ZERO_RETURN;
            return Err(0);
        }
        let n = buf.len().min(d.rx.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), d.rx.get(..n)) {
            dst.copy_from_slice(src);
        }
        if !peek {
            d.rx.drain(..n);
        }
        self.last_error = ERROR_NONE;
        Ok(n)
    }

    /// DTLS `SSL_write`: one record, one datagram.
    pub(super) fn dtls_write(&mut self, data: &[u8]) -> Result<usize, c_int> {
        let func = c"dtls1_write_bytes";
        if !self.dtls_conn().is_some_and(DtlsConnection::is_established) {
            let r = self.dtls_handshake(func);
            if r <= 0 {
                return Err(r);
            }
        }
        if self.sent_shutdown {
            raise_ssl(reason::PROTOCOL_IS_SHUTDOWN, func, None);
            self.last_error = ERROR_SSL;
            return Err(-1);
        }
        let sent = self
            .dtls
            .as_mut()
            .and_then(|d| d.conn.as_mut())
            .map_or(Err(Error::internal("missing connection")), |c| c.send(data));
        if let Err(e) = sent {
            let s = self.dtls_fatal(&e, func);
            return Err(self.stop(s, func));
        }
        match self.dtls_flush() {
            Ok(()) => {
                self.last_error = ERROR_NONE;
                Ok(data.len())
            }
            // Datagram kept: sent on the next call.
            Err(Stop::WantWrite) => {
                self.last_error = ERROR_NONE;
                Ok(data.len())
            }
            Err(s) => Err(self.stop(s, func)),
        }
    }

    /// `SSL_shutdown` in DTLS.
    pub(super) fn dtls_shutdown(&mut self) -> c_int {
        let func = c"SSL_shutdown";
        if self.dtls_conn().is_none() {
            return 1;
        }
        if !self.sent_shutdown {
            if let Some(c) = self.dtls.as_mut().and_then(|d| d.conn.as_mut()) {
                c.close();
            }
            self.sent_shutdown = true;
            if let Err(s) = self.dtls_flush() {
                return self.stop(s, func);
            }
            self.last_error = ERROR_NONE;
            return c_int::from(self.received_shutdown());
        }
        match self.dtls_drive(Goal::Shutdown, func) {
            Ok(()) => {
                self.last_error = ERROR_NONE;
                1
            }
            Err(s) => self.stop(s, func),
        }
    }

    /// `DTLSv1_listen`: 1 when a `ClientHello` with a valid *cookie* is
    /// retained (client address in `client`), 0 if it must wait
    /// (`SSL_ERROR_WANT_READ`), -1 on error.
    fn dtls_listen(&mut self, client: *mut BioAddr) -> c_int {
        let func = c"DTLSv1_listen";
        if !self.dtls_start() {
            self.last_error = ERROR_SSL;
            return -1;
        }
        loop {
            match self.dtls_flush() {
                Ok(()) | Err(Stop::WantWrite) => {}
                Err(s) => return self.stop(s, func),
            }
            if self.dtls_conn().is_some_and(DtlsConnection::hello_accepted) {
                if let super::Io::Bio(b) = self.rio
                    && !client.is_null()
                {
                    // SAFETY: BIO held by the connection; `client`: writable
                    // `BIO_ADDR` (contract).
                    unsafe { crate::bio::BIO_ctrl(b, 46, 0, client.cast()) };
                }
                self.last_error = ERROR_NONE;
                return 1;
            }
            let mut buf = vec![0u8; MAX_DATAGRAM];
            match self.rio.read(&mut buf) {
                IoOutcome::Done(0) => {}
                IoOutcome::Done(n) => {
                    let dg = buf.get(..n).unwrap_or_default();
                    if self.dtls_conn().is_none()
                        && let Err(e) = self.dtls_server(dg)
                    {
                        start_error(&e);
                        self.last_error = ERROR_SSL;
                        return -1;
                    }
                    self.lend_settings();
                    if let Some(c) = self.dtls_conn_mut() {
                        c.recv(Instant::now(), dg);
                    }
                    self.take_settings();
                    if let Some(e) = self.dtls_conn().and_then(|c| c.error().copied()) {
                        let s = self.dtls_fatal(&e, func);
                        return self.stop(s, func);
                    }
                }
                IoOutcome::WouldBlock => {
                    // Like OpenSSL: 0, `SSL_get_error` returns SYSCALL.
                    self.last_error = super::ERROR_SYSCALL;
                    return 0;
                }
                IoOutcome::Failed(e) => return self.stop(Stop::Syscall(e), func),
            }
        }
    }

    /// Application data read and not yet returned.
    pub(super) fn dtls_pending_bytes(&self) -> usize {
        self.dtls.as_ref().map_or(0, |d| d.rx.len())
    }

    /// `SSL_ctrl` for DTLS commands.
    ///
    /// # Safety
    ///
    /// `parg`: writable `struct timeval *` for `DTLSv1_get_timeout`.
    pub(super) unsafe fn dtls_ctrl(
        &mut self,
        cmd: c_int,
        larg: c_long,
        parg: *mut c_void,
    ) -> c_long {
        let now = Instant::now();
        match cmd {
            CTRL_SET_MTU | CTRL_SET_LINK_MTU => {
                let mut mtu = usize::try_from(larg).unwrap_or(0);
                if cmd == CTRL_SET_LINK_MTU {
                    mtu = mtu.saturating_sub(LINK_OVERHEAD);
                }
                if mtu < MIN_MTU {
                    return 0;
                }
                if let Some(d) = self.dtls.as_mut() {
                    d.mtu = mtu.min(MAX_DATAGRAM);
                }
                // Like OpenSSL: `SSL_set_mtu` returns the MTU set.
                if cmd == CTRL_SET_MTU { larg } else { 1 }
            }
            CTRL_GET_LINK_MIN_MTU => c_long::try_from(MIN_MTU + LINK_OVERHEAD).unwrap_or(0),
            CTRL_GET_TIMEOUT => {
                let Some(t) = self.dtls_conn().and_then(DtlsConnection::timeout) else {
                    return 0;
                };
                let left = t.saturating_duration_since(now);
                if !parg.is_null() {
                    let tv = Timeval {
                        tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                        tv_usec: i64::from(left.subsec_micros()),
                    };
                    // SAFETY: writable `struct timeval *` (`DTLSv1_get_timeout` contract);
                    // unaligned write tolerated.
                    unsafe { parg.cast::<Timeval>().write_unaligned(tv) };
                }
                1
            }
            CTRL_HANDLE_TIMEOUT => {
                let expired = self
                    .dtls
                    .as_mut()
                    .and_then(|d| d.conn.as_mut())
                    .is_some_and(|c| {
                        let due = c.timeout().is_some_and(|t| t <= now);
                        if due {
                            c.handle_timeout(now);
                        }
                        due
                    });
                if !expired {
                    return 0;
                }
                match self.dtls_flush() {
                    Ok(()) | Err(Stop::WantWrite) => 1,
                    Err(_) => -1,
                }
            }
            _ => 0,
        }
    }

    /// Payload per datagram (`DTLS_get_data_mtu`): MTU minus the record header
    /// and the AEAD expansion.
    fn dtls_data_mtu(&self) -> usize {
        let mtu = self.dtls.as_ref().map_or(DEFAULT_MTU, |d| d.mtu());
        // Header (13 bytes in 1.2, 5 in 1.3), AEAD tag (16), explicit nonce /
        // inner type (8 at most).
        mtu.saturating_sub(13 + 16 + 8)
    }
}

/// TLS handshake version of a DTLS version.
const fn tls_version(v: DtlsVersion) -> ProtocolVersion {
    match v {
        DtlsVersion::Dtls13 => ProtocolVersion::Tls13,
        DtlsVersion::Dtls12 => ProtocolVersion::Tls12,
    }
}

/// Connection creation error.
fn start_error(e: &Error) {
    match e {
        Error::InvalidConfig(why) => {
            raise_ssl(reason::NO_CIPHERS_AVAILABLE, c"SSL_do_handshake", Some(why));
        }
        e => raise_tls(e, c"SSL_do_handshake"),
    }
}

/// `SSL_is_dtls`.
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_SSL_is_dtls")]
pub unsafe extern "C" fn SSL_is_dtls(s: *const Ssl) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        c_int::from(
            unsafe { outer(s) }
                .is_some_and(|o| o.inner.try_borrow().is_ok_and(|x| x.dtls.is_some())),
        )
    })
}

/// `DTLS_get_data_mtu`: application data per datagram (0 outside DTLS).
///
/// # Safety
///
/// `s`: null or a valid connection.
#[unsafe(export_name = "opentls_libssl_DTLS_get_data_mtu")]
pub unsafe extern "C" fn DTLS_get_data_mtu(s: *const Ssl) -> usize {
    ffi::guard(0, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        unsafe { ssl_ref(s) }
            .filter(|x| x.dtls.is_some())
            .map_or(0, |x| x.dtls_data_mtu())
    })
}

/// `DTLSv1_listen`: statelessly waits for a `ClientHello` with a valid
/// *cookie* (the *cookie* is requested by `HelloVerifyRequest` in DTLS 1.2,
/// `HelloRetryRequest` in DTLS 1.3); the application then continues with
/// `SSL_accept`.
///
/// # Safety
///
/// `s`: null or a valid connection; `client`: null or a writable
/// `BIO_ADDR`.
#[unsafe(export_name = "opentls_libssl_DTLSv1_listen")]
pub unsafe extern "C" fn DTLSv1_listen(s: *mut Ssl, client: *mut BioAddr) -> c_int {
    ffi::guard(-1, || {
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) shared borrow, no write to it during the call.
        let Some(o) = (unsafe { outer(s) }) else {
            return -1;
        };
        // Like OpenSSL: server connection.
        match o.sh.role.get() {
            Role::Client => {
                raise_ssl(
                    crate::err::reason::SHOULD_NOT_HAVE_BEEN_CALLED,
                    c"DTLSv1_listen",
                    None,
                );
                return -1;
            }
            Role::Any => o.sh.role.set(Role::Server),
            Role::Server => {}
        }
        // SAFETY: (a) `s`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(mut x) = (unsafe { super::ssl_mut(s) }) else {
            return -1;
        };
        if x.dtls.is_none() {
            raise_ssl(
                reason::UNSUPPORTED_PROTOCOL,
                c"DTLSv1_listen",
                Some("OpenTLS: DTLSv1_listen requires a DTLS method"),
            );
            return -1;
        }
        let r = x.dtls_listen(client);
        drop(x);
        // SAFETY: contract forwarded (state released).
        unsafe { super::fire_events(s) };
        r
    })
}

/// *Cookie* generation callback (`SSL_CTX_set_cookie_generate_cb`).
pub(crate) type CookieGenCb =
    Option<unsafe extern "C" fn(*mut Ssl, *mut u8, *mut core::ffi::c_uint) -> c_int>;
/// *Cookie* verification callback.
pub(crate) type CookieVerifyCb =
    Option<unsafe extern "C" fn(*mut Ssl, *const u8, core::ffi::c_uint) -> c_int>;

/// `SSL_CTX_set_cookie_generate_cb`: accepted with no effect (*cookies*
/// computed by `tls-proto`: HMAC-SHA-256 under a per-connection key,
/// stateless).
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_cookie_generate_cb")]
pub extern "C" fn SSL_CTX_set_cookie_generate_cb(
    _c: *mut crate::ssl::ctx::SslCtx,
    _cb: CookieGenCb,
) {
    ffi::guard((), || {});
}

/// `SSL_CTX_set_cookie_verify_cb`: accepted with no effect (see
/// [`SSL_CTX_set_cookie_generate_cb`]).
#[unsafe(export_name = "opentls_libssl_SSL_CTX_set_cookie_verify_cb")]
pub extern "C" fn SSL_CTX_set_cookie_verify_cb(
    _c: *mut crate::ssl::ctx::SslCtx,
    _cb: CookieVerifyCb,
) {
    ffi::guard((), || {});
}

/// Timer callback (`DTLS_timer_cb`).
pub(crate) type TimerCb =
    Option<unsafe extern "C" fn(*mut Ssl, core::ffi::c_uint) -> core::ffi::c_uint>;

/// `DTLS_set_timer_cb`: accepted with no effect (`tls-proto` retransmission
/// timeouts, 1 s doubled up to 60 s).
#[unsafe(export_name = "opentls_libssl_DTLS_set_timer_cb")]
pub extern "C" fn DTLS_set_timer_cb(_s: *mut Ssl, _cb: TimerCb) {
    ffi::guard((), || {});
}
