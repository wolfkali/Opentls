//! `BIO` input / output: memory (`BIO_s_mem`, `BIO_s_secmem`,
//! `BIO_new_mem_buf`), file (`BIO_s_file`, `BIO_new_file`, `BIO_new_fp`),
//! descriptor (`BIO_s_socket`, `BIO_new_socket`, `BIO_s_fd`, `BIO_new_fd`)
//! and in-memory datagram pair (`BIO_new_bio_dgram_pair`, DTLS transport for
//! tests and for applications that route their own datagrams).
//!
//! Reproduces OpenSSL 4.0.3 behaviour (`crypto/bio/bio_lib.c`, `bss_mem.c`,
//! `bss_file.c`, `bss_sock.c`, `bss_fd.c`): same return values, same retry
//! flags (`BIO_should_retry`), same errors. Like OpenSSL, the file BIO uses
//! the libc `FILE *` (`fopen`, `fread`, `fgets`…), so modes, positions and
//! system errors are identical.
//!
//! ## Intended deviations
//!
//! - **Wiping**: a memory BIO's buffer (which often receives a PEM key) is
//!   wiped on free, on reset and on every growth (OpenSSL only does so for
//!   `BIO_s_secmem`).
//! - `BIO_new_mem_buf` copies the data instead of referencing it:
//!   `BIO_get_mem_data` points to the copy.
//! - Null pointers that upstream OpenSSL dereferences (`BIO_puts(b, NULL)`,
//!   `BIO_gets(b, NULL, n)`): error `passed a null parameter` instead of a
//!   crash.
//! - Application methods (`BIO_meth_new`, `meth` module) and chains
//!   (`BIO_push`) are supported; the only filter is `BIO_f_base64` (`b64`
//!   module). Reading PEM / DER from a custom or filter BIO pulls up to the
//!   usual input cap and keeps the unread remainder for the next read.
//! - Descriptor BIO: kernel TLS (kTLS) on socket BIOs only, switched on by
//!   `libssl` (`SSL_OP_ENABLE_KTLS`, `BIO_get_ktls_send` /
//!   `BIO_get_ktls_recv`, as OpenSSL); no connection or name resolution
//!   (`BIO_s_connect`: blocking network call, CLAUDE.md §0.1); PEM / DER
//!   reading (`PEM_read_bio_*`) is not supported on it.

use core::ffi::{CStr, c_char, c_int, c_long, c_ulong, c_void};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::err::{lib, raise, reason};
use crate::ffi;

pub mod b64;
pub mod meth;

// ---------------------------------------------------------------------------
// Constants from `<openssl/bio.h>`
// ---------------------------------------------------------------------------

/// `BIO_FLAGS_READ`.
const FLAGS_READ: c_int = 0x01;
/// `BIO_FLAGS_WRITE`.
const FLAGS_WRITE: c_int = 0x02;
/// `BIO_FLAGS_IN_EOF` (end of stream read on a descriptor).
const FLAGS_IN_EOF: c_int = 0x800;
/// `BIO_FLAGS_RWS` (read, write, special case).
const FLAGS_RWS: c_int = 0x07;
/// `BIO_FLAGS_SHOULD_RETRY`.
const FLAGS_SHOULD_RETRY: c_int = 0x08;
/// `BIO_FLAGS_AUTO_EOF` (interne).
const FLAGS_AUTO_EOF: c_int = 0x80;
/// `BIO_FLAGS_MEM_RDONLY`.
const FLAGS_MEM_RDONLY: c_int = 0x200;
/// `BIO_FLAGS_NONCLEAR_RST`.
const FLAGS_NONCLEAR_RST: c_int = 0x400;
/// `BIO_FLAGS_MEM_LEGACY_EOF` (interne).
const FLAGS_MEM_LEGACY_EOF: c_int = 0x1000;
/// `BIO_FLAGS_KTLS_RX` (OpenSSL internal value): receiving direction of the
/// socket in kernel TLS.
const FLAGS_KTLS_RX: c_int = 0x2000;
/// `BIO_FLAGS_KTLS_TX` (OpenSSL internal value): sending direction in
/// kernel TLS.
const FLAGS_KTLS_TX: c_int = 0x4000;
/// `BIO_CTRL_GET_KTLS_SEND`.
const CTRL_GET_KTLS_SEND: c_int = 73;
/// `BIO_CTRL_GET_KTLS_RECV`.
const CTRL_GET_KTLS_RECV: c_int = 76;

/// `BIO_CLOSE`.
const CLOSE: c_long = 0x01;
/// `BIO_FP_READ`.
const FP_READ: c_long = 0x02;
/// `BIO_FP_WRITE`.
const FP_WRITE: c_long = 0x04;
/// `BIO_FP_APPEND`.
const FP_APPEND: c_long = 0x08;
/// `BIO_FP_TEXT`.
const FP_TEXT: c_long = 0x10;

/// `BIO_CTRL_RESET`.
const CTRL_RESET: c_int = 1;
/// `BIO_CTRL_EOF`.
const CTRL_EOF: c_int = 2;
/// `BIO_CTRL_INFO`.
const CTRL_INFO: c_int = 3;
/// `BIO_CTRL_GET_CLOSE`.
const CTRL_GET_CLOSE: c_int = 8;
/// `BIO_CTRL_SET_CLOSE`.
const CTRL_SET_CLOSE: c_int = 9;
/// `BIO_CTRL_PENDING`.
const CTRL_PENDING: c_int = 10;
/// `BIO_CTRL_FLUSH`.
const CTRL_FLUSH: c_int = 11;
/// `BIO_CTRL_DUP`.
const CTRL_DUP: c_int = 12;
/// `BIO_CTRL_WPENDING`.
const CTRL_WPENDING: c_int = 13;
/// `BIO_C_SET_FILE_PTR`.
const C_SET_FILE_PTR: c_int = 106;
/// `BIO_C_SET_FD`.
const C_SET_FD: c_int = 104;
/// `BIO_C_GET_FD`.
const C_GET_FD: c_int = 105;
/// `BIO_C_GET_FILE_PTR`.
const C_GET_FILE_PTR: c_int = 107;
/// `BIO_C_SET_FILENAME`.
const C_SET_FILENAME: c_int = 108;
/// `BIO_C_GET_BUF_MEM_PTR`.
const C_GET_BUF_MEM_PTR: c_int = 115;
/// `BIO_C_FILE_SEEK`.
const C_FILE_SEEK: c_int = 128;
/// `BIO_C_SET_BUF_MEM_EOF_RETURN`.
const C_SET_BUF_MEM_EOF_RETURN: c_int = 130;
/// `BIO_C_FILE_TELL`.
const C_FILE_TELL: c_int = 133;

/// `BIO_R_BAD_FOPEN_MODE`.
const R_BAD_FOPEN_MODE: c_int = 101;
/// `BIO_R_LENGTH_TOO_LONG`.
const R_LENGTH_TOO_LONG: c_int = 102;
/// `BIO_R_UNINITIALIZED`.
const R_UNINITIALIZED: c_int = 120;
/// `BIO_R_UNSUPPORTED_METHOD`.
const R_UNSUPPORTED_METHOD: c_int = 121;
/// `BIO_R_INVALID_ARGUMENT`.
const R_INVALID_ARGUMENT: c_int = 125;
/// `BIO_R_WRITE_TO_READ_ONLY_BIO`.
const R_WRITE_TO_READ_ONLY_BIO: c_int = 126;
/// `BIO_R_NO_SUCH_FILE`.
const R_NO_SUCH_FILE: c_int = 128;
/// `ERR_R_SYS_LIB` (raison commune).
const R_SYS_LIB: c_int = 2 | (0x2 << 18);

/// Longest string read by `BIO_puts` or `BIO_new_mem_buf(…, -1)` (anti-DoS
/// bound on C strings, CLAUDE.md §0.3): 64 MiB.
const MAX_STRING: usize = 64 << 20;

/// Largest content a PEM / DER read accepts from a file (64 MiB).
const MAX_INPUT: usize = 64 << 20;

// ---------------------------------------------------------------------------
// libc (stdio)
// ---------------------------------------------------------------------------

/// libc `FILE` (opaque; same declaration as in `err`).
pub type CFile = c_void;

unsafe extern "C" {
    fn fopen(path: *const c_char, mode: *const c_char) -> *mut CFile;
    fn fclose(f: *mut CFile) -> c_int;
    fn fread(p: *mut c_void, size: usize, n: usize, f: *mut CFile) -> usize;
    fn fwrite(p: *const c_void, size: usize, n: usize, f: *mut CFile) -> usize;
    fn fgets(s: *mut c_char, n: c_int, f: *mut CFile) -> *mut c_char;
    fn fseek(f: *mut CFile, off: c_long, whence: c_int) -> c_int;
    fn ftell(f: *mut CFile) -> c_long;
    fn feof(f: *mut CFile) -> c_int;
    fn ferror(f: *mut CFile) -> c_int;
    fn fflush(f: *mut CFile) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn close(fd: c_int) -> c_int;
    fn lseek(fd: c_int, off: i64, whence: c_int) -> i64;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn __errno_location() -> *mut c_int;
    fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        n: usize,
        flags: c_int,
        addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        n: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
}

/// Resets `errno` to zero (`clear_socket_error`: a read returning 0 is end
/// of stream only if `errno` did not change).
fn clear_errno() {
    // SAFETY: libc function without precondition.
    let p = unsafe { __errno_location() };
    // SAFETY: (a) non-null, aligned address of the current thread's
    // `errno`; (b) one `int`; (c) thread-local, no other access.
    unsafe { p.write(0) };
}

/// Non-fatal system error (`BIO_sock_non_fatal_error`,
/// `BIO_fd_non_fatal_error`): retry.
const fn non_fatal(err: c_int) -> bool {
    // `EINTR`, `EAGAIN` (= `EWOULDBLOCK`), `ENOTCONN`, `EPROTO`,
    // `EINPROGRESS`, `EALREADY` (Linux).
    matches!(err, 4 | 11 | 107 | 71 | 115 | 114)
}

/// `BIO_sock_should_retry` / `BIO_fd_should_retry`.
fn should_retry(ret: c_int) -> bool {
    (ret == 0 || ret == -1) && non_fatal(errno())
}

/// `errno` courant.
fn errno() -> c_int {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// System error (`ERR_LIB_SYS`, `errno`) followed by `ERR_R_SYS_LIB`
/// (`BIO routines::system lib`).
fn sys_error(func: &CStr, e: c_int, data: &str) {
    raise!(lib::SYS, e, func, data);
    raise!(lib::BIO, R_SYS_LIB, func);
}

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

/// Kind of method.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `BIO_s_mem`.
    Mem,
    /// `BIO_s_secmem`.
    SecMem,
    /// `BIO_s_file`.
    File,
    /// `BIO_s_socket`.
    Socket,
    /// `BIO_s_fd`.
    Fd,
    /// `BIO_s_dgram_pair` (created by `BIO_new_bio_dgram_pair`).
    DgramPair,
    /// `BIO_s_datagram` (socket UDP).
    Datagram,
    /// Application method (`BIO_meth_new`): C callbacks.
    Custom,
    /// `BIO_f_base64` filter.
    Base64,
}

/// `BIO_METHOD` (static object).
pub struct BioMethod {
    /// `BIO_TYPE_*`.
    type_: c_int,
    /// Name (`BIO_method_name`).
    name: &'static CStr,
    /// Nature.
    kind: Kind,
    /// Callbacks of an application method (empty for OpenTLS methods).
    cbs: meth::Callbacks,
}

/// `BIO_TYPE_MEM`.
const TYPE_MEM: c_int = 1 | 0x0400;
/// `BIO_TYPE_FILE`.
const TYPE_FILE: c_int = 2 | 0x0400;
/// `BIO_TYPE_DESCRIPTOR`.
const TYPE_DESCRIPTOR: c_int = 0x0100;
/// `BIO_TYPE_SOCKET`.
const TYPE_SOCKET: c_int = 5 | 0x0400 | TYPE_DESCRIPTOR;
/// `BIO_TYPE_FD`.
const TYPE_FD: c_int = 4 | 0x0400 | TYPE_DESCRIPTOR;

/// Memory method.
static MEM: BioMethod = BioMethod {
    type_: TYPE_MEM,
    name: c"memory buffer",
    kind: Kind::Mem,
    cbs: meth::Callbacks::new(),
};
/// "Secure" memory method.
static SECMEM: BioMethod = BioMethod {
    type_: TYPE_MEM,
    name: c"secure memory buffer",
    kind: Kind::SecMem,
    cbs: meth::Callbacks::new(),
};
/// File method.
static FILE: BioMethod = BioMethod {
    type_: TYPE_FILE,
    name: c"FILE pointer",
    kind: Kind::File,
    cbs: meth::Callbacks::new(),
};

/// Socket method.
static SOCKET: BioMethod = BioMethod {
    type_: TYPE_SOCKET,
    name: c"socket",
    kind: Kind::Socket,
    cbs: meth::Callbacks::new(),
};
/// File descriptor method.
static FD: BioMethod = BioMethod {
    type_: TYPE_FD,
    name: c"file descriptor",
    kind: Kind::Fd,
    cbs: meth::Callbacks::new(),
};

/// Datagram pair method.
static DGRAM_PAIR: BioMethod = BioMethod {
    type_: 26 | 0x0400,
    name: c"BIO dgram pair",
    kind: Kind::DgramPair,
    cbs: meth::Callbacks::new(),
};

/// Datagram socket method.
static DATAGRAM: BioMethod = BioMethod {
    type_: 21 | 0x0400 | TYPE_DESCRIPTOR,
    name: c"datagram socket",
    kind: Kind::Datagram,
    cbs: meth::Callbacks::new(),
};

/// OpenTLS method designated by `p`, recognized by its address.
fn method(p: *const BioMethod) -> Option<&'static BioMethod> {
    [&MEM, &SECMEM, &FILE, &SOCKET, &FD, &DATAGRAM, &b64::BASE64]
        .into_iter()
        .find(|m| core::ptr::eq(*m, p))
}

/// `BIO_s_mem`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_s_mem() -> *const BioMethod {
    crate::ffi::guard(core::ptr::null(), || &MEM)
}

/// `BIO_s_secmem`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_s_secmem() -> *const BioMethod {
    crate::ffi::guard(core::ptr::null(), || &SECMEM)
}

/// `BIO_s_file`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_s_file() -> *const BioMethod {
    crate::ffi::guard(core::ptr::null(), || &FILE)
}

/// `BIO_s_socket`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_s_socket() -> *const BioMethod {
    crate::ffi::guard(core::ptr::null(), || &SOCKET)
}

/// `BIO_s_fd`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_s_fd() -> *const BioMethod {
    crate::ffi::guard(core::ptr::null(), || &FD)
}

/// `BIO_s_datagram`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_s_datagram() -> *const BioMethod {
    crate::ffi::guard(core::ptr::null(), || &DATAGRAM)
}

/// `BIO_new_dgram`: datagram socket `fd` (`BIO_CLOSE`: closed with the
/// BIO).
#[unsafe(no_mangle)]
pub extern "C" fn BIO_new_dgram(fd: c_int, close_flag: c_int) -> *mut Bio {
    ffi::guard(core::ptr::null_mut(), || {
        let mut b = Bio::new(&DATAGRAM);
        if let Io::Udp(u) = &mut b.io {
            u.fd = fd;
        }
        b.shutdown = close_flag;
        b.init = true;
        ffi::into_raw(b)
    })
}

/// `BIO_dgram_non_fatal_error`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_dgram_non_fatal_error(err: c_int) -> c_int {
    ffi::guard(0, || c_int::from(non_fatal(err)))
}

/// `BIO_s_dgram_pair` (`BIO_new` on this method: refused, the pair is
/// created by `BIO_new_bio_dgram_pair`).
#[unsafe(no_mangle)]
pub extern "C" fn BIO_s_dgram_pair() -> *const BioMethod {
    crate::ffi::guard(core::ptr::null(), || &DGRAM_PAIR)
}

/// `BIO_new_bio_dgram_pair`: two linked BIOs; each write is one datagram
/// delivered to the other end (truncated on read if the buffer is too
/// small). Buffer sizes ignored (1 MiB per direction).
///
/// # Safety
///
/// `bio1`, `bio2`: writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_new_bio_dgram_pair(
    bio1: *mut *mut Bio,
    _writebuf1: usize,
    bio2: *mut *mut Bio,
    _writebuf2: usize,
) -> c_int {
    ffi::guard(0, || {
        if bio1.is_null() || bio2.is_null() {
            raise!(
                lib::BIO,
                reason::PASSED_NULL_PARAMETER,
                c"BIO_new_bio_dgram_pair"
            );
            return 0;
        }
        let link = std::sync::Arc::new(DgramLink::default());
        let end = |side| {
            let mut b = Bio::new(&DGRAM_PAIR);
            b.io = Io::Dgram(DgramEnd {
                link: std::sync::Arc::clone(&link),
                side,
            });
            ffi::into_raw(b)
        };
        // SAFETY: non-null, writable outputs (contract).
        unsafe { ffi::set(bio1, end(0)) };
        // SAFETY: (a) `bio2`: nullness tested by `ffi::set`, unaligned write;
        // (b) writable for one value (C contract); (c) exclusive during the
        // call.
        unsafe { ffi::set(bio2, end(1)) };
        1
    })
}

// ---------------------------------------------------------------------------
// Objet BIO
// ---------------------------------------------------------------------------

/// `BUF_MEM` (returned by `BIO_get_mem_ptr`).
#[repr(C)]
pub struct BufMem {
    /// Useful bytes.
    length: usize,
    /// Data.
    data: *mut c_char,
    /// Capacity.
    max: usize,
    /// Flags.
    flags: c_ulong,
}

/// Memory BIO buffer: `data[pos..]` remains to be read.
struct Mem {
    /// Content (wiped before any free).
    data: Vec<u8>,
    /// Start of unread data.
    pos: usize,
    /// `BUF_MEM` view handed out by `BIO_get_mem_ptr`.
    bufmem: Option<Box<BufMem>>,
}

impl Mem {
    /// Empty buffer.
    const fn new() -> Self {
        Self {
            data: Vec::new(),
            pos: 0,
            bufmem: None,
        }
    }

    /// Unread bytes.
    fn unread(&self) -> &[u8] {
        self.data.get(self.pos..).unwrap_or_default()
    }

    /// Wipes the whole content (spare capacity included).
    fn wipe(&mut self) {
        wipe(&mut self.data);
        self.pos = 0;
    }

    /// Moves unread bytes to the front (`mem_buf_sync`), wiping the freed
    /// tail.
    fn sync(&mut self) {
        if self.pos == 0 {
            return;
        }
        let n = self.data.len();
        self.data.copy_within(self.pos.., 0);
        let keep = n - self.pos;
        for b in self.data.get_mut(keep..).unwrap_or_default() {
            // SAFETY: (a) valid reference, alignment 1; (b) one byte;
            // (c) exclusive borrow. Volatile write: not elided.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        self.data.truncate(keep);
        self.pos = 0;
    }

    /// Appends `src`; the old buffer is wiped if it must grow.
    fn append(&mut self, src: &[u8]) {
        self.sync();
        let need = self.data.len() + src.len();
        if need > self.data.capacity() {
            let mut bigger = Vec::with_capacity(need.max(self.data.capacity().saturating_mul(2)));
            bigger.extend_from_slice(&self.data);
            wipe(&mut self.data);
            self.data = bigger;
        }
        self.data.extend_from_slice(src);
    }
}

/// Wipes then empties `v` (content and spare capacity).
fn wipe(v: &mut Vec<u8>) {
    let cap = v.capacity();
    let p = v.as_mut_ptr();
    for i in 0..cap {
        let at = p.wrapping_add(i);
        // SAFETY: (a) `p` non-null (a `Vec` pointer), alignment 1;
        // (b) `i < capacity`: inside the allocation; (c) `v` borrowed
        // exclusively. Spare bytes are written, never read.
        unsafe { at.write_volatile(0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    v.clear();
}

/// Backing store of a BIO.
enum Io {
    /// Memory.
    Mem(Mem),
    /// `FILE *` (null: not opened yet).
    File(*mut CFile),
    /// Descriptor (socket or file; -1: not set yet).
    Desc(c_int),
    /// End of a datagram pair.
    Dgram(DgramEnd),
    /// Datagram socket.
    Udp(Udp),
    /// Application method: the state lives behind `BIO_get_data`.
    Custom,
    /// Base64 filter.
    B64(b64::B64),
}

/// State of a datagram socket BIO (`bss_dgram.c`, reduced).
struct Udp {
    /// Descriptor (-1: not set yet).
    fd: c_int,
    /// Peer: that of the last datagram received, or set.
    peer: crate::bio_addr::BioAddr,
    /// Connected socket (`BIO_ctrl_set_connected`): `send` / `recv`.
    connected: bool,
    /// MTU (`BIO_dgram_set_mtu`, 0: unknown).
    mtu: c_long,
}

/// Largest datagram accepted by a pair.
const DGRAM_MAX: usize = 65_535;
/// Maximum pending bytes per direction of a pair (anti-DoS).
const DGRAM_QUEUE_MAX: usize = 1 << 20;
/// MTU reported by a pair (`BIO_dgram_get_mtu`, as OpenSSL).
const DGRAM_PAIR_MTU: c_long = 1472;

/// Queue of one direction of a datagram pair.
#[derive(Default)]
struct DgramQueue {
    /// Datagrams, oldest first.
    items: std::collections::VecDeque<Vec<u8>>,
    /// Pending bytes.
    bytes: usize,
    /// Reading end freed.
    closed: bool,
}

/// Link between both ends (lock local to the pair).
#[derive(Default)]
struct DgramLink {
    /// Queue read by each end (0, 1).
    queues: [std::sync::Mutex<DgramQueue>; 2],
}

impl DgramLink {
    /// Queue `i`; a poisoned lock is recovered (state always consistent).
    fn queue(&self, i: usize) -> std::sync::MutexGuard<'_, DgramQueue> {
        let [a, b] = &self.queues;
        let q = if i == 0 { a } else { b };
        q.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// End of a pair: reads queue `side`, writes into the other.
struct DgramEnd {
    /// Shared link.
    link: std::sync::Arc<DgramLink>,
    /// Side (0 or 1).
    side: usize,
}

/// `BIO`.
pub struct Bio {
    /// Reference count.
    refs: AtomicU32,
    /// Method.
    method: &'static BioMethod,
    /// `BIO_FLAGS_*`.
    flags: c_int,
    /// `num`: value returned at end of data (memory).
    num: c_int,
    /// `BIO_CLOSE`: free the backing store with the BIO.
    shutdown: c_int,
    /// Initialized (file opened).
    init: bool,
    /// Bytes read (`BIO_number_read`).
    num_read: u64,
    /// Bytes written (`BIO_number_written`).
    num_write: u64,
    /// Support.
    io: Io,
    /// Application data (`BIO_set_data`).
    data: *mut c_void,
    /// Next BIO of the chain (`BIO_push`), one reference held by the chain.
    next: *mut Bio,
    /// `BIO_set_callback_ex` (address of the C function, 0: none).
    callback_ex: usize,
    /// `BIO_set_callback_arg`.
    cb_arg: *mut c_char,
    /// Bytes read ahead by a PEM / DER reading of a stream BIO and not
    /// consumed: served first by the next reads (wiped).
    unread: Vec<u8>,
}

impl Drop for Bio {
    fn drop(&mut self) {
        match &mut self.io {
            Io::Mem(m) => {
                if self.shutdown != 0 {
                    m.wipe();
                } else {
                    // `BIO_NOCLOSE`: the buffer belongs to whoever holds the
                    // `BUF_MEM` (`BIO_get_mem_ptr`); it is not freed.
                    core::mem::forget(core::mem::take(&mut m.data));
                    if let Some(b) = m.bufmem.take() {
                        core::mem::forget(b);
                    }
                }
            }
            Io::File(f) => {
                if self.shutdown != 0 && self.init && !f.is_null() {
                    // SAFETY: open `FILE *`, owned (`BIO_CLOSE`).
                    unsafe { fclose(*f) };
                }
            }
            Io::Desc(_) => self.desc_free(),
            Io::Dgram(e) => e.link.queue(e.side).closed = true,
            Io::Udp(u) => {
                if self.shutdown != 0 && self.init && u.fd >= 0 {
                    // SAFETY: descriptor handed over with `BIO_CLOSE`.
                    unsafe { close(u.fd) };
                }
            }
            Io::Custom => {}
            Io::B64(st) => st.wipe(),
        }
        wipe(&mut self.unread);
    }
}

impl Bio {
    /// New BIO of a method (`BIO_new_ex` + `create`).
    fn new(m: &'static BioMethod) -> Self {
        let (io, init, num, flags) = match m.kind {
            Kind::Mem | Kind::SecMem => (Io::Mem(Mem::new()), true, -1, FLAGS_MEM_LEGACY_EOF),
            Kind::File => (Io::File(core::ptr::null_mut()), false, 0, 0),
            Kind::Socket | Kind::Fd => (Io::Desc(-1), false, 0, 0),
            Kind::Datagram => (
                Io::Udp(Udp {
                    fd: -1,
                    peer: crate::bio_addr::BioAddr::default(),
                    connected: false,
                    mtu: 0,
                }),
                false,
                0,
                0,
            ),
            // Created linked by `BIO_new_bio_dgram_pair` only.
            Kind::DgramPair => (
                Io::Dgram(DgramEnd {
                    link: std::sync::Arc::default(),
                    side: 0,
                }),
                true,
                0,
                0,
            ),
            Kind::Custom => (Io::Custom, false, 0, 0),
            Kind::Base64 => (Io::B64(b64::B64::default()), true, 0, 0),
        };
        Self {
            refs: AtomicU32::new(1),
            method: m,
            flags,
            num,
            shutdown: 1,
            init,
            num_read: 0,
            num_write: 0,
            io,
            data: core::ptr::null_mut(),
            next: core::ptr::null_mut(),
            callback_ex: 0,
            cb_arg: core::ptr::null_mut(),
            unread: Vec::new(),
        }
    }

    /// `mem_read` / `file_read` (`out` null: nothing is copied).
    ///
    /// # Safety
    ///
    /// `out`, if non-null, must be writable over `outl` bytes.
    unsafe fn method_read(&mut self, out: *mut u8, outl: c_int) -> c_int {
        match &mut self.io {
            Io::Mem(m) => {
                self.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
                let avail = m.unread().len();
                let want = usize::try_from(outl).unwrap_or(0);
                let mut ret = if outl >= 0 && want > avail {
                    c_int::try_from(avail).unwrap_or(c_int::MAX)
                } else {
                    outl
                };
                let n = usize::try_from(ret).unwrap_or(0);
                if !out.is_null() && n > 0 {
                    let src = m.unread().get(..n).unwrap_or_default();
                    // SAFETY: `out` writable over `outl ≥ n` bytes
                    // (contract); `src` belongs to the BIO: no
                    // overlap.
                    unsafe { ffi::write(out, src) };
                    m.pos += n;
                } else if avail == 0 {
                    ret = self.num;
                    if ret != 0 {
                        self.flags |= FLAGS_READ | FLAGS_SHOULD_RETRY;
                    }
                }
                ret
            }
            Io::File(f) => {
                let f = *f;
                if !self.init || f.is_null() || out.is_null() || outl <= 0 {
                    return 0;
                }
                let n = usize::try_from(outl).unwrap_or(0);
                // SAFETY: open `FILE *`; `out` writable over `n`
                // bytes (contract).
                let got = unsafe { fread(out.cast(), 1, n, f) };
                // SAFETY: open `FILE *`.
                if got == 0 && unsafe { ferror(f) } != 0 {
                    sys_error(c"file_read", errno(), "calling fread()");
                    return -1;
                }
                c_int::try_from(got).unwrap_or(c_int::MAX)
            }
            Io::Desc(fd) => {
                let fd = *fd;
                if out.is_null() {
                    return 0;
                }
                let n = usize::try_from(outl).unwrap_or(0);
                clear_errno();
                // SAFETY: descriptor set by the application (`BIO_set_fd`
                // contract); `out` writable over `n` bytes.
                let got = unsafe { read(fd, out.cast(), n) };
                let ret = c_int::try_from(got).unwrap_or(-1);
                self.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
                if ret <= 0 {
                    if should_retry(ret) {
                        self.flags |= FLAGS_READ | FLAGS_SHOULD_RETRY;
                    } else if ret == 0 {
                        self.flags |= FLAGS_IN_EOF;
                    }
                }
                ret
            }
            Io::Udp(u) => {
                if out.is_null() || u.fd < 0 {
                    return 0;
                }
                let n = usize::try_from(outl).unwrap_or(0);
                let mut sa = [0u8; 128];
                let mut sl = u32::try_from(sa.len()).unwrap_or(0);
                clear_errno();
                // SAFETY: descriptor set by the application; `out`
                // writable over `n` bytes; `sa` local, `sl` bytes.
                let got = unsafe {
                    recvfrom(u.fd, out.cast(), n, 0, sa.as_mut_ptr().cast(), &raw mut sl)
                };
                let ret = c_int::try_from(got).unwrap_or(-1);
                if ret >= 0
                    && !u.connected
                    && let Some(a) = crate::bio_addr::BioAddr::from_sockaddr(
                        sa.get(..usize::try_from(sl).unwrap_or(0))
                            .unwrap_or_default(),
                    )
                {
                    u.peer = a;
                }
                self.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
                if ret < 0 && non_fatal(errno()) {
                    self.flags |= FLAGS_READ | FLAGS_SHOULD_RETRY;
                }
                ret
            }
            Io::Dgram(e) => {
                self.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
                let item = {
                    let mut q = e.link.queue(e.side);
                    let item = q.items.pop_front();
                    if let Some(d) = &item {
                        q.bytes -= d.len();
                    }
                    item
                };
                let Some(d) = item else {
                    self.flags |= FLAGS_READ | FLAGS_SHOULD_RETRY;
                    return -1;
                };
                // Datagram truncated to the buffer (the rest is lost).
                let n = d.len().min(usize::try_from(outl).unwrap_or(0));
                if !out.is_null() && n > 0 {
                    // SAFETY: `out` writable over `outl ≥ n` bytes
                    // (contract); `d` belongs to the BIO.
                    unsafe { ffi::write(out, d.get(..n).unwrap_or_default()) };
                }
                c_int::try_from(n).unwrap_or(c_int::MAX)
            }
            // Application methods are dispatched by `meth::read_any`.
            Io::Custom => -2,
            // SAFETY: `out` null or writable over `outl` bytes (contract).
            Io::B64(_) => unsafe { b64::read(self, out, outl) },
        }
    }

    /// `mem_write` / `file_write` / `sock_write` / `fd_write`.
    fn method_write(&mut self, src: Option<&[u8]>, inl: c_int) -> c_int {
        match &mut self.io {
            Io::Mem(m) => {
                if self.flags & FLAGS_MEM_RDONLY != 0 {
                    raise!(lib::BIO, R_WRITE_TO_READ_ONLY_BIO, c"mem_write");
                    return -1;
                }
                self.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
                if inl <= 0 {
                    return 0;
                }
                let Some(src) = src else {
                    raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, c"mem_write");
                    return -1;
                };
                m.append(src);
                inl
            }
            Io::File(f) => {
                let f = *f;
                let Some(src) = src else {
                    return 0;
                };
                if !self.init || f.is_null() {
                    return 0;
                }
                // SAFETY: open `FILE *`; `src` valid over its length.
                let n = unsafe { fwrite(src.as_ptr().cast(), src.len(), 1, f) };
                if n == 1 { inl } else { 0 }
            }
            Io::Desc(fd) => {
                let fd = *fd;
                let Some(src) = src else {
                    return 0;
                };
                clear_errno();
                // SAFETY: descriptor set by the application (`BIO_set_fd`
                // contract); `src` readable over its length.
                let put = unsafe { write(fd, src.as_ptr().cast(), src.len()) };
                let ret = c_int::try_from(put).unwrap_or(-1);
                self.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
                if ret <= 0 && should_retry(ret) {
                    self.flags |= FLAGS_WRITE | FLAGS_SHOULD_RETRY;
                }
                ret
            }
            Io::Udp(u) => {
                let Some(src) = src else {
                    return 0;
                };
                if u.fd < 0 {
                    return -1;
                }
                let sa = u.peer.sockaddr();
                clear_errno();
                let (to, tolen) = if u.connected || sa.is_empty() {
                    (core::ptr::null(), 0)
                } else {
                    (sa.as_ptr().cast(), u32::try_from(sa.len()).unwrap_or(0))
                };
                // SAFETY: descriptor set by the application; `src`
                // readable over its length; local address of `tolen`
                // bytes (or null).
                let put = unsafe { sendto(u.fd, src.as_ptr().cast(), src.len(), 0, to, tolen) };
                let ret = c_int::try_from(put).unwrap_or(-1);
                self.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
                if ret < 0 && non_fatal(errno()) {
                    self.flags |= FLAGS_WRITE | FLAGS_SHOULD_RETRY;
                }
                ret
            }
            Io::Dgram(e) => {
                self.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
                let Some(src) = src.filter(|s| !s.is_empty()) else {
                    return 0;
                };
                if src.len() > DGRAM_MAX {
                    return -1;
                }
                let mut q = e.link.queue(1 - e.side);
                if q.closed {
                    return -1;
                }
                if q.bytes + src.len() > DGRAM_QUEUE_MAX {
                    self.flags |= FLAGS_WRITE | FLAGS_SHOULD_RETRY;
                    return -1;
                }
                q.bytes += src.len();
                q.items.push_back(src.to_vec());
                inl
            }
            // Application methods are dispatched by `meth::write_any`.
            Io::Custom => -2,
            Io::B64(_) => b64::write(self, src, inl),
        }
    }

    /// Socket BIO: records the directions handed to kernel TLS by `libssl`
    /// (`BIO_get_ktls_send` / `BIO_get_ktls_recv`); `false` for any other
    /// BIO.
    pub(crate) fn set_ktls(&mut self, tx: bool, rx: bool) -> bool {
        if self.method.kind != Kind::Socket {
            return false;
        }
        if tx {
            self.flags |= FLAGS_KTLS_TX;
        }
        if rx {
            self.flags |= FLAGS_KTLS_RX;
        }
        true
    }

    /// Socket BIO with a descriptor: the descriptor (kernel TLS).
    pub(crate) fn socket_fd(&self) -> Option<c_int> {
        if self.method.kind != Kind::Socket {
            return None;
        }
        self.fd().filter(|&f| f >= 0)
    }

    /// Descriptor set, if any (`BIO_get_fd`).
    pub(crate) fn fd(&self) -> Option<c_int> {
        match self.io {
            Io::Desc(fd) if self.init => Some(fd),
            _ => None,
        }
    }

    /// Closes the owned descriptor (`sock_free` / `fd_free`).
    fn desc_free(&mut self) {
        if self.shutdown != 0 {
            if let Some(fd) = self.fd() {
                // SAFETY: descriptor handed over with `BIO_CLOSE`: it
                // belongs to the BIO, which no longer uses it.
                unsafe { close(fd) };
            }
            self.init = false;
        }
    }

    /// `sock_ctrl` / `fd_ctrl`.
    fn desc_ctrl(&mut self, cmd: c_int, num: c_long, ptr: *mut c_void) -> c_long {
        let seekable = self.method.kind == Kind::Fd;
        let fd = self.fd();
        match cmd {
            // `BIO_get_ktls_send` / `BIO_get_ktls_recv` (socket BIOs only).
            CTRL_GET_KTLS_SEND => c_long::from(self.flags & FLAGS_KTLS_TX != 0),
            CTRL_GET_KTLS_RECV => c_long::from(self.flags & FLAGS_KTLS_RX != 0),
            CTRL_RESET | C_FILE_SEEK if seekable => {
                let off = if cmd == CTRL_RESET { 0 } else { num };
                // SAFETY: descriptor set by the application.
                fd.map_or(-1, |f| unsafe { lseek(f, off, 0) })
            }
            C_FILE_TELL | CTRL_INFO if seekable => {
                // SAFETY: descriptor set by the application.
                fd.map_or(-1, |f| unsafe { lseek(f, 0, 1) })
            }
            C_SET_FD => {
                if ptr.is_null() {
                    return 0;
                }
                self.desc_free();
                // SAFETY: `ptr`: readable `int *` (`BIO_set_fd` contract).
                let v = unsafe { ptr.cast::<c_int>().read_unaligned() };
                self.io = Io::Desc(v);
                self.flags &= !(FLAGS_KTLS_TX | FLAGS_KTLS_RX);
                self.shutdown = c_int::try_from(num).unwrap_or(0);
                self.init = true;
                1
            }
            C_GET_FD => match fd {
                Some(v) => {
                    if !ptr.is_null() {
                        // SAFETY: `ptr`: writable `int *` (contract of
                        // `BIO_get_fd`).
                        unsafe { ptr.cast::<c_int>().write_unaligned(v) };
                    }
                    c_long::from(v)
                }
                None => -1,
            },
            CTRL_GET_CLOSE => c_long::from(self.shutdown),
            CTRL_SET_CLOSE => {
                self.shutdown = c_int::try_from(num).unwrap_or(1);
                1
            }
            CTRL_DUP | CTRL_FLUSH => 1,
            CTRL_EOF => c_long::from(self.flags & FLAGS_IN_EOF != 0),
            _ => 0,
        }
    }

    /// `bread_conv`: `(code, bytes read)`.
    ///
    /// # Safety
    ///
    /// See [`Bio::method_read`].
    unsafe fn read_conv(&mut self, out: *mut u8, len: usize) -> (c_int, usize) {
        if len == 0 {
            return (1, 0);
        }
        let n = c_int::try_from(len).unwrap_or(c_int::MAX);
        // SAFETY: contract forwarded (`n ≤ len`).
        let ret = unsafe { self.method_read(out, n) };
        self.flags &= !FLAGS_AUTO_EOF;
        if ret == 0 {
            if self.ctrl(CTRL_EOF, 0, core::ptr::null_mut()) == 0 {
                self.flags |= FLAGS_AUTO_EOF;
            }
            return (0, 0);
        }
        if ret < 0 {
            return (ret, 0);
        }
        (1, usize::try_from(ret).unwrap_or(0))
    }

    /// `bio_read_intern` (without the BIO null check).
    ///
    /// # Safety
    ///
    /// See [`Bio::method_read`].
    unsafe fn read_intern(&mut self, out: *mut u8, len: usize) -> (c_int, usize) {
        if !self.init {
            raise!(lib::BIO, R_UNINITIALIZED, c"bio_read_intern");
            return (-1, 0);
        }
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `self.read_conv`.
        let (mut ret, n) = unsafe { self.read_conv(out, len) };
        if ret > 0 {
            self.num_read += n as u64;
        }
        if ret == 0 && len > 0 && self.eof() == 0 {
            ret = -1;
        }
        (ret, n)
    }

    /// `bio_write_intern` (without the BIO null check): `(code, bytes
    /// written)`.
    fn write_intern(&mut self, src: Option<&[u8]>, len: usize) -> (c_int, usize) {
        if !self.init {
            raise!(lib::BIO, R_UNINITIALIZED, c"bio_write_intern");
            return (-1, 0);
        }
        let n = c_int::try_from(len).unwrap_or(c_int::MAX);
        let part = src.map(|s| s.get(..usize::try_from(n).unwrap_or(0)).unwrap_or(s));
        let ret = self.method_write(part, n);
        if ret <= 0 {
            return (ret, 0);
        }
        let w = usize::try_from(ret).unwrap_or(0);
        self.num_write += w as u64;
        (1, w)
    }

    /// `BIO_eof`.
    fn eof(&mut self) -> c_int {
        if self.flags & FLAGS_AUTO_EOF != 0 {
            return 1;
        }
        c_int::try_from(self.ctrl(CTRL_EOF, 0, core::ptr::null_mut())).unwrap_or(0)
    }

    /// `mem_ctrl` / `file_ctrl`.
    fn ctrl(&mut self, cmd: c_int, num: c_long, ptr: *mut c_void) -> c_long {
        match self.io {
            Io::Mem(_) => self.mem_ctrl(cmd, num, ptr),
            Io::File(_) => self.file_ctrl(cmd, num, ptr),
            Io::Desc(_) => self.desc_ctrl(cmd, num, ptr),
            Io::Dgram(_) => self.dgram_ctrl(cmd),
            Io::Udp(_) => self.udp_ctrl(cmd, num, ptr),
            Io::Custom => 0,
            Io::B64(_) => b64::ctrl(self, cmd, num, ptr),
        }
    }

    /// `dgram_ctrl` (datagram socket, reduced).
    fn udp_ctrl(&mut self, cmd: c_int, num: c_long, ptr: *mut c_void) -> c_long {
        let (shutdown, init) = (self.shutdown, self.init);
        let Io::Udp(u) = &mut self.io else {
            return 0;
        };
        // Caller's address (`BIO_ADDR *` or `struct sockaddr *`).
        // SAFETY: `ptr`: null or a readable address (macro contract).
        let addr_in = || unsafe { crate::bio_addr::addr(ptr.cast_const().cast()) }.copied();
        match cmd {
            C_SET_FD => {
                if ptr.is_null() {
                    return 0;
                }
                if shutdown != 0 && init && u.fd >= 0 {
                    // SAFETY: old owned descriptor (`BIO_CLOSE`).
                    unsafe { close(u.fd) };
                }
                // SAFETY: readable `int *` (`BIO_set_fd` contract).
                u.fd = unsafe { ptr.cast::<c_int>().read_unaligned() };
                self.shutdown = c_int::try_from(num).unwrap_or(0);
                self.init = true;
                1
            }
            C_GET_FD => {
                if !init {
                    return -1;
                }
                if !ptr.is_null() {
                    // SAFETY: writable `int *` (`BIO_get_fd` contract).
                    unsafe { ptr.cast::<c_int>().write_unaligned(u.fd) };
                }
                c_long::from(u.fd)
            }
            CTRL_GET_CLOSE => c_long::from(shutdown),
            CTRL_SET_CLOSE => {
                self.shutdown = c_int::try_from(num).unwrap_or(1);
                1
            }
            CTRL_DUP | CTRL_FLUSH => 1,
            // BIO_CTRL_DGRAM_CONNECT, BIO_CTRL_DGRAM_SET_PEER.
            31 | 44 => match addr_in() {
                Some(a) => {
                    u.peer = a;
                    1
                }
                None => 0,
            },
            // BIO_CTRL_DGRAM_SET_CONNECTED.
            32 => {
                match addr_in() {
                    Some(a) => {
                        u.peer = a;
                        u.connected = true;
                    }
                    None => {
                        u.peer = crate::bio_addr::BioAddr::default();
                        u.connected = false;
                    }
                }
                1
            }
            // BIO_CTRL_DGRAM_GET_PEER: only the useful `struct sockaddr`.
            46 => {
                let sa = u.peer.sockaddr();
                if !ptr.is_null() && !sa.is_empty() {
                    // SAFETY: `ptr` writable over a `struct sockaddr` of the
                    // peer's family (`BIO_dgram_get_peer` contract).
                    unsafe { ffi::write(ptr.cast(), sa) };
                }
                c_long::try_from(sa.len()).unwrap_or(0)
            }
            // Receive / send timeouts (SO_RCVTIMEO / SO_SNDTIMEO).
            33..=36 => {
                let name = if cmd <= 34 { 20 } else { 21 };
                let len = u32::try_from(core::mem::size_of::<[i64; 2]>()).unwrap_or(16);
                if ptr.is_null() {
                    return -1;
                }
                let r = if cmd % 2 == 1 {
                    // SAFETY: caller's readable `struct timeval *`
                    // (contract), descriptor set.
                    unsafe { setsockopt(u.fd, 1, name, ptr.cast_const(), len) }
                } else {
                    let mut l = len;
                    // SAFETY: caller's writable `struct timeval *`
                    // (contract), descriptor set.
                    unsafe { getsockopt(u.fd, 1, name, ptr, &raw mut l) }
                };
                // As OpenSSL: 0 if set, size read otherwise.
                if r == 0 {
                    if cmd % 2 == 1 { 0 } else { c_long::from(len) }
                } else {
                    -1
                }
            }
            // MTU: known only if set.
            41 => u.mtu,
            42 => {
                u.mtu = num;
                num
            }
            // BIO_CTRL_DGRAM_GET_FALLBACK_MTU / GET_MTU_OVERHEAD.
            47 => {
                if u.peer.family() == crate::bio_addr::AF_INET6 {
                    1280 - 48
                } else {
                    576 - 28
                }
            }
            49 => {
                if u.peer.family() == crate::bio_addr::AF_INET6 {
                    48
                } else {
                    28
                }
            }
            _ => 0,
        }
    }

    /// `dgram_pair_ctrl` (reduced).
    fn dgram_ctrl(&self, cmd: c_int) -> c_long {
        let Io::Dgram(e) = &self.io else {
            return 0;
        };
        match cmd {
            CTRL_PENDING => e
                .link
                .queue(e.side)
                .items
                .front()
                .map_or(0, |d| c_long::try_from(d.len()).unwrap_or(c_long::MAX)),
            CTRL_GET_CLOSE => c_long::from(self.shutdown),
            CTRL_FLUSH => 1,
            // BIO_CTRL_DGRAM_GET_MTU, BIO_CTRL_DGRAM_QUERY_MTU.
            41 | 40 => DGRAM_PAIR_MTU,
            _ => 0,
        }
    }

    /// `mem_ctrl`.
    fn mem_ctrl(&mut self, cmd: c_int, num: c_long, ptr: *mut c_void) -> c_long {
        let rdonly = self.flags & FLAGS_MEM_RDONLY != 0;
        let (flags, eof_ret) = (self.flags, self.num);
        let Io::Mem(m) = &mut self.io else {
            return 0;
        };
        let off = m.pos;
        let remain = m.unread().len();
        let long = |v: usize| c_long::try_from(v).unwrap_or(-1);
        match cmd {
            CTRL_RESET => {
                if m.data.capacity() != 0 || rdonly {
                    if rdonly {
                        m.pos = 0;
                    } else if flags & FLAGS_NONCLEAR_RST == 0 {
                        m.wipe();
                    } else {
                        m.pos = 0;
                    }
                }
                1
            }
            C_FILE_SEEK => match usize::try_from(num) {
                Ok(n) if n <= off + remain => {
                    m.pos = n;
                    long(n)
                }
                _ => -1,
            },
            C_FILE_TELL => long(off),
            CTRL_EOF => {
                if eof_ret == 0 || flags & FLAGS_MEM_LEGACY_EOF != 0 {
                    c_long::from(remain == 0)
                } else {
                    0
                }
            }
            C_SET_BUF_MEM_EOF_RETURN => {
                self.num =
                    c_int::try_from(num).unwrap_or(if num < 0 { c_int::MIN } else { c_int::MAX });
                self.flags &= !FLAGS_MEM_LEGACY_EOF;
                1
            }
            CTRL_INFO => {
                if !ptr.is_null() {
                    let p: *mut c_char = if m.data.capacity() == 0 {
                        core::ptr::null_mut()
                    } else {
                        m.data.as_mut_ptr().wrapping_add(m.pos).cast()
                    };
                    // SAFETY: `ptr`: writable `char **` (contract of
                    // `BIO_get_mem_data`).
                    unsafe { ffi::set(ptr.cast::<*mut c_char>(), p) };
                }
                long(remain)
            }
            C_GET_BUF_MEM_PTR => {
                if !ptr.is_null() {
                    if !rdonly {
                        m.sync();
                    }
                    let data: *mut c_char = if m.data.capacity() == 0 {
                        core::ptr::null_mut()
                    } else {
                        m.data.as_mut_ptr().wrapping_add(m.pos).cast()
                    };
                    let (length, max) = (m.unread().len(), m.data.capacity() - m.pos);
                    let b = m.bufmem.get_or_insert_with(|| {
                        Box::new(BufMem {
                            length: 0,
                            data: core::ptr::null_mut(),
                            max: 0,
                            flags: 0,
                        })
                    });
                    b.length = length;
                    b.data = data;
                    b.max = max;
                    let bp: *mut BufMem = &mut **b;
                    // SAFETY: `ptr`: writable `BUF_MEM **` (contract of
                    // `BIO_get_mem_ptr`).
                    unsafe { ffi::set(ptr.cast::<*mut BufMem>(), bp) };
                }
                1
            }
            CTRL_GET_CLOSE => c_long::from(self.shutdown),
            CTRL_SET_CLOSE => {
                self.shutdown = c_int::try_from(num).unwrap_or(1);
                1
            }
            CTRL_WPENDING => 0,
            CTRL_PENDING => long(remain),
            CTRL_DUP | CTRL_FLUSH => 1,
            _ => 0,
        }
    }

    /// Open `FILE *`, if any.
    fn fp(&self) -> Option<*mut CFile> {
        match self.io {
            Io::File(f) if self.init && !f.is_null() => Some(f),
            _ => None,
        }
    }

    /// Closes the owned file (`file_free`).
    fn file_free(&mut self) {
        if self.shutdown != 0 {
            if let Some(f) = self.fp() {
                // SAFETY: open `FILE *`, owned (`BIO_CLOSE`).
                unsafe { fclose(f) };
                self.io = Io::File(core::ptr::null_mut());
            }
            self.init = false;
        }
    }

    /// `file_ctrl`.
    fn file_ctrl(&mut self, cmd: c_int, num: c_long, ptr: *mut c_void) -> c_long {
        let fp = self.fp();
        match cmd {
            C_FILE_SEEK | CTRL_RESET => fp.map_or(-1, |f| {
                // SAFETY: open `FILE *`.
                c_long::from(unsafe { fseek(f, num, 0) })
            }),
            CTRL_EOF => fp.map_or(0, |f| {
                // SAFETY: open `FILE *`.
                c_long::from(unsafe { feof(f) } != 0)
            }),
            C_FILE_TELL | CTRL_INFO => fp.map_or(-1, |f| {
                // SAFETY: open `FILE *`.
                unsafe { ftell(f) }
            }),
            C_SET_FILE_PTR => {
                self.file_free();
                self.shutdown = c_int::try_from(num & CLOSE).unwrap_or(0);
                self.io = Io::File(ptr.cast());
                self.init = !ptr.is_null();
                1
            }
            C_SET_FILENAME => self.set_filename(num, ptr.cast_const().cast()),
            C_GET_FILE_PTR => {
                if !ptr.is_null() {
                    let f = match self.io {
                        Io::File(f) => f,
                        Io::Mem(_)
                        | Io::Desc(_)
                        | Io::Dgram(_)
                        | Io::Udp(_)
                        | Io::Custom
                        | Io::B64(_) => core::ptr::null_mut(),
                    };
                    // SAFETY: `ptr`: writable `FILE **` (contract).
                    unsafe { ffi::set(ptr.cast::<*mut CFile>(), f) };
                }
                1
            }
            CTRL_GET_CLOSE => c_long::from(self.shutdown),
            CTRL_SET_CLOSE => {
                self.shutdown = c_int::try_from(num).unwrap_or(1);
                1
            }
            CTRL_FLUSH => {
                let Some(f) = fp else {
                    return 1;
                };
                // SAFETY: open `FILE *`.
                if unsafe { fflush(f) } == -1 {
                    sys_error(c"file_ctrl", errno(), "calling fflush()");
                    return 0;
                }
                1
            }
            CTRL_DUP => 1,
            _ => 0,
        }
    }

    /// `BIO_C_SET_FILENAME` (`BIO_read_filename`, `BIO_write_filename`…).
    fn set_filename(&mut self, num: c_long, name: *const c_char) -> c_long {
        self.file_free();
        self.shutdown = c_int::try_from(num & CLOSE).unwrap_or(0);
        let mode: &CStr = if num & FP_APPEND != 0 {
            if num & FP_READ != 0 { c"a+" } else { c"a" }
        } else if num & FP_READ != 0 && num & FP_WRITE != 0 {
            c"r+"
        } else if num & FP_WRITE != 0 {
            c"w"
        } else if num & FP_READ != 0 {
            c"r"
        } else {
            raise!(lib::BIO, R_BAD_FOPEN_MODE, c"file_ctrl");
            return 0;
        };
        // SAFETY: valid C string or null (contract), bounded.
        let Some(n) = (unsafe { ffi::cstr(name) }) else {
            raise!(lib::CRYPTO, reason::PASSED_NULL_PARAMETER, c"file_ctrl");
            return 0;
        };
        // SAFETY: `name` is a NUL-terminated C string (checked by
        // `ffi::cstr`), so is `mode`.
        let f = unsafe { fopen(name, mode.as_ptr()) };
        if f.is_null() {
            let e = errno();
            sys_error(
                c"file_ctrl",
                e,
                &format!(
                    "calling fopen({}, {})",
                    String::from_utf8_lossy(n),
                    mode.to_string_lossy()
                ),
            );
            return 0;
        }
        self.io = Io::File(f);
        self.init = true;
        1
    }

    /// `mem_gets` / `file_gets`.
    ///
    /// # Safety
    ///
    /// `buf` must be writable over `size` bytes.
    unsafe fn method_gets(&mut self, buf: *mut c_char, size: c_int) -> c_int {
        match &mut self.io {
            Io::Mem(m) => {
                self.flags &= !(FLAGS_RWS | FLAGS_SHOULD_RETRY);
                let avail = m.unread().len().min(c_int::MAX as usize);
                let j = match usize::try_from(size - 1) {
                    Ok(s) if s < avail => s,
                    Ok(_) => avail,
                    Err(_) => 0,
                };
                if j == 0 {
                    if size > 0 {
                        // SAFETY: `buf` writable over `size ≥ 1` byte.
                        unsafe { ffi::set(buf, 0) };
                    }
                    return 0;
                }
                let i = m
                    .unread()
                    .get(..j)
                    .and_then(|s| s.iter().position(|&b| b == b'\n'))
                    .map_or(j, |p| p + 1);
                let _ = m;
                // SAFETY: `buf` writable over `size > j ≥ i` bytes.
                let r = unsafe { self.method_read(buf.cast(), c_int::try_from(i).unwrap_or(0)) };
                if let Ok(n) = usize::try_from(r)
                    && n > 0
                {
                    // SAFETY: `n ≤ i < size`: inside the buffer.
                    unsafe { ffi::set(buf.wrapping_add(n), 0) };
                }
                r
            }
            Io::File(_) => {
                if size <= 0 {
                    return 0;
                }
                // SAFETY: `buf` writable over `size ≥ 1` byte.
                unsafe { ffi::set(buf, 0) };
                let Some(f) = self.fp() else {
                    return 0;
                };
                // SAFETY: open `FILE *`; `buf` writable over `size`
                // bytes.
                if unsafe { fgets(buf, size, f) }.is_null() {
                    return 0;
                }
                let cap = usize::try_from(size).unwrap_or(0);
                // SAFETY: `fgets` wrote a NUL-terminated string within the
                // `size` bytes of `buf`.
                let s = unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), cap) };
                c_int::try_from(s.iter().position(|&b| b == 0).unwrap_or(cap)).unwrap_or(0)
            }
            Io::Custom | Io::B64(_) => {
                // No `bgets` (application methods: `meth::gets_any`).
                raise!(lib::BIO, R_UNSUPPORTED_METHOD, c"BIO_gets");
                -2
            }
            Io::Desc(_) | Io::Dgram(_) | Io::Udp(_) if self.method.kind != Kind::Fd => {
                // `sock` and `dgram_pair` have no `bgets`.
                raise!(lib::BIO, R_UNSUPPORTED_METHOD, c"BIO_gets");
                -2
            }
            Io::Desc(_) | Io::Dgram(_) | Io::Udp(_) => {
                // `fd_gets`: byte by byte up to and including `\n`.
                let Ok(cap) = usize::try_from(size) else {
                    return 0;
                };
                if cap == 0 {
                    return 0;
                }
                let mut n = 0usize;
                while n + 1 < cap {
                    let at = buf.wrapping_add(n);
                    // SAFETY: `n < size - 1`: inside the buffer (contract).
                    if unsafe { self.method_read(at.cast(), 1) } <= 0 {
                        break;
                    }
                    n += 1;
                    // SAFETY: byte written just above.
                    if unsafe { at.read() } == b'\n' as c_char {
                        break;
                    }
                }
                // SAFETY: `n < size`: inside the buffer.
                unsafe { ffi::set(buf.wrapping_add(n), 0) };
                c_int::try_from(n).unwrap_or(c_int::MAX)
            }
        }
    }

    /// Hands `f` everything left to read, then consumes the number of bytes
    /// it reports (PEM / DER reading); `None` if the BIO is not readable or
    /// exceeds [`MAX_INPUT`].
    pub(crate) fn with_input<R>(&mut self, f: impl FnOnce(&[u8]) -> (usize, R)) -> Option<R> {
        if !self.init {
            raise!(lib::BIO, R_UNINITIALIZED, c"bio_read_intern");
            return None;
        }
        match &mut self.io {
            Io::Mem(m) => {
                let input = m.unread();
                let (used, r) = f(input);
                let used = used.min(input.len());
                m.pos += used;
                self.num_read += used as u64;
                Some(r)
            }
            Io::File(_) => {
                let fp = match self.io {
                    Io::File(f) if !f.is_null() => f,
                    _ => return None,
                };
                // SAFETY: open `FILE *`.
                let start = unsafe { ftell(fp) };
                let mut all = crypto_core::secret::SecretBytes::zeroed(0);
                let mut chunk = [0u8; 4096];
                loop {
                    // SAFETY: open `FILE *`; `chunk` writable.
                    let n = unsafe { fread(chunk.as_mut_ptr().cast(), 1, chunk.len(), fp) };
                    if n == 0 {
                        break;
                    }
                    let mut grown = crypto_core::secret::SecretBytes::zeroed(all.len() + n);
                    let dst = grown.expose_secret_mut();
                    dst.get_mut(..all.len())?
                        .copy_from_slice(all.expose_secret());
                    dst.get_mut(all.len()..)?.copy_from_slice(chunk.get(..n)?);
                    all = grown;
                    if all.len() > MAX_INPUT {
                        chunk.fill(0);
                        return None;
                    }
                }
                chunk.fill(0);
                let (used, r) = f(all.expose_secret());
                let used = used.min(all.len());
                self.num_read += used as u64;
                if start >= 0 {
                    let pos = start.saturating_add(c_long::try_from(used).unwrap_or(c_long::MAX));
                    // SAFETY: open `FILE *`.
                    unsafe { fseek(fp, pos, 0) };
                }
                Some(r)
            }
            Io::Desc(_) | Io::Dgram(_) | Io::Udp(_) => {
                raise!(lib::BIO, R_UNSUPPORTED_METHOD, c"bio_read_intern");
                None
            }
            Io::Custom | Io::B64(_) => self.with_stream_input(f),
        }
    }

    /// [`Bio::with_input`] for a stream (application method, filter): reads
    /// up to the end (or a retry), hands everything to `f`, and keeps the
    /// unconsumed bytes for the next reads.
    fn with_stream_input<R>(&mut self, f: impl FnOnce(&[u8]) -> (usize, R)) -> Option<R> {
        let p: *mut Self = self;
        let mut all = crypto_core::secret::SecretBytes::zeroed(0);
        let mut chunk = [0u8; 4096];
        loop {
            // SAFETY: `p` comes from `self`, not used otherwise meanwhile
            // (application callbacks receive it as their `BIO *`); `chunk`
            // writable.
            let (r, n) = unsafe { meth::read_any(p, chunk.as_mut_ptr(), chunk.len()) };
            if r <= 0 || n == 0 {
                break;
            }
            let mut grown = crypto_core::secret::SecretBytes::zeroed(all.len() + n);
            let dst = grown.expose_secret_mut();
            dst.get_mut(..all.len())?
                .copy_from_slice(all.expose_secret());
            dst.get_mut(all.len()..)?.copy_from_slice(chunk.get(..n)?);
            all = grown;
            if all.len() > MAX_INPUT {
                chunk.fill(0);
                return None;
            }
        }
        chunk.fill(0);
        let (used, r) = f(all.expose_secret());
        let rest = all
            .expose_secret()
            .get(used.min(all.len())..)
            .unwrap_or_default();
        wipe(&mut self.unread);
        self.unread = rest.to_vec();
        Some(r)
    }

    /// Writes all of `data` (PEM / DER writing); `false` on failure.
    pub(crate) fn write_all(&mut self, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let p: *mut Self = self;
        // SAFETY: `p` comes from `self`, not used otherwise meanwhile
        // (application callbacks receive it as their `BIO *`).
        let (r, n) = unsafe { meth::write_any(p, Some(data), data.len()) };
        r > 0 && n == data.len()
    }
}

/// `BIO *` → `&mut Bio`.
///
/// # Safety
///
/// `p` must be null or a live BIO created by OpenTLS, not used elsewhere
/// during `'a` (BIOs are not shared across threads without
/// synchronization, as in OpenSSL).
pub(crate) unsafe fn bio_mut<'a>(p: *mut Bio) -> Option<&'a mut Bio> {
    // SAFETY: (a) nullness tested by `as_mut`, alignment guaranteed by
    // `Box`; (b) whole object; (c) exclusivity: contract above.
    unsafe { p.as_mut() }
}

// ---------------------------------------------------------------------------
// Creation and freeing
// ---------------------------------------------------------------------------

/// `BIO_new`.
///
/// # Safety
///
/// `method` must be null or returned by `BIO_s_mem` / `BIO_s_secmem` /
/// `BIO_s_file` (compared by address, never read otherwise).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_new(method_: *const BioMethod) -> *mut Bio {
    ffi::guard(core::ptr::null_mut(), || {
        if let Some(m) = method(method_) {
            return ffi::into_raw(Bio::new(m));
        }
        // SAFETY: (a)–(c) null or a method from `BIO_meth_new`, alive as
        // long as its BIOs (contract); only atomics change through it.
        match unsafe { method_.as_ref() } {
            Some(m) if m.kind == Kind::Custom => meth::new_custom(m),
            _ => {
                raise!(lib::BIO, R_UNSUPPORTED_METHOD, c"BIO_new_ex");
                core::ptr::null_mut()
            }
        }
    })
}

/// `BIO_new_ex` (library context ignored).
///
/// # Safety
///
/// See [`BIO_new`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_new_ex(_libctx: *mut c_void, method_: *const BioMethod) -> *mut Bio {
    crate::ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `BIO_new`.
        unsafe { BIO_new(method_) }
    })
}

/// `BIO_new_mem_buf`: read-only memory BIO over a **copy** of `buf`
/// (`len < 0`: NUL-terminated C string).
///
/// # Safety
///
/// `buf` must be null, valid over `len` bytes, or a C string if `len < 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_new_mem_buf(buf: *const c_void, len: c_int) -> *mut Bio {
    ffi::guard(core::ptr::null_mut(), || {
        if buf.is_null() {
            raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, c"BIO_new_mem_buf");
            return core::ptr::null_mut();
        }
        let data = if len < 0 {
            // SAFETY: C string (contract), read within the bound.
            unsafe { ffi::cstr_bounded(buf.cast(), MAX_STRING) }
        } else {
            // SAFETY: `buf` valid over `len` bytes (contract).
            unsafe { ffi::bytes_int(buf.cast(), len) }
        };
        let Some(data) = data else {
            raise!(lib::BIO, R_LENGTH_TOO_LONG, c"BIO_new_mem_buf");
            return core::ptr::null_mut();
        };
        let mut b = Bio::new(&MEM);
        if let Io::Mem(m) = &mut b.io {
            m.data = data.to_vec();
        }
        b.flags |= FLAGS_MEM_RDONLY;
        b.num = 0;
        ffi::into_raw(b)
    })
}

/// `BIO_new_file`: `fopen(filename, mode)`.
///
/// # Safety
///
/// `filename` and `mode` must be null or valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_new_file(filename: *const c_char, mode: *const c_char) -> *mut Bio {
    const FUNC: &CStr = c"BIO_new_file";
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: valid C string or null (contract), bounded.
        let name = unsafe { ffi::cstr(filename) };
        // SAFETY: (a)–(b) `mode`: null (refused) or a NUL-terminated C string
        // (C contract), read at most up to the `ffi` bound; (c) read only
        // during the call.
        let m = unsafe { ffi::cstr(mode) };
        let (Some(name), Some(m)) = (name, m) else {
            raise!(lib::CRYPTO, reason::PASSED_NULL_PARAMETER, FUNC);
            return core::ptr::null_mut();
        };
        let mut flags = CLOSE;
        if !m.contains(&b'b') {
            flags |= FP_TEXT;
        }
        // SAFETY: two NUL-terminated C strings (checked by `ffi::cstr`).
        let f = unsafe { fopen(filename, mode) };
        if f.is_null() {
            let e = errno();
            raise!(
                lib::SYS,
                e,
                FUNC,
                &format!(
                    "calling fopen({}, {})",
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(m)
                )
            );
            // ENOENT (2), ENXIO (6).
            if e == 2 || e == 6 {
                raise!(lib::BIO, R_NO_SUCH_FILE, FUNC);
            } else {
                raise!(lib::BIO, R_SYS_LIB, FUNC);
            }
            return core::ptr::null_mut();
        }
        let mut b = Bio::new(&FILE);
        b.file_ctrl(C_SET_FILE_PTR, flags, f.cast());
        ffi::into_raw(b)
    })
}

/// `BIO_new_fp`: BIO over a caller's `FILE *`.
///
/// # Safety
///
/// `stream` must be null or an open `FILE *`, alive as long as the BIO uses
/// it (and closed by the BIO if `close_flag` contains `BIO_CLOSE`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_new_fp(stream: *mut CFile, close_flag: c_int) -> *mut Bio {
    ffi::guard(core::ptr::null_mut(), || {
        let mut b = Bio::new(&FILE);
        b.file_ctrl(C_SET_FILE_PTR, c_long::from(close_flag), stream.cast());
        ffi::into_raw(b)
    })
}

/// Runs `f` on a temporary BIO over the caller's `FILE *`, which is not
/// closed (`PEM_*` and `BN_*` functions taking a `FILE *`); `None` with
/// an error if `fp` is null.
///
/// # Safety
///
/// `fp`: null or an open `FILE *`, not used elsewhere during the call.
pub(crate) unsafe fn with_fp<R>(fp: *mut CFile, f: impl FnOnce(*mut Bio) -> R) -> Option<R> {
    if fp.is_null() {
        raise!(lib::BIO, reason::PASSED_NULL_PARAMETER, c"BIO_new_fp");
        return None;
    }
    // SAFETY: open `FILE *` (contract), left open (`BIO_NOCLOSE`).
    let b = unsafe { BIO_new_fp(fp, 0) };
    if b.is_null() {
        return None;
    }
    let r = f(b);
    // SAFETY: BIO created above, given to nobody.
    unsafe { BIO_free(b) };
    Some(r)
}

/// `BIO_free`: 1 if the BIO existed (reference released), 0 otherwise.
///
/// # Safety
///
/// `a` must be null or a live BIO; it must not be used after its last
/// reference is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_free(a: *mut Bio) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { meth::free_any(a) })
}

/// `BIO_vfree`.
///
/// # Safety
///
/// See [`BIO_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_vfree(a: *mut Bio) {
    crate::ffi::guard((), || {
        // SAFETY: (a)–(b) `a`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { BIO_free(a) };
    })
}

/// `BIO_free_all`: no filter chain, frees `a` only.
///
/// # Safety
///
/// See [`BIO_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_free_all(a: *mut Bio) {
    // SAFETY: contract forwarded (every BIO of the chain).
    crate::ffi::guard((), || unsafe { meth::free_all(a) })
}

/// `BIO_up_ref`.
///
/// # Safety
///
/// `a` must be a live BIO.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_up_ref(a: *mut Bio) -> c_int {
    ffi::guard(0, || {
        // SAFETY: live BIO or null (contract).
        let Some(b) = (unsafe { a.as_ref() }) else {
            return 0;
        };
        c_int::from(b.refs.fetch_add(1, Ordering::AcqRel) >= 1)
    })
}

// ---------------------------------------------------------------------------
// Reading and writing
// ---------------------------------------------------------------------------

/// `BIO_read`.
///
/// # Safety
///
/// `b`: live BIO or null; `data`: null or writable over `dlen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_read(b: *mut Bio, data: *mut c_void, dlen: c_int) -> c_int {
    ffi::guard(-1, || {
        let Ok(len) = usize::try_from(dlen) else {
            raise!(lib::BIO, reason::PASSED_INVALID_ARGUMENT, c"BIO_read");
            return -1;
        };
        // SAFETY: `b` null or live, `data` writable over `dlen` bytes
        // (contract).
        let (ret, n) = unsafe { meth::read_any(b, data.cast(), len) };
        if ret > 0 {
            c_int::try_from(n).unwrap_or(c_int::MAX)
        } else {
            ret
        }
    })
}

/// `BIO_read_ex`: 1 if bytes were read.
///
/// # Safety
///
/// See [`BIO_read`]; `readbytes`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_read_ex(
    b: *mut Bio,
    data: *mut c_void,
    dlen: usize,
    readbytes: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: `b` null or live, `data` writable over `dlen` bytes
        // (contract).
        let (ret, n) = unsafe { meth::read_any(b, data.cast(), dlen) };
        // SAFETY: `readbytes` null or writable (contract).
        unsafe { ffi::set(readbytes, n) };
        c_int::from(ret > 0)
    })
}

/// `BIO_write`.
///
/// # Safety
///
/// `b`: live BIO or null; `data`: null or readable over `dlen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_write(b: *mut Bio, data: *const c_void, dlen: c_int) -> c_int {
    ffi::guard(-1, || {
        let Ok(len) = usize::try_from(dlen) else {
            return 0;
        };
        if len == 0 || b.is_null() {
            return 0;
        }
        // SAFETY: `data` readable over `dlen` bytes (contract).
        let src = unsafe { ffi::bytes(data.cast(), len) };
        // SAFETY: live BIO (contract).
        let (ret, n) = unsafe { meth::write_any(b, src, len) };
        if ret > 0 {
            c_int::try_from(n).unwrap_or(c_int::MAX)
        } else {
            ret
        }
    })
}

/// `BIO_write_ex`.
///
/// # Safety
///
/// See [`BIO_write`]; `written`: null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_write_ex(
    b: *mut Bio,
    data: *const c_void,
    dlen: usize,
    written: *mut usize,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: `written` null or writable (contract).
        unsafe { ffi::set(written, 0) };
        if b.is_null() {
            return 0;
        }
        // SAFETY: `data` readable over `dlen` bytes (contract).
        let src = unsafe { ffi::bytes(data.cast(), dlen) };
        // SAFETY: live BIO (contract).
        let (ret, n) = unsafe { meth::write_any(b, src, dlen) };
        // SAFETY: (a) `written`: nullness tested by `ffi::set`, unaligned
        // write; (b) writable for one value (C contract); (c) exclusive during
        // the call.
        unsafe { ffi::set(written, n) };
        c_int::from(ret > 0 || dlen == 0)
    })
}

/// `BIO_puts`: writes a C string (without its NUL).
///
/// # Safety
///
/// `b`: live BIO or null; `buf`: valid C string or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_puts(b: *mut Bio, buf: *const c_char) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(-1, || unsafe { meth::puts_any(b, buf) })
}

/// `BIO_gets`: reads one line (with its `\n`) into `buf`, NUL-terminated.
///
/// # Safety
///
/// `b`: live BIO or null; `buf`: writable over `size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_gets(b: *mut Bio, buf: *mut c_char, size: c_int) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(-1, || unsafe { meth::gets_any(b, buf, size) })
}

// ---------------------------------------------------------------------------
// Control
// ---------------------------------------------------------------------------

/// `BIO_ctrl` (`BIO_reset`, `BIO_get_mem_data`, `BIO_set_close`,
/// `BIO_read_filename`… are macros over this function).
///
/// # Safety
///
/// `b`: live BIO or null; `parg`: as `cmd` requires (`char **` for
/// `BIO_CTRL_INFO`, `BUF_MEM **`, `FILE *`, file name…).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ctrl(
    b: *mut Bio,
    cmd: c_int,
    larg: c_long,
    parg: *mut c_void,
) -> c_long {
    // SAFETY: contract forwarded.
    ffi::guard(0, || unsafe { meth::ctrl_any(b, cmd, larg, parg) })
}

/// `BIO_int_ctrl` (`BIO_set_fd` is a macro over it).
///
/// # Safety
///
/// `b`: live BIO or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_int_ctrl(
    b: *mut Bio,
    cmd: c_int,
    larg: c_long,
    iarg: c_int,
) -> c_long {
    crate::ffi::guard(0, || {
        let mut i = iarg;
        // SAFETY: contract forwarded; `&mut i` lives during the call.
        unsafe { BIO_ctrl(b, cmd, larg, (&raw mut i).cast()) }
    })
}

/// New descriptor BIO over `fd` (`BIO_new_socket`, `BIO_new_fd`).
fn new_desc(m: &'static BioMethod, fd: c_int, close_flag: c_int) -> *mut Bio {
    let mut b = Bio::new(m);
    b.io = Io::Desc(fd);
    b.shutdown = close_flag;
    b.init = true;
    ffi::into_raw(b)
}

/// `BIO_new_socket` (`close_flag`: `BIO_CLOSE` closes `fd` with the BIO).
#[unsafe(no_mangle)]
pub extern "C" fn BIO_new_socket(fd: c_int, close_flag: c_int) -> *mut Bio {
    ffi::guard(core::ptr::null_mut(), || new_desc(&SOCKET, fd, close_flag))
}

/// `BIO_new_fd`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_new_fd(fd: c_int, close_flag: c_int) -> *mut Bio {
    ffi::guard(core::ptr::null_mut(), || new_desc(&FD, fd, close_flag))
}

/// `BIO_sock_should_retry`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_sock_should_retry(i: c_int) -> c_int {
    crate::ffi::guard(0, || c_int::from(should_retry(i)))
}

/// `BIO_fd_should_retry`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_fd_should_retry(i: c_int) -> c_int {
    crate::ffi::guard(0, || c_int::from(should_retry(i)))
}

/// `BIO_sock_non_fatal_error`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_sock_non_fatal_error(err: c_int) -> c_int {
    crate::ffi::guard(0, || c_int::from(non_fatal(err)))
}

/// `BIO_fd_non_fatal_error`.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_fd_non_fatal_error(err: c_int) -> c_int {
    crate::ffi::guard(0, || c_int::from(non_fatal(err)))
}

/// `BIO_socket_nbio`: non-blocking (`mode` ≠ 0) or blocking mode; 1 on
/// success.
#[unsafe(no_mangle)]
pub extern "C" fn BIO_socket_nbio(fd: c_int, mode: c_int) -> c_int {
    crate::ffi::guard(0, || {
        /// `F_GETFL`, `F_SETFL`, `O_NONBLOCK` (Linux).
        const F_GETFL: c_int = 3;
        const F_SETFL: c_int = 4;
        const O_NONBLOCK: c_int = 0o4000;
        ffi::guard(0, || {
            // SAFETY: `fcntl(F_GETFL)` only reads the descriptor (an
            // invalid descriptor yields `EBADF`).
            let l = unsafe { fcntl(fd, F_GETFL, 0) };
            if l == -1 {
                raise!(lib::SYS, errno(), c"BIO_socket_nbio", "calling fcntl()");
                return 0;
            }
            let l = if mode != 0 {
                l | O_NONBLOCK
            } else {
                l & !O_NONBLOCK
            };
            // SAFETY: as above; only the status flags change.
            if unsafe { fcntl(fd, F_SETFL, l) } < 0 {
                raise!(lib::SYS, errno(), c"BIO_socket_nbio", "calling fcntl()");
                return 0;
            }
            1
        })
    })
}

/// `BIO_ctrl_pending`.
///
/// # Safety
///
/// See [`BIO_ctrl`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ctrl_pending(b: *mut Bio) -> usize {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `BIO_ctrl`.
        usize::try_from(unsafe { BIO_ctrl(b, CTRL_PENDING, 0, core::ptr::null_mut()) }).unwrap_or(0)
    })
}

/// `BIO_ctrl_wpending`.
///
/// # Safety
///
/// See [`BIO_ctrl`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_ctrl_wpending(b: *mut Bio) -> usize {
    crate::ffi::guard(0, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `BIO_ctrl`.
        usize::try_from(unsafe { BIO_ctrl(b, CTRL_WPENDING, 0, core::ptr::null_mut()) })
            .unwrap_or(0)
    })
}

/// `BIO_eof`.
///
/// # Safety
///
/// `b` must be a live BIO (or null: 1).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_eof(b: *mut Bio) -> c_int {
    // SAFETY: contract forwarded.
    ffi::guard(1, || unsafe { meth::eof_any(b) })
}

/// `BIO_test_flags`.
///
/// # Safety
///
/// `b` must be a live BIO (or null: 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_test_flags(b: *const Bio, flags: c_int) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: live BIO or null (contract).
        unsafe { b.as_ref() }.map_or(0, |b| b.flags & flags)
    })
}

/// `BIO_set_flags`.
///
/// # Safety
///
/// See `bio_mut`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_set_flags(b: *mut Bio, flags: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `b`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(b) = unsafe { bio_mut(b) } {
            b.flags |= flags;
        }
    })
}

/// `BIO_clear_flags`.
///
/// # Safety
///
/// See `bio_mut`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_clear_flags(b: *mut Bio, flags: c_int) {
    crate::ffi::guard((), || {
        // SAFETY: (a) `b`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(b) = unsafe { bio_mut(b) } {
            b.flags &= !flags;
        }
    })
}

/// `BIO_number_read`.
///
/// # Safety
///
/// `b` must be a live BIO or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_number_read(b: *const Bio) -> u64 {
    crate::ffi::guard(0, || {
        // SAFETY: live BIO or null (contract).
        unsafe { b.as_ref() }.map_or(0, |b| b.num_read)
    })
}

/// `BIO_number_written`.
///
/// # Safety
///
/// `b` must be a live BIO or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_number_written(b: *const Bio) -> u64 {
    crate::ffi::guard(0, || {
        // SAFETY: live BIO or null (contract).
        unsafe { b.as_ref() }.map_or(0, |b| b.num_write)
    })
}

/// `BIO_method_type`.
///
/// # Safety
///
/// `b` must be a live BIO or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_method_type(b: *const Bio) -> c_int {
    crate::ffi::guard(0, || {
        // SAFETY: live BIO or null (contract).
        unsafe { b.as_ref() }.map_or(0, |b| b.method.type_)
    })
}

/// `BIO_method_name`.
///
/// # Safety
///
/// `b` must be a live BIO or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn BIO_method_name(b: *const Bio) -> *const c_char {
    crate::ffi::guard(core::ptr::null(), || {
        // SAFETY: live BIO or null (contract).
        unsafe { b.as_ref() }.map_or(core::ptr::null(), |b| b.method.name.as_ptr())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_buffer_reads_compacts_and_grows() {
        let mut m = Mem::new();
        m.append(b"hello");
        m.pos = 2;
        m.append(b" world, longer than the first capacity");
        assert_eq!(m.unread(), b"llo world, longer than the first capacity");
        assert_eq!(m.pos, 0);
        m.wipe();
        assert!(m.unread().is_empty());
    }

    #[test]
    fn read_only_buffer_refuses_writes_and_rewinds() {
        let b = ffi::into_raw({
            let mut b = Bio::new(&MEM);
            if let Io::Mem(m) = &mut b.io {
                m.data = b"abc".to_vec();
            }
            b.flags |= FLAGS_MEM_RDONLY;
            b.num = 0;
            b
        });
        let mut buf = [0u8; 8];
        // SAFETY: BIO created above, 8-byte buffer.
        assert_eq!(unsafe { BIO_read(b, buf.as_mut_ptr().cast(), 8) }, 3);
        // SAFETY: live BIO, one readable byte.
        assert_eq!(unsafe { BIO_write(b, b"x".as_ptr().cast(), 1) }, -1);
        // SAFETY: BIO vivant.
        let reset = unsafe { BIO_ctrl(b, CTRL_RESET, 0, core::ptr::null_mut()) };
        assert_eq!(reset, 1);
        // SAFETY: BIO vivant.
        assert_eq!(unsafe { BIO_ctrl_pending(b) }, 3);
        // SAFETY: last reference, not used afterwards.
        assert_eq!(unsafe { BIO_free(b) }, 1);
        crate::err::clear();
    }
}
