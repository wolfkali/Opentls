//! Linux kernel TLS (kTLS) offload, safe interface (decisions.md §1.38).
//!
//! After a TLS handshake, the record protection of one direction can be
//! handed to the kernel: [`enable_ulp`] attaches the `tls` upper layer
//! protocol to a connected TCP socket, [`set_crypto`] gives the kernel the
//! key, IV and next record sequence number of one direction
//! ([`CryptoInfo`], the `tls12_crypto_info_*` structures of
//! `<linux/tls.h>`). From then on, plain `write` / `read` on the socket carry
//! application data (the kernel seals and opens the records); other record
//! types go through [`send_record`] (`TLS_SET_RECORD_TYPE` control message)
//! and arrive through [`recv_record`] (`TLS_GET_RECORD_TYPE`).
//!
//! - Ciphers: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, TLS 1.2 and 1.3
//!   (the kernel's others are outside the active base, CLAUDE.md §0.2).
//! - Any failure of [`enable_ulp`] or of the first [`set_crypto`] of a
//!   direction leaves the socket usable by a user-space record layer (the
//!   `tls` layer without keys passes bytes through): callers fall back.
//!   A kernel without the module (`ENOENT`: not loaded, autoloading needs
//!   `CAP_NET_ADMIN`) or without `TCP_ULP` (`ENOPROTOOPT`) is the common
//!   case.
//! - TLS 1.3 key updates: [`set_crypto`] again on the same direction (Linux
//!   ≥ 6.14; older kernels answer `EBUSY`). After receiving a `KeyUpdate`,
//!   the kernel pauses reception until the new receive key is set.
//! - Secrets: [`CryptoInfo`] is wiped on drop and never printed; the kernel
//!   keeps its own copy.
//! - Linux on 64-bit little-endian targets only (x86_64, aarch64); elsewhere
//!   every call fails with `ErrorKind::Unsupported`.
//!
//! The control-message parser ([`record_type_from_control`]) is safe code
//! over the bytes the kernel wrote, fuzzed by `fuzz_targets/ktls_cmsg.rs`.
//!
//! Validation: tests of this module (structure layouts against
//! `<linux/tls.h>`, control messages); loopback tests in `tls-proto` and
//! `opentls` (skipped when the kernel module is not available).

use std::io;
use std::os::fd::BorrowedFd;

use crate::Error;

/// `SOL_TCP`.
const SOL_TCP: i32 = 6;
/// `TCP_ULP`.
const TCP_ULP: i32 = 31;
/// `SOL_TLS`.
pub const SOL_TLS: i32 = 282;
/// `TLS_TX`.
const TLS_TX: i32 = 1;
/// `TLS_RX`.
const TLS_RX: i32 = 2;
/// `TLS_SET_RECORD_TYPE` (control message type, sending).
const TLS_SET_RECORD_TYPE: i32 = 1;
/// `TLS_GET_RECORD_TYPE` (control message type, receiving).
pub const TLS_GET_RECORD_TYPE: i32 = 2;
/// `MSG_CTRUNC`.
const MSG_CTRUNC: i32 = 0x8;

/// `TLS_1_2_VERSION`.
const TLS_1_2_VERSION: u16 = 0x0303;
/// `TLS_1_3_VERSION`.
const TLS_1_3_VERSION: u16 = 0x0304;
/// `TLS_CIPHER_AES_GCM_128`.
const TLS_CIPHER_AES_GCM_128: u16 = 51;
/// `TLS_CIPHER_AES_GCM_256`.
const TLS_CIPHER_AES_GCM_256: u16 = 52;
/// `TLS_CIPHER_CHACHA20_POLY1305`.
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

/// Record content type `application_data`.
pub const RECORD_APPLICATION_DATA: u8 = 23;

/// Size of `struct cmsghdr` (64-bit: `size_t` length, two `int`s), also
/// `CMSG_ALIGN(sizeof(struct cmsghdr))`.
const CMSG_HDR: usize = 16;
/// Alignment of control messages (`CMSG_ALIGN`, `sizeof(size_t)`).
const CMSG_ALIGN: usize = 8;

/// Largest `tls12_crypto_info_*` structure used (AES-256-GCM,
/// ChaCha20-Poly1305: 56 bytes).
const MAX_INFO_LEN: usize = 56;

/// Direction of a connection handed to the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Sending (`TLS_TX`).
    Tx,
    /// Receiving (`TLS_RX`).
    Rx,
}

/// Protocol version of the records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// TLS 1.2 (explicit nonce for AES-GCM).
    Tls12,
    /// TLS 1.3 (inner content type, nonce = IV ⊕ sequence number).
    Tls13,
}

/// AEAD of the records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    /// AES-128-GCM.
    Aes128Gcm,
    /// AES-256-GCM.
    Aes256Gcm,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305,
}

impl Cipher {
    /// Key size in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }
}

/// Record protection state of one direction in the kernel's layout
/// (`struct tls12_crypto_info_aes_gcm_128`, `…_aes_gcm_256`,
/// `…_chacha20_poly1305`): wiped on drop, never printed.
pub struct CryptoInfo {
    /// Encoded structure (native byte order for the two `__u16` fields).
    bytes: [u8; MAX_INFO_LEN],
    /// Size of the structure for this cipher.
    len: usize,
}

impl core::fmt::Debug for CryptoInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CryptoInfo(redacted)")
    }
}

impl Drop for CryptoInfo {
    fn drop(&mut self) {
        crate::sys::zeroize_bytes(&mut self.bytes);
    }
}

impl CryptoInfo {
    /// State of one direction: `key`, 12-byte nonce base `iv` as the record
    /// layer uses it (AES-GCM: 4-byte salt then 8 bytes, which in TLS 1.2
    /// are the next explicit nonce; ChaCha20-Poly1305: the whole IV), and
    /// `rec_seq`, the sequence number of the next record.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `key` does not have the cipher's size.
    pub fn new(
        version: Version,
        cipher: Cipher,
        key: &[u8],
        iv: &[u8; 12],
        rec_seq: u64,
    ) -> Result<Self, Error> {
        if key.len() != cipher.key_len() {
            return Err(Error::InvalidLength);
        }
        let ver = match version {
            Version::Tls12 => TLS_1_2_VERSION,
            Version::Tls13 => TLS_1_3_VERSION,
        };
        let (code, salt, nonce) = match cipher {
            Cipher::Aes128Gcm => (TLS_CIPHER_AES_GCM_128, iv.get(..4), iv.get(4..)),
            Cipher::Aes256Gcm => (TLS_CIPHER_AES_GCM_256, iv.get(..4), iv.get(4..)),
            Cipher::ChaCha20Poly1305 => (
                TLS_CIPHER_CHACHA20_POLY1305,
                Some(&[][..]),
                Some(iv.as_slice()),
            ),
        };
        let (Some(salt), Some(nonce)) = (salt, nonce) else {
            return Err(Error::InvalidLength);
        };
        let mut out = Self {
            bytes: [0; MAX_INFO_LEN],
            len: 0,
        };
        // `struct tls_crypto_info` then `iv`, `key`, `salt`, `rec_seq`: byte
        // arrays after two `__u16`, no padding.
        let seq = rec_seq.to_be_bytes();
        let parts: [&[u8]; 6] = [
            &ver.to_ne_bytes(),
            &code.to_ne_bytes(),
            nonce,
            key,
            salt,
            &seq,
        ];
        let mut at = 0;
        for p in parts {
            let end = at + p.len();
            out.bytes
                .get_mut(at..end)
                .ok_or(Error::InvalidLength)?
                .copy_from_slice(p);
            at = end;
        }
        out.len = at;
        Ok(out)
    }

    /// The encoded structure (secret: handed only to `setsockopt`).
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Target with the declared system-call layouts?
const SUPPORTED: bool = cfg!(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little"
));

/// Error of an unsupported target.
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "kernel TLS: Linux on a 64-bit little-endian target only",
    )
}

/// Attaches the `tls` upper layer protocol to the connected TCP socket `fd`
/// (`setsockopt(SOL_TCP, TCP_ULP, "tls")`).
///
/// # Errors
///
/// System error: `ENOENT` (module not loaded), `ENOPROTOOPT` (no `TCP_ULP`),
/// `EEXIST` (already attached), `ENOTCONN`; `Unsupported` elsewhere than
/// Linux. The socket is unchanged.
pub fn enable_ulp(fd: BorrowedFd<'_>) -> io::Result<()> {
    if !SUPPORTED {
        return Err(unsupported());
    }
    imp::set_option(fd, SOL_TCP, TCP_ULP, b"tls")
}

/// Hands the record protection state `info` of `direction` to the kernel
/// (`setsockopt(SOL_TLS, TLS_TX | TLS_RX)`); again on the same direction
/// for a TLS 1.3 key update.
///
/// # Errors
///
/// System error (`EINVAL`: cipher not available in the kernel; `EBUSY`:
/// key update on a kernel without rekeying); `Unsupported` elsewhere than
/// Linux.
pub fn set_crypto(fd: BorrowedFd<'_>, direction: Direction, info: &CryptoInfo) -> io::Result<()> {
    if !SUPPORTED {
        return Err(unsupported());
    }
    let name = match direction {
        Direction::Tx => TLS_TX,
        Direction::Rx => TLS_RX,
    };
    imp::set_option(fd, SOL_TLS, name, info.expose_secret())
}

/// Control buffer of one `TLS_SET_RECORD_TYPE` message
/// (`CMSG_SPACE(1)` = 24 bytes, 8-byte aligned).
fn record_type_control(record_type: u8) -> [u64; 3] {
    let mut bytes = [0u8; 24];
    let len = (CMSG_HDR + 1).to_ne_bytes();
    let fields = len
        .into_iter()
        .chain(SOL_TLS.to_ne_bytes())
        .chain(TLS_SET_RECORD_TYPE.to_ne_bytes())
        .chain([record_type]);
    for (d, s) in bytes.iter_mut().zip(fields) {
        *d = s;
    }
    let mut out = [0u64; 3];
    for (w, c) in out.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *w = u64::from_ne_bytes(*c);
    }
    out
}

/// Sends `data` as records of type `record_type` (alert, handshake; for
/// [`RECORD_APPLICATION_DATA`], a plain send without control message) on a
/// socket whose sending direction is in the kernel; returns the bytes taken.
///
/// # Errors
///
/// System error; `Unsupported` elsewhere than Linux.
pub fn send_record(fd: BorrowedFd<'_>, record_type: u8, data: &[u8]) -> io::Result<usize> {
    if !SUPPORTED {
        return Err(unsupported());
    }
    if record_type == RECORD_APPLICATION_DATA {
        return imp::send_with_control(fd, data, &mut []);
    }
    let mut control = record_type_control(record_type);
    imp::send_with_control(fd, data, &mut control)
}

/// Content type found in the control messages `control` written by
/// `recvmsg` (`SOL_TLS` / `TLS_GET_RECORD_TYPE`), `None` if there is none.
/// Malformed or truncated headers end the walk.
#[must_use]
pub fn record_type_from_control(control: &[u8]) -> Option<u8> {
    let mut at = 0usize;
    while let Some(hdr) = control.get(at..at.checked_add(CMSG_HDR)?) {
        let (len, rest) = hdr.split_first_chunk::<8>()?;
        let (level, rest) = rest.split_first_chunk::<4>()?;
        let typ = rest.first_chunk::<4>()?;
        let len = usize::try_from(u64::from_ne_bytes(*len)).ok()?;
        if len < CMSG_HDR || at.checked_add(len)? > control.len() {
            return None;
        }
        if i32::from_ne_bytes(*level) == SOL_TLS
            && i32::from_ne_bytes(*typ) == TLS_GET_RECORD_TYPE
            && len > CMSG_HDR
        {
            return control.get(at + CMSG_HDR).copied();
        }
        at = at.checked_add(len.checked_add(CMSG_ALIGN - 1)? & !(CMSG_ALIGN - 1))?;
    }
    None
}

/// Receives the content of one or more records of the same type into `buf`
/// on a socket whose receiving direction is in the kernel; returns the
/// content type and the number of bytes (0: end of stream). Application
/// data records may be merged; any other record arrives alone. `buf` should
/// hold a whole record (2^14 bytes) so that a non-data record is never
/// split.
///
/// # Errors
///
/// System error (`EBADMSG`: record not authenticated; `EMSGSIZE`: record
/// too long; `EKEYEXPIRED`: TLS 1.3 key update received, new key not set
/// yet), `InvalidData` for a non-data record whose type was truncated;
/// `Unsupported` elsewhere than Linux.
pub fn recv_record(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<(u8, usize)> {
    if !SUPPORTED {
        return Err(unsupported());
    }
    let mut control = [0u64; 4];
    let (n, clen, flags) = imp::recv_with_control(fd, buf, &mut control)?;
    let mut bytes = [0u8; 32];
    for (d, w) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(control) {
        *d = w.to_ne_bytes();
    }
    match record_type_from_control(bytes.get(..clen).unwrap_or_default()) {
        Some(t) => Ok((t, n)),
        // No type: application data (the kernel adds the message to every
        // read it can, and fails a non-data read whose type does not fit).
        None if flags & MSG_CTRUNC == 0 => Ok((RECORD_APPLICATION_DATA, n)),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel TLS: record type truncated",
        )),
    }
}

/// `sendfile(2)`: sends `count` bytes of `file` from `offset` on `socket`
/// (whose sending direction is in the kernel: the kernel builds the
/// records); returns the bytes sent.
///
/// # Errors
///
/// System error; `Unsupported` elsewhere than Linux.
pub fn sendfile(
    socket: BorrowedFd<'_>,
    file: BorrowedFd<'_>,
    offset: u64,
    count: usize,
) -> io::Result<usize> {
    if !SUPPORTED {
        return Err(unsupported());
    }
    imp::send_file(socket, file, offset, count)
}

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little"
))]
use crate::sys::ktls as imp;

/// Unsupported targets: never called ([`SUPPORTED`] is `false`).
#[cfg(not(all(
    target_os = "linux",
    target_pointer_width = "64",
    target_endian = "little"
)))]
mod imp {
    use std::io;
    use std::os::fd::BorrowedFd;

    /// See `sys::ktls::set_option`.
    pub(super) fn set_option(_: BorrowedFd<'_>, _: i32, _: i32, _: &[u8]) -> io::Result<()> {
        Err(super::unsupported())
    }

    /// See `sys::ktls::send_with_control`.
    pub(super) fn send_with_control(
        _: BorrowedFd<'_>,
        _: &[u8],
        _: &mut [u64],
    ) -> io::Result<usize> {
        Err(super::unsupported())
    }

    /// See `sys::ktls::recv_with_control`.
    pub(super) fn recv_with_control(
        _: BorrowedFd<'_>,
        _: &mut [u8],
        _: &mut [u64],
    ) -> io::Result<(usize, usize, i32)> {
        Err(super::unsupported())
    }

    /// See `sys::ktls::send_file`.
    pub(super) fn send_file(
        _: BorrowedFd<'_>,
        _: BorrowedFd<'_>,
        _: u64,
        _: usize,
    ) -> io::Result<usize> {
        Err(super::unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Layouts of `<linux/tls.h>`: offsets of `iv`, `key`, `salt`,
    /// `rec_seq` and total sizes (40, 56, 56 bytes).
    #[test]
    fn crypto_info_layouts() {
        let iv: [u8; 12] = core::array::from_fn(|i| 0xa0 + i as u8);
        let seq = 0x0102_0304_0506_0708u64;

        let k16 = [0x11u8; 16];
        let i = CryptoInfo::new(Version::Tls13, Cipher::Aes128Gcm, &k16, &iv, seq).unwrap();
        let b = i.expose_secret();
        assert_eq!(b.len(), 40);
        assert_eq!(&b[0..2], &0x0304u16.to_ne_bytes());
        assert_eq!(&b[2..4], &51u16.to_ne_bytes());
        assert_eq!(&b[4..12], &iv[4..]);
        assert_eq!(&b[12..28], &k16);
        assert_eq!(&b[28..32], &iv[..4]);
        assert_eq!(&b[32..40], &seq.to_be_bytes());

        let k32 = [0x22u8; 32];
        let i = CryptoInfo::new(Version::Tls12, Cipher::Aes256Gcm, &k32, &iv, seq).unwrap();
        let b = i.expose_secret();
        assert_eq!(b.len(), 56);
        assert_eq!(&b[0..2], &0x0303u16.to_ne_bytes());
        assert_eq!(&b[2..4], &52u16.to_ne_bytes());
        assert_eq!(&b[4..12], &iv[4..]);
        assert_eq!(&b[12..44], &k32);
        assert_eq!(&b[44..48], &iv[..4]);
        assert_eq!(&b[48..56], &seq.to_be_bytes());

        let i = CryptoInfo::new(Version::Tls13, Cipher::ChaCha20Poly1305, &k32, &iv, 1).unwrap();
        let b = i.expose_secret();
        assert_eq!(b.len(), 56);
        assert_eq!(&b[2..4], &54u16.to_ne_bytes());
        assert_eq!(&b[4..16], &iv);
        assert_eq!(&b[16..48], &k32);
        assert_eq!(&b[48..56], &1u64.to_be_bytes());

        assert!(CryptoInfo::new(Version::Tls13, Cipher::Aes128Gcm, &k32, &iv, 0).is_err());
        assert_eq!(format!("{i:?}"), "CryptoInfo(redacted)");
    }

    /// `CMSG_LEN(1)` = 17, level `SOL_TLS`, type, data byte.
    #[test]
    fn send_control_message_layout() {
        let c = record_type_control(21);
        let mut b = [0u8; 24];
        for (d, w) in b.chunks_mut(8).zip(c) {
            d.copy_from_slice(&w.to_ne_bytes());
        }
        assert_eq!(&b[0..8], &17u64.to_ne_bytes());
        assert_eq!(&b[8..12], &282i32.to_ne_bytes());
        assert_eq!(&b[12..16], &1i32.to_ne_bytes());
        assert_eq!(b[16], 21);
    }

    /// Control message walk: found after another message, absent,
    /// truncated or malformed.
    #[test]
    fn parses_record_type_control() {
        fn cmsg(level: i32, typ: i32, data: &[u8]) -> Vec<u8> {
            let mut v = (16 + data.len() as u64).to_ne_bytes().to_vec();
            v.extend_from_slice(&level.to_ne_bytes());
            v.extend_from_slice(&typ.to_ne_bytes());
            v.extend_from_slice(data);
            while !v.len().is_multiple_of(8) {
                v.push(0);
            }
            v
        }
        assert_eq!(record_type_from_control(&cmsg(282, 2, &[22])), Some(22));
        let mut two = cmsg(1, 29, &[1, 2, 3, 4]);
        two.extend(cmsg(282, 2, &[21]));
        assert_eq!(record_type_from_control(&two), Some(21));
        assert_eq!(record_type_from_control(&cmsg(282, 1, &[22])), None);
        assert_eq!(record_type_from_control(&[]), None);
        assert_eq!(record_type_from_control(&cmsg(282, 2, &[22])[..16]), None);
        // Length beyond the buffer, length below the header.
        let mut bad = cmsg(282, 2, &[22]);
        bad[0] = 200;
        assert_eq!(record_type_from_control(&bad), None);
        bad[0] = 3;
        assert_eq!(record_type_from_control(&bad), None);
        // Header without data.
        assert_eq!(record_type_from_control(&cmsg(282, 2, &[])), None);
    }

    /// Without the kernel module (usual for an unprivileged user), every
    /// step fails without changing the socket: plain TCP still works.
    #[test]
    #[cfg(target_os = "linux")]
    fn missing_module_leaves_the_socket_usable() {
        use std::io::{Read, Write};
        use std::os::fd::AsFd;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut s, _) = l.accept().unwrap();
        if enable_ulp(c.as_fd()).is_ok() {
            // Module loaded: the layer without keys passes bytes through.
            assert!(enable_ulp(c.as_fd()).is_err());
        }
        c.write_all(b"plain").unwrap();
        let mut b = [0u8; 5];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"plain");
        // A socket that is not connected cannot take the layer.
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(enable_ulp(u.as_fd()).is_err());
    }
}
