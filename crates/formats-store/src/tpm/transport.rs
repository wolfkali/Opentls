//! Ways to reach a TPM: one command out, one response in.
//!
//! The protocol code only sees the [`Transport`] trait, so it holds no I/O
//! and no device path. Nothing here picks a device: the caller always names
//! it ([`DeviceTransport::open`]).
//!
//! Validation: tests of this module (in-memory streams, refused paths).
//! [`StreamTransport`] is exercised against a software TPM by
//! `swtpm_tests`; [`DeviceTransport`] is never run against a real TPM by the
//! test suite.

use super::error::TpmError;
use super::wire::{HEADER_LEN, MAX_RESPONSE};
use crate::Error;
use std::io::{ErrorKind, Read, Write};

/// Channel to a TPM 2.0.
///
/// The commands and responses carried are safe to record: secrets in them
/// are encrypted by the session (see [`crate::tpm`]).
pub trait Transport {
    /// Sends one complete command and receives its complete response into
    /// `response`; returns the length of the response.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] or [`Error::Tpm`] when the exchange fails. A response
    /// code reported by the TPM is not a transport failure: it is part of
    /// the response.
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Error>;
}

/// Transport over a byte stream carrying bare commands and responses, such
/// as the data channel of `swtpm socket` (Unix or TCP). The length field of
/// the response header gives the framing.
#[derive(Debug)]
pub struct StreamTransport<S>(S);

impl<S: Read + Write> StreamTransport<S> {
    /// Transport over the connected stream `stream`. Its timeouts are those
    /// set by the caller.
    pub const fn new(stream: S) -> Self {
        Self(stream)
    }
}

/// Kind of an I/O error.
fn io(e: std::io::Error) -> Error {
    Error::Io(e.kind())
}

impl<S: Read + Write> Transport for StreamTransport<S> {
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Error> {
        self.0.write_all(command).map_err(io)?;
        self.0.flush().map_err(io)?;
        let (header, body) = response
            .split_at_mut_checked(HEADER_LEN)
            .ok_or(Error::OutputSize)?;
        self.0.read_exact(header).map_err(io)?;
        let size = match *header {
            [_, _, a, b, c, d, ..] => u32::from_be_bytes([a, b, c, d]),
            _ => 0,
        };
        let size = usize::try_from(size).map_err(|_| TpmError::MalformedResponse)?;
        let body = size
            .checked_sub(HEADER_LEN)
            .and_then(|n| body.get_mut(..n))
            .ok_or(TpmError::MalformedResponse)?;
        self.0.read_exact(body).map_err(io)?;
        Ok(size)
    }
}

/// Exchange with a message-oriented device: one `write` carries the whole
/// command, one `read` returns the whole response.
fn exchange(dev: &mut (impl Read + Write), command: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let written = loop {
        match dev.write(command) {
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            r => break r.map_err(io)?,
        }
    };
    if written != command.len() {
        return Err(Error::Io(ErrorKind::WriteZero));
    }
    let n = loop {
        match dev.read(out) {
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            r => break r.map_err(io)?,
        }
    };
    if n == 0 {
        return Err(Error::Io(ErrorKind::UnexpectedEof));
    }
    Ok(n)
}

/// Linux TPM character device.
///
/// Prefer the resource-managed node (`/dev/tpmrm0`): the kernel then keeps
/// the handles of this file apart from those of other programs, and frees
/// them when the file is closed, even if the process dies.
#[cfg(unix)]
#[derive(Debug)]
pub struct DeviceTransport(std::fs::File);

#[cfg(unix)]
impl DeviceTransport {
    /// Opens the device at `path`. There is no default path and no search:
    /// the caller decides which TPM is used.
    ///
    /// # Errors
    ///
    /// [`TpmError::DeviceMissing`]: nothing at `path`, or a node without
    /// hardware behind it; [`TpmError::NotADevice`]: not a character
    /// device (checked before opening); [`Error::Io`]: permission denied,
    /// device in use…
    pub fn open(path: &std::path::Path) -> Result<Self, Error> {
        use std::os::unix::fs::FileTypeExt;
        /// `ENXIO` and `ENODEV` (same values on every Linux architecture).
        const NO_HARDWARE: [i32; 2] = [6, 19];
        let missing = |e: std::io::Error| {
            let gone = e.raw_os_error().is_some_and(|c| NO_HARDWARE.contains(&c));
            if gone || e.kind() == ErrorKind::NotFound {
                Error::Tpm(TpmError::DeviceMissing)
            } else {
                io(e)
            }
        };
        let is_device = |m: std::fs::Metadata| m.file_type().is_char_device();
        if !is_device(std::fs::metadata(path).map_err(missing)?) {
            return Err(TpmError::NotADevice.into());
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(missing)?;
        // The path may have changed since the first check.
        if !is_device(file.metadata().map_err(io)?) {
            return Err(TpmError::NotADevice.into());
        }
        Ok(Self(file))
    }
}

#[cfg(unix)]
impl Transport for DeviceTransport {
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Error> {
        exchange(&mut self.0, command, response)
    }
}

/// One exchange; returns the response, at most [`MAX_RESPONSE`] bytes.
pub(super) fn transact(tpm: &mut dyn Transport, command: &[u8]) -> Result<Vec<u8>, Error> {
    let mut buf = vec![0; MAX_RESPONSE];
    let n = tpm.transmit(command, &mut buf)?;
    if n > buf.len() {
        return Err(TpmError::MalformedResponse.into());
    }
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory peer: what was written, what is to be read.
    struct Fake {
        /// Bytes received from the transport.
        sent: Vec<u8>,
        /// Bytes to return.
        reply: std::io::Cursor<Vec<u8>>,
        /// Largest accepted write.
        max_write: usize,
    }

    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reply.read(buf)
        }
    }
    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.max_write);
            self.sent.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Peer answering `reply`.
    fn fake(reply: &[u8], max_write: usize) -> Fake {
        Fake {
            sent: Vec::new(),
            reply: std::io::Cursor::new(reply.to_vec()),
            max_write,
        }
    }

    #[test]
    fn stream_framing_is_bounded() {
        let reply = [0x80, 1, 0, 0, 0, 12, 0, 0, 0, 0, 7, 8, 99];
        let mut t = StreamTransport::new(fake(&reply, 3));
        let r = transact(&mut t, b"command").unwrap();
        assert_eq!(
            (r.as_slice(), t.0.sent.as_slice()),
            (&reply[..12], &b"command"[..])
        );
        // Size below the header, above the buffer, above the data.
        for (size, e) in [
            (9u32, Error::Tpm(TpmError::MalformedResponse)),
            (4097, Error::Tpm(TpmError::MalformedResponse)),
            (u32::MAX, Error::Tpm(TpmError::MalformedResponse)),
            (20, Error::Io(ErrorKind::UnexpectedEof)),
        ] {
            let mut bad = reply;
            bad[2..6].copy_from_slice(&size.to_be_bytes());
            assert_eq!(
                transact(&mut StreamTransport::new(fake(&bad, 99)), b"c"),
                Err(e)
            );
        }
    }

    #[test]
    fn device_exchange_is_one_write_one_read() {
        let mut out = [0; 16];
        let mut dev = fake(b"answer", 99);
        assert_eq!(exchange(&mut dev, b"command", &mut out), Ok(6));
        assert_eq!(dev.sent, b"command");
        assert_eq!(
            exchange(&mut fake(b"answer", 3), b"command", &mut out),
            Err(Error::Io(ErrorKind::WriteZero))
        );
        assert_eq!(
            exchange(&mut fake(b"", 99), b"command", &mut out),
            Err(Error::Io(ErrorKind::UnexpectedEof))
        );
    }

    /// Paths that cannot be a TPM; no path of a real TPM appears here.
    #[cfg(unix)]
    #[test]
    fn missing_or_wrong_device_is_refused() {
        let dir = std::env::temp_dir().join(format!("otls-tpm-dev-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"untouched").unwrap();
        let open = |p: &std::path::Path| DeviceTransport::open(p).map(|_| ()).unwrap_err();
        assert_eq!(open(&dir.join("none")), TpmError::DeviceMissing.into());
        assert_eq!(open(&file), TpmError::NotADevice.into());
        assert_eq!(open(&dir), TpmError::NotADevice.into());
        assert_eq!(std::fs::read(&file).unwrap(), b"untouched");
        std::fs::remove_dir_all(&dir).unwrap();
        // A character device that is not a TPM: empty answer.
        let mut null = DeviceTransport::open(std::path::Path::new("/dev/null")).unwrap();
        assert_eq!(
            transact(&mut null, b"command"),
            Err(Error::Io(ErrorKind::UnexpectedEof))
        );
    }
}
