//! TPM-sealed blobs and TPM responses: `SealedBlob::parse`, every response
//! parser, and `open` / `primary_name` driven by an answering peer made of
//! the input. No panic, and a blob never opens without the TPM.
#![no_main]

use formats_store::Error;
use formats_store::tpm::{self, Access, SealedBlob, Transport};
use libfuzzer_sys::fuzz_target;

/// Peer answering length-prefixed pieces of the input. The header is made
/// consistent (tag, size, success) unless the piece asks for raw bytes.
struct Peer<'a>(&'a [u8]);

impl Transport for Peer<'_> {
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Error> {
        let [mode, a, b, rest @ ..] = self.0 else {
            return Err(Error::Io(std::io::ErrorKind::UnexpectedEof));
        };
        let n = usize::from(u16::from_be_bytes([*a, *b])) % 4097;
        let (body, rest) = rest.split_at(n.min(rest.len()));
        self.0 = rest;
        let mut out = Vec::new();
        if mode & 1 == 0 {
            out.extend_from_slice(&command[..2]);
            out.extend_from_slice(&(body.len() as u32 + 10).to_be_bytes());
            out.extend_from_slice(&[0; 4]);
        }
        out.extend_from_slice(body);
        out.truncate(response.len());
        response[..out.len()].copy_from_slice(&out);
        Ok(out.len())
    }
}

fuzz_target!(|data: &[u8]| {
    tpm::fuzz_response_parsers(data);
    if let Ok(b) = SealedBlob::parse(data) {
        assert!(data.len() <= tpm::MAX_BLOB_LEN);
        assert_eq!(b.pcrs().is_some_and(|p| p.indexes().count() == 0), false);
    }
    let _ = tpm::primary_name(&mut Peer(data), b"");
    // Blob, then the answers of the TPM.
    if let Some((len, rest)) = data.split_first_chunk::<2>() {
        let n = usize::from(u16::from_be_bytes(*len)).min(rest.len());
        let (blob, answers) = rest.split_at(n);
        let auth = SealedBlob::parse(blob).is_ok_and(|b| b.requires_auth());
        let access = Access {
            auth: auth.then_some(&b"pin"[..]),
            ..Access::default()
        };
        assert!(tpm::open(&mut Peer(answers), blob, &access).is_err());
    }
});
