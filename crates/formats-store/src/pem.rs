//! PEM envelopes (RFC 7468), with OpenSSL's tolerances
//! (`PEM_read_bio_ex`) and its historical headers (RFC 1421:
//! `Proc-Type`, `DEK-Info`).
//!
//! ## Reading
//!
//! - Text before `-----BEGIN …-----` and between two blocks is ignored,
//!   as in OpenSSL (explanatory text, RFC 7468 §5.2).
//! - Line endings `\n` or `\r\n`, trailing whitespace ignored; Base64
//!   lines of any length.
//! - Headers: if the first line of the body contains `:`, the lines
//!   up to the empty line are `Name: value` headers (Base64 never
//!   contains `:`, so the detection is unambiguous).
//! - The BEGIN and END labels must be identical.
//!
//! ## Secrets
//!
//! The decoded body of a label that **may** carry a secret (any
//! label outside the public list of [`Label::is_public`], including
//! unknown labels) is delivered only in a [`SecretBytes`]
//! ([`PemBlock::decode_secret`], constant-time Base64);
//! [`PemBlock::decode_public`] refuses it, and decodes public labels with
//! the faster table decoder ([`base64::decode_public_to_vec`], not
//! constant time).
//! Writing follows the same rule ([`encode_secret`] / [`encode_public`]).
//! The input PEM text belongs to the caller, who keeps it in a
//! secret container if it carries a key.
//!
//! ## Writing
//!
//! Exact OpenSSL format (`PEM_write_bio`): lines of 64 characters
//! terminated by `\n`, footer `-----END …-----\n`; empty data: BEGIN
//! directly followed by END.
//!
//! Validation: module tests; `tests/der_oracles.rs` (PEM produced by
//! `openssl` read back, PEM produced here byte-for-byte identical to that
//! of `openssl pkey`).

use core::fmt;

use crypto_core::secret::SecretBytes;

use crate::{Error, base64};

/// Prefix of an opening line.
const BEGIN: &[u8] = b"-----BEGIN ";
/// Prefix of a closing line.
const END: &[u8] = b"-----END ";
/// Suffix of opening and closing lines.
const DASHES: &[u8] = b"-----";
/// Characters per Base64 line when writing (OpenSSL, RFC 7468).
const LINE: usize = 64;

/// Label of a PEM block (RFC 7468 §4 and historical OpenSSL
/// labels).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Label<'a> {
    /// `CERTIFICATE`.
    Certificate,
    /// `TRUSTED CERTIFICATE` (certificate + OpenSSL trust settings).
    TrustedCertificate,
    /// `X509 CERTIFICATE` (historical).
    X509Certificate,
    /// `X509 CRL`.
    X509Crl,
    /// `CERTIFICATE REQUEST`.
    CertificateRequest,
    /// `NEW CERTIFICATE REQUEST` (historical).
    NewCertificateRequest,
    /// `PRIVATE KEY` (plaintext PKCS#8).
    PrivateKey,
    /// `ENCRYPTED PRIVATE KEY` (encrypted PKCS#8).
    EncryptedPrivateKey,
    /// `PUBLIC KEY` (SPKI).
    PublicKey,
    /// `CMS`.
    Cms,
    /// `PKCS7`.
    Pkcs7,
    /// `RSA PRIVATE KEY` (PKCS#1, possibly encrypted with `DEK-Info`).
    RsaPrivateKey,
    /// `RSA PUBLIC KEY` (PKCS#1).
    RsaPublicKey,
    /// `EC PRIVATE KEY` (SEC 1).
    EcPrivateKey,
    /// `EC PARAMETERS`.
    EcParameters,
    /// `DH PARAMETERS` (PKCS#3).
    DhParameters,
    /// `X9.42 DH PARAMETERS`.
    X942DhParameters,
    /// `DSA PRIVATE KEY` (readable, but DSA is refused on import, §1.9).
    DsaPrivateKey,
    /// `DSA PUBLIC KEY`.
    DsaPublicKey,
    /// `DSA PARAMETERS`.
    DsaParameters,
    /// Other label (treated as possibly carrying a secret).
    Other(&'a str),
}

/// Text ↔ known label mapping.
const KNOWN: &[(&str, Label<'static>)] = &[
    ("CERTIFICATE", Label::Certificate),
    ("TRUSTED CERTIFICATE", Label::TrustedCertificate),
    ("X509 CERTIFICATE", Label::X509Certificate),
    ("X509 CRL", Label::X509Crl),
    ("CERTIFICATE REQUEST", Label::CertificateRequest),
    ("NEW CERTIFICATE REQUEST", Label::NewCertificateRequest),
    ("PRIVATE KEY", Label::PrivateKey),
    ("ENCRYPTED PRIVATE KEY", Label::EncryptedPrivateKey),
    ("PUBLIC KEY", Label::PublicKey),
    ("CMS", Label::Cms),
    ("PKCS7", Label::Pkcs7),
    ("RSA PRIVATE KEY", Label::RsaPrivateKey),
    ("RSA PUBLIC KEY", Label::RsaPublicKey),
    ("EC PRIVATE KEY", Label::EcPrivateKey),
    ("EC PARAMETERS", Label::EcParameters),
    ("DH PARAMETERS", Label::DhParameters),
    ("X9.42 DH PARAMETERS", Label::X942DhParameters),
    ("DSA PRIVATE KEY", Label::DsaPrivateKey),
    ("DSA PUBLIC KEY", Label::DsaPublicKey),
    ("DSA PARAMETERS", Label::DsaParameters),
];

impl<'a> Label<'a> {
    /// Label matching the text `s`.
    #[must_use]
    pub fn parse(s: &'a str) -> Self {
        KNOWN
            .iter()
            .find(|(t, _)| *t == s)
            .map_or(Label::Other(s), |(_, l)| *l)
    }

    /// Text of the label.
    #[must_use]
    pub fn as_str(&self) -> &'a str {
        match self {
            Label::Other(s) => s,
            known => KNOWN
                .iter()
                .find(|(_, l)| l == known)
                .map_or("", |(t, _)| t),
        }
    }

    /// True if the content is public by nature (certificates, CRLs,
    /// requests, public keys, parameters, CMS messages). Any other
    /// label, known or not, is treated as secret.
    #[must_use]
    pub const fn is_public(&self) -> bool {
        matches!(
            self,
            Label::Certificate
                | Label::TrustedCertificate
                | Label::X509Certificate
                | Label::X509Crl
                | Label::CertificateRequest
                | Label::NewCertificateRequest
                | Label::PublicKey
                | Label::Cms
                | Label::Pkcs7
                | Label::RsaPublicKey
                | Label::EcParameters
                | Label::DhParameters
                | Label::X942DhParameters
                | Label::DsaPublicKey
                | Label::DsaParameters
        )
    }
}

impl fmt::Display for Label<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Historical RFC 1421 header (`Name: value`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    /// Name (e.g. `DEK-Info`).
    pub name: &'a str,
    /// Value, without leading or trailing whitespace.
    pub value: &'a str,
}

impl fmt::Debug for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The values (DEK-Info IV…) are public, but nothing
        // justifies showing them: only the name is shown.
        write!(f, "Header({})", self.name)
    }
}

/// Parsed PEM block (views into the input text).
#[derive(Clone)]
pub struct PemBlock<'a> {
    /// Label.
    label: Label<'a>,
    /// Historical headers, in order.
    headers: Vec<Header<'a>>,
    /// Raw Base64 body (with its line breaks).
    body: &'a [u8],
}

impl fmt::Debug for PemBlock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PemBlock({}, headers = {}, body = {} bytes)",
            self.label,
            self.headers.len(),
            self.body.len()
        )
    }
}

impl<'a> PemBlock<'a> {
    /// Label.
    #[must_use]
    pub const fn label(&self) -> Label<'a> {
        self.label
    }

    /// Historical headers.
    #[must_use]
    pub fn headers(&self) -> &[Header<'a>] {
        &self.headers
    }

    /// Value of the first `name` header (exact case, as in OpenSSL).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers
            .iter()
            .find(|h| h.name == name)
            .map(|h| h.value)
    }

    /// True if the block is encrypted the legacy way: `Proc-Type:
    /// 4,ENCRYPTED`, or a `DEK-Info` header even without `Proc-Type`
    /// (refused alike, `EVP_BytesToKey` with MD5, §1.9).
    #[must_use]
    pub fn is_legacy_encrypted(&self) -> bool {
        self.header("DEK-Info").is_some()
            || self
                .header("Proc-Type")
                .is_some_and(|v| v.replace(' ', "") == "4,ENCRYPTED")
    }

    /// `Prohibited` if the block is encrypted the legacy way
    /// ([`PemBlock::is_legacy_encrypted`]).
    ///
    /// # Errors
    ///
    /// `Prohibited` (MD5: `EVP_BytesToKey`, whatever the announced
    /// cipher).
    pub fn refuse_legacy_encryption(&self) -> Result<(), Error> {
        if self.is_legacy_encrypted() {
            crypto_core::policy::check_name("MD5")?;
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    /// Decodes the body of a public block.
    ///
    /// # Errors
    ///
    /// [`Error::PemSecretLabel`] if the label may carry a secret;
    /// [`Error::Base64`] if the body is invalid.
    pub fn decode_public(&self) -> Result<Vec<u8>, Error> {
        if !self.label.is_public() {
            return Err(Error::PemSecretLabel);
        }
        // Public label: table decoder (not constant time, faster).
        base64::decode_public_to_vec(self.body)
    }

    /// Decodes the body directly into protected memory (constant-time
    /// Base64, exact-size output). Valid for any label.
    ///
    /// # Errors
    ///
    /// [`Error::Base64`] if the body is invalid.
    pub fn decode_secret(&self) -> Result<SecretBytes, Error> {
        base64::decode_secret(self.body)
    }
}

/// Iterates over lines keeping their position: (line without line
/// ending or trailing whitespace, start position, position after the line).
fn lines(input: &[u8]) -> impl Iterator<Item = (&[u8], usize, usize)> {
    let mut pos = 0usize;
    core::iter::from_fn(move || {
        let rest = input.get(pos..)?;
        if rest.is_empty() {
            return None;
        }
        let len = rest
            .iter()
            .position(|&c| c == b'\n')
            .map_or(rest.len(), |i| i + 1);
        let raw = rest.get(..len).unwrap_or(&[]);
        let start = pos;
        pos += len;
        Some((raw.trim_ascii_end(), start, pos))
    })
}

/// Label of a `prefix LABEL-----` line, if it is one.
fn delimited<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    line.strip_prefix(prefix)?.strip_suffix(DASHES)
}

/// Valid label: printable ASCII (RFC 7468 §3 restricts the
/// characters; OpenSSL is more lenient, we keep printable characters).
fn label_str(raw: &[u8]) -> Result<&str, Error> {
    if raw.iter().all(|&c| (0x20..=0x7E).contains(&c)) {
        core::str::from_utf8(raw).map_err(|_| Error::PemMalformed)
    } else {
        Err(Error::PemMalformed)
    }
}

/// Parses the first PEM block of `input`; returns the block and the text
/// that follows it.
///
/// # Errors
///
/// [`Error::PemNoStartLine`] without a BEGIN line; [`Error::PemMalformed`]
/// for a block without END, mismatched labels, a malformed header
/// or an unexpected delimiter line in the body.
pub fn parse(input: &[u8]) -> Result<(PemBlock<'_>, &[u8]), Error> {
    let mut it = lines(input);
    let label_raw = it
        .by_ref()
        .find_map(|(l, _, _)| delimited(l, BEGIN))
        .ok_or(Error::PemNoStartLine)?;
    let label = label_str(label_raw)?;

    let mut headers = Vec::new();
    let mut in_headers: Option<bool> = None;
    let mut body_start: Option<usize> = None;
    for (line, start, next) in it {
        if line.starts_with(DASHES) {
            let end_label = delimited(line, END).ok_or(Error::PemMalformed)?;
            if end_label != label_raw || in_headers == Some(true) {
                return Err(Error::PemMalformed);
            }
            let body = input.get(body_start.unwrap_or(start)..start).unwrap_or(&[]);
            let rest = input.get(next..).unwrap_or(&[]);
            let block = PemBlock {
                label: Label::parse(label),
                headers,
                body,
            };
            return Ok((block, rest));
        }
        // First line of the body: headers if it contains ':'.
        let headers_now = *in_headers.get_or_insert_with(|| line.contains(&b':'));
        if headers_now {
            if line.is_empty() {
                in_headers = Some(false);
                continue;
            }
            let text = core::str::from_utf8(line).map_err(|_| Error::PemMalformed)?;
            let (name, value) = text.split_once(':').ok_or(Error::PemMalformed)?;
            headers.push(Header {
                name: name.trim(),
                value: value.trim(),
            });
            continue;
        }
        body_start.get_or_insert(start);
    }
    Err(Error::PemMalformed)
}

/// Iterator over all PEM blocks of a text (certificate bundle,
/// key + certificate file…). Stops at the first error, returned
/// once; the absence of a further block ends without error.
pub fn iter(input: &[u8]) -> impl Iterator<Item = Result<PemBlock<'_>, Error>> {
    let mut rest = Some(input);
    core::iter::from_fn(move || {
        let r = rest.take()?;
        match parse(r) {
            Ok((block, next)) => {
                rest = Some(next);
                Some(Ok(block))
            }
            Err(Error::PemNoStartLine) => None,
            Err(e) => Some(Err(e)),
        }
    })
}

/// Exact size of the PEM produced for `label` and `data_len` bytes.
#[must_use]
pub fn encoded_len(label: &str, data_len: usize) -> Option<usize> {
    let b64 = base64::encoded_len(data_len)?;
    let newlines = b64.div_ceil(LINE);
    let frame = BEGIN.len() + END.len() + 2 * (label.len() + DASHES.len() + 1);
    b64.checked_add(newlines)?.checked_add(frame)
}

/// Writes the PEM into `out` (exact size [`encoded_len`]).
fn write_into(label: &str, data: &[u8], out: &mut [u8]) -> Result<(), Error> {
    label_str(label.as_bytes())?;
    let mut w = crate::der::Writer::new(out);
    w.bytes(BEGIN)?;
    w.bytes(label.as_bytes())?;
    w.bytes(DASHES)?;
    w.byte(b'\n')?;
    // 48 bytes → 64 characters per line.
    for chunk in data.chunks(LINE / 4 * 3) {
        let mut line = [0u8; LINE];
        let n = base64::encoded_len(chunk.len()).ok_or(Error::TooLarge)?;
        let dst = line.get_mut(..n).ok_or(Error::OutputSize)?;
        base64::encode(chunk, dst)?;
        let res = w.bytes(dst).and_then(|()| w.byte(b'\n'));
        // The encoded line may carry a secret.
        line.fill(0);
        core::hint::black_box(&line);
        res?;
    }
    w.bytes(END)?;
    w.bytes(label.as_bytes())?;
    w.bytes(DASHES)?;
    w.byte(b'\n')?;
    w.finish()
}

/// PEM of a public content (certificate, public key…).
///
/// # Errors
///
/// [`Error::PemSecretLabel`] if the label may carry a secret;
/// [`Error::PemMalformed`] if it is not printable ASCII.
pub fn encode_public(label: &str, data: &[u8]) -> Result<String, Error> {
    if !Label::parse(label).is_public() {
        return Err(Error::PemSecretLabel);
    }
    let mut out = vec![0u8; encoded_len(label, data.len()).ok_or(Error::TooLarge)?];
    write_into(label, data, &mut out)?;
    // ASCII only (checked label, Base64, delimiters).
    String::from_utf8(out).map_err(|_| Error::PemMalformed)
}

/// PEM of any content, written directly into protected memory
/// (private key).
///
/// # Errors
///
/// [`Error::PemMalformed`] if the label is not printable ASCII.
pub fn encode_secret(label: &str, data: &[u8]) -> Result<SecretBytes, Error> {
    let mut out = SecretBytes::zeroed(encoded_len(label, data.len()).ok_or(Error::TooLarge)?);
    write_into(label, data, out.expose_secret_mut())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writing in OpenSSL format then reading back.
    #[test]
    fn round_trip_and_layout() {
        let data: Vec<u8> = (0..100u8).collect();
        let pem = encode_public("CERTIFICATE", &data).unwrap();
        let lines: Vec<&str> = pem.lines().collect();
        assert_eq!(lines.first(), Some(&"-----BEGIN CERTIFICATE-----"));
        assert_eq!(lines.last(), Some(&"-----END CERTIFICATE-----"));
        assert_eq!(lines.get(1).map(|l| l.len()), Some(64));
        assert!(pem.ends_with("-----\n"));
        assert_eq!(Some(pem.len()), encoded_len("CERTIFICATE", data.len()));
        let (b, rest) = parse(pem.as_bytes()).unwrap();
        assert_eq!(b.label(), Label::Certificate);
        assert_eq!(b.decode_public().unwrap(), data);
        assert!(rest.is_empty());

        // Empty data: BEGIN followed by END.
        assert_eq!(
            encode_public("PUBLIC KEY", &[]).unwrap(),
            "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n"
        );
        // Multiples of 48 bytes: no empty line.
        for n in [47, 48, 49, 96] {
            let d = vec![7u8; n];
            let pem = encode_public("CMS", &d).unwrap();
            assert!(!pem.contains("\n\n"), "{n}");
            assert_eq!(parse(pem.as_bytes()).unwrap().0.decode_public().unwrap(), d);
        }
    }

    /// Secret labels go only through `SecretBytes`.
    #[test]
    fn secret_labels() {
        assert_eq!(
            encode_public("PRIVATE KEY", b"k"),
            Err(Error::PemSecretLabel)
        );
        assert_eq!(
            encode_public("SOMETHING NEW", b"k"),
            Err(Error::PemSecretLabel)
        );
        let pem = encode_secret("PRIVATE KEY", b"secret key").unwrap();
        let (b, _) = parse(pem.expose_secret()).unwrap();
        assert_eq!(b.label(), Label::PrivateKey);
        assert_eq!(b.decode_public(), Err(Error::PemSecretLabel));
        assert!(b.decode_secret().unwrap().ct_eq(b"secret key"));
        assert!(!format!("{b:?}").contains("c2Vj"));
    }

    /// Tolerances: surrounding text, CRLF, whitespace, long lines, headers.
    #[test]
    fn lenient_reading() {
        let text = b"Subject: test\r\nbla\r\n-----BEGIN RSA PRIVATE KEY-----  \r\n\
Proc-Type: 4,ENCRYPTED\r\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\r\n\r\n\
Zm9v YmFy\r\nZm9v\r\n-----END RSA PRIVATE KEY-----\r\ntrailing";
        let (b, rest) = parse(text).unwrap();
        assert_eq!(b.label(), Label::RsaPrivateKey);
        assert!(b.is_legacy_encrypted());
        assert_eq!(
            b.header("DEK-Info"),
            Some("AES-128-CBC,00112233445566778899AABBCCDDEEFF")
        );
        assert!(b.decode_secret().unwrap().ct_eq(b"foobarfoo"));
        assert_eq!(rest, b"trailing");
    }

    /// Several blocks, then end without error.
    #[test]
    fn bundle() {
        let mut text = encode_public("CERTIFICATE", b"one").unwrap();
        text.push_str("comment\n");
        text.push_str(&encode_public("X509 CRL", b"two").unwrap());
        let blocks: Vec<_> = iter(text.as_bytes()).collect::<Result<_, _>>().unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks.get(1).unwrap().label(), Label::X509Crl);
        assert_eq!(iter(b"no pem here").count(), 0);
    }

    /// Malformed blocks.
    #[test]
    fn malformed() {
        assert_eq!(parse(b"nothing").err(), Some(Error::PemNoStartLine));
        let cases: &[&[u8]] = &[
            b"-----BEGIN CERTIFICATE-----\nZm9v\n",
            b"-----BEGIN CERTIFICATE-----\nZm9v\n-----END X509 CRL-----\n",
            b"-----BEGIN CERTIFICATE-----\nZm9v\n-----BEGIN CERTIFICATE-----\n",
            b"-----BEGIN CERT\x01-----\n-----END CERT\x01-----\n",
            b"-----BEGIN A-----\nProc-Type: 4,ENCRYPTED\n-----END A-----\n",
            b"-----BEGIN A-----\nProc-Type: x\nnot a header\n\nZm9v\n-----END A-----\n",
        ];
        for c in cases {
            assert_eq!(parse(c).err(), Some(Error::PemMalformed), "{c:?}");
        }
        let (b, _) =
            parse(b"-----BEGIN CERTIFICATE-----\nZm9\n-----END CERTIFICATE-----\n").unwrap();
        assert_eq!(b.decode_public(), Err(Error::Base64));
    }

    /// Mapping of known labels.
    #[test]
    fn labels() {
        for (t, l) in KNOWN {
            assert_eq!(Label::parse(t), *l);
            assert_eq!(l.as_str(), *t);
        }
        assert_eq!(Label::parse("FOO"), Label::Other("FOO"));
        assert!(!Label::parse("FOO").is_public());
        assert!(!Label::EncryptedPrivateKey.is_public());
    }
}
