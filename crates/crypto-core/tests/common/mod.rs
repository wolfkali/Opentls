//! Shared test tools: external oracles (`openssl`, Python) and a
//! deterministic generator. Never shipped in the released binary.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs
)]

use std::io::Write;
use std::process::{Command, Stdio};

/// Deterministic pseudo-random bytes (xorshift64*).
pub fn test_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        })
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decodes hex text, ignoring everything else (`:`, spaces, …).
pub fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| (c as char).to_digit(16).unwrap() as u8)
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn tool_available(cmd: &str, args: &[&str]) -> bool {
    let ok = Command::new(cmd)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        assert!(
            std::env::var_os("OPENTLS_REQUIRE_ORACLES").is_none(),
            "{cmd} required but not found"
        );
        eprintln!("{cmd} not found: differential test skipped");
    }
    ok
}

pub fn openssl_available() -> bool {
    tool_available("openssl", &["version"])
}

pub fn python_available() -> bool {
    tool_available("python3", &["-I", "-c", "import hashlib"])
}

/// Runs `openssl args…` with `stdin`; returns stdout on success, else `None`.
pub fn try_openssl(args: &[&str], stdin: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("launching openssl");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    out.status.success().then_some(out.stdout)
}

/// Like [`try_openssl`], with a configuration lifting the Fedora/RHEL policy
/// that forbids SHA-1 signatures (`rh-allow-sha1-signatures`, absent from
/// upstream OpenSSL, our reference).
pub fn try_openssl_allow_sha1(args: &[&str], stdin: &[u8]) -> Option<Vec<u8>> {
    let conf = temp_file(
        "sha1.cnf",
        b"openssl_conf = openssl_init\n[openssl_init]\nalg_section = evp_properties\n[evp_properties]\nrh-allow-sha1-signatures = yes\n",
    );
    let mut child = Command::new("openssl")
        .args(args)
        .env("OPENSSL_CONF", &conf)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("launching openssl");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    out.status.success().then_some(out.stdout)
}

/// Like [`try_openssl`] but fails if the command fails.
pub fn openssl(args: &[&str], stdin: &[u8]) -> Vec<u8> {
    try_openssl(args, stdin).unwrap_or_else(|| panic!("openssl {args:?} failed"))
}

/// Runs an isolated Python script (`-I`) and returns its stdout.
pub fn python(script: &str, args: &[&str]) -> String {
    let out = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(script)
        .args(args)
        .output()
        .expect("launching python3");
    assert!(
        out.status.success(),
        "python3: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Lengths covering every block boundary of the tested functions
/// (64, 72, 104, 128, 136, 144, 168) and a few large sizes.
pub fn boundary_lengths() -> Vec<usize> {
    let mut v: Vec<usize> = (0..=12).collect();
    for b in [
        55, 56, 64, 72, 104, 111, 112, 120, 128, 136, 144, 168, 200, 256,
    ] {
        v.extend([b - 1, b, b + 1]);
    }
    v.extend([1000, 4096, 100_000]);
    v.sort_unstable();
    v.dedup();
    v
}

/// Runs an isolated Python script, passing `input` on stdin; returns its
/// stdout lines. Processes a batch of cases in a single process (one line
/// per case, space-separated hex fields, `-` for an empty field).
pub fn python_batch(script: &str, input: &str) -> Vec<String> {
    let mut child = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launching python3");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "python3: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Encodes a field for [`python_batch`] (`-` if empty).
pub fn field(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_owned()
    } else {
        hex(bytes)
    }
}

/// Python preamble: `f(s)` decodes a [`python_batch`] field.
pub const PY_PRELUDE: &str =
    "import sys\ndef f(s):\n    return b'' if s == '-' else bytes.fromhex(s)\n";

pub fn cryptography_available() -> bool {
    tool_available("python3", &["-I", "-c", "import cryptography"])
}

// ---------------------------------------------------------------------------
// Minimal DER (tests only): key exchange with `openssl`.
// ---------------------------------------------------------------------------

pub fn der_len(n: usize) -> Vec<u8> {
    if n < 128 {
        vec![n as u8]
    } else {
        let b: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|&x| x == 0)
            .collect();
        let mut v = vec![0x80 | b.len() as u8];
        v.extend(b);
        v
    }
}

pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

/// Positive INTEGER from an unsigned big-endian value.
pub fn der_uint(bytes: &[u8]) -> Vec<u8> {
    let mut b: Vec<u8> = bytes.iter().copied().skip_while(|&x| x == 0).collect();
    if b.is_empty() || b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    der_tlv(0x02, &b)
}

pub fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    der_tlv(0x30, &items.concat())
}

/// Splits the content of a SEQUENCE into elements (TLV).
pub fn der_items(seq: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let (tag, content) = der_read(seq);
    assert_eq!(tag, 0x30);
    let mut rest = content;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (t, c) = der_read(rest);
        let total = der_total_len(rest);
        out.push((t, c.to_vec()));
        rest = &rest[total..];
    }
    out
}

fn der_header(b: &[u8]) -> (usize, usize) {
    let l = b[1] as usize;
    if l < 128 {
        (2, l)
    } else {
        let k = l & 0x7f;
        let mut n = 0;
        for &x in &b[2..2 + k] {
            n = (n << 8) | x as usize;
        }
        (2 + k, n)
    }
}

fn der_total_len(b: &[u8]) -> usize {
    let (h, l) = der_header(b);
    h + l
}

pub fn der_read(b: &[u8]) -> (u8, &[u8]) {
    let (h, l) = der_header(b);
    (b[0], &b[h..h + l])
}

/// Writes `data` to a unique temporary file and returns its path.
pub fn temp_file(tag: &str, data: &[u8]) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("opentls-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(format!("{tag}-{}", N.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&p, data).unwrap();
    p
}
