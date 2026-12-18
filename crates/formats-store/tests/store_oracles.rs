//! Differential tests of password sources and safe writing
//! against `openssl` 4.x. Ephemeral keys and passwords.
//!
//! - `file:`: for each file, OpenSSL encrypts with
//!   `-passout file:…` and the key is decrypted here with the password
//!   read by `password::read` (`\r` kept, truncation at 1023 bytes,
//!   line without `\n`).
//! - Same file for `-passin` and `-passout`: lines 1 and 2, like
//!   `openssl pkey`.
//! - `fd:` and `stdin` (child process); `stdin` does not read beyond the
//!   useful lines.
//! - Key file written as `0600` and read back by `openssl pkey -check`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use common::{openssl, openssl_available, temp_file};
use formats_store::key::PrivateKey;
use formats_store::password;
use formats_store::pkcs5::Pbes2Params;
use formats_store::store;

#[test]
fn password_files_are_read_like_openssl() {
    if !openssl_available() {
        return;
    }
    let key_pem = openssl(&["genpkey", "-algorithm", "ED25519"], b"");
    let long = format!("{}\nsuite\n", "a".repeat(2000));
    let contents: [&[u8]; 5] = [
        b"abc\r\nxyz\n",
        long.as_bytes(),
        b"sans saut de ligne",
        "pässwörd\n".as_bytes(),
        b"\nvide\n",
    ];
    for c in contents {
        let f = temp_file("pw", c);
        let arg = format!("file:{}", f.display());
        let enc = openssl(
            &["pkcs8", "-topk8", "-passout", &arg, "-outform", "DER"],
            &key_pem,
        );
        let pw = password::read(&arg).unwrap();
        let key = PrivateKey::from_encrypted_der(&enc, pw.expose_secret())
            .unwrap_or_else(|e| panic!("{:?}: {e}", String::from_utf8_lossy(c)));
        assert_eq!(key.algorithm(), "ED25519");
    }

    // Same file for input and output: lines 1 and 2.
    let enc_in = openssl(&["pkcs8", "-topk8", "-passout", "pass:un"], &key_pem);
    let both = temp_file("pair", b"un\ndeux\n");
    let arg = format!("file:{}", both.display());
    let out = openssl(
        &["pkey", "-passin", &arg, "-passout", &arg, "-aes256"],
        &enc_in,
    );
    let (pin, pout) = password::read_pair(Some(&arg), Some(&arg)).unwrap();
    let (pin, pout) = (pin.unwrap(), pout.unwrap());
    assert!(pin.ct_eq(b"un") && pout.ct_eq(b"deux"));
    assert!(PrivateKey::from_pem_with_password(&enc_in, pin.expose_secret()).is_ok());
    assert!(PrivateKey::from_pem_with_password(&out, pout.expose_secret()).is_ok());

    // Second line missing: error, as in OpenSSL.
    let one = temp_file("one", b"seul\n");
    let arg = format!("file:{}", one.display());
    assert_eq!(
        password::read_pair(Some(&arg), Some(&arg)).err(),
        Some(formats_store::Error::PasswordUnavailable)
    );
}

#[test]
fn fd_source() {
    let f = temp_file("fd", b"par-descripteur\nsecond\n");
    let file = std::fs::File::open(&f).unwrap();
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let arg = format!("fd:{}", file.as_raw_fd());
        assert!(password::read(&arg).unwrap().ct_eq(b"par-descripteur"));
        let (a, b) = password::read_pair(Some(&arg), Some(&arg)).unwrap();
        assert!(a.unwrap().ct_eq(b"par-descripteur"));
        assert!(b.unwrap().ct_eq(b"second"));
    }
    drop(file);
    assert!(matches!(
        password::read("fd:987654"),
        Err(formats_store::Error::Io(_))
    ));
}

/// Child process: reads the pair from `stdin`, then the rest of `stdin`, and
/// prints everything in hexadecimal. Does nothing outside the child process.
#[test]
fn stdin_child() {
    if std::env::var_os("OPENTLS_STDIN_CHILD").is_none() {
        return;
    }
    let (a, b) = password::read_pair(Some("stdin"), Some("stdin")).unwrap();
    let mut rest = Vec::new();
    std::io::stdin().read_to_end(&mut rest).unwrap();
    let hex = |d: &[u8]| d.iter().map(|x| format!("{x:02x}")).collect::<String>();
    println!(
        "PW:{}:{}:{}",
        hex(a.unwrap().expose_secret()),
        hex(b.unwrap().expose_secret()),
        hex(&rest)
    );
}

#[test]
fn stdin_source_reads_only_its_lines() {
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .args(["stdin_child", "--exact", "--nocapture", "--test-threads=1"])
        .env("OPENTLS_STDIN_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"entree\nsortie\nDONNEES")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    // libtest prefixes the line ("test stdin_child ..."): restart from "PW:".
    let line = text
        .find("PW:")
        .and_then(|i| text.get(i..))
        .and_then(|l| l.lines().next())
        .unwrap_or_else(|| panic!("child output: {text}"));
    let hex = |s: &str| s.bytes().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        line,
        format!("PW:{}:{}:{}", hex("entree"), hex("sortie"), hex("DONNEES"))
    );
}

#[test]
fn key_files_are_written_0600_and_readable_by_openssl() {
    if !openssl_available() {
        return;
    }
    let key = PrivateKey::from_pem(&openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
        ],
        b"",
    ))
    .unwrap();
    let dir = std::env::temp_dir().join(format!("opentls-store-it-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cle.pem");
    store::write_secret_file(&path, key.to_pem().unwrap().expose_secret()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let checked = openssl(
        &["pkey", "-in", path.to_str().unwrap(), "-check", "-noout"],
        b"",
    );
    assert!(String::from_utf8_lossy(&checked).contains("valid") || checked.is_empty());

    // Key encrypted with a password read from a file.
    let pwfile = dir.join("pw.txt");
    store::write_secret_file(&pwfile, b"motdepasse\n").unwrap();
    let arg = format!("file:{}", pwfile.display());
    let pw = password::read(&arg).unwrap();
    let enc = key
        .to_encrypted_pem(pw.expose_secret(), &Pbes2Params::openssl_default())
        .unwrap();
    let enc_path = dir.join("cle-chiffree.pem");
    store::write_secret_file(&enc_path, enc.expose_secret()).unwrap();
    let out = openssl(
        &["pkey", "-in", enc_path.to_str().unwrap(), "-passin", &arg],
        b"",
    );
    assert!(key.to_pem().unwrap().ct_eq(&out));
    let _ = std::fs::remove_dir_all(&dir);
}
