//! Shared test tools: `openssl` oracle and temporary files.
//! Never embedded in the shipped binary. All keys are generated on
//! the fly (ephemeral), none is stored in the repository.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs
)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// True if `openssl` is available; otherwise the test is skipped, unless
/// `OPENTLS_REQUIRE_ORACLES` is set (CI).
pub fn openssl_available() -> bool {
    let ok = Command::new("openssl")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        assert!(
            std::env::var_os("OPENTLS_REQUIRE_ORACLES").is_none(),
            "openssl requis mais introuvable"
        );
        eprintln!("openssl not found: differential test skipped");
    }
    ok
}

/// Runs `openssl args…` with `stdin`; stdout on success, otherwise `None`.
pub fn try_openssl(args: &[&str], stdin: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("lancement d'openssl");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    out.status.success().then_some(out.stdout)
}

/// As [`try_openssl`] but fails if the command fails.
pub fn openssl(args: &[&str], stdin: &[u8]) -> Vec<u8> {
    try_openssl(args, stdin).unwrap_or_else(|| panic!("openssl {args:?} failed"))
}

/// Writes `data` to a temporary file specific to the process.
pub fn temp_file(tag: &str, data: &[u8]) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("opentls-fs-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(format!("{tag}-{}", N.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&p, data).unwrap();
    p
}
