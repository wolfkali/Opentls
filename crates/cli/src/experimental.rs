//! `-experimental` opt-in (decisions.md §1.36): algorithms whose
//! identifiers are **provisional private values**, not interoperable
//! (today FN-DSA: `formats_store::experimental`).
//!
//! Without the flag, every command refuses to generate, read, sign or
//! verify with such a key or certificate. The flag exists on `genpkey`,
//! `pkey`, `req`, `x509` and `pkcs12`; the other commands always refuse.
//!
//! The switch is per thread and scoped to one command run ([`enable`]
//! returns a guard that restores the previous state), so tests running
//! commands in parallel threads do not affect each other.

use core::cell::Cell;

use formats_store::experimental::{is_experimental_key, is_experimental_signature};
use formats_store::key::PublicKey;
use formats_store::signature::SignatureAlgorithm;
use formats_store::spki::AlgorithmIdentifier;

use crate::CliError;

/// Name of the option (`-experimental`, no value).
pub(crate) const OPTION: &str = "experimental";

thread_local! {
    /// Opt-in of the command running on this thread.
    static ENABLED: Cell<bool> = const { Cell::new(false) };
}

/// Restores the previous opt-in state when dropped.
pub(crate) struct Guard(bool);

impl Drop for Guard {
    fn drop(&mut self) {
        ENABLED.with(|e| e.set(self.0));
    }
}

/// Sets the opt-in for the current command.
#[must_use]
pub(crate) fn enable(on: bool) -> Guard {
    Guard(ENABLED.with(|e| e.replace(on)))
}

/// Is the opt-in active?
pub(crate) fn enabled() -> bool {
    ENABLED.with(Cell::get)
}

/// Refusal text.
fn refused(what: &str) -> CliError {
    CliError::new(format!(
        "{what}: experimental algorithm with provisional, non-interoperable identifiers \
         (decisions.md §1.36); add -experimental to use it (genpkey, pkey, req, x509, pkcs12)"
    ))
}

/// Refuses an experimental key without the opt-in.
///
/// # Errors
///
/// Experimental key and no `-experimental`.
pub(crate) fn check_key(pk: &PublicKey) -> Result<(), CliError> {
    if is_experimental_key(pk) && !enabled() {
        return Err(refused(pk.algorithm()));
    }
    Ok(())
}

/// Refuses a certificate or CSR whose key or signature algorithm is
/// experimental without the opt-in.
///
/// # Errors
///
/// Experimental key or signature and no `-experimental`.
pub(crate) fn check_signed(
    key: Result<PublicKey, pki_x509::Error>,
    sig: &AlgorithmIdentifier<'_>,
) -> Result<(), CliError> {
    if let Ok(k) = key {
        check_key(&k)?;
    }
    if let Ok(a) = SignatureAlgorithm::from_algorithm(sig)
        && is_experimental_signature(&a)
        && !enabled()
    {
        return Err(refused("signature algorithm"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_scopes_the_opt_in() {
        assert!(!enabled());
        {
            let _g = enable(true);
            assert!(enabled());
            {
                let _h = enable(false);
                assert!(!enabled());
            }
            assert!(enabled());
        }
        assert!(!enabled());
    }

    fn argv(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    /// FN-DSA end to end through `genpkey`, `pkey`, `req`, `x509` and
    /// `dgst`: refused without `-experimental`, accepted with it.
    #[test]
    fn fn_dsa_commands_require_the_flag() {
        let dir = std::env::temp_dir().join(format!("opentls-cli-fndsa-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_str().unwrap().to_owned();
        let (key, public, cert, csr) = (p("k.pem"), p("pub.pem"), p("c.pem"), p("r.pem"));

        let gen_args = ["-algorithm", "FN-DSA-512", "-out", key.as_str()];
        assert!(crate::genpkey::run(argv(&gen_args)).is_err());
        assert!(!dir.join("k.pem").exists());
        crate::genpkey::run(argv(&[&["-experimental"], &gen_args[..]].concat())).unwrap();
        assert!(!enabled(), "the opt-in does not outlive the command");

        assert!(crate::pkey::run(argv(&["-in", &key, "-noout"])).is_err());
        crate::pkey::run(argv(&[
            "-experimental",
            "-in",
            &key,
            "-pubout",
            "-out",
            &public,
        ]))
        .unwrap();
        assert!(crate::pkey::run(argv(&["-pubin", "-in", &public, "-noout"])).is_err());
        crate::pkey::run(argv(&["-experimental", "-pubin", "-in", &public, "-noout"])).unwrap();

        let self_signed = [
            "-new",
            "-x509",
            "-key",
            &key,
            "-subj",
            "/CN=fndsa",
            "-out",
            &cert,
        ];
        assert!(crate::req::run(argv(&self_signed)).is_err());
        crate::req::run(argv(&[&["-experimental"], &self_signed[..]].concat())).unwrap();
        crate::req::run(argv(&[
            "-experimental",
            "-new",
            "-key",
            &key,
            "-subj",
            "/CN=fndsa",
            "-out",
            &csr,
        ]))
        .unwrap();
        assert!(crate::req::run(argv(&["-in", &csr, "-verify", "-noout"])).is_err());
        crate::req::run(argv(&["-experimental", "-in", &csr, "-verify", "-noout"])).unwrap();

        assert!(crate::x509::run(argv(&["-in", &cert, "-noout", "-subject"])).is_err());
        crate::x509::run(argv(&["-experimental", "-in", &cert, "-noout", "-subject"])).unwrap();

        // PKCS#12: export and reading, both behind the flag.
        let (pfx, pass) = (p("k.p12"), "pass:p12-test");
        let export = [
            "-export", "-in", &cert, "-inkey", &key, "-passout", pass, "-out", &pfx,
        ];
        assert!(crate::pkcs12::run(argv(&export)).is_err());
        assert!(!dir.join("k.p12").exists());
        crate::pkcs12::run(argv(&[&["-experimental"], &export[..]].concat())).unwrap();
        let shown = p("shown.pem");
        let read = ["-in", &pfx, "-passin", pass, "-noenc", "-out", &shown];
        assert!(crate::pkcs12::run(argv(&read)).is_err());
        assert!(!dir.join("shown.pem").exists());
        assert!(crate::pkcs12::run(argv(&["-in", &pfx, "-passin", pass, "-noout"])).is_err());
        crate::pkcs12::run(argv(&[&["-experimental"], &read[..]].concat())).unwrap();
        let text = std::fs::read_to_string(&shown).unwrap();
        assert!(text.contains("BEGIN CERTIFICATE") && text.contains("BEGIN PRIVATE KEY"));
        // An FN-DSA certificate alone (-nokeys) is refused as well.
        let certs_only = [
            "-export", "-nokeys", "-in", &cert, "-passout", pass, "-out", &pfx,
        ];
        assert!(crate::pkcs12::run(argv(&certs_only)).is_err());

        // Commands without the flag always refuse.
        let sig = p("sig");
        assert!(crate::dgst::run(argv(&["-sign", &key, "-out", &sig, &public])).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
