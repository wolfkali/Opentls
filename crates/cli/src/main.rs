//! `opentls`: OpenTLS command-line program, with subcommands and options
//! compatible with `openssl` (CLAUDE.md §0.4: `genpkey`, `pkey`, `req`,
//! `x509`, `pkcs12`, `dgst`).
//!
//! The program holds no cryptographic or format logic: it parses options and
//! calls `crypto-core`, `formats-store` and `pki-x509`. The security policy
//! therefore applies identically (prohibited algorithms refused with the
//! `Error::Prohibited` text). Passwords go into a vault (`crypto_core::vault`)
//! as soon as they are read; private keys written to a file use mode `0600`.
//!
//! Current lots: `dgst`, `genpkey`, `pkey`, `req`, `x509`, `pkcs12`
//! (decisions.md §1.23).
//!
//! Validation: `scripts/cli-diff.sh` (output compared with `openssl`'s).

#![forbid(unsafe_code)]

mod args;
mod dgst;
mod genpkey;
mod io;
mod keys;
mod pkcs12;
mod pkey;
mod pki;
mod req;
mod x509;

use std::process::ExitCode;

/// Command error (message printed as is).
#[derive(Debug)]
pub(crate) struct CliError(String);

impl CliError {
    /// Error with message `msg`.
    pub(crate) fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }

    /// Failure without a message (exit code 1 only, like `x509 -checkend`).
    pub(crate) fn silent() -> Self {
        Self(String::new())
    }
}

impl core::fmt::Display for CliError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<formats_store::Error> for CliError {
    fn from(e: formats_store::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<crypto_core::Error> for CliError {
    fn from(e: crypto_core::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<pki_x509::Error> for CliError {
    fn from(e: pki_x509::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        Self(e.to_string())
    }
}

/// Command result.
pub(crate) type CliResult = Result<(), CliError>;

/// General help.
fn usage() {
    eprintln!(
        "usage: opentls <command> [options]\n\n\
         commands: dgst, genpkey, pkcs12, pkey, req, x509, version, help\n\
         (options as in openssl; algorithms outside the policy are refused)"
    );
}

fn main() -> ExitCode {
    // Arguments moved to the command (no copy: see `args::parse`).
    let mut argv = std::env::args().skip(1);
    let Some(cmd) = argv.next() else {
        usage();
        return ExitCode::from(1);
    };
    let rest: Vec<String> = argv.collect();
    let r = match cmd.as_str() {
        "dgst" => dgst::run(rest),
        "genpkey" => genpkey::run(rest),
        "pkcs12" => pkcs12::run(rest),
        "pkey" => pkey::run(rest),
        "req" => req::run(rest),
        "x509" => x509::run(rest),
        "version" => {
            println!("OpenTLS {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "help" | "-help" | "--help" => {
            usage();
            Ok(())
        }
        other => Err(CliError::new(format!("unknown command: {other}"))),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if !e.0.is_empty() {
                eprintln!("opentls {cmd}: {e}");
            }
            ExitCode::from(1)
        }
    }
}
