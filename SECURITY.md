# Security Policy

OpenTLS is a cryptography, PKI and TLS library. It has not had an independent
security audit and is not FIPS 140-3 validated. Please report security problems
privately, as described below.

## Supported versions

The project is at version 0.1.0 and has not published a release yet. Security
fixes go to the `main` branch only.

| Version | Supported |
| :--- | :--- |
| `main` branch (0.1.0) | yes |
| older commits, modified copies | no: update to the current `main` first |

This table will be updated when releases are published.

## How to report a vulnerability

Do **not** open a public issue, pull request or discussion for a security
problem.

Use GitHub's private vulnerability reporting:

1. open <https://github.com/wolfkali/Opentls/security/advisories/new>
   (repository page, **Security** tab, **Report a vulnerability**);
2. fill in the form. Only the maintainers and the people they invite to the
   advisory can read it.

A GitHub account is needed. There is no security e-mail address.

## What to include

- the commit (`git rev-parse HEAD`) or package version, and the output of
  `opentls version`;
- the component: a crate (`crypto-core`, `formats-store`, `pki-x509`,
  `tls-proto`, `opentls`, `opentls-ffi`, `compat-openssl`, `cli`), a library
  (`libcrypto.so.4`, `libssl.so.4`, `libopentls.so.0`) or the packages;
- the operating system, the architecture and the CPU model (the accelerated
  code is chosen at run time from the CPU's features);
- what an attacker can do, and what they need for it (network position,
  a certificate, local access, a timing measurement);
- the steps or a small program that reproduce the problem, with the input file
  if there is one;
- for a timing leak: the measurement method and its results.

Use test keys and test certificates only. Never send a real private key,
password or production certificate.

## Scope

In scope, for the code of this repository:

- memory safety problems and undefined behaviour, including through the C
  libraries when the caller respects the documented contract;
- a panic, a crash, an endless loop or unbounded memory use caused by untrusted
  input (certificates, keys, TLS / DTLS messages, tokens…);
- wrong cryptographic results, forged signatures or tags that are accepted;
- secret-dependent timing in code meant to be constant time, secrets left in
  memory after use, or secrets shown in logs or errors;
- errors in certificate, host name or revocation checks, and TLS / DTLS
  protocol errors that weaken a connection;
- a forbidden algorithm or protocol that is accepted (`CLAUDE.md` §0.2; the
  allowed exceptions are listed in
  [`docs/specs/exceptions.md`](docs/specs/exceptions.md));
- the packages changing or replacing the system OpenSSL.

Not vulnerabilities by themselves (a normal issue is fine):

- a legacy algorithm, protocol or OpenSSL function that is refused or missing;
- a difference from OpenSSL already listed in
  [`docs/compat-openssl-abi.md`](docs/compat-openssl-abi.md);
- the data-dependent memory access of Argon2id and Argon2d, which is part of
  their design (RFC 9106 §3.4);
- experimental features (off by default, provisional identifiers) not
  interoperating with other software. A security flaw in them is in scope.

Problems in OpenSSL itself or in another program should go to their own
maintainers.

## After a report

The report is discussed in the private advisory. When the problem is confirmed,
it is fixed on `main` with a regression test, and the advisory is published once
the fix is available. The project makes no promise on response times. Please
keep the details private until the advisory is published.
