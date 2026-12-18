# Packaging (`.rpm` / `.deb`): library layout and reproducible builds

Status: **open question, no installation layout implemented**. This note
sets out the problem and the options; the choice belongs to the project
owner (CLAUDE.md §1: OpenTLS must coexist with the system OpenSSL and never
replace it by default).

## 1. What is shipped

| Artefact | Built by | Dynamic dependencies |
| :--- | :--- | :--- |
| `opentls` (CLI) | `cargo build --release -p cli` | `libc.so.6`, `libgcc_s.so.1` only: the Rust crates are linked statically, the binary does **not** load `libcrypto.so.4` |
| `libcrypto.so.4` | `scripts/build-libcrypto.sh` | libc, libgcc_s; soname `libcrypto.so.4`, symbol node `OPENSSL_4.0.0` |
| `libssl.so.4` | `scripts/build-libssl.sh` | `libcrypto.so.4` (trampolines into it); soname `libssl.so.4` |

The `opentls` binary therefore needs no `rpath` and no loader configuration:
it can go to `/usr/bin/opentls` as is. The whole question concerns the two
shared libraries.

## 2. The problem: the soname is the system soname

OpenTLS deliberately reuses the OpenSSL 4.0 sonames and symbol versions
(decisions.md §1.2), so that an unmodified binary linked against the system
OpenSSL can run on OpenTLS. The consequence is that the dynamic loader
cannot tell the two apart:

- a file `/etc/ld.so.conf.d/opentls.conf` listing `/usr/lib64/opentls`
  would make `ldconfig` resolve `libcrypto.so.4` / `libssl.so.4` for
  **every process on the system**, depending on directory order: either
  OpenTLS silently replaces OpenSSL for `sshd`, `dnf`, `curl`… (forbidden:
  coexistence, opt-in replacement only), or the entry has no effect;
- installing into `/usr/lib64` itself conflicts with the
  `openssl-libs` / `libssl3t64` package files.

So the libraries must live in a **private directory** that the loader does
not search by default (`/usr/lib64/opentls/` on RPM systems; the Debian
equivalent is `/usr/lib/x86_64-linux-gnu/opentls/`), and every program that
wants OpenTLS has to opt in. The options differ in how a program opts in.

## 3. Options

### Option A — private directory + `opentls-run` wrapper (`LD_LIBRARY_PATH`)

Libraries in `/usr/lib64/opentls/`, no `ld.so.conf.d` entry, plus a small
script `/usr/bin/opentls-run`:

```sh
#!/bin/sh
LD_LIBRARY_PATH=/usr/lib64/opentls${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH} exec "$@"
```

`opentls-run curl https://example.org` runs an unmodified binary on OpenTLS
(the method already used by `scripts/compat-openssl-diff.sh` and
`scripts/libssl-interop.sh`).

- \+ No change to any binary; strictly per-process; trivial `postinst` /
  `%post` (nothing to do, no `ldconfig` needed for a private directory).
- \+ Exactly what the differential tests exercise today.
- − `LD_LIBRARY_PATH` is ignored for setuid/setcap binaries (secure-execution
  mode) and is inherited by child processes (a shell started under
  `opentls-run` puts all its children on OpenTLS).
- − Long-running services need it in their unit file (`Environment=`).

### Option B — private directory + `RUNPATH` in consuming programs

Same private directory; programs built *for* OpenTLS are linked with
`-Wl,-rpath,/usr/lib64/opentls` (`DT_RUNPATH`). A `pkg-config` file
`opentls.pc` could provide the flags.

- \+ Opt-in fixed at build time, not inherited by children, works for
  services without environment tweaks.
- − Only for programs the user rebuilds; useless for existing binaries
  (unless rewritten with `patchelf --set-rpath`, which package managers
  frown upon).
- − `DT_RUNPATH` is overridden by `LD_LIBRARY_PATH`, which is acceptable.

### Option C — renamed soname variant

Additionally build `libopentls-crypto.so.4` / `libopentls-ssl.so.4`
(same code, same `OPENSSL_4.0.0` symbol versions, different soname; the
libssl variant `NEEDED`s `libopentls-crypto.so.4`). These names clash with
nothing, so they *can* go into `/usr/lib64` with an ordinary `ldconfig`
trigger.

- \+ Standard library packaging, no private directory, works with setuid
  binaries.
- − Programs must be linked against the new names (or rewritten with
  `patchelf --replace-needed`); a process that loads both
  `libcrypto.so.4` (OpenSSL) and `libopentls-crypto.so.4` gets two
  definitions of every versioned symbol, and symbol interposition makes the
  result unpredictable. Must be documented as "never mix".
- − Two builds of each library to ship and test.

### Rejected — `ld.so.conf.d` entry or `/usr/lib64` drop-in

Shadows (or is shadowed by) the system OpenSSL for every process: violates
the coexistence rule. A *system-wide* switch, if ever wanted, should be an
explicit administrator action (`alternatives`/`update-alternatives` over a
private directory) shipped disabled.

## 4. Recommendation

**A as the default, B documented for developers**, both on the same
private directory `/usr/lib64/opentls/` (Debian: multiarch path), with no
`ld.so.conf.d` entry and therefore no `ldconfig` call in the maintainer
scripts. This matches CLAUDE.md §1 (non-destructive coexistence,
replacement opt-in), needs no extra build variant, and is the configuration
the differential tests already cover. Option C can be added later if a real
consumer needs setuid support or system-wide linking.

Decisions left to the project owner: the option(s); the Debian path; whether
to ship `opentls.pc` and development symlinks (`libcrypto.so` →
`libcrypto.so.4` in the private directory, needed only for option B).

## 5. Reproducible release build

`scripts/build-release.sh` builds the three artefacts into
`target/reproducible/opentls/` and prints their SHA-256:

- rustc: `--remap-path-prefix` for the source tree, `CARGO_HOME` and
  `RUSTUP_HOME` (removes the absolute `DW_AT_comp_dir` left by
  `debug = "line-tables-only"`); `trim-paths` would be the cleaner Cargo
  setting but is not stable yet;
- cc: `-ffile-prefix-map` in `scripts/build-libcrypto.sh` and
  `scripts/build-libssl.sh`;
- `SOURCE_DATE_EPOCH` defaults to the last commit date (for the packaging
  tools; nothing in the build embeds the time);
- a separate target directory, so that the remapping `RUSTFLAGS` do not
  invalidate the ordinary `target/release` build.

Bit-identical output requires the same toolchain (rustc, gcc, binutils).
Checked on 2026-12-15 (rustc 1.96.1, Fedora gcc) by building from two
different source paths: identical SHA-256 for `opentls`, `libcrypto.so.4`
and `libssl.so.4`, and no absolute build path left in the binaries. Without
the remapping, the absolute source path ends up in `opentls` and
`libcrypto.so.4` (`DW_AT_comp_dir`).
