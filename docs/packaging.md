# Packaging (`.rpm` / `.deb`): library layout and reproducible builds

Status: **implemented** (2026-12-21) with options A + B below, as decided
in decisions.md §1.28 (option C is not shipped). CLAUDE.md §1: OpenTLS
coexists with the system OpenSSL and never replaces it by default. The
implemented layout, build and test procedure are in sections 6 to 8;
sections 2 to 4 keep the analysis that led to the choice.

## 1. What is shipped

| Artefact | Built by | Dynamic dependencies |
| :--- | :--- | :--- |
| `opentls` (CLI) | `cargo build --release -p cli` | `libc.so.6`, `libgcc_s.so.1` only: the Rust crates are linked statically, the binary does **not** load `libcrypto.so.4` |
| `libcrypto.so.4` | `scripts/build-libcrypto.sh` | libc, libgcc_s; soname `libcrypto.so.4`, symbol node `OPENSSL_4.0.0` |
| `libssl.so.4` | `scripts/build-libssl.sh` | `libcrypto.so.4` (trampolines into it); soname `libssl.so.4` |
| `libopentls.so.0` | `scripts/build-opentls-ffi.sh` | libc, libgcc_s; soname `libopentls.so.0`, symbol node `OPENTLS_0`; C ABI of the native API (`docs/specs/opentls-ffi.md`, decisions.md §1.34), header `include/opentls.h` |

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

## 4. Decision

**A as the default, B for developers**, both on the same private directory
`/usr/lib64/opentls/` (Debian: `/usr/lib/x86_64-linux-gnu/opentls/`), with
no `ld.so.conf.d` entry and therefore no `ldconfig` call in the maintainer
scripts (decisions.md §1.28). Option C can be added later if a real
consumer needs setuid support or system-wide linking.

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

## 6. Packages and layout

`scripts/build-packages.sh` produces, in `target/packages/`:

| Package | File | Content |
| :--- | :--- | :--- |
| `opentls` (main) | `opentls-<version>-1.<dist>.x86_64.rpm`, `opentls_<version>_amd64.deb` | `/usr/bin/opentls`, `/usr/bin/opentls-run`, `<privlib>/libcrypto.so.4`, `<privlib>/libssl.so.4`, `<privlib>/libopentls.so.0`, `<privlib>/python/opentls/__init__.py` (ctypes binding: `PYTHONPATH=<privlib>/python`), licence and documentation |
| `opentls-devel` (RPM) / `opentls-dev` (Debian) | `opentls-devel-<version>-1.<dist>.x86_64.rpm`, `opentls-dev_<version>_amd64.deb` | `<privlib>/libcrypto.so` → `libcrypto.so.4`, `<privlib>/libssl.so` → `libssl.so.4`, `<privlib>/libopentls.so` → `libopentls.so.0`, `<privlib>/include/opentls.h`, `opentls.pc` (in `/usr/lib64/pkgconfig/`, Debian `/usr/lib/x86_64-linux-gnu/pkgconfig/`) |

`<privlib>` is `/usr/lib64/opentls` (RPM) or
`/usr/lib/x86_64-linux-gnu/opentls` (Debian). The version is the one of
`[workspace.package]` in `Cargo.toml`.

- **Why a separate development package.** The unversioned `.so` symlinks
  and the `pkg-config` file are only needed to *link* a program (option B);
  at run time only the sonames are opened. Fedora and Debian policies put
  them in `-devel` / `-dev` packages, and the development package must pull
  the OpenSSL headers (below), which a user of `opentls-run` or of the CLI
  does not need. The main package stays the single artefact to install.
- **Headers.** The repository ships no C header: OpenTLS implements the
  OpenSSL 4.0 ABI, so programs are compiled with the OpenSSL 4.0 headers of
  the system. `opentls-devel` requires `openssl-devel >= 1:4.0`;
  `opentls-dev` only recommends `libssl-dev` (see the Debian note below).
- **`opentls-run`** (`packaging/opentls-run.in`): prepends `<privlib>` to
  `LD_LIBRARY_PATH` and `exec`s the command; `opentls-run --help`. Limits of
  option A apply (setuid / setcap programs, inheritance by children).
- **`opentls.pc`** (`packaging/opentls.pc.in`):
  `pkg-config --cflags --libs opentls` gives
  `-L<privlib> -Wl,-rpath,<privlib> -Wl,--enable-new-dtags -lssl
  -Wl,--push-state,--no-as-needed -lcrypto -Wl,--pop-state`. `libssl.so.4`
  itself has no `RUNPATH`; keeping `libcrypto.so.4` as a direct `NEEDED` of
  the program (even under `--as-needed`) guarantees that the `libcrypto.so.4`
  required by `libssl.so.4` is the OpenTLS one already loaded from the
  program's `RUNPATH`, never the system library.
- **No dependency leak (RPM).** rpmbuild would otherwise advertise
  `libcrypto.so.4()(64bit)` / `libssl.so.4()(64bit)` from the private
  directory, and the package manager could then pick `opentls` to satisfy
  other packages' dependency on the system OpenSSL. The spec excludes every
  automatic `Provides` from `<privlib>` (`__provides_exclude_from`) and the
  automatic `Requires` on `libcrypto.so.4` / `libssl.so.4`. The `.deb`
  ships no `shlibs` / `symbols` file, so nothing is advertised either.
- **Maintainer scripts** (`%post` / `%preun`, `postinst` / `prerm`): they
  do nothing (`exit 0`): no loader configuration, no `ldconfig`, the system
  OpenSSL is never touched. Reinstalling or upgrading is therefore
  idempotent.
- **Debian dependencies:** `libc6 (>= <highest GLIBC_x.y symbol version of
  the binaries>)`, `libgcc-s1`, computed at build time with `objdump -T`.
- **Debian and OpenSSL 3.** Debian (trixie: 3.5, sid on 2026-12-21: 3.6) is
  still on OpenSSL 3, whose sonames are `libssl.so.3` / `libcrypto.so.3`.
  The OpenTLS libraries implement the OpenSSL 4.0 ABI (`.so.4`), so on such
  a system `opentls-run` cannot switch an unmodified distribution program
  (it does no harm either: the program keeps loading `libssl.so.3`). The
  Debian packages are useful there for the `opentls` CLI and for option B
  builds; the `libssl-dev` 3.x headers only match the 4.0 ABI for the
  functions whose prototypes did not change, hence a `Recommends`, not a
  `Depends`. On a system with OpenSSL 4 (Fedora 45) option A works for
  system programs.
- **Maintainer field (Debian).** `OpenTLS contributors <opentls@localhost>`
  is a placeholder until the project has a contact address.

## 7. Building the packages

```sh
scripts/build-packages.sh               # build-release.sh, then .rpm and .deb
scripts/build-packages.sh --no-build    # reuse target/reproducible/opentls/
scripts/build-packages.sh --rpm-only    # or --deb-only
```

Tools: `rpmbuild` (`packaging/rpm/opentls.spec`, which compiles nothing:
it lays out the staged artefacts) and `dpkg-deb --root-owner-group` (no
`fakeroot`, no `debhelper`; templates in `packaging/deb/`). No network. The
binaries are stripped at staging time.

Reproducibility: `SOURCE_DATE_EPOCH` (default: date of the last commit)
fixes the file mtimes (staging, `dpkg-deb` clamp, rpm
`clamp_mtime_to_source_date_epoch`), the rpm build time
(`use_source_date_epoch_as_buildtime`, `source_date_epoch_from_changelog`
off) and the Debian changelog date; the rpm build host is set to
`reproducible`. Checked on 2026-12-21: three successive runs give identical
SHA-256 for the four packages.

## 8. Testing the packages

`scripts/package-test.sh [rpm|deb|all]` installs the packages in clean
`podman` containers (`registry.fedoraproject.org/fedora:45`,
`docker.io/library/debian:trixie`; override with `FEDORA_IMAGE` /
`DEBIAN_IMAGE`). Prerequisites (curl, openssl, gcc, pkgconf, OpenSSL
headers) are installed from the distribution mirrors before a snapshot of
`/usr`, `/etc` and `/opt` is taken. Then it checks:

1. `opentls version` prints `OpenTLS <version>`;
2. the libraries are in the private directory, no loader configuration
   mentions OpenTLS, and even after running `ldconfig` the cache does not
   list them;
3. the system OpenSSL files have the same SHA-256, `openssl version` works
   and `ldd curl` resolves exactly as before;
4. `opentls-run` sets `LD_LIBRARY_PATH` (keeping a previous value) and
   refuses to run without a command;
5. option B: a small C program built with `pkg-config opentls` has a
   `RUNPATH` on the private directory, resolves both libraries there, and
   runs on OpenTLS (`LD_DEBUG=libs`: `calling init` on the OpenTLS
   `libcrypto.so.4`) without `LD_LIBRARY_PATH`;
6. option A (systems with OpenSSL 4 sonames): the same program linked
   against the system OpenSSL runs on OpenTLS under `opentls-run`
   (`LD_DEBUG=libs`), and `opentls-run ldd curl` resolves to the private
   directory (whether curl itself already runs depends on the symbol
   coverage, decisions.md §1.28: reported as information only);
7. reinstallation (`rpm -U --replacepkgs`, `dpkg -i` again) changes nothing
   for the system OpenSSL;
8. removal (`rpm -e`, `dpkg --purge`) removes the private directory and
   leaves the file-system snapshot identical to the one taken before
   installation; the system OpenSSL is intact.

Results on 2026-12-21: Fedora 45 PASS (all checks; `opentls-run curl
--version` does not run yet, missing symbols), Debian trixie and sid PASS
(option A not applicable: OpenSSL 3 sonames). No `rpmlint` / `lintian` was available
on the build machine.
