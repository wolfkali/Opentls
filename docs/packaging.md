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

`scripts/build-release.sh` builds the four artefacts of §1 into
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
and `libssl.so.4` (`libopentls.so.0` was added on 2026-12-23 and has not
been checked this way), and no absolute build path left in the binaries. Without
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
- **Headers.** The repository ships no OpenSSL header (`opentls.h` is the header of the
  native C ABI only): OpenTLS implements the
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

`OPENTLS_PGO=1` (default off) packages the optional profile-guided build
instead (§9); the default packages always come from the reproducible build.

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
SHA-256 for the four packages (before `libopentls.so.0` joined them).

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
--version` did not run at that date, missing symbols; curl has loaded and
passed its cases since 2026-12-22, `docs/compat-openssl-abi.md`, "System
programs"), Debian trixie and sid PASS
(option A not applicable: OpenSSL 3 sonames). No `rpmlint` / `lintian` was available
on the build machine.

## 9. Optional profile-guided build (PGO / BOLT)

`scripts/build-pgo.sh` builds the same four artefacts with profile-guided
optimisation. It is **opt-in only**: the default build
(`scripts/build-release.sh`), the tests and the packages do not use it, and
nothing it needs is required elsewhere.

```sh
rustup component add llvm-tools-preview    # llvm-profdata of rustc's LLVM
scripts/build-pgo.sh                       # train, then PGO (+ BOLT if found)
scripts/build-pgo.sh --compare             # also measure release vs PGO (vs PGO + BOLT)
scripts/build-pgo.sh --bolt-check          # BOLT prerequisites, install hint
scripts/build-pgo.sh --profile p.profdata  # pinned profile, no training
OPENTLS_PGO=1 scripts/build-packages.sh    # packages from the PGO build
OPENTLS_PGO=1 OPENTLS_PGO_PROFILE=p.profdata scripts/build-packages.sh
```

Steps, everything under `target/pgo/` (`PGO_DIR`; `target/` is ignored by
git, `*.profraw` / `*.profdata` too: profile data is never committed):

1. instrumented build: `scripts/build-release.sh` with
   `RUSTFLAGS=-Cprofile-generate` (same path remapping), in
   `target/pgo/instrumented/`. The shared libraries are linked by `cc` from
   Rust static archives, which do not carry the profiler runtime: its C
   objects are taken from the toolchain's `profiler_builtins` rlib and passed
   through `OPENTLS_EXTRA_LDFLAGS` (a hook of `build-libcrypto.sh` and
   `build-opentls-ffi.sh`, empty by default);
2. training: the instrumented `opentls` CLI makes the training PKI
   (`genpkey`, `req`, `x509 -req`, `pkcs8`, `pkcs12`, `pkey`, `dgst`);
   `scripts/pgo/workload.c` (compiled against the OpenSSL 4 headers) runs on
   the instrumented `libssl.so.4` / `libcrypto.so.4`: TLS 1.3 handshakes over
   memory BIOs (X25519MLKEM768, X25519, P-256; ECDSA P-256 and ML-DSA-65
   chains, host name verified), ticket resumption, AES-GCM and
   ChaCha20-Poly1305 bulk records, EVP AEAD and hashes, ECDSA / Ed25519 /
   ML-DSA-65, ML-KEM-768, X.509 chain verification; the C tests of
   `crates/opentls-ffi/tests/c` run on the instrumented `libopentls.so.0`;
3. `llvm-profdata merge` into `target/pgo/opentls.profdata`;
4. optimised build with `-Cprofile-use` in `target/pgo/optimized/opentls/`
   (same layout as `target/reproducible/opentls/`);
5. BOLT, when `llvm-bolt` and `merge-fdata` are found (`LLVM_BOLT`,
   `MERGE_FDATA`, `PATH`, `/usr/lib64/llvm*/bin`) unless `--no-bolt`
   (`--bolt` makes them mandatory): the optimised build is linked with
   `--emit-relocs`, `opentls`, `libcrypto.so.4` and `libopentls.so.0` are
   instrumented by `llvm-bolt -instrument` (no `perf` needed), trained with
   the same workload, then rewritten (`-reorder-blocks=ext-tsp
   -reorder-functions=cdsort -split-functions -split-all-cold -split-eh
   -icf=safe`). `libssl.so.4` only holds trampolines and is left as is. The
   PGO-only artefacts are kept in `target/pgo/pgo-only/` and `--compare`
   measures them as a third variant. On Fedora the tools come from the
   `llvm-bolt` package (`sudo dnf install llvm-bolt`: `llvm-bolt`,
   `merge-fdata`, `perf2bolt` and the instrumentation runtime
   `libbolt_rt_instr.a`); `--bolt-check` verifies them, the options used and
   a test link with `--emit-relocs`, and prints that command if something
   is missing.

Tools: `llvm-profdata` must come from the LLVM version of rustc (raw
profiles are not portable across LLVM versions); the script looks in the
rustup `llvm-tools` component first, then `PATH`, and fails with the
`rustup component add llvm-tools-preview` hint on a missing or mismatched
tool. `cc` and the OpenSSL 4 headers are needed for the C workload.

Reproducibility: a trained profile depends on timings, scheduling and the
machine, so two training runs give two different binaries; a PGO build is
**not** bit-reproducible by itself. It becomes reproducible once the profile
is pinned: keep the `.profdata` (outside the repository, e.g. next to the
release notes, with its SHA-256, which the script prints) and rebuild with
`--profile FILE` / `OPENTLS_PGO_PROFILE=FILE`; same sources, same toolchain
and same profile give the same artefacts. A BOLT build also needs its
`.fdata` files pinned (`--bolt-profile-dir DIR`). A profile made from older
sources still applies (functions whose hash changed are simply not
optimised), but the result is then a different, equally pinned, build.

Measured gain (2026-12-26, rustc 1.96.1 / LLVM 22, Fedora 45, x86_64 with
AVX-512, `--compare`, two series of 3 alternated runs of 1 s per measure,
medians, PGO only, before `llvm-bolt` was installed): **no gain**. Ratios PGO / release, first
and second series (same binaries): handshakes 0.98 – 1.00 and 0.88 – 0.97
(X25519MLKEM768 + ECDSA P-256: 0.99, 0.92), bulk TLS 1.00 – 1.04 and
0.93 – 0.98, EVP AES-GCM / ChaCha20-Poly1305 0.98 – 1.00 and 0.91 – 0.98,
SHA-256 / SHA3-256 1.04 and 0.96 – 0.99, ECDSA P-256 0.96 – 1.02,
ML-DSA-65 0.95 – 1.05, ML-KEM-768 0.98 – 1.08, X.509 verification
1.01 – 1.02, Ed25519 0.86 – 0.92 (the only steady loss). The spread
between the two series (machine shared with other builds) is as large as
the differences. The hot paths are already hand-vectorised straight-line
code (AES-NI / VAES, AVX-512 Keccak, SHA-NI, IFMA modular arithmetic)
built with fat LTO and one codegen unit, where block layout and inlining
hints change little. The build therefore stays optional and off; it can be
measured on the target machine with `--compare` (or `scripts/bench-e2e.sh
--no-build` with `CARGO_TARGET_DIR=target/pgo/optimized`).

BOLT measured (2026-12-26, llvm-bolt 23.1.8 from Fedora's `llvm-bolt`,
same machine shared with other builds; `scripts/build-pgo.sh --bolt
--compare`, then 6 alternated runs of the workload's bench mode on the same
artefacts, best of 6 per measure because the medians of the 3-run
`--compare` moved by up to a factor 4 with the load). BOLT's own counts on
the training: taken branches −22 % (`libopentls.so.0`), −21 %
(`libcrypto.so.4`), −13 % (`opentls`), executed instructions unchanged;
21 % of `libcrypto.so.4` functions have a profile.

| Measure | Release | PGO | PGO + BOLT | PGO / Release | PGO + BOLT / Release |
|---|---:|---:|---:|---:|---:|
| handshake ECDSA P-256, X25519MLKEM768 (hs/s) | 2 418 | 2 397 | 2 937 | 0.99 | 1.21 |
| resumption X25519MLKEM768 (hs/s) | 4 363 | 4 159 | 4 663 | 0.95 | 1.07 |
| handshake ECDSA P-256, X25519 (hs/s) | 3 262 | 3 229 | 3 437 | 0.99 | 1.05 |
| handshake ECDSA P-256, P-256 (hs/s) | 2 496 | 2 537 | 2 546 | 1.02 | 1.02 |
| handshake ML-DSA-65, X25519MLKEM768 (hs/s) | 1 895 | 1 901 | 1 954 | 1.00 | 1.03 |
| bulk TLS AES-128-GCM / AES-256-GCM / ChaCha20 (MB/s) | 1 401 / 1 338 / 958 | 1 377 / 1 345 / 1 037 | 1 388 / 1 507 / 1 038 | 0.98 – 1.08 | 0.99 – 1.13 |
| EVP AES-128-GCM / ChaCha20-Poly1305 / SHA-256 / SHA3-256 | | | | 0.98 – 1.04 | 0.98 – 1.05 |
| ECDSA P-256 sign / verify (op/s) | 50 055 / 17 261 | 46 172 / 17 830 | 47 997 / 17 940 | 0.92 / 1.03 | 0.96 / 1.04 |
| Ed25519 sign / verify | | | | 0.94 / 0.96 | 0.98 / 1.01 |
| ML-DSA-65 sign / verify | | | | 1.10 / 1.11 | 1.08 / 1.14 |
| ML-KEM-768 encaps / decaps | | | | 1.04 / 0.92 | 1.12 / 1.02 |
| X.509 chain verification, ECDSA P-256 (op/s) | 13 642 | 13 642 | 16 328 | 1.00 | 1.20 |

Reading: BOLT helps the branchy, call-heavy paths (handshake state
machine, X.509 parsing and verification), where block layout and hot /
cold splitting cut front-end stalls; the hand-written straight-line
kernels gain nothing, as with PGO. The handshake and X.509 gains (1.20 –
1.21) are above the noise of the primitives (about ±5 – 10 % on this
machine) but should be confirmed on a quiet machine before the build is
recommended; it stays optional and off.

Pinned profile check (same day): `--profile` with the profile of the first
run, from another `PGO_DIR` and another profile path, gave SHA-256
identical to the trained build for the four artefacts.
