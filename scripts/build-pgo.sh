#!/usr/bin/env bash
# OPTIONAL profile-guided release build (PGO, then BOLT when available) of the
# shipped artefacts: `opentls`, `libcrypto.so.4`, `libssl.so.4` and
# `libopentls.so.0` (docs/packaging.md §9). Never the default: the
# reproducible build (scripts/build-release.sh), the tests and the packages
# do not use it unless asked (OPENTLS_PGO=1 for scripts/build-packages.sh).
#
# Steps, all under $PGO_DIR (default target/pgo, ignored by git: profile data
# is never committed):
#  1. instrumented build: scripts/build-release.sh with
#     RUSTFLAGS=-Cprofile-generate (same path remapping as the release build)
#     in $PGO_DIR/instrumented;
#  2. training: the instrumented `opentls` CLI makes the training PKI
#     (genpkey, req, x509 -req, pkcs8, pkcs12, pkey, dgst) and hashes a
#     64 MiB file; scripts/pgo/workload.c runs on the instrumented
#     libssl.so.4 / libcrypto.so.4 (TLS 1.3 handshakes over memory BIOs with
#     X25519MLKEM768 / X25519 / P-256 and ECDSA or ML-DSA-65 chains, ticket
#     resumption, AES-GCM / ChaCha20-Poly1305 bulk, EVP AEAD and hashes,
#     ECDSA / Ed25519 / ML-DSA, ML-KEM-768, X.509 chain verification); the C
#     tests of crates/opentls-ffi/tests/c run on the instrumented
#     libopentls.so.0;
#  3. llvm-profdata merge -> $PGO_DIR/opentls.profdata;
#  4. optimised build with -Cprofile-use in $PGO_DIR/optimized;
#  5. BOLT (if llvm-bolt and merge-fdata are found, unless --no-bolt): the
#     optimised artefacts are linked with --emit-relocs, instrumented by
#     llvm-bolt, trained again with the same workload, then rewritten
#     (block and function reordering, hot / cold splitting). libssl.so.4 only
#     holds trampolines and is left as is. Without llvm-bolt the step is
#     skipped with a message.
# Result: $PGO_DIR/optimized/opentls/ (same layout as
# target/reproducible/opentls/), SHA-256 of the artefacts and of the profile.
#
# Reproducibility: a PGO build depends on the profile, and a fresh profile
# depends on timings, thread scheduling and the machine, so two training runs
# give different binaries. To rebuild bit for bit, pin the profile: keep the
# .profdata file and pass it with --profile (training skipped); same sources,
# same toolchain and same profile give the same artefacts. BOLT output is
# only reproducible with a pinned .fdata as well (--bolt-profile-dir).
#
# Usage: scripts/build-pgo.sh [--profile FILE.profdata] [--no-bolt | --bolt]
#                             [--bolt-profile-dir DIR] [--compare]
#        scripts/build-pgo.sh --bolt-check
#   --bolt-check          only check the BOLT prerequisites (llvm-bolt,
#                         merge-fdata, the options used below, a test
#                         link with --emit-relocs) and print the install
#                         command if something is missing; builds nothing
#   --profile FILE        use this merged profile instead of training (pinned)
#   --no-bolt             PGO only, even if llvm-bolt is available
#   --bolt                require BOLT (fail if llvm-bolt is missing)
#   --bolt-profile-dir D  reuse D/<artefact>.fdata instead of BOLT training
#   --compare             also build the plain release build in
#                         $PGO_DIR/baseline and measure both with the workload
#                         in bench mode (PGO_BENCH_REPS runs each, alternated,
#                         medians; markdown table on stdout); with BOLT, the
#                         PGO-only artefacts are kept in $PGO_DIR/pgo-only
#                         and measured as a third variant
# Environment: PGO_DIR, LLVM_PROFDATA (default: the llvm-tools component of
# the rustup toolchain, then llvm-profdata in PATH; its LLVM major version
# must be the one of rustc), LLVM_BOLT, MERGE_FDATA, PGO_BENCH_REPS
# (default 3), PGO_BENCH_SECONDS (default 1), SOURCE_DATE_EPOCH.
set -euo pipefail
cd "$(dirname "$0")/.."

profile_in=
bolt=auto
bolt_profile_dir=
compare=0
while (($#)); do
    case "$1" in
        --profile) profile_in=${2:?--profile needs a file}; shift ;;
        --no-bolt) bolt=no ;;
        --bolt) bolt=yes ;;
        --bolt-profile-dir) bolt_profile_dir=${2:?--bolt-profile-dir needs a directory}; shift ;;
        --compare) compare=1 ;;
        --bolt-check) bolt=check ;;
        *)
            echo "usage: $0 [--profile FILE.profdata] [--no-bolt | --bolt] [--bolt-profile-dir DIR] [--compare] | --bolt-check" >&2
            exit 2
            ;;
    esac
    shift
done

pgo_dir=$(realpath -m "${PGO_DIR:-target/pgo}")
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
unset LD_LIBRARY_PATH LLVM_PROFILE_FILE
base_rustflags=${RUSTFLAGS:-}
artefacts=(opentls libcrypto.so.4 libopentls.so.0)

die() {
    echo "build-pgo: $*" >&2
    exit 1
}
note() { echo "== $*" >&2; }

# ---------------------------------------------------------------- tools

find_tool() { # $1 = env value, $2 = tool name
    if [[ -n "$1" ]]; then
        echo "$1"
        return
    fi
    local cand
    for cand in "$(command -v "$2" || true)" /usr/lib64/llvm*/bin/"$2" /usr/lib/llvm-*/bin/"$2"; do
        if [[ -n "$cand" && -x "$cand" ]]; then
            echo "$cand"
            return
        fi
    done
}
# Install hint for the BOLT tools (Fedora: package llvm-bolt, which ships
# llvm-bolt, merge-fdata, perf2bolt and the instrumentation runtime;
# Debian / Ubuntu: bolt or bolt-<version>).
bolt_install_hint() {
    if command -v dnf > /dev/null; then
        echo "  sudo dnf install llvm-bolt"
    elif command -v apt-get > /dev/null; then
        echo "  sudo apt-get install bolt   (or bolt-<LLVM version>)"
    else
        echo "  install the LLVM BOLT tools (llvm-bolt, merge-fdata) of your distribution"
    fi
}

# --bolt-check: prerequisites only, nothing is built.
if [[ "$bolt" == check ]]; then
    ok=1
    llvm_bolt=$(find_tool "${LLVM_BOLT:-}" llvm-bolt)
    merge_fdata=$(find_tool "${MERGE_FDATA:-}" merge-fdata)
    for t in "llvm-bolt:$llvm_bolt" "merge-fdata:$merge_fdata"; do
        if [[ -n "${t#*:}" ]]; then
            echo "found   ${t%%:*}: ${t#*:}"
        else
            echo "missing ${t%%:*}"
            ok=0
        fi
    done
    if [[ -n "$llvm_bolt" ]]; then
        "$llvm_bolt" --version | sed -n 's/^ *LLVM version/llvm-bolt: LLVM version/p'
        help=$("$llvm_bolt" --help-hidden 2> /dev/null || true)
        for o in instrument instrumentation-file instrumentation-file-append-pid \
            reorder-blocks reorder-functions split-functions split-all-cold split-eh icf dyno-stats; do
            if ! grep -q -- "--$o\b" <<< "$help"; then
                echo "missing llvm-bolt option --$o (llvm-bolt too old?)"
                ok=0
            fi
        done
        grep -q "=cdsort" <<< "$help" || {
            echo "missing --reorder-functions=cdsort (LLVM >= 18)"
            ok=0
        }
        # Instrumented binaries need the BOLT runtime next to llvm-bolt.
        rt=$(compgen -G "$(dirname "$(realpath "$llvm_bolt")")/../lib*/libbolt_rt_instr.a" | head -n 1 || true)
        if [[ -n "$rt" ]]; then
            echo "found   instrumentation runtime: $(realpath "$rt")"
        else
            echo "missing libbolt_rt_instr.a (BOLT instrumentation runtime)"
            ok=0
        fi
        # The artefacts must keep their relocations (--emit-relocs).
        tmp=$(mktemp -d)
        printf 'int main(void){return 0;}\n' > "$tmp/t.c"
        if cc -O2 -Wl,--emit-relocs -o "$tmp/t" "$tmp/t.c" 2> /dev/null &&
            "$llvm_bolt" "$tmp/t" -o "$tmp/t.bolt" > /dev/null 2>&1; then
            echo "ok      test link with --emit-relocs rewritten by llvm-bolt"
        else
            echo "failed  test link with --emit-relocs or its llvm-bolt rewrite"
            ok=0
        fi
        rm -rf "$tmp"
    fi
    if ((ok)); then
        echo "BOLT prerequisites present: scripts/build-pgo.sh --bolt [--compare]"
        exit 0
    fi
    echo "BOLT prerequisites missing; install with:"
    bolt_install_hint
    exit 1
fi

llvm_major() { sed -n 's/.*LLVM version:\{0,1\} \([0-9][0-9]*\).*/\1/p' | head -n 1; }
rustc_llvm=$(rustc -vV | llvm_major)
[[ -n "$rustc_llvm" ]] || die "cannot read the LLVM version of rustc (rustc -vV)"
find_profdata() {
    if [[ -n "${LLVM_PROFDATA:-}" ]]; then
        echo "$LLVM_PROFDATA"
        return
    fi
    local sysroot host
    sysroot=$(rustc --print sysroot)
    host=$(rustc -vV | sed -n 's/^host: //p')
    local cand
    for cand in "$sysroot/lib/rustlib/$host/bin/llvm-profdata" \
        "$(command -v "llvm-profdata-$rustc_llvm" || true)" \
        "$(command -v llvm-profdata || true)" \
        /usr/lib64/llvm"$rustc_llvm"/bin/llvm-profdata \
        /usr/lib/llvm-"$rustc_llvm"/bin/llvm-profdata; do
        if [[ -n "$cand" && -x "$cand" ]]; then
            echo "$cand"
            return
        fi
    done
}
profdata=$(find_profdata)
if [[ -z "$profdata" ]]; then
    die "llvm-profdata not found. Install the one matching rustc (LLVM $rustc_llvm):
  rustup component add llvm-tools-preview
or set LLVM_PROFDATA to an llvm-profdata of LLVM $rustc_llvm."
fi
profdata_llvm=$("$profdata" --version | llvm_major)
if [[ "$profdata_llvm" != "$rustc_llvm" ]]; then
    die "$profdata is LLVM ${profdata_llvm:-?}, rustc uses LLVM $rustc_llvm: profiles are not
portable across LLVM versions. Run 'rustup component add llvm-tools-preview' or
set LLVM_PROFDATA to an llvm-profdata of LLVM $rustc_llvm."
fi
note "llvm-profdata: $profdata (LLVM $profdata_llvm)"
llvm_bolt=
merge_fdata=
if [[ "$bolt" != no ]]; then
    llvm_bolt=$(find_tool "${LLVM_BOLT:-}" llvm-bolt)
    merge_fdata=$(find_tool "${MERGE_FDATA:-}" merge-fdata)
    if [[ -z "$llvm_bolt" || -z "$merge_fdata" ]]; then
        [[ "$bolt" == yes ]] && die "--bolt: llvm-bolt and merge-fdata are required (or set LLVM_BOLT and MERGE_FDATA); install with:
$(bolt_install_hint)"
        note "BOLT skipped: llvm-bolt or merge-fdata not found (PGO only)"
        bolt=no
    else
        bolt=yes
        note "llvm-bolt: $llvm_bolt"
    fi
fi
command -v cc > /dev/null || die "cc not found (needed for the C workload)"
[[ -f /usr/include/openssl/ssl.h ]] || die "OpenSSL 4 headers not found (openssl-devel / libssl-dev): the C workload is compiled against them"

# ---------------------------------------------------------------- helpers
# Builds the release artefacts in $1 with extra RUSTFLAGS $2 and extra
# linker flags $3 for the shared libraries (scripts/build-libcrypto.sh,
# scripts/build-opentls-ffi.sh).
release_build() {
    CARGO_TARGET_DIR="$1" RUSTFLAGS="$base_rustflags $2" OPENTLS_EXTRA_LDFLAGS="$3" \
        scripts/build-release.sh > /dev/null
}

workload_bin="$pgo_dir/workload"
build_workload() {
    mkdir -p "$pgo_dir"
    cc -O2 -Wall -Wextra -Werror -o "$workload_bin" scripts/pgo/workload.c -lssl -lcrypto
}

# Training PKI and CLI workload, with the CLI $1, in directory $2.
train_cli() {
    local cli=$1 d=$2
    rm -rf "$d"
    mkdir -p "$d"
    local p
    for p in "" mldsa-; do
        local alg=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256)
        [[ "$p" == mldsa- ]] && alg=(-algorithm ML-DSA-65)
        "$cli" genpkey "${alg[@]}" -out "$d/${p}ca.key"
        "$cli" req -new -x509 -key "$d/${p}ca.key" -subj "/CN=PGO training CA" -days 2 -out "$d/${p}ca.pem"
        "$cli" genpkey "${alg[@]}" -out "$d/${p}ee.key"
        "$cli" req -new -key "$d/${p}ee.key" -subj /CN=server.example -out "$d/${p}ee.csr"
        "$cli" x509 -req -in "$d/${p}ee.csr" -CA "$d/${p}ca.pem" -CAkey "$d/${p}ca.key" -days 2 \
            -addext subjectAltName=DNS:server.example -out "$d/${p}ee.pem"
        "$cli" x509 -in "$d/${p}ee.pem" -noout -text > /dev/null
    done
    local alg
    for alg in ED25519 X25519 ML-KEM-768 RSA; do
        "$cli" genpkey -algorithm "$alg" -out "$d/$alg.key"
        "$cli" pkey -in "$d/$alg.key" -pubout -out "$d/$alg.pub"
    done
    "$cli" pkcs8 -topk8 -in "$d/ee.key" -passout pass:pgo-training -out "$d/ee.p8"
    "$cli" pkcs8 -in "$d/ee.p8" -passin pass:pgo-training -out /dev/null
    "$cli" pkcs12 -export -in "$d/ee.pem" -inkey "$d/ee.key" -passout pass:pgo-training -out "$d/ee.p12"
    "$cli" pkcs12 -in "$d/ee.p12" -passin pass:pgo-training -nokeys -out /dev/null
    head -c 67108864 /dev/zero > "$d/big"
    local md
    for md in sha256 sha384 sha3-256; do
        "$cli" dgst "-$md" "$d/big" > /dev/null
    done
    rm -f "$d/big"
    "$cli" dgst -sha256 -sign "$d/ee.key" -out "$d/sig" "$d/ee.csr"
    "$cli" pkey -in "$d/ee.key" -pubout -out "$d/ee.pub"
    "$cli" dgst -sha256 -verify "$d/ee.pub" -signature "$d/sig" "$d/ee.csr" > /dev/null
}

# libopentls.so.0 training: the C tests of crates/opentls-ffi with the
# library directory $1.
ffi_pki="$pgo_dir/ffi-pki"
train_ffi() {
    local lib=$1
    if [[ ! -d "$ffi_pki" ]]; then
        # Uninstrumented helper, own target directory.
        CARGO_TARGET_DIR="$pgo_dir/tools" RUSTFLAGS="$base_rustflags" \
            cargo run -q -p opentls-ffi --example gen_test_pki -- "$ffi_pki"
    fi
    local src name
    for src in crates/opentls-ffi/tests/c/test_*.c; do
        name=$(basename "$src" .c)
        cc -O1 -Wall -Wextra -Werror -std=c11 -D_DEFAULT_SOURCE \
            -I "$lib/include" -I crates/opentls-ffi/tests/c \
            -o "$pgo_dir/$name" "$src" -L"$lib" -l:libopentls.so.0 -lpthread
        LD_LIBRARY_PATH="$lib" "$pgo_dir/$name" "$ffi_pki" > /dev/null
    done
}

# Runs the whole training against the artefacts of directory $1.
train_all() {
    local lib=$1
    train_cli "$lib/opentls" "$pgo_dir/pki"
    LD_LIBRARY_PATH="$lib" "$workload_bin" "$pgo_dir/pki" train
    train_ffi "$lib"
}

# ---------------------------------------------------------------- PGO
build_workload
profile="$pgo_dir/opentls.profdata"
if [[ -n "$profile_in" ]]; then
    [[ -f "$profile_in" ]] || die "$profile_in: no such profile"
    profile_in=$(realpath "$profile_in")
    if [[ "$profile_in" != "$profile" ]]; then
        cp "$profile_in" "$profile"
    fi
    note "pinned profile $profile_in (training skipped)"
else
    raw="$pgo_dir/raw"
    rm -rf "$raw"
    mkdir -p "$raw"
    # The shared libraries are linked by cc from Rust static archives, which
    # do not bundle the profiler runtime: take its C objects from the
    # toolchain's profiler_builtins rlib.
    rt_dir="$pgo_dir/profiler-rt"
    rm -rf "$rt_dir"
    mkdir -p "$rt_dir"
    sysroot=$(rustc --print sysroot)
    host=$(rustc -vV | sed -n 's/^host: //p')
    rlib=$(compgen -G "$sysroot/lib/rustlib/$host/lib/libprofiler_builtins-*.rlib" | head -n 1 || true)
    [[ -n "$rlib" ]] || die "profiler_builtins not found in the toolchain ($sysroot): -Cprofile-generate is unsupported"
    (cd "$rt_dir" && ar x "$rlib")
    rm -f "$rt_dir"/lib.rmeta "$rt_dir"/profiler_builtins-*.o
    ar rcs "$rt_dir/libprofiler_rt.a" "$rt_dir"/*.o
    note "instrumented build ($pgo_dir/instrumented)"
    release_build "$pgo_dir/instrumented" "-Cprofile-generate=$raw" "$rt_dir/libprofiler_rt.a"
    note "training"
    LLVM_PROFILE_FILE="$raw/%p-%m.profraw" train_all "$pgo_dir/instrumented/opentls"
    compgen -G "$raw/*.profraw" > /dev/null || die "training produced no .profraw file"
    "$profdata" merge -o "$profile" "$raw"/*.profraw
    rm -rf "$raw"
fi

bolt_ld=
bolt_rs=
if [[ "$bolt" == yes ]]; then
    bolt_ld=-Wl,--emit-relocs
    bolt_rs=-Clink-arg=-Wl,--emit-relocs
fi
note "optimised build ($pgo_dir/optimized)"
release_build "$pgo_dir/optimized" "-Cprofile-use=$profile $bolt_rs" "$bolt_ld"
out="$pgo_dir/optimized/opentls"

# ---------------------------------------------------------------- BOLT
if [[ "$bolt" == yes ]]; then
    # PGO-only artefacts, kept for --compare (third variant).
    rm -rf "$pgo_dir/pgo-only"
    mkdir -p "$pgo_dir/pgo-only"
    cp -a "$out" "$pgo_dir/pgo-only/"
    fdata_dir="$pgo_dir/bolt"
    if [[ -n "$bolt_profile_dir" ]]; then
        fdata_dir=$(realpath "$bolt_profile_dir")
        note "pinned BOLT profiles in $fdata_dir (training skipped)"
    else
        note "BOLT instrumentation and training"
        rm -rf "$fdata_dir" "$pgo_dir/bolt-train"
        mkdir -p "$fdata_dir" "$pgo_dir/bolt-train"
        cp -a "$out"/. "$pgo_dir/bolt-train/"
        for a in "${artefacts[@]}"; do
            "$llvm_bolt" "$out/$a" -o "$pgo_dir/bolt-train/$a" -instrument \
                -instrumentation-file="$fdata_dir/$a.fdata" \
                -instrumentation-file-append-pid > /dev/null
        done
        train_all "$pgo_dir/bolt-train"
        for a in "${artefacts[@]}"; do
            compgen -G "$fdata_dir/$a.fdata.*" > /dev/null || die "BOLT training wrote no profile for $a"
            "$merge_fdata" "$fdata_dir/$a.fdata".* > "$fdata_dir/$a.fdata"
            rm -f "$fdata_dir/$a.fdata".*
        done
    fi
    note "BOLT optimisation"
    for a in "${artefacts[@]}"; do
        [[ -f "$fdata_dir/$a.fdata" ]] || die "$fdata_dir/$a.fdata missing"
        "$llvm_bolt" "$out/$a" -o "$out/$a.bolt" -data="$fdata_dir/$a.fdata" \
            -reorder-blocks=ext-tsp -reorder-functions=cdsort -split-functions \
            -split-all-cold -split-eh -icf=safe -dyno-stats > "$fdata_dir/$a.log"
        mv "$out/$a.bolt" "$out/$a"
    done
fi

note "artefacts in $out"
(cd "$out" && sha256sum opentls libcrypto.so.4 libssl.so.4 libopentls.so.0)
(cd "$pgo_dir" && sha256sum opentls.profdata)

# ---------------------------------------------------------------- compare
if ((compare)); then
    note "baseline release build ($pgo_dir/baseline)"
    release_build "$pgo_dir/baseline" "" ""
    reps=${PGO_BENCH_REPS:-3}
    secs=${PGO_BENCH_SECONDS:-1}
    [[ -d "$pgo_dir/pki" ]] || train_cli "$out/opentls" "$pgo_dir/pki"
    results="$pgo_dir/compare.tsv"
    : > "$results"
    variants=(baseline optimized)
    [[ "$bolt" == yes ]] && variants=(baseline pgo-only optimized)
    for ((i = 0; i < reps; i++)); do
        order=("${variants[@]}")
        if ((i % 2)); then
            order=()
            for ((j = ${#variants[@]} - 1; j >= 0; j--)); do order+=("${variants[j]}"); done
        fi
        for v in "${order[@]}"; do
            note "bench $v (run $((i + 1)) / $reps)"
            LD_LIBRARY_PATH="$pgo_dir/$v/opentls" "$workload_bin" "$pgo_dir/pki" bench "$secs" \
                | sed "s/^/$v\t/" >> "$results"
        done
    done
    python3 -I - "$results" "${variants[@]}" << 'EOF'
import statistics, sys
variants = sys.argv[2:]
label = {"baseline": "Release", "pgo-only": "PGO",
         "optimized": "PGO + BOLT" if "pgo-only" in variants else "PGO"}
rows = {}
order = []
for line in open(sys.argv[1]):
    variant, name, rate, unit = line.rstrip("\n").split("\t")
    if name not in rows:
        rows[name] = {"unit": unit, **{v: [] for v in variants}}
        order.append(name)
    rows[name][variant].append(float(rate))
heads = [label[v] for v in variants]
ratios = [f"{label[v]} / Release" for v in variants[1:]]
print("| Measure | Unit | " + " | ".join(heads + ratios) + " |")
print("|---|---|" + "---:|" * (len(heads) + len(ratios)))
for name in order:
    r = rows[name]
    med = [statistics.median(r[v]) for v in variants]
    cells = [f"{m:.1f}" for m in med] + [f"{m / med[0]:.2f}" for m in med[1:]]
    print(f"| {name} | {r['unit']} | " + " | ".join(cells) + " |")
EOF
fi
