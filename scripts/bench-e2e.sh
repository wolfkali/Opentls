#!/usr/bin/env bash
# End-to-end TLS benchmark through a real server: the same unmodified nginx
# binary, once on the system OpenSSL and once on OpenTLS
# (target/opentls/libssl.so.4 + libcrypto.so.4 through LD_LIBRARY_PATH, as
# scripts/system-integration.sh does). Only the SERVER library changes: every
# client (ab, openssl s_time, curl) always runs on the system OpenSSL.
#
# Sections (BENCH_SECTIONS, default "handshake groups resume bulk"):
#   handshake  full TLS 1.3 handshakes per second, one new connection per
#              request (`ab`, no keep-alive, no resumption), ECDSA P-256 and
#              RSA-2048 certificates, X25519MLKEM768, TLS_AES_256_GCM_SHA384,
#              with 1 worker and with one worker per server CPU ("auto");
#   groups     the same with the ECDSA certificate and 1 worker, for each key
#              exchange group of BENCH_GROUPS (X25519, X25519MLKEM768, P-256);
#   resume     serial handshakes with `openssl s_time`: -new (full) and
#              -reuse (TLS 1.3 ticket resumption, psk_dhe_ke);
#   bulk       download of a BENCH_BULK_MB file (default 100 MB) over HTTP/1.1
#              keep-alive with curl, for AES-128-GCM, AES-256-GCM and
#              ChaCha20-Poly1305, 1 stream on 1 worker and one stream per
#              worker with one worker per server CPU.
# The group and the TLS 1.3 cipher suite are forced on both ends (nginx
# `ssl_ecdh_curve` / `ssl_conf_command Ciphersuites`; client-side
# OPENSSL_CONF with `Groups` / `Ciphersuites`, curl `--curves` /
# `--tls13-ciphers`), so no HelloRetryRequest and no negotiation difference.
# nginx keeps its defaults otherwise (session tickets on: both libraries send
# 2 tickets per full handshake; `access_log off`).
#
# Each measure is repeated BENCH_REPS times (default 3), alternating the two
# libraries (OpenSSL, OpenTLS, then OpenTLS, OpenSSL, ...) to cancel drift;
# nginx is restarted for every run. The markdown table on stdout gives the
# medians and, from /proc, the CPU time used by the nginx worker processes
# (an efficiency figure that does not depend on the client being the
# bottleneck): handshakes per server CPU second, MB per server CPU second.
# The environment (CPU, kernel, governor, load before / after, versions) is
# printed first; raw per-run figures go to $work/raw.tsv.
#
# CPU placement: if `taskset` exists, nginx runs on BENCH_SERVER_CPUS and the
# clients on BENCH_CLIENT_CPUS. Default: one logical CPU of each core of the
# first half of the physical cores for the server (their SMT siblings stay
# idle), every logical CPU of the other half for the clients.
#
# Usage: scripts/bench-e2e.sh [--no-build] [--quick] [--profile] [--keep]
#   --no-build  do not run scripts/build-libssl.sh (target/opentls must exist)
#   --quick     1 repetition, 2 s per measure, 3 bulk rounds (smoke test)
#   --profile   after the measures, `perf record` the nginx worker (1 worker)
#               on each library during the handshake load and the bulk load
#               (AES-128-GCM); reports in $work/profile-*.txt (implies --keep)
#   --keep      keep the work directory (certificates, logs, raw figures)
# Environment: NGINX_BIN (default: nginx from PATH; an unpacked Fedora
# nginx-core works, no root needed), BENCH_DIR (work directory), BENCH_REPS,
# BENCH_SECONDS (per handshake measure, default 5), BENCH_SECTIONS,
# BENCH_CERTS ("ecdsa rsa"), BENCH_GROUPS, BENCH_CIPHERS (TLS 1.3 suite
# names), BENCH_AUTO_WORKERS (default: number of server CPUs),
# BENCH_AB_CLIENTS (parallel ab processes, default 2 per worker, at most the
# number of client CPUs), BENCH_AB_CONC (concurrency of each ab, default 8),
# BENCH_BULK_MB, BENCH_BULK_ROUNDS (downloads per keep-alive connection,
# default 8), BENCH_SERVER_CPUS, BENCH_CLIENT_CPUS, PERF (perf binary),
# BENCH_PROFILE_SECONDS (default 10), CARGO_TARGET_DIR (as build-libssl.sh).
# Prerequisites: nginx, ab (httpd-tools), curl, openssl 4.x, ss; perf for
# --profile (kernel.perf_event_paranoid <= 2 is enough: user-space samples of
# our own processes). No root. Every server started is stopped on exit.
#
# Figures are only meaningful on a quiet machine (1-minute load < 1.5, AC
# power, governor `performance`): see docs/performance-x86_64.md.
set -uo pipefail
cd "$(dirname "$0")/.."
root=$PWD
lib=$(realpath -m "${CARGO_TARGET_DIR:-target}/opentls")

build=1 quick=0 profile=0 keep=0
while (($#)); do
    case $1 in
        --no-build) build=0 ;;
        --quick) quick=1 ;;
        --profile) profile=1 keep=1 ;;
        --keep) keep=1 ;;
        -h | --help) sed -n '2,/^set -uo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

die() { echo "bench-e2e: $*" >&2; exit 2; }
nginx_bin=${NGINX_BIN:-$(command -v nginx 2> /dev/null)}
[[ -n $nginx_bin && -x $nginx_bin ]] || die "nginx not found (set NGINX_BIN=path)"
for t in ab curl openssl ss awk; do
    command -v "$t" > /dev/null || die "$t not found"
done
if ldd "$(command -v ab)" | grep -q "$lib"; then die "ab must use the system OpenSSL"; fi

reps=${BENCH_REPS:-3}
secs=${BENCH_SECONDS:-5}
rounds=${BENCH_BULK_ROUNDS:-8}
if ((quick)); then reps=1 secs=2 rounds=3; fi
sections=${BENCH_SECTIONS:-handshake groups resume bulk}
certs=${BENCH_CERTS:-ecdsa rsa}
groups=${BENCH_GROUPS:-X25519 X25519MLKEM768 P-256}
ciphers=${BENCH_CIPHERS:-TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256}
bulk_mb=${BENCH_BULK_MB:-100}
ab_conc=${BENCH_AB_CONC:-8}
prof_secs=${BENCH_PROFILE_SECONDS:-10}
hs_group=X25519MLKEM768
hs_suite=TLS_AES_256_GCM_SHA384

# --- CPU placement -------------------------------------------------------------
pin_server=() pin_client=()
server_cpus=${BENCH_SERVER_CPUS:-} client_cpus=${BENCH_CLIENT_CPUS:-}
if command -v taskset > /dev/null && command -v lscpu > /dev/null; then
    if [[ -z $server_cpus || -z $client_cpus ]]; then
        # CPU,CORE pairs; cores sorted, first half for the server (first
        # logical CPU of each core only), second half for the clients.
        mapfile -t cores < <(lscpu -p=CORE | grep -v '^#' | sort -nu)
        half=$(((${#cores[@]} + 1) / 2))
        if ((${#cores[@]} >= 2)); then
            s=() c=()
            declare -A seen=()
            while IFS=, read -r cpu core; do
                [[ $cpu == \#* ]] && continue
                idx=0
                for i in "${!cores[@]}"; do [[ ${cores[$i]} == "$core" ]] && idx=$i; done
                if ((idx < half)); then
                    [[ -n ${seen[$core]:-} ]] || { s+=("$cpu"); seen[$core]=1; }
                else
                    c+=("$cpu")
                fi
            done < <(lscpu -p=CPU,CORE)
            [[ -n $server_cpus ]] || server_cpus=$(IFS=,; echo "${s[*]}")
            [[ -n $client_cpus ]] || client_cpus=$(IFS=,; echo "${c[*]}")
        fi
    fi
    if [[ -n $server_cpus && -n $client_cpus ]]; then
        pin_server=(taskset -c "$server_cpus")
        pin_client=(taskset -c "$client_cpus")
    fi
fi
count_cpus() { # "0,1,4-6" -> 5
    local n=0 part a b
    IFS=, read -ra parts <<< "$1"
    for part in "${parts[@]}"; do
        if [[ $part == *-* ]]; then a=${part%-*} b=${part#*-}; n=$((n + b - a + 1)); else n=$((n + 1)); fi
    done
    echo "$n"
}
if [[ -n $server_cpus ]]; then nserver=$(count_cpus "$server_cpus"); else nserver=$(nproc); fi
if [[ -n $client_cpus ]]; then nclient=$(count_cpus "$client_cpus"); else nclient=$(nproc); fi
auto=${BENCH_AUTO_WORKERS:-$nserver}

# --- Build, work directory -----------------------------------------------------
if ((build)); then
    scripts/build-libssl.sh > /dev/null || die "scripts/build-libssl.sh failed"
fi
[[ -e $lib/libssl.so.4 && -e $lib/libcrypto.so.4 ]] || die "$lib/libssl.so.4 missing: run scripts/build-libssl.sh"

work=${BENCH_DIR:-$(mktemp -d)}
mkdir -p "$work/tmp"
work=$(realpath "$work")
master_pid=
cleanup() {
    nginx_stop
    if ((keep)) || [[ -n ${BENCH_DIR:-} ]]; then
        echo "work directory kept: $work" >&2
    else
        rm -rf "$work"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Throw-away certificates, generated at run time (never committed).
sys() { env -u LD_LIBRARY_PATH -u OPENSSL_CONF "$@"; }
sys openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -days 2 -keyout "$work/ecdsa.key" -out "$work/ecdsa.pem" 2> /dev/null \
    || die "certificate generation failed"
sys openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -days 2 -keyout "$work/rsa.key" -out "$work/rsa.pem" 2> /dev/null \
    || die "certificate generation failed"
mkdir -p "$work/www"
printf 'ok\n' > "$work/www/small"
head -c $((bulk_mb * 1024 * 1024)) /dev/zero > "$work/www/bulk"

# Free port.
port=$((20000 + RANDOM % 20000))
while ss -ltnH "sport = :$port" | grep -q .; do port=$((port + 1)); done
url=https://127.0.0.1:$port

# --- Environment ---------------------------------------------------------------
governor=$(cat /sys/devices/system/cpu/cpufreq/policy*/scaling_governor 2> /dev/null | sort | uniq -c | tr -s ' ' | paste -sd, -)
no_turbo=$(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2> /dev/null || echo n/a)
load_before=$(cut -d' ' -f1-3 /proc/loadavg)
echo "# End-to-end TLS benchmark (nginx): OpenTLS vs system OpenSSL"
echo
echo "| Item | Value |"
echo "|---|---|"
echo "| Date | $(date -u '+%Y-%m-%d %H:%M UTC') |"
echo "| CPU | $(lscpu 2> /dev/null | sed -n 's/^Model name: *//p'), $(nproc) logical CPUs |"
echo "| Kernel | $(uname -r) |"
echo "| Governor / no_turbo | ${governor:-n/a} / $no_turbo |"
echo "| Load before (1/5/15 min) | $load_before |"
echo "| OpenTLS | $(git -C "$root" log -1 --format='%h %cs' 2> /dev/null), $(rustc -V 2> /dev/null) |"
echo "| System OpenSSL | $(sys openssl version) |"
echo "| nginx | $("$nginx_bin" -v 2>&1 | sed 's/^nginx version: //') ($nginx_bin) |"
echo "| Clients | $(ab -V | head -1 | sed 's/^This is //; s/,.*//'), $(curl -V | head -1 | cut -d' ' -f1-2), openssl s_time (all on the system OpenSSL) |"
echo "| Placement | server CPUs ${server_cpus:-any}, client CPUs ${client_cpus:-any}; auto = $auto workers |"
echo "| Repetitions | $reps (medians), ${secs} s per handshake measure, bulk ${bulk_mb} MB x $rounds per connection |"
echo

# --- nginx ---------------------------------------------------------------------
# nginx_conf WORKERS CERT GROUP SUITE
nginx_conf() {
    local affinity=
    ((${#pin_server[@]})) && affinity="worker_cpu_affinity auto;"
    cat > "$work/nginx.conf" << EOF
worker_processes $1;
$affinity
pid $work/nginx.pid;
error_log $work/error.log warn;
events { worker_connections 4096; }
http {
    access_log off;
    client_body_temp_path $work/tmp; proxy_temp_path $work/tmp; fastcgi_temp_path $work/tmp;
    uwsgi_temp_path $work/tmp; scgi_temp_path $work/tmp;
    keepalive_requests 100000;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve $3;
    server {
        listen 127.0.0.1:$port ssl;
        server_name localhost;
        ssl_certificate $work/$2.pem;
        ssl_certificate_key $work/$2.key;
        ssl_conf_command Ciphersuites $4;
        root $work/www;
    }
}
EOF
}
# nginx_start LIB(openssl|opentls): returns 1 if nginx does not come up.
nginx_start() {
    local env_lib=(-u LD_LIBRARY_PATH) i
    [[ $1 == opentls ]] && env_lib=(LD_LIBRARY_PATH="$lib")
    env -u OPENSSL_CONF "${env_lib[@]}" LD_BIND_NOW=1 "${pin_server[@]}" \
        "$nginx_bin" -p "$work" -e "$work/error.log" -c "$work/nginx.conf" > "$work/start.log" 2>&1
    for i in $(seq 100); do
        if ss -ltnH "sport = :$port" | grep -q . && [[ -s $work/nginx.pid ]]; then
            master_pid=$(cat "$work/nginx.pid")
            return 0
        fi
        sleep 0.05
    done
    echo "nginx ($1) did not start: $(tail -3 "$work/error.log" "$work/start.log" 2> /dev/null | tr '\n' ' ')" >&2
    return 1
}
nginx_stop() {
    local i
    [[ -n $master_pid ]] || return 0
    kill -QUIT "$master_pid" 2> /dev/null
    for i in $(seq 100); do kill -0 "$master_pid" 2> /dev/null || break; sleep 0.05; done
    kill -KILL "$master_pid" 2> /dev/null
    rm -f "$work/nginx.pid"
    master_pid=
}
workers() { ps -o pid= --ppid "$master_pid" | tr -d ' '; }
# CPU time of the nginx workers, in clock ticks: "USER SYSTEM".
tick=$(getconf CLK_TCK)
worker_ticks() {
    local p u=0 s=0 f
    for p in $(workers); do
        f=$(cut -d')' -f2 "/proc/$p/stat" 2> /dev/null) || continue
        # After "(comm)": field 3 is state, utime / stime are fields 14 / 15.
        read -r a b <<< "$(awk '{print $12, $13}' <<< "$f")"
        u=$((u + a)) s=$((s + b))
    done
    echo "$u $s"
}
# cpu_delta "U0 S0" "U1 S1": "CPU_SECONDS SYSTEM_PERCENT" between two probes.
cpu_delta() {
    awk -v a="$1" -v b="$2" -v k="$tick" 'BEGIN {split(a, x, " "); split(b, y, " ");
        u = y[1] - x[1]; s = y[2] - x[2];
        printf "%s %.0f\n", (u + s) / k, (u + s > 0) ? 100 * s / (u + s) : 0}'
}

# Client-side OpenSSL configuration: forces the group and the TLS 1.3 suite
# of ab and s_time (system OpenSSL) so that they match the server.
client_conf() { # GROUP SUITE
    cat > "$work/client.cnf" << EOF
openssl_conf = c
[c]
ssl_conf = s
[s]
system_default = d
[d]
MinProtocol = TLSv1.3
Groups = $1
Ciphersuites = $2
EOF
}
cli() { env -u LD_LIBRARY_PATH OPENSSL_CONF="$work/client.cnf" "${pin_client[@]}" "$@"; }

# --- Measures ------------------------------------------------------------------
# Each measure prints "RATE CPU_SECONDS WORK SYS%" (RATE empty on failure):
# WORK is the number of handshakes / connections / MB served, so
# WORK / CPU_SECONDS is the server efficiency; SYS% is the share of the
# workers' CPU time spent in the kernel.
# ab_rate WORKERS: full handshakes per second, sum over parallel ab processes.
ab_rate() {
    local n=${BENCH_AB_CLIENTS:-$(($1 * 2))} i t0 t1 rate=0 done=0 bad=0 f c sp
    ((n > nclient)) && n=$nclient
    ((n < 1)) && n=1
    t0=$(worker_ticks)
    for i in $(seq "$n"); do
        # -t before -n: -t alone caps the run at 50 000 requests.
        cli ab -t "$secs" -n $((secs * 40000)) -c "$ab_conc" -r "$url/small" > "$work/ab.$i" 2>&1 &
    done
    wait
    t1=$(worker_ticks)
    for i in $(seq "$n"); do
        f=$work/ab.$i
        grep -q 'TLSv1.3' "$f" || bad=1
        grep -q '^Failed requests: *0$' "$f" || bad=1
        grep -q '^Non-2xx' "$f" && bad=1
        rate=$(awk -v r="$rate" '/^Requests per second/ {r += $4} END {print r}' "$f")
        done=$(awk -v r="$done" '/^Complete requests/ {r += $3} END {print r}' "$f")
    done
    ((bad)) && { echo " 0 0 0"; return; }
    read -r c sp <<< "$(cpu_delta "$t0" "$t1")"
    echo "$rate $c $done $sp"
}
# stime_rate MODE(-new|-reuse): serial connections per second.
stime_rate() {
    local t0 t1 a b out n c sp
    t0=$(worker_ticks)
    a=$(date +%s.%N)
    out=$(cli openssl s_time -connect "127.0.0.1:$port" -www /small "$1" -time "$secs" 2>&1)
    b=$(date +%s.%N)
    t1=$(worker_ticks)
    n=$(sed -n 's/^\([0-9]*\) connections in [0-9.]*s.*/\1/p' <<< "$out" | head -1)
    # -reuse: every connection after the first must be resumed ('r').
    if [[ -z $n ]] || { [[ $1 == -reuse ]] && (($(tr -cd r <<< "$out" | wc -c) < n - 1)); }; then
        echo " 0 0 0"; return
    fi
    read -r c sp <<< "$(cpu_delta "$t0" "$t1")"
    echo "$(awk -v n="$n" -v a="$a" -v b="$b" 'BEGIN {printf "%.1f", n / (b - a)}') $c $n $sp"
}
# bulk_rate STREAMS SUITE: MB/s over STREAMS parallel keep-alive connections,
# each downloading the file BENCH_BULK_ROUNDS times.
bulk_rate() {
    local n=$1 i j t0 t1 a b urls=() bad=0 mb c sp
    for j in $(seq "$rounds"); do urls+=(-o /dev/null "$url/bulk"); done
    t0=$(worker_ticks)
    a=$(date +%s.%N)
    for i in $(seq "$n"); do
        env -u LD_LIBRARY_PATH -u OPENSSL_CONF "${pin_client[@]}" curl -sk --http1.1 --tlsv1.3 \
            --tls13-ciphers "$2" --curves X25519 -w '%{size_download}\n' "${urls[@]}" > "$work/curl.$i" 2>&1 &
    done
    wait
    b=$(date +%s.%N)
    t1=$(worker_ticks)
    for i in $(seq "$n"); do
        (($(grep -c "^$((bulk_mb * 1024 * 1024))$" "$work/curl.$i") == rounds)) || bad=1
    done
    ((bad)) && { echo " 0 0 0"; return; }
    read -r c sp <<< "$(cpu_delta "$t0" "$t1")"
    mb=$(awk -v x=$((n * rounds * bulk_mb)) 'BEGIN {printf "%.1f", x * 1.048576}')
    echo "$(awk -v m="$mb" -v a="$a" -v b="$b" 'BEGIN {printf "%.0f", m / (b - a)}') $c $mb $sp"
}

raw=$work/raw.tsv
printf 'section\tcase\tlib\trep\trate\tserver_cpu_s\twork\tsys_percent\n' > "$raw"
rows=()
median() { grep -v -e '^$' -e nan | sort -g | awk '{v[NR] = $1} END {if (NR == 0) print ""; else if (NR % 2) print v[(NR + 1) / 2]; else print (v[NR / 2] + v[NR / 2 + 1]) / 2}'; }
ratio() { awk -v a="$1" -v b="$2" 'BEGIN {if (a == "" || b == "" || b == 0) print "n/a"; else printf "%.2f", a / b}'; }
# run_case SECTION LABEL UNIT WORKERS CERT GROUP SUITE MEASURE ARGS...
run_case() {
    local section=$1 label=$2 unit=$3 w=$4 cert=$5 group=$6 suite=$7
    shift 7
    local rep l v c u sp order mo mt eo et so st
    local -A vals=() effs=() sys=()
    nginx_conf "$w" "$cert" "$group" "$suite"
    client_conf "$group" "$suite"
    for rep in $(seq "$reps"); do
        if ((rep % 2)); then order="openssl opentls"; else order="opentls openssl"; fi
        for l in $order; do
            v= c=0 u=0 sp=
            if nginx_start "$l"; then
                read -r v c u sp <<< "$("$@")"
                nginx_stop
            fi
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$section" "$label" "$l" "$rep" "$v" "$c" "$u" "$sp" >> "$raw"
            [[ -n $v ]] || { echo "warning: $label on $l, run $rep failed" >&2; continue; }
            vals[$l]+="$v "
            sys[$l]+="$sp "
            effs[$l]+="$(awk -v u="$u" -v c="$c" 'BEGIN {if (c > 0) printf "%.0f", u / c; else print "nan"}') "
        done
    done
    mo=$(tr ' ' '\n' <<< "${vals[openssl]:-}" | median)
    mt=$(tr ' ' '\n' <<< "${vals[opentls]:-}" | median)
    eo=$(tr ' ' '\n' <<< "${effs[openssl]:-}" | median)
    et=$(tr ' ' '\n' <<< "${effs[opentls]:-}" | median)
    so=$(tr ' ' '\n' <<< "${sys[openssl]:-}" | median)
    st=$(tr ' ' '\n' <<< "${sys[opentls]:-}" | median)
    rows+=("| $label | $unit | ${mo:-ERR} | ${mt:-ERR} | $(ratio "$mt" "$mo") | ${eo:-n/a} | ${et:-n/a} | $(ratio "$et" "$eo") | ${so:-n/a} / ${st:-n/a} |")
    echo "done: $label (OpenSSL ${mo:-ERR}, OpenTLS ${mt:-ERR} $unit)" >&2
}

short() { case $1 in TLS_AES_128_GCM_SHA256) echo AES-128-GCM ;; TLS_AES_256_GCM_SHA384) echo AES-256-GCM ;;
    TLS_CHACHA20_POLY1305_SHA256) echo ChaCha20-Poly1305 ;; *) echo "$1" ;; esac; }
for section in $sections; do
    case $section in
        handshake)
            for cert in $certs; do
                for w in 1 "$auto"; do
                    run_case handshake "full handshake, $cert, $hs_group, workers=$w" "hs/s" \
                        "$w" "$cert" "$hs_group" "$hs_suite" ab_rate "$w"
                done
            done ;;
        groups)
            for g in $groups; do
                run_case groups "full handshake, ecdsa, $g, workers=1" "hs/s" \
                    1 ecdsa "$g" "$hs_suite" ab_rate 1
            done ;;
        resume)
            for mode in -new -reuse; do
                run_case resume "s_time $mode (serial), ecdsa, $hs_group" "conn/s" \
                    1 ecdsa "$hs_group" "$hs_suite" stime_rate "$mode"
            done ;;
        bulk)
            for s in $ciphers; do
                run_case bulk "bulk $(short "$s"), 1 stream, workers=1" MB/s \
                    1 ecdsa X25519 "$s" bulk_rate 1 "$s"
                run_case bulk "bulk $(short "$s"), $auto streams, workers=$auto" MB/s \
                    "$auto" ecdsa X25519 "$s" bulk_rate "$auto" "$s"
            done ;;
        *) die "unknown section: $section" ;;
    esac
done

echo "| Measure | Unit | OpenSSL 4 | OpenTLS | ratio | OpenSSL per server CPU s | OpenTLS per server CPU s | ratio | kernel % (OpenSSL / OpenTLS) |"
echo "|---|---|---:|---:|---:|---:|---:|---:|---:|"
printf '%s\n' "${rows[@]}"
echo
echo "Ratio = OpenTLS / OpenSSL (> 1: OpenTLS faster). \"Per server CPU s\": handshakes (or connections, or MB) per CPU second used by the nginx worker processes (user + system), medians over $reps runs. \"Kernel %\": share of that CPU time spent in the kernel (system time)."
echo "Load after (1/5/15 min): $(cut -d' ' -f1-3 /proc/loadavg)"

# --- Profile -------------------------------------------------------------------
if ((profile)); then
    perf=${PERF:-$(command -v perf 2> /dev/null)}
    if [[ -z $perf || ! -x $perf ]]; then
        echo "--profile: perf not found (set PERF=path; e.g. 'dnf download perf' and unpack it with rpm2cpio)" >&2
        exit 0
    fi
    prof() { # LIB NAME GROUP SUITE LOAD...
        local l=$1 name=$2 group=$3 suite=$4 env_lib=(-u LD_LIBRARY_PATH) i
        shift 4
        [[ $l == opentls ]] && env_lib=(LD_LIBRARY_PATH="$lib")
        nginx_conf 1 ecdsa "$group" "$suite"
        client_conf "$group" "$suite"
        # nginx runs as a single process (no master) as a child of perf.
        # User-space samples and call chains only (cpu-clock:u,
        # --user-callchains: allowed at perf_event_paranoid 2): kernel time
        # (socket copies, syscalls) is not seen.
        # The library choice applies to nginx only (perf may link libcrypto).
        "${pin_server[@]}" "$perf" record -q -F 499 -e cpu-clock:u --call-graph dwarf,16384 --user-callchains \
            -o "$work/perf-$l-$name.data" -- env -u OPENSSL_CONF "${env_lib[@]}" LD_BIND_NOW=1 \
            "$nginx_bin" -p "$work" -e "$work/error.log" \
            -c "$work/nginx.conf" -g 'daemon off; master_process off;' > "$work/perf.log" 2>&1 &
        local pp=$!
        for i in $(seq 100); do
            ss -ltnH "sport = :$port" | grep -q . && [[ -s $work/nginx.pid ]] && break
            sleep 0.05
        done
        master_pid=$(cat "$work/nginx.pid" 2> /dev/null)
        [[ -n $master_pid ]] || { echo "profile: nginx ($l) did not start: $(tail -3 "$work/perf.log")" >&2; return; }
        # The worker-ticks probe of the measures reads children of
        # $master_pid: none here, harmless.
        ("$@") > /dev/null
        nginx_stop
        wait "$pp"
        "$perf" report -i "$work/perf-$l-$name.data" --no-children --sort dso,sym --stdio -g none \
            --percent-limit 0.5 > "$work/profile-$l-$name.txt" 2> /dev/null
        "$perf" report -i "$work/perf-$l-$name.data" --no-children --sort dso --stdio -g none \
            > "$work/profile-$l-$name-dso.txt" 2> /dev/null
        "$perf" report -i "$work/perf-$l-$name.data" --children --sort sym --stdio -g caller,0.5,callee \
            --percent-limit 2 > "$work/profile-$l-$name-callers.txt" 2> /dev/null
        echo "profile: $work/profile-$l-$name.txt" >&2
    }
    secs_saved=$secs rounds_saved=$rounds
    secs=$prof_secs
    rounds=$((rounds * 4))
    for l in opentls openssl; do
        prof "$l" handshake "$hs_group" "$hs_suite" ab_rate 1
        prof "$l" bulk X25519 TLS_AES_128_GCM_SHA256 bulk_rate 1 TLS_AES_128_GCM_SHA256
    done
    secs=$secs_saved rounds=$rounds_saved
fi
