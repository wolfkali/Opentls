#!/usr/bin/env bash
# Interoperability of the OpenTLS libssl with the system `openssl` tools
# (separate processes, local sockets): each program in
# crates/compat-openssl/tests/interop/ is run once with OpenSSL's libssl and
# once with OpenTLS's, against the same tool (`s_server` / `s_client`); the
# outputs must be identical. TLS 1.3 then TLS 1.2 (explicitly requested).
#
# Sessions and key log (ssl_resume.c): session saved as PEM then resumed by
# the same program, session written by `openssl s_client -sess_out` resumed
# by the program, session written by the program resumed by
# `openssl s_client -sess_in`, and every line of the program's key log
# present in the `s_server -keylogfile` one (same secrets on both sides).
#
# Ephemeral certificates generated in a temporary directory.
# Prerequisite: target/opentls built (scripts/build-libssl.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
lib=$(realpath -m "${CARGO_TARGET_DIR:-target}/opentls")
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT
src=crates/compat-openssl/tests/interop
cc -O1 -Wall -Wextra -Werror -o "$work/client" "$src/ssl_client.c" -lssl -lcrypto
cc -O1 -Wall -Wextra -Werror -o "$work/server" "$src/ssl_server.c" -lssl -lcrypto
cc -O1 -Wall -Wextra -Werror -o "$work/resume" "$src/ssl_resume.c" -lssl -lcrypto
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=interop -addext subjectAltName=DNS:serveur.example \
    -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
# Client certificate (mTLS runs).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=client.interop -keyout "$work/ckey.pem" -out "$work/ccert.pem" 2>/dev/null

status=0
# Client (program) against `openssl s_server -www`.
client_run() { # $1: library (system|opentls), $2: version option
    local port
    port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
    env -u LD_LIBRARY_PATH openssl s_server -quiet -www -naccept 1 -accept "127.0.0.1:$port" \
        -cert "$work/cert.pem" -key "$work/key.pem" > /dev/null 2>&1 &
    for _ in $(seq 50); do
        ss -ltn | grep -q "127.0.0.1:$port " && break
        sleep 0.1
    done
    if [[ $1 == opentls ]]; then
        LD_LIBRARY_PATH="$lib" LD_BIND_NOW=1 "$work/client" "$port" "$work/cert.pem" $2
    else
        "$work/client" "$port" "$work/cert.pem" $2
    fi
    wait || true
}
# Server (program) against `openssl s_client`.
server_run() {
    local pf="$work/port"
    rm -f "$pf"
    if [[ $1 == opentls ]]; then
        LD_LIBRARY_PATH="$lib" LD_BIND_NOW=1 "$work/server" "$pf" "$work/cert.pem" "$work/key.pem" $2 &
    else
        "$work/server" "$pf" "$work/cert.pem" "$work/key.pem" $2 &
    fi
    for _ in $(seq 50); do [[ -s $pf ]] && break; sleep 0.1; done
    local vopt=-tls1_3
    [[ -n $2 ]] && vopt=-tls1_2
    echo ping | env -u LD_LIBRARY_PATH openssl s_client -quiet $vopt -verify_return_error \
        -servername serveur.example -verify_hostname serveur.example \
        -CAfile "$work/cert.pem" -connect "127.0.0.1:$(cat "$pf")" > "$work/sclient.out" 2>/dev/null || true
    wait
    echo "s_client received: $(tr -d '\n' < "$work/sclient.out")"
}
# Saved sessions and key log, against a single `s_server` (ticket key shared
# by the five connections).
resume_run() {
    local port d="$work/r$1$2" vopt=-tls1_3
    [[ -n $2 ]] && vopt=-tls1_2
    rm -rf "$d"
    mkdir "$d"
    port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
    env -u LD_LIBRARY_PATH openssl s_server -quiet -www -naccept 5 -accept "127.0.0.1:$port" \
        -cert "$work/cert.pem" -key "$work/key.pem" -keylogfile "$d/server.keys" > /dev/null 2>&1 &
    for _ in $(seq 50); do
        ss -ltn | grep -q "127.0.0.1:$port " && break
        sleep 0.1
    done
    prog() {
        if [[ $1 == opentls ]]; then
            LD_LIBRARY_PATH="$lib" LD_BIND_NOW=1 "$work/resume" "$port" "$work/cert.pem" "$2" "$d/client.keys" ${3:-}
        else
            "$work/resume" "$port" "$work/cert.pem" "$2" "$d/client.keys" ${3:-}
        fi
    }
    sclient() {
        printf 'GET / HTTP/1.0\r\n\r\n' | env -u LD_LIBRARY_PATH openssl s_client -ign_eof $vopt \
            -servername serveur.example -CAfile "$work/cert.pem" -connect "127.0.0.1:$port" "$@" 2>/dev/null
    }
    echo "-- program session"
    prog "$1" "$d/own.pem" $2
    prog "$1" "$d/own.pem" $2
    echo "-- s_client session"
    sclient -sess_out "$d/theirs.pem" > /dev/null
    prog "$1" "$d/theirs.pem" $2
    echo "-- program session resumed by s_client"
    echo "s_client: $(sclient -sess_in "$d/theirs.pem" | grep -oE '^(New|Reused),' | head -1)"
    # A missed step would leave `s_server` waiting: it is stopped.
    kill "$!" 2>/dev/null || true
    wait || true
    local n missing
    n=$(wc -l < "$d/client.keys")
    missing=$(grep -cvxFf "$d/server.keys" "$d/client.keys" || true)
    echo "log: $n lines, missing from s_server's: $missing"
}
for v in "" 1.2; do
    resume_run system "$v" > "$work/resume$v.openssl" 2>&1 || true
    resume_run opentls "$v" > "$work/resume$v.opentls" 2>&1 || true
    if cmp -s "$work/resume$v.openssl" "$work/resume$v.opentls"; then
        echo "ok   interop sessions ${v:-1.3} ($(wc -l < "$work/resume$v.openssl") identical lines)"
        [[ -n ${VERBOSE:-} ]] && sed "s/^/       /" "$work/resume$v.opentls"
    else
        echo "FAILED interop sessions ${v:-1.3}:"
        diff -u "$work/resume$v.openssl" "$work/resume$v.opentls" || true
        status=1
    fi
done
# mTLS: program client against `s_server -Verify` (with and without a
# client certificate), program server requiring a certificate against
# `s_client` (with and without `-cert`).
mtls_client_run() { # $1: library, $2: version option, $3: "nocert" or empty
    local port
    port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
    env -u LD_LIBRARY_PATH openssl s_server -quiet -www -naccept 1 -accept "127.0.0.1:$port" \
        -Verify 1 -verify_return_error -CAfile "$work/ccert.pem" \
        -cert "$work/cert.pem" -key "$work/key.pem" > /dev/null 2>&1 &
    for _ in $(seq 50); do
        ss -ltn | grep -q "127.0.0.1:$port " && break
        sleep 0.1
    done
    local envs=(MTLS_CERT="$work/ccert.pem" MTLS_KEY="$work/ckey.pem")
    [[ -n $3 ]] && envs=()
    if [[ $1 == opentls ]]; then
        env "${envs[@]}" LD_LIBRARY_PATH="$lib" LD_BIND_NOW=1 "$work/client" "$port" "$work/cert.pem" $2
    else
        env "${envs[@]}" "$work/client" "$port" "$work/cert.pem" $2
    fi
    kill "$!" 2>/dev/null || true
    wait || true
}
mtls_server_run() { # $1: library, $2: version option, $3: "nocert" or empty
    local pf="$work/port"
    rm -f "$pf"
    if [[ $1 == opentls ]]; then
        MTLS_CA="$work/ccert.pem" LD_LIBRARY_PATH="$lib" LD_BIND_NOW=1 \
            "$work/server" "$pf" "$work/cert.pem" "$work/key.pem" $2 &
    else
        MTLS_CA="$work/ccert.pem" "$work/server" "$pf" "$work/cert.pem" "$work/key.pem" $2 &
    fi
    for _ in $(seq 50); do [[ -s $pf ]] && break; sleep 0.1; done
    local vopt=-tls1_3 copt=(-cert "$work/ccert.pem" -key "$work/ckey.pem")
    [[ -n $2 ]] && vopt=-tls1_2
    [[ -n $3 ]] && copt=()
    # Without -quiet: s_client prints the CA names of the CertificateRequest.
    echo ping | env -u LD_LIBRARY_PATH openssl s_client -ign_eof $vopt -verify_return_error \
        -servername serveur.example -CAfile "$work/cert.pem" "${copt[@]}" \
        -connect "127.0.0.1:$(cat "$pf")" > "$work/sclient.out" 2>/dev/null || true
    wait || true
    echo "s_client CA names: $(awk '/^Acceptable client certificate CA names/ {on = 1; next}
        on && /:/ {exit} on {printf "%s;", $0}' "$work/sclient.out")"
    echo "s_client received: $(grep -x 'pong' "$work/sclient.out" | tr -d '\n')"
}
for kind in mtls_client mtls_server; do
    for v in "" 1.2; do
        for c in "" nocert; do
            "${kind}_run" system "$v" "$c" > "$work/$kind$v$c.openssl" 2>&1 || true
            "${kind}_run" opentls "$v" "$c" > "$work/$kind$v$c.opentls" 2>&1 || true
            if cmp -s "$work/$kind$v$c.openssl" "$work/$kind$v$c.opentls"; then
                echo "ok   interop $kind ${v:-1.3} ${c:-cert} ($(wc -l < "$work/$kind$v$c.openssl") identical lines)"
                [[ -n ${VERBOSE:-} ]] && sed "s/^/       /" "$work/$kind$v$c.opentls"
            else
                echo "FAILED interop $kind ${v:-1.3} ${c:-cert}:"
                diff -u "$work/$kind$v$c.openssl" "$work/$kind$v$c.opentls" || true
                status=1
            fi
        done
    done
done
for kind in client server; do
    for v in "" 1.2; do
        "${kind}_run" system "$v" > "$work/$kind$v.openssl" 2>&1 || true
        "${kind}_run" opentls "$v" > "$work/$kind$v.opentls" 2>&1 || true
        if cmp -s "$work/$kind$v.openssl" "$work/$kind$v.opentls"; then
            echo "ok   interop $kind ${v:-1.3} ($(wc -l < "$work/$kind$v.openssl") identical lines)"
            [[ -n ${VERBOSE:-} ]] && sed "s/^/       /" "$work/$kind$v.opentls"
        else
            echo "FAILED interop $kind ${v:-1.3}:"
            diff -u "$work/$kind$v.openssl" "$work/$kind$v.opentls" || true
            status=1
        fi
    done
done
exit $status
