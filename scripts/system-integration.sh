#!/usr/bin/env bash
# Integration tests of the OpenTLS libraries with REAL system programs
# (curl, Python's `ssl` / `hashlib`, the `openssl` CLI, nginx, wget, rsync, sqlcipher…),
# loaded against target/opentls/libcrypto.so.4 + libssl.so.4 through
# LD_LIBRARY_PATH, with LD_BIND_NOW=1 so that a missing symbol fails at load
# time instead of at the first call. Fedora builds its programs with
# BIND_NOW anyway: a program loads only if EVERY OpenSSL symbol it (or one of
# its libraries) imports is exported by OpenTLS.
#
# Everything runs on 127.0.0.1 with test certificates generated on the fly
# (CA + servers EC P-256, Ed25519, RSA-3072, ML-DSA-65; expired, wrong-host,
# unknown-CA, RSA-1024 and SHA-1-signed certificates for the failure cases).
# The peers (openssl s_server / s_client, Python HTTPS server, curl) run with
# the SYSTEM OpenSSL, unless the case tests OpenTLS on the server side.
#
# Result per case:
#   ok    the case passed (policy refusals are asserted as refusals);
#   FAIL  the case failed: the script exits non-zero;
#   GAP   the program does not load with OpenTLS (missing exported symbols,
#         listed), or needs something the security policy refuses (the
#         message says what); its cases are skipped. Known gaps do not fail
#         the run unless --strict is given;
#   skip  the program is not installed (or the case needs --online).
#
# Usage: scripts/system-integration.sh [options]
#   --lib opentls|system  libraries under test (default opentls); `system`
#                         runs the very same cases with the system OpenSSL,
#                         which validates the script itself;
#   --online              also run 3 read-only HTTPS GETs to public sites
#                         (nothing sent but the GET);
#   --strict              GAP counts as a failure;
#   --keep                keep the working directory (certificates, logs).
# Environment: INTEG_DIR (working directory, default: mktemp -d), INTEG_ONLY
# (groups to run: curl python server nginx lighttpd httpd postgres valkey
# other online), POSTGRES_BINDIR, VALKEY_BIN,
# NGINX_BIN, LIGHTTPD_BIN, LIGHTTPD_MODDIR, HTTPD_BIN, MOD_SSL,
# CARGO_TARGET_DIR (as scripts/build-libssl.sh).
# Prerequisite: target/opentls built (scripts/build-libssl.sh). No root, no
# package installation; every server started is killed on exit.
set -uo pipefail
cd "$(dirname "$0")/.."
lib=$(realpath -m "${CARGO_TARGET_DIR:-target}/opentls")
under=opentls online=0 strict=0 keep=0
while (($#)); do
    case $1 in
        --lib) under=$2; shift ;;
        --online) online=1 ;;
        --strict) strict=1 ;;
        --keep) keep=1 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done
[[ $under == opentls || $under == system ]] || { echo "--lib opentls|system" >&2; exit 2; }
if [[ $under == opentls && ! -e $lib/libssl.so.4 ]]; then
    echo "$lib/libssl.so.4 missing: run scripts/build-libssl.sh" >&2
    exit 2
fi
work=${INTEG_DIR:-$(mktemp -d)}
mkdir -p "$work"
work=$(realpath "$work")
pids=()
cleanup() {
    local p
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
    for p in "${pids[@]}"; do wait "$p" 2>/dev/null; done
    ((keep)) || [[ -n ${INTEG_DIR:-} ]] || rm -rf "$work"
}
trap cleanup EXIT

nok=0 nfail=0 ngap=0 nskip=0
ok() { echo "ok   $1"; nok=$((nok + 1)); }
fail() { echo "FAIL $1${2:+: $2}"; nfail=$((nfail + 1)); }
gap() { echo "GAP  $1${2:+: $2}"; ngap=$((ngap + 1)); }
skip() { echo "skip $1${2:+ ($2)}"; nskip=$((nskip + 1)); }
# check NAME COMMAND...: ok if the command succeeds, FAIL otherwise (last
# output lines shown).
check() {
    local name=$1 out
    shift
    if out=$("$@" 2>&1); then
        ok "$name"
    else
        fail "$name" "$(tail -3 <<< "$out" | tr '\n' ' ')"
    fi
}

# Program under test: OpenTLS (or system) libraries, symbols bound at load.
if [[ $under == opentls ]]; then
    utenv=(LD_LIBRARY_PATH="$lib" LD_BIND_NOW=1)
else
    utenv=(-u LD_LIBRARY_PATH LD_BIND_NOW=1)
fi
ut() { env "${utenv[@]}" "$@"; }
# Peer program: always the system OpenSSL.
sys() { env -u LD_LIBRARY_PATH "$@"; }
spy() { sys python3 -I "$@"; }

# --- Loadability (ABI coverage) ----------------------------------------------
# Symbols exported by the libraries under test.
exported=$work/exported.txt
if [[ $under == opentls ]]; then
    nm -D --defined-only "$lib/libcrypto.so.4" "$lib/libssl.so.4" | awk '{print $3}' \
        | sed 's/@.*//' | sort -u > "$exported"
else
    nm -D --defined-only /usr/lib64/libcrypto.so.4 /usr/lib64/libssl.so.4 | awk '{print $3}' \
        | sed 's/@.*//' | sort -u > "$exported"
fi
# missing FILE: OpenSSL symbols imported by FILE and its library closure that
# the libraries under test do not export, as "object: n (first names)".
missing() {
    local o m out=""
    for o in "$1" $(ut ldd "$1" 2>/dev/null | awk '/=>/ {print $3}' | grep -v "^$lib/"); do
        m=$(nm -D --undefined-only "$o" 2>/dev/null | awk '/@OPENSSL_[0-9]/ {print $2}' \
            | sed 's/@.*//' | sort -u | comm -23 - "$exported")
        [[ -z $m ]] && continue
        out+="$(basename "$o"): $(wc -l <<< "$m") ($(head -4 <<< "$m" | tr '\n' ' ')…); "
    done
    echo "${out:-none}"
}
declare -A loads
# can_load KEY FILE COMMAND...: runs COMMAND once under test; GAP (once) if it
# fails on a missing symbol. Returns 0 if the program loads.
can_load() {
    local key=$1 file=$2 out
    shift 2
    if [[ -n ${loads[$key]:-} ]]; then
        [[ ${loads[$key]} == yes ]]
        return
    fi
    out=$(ut "$@" 2>&1)
    if grep -qE 'symbol lookup error|undefined symbol|cannot open shared object' <<< "$out"; then
        loads[$key]=no
        gap "load $key" "$(missing "$file")"
        return 1
    fi
    loads[$key]=yes
    ok "load $key"
}
have() { command -v "$1" > /dev/null 2>&1; }

if [[ $under == opentls ]]; then
    echo "# libraries under test: OpenTLS ($lib)"
else
    echo "# libraries under test: system OpenSSL (baseline)"
fi
echo "# working directory: $work"

# --- Certificates ---------------------------------------------------------------
pki=$work/pki
mkdir -p "$pki"
o() { sys openssl "$@" 2> /dev/null; }
# Configuration WITHOUT the system crypto policy, for the legacy peers of the
# refusal cases (Fedora's policy forbids issuing SHA-1 signatures).
printf 'openssl_conf = c\n[c]\nalg_section = a\n[a]\nrh-allow-sha1-signatures = yes\n' > "$work/legacy.cnf"
legacy() { OPENSSL_CONF=$work/legacy.cnf "$@"; }
gen_pki() {
    local ext="subjectAltName=DNS:localhost,IP:127.0.0.1"
    o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=integ-ca \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
        -keyout "$pki/ca.key" -out "$pki/ca.pem"
    # Unknown CA (same name, other key).
    o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=integ-ca \
        -addext basicConstraints=critical,CA:TRUE -keyout "$pki/rogue.key" -out "$pki/rogue.pem"
    leaf() { # name, keygen options, SAN, [CA prefix], [extra x509 options]
        local name=$1 kopt=$2 san=$3 ca=${4:-ca}
        shift 4 2> /dev/null || shift $#
        o genpkey $kopt -out "$pki/$name.key" || return 1
        o req -new -key "$pki/$name.key" -subj "/CN=$name" -out "$pki/$name.csr" || return 1
        # Key identifiers: Python 3.13+ verifies with VERIFY_X509_STRICT.
        printf '%s\nbasicConstraints=CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
            "$san" > "$pki/$name.ext"
        o x509 -req -in "$pki/$name.csr" -CA "$pki/$ca.pem" -CAkey "$pki/$ca.key" \
            -extfile "$pki/$name.ext" -days 2 "$@" -out "$pki/$name.pem"
    }
    leaf ec "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" "$ext"
    leaf ed25519 "-algorithm ED25519" "$ext"
    leaf rsa3072 "-algorithm RSA -pkeyopt rsa_keygen_bits:3072" "$ext"
    leaf mldsa65 "-algorithm ML-DSA-65" "$ext"
    leaf sni "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" "subjectAltName=DNS:sni.test"
    leaf wronghost "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" \
        "subjectAltName=DNS:other.example"
    leaf unknownca "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" "$ext" rogue
    leaf expired "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" "$ext" ca \
        -not_before 20200101000000Z -not_after 20200102000000Z
    leaf rsa1024 "-algorithm RSA -pkeyopt rsa_keygen_bits:1024" "$ext"
    legacy leaf sha1 "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" "$ext" ca -sha1
    leaf client "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" \
        "extendedKeyUsage=clientAuth"
    # Hashed directory for CApath.
    mkdir -p "$pki/capath"
    cp "$pki/ca.pem" "$pki/capath/"
    o rehash "$pki/capath"
    # Body for the POST tests (5 MiB).
    head -c $((5 << 20)) /dev/urandom > "$work/body.bin"
}
gen_pki
for c in ca ec ed25519 rsa3072 mldsa65 sni wronghost unknownca expired client; do
    [[ -s $pki/$c.pem ]] || fail "certificate $c" "not generated by the system openssl"
done
for c in rsa1024 sha1; do
    [[ -s $pki/$c.pem ]] || skip "certificate $c" "the system openssl refuses to issue it"
done

# --- Servers ----------------------------------------------------------------------
free_port() { spy -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
wait_port() {
    local i
    for i in $(seq 100); do
        ss -ltn 2> /dev/null | grep -q "127.0.0.1:$1 " && return 0
        sleep 0.05
    done
    return 1
}
stop() { kill "$1" 2> /dev/null; wait "$1" 2> /dev/null; }
# s_server PORT ARGS...: system `openssl s_server -www` in the background;
# sets SPID.
s_server() {
    local port=$1
    shift
    # `env` execs the server: $! is its PID (a backgrounded shell function
    # would be a subshell whose kill leaves the server running).
    local conf=()
    [[ -n ${LEGACY_PEER:-} ]] && conf=(OPENSSL_CONF="$work/legacy.cnf")
    env -u LD_LIBRARY_PATH "${conf[@]}" openssl s_server -quiet -www -accept "127.0.0.1:$port" "$@" \
        > "$work/s_server.$port.log" 2>&1 &
    SPID=$!
    pids+=("$SPID")
    wait_port "$port"
}

# Python HTTPS server (HTTP/1.1, keep-alive). GET: one text line describing the
# TLS connection; POST: body length and SHA-256.
cat > "$work/httpsd.py" << 'EOF'
import hashlib, http.server, ssl, sys
port, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
opts = dict(a.split("=", 1) for a in sys.argv[4:])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
if "max" in opts:
    ctx.maximum_version = ssl.TLSVersion[opts["max"]]
if "min" in opts:
    ctx.minimum_version = ssl.TLSVersion[opts["min"]]
if "verify" in opts:
    ctx.verify_mode = {"required": ssl.CERT_REQUIRED, "optional": ssl.CERT_OPTIONAL}[opts["verify"]]
    ctx.load_verify_locations(opts["ca"])
ctx.set_alpn_protocols(["http/1.1"])
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        pass
    def reply(self, text):
        b = (text + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        s = self.connection
        peer = s.getpeercert()
        cn = dict(x[0] for x in peer["subject"]).get("commonName") if peer else None
        self.reply(f"path={self.path} version={s.version()} cipher={s.cipher()[0]} "
                   f"alpn={s.selected_alpn_protocol()} client={cn}")
    def do_POST(self):
        n = int(self.headers["Content-Length"])
        h, left = hashlib.sha256(), n
        while left:
            chunk = self.rfile.read(min(left, 1 << 16))
            if not chunk:
                break
            h.update(chunk)
            left -= len(chunk)
        self.reply(f"len={n - left} sha256={h.hexdigest()}")
srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
EOF
# httpsd RUNNER PORT CERT [OPTS...]: Python HTTPS server with RUNNER (sys or
# ut); sets HPID.
httpsd() {
    local runner=$1 port=$2 cert=$3
    shift 3
    local envs=(-u LD_LIBRARY_PATH)
    [[ $runner == ut ]] && envs=("${utenv[@]}")
    env "${envs[@]}" python3 -I "$work/httpsd.py" "$port" "$pki/$cert.pem" "$pki/$cert.key" "$@" \
        > "$work/httpsd.$port.log" 2>&1 &
    HPID=$!
    pids+=("$HPID")
    wait_port "$port"
}

# --- curl as a client (OpenTLS under test) -------------------------------------
curl_cases() {
    have curl || { skip "curl" "not installed"; return; }
    can_load curl /usr/bin/curl curl --version || return
    local p out
    cu() { ut curl -sS --max-time 20 "$@"; }
    # s_server -www: TLS 1.3 then hardened TLS 1.2, CAfile.
    p=$(free_port)
    s_server "$p" -cert "$pki/ec.pem" -key "$pki/ec.key"
    out=$(cu --cacert "$pki/ca.pem" "https://localhost:$p/" 2>&1)
    grep -q 'TLSv1.3' <<< "$out" && ok "curl -> s_server TLS 1.3 (CAfile)" \
        || fail "curl -> s_server TLS 1.3 (CAfile)" "$(head -2 <<< "$out")"
    out=$(cu --tlsv1.2 --tls-max 1.2 --cacert "$pki/ca.pem" "https://localhost:$p/" 2>&1)
    grep -q 'TLSv1.2' <<< "$out" && ok "curl -> s_server TLS 1.2" \
        || fail "curl -> s_server TLS 1.2" "$(head -2 <<< "$out")"
    # CApath (hashed directory).
    check "curl -> s_server CApath" cu --capath "$pki/capath" -o /dev/null "https://localhost:$p/"
    # Session resumption: second connection of the same curl run.
    out=$(cu --no-keepalive --cacert "$pki/ca.pem" -H 'Connection: close' \
        "https://localhost:$p/" "https://localhost:$p/" 2>&1)
    grep -q '^Reused, TLSv1.3' <<< "$out" && ok "curl -> s_server session resumption" \
        || fail "curl -> s_server session resumption" "$(grep -E '^(New|Reused),' <<< "$out" | tr '\n' ' ')"
    stop "$SPID"
    # Hybrid group only on the server side.
    p=$(free_port)
    s_server "$p" -cert "$pki/ec.pem" -key "$pki/ec.key" -groups X25519MLKEM768
    check "curl -> s_server X25519MLKEM768" \
        cu --curves X25519MLKEM768 --cacert "$pki/ca.pem" -o /dev/null "https://localhost:$p/"
    stop "$SPID"
    # SNI: s_server serves the sni.test certificate only for that name.
    p=$(free_port)
    s_server "$p" -cert "$pki/ec.pem" -key "$pki/ec.key" \
        -servername sni.test -cert2 "$pki/sni.pem" -key2 "$pki/sni.key"
    check "curl -> s_server SNI sni.test" cu --cacert "$pki/ca.pem" -o /dev/null \
        --resolve "sni.test:$p:127.0.0.1" "https://sni.test:$p/"
    stop "$SPID"
    # ALPN h2 (s_server -www speaks HTTP/1.0 afterwards: only the handshake
    # line matters).
    p=$(free_port)
    s_server "$p" -cert "$pki/ec.pem" -key "$pki/ec.key" -alpn h2,http/1.1
    out=$(cu -v --http2 --cacert "$pki/ca.pem" -o /dev/null "https://localhost:$p/" 2>&1)
    grep -qiE 'ALPN.*(accepted|server accepted).*h2' <<< "$out" && ok "curl -> s_server ALPN h2" \
        || fail "curl -> s_server ALPN h2" "$(grep -i alpn <<< "$out" | tr '\n' ' ')"
    stop "$SPID"
    # mTLS: required client certificate.
    p=$(free_port)
    s_server "$p" -cert "$pki/ec.pem" -key "$pki/ec.key" -Verify 1 -verify_return_error \
        -CAfile "$pki/ca.pem"
    check "curl -> s_server mTLS with --cert" cu --cacert "$pki/ca.pem" -o /dev/null \
        --cert "$pki/client.pem" --key "$pki/client.key" "https://localhost:$p/"
    if cu --cacert "$pki/ca.pem" -o /dev/null "https://localhost:$p/" > /dev/null 2>&1; then
        fail "curl -> s_server mTLS without certificate refused" "connection accepted"
    else
        ok "curl -> s_server mTLS without certificate refused"
    fi
    stop "$SPID"
    # Python HTTPS server (system): certificate types, ALPN http/1.1,
    # keep-alive, POST.
    local c
    for c in ec ed25519 rsa3072 mldsa65; do
        p=$(free_port)
        httpsd sys "$p" "$c"
        out=$(cu --cacert "$pki/ca.pem" "https://localhost:$p/$c" 2>&1)
        grep -q "path=/$c version=TLSv1.3" <<< "$out" && ok "curl -> python server ($c certificate)" \
            || fail "curl -> python server ($c certificate)" "$out"
        stop "$HPID"
    done
    p=$(free_port)
    httpsd sys "$p" ec
    out=$(cu -v --cacert "$pki/ca.pem" "https://localhost:$p/a" "https://localhost:$p/b" 2>&1)
    grep -qiE 'ALPN.*accepted.*http/1.1' <<< "$out" && ok "curl -> python server ALPN http/1.1" \
        || fail "curl -> python server ALPN http/1.1" "$(grep -i alpn <<< "$out" | tr '\n' ' ')"
    grep -qiE 're-?using (existing|connection)' <<< "$out" && ok "curl -> python server keep-alive" \
        || fail "curl -> python server keep-alive" "no connection reuse"
    out=$(cu --cacert "$pki/ca.pem" --data-binary "@$work/body.bin" \
        -H 'Content-Type: application/octet-stream' "https://localhost:$p/post" 2>&1)
    [[ $out == "len=$((5 << 20)) sha256=$(sha256sum < "$work/body.bin" | cut -d' ' -f1)" ]] \
        && ok "curl -> python server POST 5 MiB" || fail "curl -> python server POST 5 MiB" "$out"
    stop "$HPID"
    # Verification failures: exit code 60 (peer certificate cannot be
    # authenticated), no crash.
    for c in wronghost unknownca expired; do
        p=$(free_port)
        s_server "$p" -cert "$pki/$c.pem" -key "$pki/$c.key"
        cu --cacert "$pki/ca.pem" -o /dev/null "https://localhost:$p/" > /dev/null 2>&1
        local rc=$?
        ((rc == 60)) && ok "curl rejects $c certificate (exit 60)" \
            || fail "curl rejects $c certificate (exit 60)" "exit $rc"
        stop "$SPID"
    done
    curl_policy_cases
}

# Policy refusals with curl: fail-closed, a clear error, no crash (exit < 128).
curl_policy_cases() {
    local p rc out
    refused() { # name, expected exit codes (regex), curl arguments
        local name=$1 codes=$2
        shift 2
        out=$(cu --cacert "$pki/ca.pem" -o /dev/null "$@" 2>&1)
        rc=$?
        if ((rc != 0 && rc < 128)) && [[ $rc =~ ^($codes)$ ]]; then
            ok "curl refuses $name (exit $rc)"
        else
            fail "curl refuses $name" "exit $rc: $(tail -1 <<< "$out")"
        fi
    }
    p=$(free_port)
    LEGACY_PEER=1 s_server "$p" -cert "$pki/ec.pem" -key "$pki/ec.key" -cipher 'ALL:@SECLEVEL=0' \
        -legacy_renegotiation
    refused "TLS 1.1" '35|4|1' --tlsv1.1 --tls-max 1.1 "https://localhost:$p/"
    refused "RC4 suites" '59|35' --tls-max 1.2 --ciphers RC4-SHA:ECDHE-RSA-RC4-SHA "https://localhost:$p/"
    refused "3DES suites" '59|35' --tls-max 1.2 --ciphers DES-CBC3-SHA:ECDHE-ECDSA-DES-CBC3-SHA \
        "https://localhost:$p/"
    stop "$SPID"
    local c
    for c in rsa1024 sha1; do
        [[ -s $pki/$c.pem ]] || continue
        p=$(free_port)
        if LEGACY_PEER=1 s_server "$p" -cert "$pki/$c.pem" -key "$pki/$c.key" -cipher 'ALL:@SECLEVEL=0'; then
            refused "$c server certificate" '60|35' "https://localhost:$p/"
            stop "$SPID"
        else
            skip "curl refuses $c server certificate" "system s_server refuses the certificate"
            stop "$SPID"
        fi
    done
}

# --- Python ssl as a client and hashlib (OpenTLS under test) -------------------
cat > "$work/pyclient.py" << 'EOF'
# Python ssl client cases: one "ok NAME" / "FAIL NAME: detail" line per case.
import hashlib, socket, ssl, sys, urllib.request, warnings
warnings.simplefilter("ignore")
port, pki, mtls_port, s_port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
under = sys.argv[5]
def case(name, f):
    try:
        r = f()
        print(f"ok   python {name}" + (f" ({r})" if r not in (None, True) else ""))
    except Exception as e:
        print(f"FAIL python {name}: {type(e).__name__}: {e}")
def ctx(**kw):
    c = ssl.create_default_context(cafile=f"{pki}/ca.pem")
    for k, v in kw.items():
        setattr(c, k, v)
    return c
def get(c, path="/", host="localhost", p=None):
    with urllib.request.urlopen(f"https://{host}:{p or port}{path}", context=c, timeout=20) as r:
        return r.read().decode().strip()
def expect(cond, detail):
    if not cond:
        raise AssertionError(detail)
    return True
case("OPENSSL_VERSION", lambda: ssl.OPENSSL_VERSION)
def tls13():
    out = get(ctx(), "/x")
    return expect("version=TLSv1.3" in out, out)
case("urllib GET TLS 1.3", tls13)
def tls12():
    out = get(ctx(maximum_version=ssl.TLSVersion.TLSv1_2), "/x")
    return expect("version=TLSv1.2" in out, out)
case("urllib GET TLS 1.2 (maximum_version)", tls12)
def default_certs():
    c = ssl.create_default_context()
    # The default paths are a hashed directory (looked up lazily): load the
    # bundle the directory is extracted from.
    import os
    bundle = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
    if not os.path.exists(bundle):
        bundle = ssl.get_default_verify_paths().openssl_cafile
    c.load_verify_locations(cafile=bundle)
    n = c.cert_store_stats()["x509_ca"]
    return expect(n > 50, f"{n} CA certificates") and f"{n} system CA certificates"
case("create_default_context + system CA bundle", default_certs)
def capath():
    c = ssl.create_default_context(capath=f"{pki}/capath")
    out = get(c, "/capath")
    return expect("path=/capath" in out, out)
case("CApath (hashed directory)", capath)
def ciphers():
    names = [c["name"] for c in ssl.create_default_context().get_ciphers()]
    # OpenTLS: TLS 1.3 + hardened TLS 1.2 only (ECDHE + AEAD).
    bad = [n for n in names if not (n.startswith("TLS_") or n.startswith("ECDHE-")) or
           not any(x in n for x in ("GCM", "CHACHA20"))]
    if under == "opentls":
        expect(names and not bad, f"legacy suites: {bad}")
    return f"{len(names)} suites, {len(bad)} outside TLS 1.3 / ECDHE+AEAD"
case("get_ciphers", ciphers)
def options():
    c = ssl.create_default_context()
    need = ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3 | ssl.OP_NO_COMPRESSION
    # OpenTLS: no openssl.cnf crypto policy, minimum_version reads back as
    # MINIMUM_SUPPORTED like OpenSSL without configuration; OpenTLS never
    # negotiates below TLS 1.2 (TLS 1.2 itself only on explicit request).
    low_ok = c.minimum_version >= ssl.TLSVersion.TLSv1_2 or (
        under == "opentls" and c.minimum_version == ssl.TLSVersion.MINIMUM_SUPPORTED)
    return expect(c.options & need == need and low_ok,
                  f"options={c.options!r} minimum={c.minimum_version!r}")
case("SSLContext options / minimum_version", options)
def peercert():
    c = ctx()
    c.set_alpn_protocols(["h2", "http/1.1"])
    with socket.create_connection(("127.0.0.1", port), timeout=20) as raw:
        with c.wrap_socket(raw, server_hostname="localhost") as s:
            cert = s.getpeercert()
            san = cert.get("subjectAltName")
            expect(("DNS", "localhost") in san, f"{cert}")
            expect(s.selected_alpn_protocol() == "http/1.1", s.selected_alpn_protocol())
            der = s.getpeercert(binary_form=True)
            return f"{s.version()} {s.cipher()[0]} der={len(der)}B alpn={s.selected_alpn_protocol()}"
case("wrap_socket getpeercert / ALPN", peercert)
def resume():
    c = ctx(maximum_version=ssl.TLSVersion.TLSv1_2)
    with socket.create_connection(("127.0.0.1", port)) as raw, \
         c.wrap_socket(raw, server_hostname="localhost") as s1:
        sess = s1.session
    with socket.create_connection(("127.0.0.1", port)) as raw, \
         c.wrap_socket(raw, server_hostname="localhost", session=sess) as s2:
        return expect(s2.session_reused, "not reused")
case("session resumption (TLS 1.2)", resume)
def wrong_host():
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=20) as raw, \
             ctx().wrap_socket(raw, server_hostname="other.invalid"):
            pass
    except ssl.SSLCertVerificationError as e:
        return expect("certificate verify failed" in str(e), str(e)) and "refused"
    raise AssertionError("accepted")
case("verification failure (host name mismatch)", wrong_host)
def unknown_ca():
    c = ssl.create_default_context(cafile=f"{pki}/rogue.pem")
    try:
        get(c)
    except (ssl.SSLCertVerificationError, urllib.error.URLError) as e:
        return expect("certificate verify failed" in str(e), str(e)) and "refused"
    raise AssertionError("accepted")
case("verification failure (unknown CA)", unknown_ca)
def mtls():
    c = ctx()
    c.load_cert_chain(f"{pki}/client.pem", f"{pki}/client.key")
    out = get(c, p=mtls_port)
    return expect("client=client" in out, out)
case("mTLS (load_cert_chain)", mtls)
def tls11():
    c = ctx()
    try:
        c.minimum_version = ssl.TLSVersion.TLSv1_1
        c.maximum_version = ssl.TLSVersion.TLSv1_1
        with socket.create_connection(("127.0.0.1", s_port), timeout=20) as raw, \
             c.wrap_socket(raw, server_hostname="localhost") as s:
            raise AssertionError(f"connected with {s.version()}")
    except (ssl.SSLError, ValueError) as e:
        return f"refused: {e}"
case("TLS 1.1 refused", tls11)
EOF
cat > "$work/pyhash.py" << 'EOF'
# hashlib / hmac: prints values (compared between libraries) and policy lines.
import _hashlib, hashlib, hmac
data = b"OpenTLS integration" * 1000
for n in ("sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"):
    print(n, _hashlib.new(n, data).hexdigest())
print("shake_128", _hashlib.new("shake_128", data).hexdigest(40))
print("shake_256", _hashlib.new("shake_256", data).hexdigest(80))
print("hmac-sha256", hmac.new(b"key", data, "sha256").hexdigest())
print("hmac-sha3_512", hmac.new(b"key", data, "sha3_512").hexdigest())
print("pbkdf2-sha256", hashlib.pbkdf2_hmac("sha256", b"pw", b"salt" * 4, 1000).hex())
print("compare_digest", hmac.compare_digest(b"a" * 32, b"a" * 32))
# Algorithms OpenTLS refuses through OpenSSL: refusal recorded (Python then
# falls back to its built-in implementations for md5 / blake2); sha1 is a
# plain digest allowed by decisions.md §1.29.
for n in ("md5", "sha1", "sha224", "sha3_224", "blake2b", "blake2s"):
    try:
        _hashlib.new(n, b"")
        print(f"policy {n}: _hashlib provides it")
    except Exception as e:
        print(f"policy {n}: _hashlib refuses ({type(e).__name__})")
for label, f in (("pbkdf2-sha1", lambda: hashlib.pbkdf2_hmac("sha1", b"pw", b"salt" * 4, 1000)),
                 ("scrypt", lambda: hashlib.scrypt(b"pw", salt=b"salt", n=1024, r=8, p=1))):
    try:
        f()
        print(f"policy {label}: computed")
    except Exception as e:
        print(f"policy {label}: refused ({type(e).__name__})")
EOF
python_cases() {
    have python3 || { skip "python3" "not installed"; return; }
    local hl
    hl=$(spy -c 'import _hashlib;print(_hashlib.__file__)')
    if can_load "python _hashlib" "$hl" python3 -I -c 'import _hashlib'; then
        ut python3 -I "$work/pyhash.py" > "$work/pyhash.$under" 2>&1
        sys python3 -I "$work/pyhash.py" > "$work/pyhash.system" 2>&1
        if diff <(grep -v '^policy' "$work/pyhash.$under") <(grep -v '^policy' "$work/pyhash.system") \
            > "$work/pyhash.diff"; then
            ok "python hashlib/hmac/pbkdf2 values identical to the system OpenSSL ($(grep -vc '^policy' "$work/pyhash.$under") values)"
        else
            fail "python hashlib/hmac/pbkdf2 values" "see $work/pyhash.diff"
        fi
        if [[ $under == opentls ]]; then
            local want
            # sha1: plain digest allowed in the C ABI (decisions.md §1.29);
            # pbkdf2-sha1 stays refused.
            for want in "md5: _hashlib refuses" "sha1: _hashlib provides it" "sha224: _hashlib refuses" \
                "sha3_224: _hashlib refuses" "blake2b: _hashlib refuses" "pbkdf2-sha1: refused" \
                "scrypt: refused"; do
                grep -qF "policy $want" "$work/pyhash.$under" && ok "python policy $want" \
                    || fail "python policy $want" "$(grep "policy ${want%%:*}" "$work/pyhash.$under")"
            done
        fi
    fi
    local sl
    sl=$(spy -c 'import _ssl;print(_ssl.__file__)')
    can_load "python _ssl" "$sl" python3 -I -c 'import ssl' || return
    local p pm ps
    p=$(free_port) pm=$(free_port) ps=$(free_port)
    httpsd sys "$p" ec
    local h1=$HPID
    httpsd sys "$pm" ec verify=required "ca=$pki/ca.pem"
    local h2=$HPID
    LEGACY_PEER=1 s_server "$ps" -cert "$pki/ec.pem" -key "$pki/ec.key" -cipher 'ALL:@SECLEVEL=0'
    local line
    while IFS= read -r line; do
        case $line in
            ok*) ok "${line#ok   }" ;;
            FAIL*) fail "${line#FAIL }" ;;
            *) fail "python client" "$line" ;;
        esac
    done < <(ut python3 -I "$work/pyclient.py" "$p" "$pki" "$pm" "$ps" "$under" 2>&1)
    stop "$h1"
    stop "$h2"
    stop "$SPID"
}

# --- OpenTLS on the server side ---------------------------------------------------
# Python HTTPS server under test, system curl and openssl s_client as clients.
server_cases() {
    have python3 || return
    local sl p out
    sl=$(spy -c 'import _ssl;print(_ssl.__file__)')
    if can_load "python _ssl" "$sl" python3 -I -c 'import ssl'; then
        p=$(free_port)
        httpsd ut "$p" ec
        local scu=(sys curl -sS --max-time 20 --cacert "$pki/ca.pem")
        out=$("${scu[@]}" "https://localhost:$p/s" 2>&1)
        grep -q 'version=TLSv1.3' <<< "$out" && ok "system curl -> python server under test TLS 1.3" \
            || fail "system curl -> python server under test TLS 1.3" "$out"
        out=$("${scu[@]}" --tlsv1.2 --tls-max 1.2 "https://localhost:$p/s" 2>&1)
        if [[ $under == opentls ]]; then
            # TLS 1.2 only on explicit request (decisions.md §1.18); the
            # system OpenSSL gets TLSv1.2 from the Fedora crypto policy.
            grep -q 'version=' <<< "$out" \
                && fail "python server under test: TLS 1.2 refused by default" "$out" \
                || ok "python server under test: TLS 1.2 refused by default"
        else
            grep -q 'version=TLSv1.2' <<< "$out" && ok "system curl -> python server under test TLS 1.2" \
                || fail "system curl -> python server under test TLS 1.2" "$out"
        fi
        out=$(echo | sys openssl s_client -tls1_1 -connect "127.0.0.1:$p" 2>&1)
        grep -qE 'alert|error|no protocols' <<< "$out" && ! grep -q 'Protocol *: TLSv1.1' <<< "$out" \
            && ok "python server under test refuses TLS 1.1" \
            || fail "python server under test refuses TLS 1.1" "$(tail -2 <<< "$out")"
        stop "$HPID"
        p=$(free_port)
        httpsd ut "$p" ec min=TLSv1_2
        out=$("${scu[@]}" --tlsv1.2 --tls-max 1.2 "https://localhost:$p/s" 2>&1)
        grep -q 'version=TLSv1.2' <<< "$out" \
            && ok "system curl -> python server under test TLS 1.2 (minimum_version=TLSv1_2)" \
            || fail "system curl -> python server under test TLS 1.2 (minimum_version=TLSv1_2)" "$out"
        stop "$HPID"
        local mode
        for mode in required optional; do
            p=$(free_port)
            httpsd ut "$p" ec "verify=$mode" "ca=$pki/ca.pem"
            out=$("${scu[@]}" --cert "$pki/client.pem" --key "$pki/client.key" "https://localhost:$p/m" 2>&1)
            grep -q 'client=client' <<< "$out" && ok "python server under test mTLS $mode, with certificate" \
                || fail "python server under test mTLS $mode, with certificate" "$out"
            out=$("${scu[@]}" "https://localhost:$p/m" 2>&1)
            if [[ $mode == required ]]; then
                grep -q 'client=' <<< "$out" && fail "python server under test mTLS required, no certificate refused" "$out" \
                    || ok "python server under test mTLS required, no certificate refused"
            else
                grep -q 'client=None' <<< "$out" && ok "python server under test mTLS optional, no certificate" \
                    || fail "python server under test mTLS optional, no certificate" "$out"
            fi
            stop "$HPID"
        done
    fi
    # openssl s_server under test, system s_client.
    if can_load "openssl CLI" /usr/bin/openssl openssl version; then
        p=$(free_port)
        env "${utenv[@]}" openssl s_server -quiet -www -accept "127.0.0.1:$p" -cert "$pki/ec.pem" \
            -key "$pki/ec.key" > /dev/null 2>&1 &
        pids+=($!)
        local op=$!
        wait_port "$p"
        out=$(printf 'GET / HTTP/1.0\r\n\r\n' | sys openssl s_client -quiet -verify_return_error \
            -CAfile "$pki/ca.pem" -verify_hostname localhost -connect "127.0.0.1:$p" 2>&1)
        grep -q 'TLSv1.3' <<< "$out" && ok "system s_client -> openssl s_server under test" \
            || fail "system s_client -> openssl s_server under test" "$(tail -2 <<< "$out")"
        stop "$op"
    fi
}

# --- nginx under test (server side) -------------------------------------------------
# nginx with OpenTLS, system curl / openssl s_client as clients. The binary is
# $NGINX_BIN, else `nginx` from PATH (not $NGINX: nginx itself reads that
# variable for inherited sockets) (an unpacked Fedora nginx-core works: no root
# needed, everything lives in $work/nginx). Several workers share the session
# cache, so resumption is checked across worker processes.
nginx_conf() { # PORT, extra directives for the main server block
    local port=$1 extra=$2 d=$work/nginx
    cat > "$d/nginx.conf" << EOF
worker_processes 4;
pid $d/nginx.pid;
error_log $d/error.log info;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $d/tmp; proxy_temp_path $d/tmp; fastcgi_temp_path $d/tmp;
    uwsgi_temp_path $d/tmp; scgi_temp_path $d/tmp;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:1m;
    ssl_session_timeout 5m;
    server {
        listen 127.0.0.1:$port ssl default_server;
        http2 on;
        server_name localhost;
        ssl_certificate $pki/ec.pem;
        ssl_certificate_key $pki/ec.key;
        $extra
        location / { return 200 "proto=\$ssl_protocol sni=\$ssl_server_name reused=\$ssl_session_reused client=\$ssl_client_s_dn verify=\$ssl_client_verify alpn=\$ssl_alpn_protocol http=\$server_protocol\n"; }
    }
    server {
        listen 127.0.0.1:$port ssl;
        server_name sni.test;
        ssl_certificate $pki/sni.pem;
        ssl_certificate_key $pki/sni.key;
        location / { return 200 "vhost=sni proto=\$ssl_protocol\n"; }
    }
}
EOF
}
# nginx_start: starts nginx (master + workers) on the current nginx.conf;
# returns 1 and records FAIL NAME if it does not come up.
nginx_start() {
    local name=$1 port=$2 out
    # nginx daemonizes: its output goes to a file, never to a pipe that the
    # daemon would keep open.
    ut "$nginx_bin" -p "$work/nginx" -e "$work/nginx/error.log" -c "$work/nginx/nginx.conf" > "$work/nginx/start.log" 2>&1
    out=$(tail -3 "$work/nginx/start.log")
    if ! wait_port "$port"; then
        fail "$name" "$(tail -3 "$work/nginx/error.log" 2> /dev/null | tr '\n' ' ') $out"
        return 1
    fi
    return 0
}
nginx_stop() {
    local pid
    pid=$(cat "$work/nginx/nginx.pid" 2> /dev/null) || return
    kill -QUIT "$pid" 2> /dev/null
    local i
    for i in $(seq 100); do kill -0 "$pid" 2> /dev/null || break; sleep 0.05; done
    kill -KILL "$pid" 2> /dev/null
    rm -f "$work/nginx/nginx.pid"
}
# sc ARGS...: system openssl s_client, bounded in time.
sc() { timeout 20 env -u LD_LIBRARY_PATH openssl s_client "$@"; }
nginx_cases() {
    nginx_bin=${NGINX_BIN:-$(command -v nginx 2> /dev/null)}
    [[ -n $nginx_bin && -x $nginx_bin ]] || { skip "nginx" "not installed (set NGINX_BIN=path)"; return; }
    can_load nginx "$nginx_bin" "$nginx_bin" -v || return
    mkdir -p "$work/nginx/tmp" "$work/nginx/logs"
    local p out scu=(sys curl -sS --max-time 20 --cacert "$pki/ca.pem")
    # Passphrase-protected key (OSSL_STORE / UI path of nginx).
    o pkcs8 -topk8 -in "$pki/ec.key" -out "$work/nginx/ec-enc.key" -passout pass:integ-pass -v2 aes-256-cbc
    echo integ-pass > "$work/nginx/pass.txt"
    # Ticket key file (80 bytes: SSL_CTX_set_tlsext_ticket_key_evp_cb).
    head -c 80 /dev/urandom > "$work/nginx/ticket.key"
    # OCSP response for stapling, signed by the CA.
    local serial
    serial=$(o x509 -in "$pki/ec.pem" -noout -serial | cut -d= -f2)
    printf 'V\t%s\t\t%s\tunknown\t/CN=ec\n' "$(date -u -d '+2 days' +%y%m%d%H%M%SZ)" "$serial" > "$work/nginx/index.txt"
    o ocsp -issuer "$pki/ca.pem" -cert "$pki/ec.pem" -no_nonce -reqout "$work/nginx/req.der"
    o ocsp -index "$work/nginx/index.txt" -rsigner "$pki/ca.pem" -rkey "$pki/ca.key" -CA "$pki/ca.pem" \
        -reqin "$work/nginx/req.der" -respout "$work/nginx/ocsp.der" -ndays 1

    p=$(free_port)
    # TLS 1.2 is only enabled on explicit request under OpenTLS (decisions.md
    # §1.18): ssl_protocols only toggles SSL_OP_NO_*, ssl_conf_command
    # MinProtocol sets the minimum (the system OpenSSL gets it from the
    # crypto policy).
    local tls12="ssl_conf_command MinProtocol TLSv1.2;"
    nginx_conf "$p" "$tls12 ssl_session_ticket_key $work/nginx/ticket.key; ssl_stapling on; ssl_stapling_file $work/nginx/ocsp.der;"
    if nginx_start "nginx starts (4 workers, tickets, stapling)" "$p"; then
        ok "nginx starts (4 workers, tickets, stapling)"
        out=$("${scu[@]}" "https://localhost:$p/" 2>&1)
        grep -q 'proto=TLSv1.3' <<< "$out" && ok "system curl -> nginx under test TLS 1.3" \
            || fail "system curl -> nginx under test TLS 1.3" "$out"
        out=$("${scu[@]}" --tlsv1.2 --tls-max 1.2 "https://localhost:$p/" 2>&1)
        grep -q 'proto=TLSv1.2' <<< "$out" && ok "system curl -> nginx under test TLS 1.2" \
            || fail "system curl -> nginx under test TLS 1.2" "$out"
        out=$("${scu[@]}" --http2 "https://localhost:$p/" 2>&1)
        grep -q 'alpn=h2 http=HTTP/2.0' <<< "$out" && ok "nginx under test ALPN h2" \
            || fail "nginx under test ALPN h2" "$out"
        out=$("${scu[@]}" --resolve "sni.test:$p:127.0.0.1" "https://sni.test:$p/" 2>&1)
        grep -q 'vhost=sni' <<< "$out" && ok "nginx under test SNI virtual host" \
            || fail "nginx under test SNI virtual host" "$out"
        # Resumption across workers: many fresh connections reusing one ticket.
        local v reused=0 i
        for v in 1.3 1.2; do
            printf 'GET / HTTP/1.0\r\n\r\n' | sc -quiet -tls${v/./_} -CAfile "$pki/ca.pem" \
                -sess_out "$work/nginx/sess$v.pem" -connect "localhost:$p" > /dev/null 2>&1
            reused=0
            for i in 1 2 3 4 5 6; do
                out=$(printf 'GET / HTTP/1.0\r\n\r\n' | sc -tls${v/./_} -CAfile "$pki/ca.pem" \
                    -sess_in "$work/nginx/sess$v.pem" -connect "localhost:$p" 2>&1)
                grep -q '^Reused' <<< "$out" && reused=$((reused + 1))
            done
            ((reused == 6)) && ok "nginx under test resumption TLS $v (tickets, 6/6 across workers)" \
                || fail "nginx under test resumption TLS $v (tickets, 6/6 across workers)" "$reused/6 reused"
        done
        out=$(echo | sc -status -CAfile "$pki/ca.pem" -connect "localhost:$p" 2>&1)
        grep -q 'OCSP Response Status: successful' <<< "$out" && ok "nginx under test OCSP stapling" \
            || fail "nginx under test OCSP stapling" "$(grep -i ocsp <<< "$out" | head -2 | tr '\n' ' ')"
        out=$(echo | sc -tls1_1 -connect "127.0.0.1:$p" 2>&1)
        ! grep -q 'Protocol *: TLSv1.1' <<< "$out" && ok "nginx under test refuses TLS 1.1" \
            || fail "nginx under test refuses TLS 1.1" "$(tail -2 <<< "$out")"
        nginx_stop
    fi

    # Session cache without tickets (stateful TLS 1.3 / session IDs), shared by the workers.
    p=$(free_port)
    nginx_conf "$p" "$tls12 ssl_session_tickets off;"
    if nginx_start "nginx under test, session cache without tickets" "$p"; then
        local v
        for v in 1.3 1.2; do
            printf 'GET / HTTP/1.0\r\n\r\n' | sc -quiet -tls${v/./_} -CAfile "$pki/ca.pem" \
                -sess_out "$work/nginx/c$v.pem" -connect "localhost:$p" > /dev/null 2>&1
            out=$(printf 'GET / HTTP/1.0\r\n\r\n' | sc -tls${v/./_} -CAfile "$pki/ca.pem" \
                -sess_in "$work/nginx/c$v.pem" -connect "localhost:$p" 2>&1)
            grep -q '^Reused' <<< "$out" && ok "nginx under test resumption TLS $v (shared cache, no tickets)" \
                || fail "nginx under test resumption TLS $v (shared cache, no tickets)" "$(grep -E '^(New|Reused)' <<< "$out")"
        done
        nginx_stop
    fi

    # mTLS and encrypted key with ssl_password_file.
    p=$(free_port)
    nginx_conf "$p" "ssl_verify_client on; ssl_client_certificate $pki/ca.pem; ssl_password_file $work/nginx/pass.txt;"
    sed -i "s|ssl_certificate_key $pki/ec.key;|ssl_certificate_key $work/nginx/ec-enc.key;|" "$work/nginx/nginx.conf"
    if nginx_start "nginx under test, mTLS and encrypted key" "$p"; then
        ok "nginx under test loads an encrypted PKCS#8 key (ssl_password_file)"
        out=$("${scu[@]}" --cert "$pki/client.pem" --key "$pki/client.key" "https://localhost:$p/" 2>&1)
        grep -q 'client=CN=client verify=SUCCESS' <<< "$out" && ok "nginx under test mTLS with certificate" \
            || fail "nginx under test mTLS with certificate" "$out"
        out=$("${scu[@]}" -o /dev/null -w '%{http_code}' "https://localhost:$p/" 2>&1)
        [[ $out == 400 ]] && ok "nginx under test mTLS without certificate refused (400)" \
            || fail "nginx under test mTLS without certificate refused (400)" "$out"
        if [[ $under == opentls ]]; then
            # No MinProtocol here: ssl_protocols TLSv1.2 alone is not an
            # explicit request (it is nginx's default).
            out=$("${scu[@]}" --tlsv1.2 --tls-max 1.2 --cert "$pki/client.pem" --key "$pki/client.key" \
                "https://localhost:$p/" 2>&1)
            grep -q 'proto=' <<< "$out" \
                && fail "nginx under test: TLS 1.2 refused without MinProtocol" "$out" \
                || ok "nginx under test: TLS 1.2 refused without MinProtocol"
        fi
        nginx_stop
    fi
}

# --- lighttpd and Apache httpd under test (server side) -------------------------
# Same pattern as nginx: binaries from $LIGHTTPD_BIN (module directory
# $LIGHTTPD_MODDIR, must contain mod_openssl.so) and $HTTPD_BIN + $MOD_SSL
# (default: /usr/sbin/httpd and its module directory). Several workers.
# resume_check NAME PORT TLS-VERSION [SNI]: ticket resumption, 4 reconnections.
resume_check() {
    local name=$1 port=$2 v=$3 out i reused=0
    printf 'GET / HTTP/1.0\r\n\r\n' | sc -quiet -tls${v/./_} -CAfile "$pki/ca.pem" \
        -sess_out "$work/sess-$port-$v.pem" -connect "localhost:$port" > /dev/null 2>&1
    for i in 1 2 3 4; do
        out=$(printf 'GET / HTTP/1.0\r\n\r\n' | sc -tls${v/./_} -CAfile "$pki/ca.pem" \
            -sess_in "$work/sess-$port-$v.pem" -connect "localhost:$port" 2>&1)
        grep -q '^Reused' <<< "$out" && reused=$((reused + 1))
    done
    ((reused == 4)) && ok "$name resumption TLS $v (4/4)" || fail "$name resumption TLS $v (4/4)" "$reused/4 reused"
}
lighttpd_cases() {
    local bin=${LIGHTTPD_BIN:-$(command -v lighttpd 2> /dev/null)}
    local moddir=${LIGHTTPD_MODDIR:-/usr/lib64/lighttpd}
    [[ -n $bin && -x $bin && -e $moddir/mod_openssl.so ]] \
        || { skip "lighttpd" "not installed (set LIGHTTPD_BIN, LIGHTTPD_MODDIR)"; return; }
    can_load "lighttpd mod_openssl" "$moddir/mod_openssl.so" "$bin" -v || return
    local d=$work/lighttpd p out scu=(sys curl -sS --max-time 20 --cacert "$pki/ca.pem")
    mkdir -p "$d/www"
    echo "lighttpd-ok" > "$d/www/index.html"
    p=$(free_port)
    cat > "$d/lighttpd.conf" << EOF
server.modules = ("mod_openssl")
server.document-root = "$d/www"
server.bind = "127.0.0.1"
server.port = $p
server.errorlog = "$d/error.log"
server.max-worker = 4
index-file.names = ("index.html")
ssl.engine = "enable"
ssl.pemfile = "$pki/ec.pem"
ssl.privkey = "$pki/ec.key"
ssl.ca-file = "$pki/ca.pem"
ssl.openssl.ssl-conf-cmd = ("MinProtocol" => "TLSv1.2")
\$HTTP["host"] == "sni.test" {
    ssl.pemfile = "$pki/sni.pem"
    ssl.privkey = "$pki/sni.key"
}
\$HTTP["url"] =~ "^/mtls" {
    ssl.verifyclient.activate = "enable"
    ssl.verifyclient.enforce = "enable"
}
EOF
    ut "$bin" -D -f "$d/lighttpd.conf" -m "$moddir" > "$d/start.log" 2>&1 &
    pids+=($!)
    local lp=$!
    if ! wait_port "$p"; then
        fail "lighttpd starts (4 workers)" "$(tail -3 "$d/start.log" "$d/error.log" 2> /dev/null | tr '\n' ' ')"
        stop "$lp"
        return
    fi
    ok "lighttpd starts (4 workers)"
    out=$("${scu[@]}" "https://localhost:$p/" 2>&1)
    [[ $out == lighttpd-ok ]] && ok "system curl -> lighttpd under test TLS 1.3" \
        || fail "system curl -> lighttpd under test TLS 1.3" "$out"
    out=$("${scu[@]}" --tlsv1.2 --tls-max 1.2 "https://localhost:$p/" 2>&1)
    [[ $out == lighttpd-ok ]] && ok "system curl -> lighttpd under test TLS 1.2" \
        || fail "system curl -> lighttpd under test TLS 1.2" "$out"
    out=$("${scu[@]}" --resolve "sni.test:$p:127.0.0.1" "https://sni.test:$p/" 2>&1)
    [[ $out == lighttpd-ok ]] && ok "lighttpd under test SNI certificate" \
        || fail "lighttpd under test SNI certificate" "$out"
    resume_check "lighttpd under test" "$p" 1.3
    resume_check "lighttpd under test" "$p" 1.2
    out=$(echo | sc -tls1_1 -connect "127.0.0.1:$p" 2>&1)
    ! grep -q 'Protocol *: TLSv1.1' <<< "$out" && ok "lighttpd under test refuses TLS 1.1" \
        || fail "lighttpd under test refuses TLS 1.1" "$(tail -2 <<< "$out")"
    stop "$lp"
}
httpd_cases() {
    local bin=${HTTPD_BIN:-$(command -v httpd 2> /dev/null)}
    local mods=/usr/lib64/httpd/modules
    local modssl=${MOD_SSL:-$mods/mod_ssl.so}
    [[ -n $bin && -x $bin && -e $modssl && -e $mods/mod_mpm_event.so ]] \
        || { skip "Apache httpd" "not installed (set HTTPD_BIN, MOD_SSL)"; return; }
    can_load "Apache mod_ssl" "$modssl" "$bin" -v || return
    local d=$work/httpd p out scu=(sys curl -sS --max-time 20 --cacert "$pki/ca.pem")
    mkdir -p "$d/www/pha" "$d/logs"
    echo "httpd-ok" > "$d/www/index.html"
    echo "httpd-pha-ok" > "$d/www/pha/index.html"
    p=$(free_port)
    local m
    {
        for m in mpm_event unixd authz_core socache_shmcb dir mime log_config; do
            echo "LoadModule ${m}_module $mods/mod_$m.so"
        done
        echo "LoadModule ssl_module $modssl"
        cat << EOF
ServerRoot "$d"
DefaultRuntimeDir "$d"
PidFile "$d/httpd.pid"
Mutex file:$d default
ErrorLog "$d/error.log"
LogLevel warn ssl:info
Listen 127.0.0.1:$p
ServerName localhost
StartServers 2
ServerLimit 2
ThreadsPerChild 4
MaxRequestWorkers 8
DocumentRoot "$d/www"
DirectoryIndex index.html
TypesConfig /dev/null
SSLSessionCache "shmcb:$d/scache(512000)"
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCACertificateFile "$pki/ca.pem"
<VirtualHost 127.0.0.1:$p>
    ServerName localhost
    SSLEngine on
    SSLCertificateFile "$pki/ec.pem"
    SSLCertificateKeyFile "$pki/ec.key"
    <Location "/pha/">
        SSLVerifyClient require
        SSLVerifyDepth 2
    </Location>
</VirtualHost>
<VirtualHost 127.0.0.1:$p>
    ServerName sni.test
    SSLEngine on
    SSLCertificateFile "$pki/sni.pem"
    SSLCertificateKeyFile "$pki/sni.key"
</VirtualHost>
EOF
    } > "$d/httpd.conf"
    ut "$bin" -d "$d" -f "$d/httpd.conf" -DFOREGROUND > "$d/start.log" 2>&1 &
    pids+=($!)
    local hp=$!
    if ! wait_port "$p"; then
        fail "Apache httpd starts (event MPM, 2 processes)" \
            "$(tail -3 "$d/start.log" "$d/error.log" 2> /dev/null | tr '\n' ' ')"
        stop "$hp"
        return
    fi
    ok "Apache httpd starts (event MPM, 2 processes)"
    out=$("${scu[@]}" "https://localhost:$p/" 2>&1)
    [[ $out == httpd-ok ]] && ok "system curl -> Apache httpd under test TLS 1.3" \
        || fail "system curl -> Apache httpd under test TLS 1.3" "$out"
    out=$("${scu[@]}" --tlsv1.2 --tls-max 1.2 "https://localhost:$p/" 2>&1)
    [[ $out == httpd-ok ]] && ok "system curl -> Apache httpd under test TLS 1.2" \
        || fail "system curl -> Apache httpd under test TLS 1.2" "$out"
    out=$("${scu[@]}" --resolve "sni.test:$p:127.0.0.1" "https://sni.test:$p/" 2>&1)
    [[ $out == httpd-ok ]] && ok "Apache httpd under test SNI virtual host" \
        || fail "Apache httpd under test SNI virtual host" "$out"
    resume_check "Apache httpd under test" "$p" 1.3
    resume_check "Apache httpd under test" "$p" 1.2
    # Per-directory client certificate: post-handshake authentication in TLS 1.3.
    out=$(printf 'GET /pha/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' \
        | sc -quiet -tls1_3 -enable_pha -cert "$pki/client.pem" -key "$pki/client.key" \
            -CAfile "$pki/ca.pem" -connect "localhost:$p" 2>&1)
    grep -q 'httpd-pha-ok' <<< "$out" && ok "Apache httpd under test per-directory client certificate (TLS 1.3 PHA)" \
        || fail "Apache httpd under test per-directory client certificate (TLS 1.3 PHA)" "$(head -3 <<< "$out" | tr '\n' ' ')"
    out=$("${scu[@]}" -o /dev/null -w '%{http_code}' "https://localhost:$p/pha/" 2>&1)
    [[ $out != 200 ]] && ok "Apache httpd under test /pha/ without certificate refused" \
        || fail "Apache httpd under test /pha/ without certificate refused" "$out"
    out=$(echo | sc -tls1_1 -connect "127.0.0.1:$p" 2>&1)
    ! grep -q 'Protocol *: TLSv1.1' <<< "$out" && ok "Apache httpd under test refuses TLS 1.1" \
        || fail "Apache httpd under test refuses TLS 1.1" "$(tail -2 <<< "$out")"
    stop "$hp"
}

# --- Other programs that use libcrypto --------------------------------------------
other_cases() {
    if have rsync && can_load rsync /usr/bin/rsync rsync --version; then
        mkdir -p "$work/rsync/src"
        cp "$work/body.bin" "$work/rsync/src/"
        check "rsync --checksum local copy" ut rsync -a --checksum "$work/rsync/src/" "$work/rsync/dst/"
        cmp -s "$work/rsync/src/body.bin" "$work/rsync/dst/body.bin" && ok "rsync copy identical" \
            || fail "rsync copy identical"
    fi
    if have sqlcipher && can_load sqlcipher /usr/bin/sqlcipher sqlcipher -version; then
        local db=$work/integ.db out
        rm -f "$db"
        out=$(ut sqlcipher "$db" "PRAGMA key='integ'; CREATE TABLE t(x); INSERT INTO t VALUES('v');" 2>&1)
        if [[ $under == opentls ]]; then
            # SQLCipher pages are AES-256-CBC (+ HMAC-SHA512): raw CBC is refused
            # outside PBES2 (CLAUDE.md §0.2, docs/compat-openssl-abi.md).
            grep -q 'Error' <<< "$out" && ok "sqlcipher refused (AES-256-CBC outside PBES2)" \
                || fail "sqlcipher refused (AES-256-CBC outside PBES2)" "database written: $out"
        else
            grep -q 'Error' <<< "$out" && fail "sqlcipher encrypted database" "$out" \
                || ok "sqlcipher encrypted database"
        fi
    fi
    # Other loadability probes (reported only).
    if have sha256sum; then
        can_load "coreutils sha256sum" /usr/bin/sha256sum sha256sum /dev/null
    fi
    if have ldapsearch; then can_load ldapsearch /usr/bin/ldapsearch ldapsearch -VV; fi
    if [[ -x /usr/libexec/git-core/git-remote-https ]]; then
        can_load git-remote-https /usr/libexec/git-core/git-remote-https \
            /usr/libexec/git-core/git-remote-https
    fi
    have wget && wget_cases
}

# wget (Fedora: wget2) does its TLS with GnuTLS; OpenSSL only comes through
# libunbound (SHA384, SSL_get0_peername) and ngtcp2, loaded with BIND_NOW:
# every symbol they import must be exported. Host names resolve through the
# system resolver (no DNSSEC validation by unbound: the library is only
# loaded). Downloads from the system s_server and from the Python HTTPS
# server under test (OpenTLS on the server side).
wget_cases() {
    local bin p out sl
    bin=$(readlink -f "$(command -v wget)")
    can_load wget "$bin" wget --version || return
    mkdir -p "$work/wget"
    wg() {
        HOME=$work/wget ut timeout 20 wget --no-config --no-hsts --no-ocsp -q -O - "$@"
    }
    p=$(free_port)
    s_server "$p" -cert "$pki/ec.pem" -key "$pki/ec.key"
    out=$(wg --ca-certificate "$pki/ca.pem" "https://localhost:$p/" 2>&1)
    grep -q 'TLSv1.3' <<< "$out" && ok "wget -> s_server HTTPS (--ca-certificate)" \
        || fail "wget -> s_server HTTPS (--ca-certificate)" "$(tail -2 <<< "$out")"
    out=$(wg --ca-certificate "$pki/rogue.pem" "https://localhost:$p/" 2>&1)
    grep -q 'TLSv1.3' <<< "$out" && fail "wget refuses an unknown CA" "page downloaded" \
        || ok "wget refuses an unknown CA"
    stop "$SPID"
    p=$(free_port)
    s_server "$p" -cert "$pki/wronghost.pem" -key "$pki/wronghost.key"
    out=$(wg --ca-certificate "$pki/ca.pem" "https://localhost:$p/" 2>&1)
    grep -q 'TLSv1.3' <<< "$out" && fail "wget refuses a wrong host name" "page downloaded" \
        || ok "wget refuses a wrong host name"
    stop "$SPID"
    have python3 || return
    sl=$(spy -c 'import _ssl;print(_ssl.__file__)')
    can_load "python _ssl" "$sl" python3 -I -c 'import ssl' || return
    p=$(free_port)
    httpsd ut "$p" ec
    out=$(wg --ca-certificate "$pki/ca.pem" "https://localhost:$p/wget" 2>&1)
    grep -q 'path=/wget version=TLSv1.3' <<< "$out" \
        && ok "wget -> python server under test HTTPS" \
        || fail "wget -> python server under test HTTPS" "$out"
    stop "$HPID"
}

# --- PostgreSQL -------------------------------------------------------------------
# POSTGRES_BINDIR: directory of postgres, initdb and psql (default: that of
# `postgres` in PATH). The private libpq of the package is looked up in
# ../lib64 next to it. Everything lives in $work/pg: a data directory made by
# initdb, no Unix socket, no user file read (empty environment, HOME there).
#
# Directions: server under test with a system client, and system server with
# psql (libpq) under test.
postgres_cases() {
    local bin=${POSTGRES_BINDIR:-} p
    if [[ -z $bin ]]; then
        p=$(command -v postgres) && bin=$(dirname "$(readlink -f "$p")")
    fi
    for p in postgres initdb psql; do
        [[ -n $bin && -x $bin/$p ]] || { skip "postgres" "not installed (POSTGRES_BINDIR)"; return; }
    done
    pgbin=$(realpath "$bin") pgd=$work/pg
    pglib=$(realpath -m "$pgbin/../lib64")
    # pgx RUNNER COMMAND...: runs a PostgreSQL program (RUNNER ut or sys).
    pgenv() { # sets PGE
        local l=
        compgen -G "$pglib/libpq.so*" > /dev/null && l=$pglib
        [[ $1 == ut && $under == opentls ]] && l=$lib${l:+:$l}
        PGE=(-i PATH="$PATH" HOME="$pgd/home" LC_ALL=C LD_BIND_NOW=1 ${l:+LD_LIBRARY_PATH="$l"})
    }
    pgx() { pgenv "$1"; shift; env "${PGE[@]}" "$@"; }
    mkdir -p "$pgd/home"
    local f missing_syms=""
    pgenv ut
    for f in postgres psql; do
        if grep -qE 'symbol lookup error|undefined symbol|cannot open shared object' \
            <<< "$(pgx ut "$pgbin/$f" --version 2>&1)"; then
            missing_syms+="$f: $(LD_LIBRARY_PATH=$pglib missing "$pgbin/$f") "
        fi
    done
    if [[ -n $missing_syms ]]; then
        gap "load postgres" "$missing_syms"
        return
    fi
    ok "load postgres and psql"
    postgres_pki
    postgres_plain_cases
    # Server under test, system client.
    if postgres_start ut server-ut; then
        ok "postgres (server under test) starts with ssl=on"
        postgres_tls_cases ut sys
        postgres_stop
    elif grep -q 'could not load DH parameters' "$pgd/server-ut.log" && [[ $under == opentls ]]; then
        # PostgreSQL refuses ssl=on when its built-in finite-field DH
        # parameters cannot be loaded, whatever ssl_dh_params_file says;
        # finite-field DH is prohibited (CLAUDE.md §0.2, decisions.md §1.28).
        gap "postgres server with ssl=on" \
            "needs finite-field DH parameters, refused by policy: $(grep FATAL "$pgd/server-ut.log" | tail -1)"
        skip "postgres server TLS cases" "the server under test does not start with ssl=on"
    else
        fail "postgres (server under test) starts with ssl=on" "$(tail -2 "$pgd/server-ut.log")"
    fi
    # System server, client under test.
    if postgres_start sys server-sys; then
        postgres_tls_cases sys ut
        postgres_libpq5_case
        postgres_stop
    else
        fail "postgres (system server) starts" "$(tail -2 "$pgd/server-sys.log")"
    fi
}

# Certificates of the PostgreSQL cases, in $pgd: `client` and `revoked` (on
# the CRL) signed by the CA, encrypted keys.
postgres_pki() {
    leaf revoked "-algorithm EC -pkeyopt ec_paramgen_curve:P-256" "subjectAltName=DNS:localhost"
    : > "$pgd/index.txt"
    echo 01 > "$pgd/crlnumber"
    printf '[ca]\ndefault_ca=d\n[d]\ndatabase=%s\ncrlnumber=%s\ndefault_md=sha256\ndefault_crl_days=2\n' \
        "$pgd/index.txt" "$pgd/crlnumber" > "$pgd/ca.cnf"
    o ca -config "$pgd/ca.cnf" -cert "$pki/ca.pem" -keyfile "$pki/ca.key" -revoke "$pki/revoked.pem"
    o ca -config "$pgd/ca.cnf" -cert "$pki/ca.pem" -keyfile "$pki/ca.key" -gencrl -out "$pgd/ca.crl"
    o pkcs8 -topk8 -v2 aes-256-cbc -in "$pki/ec.key" -passout pass:srv-pass -out "$pgd/server.key"
    o pkcs8 -topk8 -v2 aes-256-cbc -in "$pki/client.key" -passout pass:cli-pass -out "$pgd/client-enc.key"
    cp "$pki/ec.pem" "$pgd/server.pem"
    chmod 600 "$pgd"/*.key "$pki"/{client,revoked}.key
    [[ -s $pgd/ca.crl ]] || fail "postgres CRL" "not generated by the system openssl"
}

# postgres_init RUNNER DATA: initdb and roles; needs a running server for the
# roles, so they are created in single-user mode.
postgres_init() {
    local r=$1 data=$2
    echo owner-pass > "$pgd/pw"
    pgx "$r" "$pgbin/initdb" -D "$data" -U postgres -A scram-sha-256 --pwfile="$pgd/pw" \
        -E UTF8 --locale=C --no-sync > "$data.init.log" 2>&1 || return 1
    pgx "$r" "$pgbin/postgres" --single -D "$data" postgres >> "$data.init.log" 2>&1 << 'EOF' || return 1
CREATE ROLE tester LOGIN PASSWORD 'tester-pass'
CREATE ROLE client LOGIN PASSWORD 'client-pass'
CREATE ROLE revoked LOGIN
CREATE TABLE lines (n int, x text)
GRANT ALL ON lines TO tester
EOF
    cat > "$data/pg_hba.conf" << EOF
hostssl all client  127.0.0.1/32 cert
hostssl all revoked 127.0.0.1/32 cert
hostssl template1 tester 127.0.0.1/32 scram-sha-256 clientcert=verify-ca
hostssl all tester  127.0.0.1/32 scram-sha-256
host    plain tester 127.0.0.1/32 scram-sha-256
EOF
    # ssl_ciphers: PostgreSQL's own default; Fedora's configuration file says
    # PROFILE=SYSTEM, a keyword of Fedora's OpenSSL patch that upstream
    # OpenSSL and OpenTLS refuse (decisions.md §1.2).
    cat >> "$data/postgresql.conf" << EOF
ssl_ciphers = 'HIGH:MEDIUM:+3DES:!aNULL'
listen_addresses = '127.0.0.1'
unix_socket_directories = ''
logging_collector = off
fsync = off
ssl_cert_file = '$pgd/server.pem'
ssl_key_file = '$pgd/server.key'
ssl_ca_file = '$pki/ca.pem'
ssl_crl_file = '$pgd/ca.crl'
ssl_passphrase_command = 'echo srv-pass'
ssl_passphrase_command_supports_reload = on
EOF
}

# postgres_run RUNNER NAME OPTIONS...: server on data directory NAME; sets
# PGPID and PGPORT.
postgres_run() {
    local r=$1 name=$2 i
    shift 2
    PGPORT=$(free_port)
    pgenv "$r"
    env "${PGE[@]}" "$pgbin/postgres" -D "$pgd/$name" -p "$PGPORT" "$@" > "$pgd/$name.log" 2>&1 &
    PGPID=$!
    pids+=("$PGPID")
    for i in $(seq 200); do
        grep -q 'ready to accept connections' "$pgd/$name.log" && return 0
        kill -0 "$PGPID" 2> /dev/null || break
        sleep 0.05
    done
    postgres_stop
    return 1
}
postgres_stop() {
    kill -INT "$PGPID" 2> /dev/null # fast shutdown
    wait "$PGPID" 2> /dev/null
}
postgres_start() {
    [[ -d $pgd/$2 ]] || postgres_init "$1" "$pgd/$2" || { cp "$pgd/$2.init.log" "$pgd/$2.log"; return 1; }
    postgres_run "$1" "$2" -c ssl=on
}

# pq RUNNER USER "conninfo" SQL [psql options]: one query on the current
# server (host name localhost, address 127.0.0.1).
pq() {
    local r=$1 user=$2 info=$3 sql=$4
    shift 4
    pgx "$r" PGPASSWORD="$user-pass" timeout 30 "$pgbin/psql" -X -At -v ON_ERROR_STOP=1 "$@" -c "$sql" \
        "host=localhost hostaddr=127.0.0.1 port=$PGPORT dbname=postgres user=$user connect_timeout=10 $info" 2>&1
}

# Server under test without TLS: libcrypto only (SCRAM, SHA-2, random).
postgres_plain_cases() {
    local out
    if ! postgres_init ut "$pgd/server-ut"; then
        fail "postgres initdb" "$(tail -2 "$pgd/server-ut.init.log")"
        return
    fi
    ok "postgres initdb and roles (under test)"
    if ! postgres_run ut server-ut -c ssl=off; then
        fail "postgres (server under test) starts with ssl=off" "$(tail -2 "$pgd/server-ut.log")"
        return
    fi
    echo "host all tester 127.0.0.1/32 scram-sha-256" >> "$pgd/server-ut/pg_hba.conf"
    kill -HUP "$PGPID"
    sleep 0.3
    out=$(pq sys tester "sslmode=disable require_auth=scram-sha-256" \
        "SELECT encode(sha256('abc'), 'hex'), length(gen_random_uuid()::text)")
    [[ $out == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad|36" ]] \
        && ok "postgres server, ssl=off: SCRAM-SHA-256, sha256(), gen_random_uuid()" \
        || fail "postgres server, ssl=off: SCRAM-SHA-256, sha256(), gen_random_uuid()" "$out"
    out=$(pgx sys PGPASSWORD=wrong "$pgbin/psql" -X -Atc 'SELECT 1' \
        "host=127.0.0.1 port=$PGPORT dbname=postgres user=tester sslmode=disable" 2>&1)
    grep -q 'password authentication failed' <<< "$out" && ok "postgres server refuses a wrong SCRAM password" \
        || fail "postgres server refuses a wrong SCRAM password" "$out"
    if [[ $under == opentls ]]; then
        out=$(pq sys tester "sslmode=disable" "SELECT md5('abc')")
        grep -q 'could not compute MD5 hash' <<< "$out" && ok "postgres md5() refused (MD5 prohibited)" \
            || fail "postgres md5() refused (MD5 prohibited)" "$out"
    fi
    postgres_stop
    sed -i '$d' "$pgd/server-ut/pg_hba.conf"
}

# TLS cases on the running server: $1 its runner, $2 the client's.
postgres_tls_cases() {
    local srv=$1 cli=$2 dir out ref verify tls ccert
    [[ $srv == ut ]] && dir="system psql -> postgres" || dir="psql -> system postgres"
    verify="sslmode=verify-full sslrootcert=$pki/ca.pem"
    ccert="sslcert=$pki/client.pem sslkey=$pki/client.key"
    tls="SELECT version, bits >= 128, client_dn FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
    # expect NAME PATTERN OUTPUT
    expect() {
        grep -qE -- "$2" <<< "$3" && ok "$dir: $1" || fail "$dir: $1" "$(tail -2 <<< "$3")"
    }
    expect "verify-full, TLS 1.3 (encrypted server key, ssl_passphrase_command)" '^TLSv1\.3\|t\|$' \
        "$(pq "$cli" tester "$verify" "$tls")"
    expect "TLS 1.2" '^TLSv1\.2\|t\|$' \
        "$(pq "$cli" tester "$verify ssl_max_protocol_version=TLSv1.2" "$tls")"
    expect "SCRAM-SHA-256-PLUS (channel_binding=require)" '^TLSv1\.3' \
        "$(pq "$cli" tester "$verify channel_binding=require require_auth=scram-sha-256" "$tls")"
    expect "SCRAM-SHA-256 without channel binding" '^TLSv1\.3' \
        "$(pq "$cli" tester "$verify channel_binding=disable require_auth=scram-sha-256" "$tls")"
    expect "direct TLS negotiation (ALPN postgresql)" '^TLSv1\.3' \
        "$(pq "$cli" tester "$verify sslnegotiation=direct" "$tls")"
    # Large transfers: 7 MB up (COPY), checksum computed by the server, then
    # down again.
    base64 -w 100 "$work/body.bin" | awk '{print NR "\t" $0}' > "$pgd/lines.tsv"
    ref=$(sha256sum < "$pgd/lines.tsv" | cut -d' ' -f1)
    out=$(pq "$cli" tester "$verify" "TRUNCATE lines" \
        -c "\\copy lines FROM '$pgd/lines.tsv'" \
        -c "SELECT encode(sha256(convert_to(string_agg(n || E'\\t' || x || E'\\n', '' ORDER BY n), 'UTF8')), 'hex') FROM lines" \
        -c "\\copy (SELECT * FROM lines ORDER BY n) TO '$pgd/lines.$srv.out'" 2>&1)
    expect "COPY upload, 7 MB" "^$ref\$" "$out"
    [[ $(sha256sum < "$pgd/lines.$srv.out" | cut -d' ' -f1) == "$ref" ]] \
        && ok "$dir: COPY download, 7 MB" || fail "$dir: COPY download, 7 MB" "content differs"
    # Client certificates.
    expect "client certificate (cert, clientcert=verify-full)" '^TLSv1\.3\|t\|/CN=client$' \
        "$(pq "$cli" client "$verify $ccert" "$tls")"
    expect "client certificate, TLS 1.2" '^TLSv1\.2\|t\|/CN=client$' \
        "$(pq "$cli" client "$verify $ccert ssl_max_protocol_version=TLSv1.2" "$tls")"
    expect "client certificate with an encrypted key (sslpassword)" 'CN=client$' \
        "$(pq "$cli" client "$verify sslcert=$pki/client.pem sslkey=$pgd/client-enc.key sslpassword=cli-pass" "$tls")"
    expect "sslcertmode=require (the server asks for a certificate)" 'CN=client$' \
        "$(pq "$cli" client "$verify $ccert sslcertmode=require" "$tls")"
    expect "encrypted client key, wrong password refused" 'could not load private key file' \
        "$(pq "$cli" client "$verify sslcert=$pki/client.pem sslkey=$pgd/client-enc.key sslpassword=bad" "$tls")"
    expect "SCRAM and clientcert=verify-ca" 'CN=client$' \
        "$(pq "$cli" tester "$verify $ccert dbname=template1" "$tls")"
    # Refusals by the server.
    expect "missing client certificate refused" 'requires a valid client certificate' \
        "$(pq "$cli" client "$verify" "$tls")"
    expect "certificate of another user refused" 'certificate authentication failed' \
        "$(pq "$cli" revoked "$verify $ccert" "$tls")"
    expect "revoked client certificate refused" 'certificate revoked|revoked certificate' \
        "$(pq "$cli" revoked "$verify sslcert=$pki/revoked.pem sslkey=$pki/revoked.key" "$tls")"
    expect "client certificate of an unknown CA refused" 'unknown ca|tlsv1 alert' \
        "$(chmod 600 "$pki/unknownca.key"; pq "$cli" client "$verify sslcert=$pki/unknownca.pem sslkey=$pki/unknownca.key" "$tls")"
    expect "connection without TLS refused" 'no pg_hba.conf entry.*no encryption' \
        "$(pq "$cli" tester "sslmode=disable" "$tls")"
    # Refusals by the client.
    expect "unknown server CA refused" 'certificate verify failed' \
        "$(pq "$cli" tester "sslmode=verify-full sslrootcert=$pki/rogue.pem" "$tls")"
    expect "wrong host name refused (verify-full)" 'does not match host name' \
        "$(pq "$cli" tester "$verify host=wrong.example" "$tls")"
    expect "wrong host name accepted with verify-ca" '^TLSv1\.3' \
        "$(pq "$cli" tester "sslmode=verify-ca sslrootcert=$pki/ca.pem host=wrong.example" "$tls")"
    expect "client CRL, server certificate not revoked" '^TLSv1\.3' \
        "$(pq "$cli" tester "$verify sslcrl=$pgd/ca.crl" "$tls")"
    out=$(pq "$cli" tester "$verify ssl_min_protocol_version=TLSv1 ssl_max_protocol_version=TLSv1.1" "$tls")
    grep -q '^TLSv1' <<< "$out" && fail "$dir: TLS 1.1 refused" "$out" || ok "$dir: TLS 1.1 refused"
    # Raw TLS 1.2 clients of the server: hardened profile only.
    if [[ $srv == ut && $under == opentls ]]; then
        local c
        for c in "-cipher ECDHE-ECDSA-AES128-SHA256" "-cipher DHE-RSA-AES256-GCM-SHA384" "-no_ems"; do
            # (The accepted hardened profile is the "TLS 1.2" case above.)
            out=$(sys timeout 10 openssl s_client -starttls postgres -tls1_2 $c -connect "127.0.0.1:$PGPORT" \
                < /dev/null 2>&1)
            expect "TLS 1.2 $c refused" 'Cipher is \(NONE\)' "$out"
        done
    fi
    postgres_reload_cases "$cli" "$dir" "$verify" "$tls"
    if [[ $(pq "$cli" tester "$verify" "SELECT count(*) FROM pg_available_extensions WHERE name = 'sslinfo'") == 1 ]]; then
        expect "sslinfo" '^t\|TLSv1\.3\|client$' "$(pq "$cli" postgres "$verify" 'CREATE EXTENSION IF NOT EXISTS sslinfo' > /dev/null 2>&1
            pq "$cli" client "$verify $ccert" "SELECT ssl_is_used(), ssl_version(), ssl_client_dn_field('commonName')")"
    else
        skip "$dir: sslinfo" "extension not installed"
    fi
}

# Reload (SIGHUP) with another server certificate, revoked by the CRL.
postgres_reload_cases() {
    local cli=$1 dir=$2 verify=$3 tls=$4 i out
    cp "$pgd/server.pem" "$pgd/server.pem.0"
    cp "$pgd/server.key" "$pgd/server.key.0"
    cat "$pki/revoked.pem" > "$pgd/server.pem"
    cat "$pki/revoked.key" > "$pgd/server.key"
    kill -HUP "$PGPID"
    for i in $(seq 50); do
        out=$(pq "$cli" tester "$verify sslcrl=$pgd/ca.crl" "$tls")
        grep -q '^TLSv1' <<< "$out" || break
        sleep 0.1
    done
    expect "reload, revoked server certificate refused (sslcrl)" 'certificate verify failed' "$out"
    expect "same certificate without sslcrl" '^TLSv1\.3' "$(pq "$cli" tester "$verify" "$tls")"
    cat "$pgd/server.pem.0" > "$pgd/server.pem"
    cat "$pgd/server.key.0" > "$pgd/server.key"
    kill -HUP "$PGPID"
}

# psql loads the package's private libpq: the same with the public
# libpq.so.5 (libpq package), if present, under the private name.
postgres_libpq5_case() {
    local dir="psql (libpq.so.5) -> system postgres" pub=$pglib/libpq.so.5
    if [[ ! -e $pub ]] || ! compgen -G "$pglib/libpq.so.private*" > /dev/null; then
        skip "$dir" "no separate libpq.so.5"
        return
    fi
    mkdir -p "$pgd/lib5"
    ln -sf "$pub" "$pgd/lib5/$(basename "$(compgen -G "$pglib/libpq.so.private*-5")")"
    local saved=$pglib
    pglib=$pgd/lib5
    ln -sf "$pub" "$pgd/lib5/libpq.so.5"
    expect "verify-full, channel binding, client certificate" '^TLSv1\.3.*CN=client$' \
        "$(pq ut tester "sslmode=verify-full sslrootcert=$pki/ca.pem sslcert=$pki/client.pem sslkey=$pki/client.key channel_binding=require" \
            "SELECT version, client_dn FROM pg_stat_ssl WHERE pid = pg_backend_pid()")"
    pglib=$saved
}


# --- Valkey ------------------------------------------------------------------------
# VALKEY_BIN: valkey-server (default: PATH, else redis-server); valkey-cli is
# looked up next to it. No persistence, no configuration file, working
# directory $work/valkey. Directions: server under test with a system
# valkey-cli, and the reverse; replication between both.
valkey_cases() {
    local bin=${VALKEY_BIN:-} f
    [[ -n $bin ]] || bin=$(command -v valkey-server || command -v redis-server)
    [[ -n $bin && -x $bin ]] || { skip "valkey" "not installed (VALKEY_BIN)"; return; }
    vkbin=$(realpath "$bin") vkd=$work/valkey
    vkcli=$(dirname "$vkbin")/$(basename "$vkbin" | sed 's/-server/-cli/')
    [[ -x $vkcli ]] || { skip "valkey" "$vkcli not found"; return; }
    if ! ldd "$vkbin" 2> /dev/null | grep -q libssl; then
        skip "valkey" "TLS not built in"
        return
    fi
    can_load valkey-server "$vkbin" "$vkbin" --version || return
    can_load valkey-cli "$vkcli" "$vkcli" --version || return
    mkdir -p "$vkd"
    o pkcs8 -topk8 -v2 aes-256-cbc -in "$pki/ec.key" -passout pass:vk-pass -out "$vkd/enc.key"
    o genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out "$vkd/dh.pem"
    valkey_tls_cases ut sys
    valkey_tls_cases sys ut
    valkey_config_cases
    valkey_replica_case ut sys
    valkey_replica_case sys ut
}

# valkey_run RUNNER NAME OPTIONS...: TLS server; sets VPID and VPORT.
valkey_run() {
    local r=$1 name=$2 i envs=(-u LD_LIBRARY_PATH)
    shift 2
    [[ $r == ut ]] && envs=("${utenv[@]}")
    VPORT=$(free_port)
    env "${envs[@]}" "$vkbin" --port 0 --tls-port "$VPORT" --bind 127.0.0.1 --save '' --appendonly no \
        --dir "$vkd" --dbfilename "$name.rdb" --tls-cert-file "$pki/ec.pem" --tls-key-file "$pki/ec.key" \
        --tls-ca-cert-file "$pki/ca.pem" "$@" > "$vkd/$name.log" 2>&1 &
    VPID=$!
    pids+=("$VPID")
    for i in $(seq 200); do
        grep -q 'Ready to accept connections tls' "$vkd/$name.log" && return 0
        kill -0 "$VPID" 2> /dev/null || return 1
        sleep 0.05
    done
    return 1
}

# vk RUNNER ARGS...: valkey-cli on the current server, CA and client
# certificate; vkn: without client certificate.
vkn() {
    local r=$1
    shift
    "$r" timeout 30 "$vkcli" -h 127.0.0.1 -p "$VPORT" --tls --cacert "$pki/ca.pem" "$@"
}
vk() {
    local r=$1
    shift
    vkn "$r" --cert "$pki/client.pem" --key "$pki/client.key" "$@"
}

# expect_in NAME PATTERN OUTPUT
expect_in() {
    grep -qE -- "$2" <<< "$3" && ok "$1" || fail "$1" "$(tail -2 <<< "$3")"
}

valkey_tls_cases() {
    local srv=$1 cli=$2 dir out serial
    [[ $srv == ut ]] && dir="system valkey-cli -> valkey" || dir="valkey-cli -> system valkey"
    # Mutual TLS (tls-auth-clients yes, the default).
    if ! valkey_run "$srv" "tls-$srv"; then
        fail "$dir: server starts" "$(tail -2 "$vkd/tls-$srv.log")"
        return
    fi
    expect_in "$dir: mutual TLS, PING" '^PONG$' "$(vk "$cli" ping 2>&1)"
    out=$(vk "$cli" -x set big < "$work/body.bin" 2>&1)
    vk "$cli" --raw get big > "$vkd/big.out" 2>&1
    [[ $out == OK && $(head -c $((5 << 20)) "$vkd/big.out" | sha256sum) == "$(sha256sum < "$work/body.bin")" ]] \
        && ok "$dir: SET / GET 5 MiB" || fail "$dir: SET / GET 5 MiB" "$out"
    out=$(seq 20000 | sed 's/.*/SET k& v&/' | vk "$cli" --pipe 2>&1)
    expect_in "$dir: 20000 pipelined commands" 'errors: 0, replies: 20000' "$out"
    expect_in "$dir: key count" '^20001$' "$(vk "$cli" dbsize 2>&1)"
    serial=$(o x509 -in "$pki/ec.pem" -noout -serial | cut -d= -f2)
    out=$(vk "$cli" info tls 2>&1 | tr -d '\r')
    if [[ -n $out ]]; then
        expect_in "$dir: INFO tls (certificate serial)" "serial:(0x)?$serial\$" "$out"
    fi
    # Refusals: by the server, by the client.
    expect_in "$dir: missing client certificate refused" 'rror|closed|reset' "$(vkn "$cli" ping 2>&1)"
    expect_in "$dir: client certificate of an unknown CA refused" 'rror|closed|reset' \
        "$(vkn "$cli" --cert "$pki/unknownca.pem" --key "$pki/unknownca.key" ping 2>&1)"
    expect_in "$dir: unknown server CA refused" 'certificate verify failed' \
        "$(vk "$cli" --cacert "$pki/rogue.pem" ping 2>&1)"
    expect_in "$dir: connection without TLS refused" 'rror|closed|reset' \
        "$("$cli" timeout 10 "$vkcli" -h 127.0.0.1 -p "$VPORT" ping 2>&1)"
    expect_in "$dir: server still alive" '^PONG$' "$(vk "$cli" ping 2>&1)"
    stop "$VPID"
    # Server certificate of another host or expired: valkey-cli checks the
    # chain and dates, not the host name.
    if valkey_run "$srv" "exp-$srv" --tls-cert-file "$pki/expired.pem" --tls-key-file "$pki/expired.key"; then
        expect_in "$dir: expired server certificate refused" 'certificate verify failed' "$(vk "$cli" ping 2>&1)"
    else
        fail "$dir: server with an expired certificate" "$(tail -2 "$vkd/exp-$srv.log")"
    fi
    stop "$VPID"
    # Client certificates not asked / optional, suites, TLS 1.2.
    valkey_run "$srv" "noauth-$srv" --tls-auth-clients no --tls-ciphersuites TLS_CHACHA20_POLY1305_SHA256
    expect_in "$dir: tls-auth-clients no" '^PONG$' "$(vkn "$cli" ping 2>&1)"
    out=$(sys timeout 10 openssl s_client -connect "127.0.0.1:$VPORT" -CAfile "$pki/ca.pem" < /dev/null 2>&1)
    expect_in "$dir: tls-ciphersuites" 'Cipher is TLS_CHACHA20_POLY1305_SHA256' "$out"
    expect_in "$dir: valkey-cli --tls-ciphersuites without a common suite" 'rror|closed|reset|alert' \
        "$(vkn "$cli" --tls-ciphersuites TLS_AES_128_GCM_SHA256 ping 2>&1)"
    stop "$VPID"
    valkey_run "$srv" "opt-$srv" --tls-auth-clients optional \
        --tls-key-file "$vkd/enc.key" --tls-key-file-pass vk-pass
    expect_in "$dir: tls-auth-clients optional, encrypted server key" '^PONG$' "$(vkn "$cli" ping 2>&1)"
    expect_in "$dir: optional client certificate given" '^PONG$' "$(vk "$cli" ping 2>&1)"
    expect_in "$dir: optional, unknown CA refused" 'rror|closed|reset|alert' \
        "$(vkn "$cli" --cert "$pki/unknownca.pem" --key "$pki/unknownca.key" ping 2>&1)"
    stop "$VPID"
    # TLS 1.2: Valkey only sets SSL_OP_NO_TLSv1_3, never a minimum version;
    # OpenTLS wants an explicitly lowered minimum (decisions.md §1.18), so
    # neither side speaks TLS 1.2: refused, never a silent fallback.
    valkey_run "$srv" "v12-$srv" --tls-protocols TLSv1.2
    out=$(vk "$cli" ping 2>&1)
    if [[ $under == system ]]; then
        expect_in "$dir: tls-protocols TLSv1.2" '^PONG$' "$out"
    elif grep -q PONG <<< "$out"; then
        fail "$dir: tls-protocols TLSv1.2" "accepted without an explicit minimum version"
    else
        gap "$dir: tls-protocols TLSv1.2" "refused, Valkey sets no minimum version (decisions.md §1.18)"
        if [[ $srv == ut ]]; then
            expect_in "$dir: TLS 1.2 refusal in the log" 'no protocols available' "$(cat "$vkd/v12-$srv.log")"
        fi
    fi
    stop "$VPID"
}

# Options of the server under test: certificate user, resumption, key and
# certificate changed at run time, finite-field DH parameters, old protocols.
valkey_config_cases() {
    local out r1
    if valkey_run ut user --tls-auth-clients-user CN --user 'client on nopass ~* +@all'; then
        expect_in "valkey: tls-auth-clients-user CN" '^client$' "$(vk sys acl whoami 2>&1)"
        stop "$VPID"
    else
        skip "valkey: tls-auth-clients-user" "not supported by this version"
    fi
    valkey_run ut conf --tls-auth-clients no
    r1=(sys timeout 10 openssl s_client -connect "127.0.0.1:$VPORT" -CAfile "$pki/ca.pem")
    { printf 'PING\r\n'; sleep 0.5; } | "${r1[@]}" -sess_out "$vkd/sess" > "$vkd/s1.log" 2>&1
    expect_in "valkey: PING through s_client" 'PONG' "$(cat "$vkd/s1.log")"
    out=$(printf 'PING\r\n' | "${r1[@]}" -sess_in "$vkd/sess" 2>&1)
    expect_in "valkey: session resumption" '^Reused, TLSv1.3' "$out"
    out=$(vkn sys config set tls-cert-file "$pki/ed25519.pem" tls-key-file "$pki/ed25519.key" 2>&1)
    out+=$("${r1[@]}" < /dev/null 2>&1)
    expect_in "valkey: certificate changed by CONFIG SET" 'subject=CN ?= ?ed25519' "$out"
    expect_in "valkey: missing key file refused by CONFIG SET" 'ERR' \
        "$(vkn sys config set tls-key-file "$vkd/none.key" 2>&1)"
    expect_in "valkey: still served after the refusal" 'subject=CN ?= ?ed25519' "$("${r1[@]}" < /dev/null 2>&1)"
    stop "$VPID"
    # Finite-field DH parameters: refused at startup by OpenTLS (decisions.md
    # §1.28), with a message; the server does not start without them silently.
    if valkey_run ut dh --tls-dh-params-file "$vkd/dh.pem"; then
        [[ $under == system ]] && ok "valkey: tls-dh-params-file" \
            || fail "valkey: tls-dh-params-file refused" "server started"
        stop "$VPID"
    elif [[ $under == opentls ]]; then
        expect_in "valkey: tls-dh-params-file refused (finite-field DH)" 'failed to read DH params' \
            "$(cat "$vkd/dh.log")"
    else
        fail "valkey: tls-dh-params-file" "$(tail -2 "$vkd/dh.log")"
    fi
    if valkey_run ut old --tls-protocols TLSv1.1; then
        expect_in "valkey: tls-protocols TLSv1.1, no connection" 'Cipher is \(NONE\)' \
            "$(sys timeout 10 openssl s_client -tls1_1 -connect "127.0.0.1:$VPORT" < /dev/null 2>&1)"
        stop "$VPID"
    else
        ok "valkey: tls-protocols TLSv1.1 refused at startup"
    fi
}

# Replication over TLS (tls-replication yes): primary $1, replica $2.
valkey_replica_case() {
    local dir mport mpid rport i out=
    [[ $1 == ut ]] && dir="system replica of valkey" || dir="valkey replica of system valkey"
    valkey_run "$1" "primary-$1" || { fail "$dir" "primary does not start"; return; }
    mport=$VPORT mpid=$VPID
    vk sys -x set big < "$work/body.bin" > /dev/null 2>&1
    if ! valkey_run "$2" "replica-$2" --tls-replication yes --replicaof "127.0.0.1 $mport"; then
        fail "$dir" "$(tail -2 "$vkd/replica-$2.log")"
        stop "$mpid"
        return
    fi
    rport=$VPORT
    for i in $(seq 100); do
        out=$(vk sys info replication 2>&1 | tr -d '\r')
        grep -q 'master_link_status:up' <<< "$out" && break
        sleep 0.1
    done
    VPORT=$mport vk sys set after sync > /dev/null 2>&1
    VPORT=$mport vk sys wait 1 5000 > /dev/null 2>&1
    vk sys --raw get big > "$vkd/replica.out" 2>&1
    [[ $(vk sys get after 2>&1) == sync \
        && $(head -c $((5 << 20)) "$vkd/replica.out" | sha256sum) == "$(sha256sum < "$work/body.bin")" ]] \
        && ok "$dir over TLS (full synchronisation, 5 MiB, then a write)" \
        || fail "$dir over TLS" "$(grep -E 'link_status|last_io' <<< "$out" | tr '\n' ' ')"
    stop "$VPID"
    stop "$mpid"
}

online_cases() {
    if ((!online)); then
        skip "public HTTPS GETs" "needs --online"
        return
    fi
    have curl && [[ ${loads[curl]:-} == yes ]] || { skip "public HTTPS GETs" "curl does not load"; return; }
    local u code
    for u in https://www.rust-lang.org/ https://fedoraproject.org/ https://www.openssl.org/; do
        code=$(ut curl -sS -o /dev/null --max-time 20 -w '%{http_code}' "$u" 2>&1)
        [[ $code =~ ^[23] ]] && ok "curl GET $u ($code)" || fail "curl GET $u" "$code"
    done
}

# INTEG_ONLY="nginx python…": run only these groups of cases.
for g in curl python server nginx lighttpd httpd postgres valkey other online; do
    [[ -z ${INTEG_ONLY:-} || " $INTEG_ONLY " == *" $g "* ]] && "${g}_cases"
done

echo "# $nok ok, $nfail FAIL, $ngap GAP, $nskip skip"
((nfail == 0)) || exit 1
((strict && ngap)) && exit 1
exit 0
