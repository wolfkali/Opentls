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
# (groups to run: curl python server nginx lighttpd httpd haproxy postgres
# valkey ssh other online), HAPROXY_BIN, POSTGRES_BINDIR, VALKEY_BIN, SSH_BINDIR,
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

# --- HAProxy under test (TLS termination and re-encryption) ----------------------
# Binary from $HAPROXY_BIN or the PATH. HAProxy answers itself (`http-request
# return`) with what it knows of the connection; the peers (curl, s_client,
# Python HTTPS server, OCSP responder) run with the system OpenSSL.
# hap_cli COMMAND: runtime socket (`<<` payloads end with an empty line).
hap_cli() {
    spy -c 'import socket,sys
s=socket.socket(socket.AF_UNIX); s.settimeout(20); s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode()+b"\n"); s.shutdown(socket.SHUT_WR)
while d:=s.recv(65536): sys.stdout.write(d.decode("latin-1"))' "$work/haproxy/admin.sock" "$1" 2>&1
}
# has / hasnt NAME REGEXP TEXT: TEXT holds (or not) a line matching REGEXP.
has() { grep -qE -- "$2" <<< "$3" && ok "$1" || fail "$1" "$(tail -3 <<< "$3" | tr '\n' ' ')"; }
hasnt() { grep -qE -- "$2" <<< "$3" && fail "$1" "$(tail -3 <<< "$3" | tr '\n' ' ')" || ok "$1"; }
haproxy_cases() {
    local bin=${HAPROXY_BIN:-$(command -v haproxy 2> /dev/null)}
    [[ -n $bin && -x $bin ]] || { skip "haproxy" "not installed (set HAPROXY_BIN=path)"; return; }
    can_load haproxy "$bin" "$bin" -v || return
    local d=$work/haproxy out v p i want hp
    mkdir -p "$d/crt" "$d/dir"
    out=$(ut "$bin" -vv 2>&1)
    want="Running on SSL library version : Open$([[ $under == opentls ]] && echo TLS || echo SSL)"
    grep -q "$want" <<< "$out" && grep -q 'OpenSSL providers loaded : default' <<< "$out" \
        && ok "haproxy -vv (library and providers)" \
        || fail "haproxy -vv (library and providers)" "$(grep -iE 'running on ssl|providers' <<< "$out" | tr '\n' ' ')"

    # --- Test material.
    local po ec="-algorithm EC -pkeyopt ec_paramgen_curve:P-256"
    local san="subjectAltName=DNS:localhost,DNS:hap.test,IP:127.0.0.1\n"
    po=$(free_port)
    hleaf() { # NAME KEY-OPTIONS EXTENSIONS
        o genpkey $2 -out "$d/$1.key"
        o req -new -key "$d/$1.key" -subj "/C=FR/O=integ/CN=$1" -out "$d/$1.csr"
        printf 'basicConstraints=CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer:always\n%b' "$3" > "$d/$1.ext"
        o x509 -req -in "$d/$1.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" -extfile "$d/$1.ext" -days 2 -out "$d/$1.pem"
    }
    hleaf fe-ec "$ec" "${san}authorityInfoAccess=OCSP;URI:http://127.0.0.1:$po\n"
    hleaf fe-rsa "-algorithm RSA -pkeyopt rsa_keygen_bits:2048" "$san"
    hleaf fe-new "$ec" "$san"
    hleaf revoked "$ec" "extendedKeyUsage=clientAuth\n"
    hleaf good "$ec" "extendedKeyUsage=clientAuth\n"
    # multi.pem.ecdsa + multi.pem.rsa: two keys for the same name (bundle).
    cat "$d/fe-ec.pem" "$pki/ca.pem" "$d/fe-ec.key" > "$d/crt/multi.pem.ecdsa"
    cat "$d/fe-rsa.pem" "$pki/ca.pem" "$d/fe-rsa.key" > "$d/crt/multi.pem.rsa"
    cat "$pki/sni.pem" "$pki/sni.key" | tee "$d/crt/sni.pem" > "$d/dir/sni.pem"
    cat "$pki/ec.pem" "$pki/ec.key" > "$d/dir/ec.pem"
    printf '%s\n' "$d/crt/multi.pem localhost hap.test" \
        "$d/crt/sni.pem [alpn http/1.1] sni.test" \
        "$d/crt/sni.pem [verify required ca-file $pki/ca.pem] auth.test" \
        "$d/crt/sni.pem [ssl-min-ver TLSv1.3] v13.test" > "$d/crt.list"
    cat "$d/good.pem" "$d/good.key" > "$d/client.pem"
    cat "$pki/ca.pem" "$pki/ca.key" > "$d/ca-sign.pem"
    # CA database: OCSP answers and CRL.
    local eserial rserial until
    until=$(date -u -d '+2 days' +%y%m%d%H%M%SZ)
    eserial=$(o x509 -in "$d/fe-ec.pem" -noout -serial | cut -d= -f2)
    rserial=$(o x509 -in "$d/revoked.pem" -noout -serial | cut -d= -f2)
    printf 'V\t%s\t\t%s\tunknown\t/CN=fe-ec\nR\t%s\t%s\t%s\tunknown\t/CN=revoked\n' \
        "$until" "$eserial" "$until" "$(date -u +%y%m%d%H%M%SZ)" "$rserial" > "$d/index.txt"
    echo 1000 > "$d/crlnumber"
    printf '[ca]\ndefault_ca=d\n[d]\ndatabase=%s\ncrlnumber=%s\ndefault_md=sha256\ndefault_crl_days=2\ncrl_extensions=e\n[e]\nauthorityKeyIdentifier=keyid\n' \
        "$d/index.txt" "$d/crlnumber" > "$d/ca.cnf"
    o ca -config "$d/ca.cnf" -gencrl -cert "$pki/ca.pem" -keyfile "$pki/ca.key" -out "$d/crl.pem"
    o ocsp -issuer "$pki/ca.pem" -cert "$d/fe-ec.pem" -no_nonce -reqout "$d/req.der"
    o ocsp -index "$d/index.txt" -rsigner "$pki/ca.pem" -rkey "$pki/ca.key" -CA "$pki/ca.pem" \
        -reqin "$d/req.der" -respout "$d/crt/multi.pem.ecdsa.ocsp" -ndays 1
    # SCT list with one well-formed SCT of an unknown log.
    spy -c 'import os,struct,sys
sct=b"\0"+os.urandom(32)+struct.pack(">Q",1700000000000)+b"\0\0"+b"\4\3"+struct.pack(">H",64)+os.urandom(64)
e=struct.pack(">H",len(sct))+sct
open(sys.argv[1],"wb").write(struct.pack(">H",len(e))+e)' "$d/crt/multi.pem.ecdsa.sctl"
    printf 'enabled_logs =\n' > "$d/ctlogs"

    # --- Back ends (system OpenSSL).
    local b1 b2 b3 b4 bpids=()
    b1=$(free_port); httpsd sys "$b1" ec; bpids+=("$HPID")
    b2=$(free_port); httpsd sys "$b2" unknownca; bpids+=("$HPID")
    b3=$(free_port); httpsd sys "$b3" wronghost; bpids+=("$HPID")
    b4=$(free_port); httpsd sys "$b4" rsa3072 verify=required ca="$pki/ca.pem"; bpids+=("$HPID")

    local pt pd pm px pg pb
    pt=$(free_port) pd=$(free_port) pm=$(free_port) px=$(free_port) pg=$(free_port) pb=$(free_port)
    local ret='http-request return status 200 content-type text/plain lf-string'
    local srv="ssl verify required ca-file $pki/ca.pem verifyhost localhost"
    cat > "$d/haproxy.cfg" << EOF
global
    stats socket $d/admin.sock level admin
    nbthread 4
    log stderr format raw local0
    tune.ssl.keylog on
    tune.ssl.capture-buffer-size 128
defaults
    mode http
    log global
    option httplog
    timeout connect 5s
    timeout client 20s
    timeout server 20s
    retries 0
frontend tickets
    bind 127.0.0.1:$pt ssl crt-list $d/crt.list alpn h2,http/1.1 ssl-min-ver TLSv1.2
    $ret "keys=%[ssl_fc_client_random,hex]/%[ssl_fc_server_random,hex]/%[ssl_fc_session_key,hex]/%[ssl_fc_client_traffic_secret_0]/%[ssl_fc_server_traffic_secret_0]/%[ssl_fc_exporter_secret]\n" if { path /keys }
    $ret "id=%[ssl_fc_session_id,hex] ciphers=%[ssl_fc_cipherlist_bin,hex] names=%[ssl_fc_cipherlist_str] bits=%[ssl_fc_use_keysize]/%[ssl_fc_alg_keysize]\n" if { path /hello }
    $ret "sha=%[str(abc),digest(sha256),hex] hmac=%[str(abc),hmac(sha256,a2V5),hex]\n" if { path /digest }
    $ret "proto=%[ssl_fc_protocol] cipher=%[ssl_fc_cipher] alpn=%[ssl_fc_alpn] http=%[req.ver] sni=%[ssl_fc_sni] key=%[ssl_f_key_alg] resumed=%[ssl_fc_is_resumed]\n"
frontend dir
    bind 127.0.0.1:$pd ssl crt $d/dir/ no-tls-tickets ssl-min-ver TLSv1.2
    $ret "proto=%[ssl_fc_protocol] cn=%[ssl_f_s_dn(cn)] resumed=%[ssl_fc_is_resumed]\n"
frontend mtls
    bind 127.0.0.1:$pm ssl crt $d/dir/ec.pem ca-file $pki/ca.pem crl-file $d/crl.pem verify required ssl-min-ver TLSv1.2
    $ret "used=%[ssl_c_used] verify=%[ssl_c_verify] dn=%[ssl_c_s_dn] cn=%[ssl_c_s_dn(cn)] issuer=%[ssl_c_i_dn(cn)] serial=%[ssl_c_serial,hex] sha1=%[ssl_c_sha1,hex] sig=%[ssl_c_sig_alg] key=%[ssl_c_key_alg] version=%[ssl_c_version] from=%[ssl_c_notbefore] to=%[ssl_c_notafter] der=%[ssl_c_der,digest(sha256),hex]\n"
frontend mtls_optional
    bind 127.0.0.1:$px ssl crt $d/dir/ec.pem ca-file $pki/ca.pem crl-file $d/crl.pem verify optional crt-ignore-err all ca-ignore-err all
    $ret "used=%[ssl_c_used] verify=%[ssl_c_verify]\n"
frontend generated
    bind 127.0.0.1:$pg ssl crt $d/dir/ec.pem generate-certificates ca-sign-file $d/ca-sign.pem
    $ret "sni=%[ssl_fc_sni]\n"
frontend chain
    bind 127.0.0.1:$pb ssl crt $d/dir/ec.pem alpn h2,http/1.1
    use_backend %[path,field(2,/)]
backend good
    server s 127.0.0.1:$b1 $srv sni str(localhost) alpn http/1.1
backend tls12
    server s 127.0.0.1:$b1 $srv ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2
backend untrusted
    server s 127.0.0.1:$b2 $srv
backend wrongname
    server s 127.0.0.1:$b3 $srv
backend mutual
    server s 127.0.0.1:$b4 $srv crt $d/client.pem
backend nocert
    server s 127.0.0.1:$b4 $srv
EOF
    check "haproxy -c (configuration with every case)" ut "$bin" -c -f "$d/haproxy.cfg"
    # Refused configurations: haproxy -c fails with its own error.
    hap_bad() { # NAME BIND-OPTIONS
        printf 'defaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\nfrontend f\n bind 127.0.0.1:%s ssl %s\n' \
            "$pt" "$2" > "$d/bad.cfg"
        if out=$(ut "$bin" -c -f "$d/bad.cfg" 2>&1); then
            fail "haproxy -c refuses $1" "accepted"
        else
            has "haproxy -c refuses $1" "ALERT.*bad.cfg" "$out"
        fi
    }
    cat "$pki/ec.pem" "$pki/sni.key" > "$d/mismatch.pem"
    hap_bad "a key that does not match" "crt $d/mismatch.pem"
    hap_bad "an unknown cipher" "crt $d/dir/ec.pem ciphers NOT-A-CIPHER"
    if [[ $under == opentls ]]; then
        hap_bad "a CBC-only cipher list" "crt $d/dir/ec.pem ciphers ECDHE-ECDSA-AES128-SHA"
        if [[ -s $pki/rsa1024.pem ]]; then
            cat "$pki/rsa1024.pem" "$pki/rsa1024.key" > "$d/rsa1024.pem"
            hap_bad "an RSA-1024 certificate" "crt $d/rsa1024.pem"
        fi
    fi

    env "${utenv[@]}" "$bin" -W -db -f "$d/haproxy.cfg" > "$d/log" 2>&1 &
    hp=$!
    pids+=("$hp")
    if ! { wait_port "$pt" && wait_port "$pb"; }; then
        fail "haproxy starts (master-worker, 4 threads)" "$(tail -5 "$d/log" | tr '\n' ' ')"
        for p in "$hp" "${bpids[@]}"; do stop "$p"; done
        return
    fi
    ok "haproxy starts (master-worker, 4 threads)"
    local scu=(sys curl -sS --max-time 20 --cacert "$pki/ca.pem")

    # --- Termination.
    has "haproxy TLS 1.3 h2" 'proto=TLSv1.3 cipher=TLS_[A-Z0-9_]+ alpn=h2 http=2.0 sni=localhost key=id-ecPublicKey' \
        "$("${scu[@]}" --http2 "https://localhost:$pt/" 2>&1)"
    has "haproxy TLS 1.3 http/1.1" 'proto=TLSv1.3 .* alpn=http/1.1 http=1.1' \
        "$("${scu[@]}" --http1.1 "https://localhost:$pt/" 2>&1)"
    has "haproxy TLS 1.2 h2" 'proto=TLSv1.2 cipher=ECDHE-ECDSA-[A-Z0-9-]+ alpn=h2' \
        "$("${scu[@]}" --http2 --tls-max 1.2 "https://localhost:$pt/" 2>&1)"
    has "haproxy crt-list SNI (alpn of the entry)" 'alpn=http/1.1 http=1.1 sni=sni.test' \
        "$("${scu[@]}" --http2 --resolve "sni.test:$pt:127.0.0.1" "https://sni.test:$pt/" 2>&1)"
    # Settings of a crt-list entry, applied from the ClientHello callback:
    # one dropped would be a client certificate not requested.
    local -a one
    for v in 1.3 1.2; do
        one=("${scu[@]}" -k --http1.1 --tls-max "$v" --resolve "auth.test:$pt:127.0.0.1" "https://auth.test:$pt/")
        out=$("${one[@]}" 2>&1)
        hasnt "haproxy crt-list verify required, TLS $v: no certificate" 'proto=' "$out"
        has "haproxy crt-list verify required, TLS $v: certificate" "proto=TLSv$v .*sni=auth.test" \
            "$("${one[@]}" --cert "$pki/client.pem" --key "$pki/client.key" 2>&1)"
    done
    one=("${scu[@]}" -k --http1.1 --resolve "v13.test:$pt:127.0.0.1" "https://v13.test:$pt/")
    has "haproxy crt-list ssl-min-ver TLSv1.3" 'proto=TLSv1.3 .*sni=v13.test' "$("${one[@]}" 2>&1)"
    hasnt "haproxy crt-list ssl-min-ver TLSv1.3 refuses TLS 1.2" 'proto=' \
        "$("${one[@]}" --tls-max 1.2 2>&1)"
    local rsa=(-tls1_3 -sigalgs rsa_pss_rsae_sha256:rsa_pkcs1_sha256)
    for v in 1.3 1.2; do
        out=$(echo | sc "${rsa[@]}" -verify_return_error -CAfile "$pki/ca.pem" -servername localhost -connect "127.0.0.1:$pt" 2>&1)
        has "haproxy RSA certificate for an RSA-only client, TLS $v" '0 s:.*CN *= *fe-rsa' "$out"
        rsa=(-tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256)
    done
    has "haproxy crt directory SNI" 'cn=sni ' \
        "$("${scu[@]}" --resolve "sni.test:$pd:127.0.0.1" "https://sni.test:$pd/" 2>&1)"
    out=$(echo | sc -tls1_1 -cipher ALL:@SECLEVEL=0 -connect "127.0.0.1:$pt" 2>&1)
    hasnt "haproxy refuses TLS 1.1" 'Protocol *: TLSv1.1.*Cipher *: [A-Z]' "$(tr '\n' ' ' <<< "$out")"
    if [[ $under == opentls ]]; then
        out=$(echo | sc -tls1_2 -cipher ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256 -servername localhost \
            -connect "127.0.0.1:$pt" 2>&1)
        has "haproxy refuses a CBC-only client" 'alert handshake failure' "$out"
        # HAProxy's own default minimum (TLSv1.2), which it sets explicitly.
        has "haproxy TLS 1.2 with the default ssl-min-ver" 'sni=localhost' \
            "$("${scu[@]}" --tls-max 1.2 "https://localhost:$pg/" 2>&1)"
    fi
    for v in 1.3 1.2; do
        resume_check "haproxy (tickets)" "$pt" "$v"
        resume_check "haproxy (shared cache, no tickets)" "$pd" "$v"
    done
    out=$(printf 'GET / HTTP/1.0\r\n\r\n' | sc -quiet -tls1_2 -CAfile "$pki/ca.pem" -sess_in "$work/sess-$pd-1.2.pem" \
        -connect "localhost:$pd" 2> /dev/null)
    has "haproxy reports the resumption (ssl_fc_is_resumed)" 'resumed=1' "$out"

    # --- Fetches.
    has "haproxy digest and hmac converters" \
        "sha=$(printf abc | sha256sum | cut -d' ' -f1 | tr a-f A-F) hmac=$(printf abc | o dgst -sha256 -hmac key -r | cut -d' ' -f1 | tr a-f A-F)" \
        "$("${scu[@]}" "https://localhost:$pt/digest" 2>&1)"
    has "haproxy client hello and session fetches" 'ciphers=C02B(00FF)? names=[^ ]*ECDHE-ECDSA-AES128-GCM-SHA256[^ ]* bits=128/128' \
        "$(printf 'GET /hello HTTP/1.0\r\n\r\n' | sc -quiet -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -servername localhost \
            -connect "127.0.0.1:$pt" 2> /dev/null)"
    # Secret logs: the fetches give the secrets of the client's own log (only
    # compared, never displayed).
    local k
    for v in 1.3 1.2; do
        out=$(printf 'GET /keys HTTP/1.0\r\n\r\n' | sc -quiet -tls${v/./_} -keylogfile "$d/keys.$v" -servername localhost \
            -connect "127.0.0.1:$pt" 2> /dev/null | tr -d '\r' | sed -n 's/^keys=//p')
        IFS=/ read -r -a k <<< "${out,,}"
        if [[ ${#k[1]} != 64 ]]; then
            false
        elif [[ $v == 1.2 ]]; then
            grep -qixF "CLIENT_RANDOM ${k[0]} ${k[2]}" "$d/keys.$v"
        else
            grep -qixF "CLIENT_TRAFFIC_SECRET_0 ${k[0]} ${k[3]}" "$d/keys.$v" \
                && grep -qixF "SERVER_TRAFFIC_SECRET_0 ${k[0]} ${k[4]}" "$d/keys.$v" \
                && grep -qixF "EXPORTER_SECRET ${k[0]} ${k[5]}" "$d/keys.$v"
        fi && ok "haproxy key log fetches TLS $v (same secrets as the client)" \
            || fail "haproxy key log fetches TLS $v (same secrets as the client)" "lengths ${#k[0]} ${#k[1]} ${#k[2]} ${#k[3]} ${#k[4]} ${#k[5]}"
    done

    # --- Mutual TLS.
    x5() { o x509 -in "$1" -noout "${@:2}" | cut -d= -f2 | tr -d :; }
    want="used=1 verify=0 dn=/C=FR/O=integ/CN=good cn=good issuer=integ-ca serial=$(x5 "$d/good.pem" -serial)"
    want+=" sha1=$(x5 "$d/good.pem" -fingerprint -sha1) sig=ecdsa-with-SHA256 key=id-ecPublicKey version=3"
    want+=" from=[0-9]{12}Z to=[0-9]{12}Z der=$(o x509 -in "$d/good.pem" -outform DER | sha256sum | cut -d' ' -f1 | tr a-f A-F)"
    for v in 1.3 1.2; do
        has "haproxy mTLS TLS $v (ssl_c_*)" "$want" \
            "$("${scu[@]}" --tls-max "$v" --cert "$d/good.pem" --key "$d/good.key" "https://localhost:$pm/" 2>&1)"
        hasnt "haproxy mTLS TLS $v refuses a revoked certificate (crl-file)" 'used=' \
            "$("${scu[@]}" --tls-max "$v" --cert "$d/revoked.pem" --key "$d/revoked.key" "https://localhost:$pm/" 2>&1)"
        hasnt "haproxy mTLS TLS $v refuses a client without certificate" 'used=' \
            "$("${scu[@]}" --tls-max "$v" "https://localhost:$pm/" 2>&1)"
    done
    hasnt "haproxy mTLS refuses an unknown CA" 'used=' \
        "$("${scu[@]}" --cert "$pki/unknownca.pem" --key "$pki/unknownca.key" "https://localhost:$pm/" 2>&1)"
    has "haproxy verify optional, no certificate" 'used=0 verify=0' "$("${scu[@]}" "https://localhost:$px/" 2>&1)"
    has "haproxy verify optional, revoked (crt-ignore-err: ssl_c_verify 23)" 'used=1 verify=23' \
        "$("${scu[@]}" --cert "$d/revoked.pem" --key "$d/revoked.key" "https://localhost:$px/" 2>&1)"

    # --- Certificate generated for the SNI, signed by the CA.
    has "haproxy generate-certificates" 'sni=any.example' \
        "$("${scu[@]}" --resolve "any.example:$pg:127.0.0.1" "https://any.example:$pg/" 2>&1)"

    # --- Re-encryption.
    has "haproxy -> HTTPS server TLS 1.3 (verify required, verifyhost)" 'path=/good/x version=TLSv1.3 .*alpn=http/1.1' \
        "$("${scu[@]}" "https://localhost:$pb/good/x" 2>&1)"
    has "haproxy -> HTTPS server TLS 1.2" 'version=TLSv1.2' "$("${scu[@]}" "https://localhost:$pb/tls12/x" 2>&1)"
    has "haproxy -> HTTPS server client certificate" 'client=good' "$("${scu[@]}" "https://localhost:$pb/mutual/x" 2>&1)"
    hasnt "haproxy -> mTLS server without certificate refused" 'path=' "$("${scu[@]}" "https://localhost:$pb/nocert/x" 2>&1)"
    has "haproxy -> untrusted server refused (503)" '^503$' \
        "$("${scu[@]}" -o /dev/null -w '%{http_code}\n' "https://localhost:$pb/untrusted/x" 2>&1)"
    has "haproxy -> wrong server name refused (503)" '^503$' \
        "$("${scu[@]}" -o /dev/null -w '%{http_code}\n' "https://localhost:$pb/wrongname/x" 2>&1)"
    want="len=$(stat -c %s "$work/body.bin") sha256=$(sha256sum "$work/body.bin" | cut -d' ' -f1)"
    for v in --http2 --http1.1; do
        has "haproxy POST 5 MiB through both sides ($v)" "$want" \
            "$("${scu[@]}" "$v" --data-binary "@$work/body.bin" "https://localhost:$pb/good/post" 2>&1)"
    done

    # --- OCSP stapling, SCT list.
    staple() { echo | sc -status -servername localhost -sigalgs ecdsa_secp256r1_sha256 -CAfile "$pki/ca.pem" -connect "127.0.0.1:$pt" "$@" 2>&1; }
    has "haproxy OCSP stapling (.ocsp file)" 'Cert Status: good' "$(staple)"
    has "haproxy OCSP stapling TLS 1.2" 'Cert Status: good' "$(staple -tls1_2)"
    out=$(hap_cli "show ssl ocsp-response")
    has "haproxy show ssl ocsp-response (list)" "Serial Number: $eserial" "$out"
    i=$(sed -n 's/^Certificate ID key : //p' <<< "$out" | head -1)
    has "haproxy show ssl ocsp-response ID" 'OCSP Response Status: successful' "$(hap_cli "show ssl ocsp-response $i")"
    for v in 1_3 1_2; do
        # Dump of the extension received (certificate entry or ServerHello).
        out=$(echo | sc -tls$v -trace -ct -ctlogfile "$d/ctlogs" -servername localhost -sigalgs ecdsa_secp256r1_sha256 \
            -connect "127.0.0.1:$pt" 2>&1 | spy -c 'import re,sys
m=re.search(r"timestamps\(18\), length=[1-9]\d*\n((?: +[0-9a-f]{4} - .*\n)+)", sys.stdin.read())
print("".join(re.sub("[ -]","",l.split(" - ",1)[1].split("   ")[0]) for l in m[1].splitlines()) if m else "absent")')
        [[ $out == "$(od -An -v -tx1 "$d/crt/multi.pem.ecdsa.sctl" | tr -d ' \n')" ]] \
            && ok "haproxy SCT list (.sctl file) TLS ${v/_/.}" || fail "haproxy SCT list (.sctl file) TLS ${v/_/.}" "$out"
    done
    # `update ssl ocsp-response`: responder of the system OpenSSL.
    env -u LD_LIBRARY_PATH openssl ocsp -port "$po" -index "$d/index.txt" -rsigner "$pki/ca.pem" -rkey "$pki/ca.key" \
        -CA "$pki/ca.pem" -ndays 1 > "$d/responder.log" 2>&1 &
    pids+=($!)
    bpids+=($!)
    local before
    before=$(staple | sed -n 's/^ *Produced At: //p')
    sleep 1.1
    out=$(hap_cli "update ssl ocsp-response $d/crt/multi.pem.ecdsa")
    for i in $(seq 40); do
        v=$(staple | sed -n 's/^ *Produced At: //p')
        [[ -n $v && $v != "$before" ]] && break
        sleep 0.1
    done
    [[ -n $v && $v != "$before" ]] && ok "haproxy update ssl ocsp-response (responder queried)" \
        || fail "haproxy update ssl ocsp-response (responder queried)" "$out $(tail -2 "$d/log" | tr '\n' ' ')"

    # --- Hot replacement through the runtime socket.
    served() { echo | sc -servername sni.test -connect "127.0.0.1:$pt" 2> /dev/null | o x509 -noout -serial; }
    before=$(served)
    hap_cli "set ssl cert $d/crt/sni.pem <<
$(cat "$pki/ec.pem" "$pki/sni.key")
" > /dev/null
    out=$(hap_cli "commit ssl cert $d/crt/sni.pem")$(hap_cli "abort ssl cert $d/crt/sni.pem")
    has "haproxy commit ssl cert refuses a key that does not match" "inconsistencies between private key and certificate" "$out"
    out=$(hap_cli "set ssl cert $d/crt/sni.pem <<
$(cat "$d/fe-new.pem" "$d/fe-new.key")
")
    [[ $(served) == "$before" ]] && ok "haproxy set ssl cert: old certificate until the commit" \
        || fail "haproxy set ssl cert: old certificate until the commit" "$out"
    out+=$(hap_cli "commit ssl cert $d/crt/sni.pem")
    [[ $(served) == "$(o x509 -in "$d/fe-new.pem" -noout -serial)" ]] && ok "haproxy commit ssl cert: new certificate served" \
        || fail "haproxy commit ssl cert: new certificate served" "$out"
    want="Serial: $(x5 "$d/fe-new.pem" -serial) .*Subject Alternative Name: DNS:localhost, DNS:hap.test,"
    want+=" .*Algorithm: EC256 .*SHA1 FingerPrint: $(x5 "$d/fe-new.pem" -fingerprint -sha1)"
    has "haproxy show ssl cert" "$want" "$(hap_cli "show ssl cert $d/crt/sni.pem" | tr '\n' ' ')"
    has "haproxy show ssl crl-file" "Serial Number: $rserial" "$(hap_cli "show ssl crl-file $d/crl.pem")"
    has "haproxy show ssl ca-file" 'Subject: /CN=integ-ca' "$(hap_cli "show ssl ca-file $pki/ca.pem")"
    # CRL replaced by an empty one: the revoked client is accepted again.
    printf 'V\t%s\t\t%s\tunknown\t/CN=fe-ec\n' "$until" "$eserial" > "$d/index2.txt"
    sed -i 's/index.txt/index2.txt/' "$d/ca.cnf"
    o ca -config "$d/ca.cnf" -gencrl -cert "$pki/ca.pem" -keyfile "$pki/ca.key" -out "$d/crl2.pem"
    out=$(hap_cli "set ssl crl-file $d/crl.pem <<
$(cat "$d/crl2.pem")
")$(hap_cli "commit ssl crl-file $d/crl.pem")
    has "haproxy commit ssl crl-file (new CRL applied)" 'cn=revoked' \
        "$out $("${scu[@]}" --cert "$d/revoked.pem" --key "$d/revoked.key" "https://localhost:$pm/" 2>&1)"

    # --- Load: new connections, then h2 streams re-encrypted to a server.
    hap_load() { # NAME COUNT CURL-ARGUMENTS
        out=$("${scu[@]}" --max-time 120 -Z -o /dev/null -w '%{http_code}\n' "${@:3}" 2> /dev/null | sort | uniq -c | tr -s ' ')
        [[ $out == " $2 200" ]] && ok "$1" || fail "$1" "$out"
    }
    hap_load "haproxy 3000 connections TLS 1.3, 40 in parallel" 3000 \
        --parallel-max 40 --http1.1 -H 'Connection: close' "https://localhost:$pt/[1-3000]"
    hap_load "haproxy 1000 connections TLS 1.2, 40 in parallel" 1000 \
        --parallel-max 40 --tls-max 1.2 --http1.1 -H 'Connection: close' "https://localhost:$pd/[1-1000]"
    hap_load "haproxy 2000 requests through both sides (h2, 40 in parallel)" 2000 \
        --parallel-max 40 --http2 "https://localhost:$pb/good/[1-2000]"
    kill -0 "$hp" 2> /dev/null && ! grep -qE 'exited with code 1[34][0-9]|signal|BUG|panicked' "$d/log" \
        && ok "haproxy still running, no crash logged" \
        || fail "haproxy still running, no crash logged" "$(grep -E 'exited|signal|BUG|panicked' "$d/log" | head -3 | tr '\n' ' ')"
    for p in "$hp" "${bpids[@]}"; do stop "$p"; done
}

# OpenSSH, "modern profile" (docs/compat-openssl-abi.md, OpenSSH section):
# ssh, sshd (with its sshd-session / sshd-auth and their seccomp sandbox),
# ssh-keygen, ssh-agent, scp, sftp, against the same programs on the system
# OpenSSL, both directions, then both sides under test. Current user, high
# port of 127.0.0.1, own configuration (`-F`), keys, known_hosts and agent
# socket: nothing of ~/.ssh, /etc/ssh or the user's agent is used.
# SSH_BINDIR: directory of the programs under test (default: from PATH).
ssh_profile_kex=mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384
ssh_profile_sig=ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256
ssh_profile_cert=ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com
ssh_profile_cipher=aes256-gcm@openssh.com,aes128-gcm@openssh.com
# ssh_tool SIDE PROGRAM ARGS...: SIDE is `ut` (libraries under test) or `sys`.
ssh_tool() {
    local side=$1 prog=$2 bin
    shift 2
    bin=$(command -v "$prog")
    [[ $side == ut && -n ${SSH_BINDIR:-} ]] && bin=$SSH_BINDIR/$prog
    "$side" timeout 60 "$bin" "$@" < /dev/null
}
# ssh_daemon SIDE LOG PROGRAM ARGS...: background process, its own pid (not
# that of a subshell) in DPID.
ssh_daemon() {
    local side=$1 log=$2 cmd=(env -u LD_LIBRARY_PATH)
    shift 2
    [[ $side == ut ]] && cmd=(env "${utenv[@]}")
    "${cmd[@]}" "$@" > "$log" 2>&1 < /dev/null &
    DPID=$!
    pids+=("$DPID")
}
# sshd_start SIDE NAME [extra configuration lines]: sets SSH_PORT, SSHD_PID.
sshd_start() {
    local side=$1 d=$work/ssh conf=$work/ssh/sshd_$2.conf bin k
    bin=$(command -v sshd)
    [[ $side == ut && -n ${SSH_BINDIR:-} ]] && bin=$SSH_BINDIR/sshd
    SSH_PORT=$(free_port)
    {
        # First value wins: the extra lines come first.
        [[ -n ${3:-} ]] && printf '%s\n' "$3"
        printf '%s\n' "Port $SSH_PORT" "ListenAddress 127.0.0.1" "PidFile none" "UsePAM no" \
            "StrictModes no" "AuthorizedKeysFile $d/authorized_keys" \
            "TrustedUserCAKeys $d/ca.pub" "PasswordAuthentication no" \
            "KbdInteractiveAuthentication no" "PermitUserRC no" "PrintMotd no" \
            "Subsystem sftp internal-sftp" "LogLevel VERBOSE" "KexAlgorithms $ssh_profile_kex" \
            "Ciphers $ssh_profile_cipher" "HostKeyAlgorithms $ssh_profile_sig" \
            "PubkeyAcceptedAlgorithms $ssh_profile_sig,$ssh_profile_cert" \
            "CASignatureAlgorithms $ssh_profile_sig"
        for k in ed25519 p256 p384 rsa; do printf 'HostKey %s\n' "$d/host_$k"; done
    } > "$conf"
    ssh_daemon "$side" "$d/sshd_$2.log" "$bin" -D -e -f "$conf"
    SSHD_PID=$DPID
    wait_port "$SSH_PORT"
}
# ssh_conf PORT [KEY]: client configuration (modern profile) in ssh.conf.
ssh_conf() {
    local d=$work/ssh
    printf '%s\n' "Host *" "Port $1" "User $(id -un)" "IdentityFile $d/${2:-user_ed25519}" \
        "IdentitiesOnly yes" "IdentityAgent none" "BatchMode yes" "StrictHostKeyChecking yes" \
        "UserKnownHostsFile $d/known_hosts" "GlobalKnownHostsFile /dev/null" \
        "UpdateHostKeys no" "ConnectTimeout 15" "PreferredAuthentications publickey" \
        "KexAlgorithms $ssh_profile_kex" "Ciphers $ssh_profile_cipher" \
        "HostKeyAlgorithms $ssh_profile_sig" \
        "PubkeyAcceptedAlgorithms $ssh_profile_sig,$ssh_profile_cert" \
        "CASignatureAlgorithms $ssh_profile_sig" > "$d/ssh.conf"
}
# ssh_run SIDE ARGS...: one connection (options before the command).
ssh_run() {
    local side=$1
    shift
    ssh_tool "$side" ssh -F "$work/ssh/ssh.conf" "$@"
}
# ssh_ok NAME SIDE EXPECTED [options]: a command runs, and the debug output
# shows the EXPECTED negotiation (extended regular expression).
ssh_ok() {
    local name=$1 side=$2 want=$3 out
    shift 3
    out=$(ssh_run "$side" -v "$@" 127.0.0.1 'echo in$((40+2))out' 2>&1)
    if grep -q '^in42out' <<< "$out" && grep -qE "$want" <<< "$out"; then
        ok "$name"
    else
        fail "$name" "$(grep -vE '^debug1|^OpenSSH' <<< "$out" | tail -3 | tr '\n' ' ')"
    fi
}
# ssh_refused NAME SIDE REASON [options]: exit 255 (no signal), nothing
# executed, REASON (extended regular expression) in the output.
ssh_refused() {
    local name=$1 side=$2 want=$3 out rc
    shift 3
    out=$(ssh_run "$side" "$@" 127.0.0.1 'echo in$((40+2))out' 2>&1)
    rc=$?
    if ((rc == 255)) && ! grep -q in42out <<< "$out" && grep -qE "$want" <<< "$out"; then
        ok "$name"
    else
        fail "$name" "exit $rc: $(tail -2 <<< "$out" | tr '\n' ' ')"
    fi
}
# Keys and offline operations of ssh-keygen under test.
ssh_keygen_cases() {
    local d=$work/ssh k opt who other f m out wrong
    kg() { ssh_tool ut ssh-keygen "$@"; }
    skg() { ssh_tool sys ssh-keygen "$@"; }
    for k in "ed25519 -t ed25519" "p256 -t ecdsa -b 256" "p384 -t ecdsa -b 384" "rsa -t rsa -b 3072"; do
        opt=${k#* } k=${k%% *}
        for who in host user; do
            kg -q $opt -N '' -C "$who-$k" -f "$d/${who}_$k" > "$d/kg.log" 2>&1 \
                || fail "ssh-keygen $opt" "$(tail -2 "$d/kg.log")"
        done
        f=$d/user_$k
        [[ -s $f ]] || continue
        [[ $(kg -l -f "$f") == "$(skg -l -f "$f")" && $(skg -y -f "$f") == "$(< "$f.pub")" ]] \
            && ok "ssh-keygen $k: generation, fingerprint (same with the system library)" \
            || fail "ssh-keygen $k: generation, fingerprint"
        # Passphrase: OpenSSH format with AES-256-GCM, then PKCS#8.
        for m in "-Z aes256-gcm@openssh.com" "-m PKCS8"; do
            wrong='incorrect passphrase'
            # OpenTLS rejects a wrong GCM tag at the data step (decisions.md
            # §1.16), before the step ssh-keygen translates into words.
            [[ $under == opentls && $m == -Z* ]] && wrong='error in libcrypto: cipher operation failed'
            cp "$f" "$d/enc"
            chmod 600 "$d/enc"
            if kg -q -p $m -P '' -N 'pass one' -f "$d/enc" > /dev/null 2>&1 \
                && ! grep -q "$(sed -n 3p "$f")" "$d/enc" \
                && [[ $(kg -y -P 'pass one' -f "$d/enc") == "$(cut -d' ' -f1,2 "$f.pub")"* ]] \
                && [[ $(skg -y -P 'pass one' -f "$d/enc") == "$(cut -d' ' -f1,2 "$f.pub")"* ]] \
                && out=$(kg -p $m -P 'pass one' -N 'pass two' -f "$d/enc" 2>&1) \
                && ! out=$(kg -p $m -P 'pass one' -N '' -f "$d/enc" 2>&1) \
                && grep -qE "$wrong" <<< "$out" \
                && kg -q -p $m -P 'pass two' -N '' -f "$d/enc" > /dev/null 2>&1 \
                && [[ $(skg -y -f "$d/enc") == "$(cut -d' ' -f1,2 "$f.pub")"* ]]; then
                ok "ssh-keygen $k: passphrase set, changed, wrong one refused ($m)"
            else
                fail "ssh-keygen $k: passphrase ($m)" "$out"
            fi
        done
        [[ $k == ed25519 ]] && continue
        # Traditional PEM in clear, public key exports and imports.
        cp "$f" "$d/pem"
        chmod 600 "$d/pem"
        kg -q -p -m PEM -P '' -N '' -f "$d/pem" > /dev/null 2>&1
        [[ $(head -1 "$d/pem") =~ (EC|RSA)\ PRIVATE\ KEY && $(skg -y -f "$d/pem") == "$(cut -d' ' -f1,2 "$f.pub")"* ]] \
            && ok "ssh-keygen $k: private key to PEM" || fail "ssh-keygen $k: private key to PEM"
        for m in PKCS8 RFC4716; do
            kg -e -m $m -f "$f.pub" > "$d/exp"
            [[ -s $d/exp ]] && skg -e -m $m -f "$f.pub" | sed 's/@.*//;s/ by .*//' \
                | cmp -s - <(sed 's/@.*//;s/ by .*//' "$d/exp") \
                && [[ $(kg -i -m $m -f "$d/exp") == "$(cut -d' ' -f1,2 "$f.pub")" ]] \
                && ok "ssh-keygen $k: public key to $m and back" \
                || fail "ssh-keygen $k: public key to $m and back"
        done
    done
    # Policy: MD5 and P-521 with OpenTLS; the system library accepts them.
    if [[ $under == opentls ]]; then
        out=$(kg -t ecdsa -b 521 -N '' -f "$d/p521" 2>&1) && fail "ssh-keygen refuses P-521" \
            || { [[ ! -e $d/p521 ]] && ok "ssh-keygen refuses P-521" || fail "ssh-keygen refuses P-521" "$out"; }
        cp "$d/user_p256" "$d/enc"
        chmod 600 "$d/enc"
        out=$(kg -p -m PEM -P '' -N 'pass one' -f "$d/enc" 2>&1) \
            && fail "ssh-keygen refuses legacy PEM encryption (MD5)" \
            || { cmp -s "$d/enc" "$d/user_p256" && ok "ssh-keygen refuses legacy PEM encryption (MD5), key file unchanged" \
                || fail "ssh-keygen refuses legacy PEM encryption (MD5)" "key file modified"; }
        out=$(kg -p -Z aes256-ctr -P '' -N 'pass one' -f "$d/enc" 2>&1) \
            && fail "ssh-keygen refuses aes256-ctr for a key file" \
            || { cmp -s "$d/enc" "$d/user_p256" && ok "ssh-keygen refuses aes256-ctr for a key file, file unchanged" \
                || fail "ssh-keygen refuses aes256-ctr for a key file" "key file modified"; }
    fi
    # Certificates: each CA type, read and checked by the other library.
    kg -q -t ed25519 -N '' -C ca -f "$d/ca" > /dev/null 2>&1
    for k in ca user_p256 user_p384 user_rsa; do
        cp "$d/user_ed25519.pub" "$d/c.pub"
        kg -q -s "$d/$k" -I "id-$k" -n "$(id -un)" -V -1h:+1h "$d/c.pub" > /dev/null 2>&1
        [[ $(skg -L -f "$d/c-cert.pub" 2>&1) == *"Key ID: \"id-$k\""* ]] \
            && ok "ssh-keygen: certificate signed by $k" || fail "ssh-keygen: certificate signed by $k"
        rm -f "$d/c-cert.pub"
    done
    # sshsig: signature and verification crossed between the libraries.
    echo "signed text" > "$d/msg"
    echo "other text" > "$d/msg2"
    for k in ed25519 p256 p384 rsa; do
        f=$d/user_$k
        printf 'me %s\n' "$(cut -d' ' -f1,2 "$f.pub")" > "$d/allowed"
        rm -f "$d/msg.sig"
        out=ok
        for who in kg skg; do
            other=skg
            [[ $who == skg ]] && other=kg
            rm -f "$d/msg.sig"
            $who -q -Y sign -f "$f" -n file "$d/msg" > /dev/null 2>&1
            ssh_verify $other msg || out="$who signature refused by $other"
            ssh_verify $other msg2 && out="$other accepts another text"
        done
        [[ $out == ok ]] && ok "ssh-keygen $k: sshsig signed / verified across the libraries, altered text refused" \
            || fail "ssh-keygen $k: sshsig" "$out"
    done
}
# ssh_verify kg|skg FILE: verifies msg.sig over FILE.
ssh_verify() {
    local d=$work/ssh side=ut bin
    [[ $1 == skg ]] && side=sys
    bin=$(command -v ssh-keygen)
    [[ $side == ut && -n ${SSH_BINDIR:-} ]] && bin=$SSH_BINDIR/ssh-keygen
    "$side" timeout 60 "$bin" -Y verify -f "$d/allowed" -I me -n file -s "$d/msg.sig" \
        < "$d/$2" > /dev/null 2>&1
}
# ssh_matrix CLIENT SERVER LABEL: every algorithm of the profile.
ssh_matrix() {
    local c=$1 s=$2 l=$3 d=$work/ssh k a out p
    sshd_start "$s" "$c$s" || { fail "$l: sshd" "$(tail -2 "$d/sshd_$c$s.log")"; return; }
    p=$SSH_PORT
    ssh_conf "$p"
    for k in ${ssh_profile_kex//,/ }; do
        ssh_ok "$l: $k" "$c" "kex: algorithm: $k" -o "KexAlgorithms=$k"
    done
    for k in ${ssh_profile_cipher//,/ }; do
        ssh_ok "$l: $k" "$c" "server->client cipher: $k" -o "Ciphers=$k"
    done
    for a in ${ssh_profile_sig//,/ }; do
        ssh_ok "$l: host key $a" "$c" "kex: host key algorithm: $a" -o "HostKeyAlgorithms=$a"
    done
    for a in ed25519:ssh-ed25519 p256:ecdsa-sha2-nistp256 p384:ecdsa-sha2-nistp384 \
        rsa:rsa-sha2-256 rsa:rsa-sha2-512; do
        ssh_conf "$p" "user_${a%%:*}"
        ssh_ok "$l: user key ${a#*:}" "$c" 'Authenticated to .* using "publickey"' \
            -o "PubkeyAcceptedAlgorithms=${a#*:}"
    done
    ssh_conf "$p" user_cert
    ssh_ok "$l: user certificate" "$c" 'Server accepts key: .*ED25519-CERT'
    ssh_conf "$p"
    # Files, checksum, rekeying every MiB.
    for a in "scp -q" "scp -O -q" "sftp -q"; do
        rm -f "$d/got"
        if [[ $a == sftp* ]]; then
            printf 'put %s %s\nget %s %s\n' "$work/body.bin" "$d/remote" "$d/remote" "$d/got" > "$d/batch"
            ssh_tool "$c" sftp -q -F "$d/ssh.conf" -o RekeyLimit=1M -S "$(ssh_bin "$c")" \
                -b "$d/batch" 127.0.0.1 > "$d/copy.log" 2>&1
        else
            ssh_tool "$c" $a -F "$d/ssh.conf" -o RekeyLimit=1M -S "$(ssh_bin "$c")" \
                "$work/body.bin" "127.0.0.1:$d/remote" > "$d/copy.log" 2>&1 \
                && ssh_tool "$c" $a -F "$d/ssh.conf" -o RekeyLimit=1M -S "$(ssh_bin "$c")" \
                    "127.0.0.1:$d/remote" "$d/got" >> "$d/copy.log" 2>&1
        fi
        cmp -s "$work/body.bin" "$d/got" && ok "$l: ${a% -q} 5 MiB both ways, same content, rekeying" \
            || fail "$l: ${a% -q} 5 MiB" "$(tail -2 "$d/copy.log")"
        rm -f "$d/remote"
    done
    # One rekey per MiB at most: the data already in flight does not count.
    out=$(ssh_run "$c" -v -o RekeyLimit=1M 127.0.0.1 "cat '$work/body.bin'" 2> "$d/rekey.log" | sha256sum)
    k=$(grep -c 'SSH2_MSG_NEWKEYS received' "$d/rekey.log")
    [[ $out == "$(sha256sum < "$work/body.bin")" ]] && ((k >= 3)) \
        && ok "$l: rekeying during a transfer (at least 2 rekeys)" \
        || fail "$l: rekeying" "$k key exchanges, checksum $out"
    # Refusals.
    ssh_refused "$l: unknown host key refused" "$c" 'Host key verification failed' \
        -o "UserKnownHostsFile=/dev/null"
    ssh_refused "$l: changed host key refused" "$c" 'Host key verification failed' \
        -o "UserKnownHostsFile=$d/known_wrong" -o HostKeyAlgorithms=ssh-ed25519
    ssh_conf "$p" ca
    ssh_refused "$l: wrong user key refused" "$c" 'Permission denied'
    ssh_conf "$p"
    grep -qE 'killed|signal|sandbox' "$d/sshd_$c$s.log" \
        && fail "$l: sandboxed sshd-auth" "$(grep -E 'killed|signal|sandbox' "$d/sshd_$c$s.log" | head -2)" \
        || ok "$l: no process killed by the seccomp sandbox"
    stop "$SSHD_PID"
}
# ssh_bin SIDE: path of the ssh program (for scp / sftp).
ssh_bin() {
    [[ $1 == ut && -n ${SSH_BINDIR:-} ]] && echo "$SSH_BINDIR/ssh" || command -v ssh
}
# Agent under test: keys added, listed, used to sign, removed.
ssh_agent_cases() {
    local d=$work/ssh bin k out pid
    bin=$(command -v ssh-agent)
    [[ -n ${SSH_BINDIR:-} ]] && bin=$SSH_BINDIR/ssh-agent
    ssh_daemon ut "$d/agent.log" "$bin" -D -a "$d/agent"
    pid=$DPID
    for k in $(seq 50); do [[ -S $d/agent ]] && break; sleep 0.05; done
    sa() { # SIDE ARGS...: ssh-add on this agent
        local side=$1 b
        shift
        b=$(command -v ssh-add)
        [[ $side == ut && -n ${SSH_BINDIR:-} ]] && b=$SSH_BINDIR/ssh-add
        "$side" SSH_AUTH_SOCK="$d/agent" timeout 30 "$b" "$@" < /dev/null 2>&1
    }
    # ssh-agent keeps its keys encrypted in memory with raw AES-256-CTR
    # (sshkey_shield_private), refused by OpenTLS: no key can be added.
    out=$(sa ut "$d/user_ed25519")
    if [[ $under == opentls && $(sa sys -l) == *"no identities"* ]]; then
        gap "ssh-agent" "in-memory key shielding needs raw AES-256-CTR, refused (CLAUDE.md §0.2): $(tail -1 <<< "$out")"
        kill -0 "$pid" && ok "ssh-agent without AES-CTR: key refused, not kept in clear, agent alive" \
            || fail "ssh-agent without AES-CTR: agent alive"
        stop "$pid"
        return
    fi
    for k in ed25519 p256 p384 rsa; do
        sa ut -q "$d/user_$k" > /dev/null
        out=$(sa sys -T "$d/user_$k.pub") && ok "ssh-agent: signature with $k, verified by the system library" \
            || fail "ssh-agent: signature with $k" "$out"
        sa ut -T "$d/user_$k.pub" > /dev/null || fail "ssh-add -T $k under test"
    done
    [[ $(sa sys -l | wc -l) == 4 ]] && ok "ssh-agent: 4 keys listed" || fail "ssh-agent: list" "$(sa sys -l)"
    sa ut -q -D > /dev/null
    [[ $(sa sys -l) == *"no identities"* ]] && ok "ssh-agent: keys removed" || fail "ssh-agent: keys removed"
    stop "$pid"
}
# Algorithms outside the profile, offered alone by both ends: with OpenTLS,
# clean failure; with the system OpenSSL, success (validates the case).
ssh_refusal_cases() {
    local d=$work/ssh c s a name opts all want
    local -A label=([ut]="ssh under test" [sys]="system ssh")
    all="KexAlgorithms $ssh_profile_kex,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group-exchange-sha256
Ciphers $ssh_profile_cipher,chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr
MACs hmac-sha2-256,umac-64@openssh.com,umac-128-etm@openssh.com"
    for a in "ut sys" "sys ut"; do
        c=${a% *} s=${a#* }
        [[ $s == ut && -n $ssh_server_gap ]] && continue
        sshd_start "$s" "refuse_$s" "$all" || { fail "sshd (permissive)" "$(tail -2 "$d/sshd_refuse_$s.log")"; continue; }
        ssh_conf "$SSH_PORT"
        for name in kex:diffie-hellman-group14-sha256 kex:diffie-hellman-group16-sha512 \
            kex:diffie-hellman-group-exchange-sha256 cipher:chacha20-poly1305@openssh.com \
            cipher:aes256-ctr mac:umac-64@openssh.com mac:umac-128-etm@openssh.com; do
            case $name in
                kex:*) opts=(-o "KexAlgorithms=${name#*:}") ;;
                cipher:*) opts=(-o "Ciphers=${name#*:}" -o MACs=hmac-sha2-256) ;;
                mac:*) opts=(-o Ciphers=aes128-ctr -o "MACs=${name#*:}") ;;
            esac
            if [[ $under == system ]]; then
                ssh_ok "${label[$c]} -> ${s/ut/tested} sshd: ${name#*:}" "$c" "${name#*:}" "${opts[@]}"
            else
                want='error in libcrypto|memory allocation failed|invalid argument|Connection (closed|reset)|Broken pipe'
                ssh_refused "${label[$c]} -> ${s/ut/tested} sshd: ${name#*:} alone refused, clean failure" \
                    "$c" "$want" "${opts[@]}"
            fi
        done
        if [[ -z ${ssh_transport_gap:-} ]]; then
            ssh_ok "${label[$c]} -> ${s/ut/tested} sshd: profile still accepted afterwards" "$c" 'Authenticated to'
        elif kill -0 "$SSHD_PID" 2> /dev/null; then
            ok "${s/ut/tested} sshd: sshd still running after the refusals"
        else
            fail "${s/ut/tested} sshd: sshd still running after the refusals"
        fi
        grep -qE 'killed|signal' "$d/sshd_refuse_$s.log" \
            && fail "${s/ut/tested} sshd: no crash" "$(grep -E 'killed|signal' "$d/sshd_refuse_$s.log" | head -2)"
        stop "$SSHD_PID"
    done
}
ssh_cases() {
    local b d=$work/ssh k out dir
    # Never the user's agent, never a graphical passphrase prompt.
    unset SSH_AUTH_SOCK SSH_AGENT_PID
    export SSH_ASKPASS_REQUIRE=never
    for b in ssh sshd ssh-keygen ssh-agent ssh-add scp sftp; do
        have "$b" || { skip "OpenSSH" "$b is not installed"; return; }
    done
    dir=${SSH_BINDIR:-}
    for b in ssh sshd; do
        k=${dir:+$dir/$b}
        k=${k:-$(command -v $b)}
        can_load "$b" "$(readlink -f "$(command -v $b)")" "$k" -V || return
    done
    b=$(command -v ssh-keygen)
    can_load ssh-keygen "$b" "${dir:+$dir/}$(basename "$b")" -l -f /dev/null || return
    mkdir -p -m 700 "$d"
    ssh_keygen_cases
    for k in ed25519 p256 p384 rsa; do
        [[ -s $d/host_$k && -s $d/user_$k ]] || { fail "OpenSSH test keys"; return; }
        printf '[127.0.0.1]:* %s\n' "$(cut -d' ' -f1,2 "$d/host_$k.pub")"
    done > "$d/known_hosts"
    printf '[127.0.0.1]:* %s\n' "$(cut -d' ' -f1,2 "$d/user_ed25519.pub")" > "$d/known_wrong"
    cat "$d"/user_{ed25519,p256,p384,rsa}.pub > "$d/authorized_keys"
    # Certificate of a key absent from authorized_keys.
    ssh_tool ut ssh-keygen -q -t ed25519 -N '' -C cert -f "$d/user_cert" > /dev/null 2>&1
    ssh_tool ut ssh-keygen -q -s "$d/ca" -I login -n "$(id -un)" -V -1h:+1h "$d/user_cert.pub" > /dev/null 2>&1
    ssh_agent_cases
    # Fedora's ssh and sshd derive every session key with EVP_KDF "SSHKDF",
    # removed from OpenTLS (decisions.md §1.12): no transport until this is
    # decided otherwise. The failure must be clean.
    ssh_transport_gap=
    if [[ $under == opentls ]]; then
        sshd_start sys probe || { fail "sshd (system)" "$(tail -2 "$d/sshd_probe.log")"; return; }
        ssh_conf "$SSH_PORT"
        out=$(ssh_run ut 127.0.0.1 'echo in$((40+2))out' 2>&1)
        k=$?
        stop "$SSHD_PID"
        if [[ $out != *in42out* ]]; then
            ssh_transport_gap=1
            ((k == 255)) && ok "ssh without SSHKDF: clean failure, nothing sent" \
                || fail "ssh without SSHKDF: clean failure" "exit $k: $out"
            gap "OpenSSH transport" "EVP_KDF SSHKDF refused (decisions.md §1.12): $(tail -1 <<< "$out")"
        fi
    fi
    # sshd shields its host keys like ssh-agent.
    ssh_server_gap=
    if ! sshd_start ut hostkeys; then
        if [[ $under == opentls ]] && grep -q 'no hostkeys available' "$d/sshd_hostkeys.log" \
            && ! kill -0 "$SSHD_PID" 2> /dev/null; then
            ssh_server_gap=1
            gap "sshd" "host keys not loaded: in-memory shielding needs raw AES-256-CTR, refused (CLAUDE.md §0.2)"
            ok "sshd without AES-CTR: refuses to start, no port opened"
        else
            fail "sshd" "$(tail -2 "$d/sshd_hostkeys.log")"
            return
        fi
    fi
    stop "$SSHD_PID"
    [[ -z $ssh_transport_gap ]] && ssh_matrix ut sys "ssh -> system sshd"
    if [[ -z $ssh_transport_gap && -z $ssh_server_gap ]]; then
        ssh_matrix sys ut "system ssh -> sshd"
        ssh_matrix ut ut "ssh -> sshd"
    fi
    ssh_refusal_cases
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
for g in curl python server nginx lighttpd httpd haproxy postgres valkey ssh other online; do
    [[ -z ${INTEG_ONLY:-} || " $INTEG_ONLY " == *" $g "* ]] && "${g}_cases"
done

echo "# $nok ok, $nfail FAIL, $ngap GAP, $nskip skip"
((nfail == 0)) || exit 1
((strict && ngap)) && exit 1
exit 0
