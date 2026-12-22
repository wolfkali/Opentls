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
#         listed); its cases are skipped. Known coverage gaps do not fail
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
# (groups to run: curl python server nginx lighttpd httpd other online),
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
for g in curl python server nginx lighttpd httpd other online; do
    [[ -z ${INTEG_ONLY:-} || " $INTEG_ONLY " == *" $g "* ]] && "${g}_cases"
done

echo "# $nok ok, $nfail FAIL, $ngap GAP, $nskip skip"
((nfail == 0)) || exit 1
((strict && ngap)) && exit 1
exit 0
