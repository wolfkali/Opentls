#!/usr/bin/env bash
# Installs the OpenTLS packages of target/packages/ (scripts/build-packages.sh)
# in clean podman containers and checks the coexistence rules of
# docs/packaging.md (decisions.md §1.28, CLAUDE.md §1):
#
#   - the system OpenSSL is untouched: same file hashes, `openssl version`
#     works, `ldd curl` still resolves to the system libraries, no
#     ld.so.conf.d entry, nothing in the ldconfig cache;
#   - `opentls version` works;
#   - `opentls-run` makes a program load the private OpenTLS libraries
#     (`ldd` under the launcher, `LD_DEBUG=libs`);
#   - option B: a C program built with `pkg-config opentls` gets a RUNPATH
#     and runs on OpenTLS without LD_LIBRARY_PATH;
#   - reinstalling is harmless (idempotent maintainer scripts);
#   - removal leaves nothing behind (file-system snapshot before / after).
#
# Fedora (rpm) and Debian (deb) images are pulled from the registries; the
# prerequisites (curl, openssl, gcc, pkgconf, OpenSSL headers) are installed
# from the distribution mirrors BEFORE the "before" snapshot.
#
# Usage: scripts/package-test.sh [rpm|deb|all]
#   FEDORA_IMAGE (default registry.fedoraproject.org/fedora:45)
#   DEBIAN_IMAGE (default docker.io/library/debian:trixie)
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
what=${1:-all}
fedora_image=${FEDORA_IMAGE:-registry.fedoraproject.org/fedora:45}
debian_image=${DEBIAN_IMAGE:-docker.io/library/debian:trixie}
pkgdir="$root/target/packages"
version=$(awk '
    /^\[/ { in_pkg = ($0 == "[workspace.package]") }
    in_pkg && /^version[[:space:]]*=/ { gsub(/.*=[[:space:]]*"|".*/, ""); print; exit }
' Cargo.toml)

command -v podman >/dev/null || { echo "error: podman not found" >&2; exit 1; }

# Checks shared by both distributions, run inside the container.
# Variables set by the caller: PRIV (private directory), SYSLIBS (system
# libcrypto / libssl paths), INSTALL, REINSTALL, REMOVE (shell commands),
# VERSION.
common_checks='
set -eu
fail() { echo "FAIL: $*"; exit 1; }
ok() { echo "ok: $*"; }
snapshot() {
    find /usr /etc /opt -xdev \( -path /etc/ld.so.cache -o -path "/etc/dnf/*" \
        -o -path "/etc/apt/*" -o -path /usr/lib/sysimage \) -prune -o -print 2>/dev/null | sort
}
hashes() { sha256sum $SYSLIBS "$(command -v openssl)"; }
# Library resolution of a program, without the (randomised) load addresses.
resolved() { ldd "$1" | grep -E "lib(ssl|crypto)" | sed "s/ (0x[0-9a-f]*)//"; }

echo "== system before installation"
openssl version
snapshot > /tmp/before.list
hashes > /tmp/before.sha
resolved "$(command -v curl)" > /tmp/before.ldd
cat /tmp/before.ldd

echo "== install"
eval "$INSTALL"

echo "== checks"
v=$(opentls version) || fail "opentls version"
[ "$v" = "OpenTLS $VERSION" ] || fail "opentls version printed: $v"
ok "opentls version: $v"
[ -f "$PRIV/libcrypto.so.4" ] && [ -f "$PRIV/libssl.so.4" ] || fail "libraries not in $PRIV"
ok "libraries in $PRIV"
if grep -rqs opentls /etc/ld.so.conf /etc/ld.so.conf.d; then fail "loader configuration mentions opentls"; fi
ok "no ld.so.conf.d entry"
ldconfig
if ldconfig -p | grep -q opentls; then fail "opentls in the ldconfig cache"; fi
ok "not in the ldconfig cache (even after running ldconfig)"
sha256sum -c --quiet /tmp/before.sha || fail "system OpenSSL files changed"
ok "system OpenSSL files unchanged"
openssl version >/dev/null || fail "openssl version"
ok "openssl version: $(openssl version)"
resolved "$(command -v curl)" > /tmp/after.ldd
diff /tmp/before.ldd /tmp/after.ldd || fail "curl no longer resolves to the system OpenSSL"
if grep -q opentls /tmp/after.ldd; then fail "curl resolves to OpenTLS"; fi
ok "curl still on the system OpenSSL"
[ "$(opentls-run sh -c "echo \$LD_LIBRARY_PATH")" = "$PRIV" ] || fail "opentls-run LD_LIBRARY_PATH"
[ "$(LD_LIBRARY_PATH=/x opentls-run sh -c "echo \$LD_LIBRARY_PATH")" = "$PRIV:/x" ] || fail "opentls-run keeps LD_LIBRARY_PATH"
if opentls-run >/dev/null 2>&1; then fail "opentls-run without command succeeded"; fi
ok "opentls-run environment"

echo "== option B: program built with pkg-config opentls"
cat > /tmp/t.c <<EOF
#include <stdio.h>
#include <openssl/crypto.h>
#include <openssl/ssl.h>
int main(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
    if (ctx == NULL)
        return 1;
    SSL_CTX_free(ctx);
    return 0;
}
EOF
cc -O2 -o /tmp/t /tmp/t.c $(pkg-config --cflags --libs opentls)
readelf -d /tmp/t | grep -E "RUNPATH|NEEDED"
readelf -d /tmp/t | grep -q "RUNPATH.*$PRIV" || fail "no RUNPATH on $PRIV"
ldd /tmp/t | grep -E "lib(ssl|crypto)"
ldd /tmp/t | grep -q "libssl.so.4 => $PRIV/libssl.so.4" || fail "libssl not resolved in $PRIV"
ldd /tmp/t | grep -q "libcrypto.so.4 => $PRIV/libcrypto.so.4" || fail "libcrypto not resolved in $PRIV"
LD_DEBUG=libs /tmp/t > /tmp/t.out 2> /tmp/t.debug || fail "option B program failed: $(cat /tmp/t.out)"
grep -q "calling init: $PRIV/libcrypto.so.4" /tmp/t.debug || fail "LD_DEBUG: OpenTLS libcrypto not initialised"
ok "option B program runs on OpenTLS: $(cat /tmp/t.out)"
# The same program, built against the system library, switched by opentls-run.
cc -O2 -o /tmp/s /tmp/t.c -lssl -lcrypto
if [ -n "${SYSTEM_SONAME_IS_4-}" ]; then
    ldd /tmp/s | grep -q "$PRIV" && fail "system build resolves to OpenTLS without opentls-run"
    opentls-run ldd /tmp/s | grep -q "libcrypto.so.4 => $PRIV/libcrypto.so.4" || fail "opentls-run ldd"
    LD_DEBUG=libs opentls-run /tmp/s > /tmp/s.out 2> /tmp/s.debug || fail "opentls-run program failed"
    grep -q "calling init: $PRIV/libcrypto.so.4" /tmp/s.debug || fail "LD_DEBUG: OpenTLS libcrypto not loaded under opentls-run"
    ok "option A: system-linked program runs on OpenTLS under opentls-run: $(cat /tmp/s.out)"
    opentls-run ldd "$(command -v curl)" | grep -E "lib(ssl|crypto)"
    opentls-run ldd "$(command -v curl)" | grep -q "libssl.so.4 => $PRIV/libssl.so.4" || fail "opentls-run ldd curl"
    ok "option A: curl resolves to OpenTLS under opentls-run"
    if opentls-run curl --version >/dev/null 2>&1; then
        echo "info: opentls-run curl --version: runs"
    else
        echo "info: opentls-run curl --version: does not run yet (missing symbols, decisions.md §1.28)"
    fi
else
    echo "info: system soname is not libssl.so.4 ($(ldd /tmp/s | grep -o "libssl.so.[0-9]*" | head -n 1)): opentls-run cannot switch system-linked programs"
    opentls-run /tmp/s >/dev/null || fail "system-linked program broken under opentls-run"
    ok "opentls-run harmless for programs on another soname"
fi

echo "== reinstall (idempotent maintainer scripts)"
eval "$REINSTALL"
opentls version >/dev/null || fail "opentls after reinstall"
sha256sum -c --quiet /tmp/before.sha || fail "system OpenSSL files changed after reinstall"
ok "reinstall"

echo "== remove"
rm -f /tmp/t /tmp/s
eval "$REMOVE"
[ ! -e "$PRIV" ] || fail "$PRIV left behind"
snapshot > /tmp/after.list
diff /tmp/before.list /tmp/after.list || fail "files left behind or removed"
sha256sum -c --quiet /tmp/before.sha || fail "system OpenSSL files changed after removal"
resolved "$(command -v curl)" | diff /tmp/before.ldd - || fail "curl after removal"
openssl version >/dev/null || fail "openssl after removal"
ok "removal leaves nothing behind, system OpenSSL intact"
echo "PASS"
'

run_rpm() {
    local main devel
    main=$(ls "$pkgdir"/opentls-"$version"-*.x86_64.rpm 2>/dev/null | head -n 1)
    devel=$(ls "$pkgdir"/opentls-devel-"$version"-*.x86_64.rpm 2>/dev/null | head -n 1)
    [ -n "$main" ] && [ -n "$devel" ] || { echo "error: rpm packages missing (scripts/build-packages.sh)" >&2; return 1; }
    echo "### Fedora: $fedora_image"
    podman run --rm -i -v "$pkgdir:/pkgs:ro,Z" \
        -e PRIV=/usr/lib64/opentls \
        -e SYSLIBS="/usr/lib64/libcrypto.so.4 /usr/lib64/libssl.so.4" \
        -e SYSTEM_SONAME_IS_4=1 \
        -e VERSION="$version" \
        -e INSTALL="rpm -i --nosignature /pkgs/$(basename "$main") /pkgs/$(basename "$devel")" \
        -e REINSTALL="rpm -U --nosignature --replacepkgs /pkgs/$(basename "$main") /pkgs/$(basename "$devel")" \
        -e REMOVE="rpm -e opentls-devel opentls" \
        "$fedora_image" bash -c "
            set -e
            dnf -y -q install openssl curl gcc pkgconf-pkg-config openssl-devel binutils findutils diffutils >/dev/null 2>&1
            rpm -qa 'openssl*'
            $common_checks"
}

run_deb() {
    local main dev
    main="$pkgdir/opentls_${version}_amd64.deb"
    dev="$pkgdir/opentls-dev_${version}_amd64.deb"
    [ -f "$main" ] && [ -f "$dev" ] || { echo "error: deb packages missing (scripts/build-packages.sh)" >&2; return 1; }
    echo "### Debian: $debian_image"
    podman run --rm -i -v "$pkgdir:/pkgs:ro,Z" \
        -e PRIV=/usr/lib/x86_64-linux-gnu/opentls \
        -e VERSION="$version" \
        -e INSTALL="dpkg -i /pkgs/$(basename "$main") /pkgs/$(basename "$dev")" \
        -e REINSTALL="dpkg -i /pkgs/$(basename "$main") /pkgs/$(basename "$dev")" \
        -e REMOVE="dpkg --purge opentls-dev opentls" \
        -e DEBIAN_FRONTEND=noninteractive \
        "$debian_image" bash -c "
            set -e
            apt-get -qq update >/dev/null
            apt-get -qq install -y --no-install-recommends openssl curl gcc libc6-dev pkgconf libssl-dev binutils >/dev/null
            dpkg -l 'libssl*' 'openssl' | grep ^ii
            export SYSLIBS=\"\$(ls /usr/lib/x86_64-linux-gnu/libssl.so.* /usr/lib/x86_64-linux-gnu/libcrypto.so.* | tr '\n' ' ')\"
            if [ -e /usr/lib/x86_64-linux-gnu/libssl.so.4 ]; then export SYSTEM_SONAME_IS_4=1; fi
            $common_checks"
}

status=0
case "$what" in
    rpm) run_rpm || status=1 ;;
    deb) run_deb || status=1 ;;
    all) run_rpm || status=1; run_deb || status=1 ;;
    *) echo "usage: $0 [rpm|deb|all]" >&2; exit 2 ;;
esac
if [ "$status" = 0 ]; then echo "package-test: all PASS"; else echo "package-test: FAILED"; fi
exit "$status"
