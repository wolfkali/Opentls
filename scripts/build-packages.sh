#!/usr/bin/env bash
# Builds the OpenTLS packages (docs/packaging.md, decisions.md §1.28,
# options A + B) from the reproducible release build:
#
#   target/packages/opentls-<version>-1.<dist>.x86_64.rpm         main package
#   target/packages/opentls-devel-<version>-1.<dist>.x86_64.rpm   option B
#   target/packages/opentls_<version>_amd64.deb                   main package
#   target/packages/opentls-dev_<version>_amd64.deb               option B
#
# Layout: /usr/bin/opentls, /usr/bin/opentls-run, libcrypto.so.4,
# libssl.so.4, libopentls.so.0 (C ABI of the native API, decisions.md §1.34)
# and its Python module python/opentls/ in the private directory
# /usr/lib64/opentls (Debian: /usr/lib/x86_64-linux-gnu/opentls);
# development symlinks, include/opentls.h and opentls.pc in the -devel / -dev
# package. No ld.so.conf.d entry, no ldconfig call.
#
# Tools: rpmbuild and dpkg-deb (no network, no fakeroot: dpkg-deb
# --root-owner-group). SOURCE_DATE_EPOCH (default: last commit date) fixes
# every timestamp, so two runs on the same toolchain give identical files.
#
# Usage: scripts/build-packages.sh [--no-build] [--rpm-only | --deb-only]
#   --no-build  reuse target/reproducible/opentls/ (skip build-release.sh)
#
# OPENTLS_PGO=1 (opt-in, default off) packages the profile-guided build of
# scripts/build-pgo.sh ($PGO_DIR/optimized/opentls/, default target/pgo)
# instead of the reproducible one; OPENTLS_PGO_PROFILE=FILE.profdata pins
# the profile (--profile), which is what makes a PGO package rebuildable bit
# for bit (docs/packaging.md §9). With --no-build, the existing PGO output
# is reused.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD

build=1
want_rpm=1
want_deb=1
for arg in "$@"; do
    case "$arg" in
        --no-build) build=0 ;;
        --rpm-only) want_deb=0 ;;
        --deb-only) want_rpm=0 ;;
        *) echo "usage: $0 [--no-build] [--rpm-only | --deb-only]" >&2; exit 2 ;;
    esac
done

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
export LC_ALL=C
export TZ=UTC
umask 022

# Version of the workspace (section [workspace.package] of Cargo.toml).
version=$(awk '
    /^\[/ { in_pkg = ($0 == "[workspace.package]") }
    in_pkg && /^version[[:space:]]*=/ { gsub(/.*=[[:space:]]*"|".*/, ""); print; exit }
' Cargo.toml)
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "error: cannot read the workspace version from Cargo.toml" >&2
    exit 1
fi

if [ "${OPENTLS_PGO:-0}" = 1 ]; then
    pgo_args=()
    if [ -n "${OPENTLS_PGO_PROFILE:-}" ]; then
        pgo_args=(--profile "$OPENTLS_PGO_PROFILE")
    fi
    if [ "$build" = 1 ]; then
        scripts/build-pgo.sh "${pgo_args[@]}"
    fi
    artefacts="${PGO_DIR:-target/pgo}/optimized/opentls"
    build_kind="profile-guided (PGO) release build"
else
    if [ "$build" = 1 ]; then
        scripts/build-release.sh
    fi
    artefacts="${CARGO_TARGET_DIR:-target/reproducible}/opentls"
    build_kind="reproducible release build"
fi
for f in opentls libcrypto.so.4 libssl.so.4 libopentls.so.0 include/opentls.h; do
    if [ ! -f "$artefacts/$f" ]; then
        echo "error: $artefacts/$f missing (run scripts/build-release.sh, or scripts/build-pgo.sh with OPENTLS_PGO=1)" >&2
        exit 1
    fi
done

work="$root/target/packaging"
out="$root/target/packages"
rm -rf "$work"
mkdir -p "$work" "$out"

# Stage the artefacts once, stripped (the release build keeps line tables;
# strip output is deterministic).
stage_common() { # $1 = directory, $2 = private library directory
    local d=$1 privlibdir=$2
    mkdir -p "$d"
    install -p -m 0755 "$artefacts/opentls" "$d/opentls"
    install -p -m 0755 "$artefacts/libcrypto.so.4" "$d/libcrypto.so.4"
    install -p -m 0755 "$artefacts/libssl.so.4" "$d/libssl.so.4"
    install -p -m 0755 "$artefacts/libopentls.so.0" "$d/libopentls.so.0"
    install -p -m 0644 "$artefacts/include/opentls.h" "$d/opentls.h"
    install -p -m 0644 bindings/python/opentls/__init__.py "$d/opentls_python_init.py"
    strip --strip-unneeded "$d/opentls" "$d/libcrypto.so.4" "$d/libssl.so.4" "$d/libopentls.so.0"
    sed "s|@PRIVLIBDIR@|$privlibdir|g" packaging/opentls-run.in > "$d/opentls-run"
    chmod 0755 "$d/opentls-run"
    sed -e "s|@PRIVLIBDIR@|$privlibdir|g" -e "s|@VERSION@|$version|g" \
        packaging/opentls.pc.in > "$d/opentls.pc"
    install -p -m 0644 LICENSE README.md docs/packaging.md "$d/"
    find "$d" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
}

# ---------------------------------------------------------------- RPM
if [ "$want_rpm" = 1 ]; then
    command -v rpmbuild >/dev/null || { echo "error: rpmbuild not found" >&2; exit 1; }
    stage="$work/rpm-stage"
    stage_common "$stage" /usr/lib64/opentls
    top="$work/rpmbuild"
    mkdir -p "$top"/{BUILD,RPMS,SRPMS,SOURCES,SPECS}
    rpmbuild -bb --quiet \
        --define "_topdir $top" \
        --define "opentls_version $version" \
        --define "stagedir $stage" \
        --define "source_date_epoch_from_changelog 0" \
        --define "use_source_date_epoch_as_buildtime 1" \
        --define "clamp_mtime_to_source_date_epoch 1" \
        --define "_buildhost reproducible" \
        packaging/rpm/opentls.spec
    find "$top/RPMS" -name '*.rpm' -exec cp -p {} "$out/" \;
fi

# ---------------------------------------------------------------- DEB
if [ "$want_deb" = 1 ]; then
    command -v dpkg-deb >/dev/null || { echo "error: dpkg-deb not found" >&2; exit 1; }
    privlibdir=/usr/lib/x86_64-linux-gnu/opentls
    stage="$work/deb-stage"
    stage_common "$stage" "$privlibdir"

    # Minimum glibc: highest GLIBC_x.y symbol version needed by the binaries.
    glibc=$(objdump -T "$stage/opentls" "$stage/libcrypto.so.4" "$stage/libssl.so.4" "$stage/libopentls.so.0" \
        | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/GLIBC_//' | sort -u -V | tail -n 1)
    depends="libc6 (>= $glibc), libgcc-s1"

    doc_files() { # $1 = package root, $2 = package name
        local d="$1/usr/share/doc/$2"
        mkdir -p "$d"
        install -p -m 0644 packaging/deb/copyright "$d/copyright"
        {
            echo "$2 ($version) unstable; urgency=medium"
            echo
            echo "  * Package built from the $build_kind."
            echo
            echo " -- OpenTLS contributors <opentls@localhost>  $(date -u -d "@$SOURCE_DATE_EPOCH" -R)"
        } | gzip -9n > "$d/changelog.gz"
    }

    finish_deb() { # $1 = package root, $2 = control template, $3 = .deb name
        local r=$1
        local size
        size=$(du -sk --apparent-size --exclude=DEBIAN "$r" | cut -f1)
        mkdir -p "$r/DEBIAN"
        sed -e "s|@VERSION@|$version|g" -e "s|@PRIVLIBDIR@|$privlibdir|g" \
            -e "s|@INSTALLED_SIZE@|$size|g" -e "s|@DEPENDS@|$depends|g" \
            "$2" > "$r/DEBIAN/control"
        (cd "$r" && find . -path ./DEBIAN -prune -o -type f -print | sed 's|^\./||' \
            | sort | xargs -r md5sum) > "$r/DEBIAN/md5sums"
        chmod 0644 "$r/DEBIAN/control" "$r/DEBIAN/md5sums"
        find "$r" -type d -exec chmod 0755 {} +
        find "$r" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
        dpkg-deb --root-owner-group -Zxz --build "$r" "$out/$3" >/dev/null
    }

    # opentls
    r="$work/deb-opentls"
    install -D -p -m 0755 "$stage/opentls" "$r/usr/bin/opentls"
    install -D -p -m 0755 "$stage/opentls-run" "$r/usr/bin/opentls-run"
    install -D -p -m 0644 "$stage/libcrypto.so.4" "$r$privlibdir/libcrypto.so.4"
    install -D -p -m 0644 "$stage/libssl.so.4" "$r$privlibdir/libssl.so.4"
    install -D -p -m 0644 "$stage/libopentls.so.0" "$r$privlibdir/libopentls.so.0"
    install -D -p -m 0644 "$stage/opentls_python_init.py" "$r$privlibdir/python/opentls/__init__.py"
    doc_files "$r" opentls
    install -D -p -m 0755 packaging/deb/postinst "$r/DEBIAN/postinst"
    install -D -p -m 0755 packaging/deb/prerm "$r/DEBIAN/prerm"
    finish_deb "$r" packaging/deb/control.in "opentls_${version}_amd64.deb"

    # opentls-dev
    r="$work/deb-opentls-dev"
    mkdir -p "$r$privlibdir"
    ln -s libcrypto.so.4 "$r$privlibdir/libcrypto.so"
    ln -s libssl.so.4 "$r$privlibdir/libssl.so"
    ln -s libopentls.so.0 "$r$privlibdir/libopentls.so"
    install -D -p -m 0644 "$stage/opentls.h" "$r$privlibdir/include/opentls.h"
    install -D -p -m 0644 "$stage/opentls.pc" "$r/usr/lib/x86_64-linux-gnu/pkgconfig/opentls.pc"
    doc_files "$r" opentls-dev
    finish_deb "$r" packaging/deb/control-dev.in "opentls-dev_${version}_amd64.deb"
fi

(cd "$out" && sha256sum -- *.rpm *.deb 2>/dev/null) || true
