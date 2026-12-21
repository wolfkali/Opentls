# RPM packaging of OpenTLS (docs/packaging.md, decisions.md §1.28: options
# A + B). Built by scripts/build-packages.sh from the reproducible release
# build (scripts/build-release.sh): this spec compiles nothing, it only lays
# out the staged artefacts. Required defines:
#   opentls_version  version of the workspace Cargo.toml
#   stagedir         staging directory prepared by scripts/build-packages.sh

%global privlibdir %{_libdir}/opentls
# The artefacts come from the release build: no debuginfo subpackage.
%global debug_package %{nil}
# Never advertise libcrypto.so.4 / libssl.so.4: the OpenTLS copies live in a
# private directory and must not satisfy the dependencies of other packages
# on the system OpenSSL (coexistence, CLAUDE.md §1). Symmetrically, the
# dependency of the private libssl.so.4 on libcrypto.so.4 is met by the
# private libcrypto.so.4, not by openssl-libs.
%global __provides_exclude_from ^%{privlibdir}/.*$
%global __requires_exclude ^lib(crypto|ssl)\\.so\\.4.*$

Name:           opentls
Version:        %{opentls_version}
Release:        1%{?dist}
Summary:        Rust implementation of OpenSSL cryptography, PKI and TLS
License:        Apache-2.0
ExclusiveArch:  x86_64

%description
OpenTLS is a modular Rust implementation of the cryptography, PKI, TLS and
command-line functions of OpenSSL. This package ships the opentls command,
and OpenSSL 4.0 compatible libcrypto.so.4 and libssl.so.4 in the private
directory %{privlibdir}. The system OpenSSL is never replaced: no loader
configuration is installed, and a program runs on OpenTLS only on request,
through the opentls-run launcher.

%package devel
Summary:        Files for building programs against the OpenTLS libraries
Requires:       %{name}%{?_isa} = %{version}-%{release}
# OpenTLS ships no headers: it implements the OpenSSL 4.0 ABI, whose headers
# come from the system OpenSSL development package.
Requires:       openssl-devel >= 1:4.0
Requires:       pkgconfig

%description devel
pkg-config file (opentls.pc) and development symlinks libcrypto.so and
libssl.so in %{privlibdir}, for programs linked with a RUNPATH on the
OpenTLS libraries (pkg-config --cflags --libs opentls). Headers are the
OpenSSL 4.0 headers of openssl-devel.

%prep
cp -p %{stagedir}/LICENSE %{stagedir}/README.md %{stagedir}/packaging.md .

%build
# Nothing to build: see scripts/build-release.sh.

%install
install -D -p -m 0755 %{stagedir}/opentls %{buildroot}%{_bindir}/opentls
install -D -p -m 0755 %{stagedir}/opentls-run %{buildroot}%{_bindir}/opentls-run
install -D -p -m 0755 %{stagedir}/libcrypto.so.4 %{buildroot}%{privlibdir}/libcrypto.so.4
install -D -p -m 0755 %{stagedir}/libssl.so.4 %{buildroot}%{privlibdir}/libssl.so.4
ln -s libcrypto.so.4 %{buildroot}%{privlibdir}/libcrypto.so
ln -s libssl.so.4 %{buildroot}%{privlibdir}/libssl.so
install -D -p -m 0644 %{stagedir}/opentls.pc %{buildroot}%{_libdir}/pkgconfig/opentls.pc

# Maintainer scripts: nothing to do. The private directory is not known to
# ldconfig (no /etc/ld.so.conf.d entry), so no ldconfig call is needed, and
# the system OpenSSL is never touched. Kept explicit and idempotent.
%post
exit 0

%preun
exit 0

%files
%license LICENSE
%doc README.md packaging.md
%{_bindir}/opentls
%{_bindir}/opentls-run
%dir %{privlibdir}
%{privlibdir}/libcrypto.so.4
%{privlibdir}/libssl.so.4

%files devel
%{privlibdir}/libcrypto.so
%{privlibdir}/libssl.so
%{_libdir}/pkgconfig/opentls.pc

%changelog
* Mon Dec 21 2026 OpenTLS contributors - 0.1.0-1
- First package: opentls, opentls-run, private libcrypto.so.4 / libssl.so.4
  (options A + B of docs/packaging.md).
