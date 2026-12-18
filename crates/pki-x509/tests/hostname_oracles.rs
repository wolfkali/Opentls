//! Certificate-level identity checks (`check_dns`, `check_email`,
//! `check_ip`) compared with `openssl x509 -checkhost / -checkemail /
//! -checkip` on generated certificates, and the RFC 9525 deviations
//! (no `commonName` fallback, no partial wildcard) asserted explicitly.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{openssl, openssl_available, temp_file};
use pki_x509::X509;
use pki_x509::hostname::{self, FLAG_NO_WILDCARDS};

/// Self-signed certificate with subject `subj` and extensions `exts`.
fn cert(subj: &str, exts: &[&str]) -> PathBuf {
    let k = temp_file(
        "hkey",
        &openssl(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ],
            b"",
        ),
    );
    let cfg = format!(
        "[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=CA:FALSE\n{}\n",
        exts.join("\n")
    );
    let cfg = temp_file("hcfg", cfg.as_bytes());
    let pem = openssl(
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            k.to_str().unwrap(),
            "-subj",
            subj,
            "-days",
            "30",
            "-config",
            cfg.to_str().unwrap(),
            "-extensions",
            "v3",
        ],
        b"",
    );
    temp_file("hcert", &pem)
}

/// OpenSSL's verdict for `-check<what> value`.
fn theirs(c: &Path, what: &str, value: &str) -> bool {
    let o = Command::new("openssl")
        .args(["x509", "-noout", "-in", c.to_str().unwrap()])
        .arg(format!("-check{what}"))
        .arg(value)
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("match certificate"), "{out}");
    !out.contains("NOT match")
}

fn load(c: &Path) -> X509 {
    X509::from_pem(&std::fs::read(c).unwrap()).unwrap()
}

#[test]
fn identity_checks_match_openssl() {
    if !openssl_available() {
        return;
    }
    let c = cert(
        "/CN=ignored.example",
        &[
            "subjectAltName=DNS:www.example.com,DNS:*.wild.example,DNS:xn--bcher-kva.example,email:User@Example.org,IP:192.0.2.7,IP:2001:db8::1",
        ],
    );
    let x = load(&c);
    let cc = x.cert().unwrap();
    for host in [
        "www.example.com",
        "WWW.EXAMPLE.COM",
        "example.com",
        "a.wild.example",
        "a.b.wild.example",
        "wild.example",
        "xn--bcher-kva.example",
        ".example.com",
        "ignored.example",
        "other.example",
    ] {
        assert_eq!(
            hostname::check_dns(&cc, host.as_bytes(), 0).is_some(),
            theirs(&c, "host", host),
            "host {host}"
        );
    }
    for email in [
        "User@Example.org",
        "User@example.ORG",
        "user@Example.org",
        "x@Example.org",
    ] {
        assert_eq!(
            hostname::check_email(&cc, email.as_bytes()),
            theirs(&c, "email", email),
            "email {email}"
        );
    }
    for ip in ["192.0.2.7", "192.0.2.8", "2001:db8::1", "2001:db8::2"] {
        let raw = hostname::parse_ip(ip.as_bytes()).unwrap();
        assert_eq!(
            hostname::check_ip(&cc, &raw),
            theirs(&c, "ip", ip),
            "ip {ip}"
        );
    }
    // No wildcard flag.
    assert!(hostname::check_dns(&cc, b"a.wild.example", FLAG_NO_WILDCARDS).is_none());
}

/// RFC 9525 deviations: OpenSSL falls back to the subject (`CN`,
/// `emailAddress`) when there is no SAN of the requested type and accepts
/// partial wildcards; OpenTLS does neither.
#[test]
fn rfc9525_deviations() {
    if !openssl_available() {
        return;
    }
    // No SAN at all: CN / emailAddress fallback in OpenSSL only.
    let c = cert("/CN=host.example/emailAddress=a@b.example", &[]);
    let cc = load(&c);
    let cc = cc.cert().unwrap();
    assert!(theirs(&c, "host", "host.example"));
    assert!(hostname::check_dns(&cc, b"host.example", 0).is_none());
    assert!(theirs(&c, "email", "a@b.example"));
    assert!(!hostname::check_email(&cc, b"a@b.example"));
    // SAN without dNSName: CN fallback in OpenSSL only.
    let c = cert("/CN=host.example", &["subjectAltName=IP:192.0.2.1"]);
    let cc = load(&c);
    let cc = cc.cert().unwrap();
    assert!(theirs(&c, "host", "host.example"));
    assert!(hostname::check_dns(&cc, b"host.example", 0).is_none());
    // Partial wildcard.
    let c = cert("/CN=x", &["subjectAltName=DNS:f*.example.com"]);
    let cc = load(&c);
    let cc = cc.cert().unwrap();
    assert!(theirs(&c, "host", "foo.example.com"));
    assert!(hostname::check_dns(&cc, b"foo.example.com", 0).is_none());
}
