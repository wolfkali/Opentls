//! Differential CRL tests against `openssl` 4.x:
//!
//! - parsing and printing: `crl -text` (default and `-nameopt multiline`),
//!   `-hash`, `-fingerprint`, CRL number, on `openssl ca` CRLs (reasons,
//!   hold, invalidity date, full or relative IDP, `onlyContains…`, empty
//!   CRL, delta CRL, various signers);
//! - revocation during verification: full output of
//!   `openssl verify -crl_check` (stdout, stderr, exit code) compared with
//!   the one rebuilt from [`pki_x509::verify`]: revoked or not, missing CRL,
//!   `-crl_check_all`, dates, signature, `keyUsage` without `cRLSign`,
//!   scope, delta CRL and `removeFromCRL`, critical extension, `CAfile`,
//!   `CApath`, CRL issuer outside the chain (`-extended_crl`, nested path).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{openssl, openssl_available, temp_file};
use formats_store::der::Time;
use pki_x509::display::{self, flags};
use pki_x509::verify::{self, TrustStore, VerifyError, VerifyEvent, VerifyParams};
use pki_x509::{Crl, X509};

/// EC P-256 key.
fn ec() -> PathBuf {
    let pem = openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ],
        b"",
    );
    temp_file("ckey", &pem)
}

/// Any key.
fn key(alg: &[&str]) -> PathBuf {
    let pem = openssl(&[&["genpkey"][..], alg].concat(), b"");
    temp_file("ckey", &pem)
}

/// Extensions file.
fn extfile(exts: &[&str]) -> PathBuf {
    temp_file("cext", (exts.join("\n") + "\n").as_bytes())
}

/// Self-signed root.
fn root(subj: &str, k: &Path, exts: &[&str]) -> PathBuf {
    let cfg = format!(
        "[req]\ndistinguished_name=dn\n[dn]\n[v3]\n{}\n",
        exts.join("\n")
    );
    let cfg = temp_file("ccfg", cfg.as_bytes());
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
            "3650",
            "-set_serial",
            "1",
            "-config",
            cfg.to_str().unwrap(),
            "-extensions",
            "v3",
        ],
        b"",
    );
    temp_file("croot", &pem)
}

/// Certificate issued by `ca`.
fn issue(subj: &str, k: &Path, ca: &Path, cak: &Path, serial: u32, exts: &[&str]) -> PathBuf {
    let cfg = temp_file("cc", b"[req]\ndistinguished_name=dn\n[dn]\n");
    let csr = openssl(
        &[
            "req",
            "-new",
            "-key",
            k.to_str().unwrap(),
            "-subj",
            subj,
            "-config",
            cfg.to_str().unwrap(),
        ],
        b"",
    );
    let csr = temp_file("ccsr", &csr);
    let ext = extfile(exts);
    let pem = openssl(
        &[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca.to_str().unwrap(),
            "-CAkey",
            cak.to_str().unwrap(),
            "-set_serial",
            &serial.to_string(),
            "-days",
            "365",
            "-extfile",
            ext.to_str().unwrap(),
        ],
        b"",
    );
    temp_file("ccert", &pem)
}

/// CA extensions.
const CA_EXT: &[&str] = &[
    "basicConstraints=critical,CA:TRUE",
    "keyUsage=critical,keyCertSign,cRLSign",
    "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid",
];

/// Leaf extensions.
const LEAF_EXT: &[&str] = &[
    "basicConstraints=CA:FALSE",
    "keyUsage=critical,digitalSignature",
    "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid",
];

/// Authority managed by `openssl ca` (revocation database, CRL numbers).
struct Ca {
    /// Database directory.
    dir: PathBuf,
    /// Certificate.
    cert: PathBuf,
    /// Key.
    key: PathBuf,
}

impl Ca {
    /// New database for the certificate / key pair.
    fn new(cert: &Path, key: &Path) -> Self {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "opentls-crl-ca-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.txt"), b"").unwrap();
        std::fs::write(dir.join("crlnumber"), b"1000\n").unwrap();
        Self {
            dir,
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
        }
    }

    /// `ca` configuration with the `crl_ext` CRL extension section.
    fn config(&self, crl_ext: &[&str]) -> PathBuf {
        let d = self.dir.to_str().unwrap();
        let mut c = format!(
            "[ca]\ndefault_ca=d\n[d]\ndatabase={d}/index.txt\ncrlnumber={d}/crlnumber\ndefault_md=sha256\ndefault_crl_days=30\n"
        );
        if !crl_ext.is_empty() {
            c.push_str("crl_extensions=crl_ext\n[crl_ext]\n");
            c.push_str(&crl_ext.join("\n"));
            c.push('\n');
        }
        temp_file("cacfg", c.as_bytes())
    }

    /// Revokes `cert` with options `opts` (`-crl_reason …`).
    fn revoke(&self, cert: &Path, opts: &[&str]) {
        let cfg = self.config(&[]);
        let mut a = vec![
            "ca",
            "-config",
            cfg.to_str().unwrap(),
            "-keyfile",
            self.key.to_str().unwrap(),
            "-cert",
            self.cert.to_str().unwrap(),
            "-revoke",
            cert.to_str().unwrap(),
        ];
        a.extend_from_slice(opts);
        openssl(&a, b"");
    }

    /// Issues a CRL (`crl_ext`: extensions; `dates`: lastUpdate / nextUpdate
    /// `YYYYMMDDHHMMSSZ`).
    fn gencrl(&self, crl_ext: &[&str], dates: Option<(&str, &str)>) -> PathBuf {
        let cfg = self.config(crl_ext);
        let out = temp_file("crl", b"");
        let mut a = vec![
            "ca",
            "-config",
            cfg.to_str().unwrap(),
            "-keyfile",
            self.key.to_str().unwrap(),
            "-cert",
            self.cert.to_str().unwrap(),
            "-gencrl",
            "-out",
            out.to_str().unwrap(),
        ];
        if let Some((l, n)) = dates {
            a.extend(["-crl_lastupdate", l, "-crl_nextupdate", n]);
        }
        openssl(&a, b"");
        out
    }
}

/// Compares two texts, printing the first differing line.
fn same_text(ours: &[u8], theirs: &[u8], what: &str) {
    let o = String::from_utf8_lossy(ours);
    let t = String::from_utf8_lossy(theirs);
    if o != t {
        for (i, (a, b)) in o.lines().zip(t.lines()).enumerate() {
            assert_eq!(a, b, "{what}: line {}", i + 1);
        }
        assert_eq!(o, t, "{what}");
    }
}

/// Compares `crl -text`, `-hash`, `-fingerprint` and the CRL number.
fn check_crl_print(path: &Path, what: &str) {
    let pem = std::fs::read(path).unwrap();
    let crl = Crl::from_pem(&pem).unwrap();
    let c = crl.crl().unwrap();
    let p = path.to_str().unwrap();
    same_text(
        &display::crl_text(&c, flags::DEFAULT).unwrap(),
        &openssl(&["crl", "-in", p, "-noout", "-text"], b""),
        what,
    );
    same_text(
        &display::crl_text(&c, flags::MULTILINE).unwrap(),
        &openssl(
            &["crl", "-in", p, "-noout", "-text", "-nameopt", "multiline"],
            b"",
        ),
        &format!("{what} multiline"),
    );
    let fp: Vec<String> = c
        .fingerprint_sha1()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let ours = format!(
        "issuer name hash={:08x}\nSHA1 Fingerprint={}\n",
        display::name_hash(&c.issuer).unwrap(),
        fp.join(":")
    );
    same_text(
        ours.as_bytes(),
        &openssl(&["crl", "-in", p, "-noout", "-hash", "-fingerprint"], b""),
        &format!("{what} hash"),
    );
    assert_eq!(Crl::from_der(crl.der().to_vec()).unwrap(), crl);
}

#[test]
fn crl_parsing_and_text() {
    if !openssl_available() {
        return;
    }
    for alg in [
        &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"][..],
        &["-algorithm", "RSA"],
        &["-algorithm", "RSA-PSS"],
        &["-algorithm", "ED25519"],
        &["-algorithm", "ML-DSA-44"],
    ] {
        let k = key(alg);
        let cert = root("/C=FR/O=Org/CN=CRL CA", &k, CA_EXT);
        let ca = Ca::new(&cert, &k);
        let what = format!("{alg:?}");
        // Empty CRL, without extensions (v1).
        check_crl_print(&ca.gencrl(&[], None), &format!("{what} empty"));
        // Various entries.
        let lk = ec();
        for (i, opts) in [
            &["-crl_reason", "keyCompromise"][..],
            &["-crl_hold", "holdInstructionCallIssuer"],
            &["-crl_compromise", "20260101000000Z"],
            &["-crl_CA_compromise", "20250601120000Z"],
            &["-crl_reason", "superseded"],
            &[],
        ]
        .iter()
        .enumerate()
        {
            let leaf = issue(
                &format!("/CN=l{i}"),
                &lk,
                &cert,
                &k,
                0x100 + i as u32,
                LEAF_EXT,
            );
            ca.revoke(&leaf, opts);
        }
        let exts: [&[&str]; 5] = [
            &["authorityKeyIdentifier=keyid:always"],
            &[
                "authorityKeyIdentifier=keyid:always,issuer:always",
                "issuingDistributionPoint=critical,@idp1",
                "[idp1]",
                "fullname=URI:http://crl.example/ca.crl,URI:ldap://crl.example/",
                "onlyuser=TRUE",
                "onlysomereasons=keyCompromise,superseded",
            ],
            &[
                "issuingDistributionPoint=critical,@idp2",
                "[idp2]",
                "onlyCA=TRUE",
                "relativename=rel",
                "[rel]",
                "CN=Partition 1",
            ],
            &[
                "issuerAltName=DNS:crl.example",
                "freshestCRL=URI:http://crl.example/delta.crl",
            ],
            &["1.2.3.4=critical,DER:0500"],
        ];
        for (i, e) in exts.iter().enumerate() {
            check_crl_print(&ca.gencrl(e, None), &format!("{what} extensions {i}"));
        }
    }
}

#[test]
fn delta_crl_text() {
    if !openssl_available() {
        return;
    }
    let k = ec();
    let cert = root("/CN=Delta CA", &k, CA_EXT);
    let ca = Ca::new(&cert, &k);
    let lk = ec();
    let l1 = issue("/CN=a", &lk, &cert, &k, 1, LEAF_EXT);
    ca.revoke(&l1, &["-crl_reason", "keyCompromise"]);
    let base = ca.gencrl(&[], Some(("20260101000000Z", "20270101000000Z")));
    let l2 = issue("/CN=b", &lk, &cert, &k, 2, LEAF_EXT);
    ca.revoke(&l2, &["-crl_reason", "cessationOfOperation"]);
    let newer = ca.gencrl(&[], Some(("20260201000000Z", "20270101000000Z")));
    let delta = temp_file("cdelta", b"");
    openssl(
        &[
            "crl",
            "-sha256",
            "-in",
            base.to_str().unwrap(),
            "-gendelta",
            newer.to_str().unwrap(),
            "-key",
            k.to_str().unwrap(),
            "-out",
            delta.to_str().unwrap(),
        ],
        b"",
    );
    check_crl_print(&delta, "delta");
    let d = Crl::from_pem(&std::fs::read(&delta).unwrap()).unwrap();
    assert!(d.crl().unwrap().base_crl_number.is_some());
}

#[test]
fn malformed_crls_are_refused() {
    if !openssl_available() {
        return;
    }
    let k = ec();
    let cert = root("/CN=CA", &k, CA_EXT);
    let ca = Ca::new(&cert, &k);
    let crl =
        Crl::from_pem(&std::fs::read(ca.gencrl(&["authorityKeyIdentifier=keyid"], None)).unwrap())
            .unwrap();
    let der = crl.der();
    for n in 0..der.len() {
        assert!(Crl::from_der(der[..n].to_vec()).is_err(), "truncation {n}");
    }
    let mut extra = der.to_vec();
    extra.push(0);
    assert!(Crl::from_der(extra).is_err());
    // Signature: valid, then tampered.
    let key = X509::from_pem(&std::fs::read(&cert).unwrap())
        .unwrap()
        .cert()
        .unwrap()
        .public_key()
        .unwrap();
    crl.crl().unwrap().verify_signature(&key).unwrap();
    let mut bad = der.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(Crl::from_der(bad).map_or(true, |c| c.crl().unwrap().verify_signature(&key).is_err()));
}

// ---------------------------------------------------------------------
// Revocation during verification.

/// Errors tolerated by the `apps/verify.c` callback.
fn tolerated(e: VerifyError) -> bool {
    matches!(
        e,
        VerifyError::NO_EXPLICIT_POLICY
            | VerifyError::CERT_HAS_EXPIRED
            | VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT
            | VerifyError::INVALID_CA
            | VerifyError::INVALID_NON_CA
            | VerifyError::PATH_LENGTH_EXCEEDED
            | VerifyError::CRL_HAS_EXPIRED
            | VerifyError::CRL_NOT_YET_VALID
            | VerifyError::UNHANDLED_CRITICAL_EXTENSION
            | VerifyError::INVALID_PURPOSE
    )
}

/// Scenario.
#[derive(Default)]
struct Case<'a> {
    /// `-CAfile`.
    cafile: Vec<&'a Path>,
    /// `-CApath`.
    capath: Option<PathBuf>,
    /// `-untrusted`.
    untrusted: Vec<&'a Path>,
    /// `-CRLfile`.
    crlfile: Vec<&'a Path>,
    /// OpenSSL options.
    opts: Vec<&'a str>,
    /// Equivalent parameters.
    params: VerifyParams,
}

/// Concatenates files.
fn bundle(files: &[&Path]) -> PathBuf {
    let mut all = Vec::new();
    for f in files {
        all.extend(std::fs::read(f).unwrap());
    }
    temp_file("cbundle", &all)
}

/// OpenSSL error-stack line.
fn is_err_stack_line(l: &str) -> bool {
    let mut parts = l.splitn(3, ':');
    matches!(
        (parts.next(), parts.next()),
        (Some(t), Some("error")) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit())
    )
}

/// Output of `openssl verify`.
fn theirs(case: &Case<'_>, leaf: &Path) -> (String, String, i32) {
    let mut args: Vec<String> = ["verify", "-no-CAfile", "-no-CApath", "-no-CAstore"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if !case.cafile.is_empty() {
        args.push("-CAfile".into());
        args.push(bundle(&case.cafile).to_str().unwrap().into());
    }
    if let Some(d) = &case.capath {
        args.push("-CApath".into());
        args.push(d.to_str().unwrap().into());
    }
    if !case.untrusted.is_empty() {
        args.push("-untrusted".into());
        args.push(bundle(&case.untrusted).to_str().unwrap().into());
    }
    if !case.crlfile.is_empty() {
        args.push("-CRLfile".into());
        args.push(bundle(&case.crlfile).to_str().unwrap().into());
    }
    args.extend(case.opts.iter().map(|s| (*s).to_owned()));
    args.push(leaf.to_str().unwrap().into());
    let o = Command::new("openssl").args(&args).output().unwrap();
    let stderr: String = String::from_utf8_lossy(&o.stderr)
        .lines()
        .filter(|l| !is_err_stack_line(l))
        .map(|l| format!("{l}\n"))
        .collect();
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr,
        o.status.code().unwrap_or(-1),
    )
}

/// Rebuilt output.
fn ours(case: &Case<'_>, leaf: &Path) -> (String, String, i32) {
    let mut store = TrustStore::new();
    for f in &case.cafile {
        store.load_file(f).unwrap();
    }
    if let Some(d) = &case.capath {
        store.add_dir(d);
    }
    let mut untrusted = Vec::new();
    for f in &case.untrusted {
        untrusted.extend(X509::all_from_pem(&std::fs::read(f).unwrap()).unwrap());
    }
    let mut params = case.params.clone();
    for f in &case.crlfile {
        params
            .crls
            .extend(Crl::all_from_pem(&std::fs::read(f).unwrap()).unwrap());
    }
    let x = X509::from_pem(&std::fs::read(leaf).unwrap()).unwrap();
    let mut err = String::new();
    let mut cb = |e: &VerifyEvent<'_>| -> bool {
        if !e.ok {
            if let Some(c) = e.cert {
                let n = display::name_print(&c.cert().unwrap().subject, 0, flags::DEFAULT).unwrap();
                err.push_str(&String::from_utf8_lossy(&n));
                err.push('\n');
            }
            err.push_str(&format!(
                "{}error {} at {} depth lookup: {}\n",
                if e.crl_path { "[CRL path] " } else { "" },
                e.error.0,
                e.depth,
                e.error
            ));
            return tolerated(e.error);
        }
        true
    };
    let res = verify::verify_with_callback(&x, &untrusted, &store, &params, &mut cb);
    let name = leaf.to_str().unwrap();
    if res.is_valid() {
        (format!("{name}: OK\n"), err, 0)
    } else {
        err.push_str(&format!("error {name}: verification failed\n"));
        (String::new(), err, 2)
    }
}

/// Compares the two outputs.
fn same(case: &Case<'_>, leaf: &Path, what: &str) {
    let t = theirs(case, leaf);
    let o = ours(case, leaf);
    assert_eq!(o.1, t.1, "{what}: stderr");
    assert_eq!(o.0, t.0, "{what}: stdout");
    assert_eq!(o.2, t.2, "{what}: code");
}

/// `-crl_check` options (and equivalent).
fn crl_check<'a>(mut c: Case<'a>, all: bool) -> Case<'a> {
    c.opts
        .push(if all { "-crl_check_all" } else { "-crl_check" });
    c.params.flags.crl_check = true;
    c.params.flags.crl_check_all = all;
    c
}

#[test]
fn revocation_checks() {
    if !openssl_available() {
        return;
    }
    let rk = ec();
    let root_c = root("/CN=Root", &rk, CA_EXT);
    let root_ca = Ca::new(&root_c, &rk);
    let ik = ec();
    let int = issue("/CN=Int", &ik, &root_c, &rk, 2, CA_EXT);
    let int_ca = Ca::new(&int, &ik);
    let lk = ec();
    let good = issue("/CN=good", &lk, &int, &ik, 10, LEAF_EXT);
    let bad = issue("/CN=bad", &lk, &int, &ik, 11, LEAF_EXT);
    int_ca.revoke(&bad, &["-crl_reason", "keyCompromise"]);
    let int_crl = int_ca.gencrl(&["authorityKeyIdentifier=keyid"], None);
    let root_crl = root_ca.gencrl(&["authorityKeyIdentifier=keyid"], None);

    for (leaf, label) in [(&good, "not revoked"), (&bad, "revoked")] {
        for all in [false, true] {
            let c = crl_check(
                Case {
                    cafile: vec![&root_c],
                    untrusted: vec![&int],
                    crlfile: vec![&int_crl, &root_crl],
                    ..Case::default()
                },
                all,
            );
            same(&c, leaf, &format!("{label} (all {all})"));
            // CRL in the CAfile.
            let c = crl_check(
                Case {
                    cafile: vec![&root_c, &int_crl, &root_crl],
                    untrusted: vec![&int],
                    ..Case::default()
                },
                all,
            );
            same(&c, leaf, &format!("{label} CAfile (all {all})"));
        }
    }
    // Missing CRL: for the leaf, then for the intermediate.
    same(
        &crl_check(
            Case {
                cafile: vec![&root_c],
                untrusted: vec![&int],
                ..Case::default()
            },
            false,
        ),
        &good,
        "missing CRL",
    );
    same(
        &crl_check(
            Case {
                cafile: vec![&root_c],
                untrusted: vec![&int],
                crlfile: vec![&int_crl],
                ..Case::default()
            },
            true,
        ),
        &good,
        "root CRL missing",
    );
    // Intermediate revoked by the root.
    root_ca.revoke(&int, &["-crl_reason", "CACompromise"]);
    let root_crl2 = root_ca.gencrl(&["authorityKeyIdentifier=keyid"], None);
    same(
        &crl_check(
            Case {
                cafile: vec![&root_c],
                untrusted: vec![&int],
                crlfile: vec![&int_crl, &root_crl2],
                ..Case::default()
            },
            true,
        ),
        &good,
        "intermediate revoked",
    );
    // CRL dates.
    let old = int_ca.gencrl(
        &["authorityKeyIdentifier=keyid"],
        Some(("20200101000000Z", "20200201000000Z")),
    );
    let future = int_ca.gencrl(
        &["authorityKeyIdentifier=keyid"],
        Some(("20990101000000Z", "20990201000000Z")),
    );
    for (crl, label) in [(&old, "expired CRL"), (&future, "CRL not yet valid")] {
        same(
            &crl_check(
                Case {
                    cafile: vec![&root_c],
                    untrusted: vec![&int],
                    crlfile: vec![crl],
                    ..Case::default()
                },
                false,
            ),
            &bad,
            label,
        );
        let mut c = crl_check(
            Case {
                cafile: vec![&root_c],
                untrusted: vec![&int],
                crlfile: vec![crl, &int_crl],
                ..Case::default()
            },
            false,
        );
        same(&c, &good, &format!("{label} and valid CRL"));
        c.opts.extend(["-attime", "1580515200"]);
        c.params.time = Some(Time::from_unix(1_580_515_200).unwrap());
        same(&c, &good, &format!("{label} attime"));
    }
    // Unknown critical extension and scope.
    for (exts, label) in [
        (
            &["authorityKeyIdentifier=keyid", "1.2.3.4=critical,DER:0500"][..],
            "unknown critical",
        ),
        (
            &[
                "authorityKeyIdentifier=keyid",
                "issuingDistributionPoint=critical,@idp",
                "[idp]",
                "onlyCA=TRUE",
            ],
            "onlyCA",
        ),
        (
            &[
                "authorityKeyIdentifier=keyid",
                "issuingDistributionPoint=critical,@idp",
                "[idp]",
                "fullname=URI:http://other.example/x.crl",
            ],
            "different distribution point",
        ),
    ] {
        let crl = int_ca.gencrl(exts, None);
        for ignore in [false, true] {
            let mut c = crl_check(
                Case {
                    cafile: vec![&root_c],
                    untrusted: vec![&int],
                    crlfile: vec![&crl],
                    ..Case::default()
                },
                false,
            );
            if ignore {
                c.opts.push("-ignore_critical");
                c.params.flags.ignore_critical = true;
            }
            same(&c, &bad, &format!("{label} (ignore {ignore})"));
        }
    }
    // Distribution points in the certificate.
    let dp_leaf = issue(
        "/CN=dp",
        &lk,
        &int,
        &ik,
        12,
        &[
            "basicConstraints=CA:FALSE",
            "authorityKeyIdentifier=keyid",
            "crlDistributionPoints=URI:http://crl.example/int.crl",
        ],
    );
    int_ca.revoke(&dp_leaf, &["-crl_reason", "affiliationChanged"]);
    for (exts, label) in [
        (&["authorityKeyIdentifier=keyid"][..], "CRLDP without IDP"),
        (
            &[
                "authorityKeyIdentifier=keyid",
                "issuingDistributionPoint=critical,@idp",
                "[idp]",
                "fullname=URI:http://crl.example/int.crl",
            ],
            "CRLDP = IDP",
        ),
        (
            &[
                "authorityKeyIdentifier=keyid",
                "issuingDistributionPoint=critical,@idp",
                "[idp]",
                "fullname=URI:http://crl.example/autre.crl",
            ],
            "CRLDP ≠ IDP",
        ),
    ] {
        let crl = int_ca.gencrl(exts, None);
        same(
            &crl_check(
                Case {
                    cafile: vec![&root_c],
                    untrusted: vec![&int],
                    crlfile: vec![&crl],
                    ..Case::default()
                },
                false,
            ),
            &dp_leaf,
            label,
        );
    }
    // Tampered CRL signature (`crl -badsig`).
    let forged = temp_file("cforged", b"");
    openssl(
        &[
            "crl",
            "-in",
            int_crl.to_str().unwrap(),
            "-badsig",
            "-out",
            forged.to_str().unwrap(),
        ],
        b"",
    );
    same(
        &crl_check(
            Case {
                cafile: vec![&root_c],
                untrusted: vec![&int],
                crlfile: vec![&forged],
                ..Case::default()
            },
            false,
        ),
        &good,
        "forged CRL",
    );
    // CA without cRLSign.
    let nk = ec();
    let nosign = issue(
        "/CN=NoSign",
        &nk,
        &root_c,
        &rk,
        3,
        &[
            "basicConstraints=critical,CA:TRUE",
            "keyUsage=critical,keyCertSign",
            "subjectKeyIdentifier=hash",
            "authorityKeyIdentifier=keyid",
        ],
    );
    let nleaf = issue("/CN=n", &lk, &nosign, &nk, 20, LEAF_EXT);
    let ncrl = Ca::new(&nosign, &nk).gencrl(&["authorityKeyIdentifier=keyid"], None);
    same(
        &crl_check(
            Case {
                cafile: vec![&root_c],
                untrusted: vec![&nosign],
                crlfile: vec![&ncrl],
                ..Case::default()
            },
            false,
        ),
        &nleaf,
        "without cRLSign",
    );
    // CApath with a hashed CRL.
    let dir = std::env::temp_dir().join(format!("opentls-crl-capath-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(&root_c, dir.join("root.pem")).unwrap();
    std::fs::copy(&int_crl, dir.join("int.crl.pem")).unwrap();
    openssl(&["rehash", dir.to_str().unwrap()], b"");
    same(
        &crl_check(
            Case {
                capath: Some(dir),
                untrusted: vec![&int],
                ..Case::default()
            },
            false,
        ),
        &bad,
        "CApath",
    );
}

#[test]
fn delta_crls() {
    if !openssl_available() {
        return;
    }
    let rk = ec();
    let root_c = root("/CN=Root", &rk, CA_EXT);
    let ca = Ca::new(&root_c, &rk);
    let lk = ec();
    let fresh = [
        "basicConstraints=CA:FALSE",
        "authorityKeyIdentifier=keyid",
        "freshestCRL=URI:http://crl.example/delta.crl",
    ];
    let held = issue("/CN=held", &lk, &root_c, &rk, 1, &fresh);
    let late = issue("/CN=late", &lk, &root_c, &rk, 2, &fresh);
    ca.revoke(&held, &["-crl_hold", "holdInstructionReject"]);
    let ext = ["authorityKeyIdentifier=keyid"];
    let base = ca.gencrl(&ext, Some(("20260101000000Z", "20270101000000Z")));
    ca.revoke(&late, &["-crl_reason", "keyCompromise"]);
    // Hold lifted: new "removeFromCRL" revocation.
    let lifted = issue("/CN=lifted", &lk, &root_c, &rk, 3, &fresh);
    ca.revoke(&lifted, &["-crl_reason", "removeFromCRL"]);
    let newer = ca.gencrl(&ext, Some(("20260201000000Z", "20270101000000Z")));
    let delta = temp_file("cdelta", b"");
    openssl(
        &[
            "crl",
            "-sha256",
            "-in",
            base.to_str().unwrap(),
            "-gendelta",
            newer.to_str().unwrap(),
            "-key",
            rk.to_str().unwrap(),
            "-out",
            delta.to_str().unwrap(),
        ],
        b"",
    );
    for leaf in [&held, &late, &lifted] {
        for use_deltas in [false, true] {
            let mut c = crl_check(
                Case {
                    cafile: vec![&root_c],
                    crlfile: vec![&base, &delta],
                    ..Case::default()
                },
                false,
            );
            if use_deltas {
                c.opts.push("-use_deltas");
                c.params.flags.use_deltas = true;
            }
            same(
                &c,
                leaf,
                &format!("delta {} (use_deltas {use_deltas})", leaf.display()),
            );
        }
    }
}

#[test]
fn crl_issuer_outside_chain() {
    if !openssl_available() {
        return;
    }
    // CA key rollover: the CRL is signed by the new key, certified by the
    // root, the leaf by the old one.
    let rk = ec();
    let root_c = root("/CN=Root", &rk, CA_EXT);
    let old_k = ec();
    let old = issue("/CN=Int", &old_k, &root_c, &rk, 2, CA_EXT);
    let new_k = ec();
    let new = issue("/CN=Int", &new_k, &root_c, &rk, 3, CA_EXT);
    let lk = ec();
    let leaf = issue("/CN=leaf", &lk, &old, &old_k, 10, LEAF_EXT);
    let ca = Ca::new(&new, &new_k);
    ca.revoke(&leaf, &["-crl_reason", "superseded"]);
    let crl = ca.gencrl(&["authorityKeyIdentifier=keyid"], None);
    for extended in [false, true] {
        for all in [false, true] {
            let mut c = crl_check(
                Case {
                    cafile: vec![&root_c],
                    untrusted: vec![&old, &new],
                    crlfile: vec![&crl],
                    ..Case::default()
                },
                all,
            );
            if extended {
                c.opts.push("-extended_crl");
                c.params.flags.extended_crl_support = true;
            }
            same(
                &c,
                &leaf,
                &format!("issuer outside the chain (extended {extended}, all {all})"),
            );
        }
    }
}
