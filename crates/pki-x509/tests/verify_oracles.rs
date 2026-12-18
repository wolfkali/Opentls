//! Differential path-validation tests against `openssl verify` 4.x: for each
//! scenario (PKI generated on the fly), OpenSSL's full output (stdout,
//! stderr, exit code) is compared byte for byte with the one rebuilt from
//! [`pki_x509::verify`] with the `apps/verify.c` callback (same "tolerated"
//! errors, same format).
//!
//! Scenarios: success (several key families), missing issuer, intermediate
//! anchor (`-partial_chain`), self-signed, dates (`-attime`), purposes
//! (`-purpose`), path length, CA `keyUsage` and `basicConstraints`, unknown
//! critical extension, name constraints (DNS, IP, email, URI, DN, CN),
//! strict mode, `-verify_depth`, `-CApath`, tampered signature, policies
//! (`-policy_check`, `-explicit_policy`, `-policy`, mappings,
//! `inhibitAnyPolicy`), `-show_chain`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{openssl, openssl_available, temp_file};
use formats_store::der::Time;
use pki_x509::X509;
use pki_x509::display::{self, flags};
use pki_x509::verify::{self, Purpose, TrustStore, VerifyError, VerifyEvent, VerifyParams};

/// Generated key: PEM path.
fn key(alg: &[&str]) -> PathBuf {
    let pem = openssl(&[&["genpkey"][..], alg].concat(), b"");
    temp_file("vkey", &pem)
}

/// EC P-256 key (fast).
fn ec() -> PathBuf {
    key(&["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"])
}

/// Usual CA extensions.
const CA_EXT: &[&str] = &[
    "basicConstraints=critical,CA:TRUE",
    "keyUsage=critical,keyCertSign,cRLSign",
    "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid",
];

/// Usual server leaf extensions.
const LEAF_EXT: &[&str] = &[
    "basicConstraints=CA:FALSE",
    "keyUsage=critical,digitalSignature",
    "extendedKeyUsage=serverAuth",
    "subjectAltName=DNS:leaf.example",
    "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid",
];

/// Extensions file (default section) with a `[pol]` section for detailed
/// policies.
fn extfile(exts: &[&str]) -> PathBuf {
    let mut s = String::new();
    for e in exts {
        s.push_str(e);
        s.push('\n');
    }
    s.push_str("[pol]\npolicyIdentifier = 1.2.3.10\nCPS.1 = http://cps.example/\n");
    temp_file("vext", s.as_bytes())
}

/// Self-signed root.
fn root(subj: &str, k: &Path, exts: &[&str]) -> PathBuf {
    let cfg = format!(
        "[req]\ndistinguished_name=dn\n[dn]\n[v3]\n{}\n[pol]\npolicyIdentifier = 1.2.3.10\n",
        exts.join("\n")
    );
    let cfg = temp_file("vcfg", cfg.as_bytes());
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
    temp_file("vroot", &pem)
}

/// Certificate for `subj` (key `k`) issued by `ca` (key `cak`).
fn issue(subj: &str, k: &Path, ca: &Path, cak: &Path, serial: u32, exts: &[&str]) -> PathBuf {
    issue_dated(subj, k, ca, cak, serial, exts, None)
}

/// Like [`issue`], with explicit dates (`YYYYMMDDHHMMSSZ`).
fn issue_dated(
    subj: &str,
    k: &Path,
    ca: &Path,
    cak: &Path,
    serial: u32,
    exts: &[&str],
    dates: Option<(&str, &str)>,
) -> PathBuf {
    let csr = openssl(
        &[
            "req",
            "-new",
            "-key",
            k.to_str().unwrap(),
            "-subj",
            subj,
            "-config",
            temp_file("vc", b"[req]\ndistinguished_name=dn\n[dn]\n")
                .to_str()
                .unwrap(),
        ],
        b"",
    );
    let csr = temp_file("vcsr", &csr);
    let ext = extfile(exts);
    let serial = serial.to_string();
    let mut args = vec![
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        ca.to_str().unwrap(),
        "-CAkey",
        cak.to_str().unwrap(),
        "-set_serial",
        &serial,
        "-extfile",
        ext.to_str().unwrap(),
    ];
    let (nb, na);
    match dates {
        Some((b, a)) => {
            nb = b.to_owned();
            na = a.to_owned();
            args.extend(["-not_before", &nb, "-not_after", &na]);
        }
        None => args.extend(["-days", "365"]),
    }
    let pem = openssl(&args, b"");
    temp_file("vcert", &pem)
}

/// Concatenates PEMs into a file.
fn bundle(files: &[&Path]) -> PathBuf {
    let mut all = Vec::new();
    for f in files {
        all.extend(std::fs::read(f).unwrap());
    }
    temp_file("vbundle", &all)
}

/// Verification scenario.
#[derive(Default)]
struct Case<'a> {
    /// Anchors and trusted certificates (`-CAfile`).
    cafile: Vec<&'a Path>,
    /// Hashed directory (`-CApath`).
    capath: Option<PathBuf>,
    /// Untrusted certificates (`-untrusted`).
    untrusted: Vec<&'a Path>,
    /// Extra OpenSSL options.
    opts: Vec<&'a str>,
    /// Equivalent parameters.
    params: VerifyParams,
    /// `-show_chain`.
    show_chain: bool,
}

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
            | VerifyError::PATHLEN_INVALID_FOR_NON_CA
            | VerifyError::PATHLEN_WITHOUT_KU_KEY_CERT_SIGN
            | VerifyError::CA_BCONS_NOT_CRITICAL
            | VerifyError::CA_CERT_MISSING_KEY_USAGE
            | VerifyError::KU_KEY_CERT_SIGN_INVALID_FOR_NON_CA
            | VerifyError::ISSUER_NAME_EMPTY
            | VerifyError::SUBJECT_NAME_EMPTY
            | VerifyError::EMPTY_SUBJECT_SAN_NOT_CRITICAL
            | VerifyError::EMPTY_SUBJECT_ALT_NAME
            | VerifyError::SIGNATURE_ALGORITHM_INCONSISTENCY
            | VerifyError::AUTHORITY_KEY_IDENTIFIER_CRITICAL
            | VerifyError::SUBJECT_KEY_IDENTIFIER_CRITICAL
            | VerifyError::MISSING_AUTHORITY_KEY_IDENTIFIER
            | VerifyError::MISSING_SUBJECT_KEY_IDENTIFIER
            | VerifyError::EXTENSIONS_REQUIRE_VERSION_3
    )
}

/// Rebuilt output (stdout, stderr, exit code) of `openssl verify` for
/// `leaf`.
fn ours(case: &Case<'_>, leaf: &Path) -> (Vec<u8>, Vec<u8>, i32) {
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
    let x = X509::from_pem(&std::fs::read(leaf).unwrap()).unwrap();
    let mut err = Vec::new();
    let mut cb = |e: &VerifyEvent<'_>| -> bool {
        if !e.ok {
            if let Some(c) = e.cert {
                let c = c.cert().unwrap();
                err.extend(display::name_print(&c.subject, 0, flags::DEFAULT).unwrap());
                err.push(b'\n');
            }
            err.extend(
                format!(
                    "error {} at {} depth lookup: {}\n",
                    e.error.0, e.depth, e.error
                )
                .as_bytes(),
            );
            if e.error == VerifyError::NO_EXPLICIT_POLICY {
                err.extend(display::policies_print(e.policy).unwrap());
            }
            return tolerated(e.error);
        }
        if e.error.is_ok() && e.cert.is_none() && e.policy.is_some() {
            err.extend(display::policies_print(e.policy).unwrap());
        }
        true
    };
    let res = verify::verify_with_callback(&x, &untrusted, &store, &case.params, &mut cb);
    let name = leaf.to_str().unwrap();
    let mut out = Vec::new();
    let code = if res.is_valid() {
        out.extend(format!("{name}: OK\n").as_bytes());
        if case.show_chain {
            out.extend(b"Chain:\n");
            for (j, c) in res.chain.iter().enumerate() {
                out.extend(format!("depth={j}: ").as_bytes());
                out.extend(
                    display::name_print(&c.cert().unwrap().subject, 0, flags::DEFAULT).unwrap(),
                );
                if j < res.num_untrusted {
                    out.extend(b" (untrusted)");
                }
                out.push(b'\n');
            }
        }
        0
    } else {
        err.extend(format!("error {name}: verification failed\n").as_bytes());
        2
    };
    (out, err, code)
}

/// `openssl verify` output for `leaf`.
fn theirs(case: &Case<'_>, leaf: &Path) -> (Vec<u8>, Vec<u8>, i32) {
    let mut args: Vec<String> = vec!["verify".into(), "-no-CAfile".into(), "-no-CApath".into()];
    args.push("-no-CAstore".into());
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
    if case.show_chain {
        args.push("-show_chain".into());
    }
    args.extend(case.opts.iter().map(|s| (*s).to_owned()));
    args.push(leaf.to_str().unwrap().into());
    let o = Command::new("openssl").args(&args).output().unwrap();
    // OpenSSL error stack (`ERR_print_errors`, `file.c:line`): belongs to the
    // C / CLI layer, normalized here (decisions.md §1.2).
    let stderr: Vec<u8> = String::from_utf8_lossy(&o.stderr)
        .lines()
        .filter(|l| !is_err_stack_line(l))
        .flat_map(|l| format!("{l}\n").into_bytes())
        .collect();
    (o.stdout, stderr, o.status.code().unwrap_or(-1))
}

/// OpenSSL error-stack line (`<thread>:error:<code>:…`).
fn is_err_stack_line(l: &str) -> bool {
    let mut parts = l.splitn(3, ':');
    matches!(
        (parts.next(), parts.next()),
        (Some(t), Some("error")) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit())
    )
}

/// Compares the two outputs.
fn same(case: &Case<'_>, leaf: &Path, what: &str) {
    let (to, te, tc) = theirs(case, leaf);
    let (oo, oe, oc) = ours(case, leaf);
    let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    assert_eq!(s(&oe), s(&te), "{what}: stderr");
    assert_eq!(s(&oo), s(&to), "{what}: stdout");
    assert_eq!(oc, tc, "{what}: exit code");
}

/// Verification time `-attime`.
fn at(t: i64) -> Option<Time> {
    Some(Time::from_unix(t).unwrap())
}

/// Base PKI: root → intermediate → leaf.
struct Basic {
    rk: PathBuf,
    root: PathBuf,
    ik: PathBuf,
    int: PathBuf,
    leaf: PathBuf,
}

fn basic() -> Basic {
    let rk = ec();
    let root = root("/CN=Root", &rk, CA_EXT);
    let ik = ec();
    let int = issue("/CN=Int", &ik, &root, &rk, 2, CA_EXT);
    let lk = ec();
    let leaf = issue("/CN=leaf.example", &lk, &int, &ik, 3, LEAF_EXT);
    Basic {
        rk,
        root,
        ik,
        int,
        leaf,
    }
}

#[test]
fn chains_and_trust() {
    if !openssl_available() {
        return;
    }
    let b = basic();
    // Success, with and without printing the chain.
    let ok = Case {
        cafile: vec![&b.root],
        untrusted: vec![&b.int],
        ..Case::default()
    };
    same(&ok, &b.leaf, "success");
    let show = Case {
        cafile: vec![&b.root],
        untrusted: vec![&b.int],
        show_chain: true,
        ..Case::default()
    };
    same(&show, &b.leaf, "show_chain");
    // Intermediate in the store.
    same(
        &Case {
            cafile: vec![&b.root, &b.int],
            show_chain: true,
            ..Case::default()
        },
        &b.leaf,
        "trusted intermediate",
    );
    // Missing issuer.
    same(
        &Case {
            cafile: vec![&b.root],
            ..Case::default()
        },
        &b.leaf,
        "missing issuer",
    );
    // Intermediate anchor without / with partial_chain.
    let mut partial = Case {
        cafile: vec![&b.int],
        ..Case::default()
    };
    same(&partial, &b.leaf, "intermediate anchor");
    partial.opts = vec!["-partial_chain"];
    partial.params.flags.partial_chain = true;
    partial.show_chain = true;
    same(&partial, &b.leaf, "partial_chain");
    // Leaf itself in the store with partial_chain.
    let mut direct = Case {
        cafile: vec![&b.leaf],
        opts: vec!["-partial_chain"],
        ..Case::default()
    };
    direct.params.flags.partial_chain = true;
    same(&direct, &b.leaf, "trusted leaf");
    // Root verified alone: trusted / untrusted self-signed.
    same(
        &Case {
            cafile: vec![&b.root],
            ..Case::default()
        },
        &b.root,
        "trusted root",
    );
    let other = root("/CN=Other", &ec(), CA_EXT);
    same(
        &Case {
            cafile: vec![&other],
            ..Case::default()
        },
        &b.root,
        "untrusted self-signed",
    );
    // Full untrusted chain up to an unknown root.
    same(
        &Case {
            cafile: vec![&other],
            untrusted: vec![&b.int, &b.root],
            ..Case::default()
        },
        &b.leaf,
        "untrusted root in the chain",
    );
    // Maximum depth.
    for depth in ["0", "1"] {
        let mut c = Case {
            cafile: vec![&b.root],
            untrusted: vec![&b.int],
            opts: vec!["-verify_depth", depth],
            ..Case::default()
        };
        c.params.depth = depth.parse().unwrap();
        same(&c, &b.leaf, &format!("verify_depth {depth}"));
    }
    // Anchor signature verification.
    let mut ss = Case {
        cafile: vec![&b.root],
        untrusted: vec![&b.int],
        opts: vec!["-check_ss_sig"],
        ..Case::default()
    };
    ss.params.flags.check_ss_signature = true;
    same(&ss, &b.leaf, "check_ss_sig");
    // Hashed CApath.
    let dir = std::env::temp_dir().join(format!("opentls-capath-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(&b.root, dir.join("root.pem")).unwrap();
    openssl(&["rehash", dir.to_str().unwrap()], b"");
    same(
        &Case {
            capath: Some(dir),
            untrusted: vec![&b.int],
            show_chain: true,
            ..Case::default()
        },
        &b.leaf,
        "CApath",
    );
    let _ = (&b.rk, &b.ik);
}

#[test]
fn key_families() {
    if !openssl_available() {
        return;
    }
    for alg in [
        &["-algorithm", "RSA"][..],
        &["-algorithm", "RSA-PSS"],
        &["-algorithm", "ED25519"],
        &["-algorithm", "ED448"],
        &["-algorithm", "ML-DSA-44"],
        &["-algorithm", "SLH-DSA-SHA2-128f"],
    ] {
        let rk = key(alg);
        let r = root("/CN=Root", &rk, CA_EXT);
        let lk = key(alg);
        let leaf = issue("/CN=leaf.example", &lk, &r, &rk, 9, LEAF_EXT);
        same(
            &Case {
                cafile: vec![&r],
                ..Case::default()
            },
            &leaf,
            &format!("{alg:?}"),
        );
        let mut ss = Case {
            cafile: vec![&r],
            opts: vec!["-check_ss_sig"],
            ..Case::default()
        };
        ss.params.flags.check_ss_signature = true;
        same(&ss, &leaf, &format!("{alg:?} check_ss_sig"));
    }
}

#[test]
fn dates_and_purposes() {
    if !openssl_available() {
        return;
    }
    let b = basic();
    for (t, label) in [
        (4_000_000_000i64, "expired"),
        (1_000_000_000, "not yet valid"),
    ] {
        let ts = t.to_string();
        let mut c = Case {
            cafile: vec![&b.root],
            untrusted: vec![&b.int],
            opts: vec!["-attime", &ts],
            ..Case::default()
        };
        c.params.time = at(t);
        same(&c, &b.leaf, label);
        let mut n = Case {
            cafile: vec![&b.root],
            untrusted: vec![&b.int],
            opts: vec!["-attime", &ts, "-no_check_time"],
            ..Case::default()
        };
        n.params.time = at(t);
        n.params.flags.no_check_time = true;
        same(&n, &b.leaf, &format!("{label} no_check_time"));
    }
    // Expired leaf issued with explicit dates.
    let lk = ec();
    let old = issue_dated(
        "/CN=old.example",
        &lk,
        &b.int,
        &b.ik,
        7,
        LEAF_EXT,
        Some(("20200101000000Z", "20210101000000Z")),
    );
    same(
        &Case {
            cafile: vec![&b.root],
            untrusted: vec![&b.int],
            ..Case::default()
        },
        &old,
        "expired leaf",
    );
    for p in Purpose::ALL {
        let mut c = Case {
            cafile: vec![&b.root],
            untrusted: vec![&b.int],
            opts: vec!["-purpose", p.short_name()],
            ..Case::default()
        };
        c.params.purpose = Some(p);
        same(&c, &b.leaf, p.short_name());
        let mut s = Case {
            cafile: vec![&b.root],
            untrusted: vec![&b.int],
            opts: vec!["-purpose", p.short_name(), "-x509_strict"],
            ..Case::default()
        };
        s.params.purpose = Some(p);
        s.params.flags.x509_strict = true;
        same(&s, &b.leaf, &format!("{} strict", p.short_name()));
    }
    // Leaves with various purposes.
    let variants: [&[&str]; 5] = [
        &["keyUsage=keyEncipherment", "extendedKeyUsage=clientAuth"],
        &["extendedKeyUsage=anyExtendedKeyUsage"],
        &[
            "keyUsage=critical,digitalSignature",
            "extendedKeyUsage=critical,codeSigning",
        ],
        &[
            "keyUsage=nonRepudiation",
            "extendedKeyUsage=critical,timeStamping",
        ],
        &["nsCertType=client,email", "keyUsage=digitalSignature"],
    ];
    for (i, v) in variants.iter().enumerate() {
        let lk = ec();
        let leaf = issue("/CN=u.example", &lk, &b.int, &b.ik, 100 + i as u32, v);
        for p in Purpose::ALL {
            let mut c = Case {
                cafile: vec![&b.root],
                untrusted: vec![&b.int],
                opts: vec!["-purpose", p.short_name()],
                ..Case::default()
            };
            c.params.purpose = Some(p);
            same(&c, &leaf, &format!("usages {i} {}", p.short_name()));
        }
    }
}

#[test]
fn ca_constraints() {
    if !openssl_available() {
        return;
    }
    let rk = ec();
    let r = root("/CN=Root", &rk, CA_EXT);
    let leaf_exts = LEAF_EXT;
    let cases: [(&str, &[&str]); 7] = [
        (
            "pathlen",
            &[
                "basicConstraints=critical,CA:TRUE,pathlen:0",
                "keyUsage=critical,keyCertSign",
                "subjectKeyIdentifier=hash",
                "authorityKeyIdentifier=keyid",
            ],
        ),
        (
            "without keyCertSign",
            &[
                "basicConstraints=critical,CA:TRUE",
                "keyUsage=critical,digitalSignature",
                "subjectKeyIdentifier=hash",
                "authorityKeyIdentifier=keyid",
            ],
        ),
        (
            "CA:FALSE",
            &["basicConstraints=CA:FALSE", "subjectKeyIdentifier=hash"],
        ),
        (
            "without basicConstraints, keyUsage",
            &["keyUsage=keyCertSign", "subjectKeyIdentifier=hash"],
        ),
        (
            "non-critical basicConstraints, without KU",
            &["basicConstraints=CA:TRUE"],
        ),
        (
            "unknown critical extension",
            &[
                "basicConstraints=critical,CA:TRUE",
                "keyUsage=critical,keyCertSign",
                "1.2.3.4.5=critical,DER:0500",
            ],
        ),
        (
            "nsCertType CA",
            &["nsCertType=sslCA", "subjectKeyIdentifier=hash"],
        ),
    ];
    for (label, exts) in cases {
        let ik = ec();
        let int = issue("/CN=Int1", &ik, &r, &rk, 2, exts);
        let i2k = ec();
        let int2 = issue("/CN=Int2", &i2k, &int, &ik, 3, CA_EXT);
        let lk = ec();
        let leaf = issue("/CN=leaf.example", &lk, &int2, &i2k, 4, leaf_exts);
        let leaf1 = issue("/CN=leaf.example", &lk, &int, &ik, 5, leaf_exts);
        for strict in [false, true] {
            let mut c = Case {
                cafile: vec![&r],
                untrusted: vec![&int, &int2],
                ..Case::default()
            };
            if strict {
                c.opts.push("-x509_strict");
                c.params.flags.x509_strict = true;
            }
            same(&c, &leaf, &format!("{label} (strict {strict})"));
            same(
                &c,
                &leaf1,
                &format!("{label} direct leaf (strict {strict})"),
            );
            let mut ic = Case {
                cafile: vec![&r],
                untrusted: vec![&int, &int2],
                opts: vec!["-ignore_critical"],
                ..Case::default()
            };
            ic.params.flags.ignore_critical = true;
            same(&ic, &leaf, &format!("{label} ignore_critical"));
        }
    }
    // v3 leaf without AKI or SKI, CA without SKI: strict mode.
    let ik = ec();
    let int = issue(
        "/CN=Int",
        &ik,
        &r,
        &rk,
        2,
        &["basicConstraints=CA:TRUE", "keyUsage=keyCertSign"],
    );
    let lk = ec();
    let leaf = issue(
        "/CN=",
        &lk,
        &int,
        &ik,
        3,
        &["subjectAltName=DNS:x.example", "keyUsage=keyCertSign"],
    );
    let mut c = Case {
        cafile: vec![&r],
        untrusted: vec![&int],
        opts: vec!["-x509_strict"],
        ..Case::default()
    };
    c.params.flags.x509_strict = true;
    same(&c, &leaf, "strict: AKI, SKI, empty subject, leaf KU");
}

#[test]
fn signatures_are_checked() {
    if !openssl_available() {
        return;
    }
    let b = basic();
    // Same issuer name, other key, no AKI: signature rejected.
    let fake_k = ec();
    let fake_int = root("/CN=Int", &fake_k, &["basicConstraints=critical,CA:TRUE"]);
    let lk = ec();
    let leaf = issue(
        "/CN=forged.example",
        &lk,
        &fake_int,
        &fake_k,
        6,
        &["basicConstraints=CA:FALSE"],
    );
    same(
        &Case {
            cafile: vec![&b.root],
            untrusted: vec![&b.int],
            ..Case::default()
        },
        &leaf,
        "signature from another issuer",
    );
    // With a mismatching AKI: the issuer is not chosen.
    let leaf2 = issue("/CN=forged2.example", &lk, &fake_int, &fake_k, 7, LEAF_EXT);
    same(
        &Case {
            cafile: vec![&b.root],
            untrusted: vec![&b.int],
            ..Case::default()
        },
        &leaf2,
        "AKI mismatch",
    );
}

#[test]
fn name_constraints() {
    if !openssl_available() {
        return;
    }
    let rk = ec();
    let r = root(
        "/C=FR/O=Org/CN=Root",
        &rk,
        &[
            "basicConstraints=critical,CA:TRUE",
            "keyUsage=critical,keyCertSign",
            "nameConstraints=critical,permitted;DNS:.good.example,permitted;email:good.example,permitted;email:.mail.example,permitted;IP:10.0.0.0/255.0.0.0,permitted;URI:.good.example,permitted;dirName:dir_ok,excluded;DNS:bad.good.example,excluded;IP:10.66.0.0/255.255.0.0",
            "[dir_ok]",
            "C=FR",
            "O=Org",
        ],
    );
    let leaves: [(&str, &[&str]); 12] = [
        ("/C=FR/O=Org/CN=ok", &["subjectAltName=DNS:a.good.example"]),
        ("/C=FR/O=Org/CN=ok", &["subjectAltName=DNS:a.evil.example"]),
        (
            "/C=FR/O=Org/CN=ok",
            &["subjectAltName=DNS:x.bad.good.example"],
        ),
        ("/C=FR/O=Org/CN=ok", &["subjectAltName=IP:10.1.2.3"]),
        ("/C=FR/O=Org/CN=ok", &["subjectAltName=IP:10.66.2.3"]),
        ("/C=FR/O=Org/CN=ok", &["subjectAltName=IP:192.168.1.1"]),
        (
            "/C=FR/O=Org/CN=ok",
            &["subjectAltName=email:u@good.example,email:v@x.mail.example"],
        ),
        (
            "/C=FR/O=Org/CN=ok",
            &["subjectAltName=email:u@evil.example"],
        ),
        (
            "/C=FR/O=Org/CN=ok",
            &["subjectAltName=URI:https://w.good.example:8443/p"],
        ),
        (
            "/C=FR/O=Other/CN=ok",
            &["subjectAltName=DNS:a.good.example"],
        ),
        (
            "/C=FR/O=Org/CN=host.evil.example",
            &["basicConstraints=CA:FALSE"],
        ),
        (
            "/C=FR/O=Org/CN=ok/emailAddress=u@evil.example",
            &["basicConstraints=CA:FALSE"],
        ),
    ];
    for (i, (subj, exts)) in leaves.iter().enumerate() {
        let lk = ec();
        let leaf = issue(subj, &lk, &r, &rk, 10 + i as u32, exts);
        same(
            &Case {
                cafile: vec![&r],
                ..Case::default()
            },
            &leaf,
            &format!("constraints {i} {subj} {exts:?}"),
        );
    }
}

#[test]
fn policies() {
    if !openssl_available() {
        return;
    }
    let rk = ec();
    let r = root("/CN=Root", &rk, CA_EXT);
    let int_variants: [(&str, &[&str]); 5] = [
        ("any", &["certificatePolicies=2.5.29.32.0"]),
        ("1.2.3.10", &["certificatePolicies=@pol"]),
        (
            "mapping",
            &[
                "certificatePolicies=1.2.3.10,1.2.3.11",
                "policyMappings=1.2.3.10:1.2.3.20",
            ],
        ),
        (
            "explicit",
            &[
                "certificatePolicies=2.5.29.32.0",
                "policyConstraints=requireExplicitPolicy:0",
            ],
        ),
        (
            "inhibitAny",
            &["certificatePolicies=2.5.29.32.0", "inhibitAnyPolicy=0"],
        ),
    ];
    let leaf_variants: [(&str, &[&str]); 4] = [
        ("none", &["basicConstraints=CA:FALSE"]),
        ("1.2.3.10", &["certificatePolicies=1.2.3.10"]),
        ("1.2.3.20", &["certificatePolicies=critical,1.2.3.20"]),
        ("any", &["certificatePolicies=2.5.29.32.0"]),
    ];
    let options: [(&[&str], bool, bool, &[&str]); 5] = [
        (&["-policy_check"], false, false, &[]),
        (&["-explicit_policy"], true, false, &[]),
        (
            &["-explicit_policy", "-policy", "1.2.3.10"],
            true,
            false,
            &["1.2.3.10"],
        ),
        (
            &["-explicit_policy", "-policy", "1.2.3.99"],
            true,
            false,
            &["1.2.3.99"],
        ),
        (&["-explicit_policy", "-inhibit_any"], true, true, &[]),
    ];
    let mut serial = 20;
    for (ilabel, iexts) in int_variants {
        let ik = ec();
        let mut exts = CA_EXT.to_vec();
        exts.extend_from_slice(iexts);
        serial += 1;
        let int = issue("/CN=Int", &ik, &r, &rk, serial, &exts);
        for (llabel, lexts) in leaf_variants {
            let lk = ec();
            serial += 1;
            let leaf = issue("/CN=leaf.example", &lk, &int, &ik, serial, lexts);
            for (opts, explicit, inhibit_any, pols) in options {
                let mut c = Case {
                    cafile: vec![&r],
                    untrusted: vec![&int],
                    opts: opts.to_vec(),
                    ..Case::default()
                };
                c.params.flags.policy_check = true;
                c.params.flags.explicit_policy = explicit;
                c.params.flags.inhibit_any = inhibit_any;
                c.params.policies = pols
                    .iter()
                    .map(|p| formats_store::oid::encode_dotted(p).unwrap())
                    .collect();
                same(&c, &leaf, &format!("int {ilabel}, leaf {llabel}, {opts:?}"));
            }
        }
    }
}

#[test]
fn issuer_selection() {
    if !openssl_available() {
        return;
    }
    let b = basic();
    // Two certificates for the same intermediate CA (same subject, same key):
    // one expired, the other valid, in both orders.
    let expired = issue_dated(
        "/CN=Int",
        &b.ik,
        &b.root,
        &b.rk,
        40,
        CA_EXT,
        Some(("20200101000000Z", "20210101000000Z")),
    );
    for order in [[&expired, &b.int], [&b.int, &expired]] {
        same(
            &Case {
                cafile: vec![&b.root],
                untrusted: vec![order[0], order[1]],
                show_chain: true,
                ..Case::default()
            },
            &b.leaf,
            "valid issuer preferred",
        );
        same(
            &Case {
                cafile: vec![&b.root, order[0], order[1]],
                show_chain: true,
                ..Case::default()
            },
            &b.leaf,
            "valid issuer preferred (store)",
        );
    }
    // Only the expired one is available.
    same(
        &Case {
            cafile: vec![&b.root],
            untrusted: vec![&expired],
            ..Case::default()
        },
        &b.leaf,
        "only issuer expired",
    );
    // Cross-signed root: the root is also issued by another root.
    let ok = ec();
    let other = root("/CN=Other", &ok, CA_EXT);
    let cross = issue("/CN=Root", &b.rk, &other, &ok, 41, CA_EXT);
    for (ca, unt, label) in [
        (
            vec![b.root.as_path()],
            vec![b.int.as_path(), cross.as_path()],
            "cross-signed, root",
        ),
        (
            vec![other.as_path()],
            vec![b.int.as_path(), cross.as_path()],
            "cross-signed, other",
        ),
    ] {
        let mut c = Case {
            cafile: ca,
            untrusted: unt,
            show_chain: true,
            ..Case::default()
        };
        same(&c, &b.leaf, label);
        c.opts = vec!["-no_alt_chains"];
        c.params.flags.no_alt_chains = true;
        same(&c, &b.leaf, &format!("{label} no_alt_chains"));
    }
}

/// Deliberate deviation (decisions.md §1.9): a SHA-1 signature is rejected
/// (`X509_V_ERR_CA_MD_TOO_WEAK`) before any cryptographic verification.
/// Since OpenSSL 4.0 can no longer produce such signatures, the certificate
/// is obtained by replacing `sha256WithRSAEncryption` with
/// `sha1WithRSAEncryption` (OID of the same length) in an RSA certificate.
#[test]
fn sha1_signatures_are_refused() {
    weak_digest_is_refused(0x05);
}

/// Same for MD5 (`md5WithRSAEncryption`, §1.9): never verified.
#[test]
fn md5_signatures_are_refused() {
    weak_digest_is_refused(0x04);
}

/// Re-labels the RSA signature algorithm of a leaf (last OID byte `last`)
/// and checks the refusal.
fn weak_digest_is_refused(last: u8) {
    if !openssl_available() {
        return;
    }
    let rk = key(&["-algorithm", "RSA"]);
    let r = root("/CN=Root", &rk, CA_EXT);
    let lk = ec();
    let leaf = issue("/CN=sha1.example", &lk, &r, &rk, 5, LEAF_EXT);
    let mut der = X509::from_pem(&std::fs::read(&leaf).unwrap())
        .unwrap()
        .der()
        .to_vec();
    let sha256_rsa = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
    ];
    let mut n = 0;
    let mut i = 0;
    while i + sha256_rsa.len() <= der.len() {
        if der[i..i + sha256_rsa.len()] == sha256_rsa {
            der[i + sha256_rsa.len() - 1] = last;
            n += 1;
        }
        i += 1;
    }
    assert_eq!(n, 2, "inner and outer AlgorithmIdentifier");
    let x = X509::from_der(der).unwrap();
    let mut store = TrustStore::new();
    store.load_file(&r).unwrap();
    let res = verify::verify(&x, &[], &store, &VerifyParams::default());
    assert!(!res.is_valid());
    assert_eq!(res.error, VerifyError::CA_MD_TOO_WEAK);
    assert_eq!(res.error_depth, 0);
}

/// Weak or removed keys anywhere in the chain (decisions.md §1.9, §1.12).
/// OpenTLS always applies a key-security floor equivalent to OpenSSL's
/// `-auth_level 2` for RSA (< 2048 bits refused) and refuses every curve
/// outside P-256 / P-384 / X25519 / X448 / Ed25519 / Ed448: a leaf key is
/// reported with `X509_V_ERR_EE_KEY_TOO_SMALL` (depth 0, before chain
/// building), an issuer key with `X509_V_ERR_CA_KEY_TOO_SMALL`. RSA-1024 is
/// compared with `openssl verify -auth_level 2`; P-224 and secp256k1 (which
/// OpenSSL accepts at that level) are a documented deviation.
#[test]
fn weak_keys_in_chain_are_refused() {
    if !openssl_available() {
        return;
    }
    let b = basic();
    let auth = |cafile, untrusted| Case {
        cafile,
        untrusted,
        opts: vec!["-auth_level", "2"],
        ..Case::default()
    };
    // RSA-1024 leaf issued by a valid intermediate.
    let wk = key(&["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"]);
    let weak_leaf = issue("/CN=leaf.example", &wk, &b.int, &b.ik, 7, LEAF_EXT);
    same(
        &auth(vec![&b.root], vec![&b.int]),
        &weak_leaf,
        "RSA-1024 leaf",
    );
    // RSA-1024 intermediate.
    let weak_int = issue("/CN=WeakInt", &wk, &b.root, &b.rk, 8, CA_EXT);
    let lk = ec();
    let leaf2 = issue("/CN=leaf.example", &lk, &weak_int, &wk, 9, LEAF_EXT);
    same(
        &auth(vec![&b.root], vec![&weak_int]),
        &leaf2,
        "RSA-1024 intermediate",
    );
    // RSA-1024 self-signed root.
    let weak_root = root("/CN=WeakRoot", &wk, CA_EXT);
    let leaf3 = issue("/CN=leaf.example", &lk, &weak_root, &wk, 10, LEAF_EXT);
    same(&auth(vec![&weak_root], vec![]), &leaf3, "RSA-1024 root");

    // Removed curves: refused whatever OpenSSL's level (deviation).
    let mut store = TrustStore::new();
    store.load_file(&b.root).unwrap();
    let int = X509::from_pem(&std::fs::read(&b.int).unwrap()).unwrap();
    for curve in ["P-224", "secp256k1"] {
        let k = key(&[
            "-algorithm",
            "EC",
            "-pkeyopt",
            &format!("ec_paramgen_curve:{curve}"),
        ]);
        let l = issue("/CN=leaf.example", &k, &b.int, &b.ik, 11, LEAF_EXT);
        let x = X509::from_pem(&std::fs::read(&l).unwrap()).unwrap();
        let res = verify::verify(
            &x,
            core::slice::from_ref(&int),
            &store,
            &VerifyParams::default(),
        );
        assert!(!res.is_valid(), "{curve} leaf");
        assert_eq!(res.error, VerifyError::EE_KEY_TOO_SMALL, "{curve} leaf");
        assert_eq!(res.error_depth, 0, "{curve} leaf");
        // Same curve for an intermediate.
        let wi = issue("/CN=WeakInt", &k, &b.root, &b.rk, 12, CA_EXT);
        let l2 = issue("/CN=leaf.example", &lk, &wi, &k, 13, LEAF_EXT);
        let wi = X509::from_pem(&std::fs::read(&wi).unwrap()).unwrap();
        let x2 = X509::from_pem(&std::fs::read(&l2).unwrap()).unwrap();
        let res = verify::verify(&x2, &[wi], &store, &VerifyParams::default());
        assert!(!res.is_valid(), "{curve} intermediate");
        assert_eq!(res.error, VerifyError::CA_KEY_TOO_SMALL, "{curve} int");
        assert_eq!(res.error_depth, 1, "{curve} intermediate");
    }
}

/// RFC 9336 `id-kp-documentSigning`: no OpenSSL purpose; a leaf restricted
/// to it is refused for TLS purposes and accepted for `any`, like OpenSSL.
#[test]
fn document_signing_eku_purposes() {
    if !openssl_available() {
        return;
    }
    let b = basic();
    let lk = ec();
    let leaf = issue(
        "/CN=doc.example",
        &lk,
        &b.int,
        &b.ik,
        21,
        &[
            "basicConstraints=CA:FALSE",
            "keyUsage=critical,digitalSignature",
            "extendedKeyUsage=1.3.6.1.5.5.7.3.36",
            "authorityKeyIdentifier=keyid",
        ],
    );
    for p in [Purpose::SslServer, Purpose::SslClient, Purpose::Any] {
        let mut c = Case {
            cafile: vec![&b.root],
            untrusted: vec![&b.int],
            opts: vec!["-purpose", p.short_name()],
            ..Case::default()
        };
        c.params.purpose = Some(p);
        same(&c, &leaf, &format!("documentSigning {}", p.short_name()));
    }
}

/// Cyclic chains: A issued by B and B issued by A (cross-certification
/// loop, neither self-signed). Untrusted loops are broken by OpenSSL's
/// "issuer already in the chain" rule (differential). A loop of trusted
/// certificates is reported as `X509_V_ERR_PATH_LOOP` as soon as a
/// certificate would appear twice, where OpenSSL walks the cycle up to the
/// depth limit and reports `X509_V_ERR_CERT_CHAIN_TOO_LONG` at depth 101
/// (deliberate deviation).
#[test]
fn cyclic_chains() {
    if !openssl_available() {
        return;
    }
    let (ka, kb) = (ec(), ec());
    let a_ss = root("/CN=A", &ka, CA_EXT);
    let b_ss = root("/CN=B", &kb, CA_EXT);
    let a_by_b = issue("/CN=A", &ka, &b_ss, &kb, 1, CA_EXT);
    let b_by_a = issue("/CN=B", &kb, &a_ss, &ka, 2, CA_EXT);
    let lk = ec();
    let leaf = issue("/CN=leaf.example", &lk, &a_by_b, &ka, 3, LEAF_EXT);
    // Untrusted loop, anchors A or B (self-signed).
    for anchor in [&a_ss, &b_ss] {
        same(
            &Case {
                cafile: vec![anchor],
                untrusted: vec![&a_by_b, &b_by_a],
                show_chain: true,
                ..Case::default()
            },
            &leaf,
            "untrusted loop",
        );
    }
    // Untrusted loop without any anchor.
    same(
        &Case {
            untrusted: vec![&a_by_b, &b_by_a],
            ..Case::default()
        },
        &leaf,
        "untrusted loop, empty store",
    );
    // Trusted loop with `-partial_chain`: the first store certificate is the
    // anchor (differential).
    let mut partial = Case {
        cafile: vec![&a_by_b, &b_by_a],
        show_chain: true,
        opts: vec!["-partial_chain"],
        ..Case::default()
    };
    partial.params.flags.partial_chain = true;
    same(&partial, &leaf, "trusted loop, partial_chain");
    // Trusted loop: PATH_LOOP (deviation).
    let mut store = TrustStore::new();
    store.load_file(&a_by_b).unwrap();
    store.load_file(&b_by_a).unwrap();
    let x = X509::from_pem(&std::fs::read(&leaf).unwrap()).unwrap();
    let res = verify::verify(&x, &[], &store, &VerifyParams::default());
    assert!(!res.is_valid());
    assert_eq!(res.error, VerifyError::PATH_LOOP);
    assert_eq!(res.chain.len(), 3, "leaf, A, B: the loop is not walked");
    assert_eq!(res.error_depth, 2);
}
