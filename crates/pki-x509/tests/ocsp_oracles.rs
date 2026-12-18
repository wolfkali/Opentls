//! Differential OCSP tests against `openssl ocsp` 4.x:
//!
//! - requests built here byte-identical to `-reqout` (SHA-1 and SHA-256,
//!   with and without nonce, signed with Ed25519); identical `-req_text`;
//! - `openssl ocsp -index` responses (CA signer, delegated responder,
//!   `-resp_key_id`, `-resp_no_certs`, good / revoked / unknown statuses,
//!   nonce): identical `-resp_text`, identical verification verdict and
//!   status summary (stdout, stderr minus the error stack, exit code);
//! - responses built here verified by `openssl ocsp`;
//! - OCSP verification within path validation (`ocsp_resp_check`).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{openssl, openssl_available, temp_file};
use crypto_core::digest::DigestAlgorithm;
use formats_store::der::Time;
use formats_store::key::PrivateKey;
use pki_x509::X509;
use pki_x509::display;
use pki_x509::ocsp::{
    self, CertId, CertIdHash, CertStatus, OcspRequest, OcspResponse, OcspVerifyFlags,
    RequestBuilder, ResponseBuilder, SingleResponseSpec,
};
use pki_x509::verify::{self, TrustStore, VerifyError, VerifyParams};

/// Key.
fn key(alg: &[&str]) -> PathBuf {
    let pem = openssl(&[&["genpkey"][..], alg].concat(), b"");
    temp_file("okey", &pem)
}

/// EC P-256 key.
fn ec() -> PathBuf {
    key(&["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"])
}

/// Self-signed root.
fn root(subj: &str, k: &Path) -> PathBuf {
    let cfg = "[req]\ndistinguished_name=dn\n[dn]\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n";
    let cfg = temp_file("ocfg", cfg.as_bytes());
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
    temp_file("oroot", &pem)
}

/// Certificate issued by `ca`.
fn issue(subj: &str, k: &Path, ca: &Path, cak: &Path, serial: u32, exts: &[&str]) -> PathBuf {
    let cfg = temp_file("oc", b"[req]\ndistinguished_name=dn\n[dn]\n");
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
    let csr = temp_file("ocsr", &csr);
    let ext = temp_file("oext", (exts.join("\n") + "\n").as_bytes());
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
    temp_file("ocert", &pem)
}

/// Parsed certificate.
fn x509(p: &Path) -> X509 {
    X509::from_pem(&std::fs::read(p).unwrap()).unwrap()
}

/// `openssl ca` database (revocation index).
struct Db {
    /// `index.txt` file.
    index: PathBuf,
    /// Configuration.
    cfg: PathBuf,
}

impl Db {
    /// New database.
    fn new() -> Self {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "opentls-ocsp-db-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let index = dir.join("index.txt");
        std::fs::write(&index, b"").unwrap();
        let cfg = format!(
            "[ca]\ndefault_ca=d\n[d]\ndatabase={}\ndefault_md=sha256\n",
            index.display()
        );
        Self {
            index,
            cfg: temp_file("ocacfg", cfg.as_bytes()),
        }
    }

    /// Records `cert` as valid (`-valid`) or revoked (options).
    fn add(&self, cert: &Path, ca: &Path, cak: &Path, revoke: Option<&[&str]>) {
        let mut a = vec![
            "ca",
            "-config",
            self.cfg.to_str().unwrap(),
            "-keyfile",
            cak.to_str().unwrap(),
            "-cert",
            ca.to_str().unwrap(),
        ];
        match revoke {
            Some(opts) => {
                a.extend(["-revoke", cert.to_str().unwrap()]);
                a.extend_from_slice(opts);
            }
            None => a.extend(["-valid", cert.to_str().unwrap()]),
        }
        openssl(&a, b"");
    }
}

/// OpenSSL error-stack line.
fn is_err_stack_line(l: &str) -> bool {
    let mut parts = l.splitn(3, ':');
    matches!(
        (parts.next(), parts.next()),
        (Some(t), Some("error")) if !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit())
    )
}

/// Runs `openssl args`: (stdout, filtered stderr, exit code).
fn run(args: &[&str]) -> (String, String, i32) {
    let o = Command::new("openssl").args(args).output().unwrap();
    let err: String = String::from_utf8_lossy(&o.stderr)
        .lines()
        .filter(|l| !is_err_stack_line(l))
        .map(|l| format!("{l}\n"))
        .collect();
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        err,
        o.status.code().unwrap_or(-1),
    )
}

/// Compares two texts line by line.
fn same_text(ours: &str, theirs: &str, what: &str) {
    if ours != theirs {
        for (i, (a, b)) in ours.lines().zip(theirs.lines()).enumerate() {
            assert_eq!(a, b, "{what}: line {}", i + 1);
        }
        assert_eq!(ours, theirs, "{what}");
    }
}

#[test]
fn requests_match_openssl() {
    if !openssl_available() {
        return;
    }
    let ck = ec();
    let ca = root("/C=FR/O=Org/CN=OCSP CA", &ck);
    let lk = ec();
    let l1 = issue(
        "/CN=a",
        &lk,
        &ca,
        &ck,
        0x1234,
        &["basicConstraints=CA:FALSE"],
    );
    let l2 = issue("/CN=b", &lk, &ca, &ck, 0x7F, &["basicConstraints=CA:FALSE"]);
    let cac = x509(&ca);
    for (md, opt) in [
        (CertIdHash::Sha1, "-sha1"),
        (CertIdHash::Digest(DigestAlgorithm::Sha256), "-sha256"),
    ] {
        let out = temp_file("oreq", b"");
        let (text, _, code) = run(&[
            "ocsp",
            "-issuer",
            ca.to_str().unwrap(),
            opt,
            "-cert",
            l1.to_str().unwrap(),
            "-cert",
            l2.to_str().unwrap(),
            "-no_nonce",
            "-reqout",
            out.to_str().unwrap(),
            "-req_text",
        ]);
        assert_eq!(code, 0);
        let theirs = std::fs::read(&out).unwrap();
        let ids = [&l1, &l2]
            .iter()
            .map(|p| CertId::new(md, &x509(p).cert().unwrap(), &cac.cert().unwrap()).unwrap())
            .collect();
        let ours = RequestBuilder { ids, nonce: None }.build().unwrap();
        assert_eq!(ours.der(), theirs, "{opt}");
        same_text(
            &String::from_utf8(display::ocsp_request_text(&ours.request().unwrap()).unwrap())
                .unwrap(),
            &text,
            opt,
        );
    }
    // With nonce: same nonce, same bytes.
    let out = temp_file("oreq", b"");
    run(&[
        "ocsp",
        "-issuer",
        ca.to_str().unwrap(),
        "-cert",
        l1.to_str().unwrap(),
        "-reqout",
        out.to_str().unwrap(),
    ]);
    let theirs = OcspRequest::from_der(std::fs::read(&out).unwrap()).unwrap();
    let r = theirs.request().unwrap();
    let ext_value = r.nonce().unwrap();
    assert_eq!(ext_value.len(), 2 + ocsp::NONCE_LEN);
    let ours = RequestBuilder {
        ids: vec![r.requests[0].cert_id.clone()],
        nonce: Some(ext_value[2..].to_vec()),
    }
    .build()
    .unwrap();
    assert_eq!(ours.der(), theirs.der());
    let (text, _, _) = run(&["ocsp", "-reqin", out.to_str().unwrap(), "-req_text"]);
    same_text(
        &String::from_utf8(display::ocsp_request_text(&r).unwrap()).unwrap(),
        &text,
        "nonce",
    );
    // Signed request (Ed25519, deterministic).
    let sk = key(&["-algorithm", "ED25519"]);
    let signer = issue(
        "/CN=Requester",
        &sk,
        &ca,
        &ck,
        9,
        &["basicConstraints=CA:FALSE"],
    );
    let out = temp_file("oreq", b"");
    let (text, _, code) = run(&[
        "ocsp",
        "-issuer",
        ca.to_str().unwrap(),
        "-cert",
        l1.to_str().unwrap(),
        "-no_nonce",
        "-signer",
        signer.to_str().unwrap(),
        "-signkey",
        sk.to_str().unwrap(),
        "-reqout",
        out.to_str().unwrap(),
        "-req_text",
    ]);
    assert_eq!(code, 0);
    let theirs = std::fs::read(&out).unwrap();
    let key = PrivateKey::from_pem(&std::fs::read(&sk).unwrap()).unwrap();
    let id = CertId::new(
        CertIdHash::Sha1,
        &x509(&l1).cert().unwrap(),
        &cac.cert().unwrap(),
    )
    .unwrap();
    let ours = RequestBuilder {
        ids: vec![id],
        nonce: None,
    }
    .sign(&key, &x509(&signer), None, &[])
    .unwrap();
    assert_eq!(ours.der(), theirs, "signed request");
    let rq = ours.request().unwrap();
    same_text(
        &String::from_utf8(display::ocsp_request_text(&rq).unwrap()).unwrap(),
        &text,
        "signed request (text)",
    );
    rq.verify_signature(&x509(&signer).cert().unwrap().public_key().unwrap())
        .unwrap();
}

/// Test PKI for responses.
struct Pki {
    ca: PathBuf,
    ck: PathBuf,
    good: PathBuf,
    revoked: PathBuf,
    held: PathBuf,
    unknown: PathBuf,
    db: Db,
}

fn pki() -> Pki {
    let ck = ec();
    let ca = root("/CN=OCSP CA", &ck);
    let lk = ec();
    let good = issue(
        "/CN=good",
        &lk,
        &ca,
        &ck,
        10,
        &["basicConstraints=CA:FALSE"],
    );
    let revoked = issue(
        "/CN=revoked",
        &lk,
        &ca,
        &ck,
        11,
        &["basicConstraints=CA:FALSE"],
    );
    let held = issue(
        "/CN=held",
        &lk,
        &ca,
        &ck,
        12,
        &["basicConstraints=CA:FALSE"],
    );
    let unknown = issue(
        "/CN=unknown",
        &lk,
        &ca,
        &ck,
        13,
        &["basicConstraints=CA:FALSE"],
    );
    let db = Db::new();
    db.add(&good, &ca, &ck, None);
    db.add(&revoked, &ca, &ck, Some(&["-crl_reason", "keyCompromise"]));
    db.add(
        &held,
        &ca,
        &ck,
        Some(&["-crl_hold", "holdInstructionCallIssuer"]),
    );
    Pki {
        ca,
        ck,
        good,
        revoked,
        held,
        unknown,
        db,
    }
}

/// Rebuilt output of `openssl ocsp -respin … -issuer … -cert …`.
fn ours_check(
    resp: &[u8],
    req: Option<&[u8]>,
    issuer: &Path,
    certs: &[&Path],
    cafile: &Path,
    verify_other: &[&Path],
    flags: OcspVerifyFlags,
) -> (String, String, i32) {
    let r = OcspResponse::from_der(resp.to_vec()).unwrap();
    let rv = r.response().unwrap();
    let bs = rv.basic.as_ref().unwrap();
    let mut store = TrustStore::new();
    store.load_file(cafile).unwrap();
    let mut err = String::new();
    let mut ret = 0;
    let request = req.map(|b| OcspRequest::from_der(b.to_vec()).unwrap());
    let rq = request.as_ref().map(|q| q.request().unwrap());
    if let Some(q) = &rq {
        match ocsp::check_nonce(q, bs) {
            -1 => err.push_str("WARNING: no nonce in response\n"),
            0 => {
                return (String::new(), "Nonce Verify error\n".into(), 1);
            }
            _ => {}
        }
    }
    let other: Vec<X509> = verify_other.iter().map(|p| x509(p)).collect();
    let issuers = vec![x509(issuer)];
    let mut ok = ocsp::basic_verify(bs, &other, &store, &VerifyParams::default(), flags).is_ok();
    if !ok {
        ok = ocsp::basic_verify(bs, &issuers, &store, &VerifyParams::default(), flags).is_ok();
    }
    if ok {
        err.push_str("Response verify OK\n");
    } else {
        err.push_str("Response Verify Failure\n");
        ret = 1;
    }
    let ic = x509(issuer);
    let mut out = String::new();
    let now = Time::now().unwrap().unix();
    for c in certs {
        let id = CertId::new(
            CertIdHash::Sha1,
            &x509(c).cert().unwrap(),
            &ic.cert().unwrap(),
        )
        .unwrap();
        out.push_str(&format!("{}: ", c.display()));
        let Some(s) = bs.find_status(&id) else {
            out.push_str("ERROR: No Status found.\n");
            ret = 1;
            continue;
        };
        if ocsp::check_validity(s.this_update, s.next_update, now, 300, -1).is_err() {
            out.push_str("WARNING: Status times invalid.\n");
        }
        out.push_str(&format!(
            "{}\n\tThis Update: {}\n",
            s.status.as_str(),
            display::time_text(s.this_update)
        ));
        if let Some(n) = s.next_update {
            out.push_str(&format!("\tNext Update: {}\n", display::time_text(n)));
        }
        if let CertStatus::Revoked { time, reason } = s.status {
            if let Some(r) = reason {
                out.push_str(&format!("\tReason: {}\n", ocsp::crl_reason_str(r)));
            }
            out.push_str(&format!(
                "\tRevocation Time: {}\n",
                display::time_text(time)
            ));
        }
    }
    (out, err, ret)
}

/// `openssl ocsp -index` response for `req`.
fn respond(p: &Pki, req: &Path, rsigner: &Path, rkey: &Path, extra: &[&str]) -> PathBuf {
    let out = temp_file("oresp", b"");
    let mut a = vec![
        "ocsp",
        "-index",
        p.db.index.to_str().unwrap(),
        "-rsigner",
        rsigner.to_str().unwrap(),
        "-rkey",
        rkey.to_str().unwrap(),
        "-CA",
        p.ca.to_str().unwrap(),
        "-reqin",
        req.to_str().unwrap(),
        "-respout",
        out.to_str().unwrap(),
        "-ndays",
        "1",
    ];
    a.extend_from_slice(extra);
    let (_, e, code) = run(&a);
    assert_eq!(code, 0, "{e}");
    out
}

#[test]
fn responses_match_openssl() {
    if !openssl_available() {
        return;
    }
    let p = pki();
    let certs: [&Path; 4] = [&p.good, &p.revoked, &p.held, &p.unknown];
    // Request without nonce and request with nonce.
    let req = temp_file("oreq", b"");
    let mut a = vec!["ocsp", "-issuer", p.ca.to_str().unwrap(), "-no_nonce"];
    for c in certs {
        a.extend(["-cert", c.to_str().unwrap()]);
    }
    a.extend(["-reqout", req.to_str().unwrap()]);
    run(&a);
    let nreq = temp_file("onreq", b"");
    run(&[
        "ocsp",
        "-issuer",
        p.ca.to_str().unwrap(),
        "-cert",
        p.good.to_str().unwrap(),
        "-reqout",
        nreq.to_str().unwrap(),
    ]);
    // Responders: the CA, an OCSPSigning delegate, a delegate without EKU, a
    // responder of another CA.
    let dk = ec();
    let delegated = issue(
        "/CN=Responder",
        &dk,
        &p.ca,
        &p.ck,
        50,
        &[
            "basicConstraints=CA:FALSE",
            "extendedKeyUsage=OCSPSigning",
            "noCheck=ignored",
        ],
    );
    let nk = ec();
    let no_eku = issue(
        "/CN=Rogue Responder",
        &nk,
        &p.ca,
        &p.ck,
        51,
        &["basicConstraints=CA:FALSE"],
    );
    let ok2 = ec();
    let other_ca = root("/CN=Other CA", &ok2);
    let fk = ec();
    let foreign = issue(
        "/CN=Foreign Responder",
        &fk,
        &other_ca,
        &ok2,
        52,
        &["basicConstraints=CA:FALSE", "extendedKeyUsage=OCSPSigning"],
    );
    let cafile = temp_file(
        "ocafile",
        &[
            std::fs::read(&p.ca).unwrap(),
            std::fs::read(&other_ca).unwrap(),
        ]
        .concat(),
    );
    let ca_only = p.ca.clone();
    let cases: [(&str, &Path, &Path, &[&str], &Path); 7] = [
        ("CA", &p.ca, &p.ck, &[], &ca_only),
        ("CA resp_key_id", &p.ca, &p.ck, &["-resp_key_id"], &ca_only),
        ("delegated", &delegated, &dk, &[], &ca_only),
        (
            "delegated without certificates",
            &delegated,
            &dk,
            &["-resp_no_certs"],
            &ca_only,
        ),
        ("without OCSPSigning", &no_eku, &nk, &[], &ca_only),
        ("other CA", &foreign, &fk, &[], &cafile),
        ("tampered signature", &p.ca, &p.ck, &["-badsig"], &ca_only),
    ];
    for (label, rs, rk, extra, ca_store) in cases {
        let resp = respond(&p, &req, rs, rk, extra);
        let der = std::fs::read(&resp).unwrap();
        let ours_resp = OcspResponse::from_der(der.clone()).unwrap();
        let (text, _, _) = run(&[
            "ocsp",
            "-respin",
            resp.to_str().unwrap(),
            "-resp_text",
            "-noverify",
        ]);
        same_text(
            &String::from_utf8(
                display::ocsp_response_text(&ours_resp.response().unwrap()).unwrap(),
            )
            .unwrap(),
            &text,
            &format!("{label}: -resp_text"),
        );
        let mut a = vec![
            "ocsp",
            "-respin",
            resp.to_str().unwrap(),
            "-issuer",
            p.ca.to_str().unwrap(),
            "-CAfile",
            ca_store.to_str().unwrap(),
            "-no_nonce",
        ];
        for c in certs {
            a.extend(["-cert", c.to_str().unwrap()]);
        }
        let theirs = run(&a);
        let ours = ours_check(
            &der,
            None,
            &p.ca,
            &certs,
            ca_store,
            &[],
            OcspVerifyFlags::default(),
        );
        assert_eq!(ours.1, theirs.1, "{label}: stderr");
        assert_eq!(ours.0, theirs.0, "{label}: stdout");
        assert_eq!(ours.2, theirs.2, "{label}: code");
        // Supplied signer (`-verify_other`) and `-trust_other`.
        if extra.contains(&"-resp_no_certs") {
            for trust_other in [false, true] {
                let mut a = vec![
                    "ocsp",
                    "-respin",
                    resp.to_str().unwrap(),
                    "-issuer",
                    p.ca.to_str().unwrap(),
                    "-CAfile",
                    ca_store.to_str().unwrap(),
                    "-no_nonce",
                    "-verify_other",
                    rs.to_str().unwrap(),
                    "-cert",
                    p.good.to_str().unwrap(),
                ];
                if trust_other {
                    a.push("-trust_other");
                }
                let theirs = run(&a);
                let flags = OcspVerifyFlags {
                    trust_other,
                    ..OcspVerifyFlags::default()
                };
                let ours = ours_check(&der, None, &p.ca, &[&p.good], ca_store, &[rs], flags);
                assert_eq!(
                    ours, theirs,
                    "{label} verify_other (trust_other {trust_other})"
                );
            }
        }
    }
    // Nonce copied into the response.
    let resp = respond(&p, &nreq, &p.ca, &p.ck, &[]);
    let der = std::fs::read(&resp).unwrap();
    let theirs = run(&[
        "ocsp",
        "-respin",
        resp.to_str().unwrap(),
        "-reqin",
        nreq.to_str().unwrap(),
        "-issuer",
        p.ca.to_str().unwrap(),
        "-CAfile",
        p.ca.to_str().unwrap(),
    ]);
    let ours = ours_check(
        &der,
        Some(&std::fs::read(&nreq).unwrap()),
        &p.ca,
        &[],
        &p.ca,
        &[],
        OcspVerifyFlags::default(),
    );
    assert_eq!(ours, theirs, "nonce");
    // Response without the request's nonce: warning.
    let resp = respond(&p, &req, &p.ca, &p.ck, &[]);
    let theirs = run(&[
        "ocsp",
        "-respin",
        resp.to_str().unwrap(),
        "-reqin",
        nreq.to_str().unwrap(),
        "-issuer",
        p.ca.to_str().unwrap(),
        "-CAfile",
        p.ca.to_str().unwrap(),
    ]);
    let ours = ours_check(
        &std::fs::read(&resp).unwrap(),
        Some(&std::fs::read(&nreq).unwrap()),
        &p.ca,
        &[],
        &p.ca,
        &[],
        OcspVerifyFlags::default(),
    );
    assert_eq!(ours, theirs, "nonce absent");
    // Error response: `OCSP_RESPONSE_print` stops at the status (the `ocsp`
    // app prints "Responder Error" without calling it).
    let e = OcspResponse::error(ocsp::status::TRY_LATER).unwrap();
    assert_eq!(
        display::ocsp_response_text(&e.response().unwrap()).unwrap(),
        b"OCSP Response Data:\n    OCSP Response Status: trylater (0x3)\n"
    );
    let ep = temp_file("oerr", e.der());
    let (out, err, _) = run(&[
        "ocsp",
        "-respin",
        ep.to_str().unwrap(),
        "-resp_text",
        "-noverify",
    ]);
    assert!(
        format!("{out}{err}").contains("Responder Error: trylater (3)"),
        "{out}{err}"
    );
}

#[test]
fn built_responses_verify_with_openssl() {
    if !openssl_available() {
        return;
    }
    for alg in [
        &["-algorithm", "ED25519"][..],
        &["-algorithm", "RSA"],
        &["-algorithm", "ML-DSA-44"],
    ] {
        let p = {
            let ck = key(alg);
            let ca = root("/CN=Built CA", &ck);
            let lk = ec();
            let good = issue(
                "/CN=good",
                &lk,
                &ca,
                &ck,
                10,
                &["basicConstraints=CA:FALSE"],
            );
            let revoked = issue(
                "/CN=revoked",
                &lk,
                &ca,
                &ck,
                11,
                &["basicConstraints=CA:FALSE"],
            );
            (ca, ck, good, revoked)
        };
        let (ca, ck, good, revoked) = p;
        let req = temp_file("oreq", b"");
        run(&[
            "ocsp",
            "-issuer",
            ca.to_str().unwrap(),
            "-cert",
            good.to_str().unwrap(),
            "-cert",
            revoked.to_str().unwrap(),
            "-reqout",
            req.to_str().unwrap(),
        ]);
        let request = OcspRequest::from_der(std::fs::read(&req).unwrap()).unwrap();
        let rq = request.request().unwrap();
        let now = Time::now().unwrap();
        let tomorrow = Time::from_unix(now.unix() + 86_400).unwrap();
        let mut b = ResponseBuilder::default();
        b.copy_nonce(&rq);
        for (i, one) in rq.requests.iter().enumerate() {
            b.responses.push(SingleResponseSpec {
                cert_id: one.cert_id.clone(),
                status: if i == 0 {
                    CertStatus::Good
                } else {
                    CertStatus::Revoked {
                        time: Time::from_unix(now.unix() - 3600).unwrap(),
                        reason: Some(1),
                    }
                },
                this_update: now,
                next_update: Some(tomorrow),
                extensions: Vec::new(),
            });
        }
        for by_key in [false, true] {
            b.by_key = by_key;
            let key = PrivateKey::from_pem(&std::fs::read(&ck).unwrap()).unwrap();
            let resp = b.sign(&key, &x509(&ca), None).unwrap();
            let rp = temp_file("obuilt", resp.der());
            let (out, err, code) = run(&[
                "ocsp",
                "-respin",
                rp.to_str().unwrap(),
                "-no_nonce",
                "-issuer",
                ca.to_str().unwrap(),
                "-CAfile",
                ca.to_str().unwrap(),
                "-cert",
                good.to_str().unwrap(),
                "-cert",
                revoked.to_str().unwrap(),
            ]);
            assert_eq!(code, 0, "{alg:?} {err}");
            assert!(err.contains("Response verify OK"), "{alg:?} {err}");
            assert!(out.contains(": good") && out.contains(": revoked"), "{out}");
            let (text, _, _) = run(&[
                "ocsp",
                "-respin",
                rp.to_str().unwrap(),
                "-resp_text",
                "-noverify",
            ]);
            same_text(
                &String::from_utf8(display::ocsp_response_text(&resp.response().unwrap()).unwrap())
                    .unwrap(),
                &text,
                &format!("{alg:?} built response"),
            );
        }
    }
}

#[test]
fn ocsp_in_path_validation() {
    if !openssl_available() {
        return;
    }
    let ck = key(&["-algorithm", "ED25519"]);
    let ca = root("/CN=Path CA", &ck);
    let lk = ec();
    let leaf = issue(
        "/CN=leaf",
        &lk,
        &ca,
        &ck,
        10,
        &["basicConstraints=CA:FALSE"],
    );
    let (cax, lx) = (x509(&ca), x509(&leaf));
    let key = PrivateKey::from_pem(&std::fs::read(&ck).unwrap()).unwrap();
    let id = CertId::new(CertIdHash::Sha1, &lx.cert().unwrap(), &cax.cert().unwrap()).unwrap();
    let now = Time::now().unwrap();
    let make = |status, next: i64| {
        ResponseBuilder {
            responses: vec![SingleResponseSpec {
                cert_id: id.clone(),
                status,
                this_update: now,
                next_update: Some(Time::from_unix(now.unix() + next).unwrap()),
                extensions: Vec::new(),
            }],
            ..ResponseBuilder::default()
        }
        .sign(&key, &cax, None)
        .unwrap()
    };
    let mut store = TrustStore::new();
    store.load_file(&ca).unwrap();
    let check = |resp: Option<OcspResponse>, crl: bool| {
        let mut p = VerifyParams::default();
        p.flags.ocsp_resp_check = true;
        p.flags.crl_check = crl;
        p.ocsp_responses = vec![resp];
        verify::verify(&lx, &[], &store, &p)
    };
    let good = check(Some(make(CertStatus::Good, 3600)), false);
    assert!(good.is_valid(), "{:?}", good.error);
    let revoked = check(
        Some(make(
            CertStatus::Revoked {
                time: now,
                reason: None,
            },
            3600,
        )),
        false,
    );
    assert_eq!(revoked.error, VerifyError::OCSP_VERIFY_FAILED);
    let expired = check(Some(make(CertStatus::Good, -3600)), false);
    assert_eq!(expired.error, VerifyError::OCSP_VERIFY_FAILED);
    let missing = check(None, false);
    assert_eq!(missing.error, VerifyError::OCSP_VERIFY_FAILED);
    // Fallback to CRLs: no CRL available.
    let fallback = check(Some(make(CertStatus::Unknown, 3600)), true);
    assert_eq!(fallback.error, VerifyError::UNABLE_TO_GET_CRL);

    // Explicit verification time: the response freshness and the responder
    // chain are evaluated at `params.time`, not at the system clock.
    let day = 86_400;
    let future = ResponseBuilder {
        responses: vec![SingleResponseSpec {
            cert_id: id.clone(),
            status: CertStatus::Good,
            this_update: Time::from_unix(now.unix() + 10 * day).unwrap(),
            next_update: Some(Time::from_unix(now.unix() + 11 * day).unwrap()),
            extensions: Vec::new(),
        }],
        ..ResponseBuilder::default()
    }
    .sign(&key, &cax, None)
    .unwrap();
    let at = |resp: OcspResponse, t: i64| {
        let mut p = VerifyParams {
            time: Some(Time::from_unix(t).unwrap()),
            ..VerifyParams::default()
        };
        p.flags.ocsp_resp_check = true;
        p.ocsp_responses = vec![Some(resp)];
        verify::verify(&lx, &[], &store, &p)
    };
    let r = at(future.clone(), now.unix() + 10 * day + day / 2);
    assert!(r.is_valid(), "{:?}", r.error);
    let r = at(future, now.unix());
    assert_eq!(r.error, VerifyError::OCSP_VERIFY_FAILED, "not yet valid");
    let r = at(make(CertStatus::Good, 3600), now.unix() + 5 * day);
    assert_eq!(r.error, VerifyError::OCSP_VERIFY_FAILED, "stale at time");
    // Responder chain checked at the same time: after the CA expires.
    let r = at(make(CertStatus::Good, 3600), now.unix() + 3700 * day);
    assert!(!r.is_valid());
}
