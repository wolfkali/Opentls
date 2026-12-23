//! Certificate Transparency tests: test logs and SCTs are built at run
//! time (P-256 / RSA log keys generated here, no key in the repository).

use super::*;
use crate::X509;
use crate::ocsp::{
    CertId, CertIdHash, CertStatus, OwnedExtension, ResponseBuilder, SingleResponseSpec,
};
use crate::testpki;
use crypto_core::digest::DigestAlgorithm;
use crypto_core::ec::EcCurve;
use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey};

/// Fresh P-256 log key and its log.
fn log_key(name: &str) -> (PrivateKey, CtLog) {
    let k = PrivateKey::generate(KeySpec::Ec(EcCurve::P256)).unwrap();
    let spki = k.public_key().to_der().unwrap();
    let log = CtLog::from_spki_der(name, &spki).unwrap();
    (k, log)
}

/// Current time, ms.
fn now_ms() -> u64 {
    u64::try_from(Time::now().unwrap().unix()).unwrap() * 1000
}

/// CA and leaf (Ed25519) without SCTs, with the CA key.
fn ca_and_leaf() -> (X509, PrivateKey, X509) {
    let ck = testpki::key();
    let ca = testpki::cert("CA", &ck, None, testpki::CA, 1);
    let lk = testpki::key();
    let leaf = testpki::cert("leaf.example", &lk, Some((&ca, &ck)), testpki::LEAF, 9);
    (ca, ck, leaf)
}

/// Re-signs `leaf` (issued by `ca` / `ck`) with the extra extension
/// `(oid, value)` appended.
fn with_extension(leaf: &X509, ca: &X509, ck: &PrivateKey, oid: Oid, value: Vec<u8>) -> X509 {
    let c = leaf.cert().unwrap();
    let mut b = crate::issue::CertBuilder {
        serial: c.serial.to_vec(),
        issuer: c.issuer.raw.to_vec(),
        subject: c.subject.raw.to_vec(),
        not_before: c.not_before,
        not_after: c.not_after,
        spki: c.spki.to_vec(),
        extensions: c.extensions.iter().map(OwnedExtension::from_ext).collect(),
        force_v1: false,
    };
    b.extensions.push(OwnedExtension {
        oid: oid.as_bytes().to_vec(),
        critical: false,
        value,
    });
    let _ = ca;
    b.sign(ck, None).unwrap()
}

#[test]
fn list_roundtrip_and_strictness() {
    let (k, log) = log_key("a");
    let entry = SignedEntry::X509(vec![1, 2, 3]);
    let s1 = Sct::sign_v1(&k, 1000, &[], &entry).unwrap();
    let s2 = Sct::sign_v1(&k, 2000, &[0xAA], &entry).unwrap();
    assert_eq!(s1.log_id(), log.id());
    let list = encode_sct_list(&[s1.clone(), s2.clone()]).unwrap();
    let back = parse_sct_list(&list).unwrap();
    assert_eq!(back, vec![s1.clone(), s2]);
    // Empty list: accepted, no SCT (OpenSSL's o2i_SCT_LIST).
    assert!(parse_sct_list(&[0, 0]).unwrap().is_empty());
    // Length prefix too long / too short.
    let mut bad = list.clone();
    bad[1] = bad[1].wrapping_add(1);
    assert_eq!(parse_sct_list(&bad), Err(Error::InvalidSct));
    assert_eq!(
        parse_sct_list(&list[..list.len() - 1]),
        Err(Error::InvalidSct)
    );
    // Empty element.
    assert_eq!(parse_sct_list(&[0, 2, 0, 0]), Err(Error::InvalidSct));
    // Trailing byte inside a v1 SCT.
    let mut enc = s1.encoding().to_vec();
    enc.push(0);
    let mut l = (u16::try_from(enc.len() + 2).unwrap())
        .to_be_bytes()
        .to_vec();
    l.extend_from_slice(&u16::try_from(enc.len()).unwrap().to_be_bytes());
    l.extend_from_slice(&enc);
    assert_eq!(parse_sct_list(&l), Err(Error::InvalidSct));
    // Truncated SCT, unknown signature algorithm.
    assert_eq!(Sct::parse(&s1.encoding()[..40]), Err(Error::InvalidSct));
    let mut e = s1.encoding().to_vec();
    let alg = 1 + 32 + 8 + 2;
    e[alg] = 2; // SHA-1
    assert_eq!(Sct::parse(&e), Err(Error::InvalidSct));
    e[alg] = 4;
    e[alg + 1] = 7; // Ed25519: not an RFC 6962 algorithm
    assert_eq!(Sct::parse(&e), Err(Error::InvalidSct));
    // Unknown version: kept as is.
    let v2 = Sct::parse(&[1, 2, 3]).unwrap();
    assert!(!v2.is_v1());
    assert_eq!(v2.encoding(), [1, 2, 3]);
    // Too many elements.
    let many: Vec<Sct> = (0..=MAX_SCTS).map(|_| Sct::parse(&[9]).unwrap()).collect();
    assert_eq!(encode_sct_list(&many), Err(Error::InvalidSct));
}

#[test]
fn tls_extension_statuses() {
    let (ca, _, leaf) = ca_and_leaf();
    let (k, log) = log_key("log A");
    let (k2, _) = log_key("unlisted");
    let now = now_ms();
    let entry = SignedEntry::X509(leaf.der().to_vec());
    let good = Sct::sign_v1(&k, now - 5000, &[], &entry).unwrap();
    let future = Sct::sign_v1(&k, now + 600_000, &[], &entry).unwrap();
    let unknown = Sct::sign_v1(&k2, now - 5000, &[], &entry).unwrap();
    let other = Sct::sign_v1(&k, now - 5000, &[], &SignedEntry::X509(ca.der().to_vec())).unwrap();
    let logs = [log.clone()];
    let ca_spki = ca.cert().unwrap().spki.to_vec();
    let v = SctVerifier::new(leaf.der(), Some(&ca_spki), &logs, now).unwrap();
    let st = |s: &Sct| v.status(s, SctSource::TlsExtension);
    assert_eq!(st(&good), SctStatus::Valid);
    assert_eq!(st(&future), SctStatus::Invalid);
    assert_eq!(st(&unknown), SctStatus::UnknownLog);
    assert_eq!(st(&other), SctStatus::Invalid);
    assert_eq!(st(&Sct::parse(&[1]).unwrap()), SctStatus::UnknownVersion);
    // A TLS SCT checked as a precertificate one: not over the same data.
    assert_eq!(
        v.status(&good, SctSource::X509Extension),
        SctStatus::Invalid
    );
    // Tampered signature / extensions.
    let mut sig = good.signature().to_vec();
    let last = sig.len() - 1;
    sig[last] ^= 1;
    let bad = Sct::new_v1(*log.id(), good.timestamp(), &[], SIG_ECDSA, &sig).unwrap();
    assert_eq!(st(&bad), SctStatus::Invalid);
    let bad = Sct::new_v1(
        *log.id(),
        good.timestamp(),
        &[1],
        SIG_ECDSA,
        good.signature(),
    )
    .unwrap();
    assert_eq!(st(&bad), SctStatus::Invalid);
    // Algorithm byte that does not match the key.
    let bad = Sct::new_v1(*log.id(), good.timestamp(), &[], SIG_RSA, good.signature()).unwrap();
    assert_eq!(st(&bad), SctStatus::Invalid);
    // Log validity interval.
    let bounded = [log.clone().with_validity(Some(now), None)];
    let v = SctVerifier::new(leaf.der(), None, &bounded, now).unwrap();
    assert_eq!(v.status(&good, SctSource::TlsExtension), SctStatus::Invalid);
    let bounded = [log.with_validity(None, Some(now - 5000))];
    let v = SctVerifier::new(leaf.der(), None, &bounded, now).unwrap();
    assert_eq!(v.status(&good, SctSource::TlsExtension), SctStatus::Invalid);
}

#[test]
fn rsa_log() {
    let k = PrivateKey::generate(KeySpec::Rsa {
        bits: 2048,
        pss: false,
    })
    .unwrap();
    let log = CtLog::from_spki_der("rsa", &k.public_key().to_der().unwrap()).unwrap();
    let (_, _, leaf) = ca_and_leaf();
    let entry = SignedEntry::X509(leaf.der().to_vec());
    let s = Sct::sign_v1(&k, 1000, &[], &entry).unwrap();
    assert_eq!(s.signature_algorithm(), SIG_RSA);
    let logs = [log];
    let v = SctVerifier::new(leaf.der(), None, &logs, 2000).unwrap();
    assert_eq!(v.status(&s, SctSource::OcspResponse), SctStatus::Valid);
}

#[test]
fn forbidden_log_keys() {
    let ed = testpki::key().public_key().to_der().unwrap();
    assert_eq!(
        CtLog::from_spki_der("x", &ed).map(|_| ()),
        Err(Error::InvalidCtLog)
    );
    let p384 = PrivateKey::generate(KeySpec::Ec(EcCurve::P384)).unwrap();
    let der = p384.public_key().to_der().unwrap();
    assert_eq!(
        CtLog::from_spki_der("x", &der).map(|_| ()),
        Err(Error::InvalidCtLog)
    );
    assert_eq!(
        CtLog::from_base64("x", b"!!").map(|_| ()),
        Err(Error::InvalidCtLog)
    );
    assert_eq!(
        CtLog::from_base64("x", b"").map(|_| ()),
        Err(Error::InvalidCtLog)
    );
}

#[test]
fn embedded_precert_scts() {
    let (ca, ck, pre) = ca_and_leaf();
    let (k, log) = log_key("log A");
    let ca_spki = ca.cert().unwrap().spki.to_vec();
    let now = now_ms();
    // The log signs the precertificate TBS (here: the certificate without
    // the SCT extension) with the issuer key hash.
    let entry = SignedEntry::Precert {
        issuer_key_hash: crypto_core::digest::Sha256::digest(&ca_spki),
        tbs: pre.cert().unwrap().tbs.to_vec(),
    };
    let sct = Sct::sign_v1(&k, now - 1, &[], &entry).unwrap();
    let list = encode_sct_list(core::slice::from_ref(&sct)).unwrap();
    let leaf = with_extension(
        &pre,
        &ca,
        &ck,
        oids::PRECERT_SCTS,
        extension_value(&list).unwrap(),
    );
    let c = leaf.cert().unwrap();
    assert_eq!(certificate_scts(&c).unwrap(), vec![sct.clone()]);
    assert_eq!(precert_tbs(&c).unwrap().unwrap(), pre.cert().unwrap().tbs);
    assert_eq!(SignedEntry::precert(&c, &ca_spki).unwrap(), entry);
    let logs = [log];
    let v = SctVerifier::new(leaf.der(), Some(&ca_spki), &logs, now).unwrap();
    assert_eq!(v.status(&sct, SctSource::X509Extension), SctStatus::Valid);
    assert_eq!(v.status(&sct, SctSource::TlsExtension), SctStatus::Invalid);
    // Without the issuer: unverified.
    let v = SctVerifier::new(leaf.der(), None, &logs, now).unwrap();
    assert_eq!(
        v.status(&sct, SctSource::X509Extension),
        SctStatus::Unverified
    );
    // Wrong issuer key: invalid.
    let other = testpki::key().public_key().to_der().unwrap();
    let v = SctVerifier::new(leaf.der(), Some(&other), &logs, now).unwrap();
    assert_eq!(v.status(&sct, SctSource::X509Extension), SctStatus::Invalid);
    // Policy over the embedded SCT.
    let p = CtPolicy::new(logs.to_vec(), 1);
    let e = p
        .evaluate(leaf.der(), Some(&ca_spki), None, None, now)
        .unwrap();
    assert!(e.satisfied);
    assert_eq!(e.scts.len(), 1);
    assert_eq!(e.scts[0].source, SctSource::X509Extension);
    assert_eq!(e.scts[0].log_name.as_deref(), Some("log A"));
    // Malformed extension value.
    let broken = with_extension(&pre, &ca, &ck, oids::PRECERT_SCTS, vec![4, 1, 0]);
    assert_eq!(
        certificate_scts(&broken.cert().unwrap()),
        Err(Error::InvalidSct)
    );
    // Precertificate (poison): x509 SCTs invalid, precert ones verified
    // over the TBS without the poison.
    let poisoned = with_extension(&pre, &ca, &ck, oids::PRECERT_POISON, vec![5, 0]);
    let pc = poisoned.cert().unwrap();
    assert!(is_precertificate(&pc));
    assert_eq!(precert_tbs(&pc).unwrap().unwrap(), pre.cert().unwrap().tbs);
    let v = SctVerifier::new(poisoned.der(), Some(&ca_spki), &logs, now).unwrap();
    assert_eq!(v.status(&sct, SctSource::X509Extension), SctStatus::Valid);
    let x = Sct::sign_v1(
        &k,
        now - 1,
        &[],
        &SignedEntry::X509(poisoned.der().to_vec()),
    )
    .unwrap();
    assert_eq!(v.status(&x, SctSource::TlsExtension), SctStatus::Invalid);
    // Both extensions: unverified.
    let both = with_extension(&leaf, &ca, &ck, oids::PRECERT_POISON, vec![5, 0]);
    assert_eq!(precert_tbs(&both.cert().unwrap()), Err(Error::InvalidSct));
    let v = SctVerifier::new(both.der(), Some(&ca_spki), &logs, now).unwrap();
    assert_eq!(
        v.status(&sct, SctSource::X509Extension),
        SctStatus::Unverified
    );
    // Without either extension a precertificate SCT is invalid.
    let v = SctVerifier::new(pre.der(), Some(&ca_spki), &logs, now).unwrap();
    assert_eq!(v.status(&sct, SctSource::X509Extension), SctStatus::Invalid);
}

#[test]
fn ocsp_scts_and_policy() {
    let (ca, ck, leaf) = ca_and_leaf();
    let (ka, la) = log_key("A");
    let (kb, lb) = log_key("B");
    let now = now_ms();
    let entry = SignedEntry::X509(leaf.der().to_vec());
    let sa = Sct::sign_v1(&ka, now - 10, &[], &entry).unwrap();
    let sa2 = Sct::sign_v1(&ka, now - 20, &[], &entry).unwrap();
    let sb = Sct::sign_v1(&kb, now - 10, &[], &entry).unwrap();
    let ocsp_list = encode_sct_list(core::slice::from_ref(&sb)).unwrap();
    let id = CertId::new(
        CertIdHash::Digest(DigestAlgorithm::Sha256),
        &leaf.cert().unwrap(),
        &ca.cert().unwrap(),
    )
    .unwrap();
    let b = ResponseBuilder {
        responses: vec![SingleResponseSpec {
            cert_id: id,
            status: CertStatus::Good,
            this_update: Time::now().unwrap(),
            next_update: None,
            extensions: vec![OwnedExtension {
                oid: oids::OCSP_SCTS.as_bytes().to_vec(),
                critical: false,
                value: extension_value(&ocsp_list).unwrap(),
            }],
        }],
        ..ResponseBuilder::default()
    };
    let resp = b.sign(&ck, &ca, None).unwrap();
    assert_eq!(ocsp_response_scts(resp.der()).unwrap(), vec![sb.clone()]);
    let tls = encode_sct_list(&[sa.clone(), sa2]).unwrap();
    let logs = vec![la, lb];
    // Two SCTs of log A count once.
    let p = CtPolicy::new(logs.clone(), 2);
    let e = p.evaluate(leaf.der(), None, Some(&tls), None, now).unwrap();
    assert_eq!((e.distinct_valid_logs, e.satisfied), (1, false));
    // With the OCSP one from log B: satisfied.
    let e = p
        .evaluate(leaf.der(), None, Some(&tls), Some(resp.der()), now)
        .unwrap();
    assert_eq!((e.distinct_valid_logs, e.satisfied), (2, true));
    assert_eq!(
        e.scts.iter().map(|s| s.source).collect::<Vec<_>>(),
        [
            SctSource::TlsExtension,
            SctSource::TlsExtension,
            SctSource::OcspResponse
        ]
    );
    // A malformed TLS list contributes nothing.
    let e = p
        .evaluate(leaf.der(), None, Some(&[0, 5]), Some(resp.der()), now)
        .unwrap();
    assert_eq!((e.distinct_valid_logs, e.satisfied), (1, false));
    // min 0: always satisfied.
    let e = CtPolicy::new(logs, 0)
        .evaluate(leaf.der(), None, None, None, now)
        .unwrap();
    assert!(e.satisfied && e.scts.is_empty());
}

#[test]
fn log_list_file() {
    let (_, la) = log_key("A");
    let (_, lb) = log_key("B");
    let b64 = |l: &CtLog| formats_store::base64::encode_to_string(l.spki());
    let text = format!(
        "# test logs\nenabled_logs = a, b ,,missing\n\n[a]\ndescription = Log A # comment\nkey = {}\n[ b ]\ndescription=Log B\nkey={}\n",
        b64(&la),
        b64(&lb)
    );
    let f = parse_log_list_file(text.as_bytes()).unwrap();
    assert_eq!(f.invalid_entries, 1);
    assert_eq!(
        f.logs.iter().map(CtLog::name).collect::<Vec<_>>(),
        ["Log A", "Log B"]
    );
    assert_eq!(f.logs[0].id(), la.id());
    // Description inherited from the default section; bad key counted.
    let text = format!(
        "description = shared\nenabled_logs = a,c\n[a]\nkey = {}\n[c]\nkey = AAAA\n",
        b64(&la)
    );
    let f = parse_log_list_file(text.as_bytes()).unwrap();
    assert_eq!((f.logs.len(), f.invalid_entries), (1, 1));
    assert_eq!(f.logs[0].name(), "shared");
    let f = parse_log_list_file(b"[a]\nkey = x\n").unwrap();
    assert!(f.missing_enabled_logs && f.logs.is_empty());
    let f = parse_log_list_file(b"enabled_logs = a,b,c\n[a]\nkey = x\n[b]\ndescription = b\n[c]\ndescription = c\nkey = !!\n").unwrap();
    assert_eq!(
        f.problems,
        [
            LogEntryProblem::MissingDescription,
            LogEntryProblem::MissingKey,
            LogEntryProblem::InvalidBase64
        ]
    );
    // Syntax refused.
    for bad in [
        "enabled_logs = a\nnonsense\n",
        "enabled_logs = $x\n",
        "enabled_logs = a\n[a\n",
        ".include /etc/x\nenabled_logs = a\n",
        "enabled_logs = \"a\"\n",
    ] {
        assert_eq!(
            parse_log_list_file(bad.as_bytes()).map(|_| ()),
            Err(Error::InvalidCtLog),
            "{bad}"
        );
    }
    assert_eq!(
        parse_log_list_file(&[0xFF, 0xFE]).map(|_| ()),
        Err(Error::InvalidCtLog)
    );
}
