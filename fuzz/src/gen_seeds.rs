//! Initial corpus for the fuzz targets, taken from real in-memory exchanges
//! (TLS 1.3 and 1.2 ClientHello, server's first flight, saved session).
//! Usage: `gen-seeds <corpus directory>`.

#[path = "../../crates/tls-proto/tests/common/mod.rs"]
#[allow(unreachable_pub, unused_imports, dead_code)]
mod pki;

use std::path::Path;
use std::sync::Arc;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::ticket::AeadTicketer;
use tls_proto::verify::WebPkiVerifier;

fn write(root: &Path, target: &str, name: &str, data: &[u8]) {
    let d = root.join(target);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join(name), data).unwrap();
}

fn with_sel(sel: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![sel];
    v.extend_from_slice(data);
    v
}

fn main() {
    let root = std::env::args().nth(1).unwrap_or_else(|| "corpus".into());
    let root = Path::new(&root);
    let ca = pki::Ca::new("AC fuzz");
    let cert = ca.certified(pki::Kind::P256, "DNS:serveur.example", "serverAuth");
    let ticketer = Arc::new(AeadTicketer::new(3600).unwrap());
    let sc = ServerConfig::new(Arc::new(SingleCert(cert)))
        .with_alpn(&[b"h3"])
        .unwrap()
        .with_session_tickets(ticketer, 1)
        .unwrap();
    let cc = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())))
        .with_alpn(&[b"h3"])
        .unwrap();
    for (sel, versions) in [
        (0u8, vec![ProtocolVersion::Tls13]),
        (1u8, vec![ProtocolVersion::Tls13, ProtocolVersion::Tls12]),
    ] {
        let cc = Arc::new(cc.clone().with_protocol_versions(&versions).unwrap());
        let sc = Arc::new(sc.clone().with_protocol_versions(&versions).unwrap());
        let mut c = ClientConnection::new(cc, "serveur.example").unwrap();
        let ch = c.take_tls();
        write(
            root,
            "tls-server",
            &format!("clienthello-{sel}"),
            &with_sel(sel, &ch),
        );
        let mut s = ServerConnection::new(sc);
        s.read_tls(&ch);
        s.process().unwrap();
        let flight = s.take_tls();
        write(
            root,
            "tls-client",
            &format!("flight-{sel}"),
            &with_sel(sel, &flight),
        );
        // End of the handshake, then saved session.
        c.read_tls(&flight);
        c.process().unwrap();
        let (rc, rs) = pki::pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        // Application exchange: the server's ticket is processed then.
        c.send(b"ping").unwrap();
        s.send(b"pong").unwrap();
        let (rc, rs) = pki::pump(&mut c, &mut s);
        rc.unwrap();
        rs.unwrap();
        let mut b = [0u8; 8];
        let _ = c.recv(&mut b);
        for (i, sess) in c.take_sessions().into_iter().enumerate() {
            let der = sess.to_der(0).unwrap();
            write(
                root,
                "session-der",
                &format!("session-{sel}-{i}"),
                der.expose_secret(),
            );
        }
    }
    // tls-session: scripts (selector, then steps) that complete the
    // handshake and exercise application data, KeyUpdate and close_notify.
    // Step byte: 0x00 client -> server, 0x80 server -> client, 0x40 / 0xC0
    // client / server action (op % 4: data, KeyUpdate, KeyUpdate requested,
    // close).
    let handshake = [0x00u8, 0x80, 0x00, 0x80, 0x00, 0x80];
    let post = [
        0x40u8, 0x00, 0xC0, 0x80, 0x41, 0x00, 0x80, 0xC2, 0x80, 0x00, 0x43, 0x00, 0xC3, 0x80,
    ];
    for sel in 0..4u8 {
        let mut s = vec![sel];
        s.extend_from_slice(&handshake);
        write(root, "tls-session", &format!("handshake-{sel}"), &s);
        s.extend_from_slice(&post);
        write(root, "tls-session", &format!("post-handshake-{sel}"), &s);
    }
    revocation_and_pkcs12(root, &ca);
    envelopes(root);
    hbs(root);
    composites(root);
    fndsa(root);
    hqc(root);
    tpm(root);
    println!("corpus written to {}", root.display());
}

/// DER element `tag` around `content`.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        v.push(0x80 | (b.len() - skip) as u8);
        v.extend_from_slice(&b[skip..]);
    }
    v.extend_from_slice(content);
    v
}

/// UTCTime DER of a Unix time.
fn utc(t: i64) -> Vec<u8> {
    let t = formats_store::der::Time::from_unix(t).unwrap();
    formats_store::der::to_vec(&t.utc_time().unwrap()).unwrap()
}

/// Extension `oid` (content octets) with the DER `value`.
fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut e = tlv(0x06, oid);
    if critical {
        e.extend_from_slice(&[0x01, 0x01, 0xFF]);
    }
    e.extend_from_slice(&tlv(0x04, value));
    tlv(0x30, &e)
}

/// v2 CRL issued and signed by `ca`, revoking `serials` (reason code
/// `serial % 11`, 7 skipped, reason absent for 0).
fn crl(ca: &pki::Ca, serials: &[u8], next_update: bool) -> Vec<u8> {
    use formats_store::signature::SignatureAlgorithm;
    let now = formats_store::der::Time::now().unwrap().unix();
    let alg = SignatureAlgorithm::default_for(&ca.key.public_key()).unwrap();
    let alg_der = alg.to_der().unwrap();
    let mut tbs = vec![0x02, 0x01, 0x01];
    tbs.extend_from_slice(&alg_der);
    tbs.extend_from_slice(ca.cert.cert().unwrap().subject.raw);
    tbs.extend_from_slice(&utc(now - 3600));
    if next_update {
        tbs.extend_from_slice(&utc(now + 86_400));
    }
    if !serials.is_empty() {
        let mut list = Vec::new();
        for &s in serials {
            let mut e = tlv(0x02, &[s]);
            e.extend_from_slice(&utc(now - 7200));
            let reason = s % 11;
            if reason != 0 && reason != 7 {
                // reasonCode (2.5.29.21).
                let ext = extension(&[0x55, 0x1D, 0x15], false, &tlv(0x0A, &[reason]));
                e.extend_from_slice(&tlv(0x30, &ext));
            }
            list.extend_from_slice(&tlv(0x30, &e));
        }
        tbs.extend_from_slice(&tlv(0x30, &list));
    }
    // cRLNumber (2.5.29.20).
    let number = extension(&[0x55, 0x1D, 0x14], false, &tlv(0x02, &[0x2A]));
    tbs.extend_from_slice(&tlv(0xA0, &tlv(0x30, &number)));
    let tbs = tlv(0x30, &tbs);
    let sig = ca.key.sign(&alg, &tbs).unwrap();
    let mut bits = vec![0];
    bits.extend_from_slice(&sig);
    let mut body = tbs;
    body.extend_from_slice(&alg_der);
    body.extend_from_slice(&tlv(0x03, &bits));
    tlv(0x30, &body)
}

/// Seeds of `compat-crl`, `compat-ocsp` and `compat-pkcs12`: CRLs and OCSP
/// responses signed by `ca` (inputs start with the public certificates the
/// targets use), PKCS#12 files of a key generated here (low PBKDF2
/// iteration counts, so that fuzzing stays fast). The corpus is not
/// committed (`.gitignore`).
fn revocation_and_pkcs12(root: &Path, ca: &pki::Ca) {
    use crypto_core::digest::DigestAlgorithm;
    use formats_store::der::Time;
    use formats_store::pkcs5::{Cipher, Kdf, Pbes2Params, Prf};
    use formats_store::pkcs12::{ExportParams, MacParams};
    use pki_x509::ocsp::{CertId, CertIdHash, CertStatus, ResponseBuilder, SingleResponseSpec};

    let ca_der = ca.cert.der().to_vec();
    let (leaf, leaf_key) = ca.issue(
        pki::Kind::P256,
        "DNS:leaf.example",
        "serverAuth",
        (-60, 86_400),
    );
    let leaf_der = leaf.der().to_vec();
    let cat = |parts: &[&[u8]]| parts.concat();

    // CRLs: entries (the leaf has serial 2), empty list, no nextUpdate.
    for (name, serials, next) in [
        ("revoked", &[2u8, 3, 4, 8, 0x55][..], true),
        ("empty", &[][..], true),
        ("no-next-update", &[2u8][..], false),
    ] {
        let l = crl(ca, serials, next);
        write(
            root,
            "compat-crl",
            &format!("{name}-with-issuer"),
            &cat(&[&ca_der, &l]),
        );
        write(root, "compat-crl", name, &l);
    }

    // OCSP: SHA-1 and SHA-256 CertIDs, every status, responder by name and
    // by key; an unsuccessful response.
    let now = Time::now().unwrap().unix();
    let at = |d: i64| Time::from_unix(now + d).unwrap();
    let (lc, cc) = (leaf.cert().unwrap(), ca.cert.cert().unwrap());
    for (name, hash) in [
        ("sha1", CertIdHash::Sha1),
        ("sha256", CertIdHash::Digest(DigestAlgorithm::Sha256)),
    ] {
        let id = CertId::new(hash, &lc, &cc).unwrap();
        for (status_name, status, by_key) in [
            ("good", CertStatus::Good, false),
            (
                "revoked",
                CertStatus::Revoked {
                    time: at(-7200),
                    reason: Some(1),
                },
                true,
            ),
            ("unknown", CertStatus::Unknown, false),
        ] {
            let b = ResponseBuilder {
                responses: vec![SingleResponseSpec {
                    cert_id: id.clone(),
                    status,
                    this_update: at(-60),
                    next_update: Some(at(3600)),
                    extensions: Vec::new(),
                }],
                by_key,
                produced_at: Some(at(-30)),
                ..ResponseBuilder::default()
            };
            let r = b.sign(&ca.key, &ca.cert, None).unwrap();
            write(
                root,
                "compat-ocsp",
                &format!("{name}-{status_name}"),
                &cat(&[&ca_der, &leaf_der, r.der()]),
            );
        }
    }
    write(
        root,
        "compat-ocsp",
        "malformed-request",
        &cat(&[&ca_der, &[0x30, 0x03, 0x0A, 0x01, 0x01]]),
    );

    // PKCS#12 (password "pw"): PBMAC1 + PBES2, no MAC, plaintext bags.
    let pbe = Some(Pbes2Params {
        kdf: Kdf::Pbkdf2 {
            prf: Prf::HmacSha256,
            iterations: 2,
        },
        cipher: Cipher::Aes128Cbc,
        salt_len: 8,
    });
    let mac = Some(MacParams::Pbmac1 {
        prf: Prf::HmacSha256,
        iterations: 2,
        salt_len: 8,
    });
    for (name, key_pbe, cert_pbe, mac) in [
        ("pbmac1-pbes2", pbe, pbe, mac),
        ("pbmac1-plain", None, None, mac),
        ("nomac-pbes2", pbe, pbe, None),
        ("nomac-plain", None, None, None),
    ] {
        let params = ExportParams {
            key_pbe,
            cert_pbe,
            mac,
        };
        let der = formats_store::pkcs12::export(
            Some(&leaf_key),
            Some(&leaf_der),
            &[&ca_der],
            Some("fuzz"),
            b"pw",
            &params,
        )
        .unwrap();
        write(root, "compat-pkcs12", name, der.expose_secret());
    }
    let params = ExportParams {
        key_pbe: None,
        cert_pbe: pbe,
        mac,
    };
    let der =
        formats_store::pkcs12::export(None, None, &[&ca_der, &leaf_der], None, b"pw", &params)
            .unwrap();
    write(root, "compat-pkcs12", "certs-only", der.expose_secret());
}

/// opentls-envelope: one envelope of each kind (docs/specs/envelope.md).
/// crypto-pubkey: valid FN-DSA keys (arms 11 and 12) and a well-formed
/// signature over another message than the target's (it must be refused).
fn fndsa(root: &Path) {
    use crypto_core::pqc::{FnDsaParams, FnDsaPrivateKey};
    for (i, (p, n)) in [(FnDsaParams::FnDsa512, 512), (FnDsaParams::FnDsa1024, 1024)]
        .into_iter()
        .enumerate()
    {
        let k = FnDsaPrivateKey::from_seed(p, &[i as u8; 48]);
        let mut v = vec![11u8, i as u8];
        v.extend_from_slice(k.public_key().as_bytes());
        v.push(0);
        v.extend_from_slice(&k.sign(b"another message").unwrap());
        write(root, "crypto-pubkey", &format!("fndsa-pk-{n}"), &v);
        let mut v = vec![12u8, i as u8];
        v.extend_from_slice(k.to_bytes().expose_secret());
        write(root, "crypto-pubkey", &format!("fndsa-sk-{n}"), &v);
    }
}

/// crypto-hqc: a valid encapsulation key (mode 0) and a valid ciphertext
/// under its seed (mode 1) for each parameter set.
fn hqc(root: &Path) {
    use crypto_core::pqc::{HqcDecapsKey, HqcParams};
    for (i, p) in [HqcParams::Hqc1, HqcParams::Hqc3, HqcParams::Hqc5].into_iter().enumerate() {
        let seed = [i as u8 + 1; 32];
        let dk = HqcDecapsKey::from_seed(p, &seed);
        let ek = dk.encaps_key();
        let mut v = vec![i as u8, 0];
        v.extend_from_slice(ek.as_bytes());
        write(root, "crypto-hqc", &format!("ek-{}", p.name()), &v);
        let (ct, _) = ek.encapsulate().unwrap();
        let mut v = vec![i as u8, 1];
        v.extend_from_slice(&seed);
        v.extend_from_slice(&ct);
        write(root, "crypto-hqc", &format!("ct-{}", p.name()), &v);
    }
}

fn envelopes(root: &Path) {
    use opentls::{KeyPair, PasswordHash, SealingKey, SecurityProfile, Signer};
    let key = SealingKey::generate().unwrap();
    write(
        root,
        "opentls-envelope",
        "sealed",
        &key.seal(b"plaintext", b"aad").unwrap().to_bytes(),
    );
    write(
        root,
        "opentls-envelope",
        "protected-key",
        &key.to_protected(b"password").unwrap(),
    );
    write(
        root,
        "opentls-envelope",
        "password-hash",
        &PasswordHash::new(b"password").unwrap().to_bytes(),
    );
    for profile in [
        SecurityProfile::Standard,
        SecurityProfile::PostQuantumHybrid,
    ] {
        let sig = KeyPair::generate(profile).unwrap().sign(b"data").unwrap();
        write(
            root,
            "opentls-envelope",
            &format!("signature-{profile:?}"),
            &sig.to_bytes(),
        );
    }
}

/// crypto-hbs: the HSS (RFC 8554 Appendix F, RFC 9858 Appendix A) and XMSS
/// reference vectors of `crypto-core/tests/data/hbs`, in the target's
/// layout (selector, `u16` key and message lengths, key, message,
/// signature).
fn hbs(root: &Path) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/crypto-core/tests/data/hbs");
    let unhex = |h: &str| -> Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let mut n = 0;
    for file in ["rfc8554-appendix-f.txt", "rfc9858-appendix-a.txt", "xmss-reference.txt"] {
        let text = std::fs::read_to_string(dir.join(file)).unwrap();
        for block in text.split("\n[").skip(1) {
            let field = |k: &str| {
                unhex(
                    block
                        .lines()
                        .find_map(|l| l.strip_prefix(&format!("{k} = ")))
                        .unwrap(),
                )
            };
            let (pk, msg, sig) = (field("pk"), field("msg"), field("sig"));
            let sel = if block.starts_with("XMSSMT") {
                3
            } else if block.starts_with("XMSS") {
                2
            } else {
                0
            };
            let mut v = vec![sel];
            v.extend((pk.len() as u16).to_be_bytes());
            v.extend((msg.len() as u16).to_be_bytes());
            v.extend(&pk);
            v.extend(&msg);
            v.extend(&sig);
            write(root, "crypto-hbs", &format!("vector-{n}"), &v);
            n += 1;
        }
    }
}

/// Composite ML-DSA (RFC 10073) seeds: the appendix E certificates, PKCS#8
/// keys and SPKIs of three variants (EdDSA, ECDSA, RSA classical
/// components), and a CSR signed with a composite key, for the X.509, key
/// and decoder targets.
fn composites(root: &Path) {
    use formats_store::base64::decode_public_to_vec;
    use formats_store::key::{KeySpec, PrivateKey};
    use pki_x509::csr::RequestBuilder;

    const VECTORS: &str =
        include_str!("../../crates/pki-x509/tests/data/composite_mldsa_rfc10073/vectors.txt");
    const KEEP: [&str; 3] = [
        "id-MLDSA44-Ed25519-SHA512",
        "id-MLDSA65-ECDSA-P256-SHA512",
        "id-MLDSA44-RSA2048-PSS-SHA256",
    ];
    let mut tc = "";
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let Some((k, v)) = line.split_once(" = ") else {
            continue;
        };
        if k == "tcId" {
            tc = v;
            continue;
        }
        if !KEEP.contains(&tc) {
            continue;
        }
        let der = decode_public_to_vec(v.as_bytes()).unwrap();
        let name = tc.trim_start_matches("id-");
        match k {
            "x5c" => {
                for t in ["x509-cert", "fs-decoder", "compat-d2i-x509"] {
                    write(root, t, &format!("composite-{name}"), &der);
                }
                let c = pki_x509::certificate::Certificate::parse(&der).unwrap();
                for t in ["fs-public-key", "compat-d2i-key"] {
                    write(root, t, &format!("composite-spki-{name}"), c.spki);
                }
            }
            "sk_pkcs8" => {
                for t in ["fs-private-key", "fs-decoder", "compat-d2i-key"] {
                    write(root, t, &format!("composite-key-{name}"), &der);
                }
            }
            _ => {}
        }
    }
    let k = PrivateKey::generate(KeySpec::CompositeMlDsa(
        crypto_core::pqc::CompositeMlDsaParams::MlDsa44Ed25519,
    ))
    .unwrap();
    let subject = vec![0x30, 0x00];
    let csr = RequestBuilder { subject }.sign(&k, None).unwrap();
    write(root, "x509-csr", "composite-csr", csr.der());
}

/// fs-tpm: a well-formed blob of each kind (arbitrary contents) and the
/// parameters of each TPM response, alone and as answers to `open`.
fn tpm(root: &Path) {
    use crypto_core::digest::{DigestAlgorithm, hash};
    use crypto_core::ec::{EcCurve, EcPrivateKey};
    let sized = |v: &mut Vec<u8>, d: &[u8]| {
        v.extend_from_slice(&(d.len() as u16).to_be_bytes());
        v.extend_from_slice(d);
    };
    let key = EcPrivateKey::generate(EcCurve::P256).unwrap();
    let point = key.public_key().to_sec1(false);
    // Public area of the primary key, then its name.
    let mut public = vec![
        0, 0x23, 0, 0x0B, 0, 3, 4, 0x72, 0, 0, 0, 6, 0, 0x80, 0, 0x43, 0, 0x10, 0, 3, 0, 0x10,
    ];
    sized(&mut public, &point[1..33]);
    sized(&mut public, &point[33..]);
    let mut name = vec![0, 0x0B];
    let mut digest = [0; 32];
    hash(DigestAlgorithm::Sha256, &public, &mut digest).unwrap();
    name.extend_from_slice(&digest);
    let mut creation = Vec::new();
    sized(&mut creation, &[1; 40]);
    sized(&mut creation, &[2; 32]);
    creation.extend_from_slice(&[0x80, 0x21, 0x40, 0, 0, 1]);
    sized(&mut creation, &[3; 32]);

    let mut primary = Vec::new();
    sized(&mut primary, &public);
    primary.extend_from_slice(&creation);
    sized(&mut primary, &name);
    let mut created = Vec::new();
    sized(&mut created, &[4; 190]);
    sized(&mut created, &[5; 46]);
    created.extend_from_slice(&creation);
    let mut pcrs = vec![0, 0, 0, 20, 0, 0, 0, 1, 0, 0x0B, 3, 0x81, 0, 0, 0, 0, 0, 2];
    sized(&mut pcrs, &[6; 32]);
    sized(&mut pcrs, &[7; 32]);
    let session = |handle: &[u8], params: &[u8]| {
        let mut v = handle.to_vec();
        v.extend_from_slice(&(params.len() as u32).to_be_bytes());
        v.extend_from_slice(params);
        sized(&mut v, &[8; 32]);
        v.push(1);
        sized(&mut v, &[9; 32]);
        v
    };
    for (n, d) in [("primary", &primary), ("created", &created), ("pcrs", &pcrs)] {
        write(root, "fs-tpm", n, d);
        write(root, "fs-tpm", &format!("{n}-session"), &session(&[], d));
    }

    // Answers: TPM2_StartAuthSession, TPM2_CreatePrimary, TPM2_FlushContext.
    let mut started = vec![2, 0, 0, 0];
    sized(&mut started, &[10; 32]);
    let mut answers = Vec::new();
    for body in [started, session(&[0x80, 0, 0, 0], &primary), vec![]] {
        answers.push(0);
        sized(&mut answers, &body);
    }
    for (flags, attributes, policy, pcrs) in [
        (0u8, [4u8, 0x52], 0, [0u8; 3]),
        (1, [0, 0x52], 0, [0; 3]),
        (2, [4, 0x92], 32, [0x81, 0, 0]),
        (3, [0, 0x92], 32, [0x81, 0, 0]),
    ] {
        let mut object = vec![0, 8, 0, 0x0B, 0, 0];
        object.extend_from_slice(&attributes);
        sized(&mut object, &vec![11; policy]);
        object.extend_from_slice(&[0, 0x10]);
        sized(&mut object, &[12; 32]);
        let mut blob = b"OTPM\x01\x01\x01".to_vec();
        blob.push(flags);
        blob.extend_from_slice(&name);
        blob.extend_from_slice(&pcrs);
        sized(&mut blob, &object);
        sized(&mut blob, &[13; 190]);
        blob.extend_from_slice(&[14; 12]);
        blob.extend_from_slice(&48u32.to_be_bytes());
        blob.extend_from_slice(&[15; 48]);
        formats_store::tpm::SealedBlob::parse(&blob).unwrap();
        write(root, "fs-tpm", &format!("blob-{flags}"), &blob);
        let mut open = Vec::new();
        sized(&mut open, &blob);
        open.extend_from_slice(&answers);
        write(root, "fs-tpm", &format!("open-{flags}"), &open);
    }
}
