//! Certificate Transparency through the façade only (loopback): server
//! identity carrying an SCT list, client policy met and not met, peer SCTs
//! reported, log list file. Test logs are generated at run time.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, HOST, pump};
use crypto_core::ec::{EcCurve, EcPrivateKey};
use formats_store::key::PrivateKey;
use opentls::{
    ClientConfig, ClientConnection, CtLog, CtPolicy, ProtocolVersions, SctSource, SctStatus,
    ServerConfig, ServerConnection,
};
use pki_x509::ct::{Sct, SignedEntry};
use std::time::{SystemTime, UNIX_EPOCH};

fn log(name: &str) -> (PrivateKey, CtLog) {
    let k = PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).unwrap());
    let l = CtLog::from_spki_der(name, &k.public_key().to_der().unwrap()).unwrap();
    (k, l)
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

#[test]
fn loopback_policy() {
    let ca = Ca::new("CT CA");
    let (ka, la) = log("A");
    let (_, lb) = log("B");
    let id = ca.server();
    let leaf = id.certificates()[0].der().to_vec();
    let sct = Sct::sign_v1(&ka, now_ms() - 1000, &[], &SignedEntry::X509(leaf)).unwrap();
    let list = pki_x509::ct::encode_sct_list(&[sct]).unwrap();
    let id = id.with_signed_certificate_timestamps(&list).unwrap();
    assert!(
        ca.server()
            .with_signed_certificate_timestamps(&[0, 0])
            .is_err()
    );
    for versions in [
        ProtocolVersions::Tls13Only,
        ProtocolVersions::Tls13AndHardenedTls12,
    ] {
        let sc = ServerConfig::builder(id.clone())
            .protocol_versions(versions)
            .build()
            .unwrap();
        for (min, ok) in [(1, true), (2, false)] {
            let cc = ClientConfig::builder()
                .trust_anchors(ca.anchors())
                .protocol_versions(versions)
                .certificate_transparency(CtPolicy {
                    logs: vec![la.clone(), lb.clone()],
                    min_scts: min,
                })
                .build()
                .unwrap();
            let mut c = ClientConnection::new(&cc, HOST).unwrap();
            let mut s = ServerConnection::new(&sc);
            let (rc, _) = pump(&mut c, &mut s);
            let scts = c.peer_signed_certificate_timestamps();
            assert_eq!(scts.len(), 1);
            assert_eq!(scts[0].source(), SctSource::TlsExtension);
            assert_eq!(scts[0].status(), SctStatus::Valid);
            assert_eq!(scts[0].log_name(), Some("A"));
            assert_eq!(scts[0].log_id(), la.log_id());
            if ok {
                rc.unwrap();
            } else {
                assert!(
                    rc.unwrap_err().contains("Certificate Transparency"),
                    "{versions:?}"
                );
            }
        }
    }
}

#[test]
fn log_list_file() {
    let (_, la) = log("A");
    let spki = la.log_id();
    let k = PrivateKey::Ec(EcPrivateKey::generate(EcCurve::P256).unwrap());
    let b64 = formats_store::base64::encode_to_string(&k.public_key().to_der().unwrap());
    let text = format!("enabled_logs = x\n[x]\ndescription = Log X\nkey = {b64}\n");
    let logs = CtLog::from_openssl_log_list(text.as_bytes()).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].name(), "Log X");
    assert_ne!(logs[0].log_id(), spki);
    assert!(CtLog::from_openssl_log_list(b"enabled_logs = x, y\n[x]\nkey = AAAA\n").is_err());
    assert!(CtLog::from_spki_der("bad", b"\x30\x00").is_err());
}
