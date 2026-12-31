//! Application hooks and server-side session stores, in memory:
//! `ClientHello` inspection (seen before negotiation, refusal with an
//! alert), message observation and `Finished` values, TLS 1.3 stateful
//! tickets, TLS 1.2 resumption by session identifier, tickets under a
//! derived application key.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod common;

use common::{Ca, Kind, pump};
use crypto_core::secret::SecretBytes;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tls_proto::Error;
use tls_proto::alert::AlertDescription;
use tls_proto::client::ClientConnection;
use tls_proto::config::{ClientConfig, ServerConfig};
use tls_proto::handshake::msgs::ClientHello;
use tls_proto::hooks::{CONTENT_HANDSHAKE, ClientHelloHook, MessageObserver, ReconfigureStage};
use tls_proto::server::ServerConnection;
use tls_proto::sign::SingleCert;
use tls_proto::suites::ProtocolVersion;
use tls_proto::ticket::{
    AeadTicketer, ServerSession, SessionStore, StatefulTicketer, StoredSession, Ticketer,
    ticket_key_name,
};
use tls_proto::verify::WebPkiVerifier;

const HOST: &str = "serveur.example";

fn configs(ca: &Ca) -> (ClientConfig, ServerConfig) {
    let cert = ca.certified(Kind::P256, &format!("DNS:{HOST}"), "serverAuth");
    let client = ClientConfig::new(Arc::new(WebPkiVerifier::new(ca.store())));
    let server = ServerConfig::new(Arc::new(SingleCert(cert)));
    (client, server)
}

fn run(
    cc: &Arc<ClientConfig>,
    sc: &Arc<ServerConfig>,
    session: Option<StoredSession>,
) -> (
    ClientConnection,
    ServerConnection,
    Result<(), Error>,
    Result<(), Error>,
) {
    let mut c = ClientConnection::with_session(Arc::clone(cc), HOST, session).unwrap();
    let mut s = ServerConnection::new(Arc::clone(sc));
    let (rc, rs) = pump(&mut c, &mut s);
    (c, s, rc, rs)
}

struct Hook {
    seen: Mutex<Vec<(Vec<u16>, usize)>>,
    refuse: bool,
}

impl ClientHelloHook for Hook {
    fn client_hello(&self, hello: &ClientHello<'_>) -> Result<(), Error> {
        self.seen.lock().unwrap().push((
            hello.extensions.types().collect(),
            hello.cipher_suites.len(),
        ));
        if self.refuse {
            return Err(Error::protocol(
                AlertDescription::UnrecognizedName,
                "refused by the hook",
            ));
        }
        Ok(())
    }
}

#[test]
fn client_hello_hook() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let hook = Arc::new(Hook {
        seen: Mutex::new(Vec::new()),
        refuse: false,
    });
    let sc2 = sc.clone().with_client_hello_hook(Arc::clone(&hook) as _);
    let (cc, sc2) = (Arc::new(cc), Arc::new(sc2));
    let (_, _, rc, rs) = run(&cc, &sc2, None);
    rc.unwrap();
    rs.unwrap();
    let seen = hook.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].0.contains(&0), "server_name seen");
    assert!(seen[0].1 >= 3);
    drop(seen);

    let refuse = Arc::new(Hook {
        seen: Mutex::new(Vec::new()),
        refuse: true,
    });
    let sc3 = Arc::new(sc.with_client_hello_hook(refuse));
    let (_, _, rc, rs) = run(&cc, &sc3, None);
    assert!(rs.is_err());
    assert!(matches!(
        rc,
        Err(Error::AlertReceived(AlertDescription::UnrecognizedName))
    ));
}

/// Changes the configuration at one stage only.
struct Late {
    stage: ReconfigureStage,
    change: Box<dyn Fn(ServerConfig) -> Result<ServerConfig, Error> + Send + Sync>,
}

impl ClientHelloHook for Late {
    fn client_hello(&self, _: &ClientHello<'_>) -> Result<(), Error> {
        Ok(())
    }

    fn reconfigure(
        &self,
        stage: ReconfigureStage,
        current: &ServerConfig,
    ) -> Result<Option<ServerConfig>, Error> {
        if stage == self.stage {
            (self.change)(current.clone()).map(Some)
        } else {
            Ok(None)
        }
    }
}

#[test]
fn reconfigured_during_the_handshake() {
    use ReconfigureStage::{Certificate, ClientHello as Hello, Negotiated};
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let versions = [
        (ProtocolVersion::Tls13, "1.3"),
        (ProtocolVersion::Tls12, "1.2"),
    ];
    let both = [ProtocolVersion::Tls13, ProtocolVersion::Tls12];
    let run_with = |v, base: &ServerConfig, stage, change| {
        let cc = Arc::new(cc.clone().with_protocol_versions(&[v]).unwrap());
        let sc = base.clone().with_protocol_versions(&both).unwrap();
        let hook = Arc::new(Late { stage, change });
        run(&cc, &Arc::new(sc.with_client_hello_hook(hook)), None)
    };
    let verifier = Arc::new(WebPkiVerifier::new(ca.store()));
    for (v, name) in versions {
        for stage in [Hello, Certificate, Negotiated] {
            // A client certificate becomes mandatory: this client has none.
            let auth = verifier.clone();
            let change = Box::new(move |c: ServerConfig| Ok(c.with_client_auth(auth.clone())));
            let (_, s, _, rs) = run_with(v, &sc, stage, change);
            assert!(rs.is_err(), "{name} {stage:?}: client without certificate");
            assert!(s.is_handshaking());
            // And the reverse: no longer requested.
            let base = sc.clone().with_client_auth(verifier.clone());
            let change = Box::new(|c: ServerConfig| Ok(c.without_client_auth()));
            let (_, _, rc, rs) = run_with(v, &base, stage, change);
            rc.unwrap();
            rs.unwrap();
            // A change that cannot be applied aborts the handshake.
            let change = Box::new(|_: ServerConfig| Err(Error::InvalidConfig("refused")));
            let (_, s, _, rs) = run_with(v, &sc, stage, change);
            assert!(rs.is_err() && s.is_handshaking());
        }
    }
    // Versions: only before the negotiation.
    let only13 = |c: ServerConfig| c.with_protocol_versions(&[ProtocolVersion::Tls13]);
    let (_, s, _, rs) = run_with(ProtocolVersion::Tls12, &sc, Hello, Box::new(only13));
    assert!(rs.is_err() && s.is_handshaking());
}

#[derive(Default)]
struct Observer(Mutex<Vec<(bool, u8, u8)>>);

impl MessageObserver for Observer {
    fn message(&self, sent: bool, content_type: u8, message: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push((sent, content_type, message.first().copied().unwrap_or(0)));
    }
}

#[test]
fn message_observer_and_finished() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let (oc, os) = (Arc::new(Observer::default()), Arc::new(Observer::default()));
    let cc = Arc::new(cc.with_message_observer(Arc::clone(&oc) as _));
    let sc = Arc::new(sc.with_message_observer(Arc::clone(&os) as _));
    let (c, s, rc, rs) = run(&cc, &sc, None);
    rc.unwrap();
    rs.unwrap();
    let hs = |o: &Observer| -> Vec<(bool, u8)> {
        o.0.lock()
            .unwrap()
            .iter()
            .filter(|e| e.1 == CONTENT_HANDSHAKE)
            .map(|e| (e.0, e.2))
            .collect()
    };
    // Client: ClientHello sent, then ServerHello … Finished received,
    // Finished sent.
    let client = hs(&oc);
    assert_eq!(client.first(), Some(&(true, 1)));
    assert_eq!(client.last(), Some(&(true, 20)));
    assert!(client.contains(&(false, 2)) && client.contains(&(false, 20)));
    let server = hs(&os);
    assert_eq!(server.first(), Some(&(false, 1)));
    assert_eq!(server.last(), Some(&(false, 20)));
    // Each side's Finished is the other's received one.
    assert!(!c.finished_sent().is_empty());
    assert_eq!(c.finished_sent(), s.finished_received());
    assert_eq!(c.finished_received(), s.finished_sent());
}

/// Hello randoms: zeros before the handshake, then the same on both sides
/// (TLS 1.3, TLS 1.2, after a `HelloRetryRequest`), and the client's is the
/// one of the secret log; secrets for `SSL_SESSION_get_master_key`.
#[test]
fn hello_randoms_and_session_secrets() {
    use tls_proto::kx::NamedGroup;
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let v12 = [ProtocolVersion::Tls12];
    let cases = [
        (cc.clone(), sc.clone()),
        (
            cc.clone()
                .with_groups(
                    &[NamedGroup::X25519, NamedGroup::Secp384r1],
                    &[NamedGroup::X25519],
                )
                .unwrap(),
            sc.clone().with_groups(&[NamedGroup::Secp384r1]).unwrap(),
        ),
        (
            cc.with_protocol_versions(&v12).unwrap(),
            sc.with_protocol_versions(&v12).unwrap(),
        ),
    ];
    for (i, (cc, sc)) in cases.into_iter().enumerate() {
        let idle = ServerConnection::new(Arc::new(sc.clone()));
        assert_eq!(idle.client_random(), &[0; 32]);
        assert_eq!(idle.server_random(), &[0; 32]);
        assert!(idle.tls12_master_secret().is_none());
        let (c, s, rc, rs) = run(&Arc::new(cc), &Arc::new(sc), None);
        rc.unwrap();
        rs.unwrap();
        assert_ne!(c.client_random(), &[0; 32]);
        assert_ne!(c.server_random(), &[0; 32]);
        assert_ne!(c.server_random(), c.client_random());
        assert_eq!(c.client_random(), s.client_random());
        assert_eq!(c.server_random(), s.server_random());
        let secret = c.tls12_master_secret().map(|m| m.expose_secret().to_vec());
        assert_eq!(secret.is_some(), i == 2, "TLS 1.2 only");
        assert_eq!(
            secret,
            s.tls12_master_secret().map(|m| m.expose_secret().to_vec())
        );
    }
}

#[derive(Default)]
struct Store(Mutex<HashMap<Vec<u8>, Vec<u8>>>);

impl SessionStore for Store {
    fn store(&self, id: &[u8], state: &[u8]) {
        assert!(ServerSession::decode(state).is_some());
        self.0.lock().unwrap().insert(id.to_vec(), state.to_vec());
    }

    fn find(&self, id: &[u8]) -> Option<SecretBytes> {
        self.0
            .lock()
            .unwrap()
            .get(id)
            .map(|s| SecretBytes::from_slice(s))
    }
}

#[test]
fn stateful_tickets_tls13() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let store = Arc::new(Store::default());
    let t = Arc::new(StatefulTicketer::new(Arc::clone(&store) as _, 300).unwrap());
    let sc = Arc::new(sc.with_session_tickets(t, 1).unwrap());
    let cc = Arc::new(cc);
    let (mut c, _, rc, rs) = run(&cc, &sc, None);
    rc.unwrap();
    rs.unwrap();
    let sessions = c.take_sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(store.0.lock().unwrap().len(), 1);
    let (c, s, rc, rs) = run(&cc, &sc, sessions.into_iter().next());
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed() && s.is_resumed());
    // Unknown identifier: full handshake.
    store.0.lock().unwrap().clear();
    let (mut c, _, _, _) = run(&cc, &sc, None);
    let (c2, _, rc, _) = run(&cc, &sc, c.take_sessions().pop());
    rc.unwrap();
    assert!(c2.is_resumed());
    drop(c);
}

/// A client certificate made mandatory after the resumption is accepted (ALPN
/// callback): a session without one is refused, never let through.
#[test]
fn certificate_required_after_resumption() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    for v in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        let t = StatefulTicketer::new(Arc::new(Store::default()), 300).unwrap();
        let cc = Arc::new(cc.clone().with_protocol_versions(&[v]).unwrap());
        let sc = sc.clone().with_protocol_versions(&[v]).unwrap();
        let sc = sc.with_session_tickets(Arc::new(t), 1).unwrap();
        let (mut c, _, rc, rs) = run(&cc, &Arc::new(sc.clone()), None);
        rc.unwrap();
        rs.unwrap();
        let session = c.take_sessions().pop();
        assert!(session.is_some());
        let verifier = Arc::new(WebPkiVerifier::new(ca.store()));
        let late = Late {
            stage: ReconfigureStage::Negotiated,
            change: Box::new(move |c| Ok(c.with_client_auth(verifier.clone()))),
        };
        let sc = Arc::new(sc.with_client_hello_hook(Arc::new(late)));
        let (_, s, _, rs) = run(&cc, &sc, session);
        assert!(
            matches!(&rs, Err(e) if e.to_string().contains("now required")),
            "{v:?}: {rs:?}"
        );
        assert!(s.is_handshaking());
    }
}

#[test]
fn session_id_resumption_tls12() {
    let ca = Ca::new("Test CA");
    let (cc, sc) = configs(&ca);
    let v = [ProtocolVersion::Tls12];
    let store = Arc::new(Store::default());
    let cc = Arc::new(cc.with_protocol_versions(&v).unwrap());
    let sc = Arc::new(
        sc.with_protocol_versions(&v)
            .unwrap()
            .with_session_store(Arc::clone(&store) as _),
    );
    let (mut c, _, rc, rs) = run(&cc, &sc, None);
    rc.unwrap();
    rs.unwrap();
    let mut sessions = c.take_sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(store.0.lock().unwrap().len(), 1);
    let session = sessions.remove(0);
    // Same master secret on both sides, and in the connection.
    let state = store.0.lock().unwrap().values().next().unwrap().clone();
    let master = c.tls12_master_secret().unwrap().expose_secret();
    assert_eq!(master.len(), 48);
    assert_eq!(session.secret().expose_secret(), master);
    let stored = ServerSession::decode(&state).unwrap();
    assert_eq!(stored.secret().expose_secret(), master);
    let der = session.to_der(0).unwrap();
    let (session, _) = StoredSession::from_der(der.expose_secret()).unwrap();
    let (c, s, rc, rs) = run(&cc, &sc, Some(session));
    rc.unwrap();
    rs.unwrap();
    assert!(c.is_resumed() && s.is_resumed());
}

#[test]
fn derived_ticket_keys() {
    let name = [7u8; 16];
    let a = AeadTicketer::derived(name, &[1u8; 32], 300).unwrap();
    let b = AeadTicketer::derived(name, &[1u8; 32], 300).unwrap();
    let other = AeadTicketer::derived(name, &[2u8; 32], 300).unwrap();
    let t = a.encrypt(b"state").unwrap();
    assert_eq!(ticket_key_name(&t), Some(name));
    assert_eq!(b.decrypt(&t).unwrap().expose_secret(), b"state");
    assert!(other.decrypt(&t).is_none());
    assert!(AeadTicketer::derived(name, &[1u8; 8], 300).is_err());
}
