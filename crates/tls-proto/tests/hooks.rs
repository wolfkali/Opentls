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
use tls_proto::hooks::{CONTENT_HANDSHAKE, ClientHelloHook, MessageObserver};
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
