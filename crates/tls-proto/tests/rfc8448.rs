//! Traces from RFC 8448 §3 (simple 1-RTT handshake,
//! `TLS_AES_128_GCM_SHA256`, X25519): transcript, key
//! schedule, `Finished`, resumption secret and protected records, byte
//! for byte.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

mod vectors {
    pub(crate) mod rfc8448_simple;
}

use tls_proto::alert::Alert;
use tls_proto::codec::LenPrefix;
use tls_proto::handshake::msgs::{
    Certificate, CertificateVerify, ClientHello, EncryptedExtensions, NewSessionTicket,
    ServerHello, encode_finished,
};
use tls_proto::handshake::{HandshakeJoiner, HandshakeType, ext, split_message};
use tls_proto::key_schedule::{
    KeySchedule, Secret, TrafficKeys, check_finished, finished_verify_data, resumption_psk,
};
use tls_proto::kx::{KeyShare, NamedGroup};
use tls_proto::record::{ContentType, MAX_CIPHERTEXT_LEN_TLS13, RecordCipher, split_record};
use tls_proto::sigs::SignatureScheme;
use tls_proto::suites::CipherSuite;
use tls_proto::transcript::Transcript;
use vectors::rfc8448_simple as v;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const SUITE: CipherSuite = CipherSuite::Tls13Aes128GcmSha256;

fn keys(secret: &Secret) -> TrafficKeys {
    TrafficKeys::derive(secret, SUITE.aead()).unwrap()
}

#[test]
fn key_schedule_transcript_and_finished() {
    let alg = SUITE.hash();
    let server_flight = hex(v::SERVER_HS_PAYLOAD);
    let (before_fin, sfin_msg) = server_flight.split_at(server_flight.len() - 36);

    // The client queues its ClientHello, then fixes the hash
    // function on receiving the ServerHello.
    let mut t = Transcript::new();
    t.add(&hex(v::CLIENT_HELLO)).unwrap();
    t.start_hash(alg).unwrap();
    t.add(&hex(v::SERVER_HELLO)).unwrap();
    let th_sh = t.current_hash().unwrap();
    assert_eq!(th_sh.as_slice(), hex(v::TH_SERVER_HELLO));

    let ks = KeySchedule::new(alg, None).unwrap();
    let ks = ks.into_handshake(&hex(v::ECDHE)).unwrap();
    let (c_hs, s_hs) = ks.handshake_traffic_secrets(&th_sh).unwrap();
    assert_eq!(c_hs.expose_secret(), hex(v::C_HS_TRAFFIC));
    assert_eq!(s_hs.expose_secret(), hex(v::S_HS_TRAFFIC));

    let sk = keys(&s_hs);
    assert_eq!(sk.expose_key(), hex(v::S_HS_KEY));
    assert_eq!(sk.expose_iv().as_slice(), hex(v::S_HS_IV));
    let ck = keys(&c_hs);
    assert_eq!(ck.expose_key(), hex(v::C_HS_KEY));
    assert_eq!(ck.expose_iv().as_slice(), hex(v::C_HS_IV));

    // Server Finished: over ClientHello … CertificateVerify.
    t.add(before_fin).unwrap();
    let th_cv = t.current_hash().unwrap();
    let sfin = finished_verify_data(&s_hs, &th_cv).unwrap();
    assert_eq!(sfin.expose_secret(), hex(v::S_FINISHED));
    assert_eq!(&sfin_msg[4..], hex(v::S_FINISHED));
    check_finished(&s_hs, &th_cv, &sfin_msg[4..]).unwrap();
    let mut wrong = sfin_msg[4..].to_vec();
    wrong[0] ^= 1;
    assert!(check_finished(&s_hs, &th_cv, &wrong).is_err());

    t.add(sfin_msg).unwrap();
    let th_sf = t.current_hash().unwrap();
    assert_eq!(th_sf.as_slice(), hex(v::TH_SERVER_FINISHED));

    let ks = ks.into_master().unwrap();
    let (c_ap, s_ap) = ks.application_traffic_secrets(&th_sf).unwrap();
    assert_eq!(c_ap.expose_secret(), hex(v::C_AP_TRAFFIC));
    assert_eq!(s_ap.expose_secret(), hex(v::S_AP_TRAFFIC));
    let exp = ks.exporter_master_secret(&th_sf).unwrap();
    assert_eq!(exp.expose_secret(), hex(v::EXP_MASTER));
    let sk = keys(&s_ap);
    assert_eq!(sk.expose_key(), hex(v::S_AP_KEY));
    assert_eq!(sk.expose_iv().as_slice(), hex(v::S_AP_IV));
    let ck = keys(&c_ap);
    assert_eq!(ck.expose_key(), hex(v::C_AP_KEY));
    assert_eq!(ck.expose_iv().as_slice(), hex(v::C_AP_IV));

    // Client Finished: over ClientHello … server Finished.
    let cfin = finished_verify_data(&c_hs, &th_sf).unwrap();
    assert_eq!(cfin.expose_secret(), hex(v::C_FINISHED));
    t.add(&hex(v::CLIENT_FIN_PAYLOAD)).unwrap();
    let th_cf = t.current_hash().unwrap();
    assert_eq!(th_cf.as_slice(), hex(v::TH_CLIENT_FINISHED));

    let res = ks.resumption_master_secret(&th_cf).unwrap();
    assert_eq!(res.expose_secret(), hex(v::RES_MASTER));
    // Ticket with nonce 00 00 (the trace's NewSessionTicket).
    let psk = resumption_psk(&res, &[0, 0]).unwrap();
    assert_eq!(psk.expose_secret(), hex(v::RESUMPTION_PSK));
}

/// Traffic secrets taken directly from the vectors.
fn secret(h: &str) -> Secret {
    Secret::from_slice(SUITE.hash(), &hex(h)).unwrap()
}

#[test]
fn protected_records_match_byte_for_byte() {
    // Server's encrypted flight (EncryptedExtensions … Finished).
    let mut w = RecordCipher::tls13(&keys(&secret(v::S_HS_TRAFFIC))).unwrap();
    let mut wire = Vec::new();
    w.seal(
        ContentType::Handshake,
        &hex(v::SERVER_HS_PAYLOAD),
        0,
        &mut wire,
    )
    .unwrap();
    assert_eq!(wire, hex(v::SERVER_HS_RECORD));
    let mut r = RecordCipher::tls13(&keys(&secret(v::S_HS_TRAFFIC))).unwrap();
    let (n_hdr, n) = split_record(&wire, MAX_CIPHERTEXT_LEN_TLS13)
        .unwrap()
        .unwrap();
    assert_eq!(
        (n_hdr.content_type, n),
        (ContentType::ApplicationData, wire.len())
    );
    let (t, p) = r.open(&mut wire).unwrap();
    assert_eq!(t, ContentType::Handshake);
    assert_eq!(p, hex(v::SERVER_HS_PAYLOAD).as_slice());

    // Client Finished.
    let mut w = RecordCipher::tls13(&keys(&secret(v::C_HS_TRAFFIC))).unwrap();
    let mut wire = Vec::new();
    w.seal(
        ContentType::Handshake,
        &hex(v::CLIENT_FIN_PAYLOAD),
        0,
        &mut wire,
    )
    .unwrap();
    assert_eq!(wire, hex(v::CLIENT_FIN_RECORD));

    // Server, application keys: NewSessionTicket (sequence 0) then
    // application data (sequence 1).
    let mut w = RecordCipher::tls13(&keys(&secret(v::S_AP_TRAFFIC))).unwrap();
    let mut wire = Vec::new();
    w.seal(ContentType::Handshake, &hex(v::NST_PAYLOAD), 0, &mut wire)
        .unwrap();
    assert_eq!(wire, hex(v::NST_RECORD));
    wire.clear();
    w.seal(
        ContentType::ApplicationData,
        &hex(v::C_APP_PAYLOAD),
        0,
        &mut wire,
    )
    .unwrap();
    assert_eq!(wire, hex(v::S_APP_RECORD));

    // Client, application keys: data (sequence 0), then close_notify
    // decrypted on the server side.
    let mut w = RecordCipher::tls13(&keys(&secret(v::C_AP_TRAFFIC))).unwrap();
    let mut wire = Vec::new();
    w.seal(
        ContentType::ApplicationData,
        &hex(v::C_APP_PAYLOAD),
        0,
        &mut wire,
    )
    .unwrap();
    assert_eq!(wire, hex(v::C_APP_RECORD));
    let mut close = Vec::new();
    w.seal(ContentType::Alert, &[1, 0], 0, &mut close).unwrap();
    let mut r = RecordCipher::tls13(&keys(&secret(v::C_AP_TRAFFIC))).unwrap();
    r.open(&mut wire).unwrap();
    let (t, p) = r.open(&mut close).unwrap();
    assert_eq!(t, ContentType::Alert);
    assert_eq!(Alert::decode(p).unwrap(), Alert::close_notify());
}

#[test]
fn x25519_key_share() {
    let scalar: [u8; 32] = hex(v::CLIENT_X25519_PRIVATE).try_into().unwrap();
    let share = KeyShare::x25519_from_scalar(&scalar);
    assert_eq!(share.group(), NamedGroup::X25519);
    assert_eq!(share.public(), hex(v::CLIENT_X25519_PUBLIC));
    let ss = share.complete(&hex(v::SERVER_X25519_PUBLIC)).unwrap();
    assert_eq!(ss.expose_secret(), hex(v::ECDHE));
}

#[test]
fn handshake_messages_decode_and_reencode() {
    // ClientHello.
    let raw = hex(v::CLIENT_HELLO);
    let (t, body) = split_message(&raw).unwrap();
    assert_eq!(t, HandshakeType::ClientHello);
    let ch = ClientHello::decode(body).unwrap();
    assert_eq!(ch.cipher_suites, [0x1301, 0x1303, 0x1302]);
    let e = &ch.extensions;
    assert_eq!(
        ext::server_name(e.get(ext::typ::SERVER_NAME).unwrap()).unwrap(),
        b"server"
    );
    let groups = ext::u16_list(e.get(ext::typ::SUPPORTED_GROUPS).unwrap(), LenPrefix::U16).unwrap();
    assert_eq!(groups[0], NamedGroup::X25519.to_u16());
    let shares = ext::key_share_client(e.get(ext::typ::KEY_SHARE).unwrap()).unwrap();
    assert_eq!(shares, [(0x001d, hex(v::CLIENT_X25519_PUBLIC).as_slice())]);
    assert_eq!(
        ext::supported_versions_client(e.get(ext::typ::SUPPORTED_VERSIONS).unwrap()).unwrap(),
        [0x0304]
    );
    assert_eq!(
        ext::record_size_limit(e.get(ext::typ::RECORD_SIZE_LIMIT).unwrap()).unwrap(),
        0x4001
    );
    let mut out = Vec::new();
    ch.encode(&mut out).unwrap();
    assert_eq!(out, raw);

    // ServerHello.
    let raw = hex(v::SERVER_HELLO);
    let sh = ServerHello::decode(split_message(&raw).unwrap().1).unwrap();
    assert!(!sh.is_hello_retry());
    assert_eq!(sh.cipher_suite, 0x1301);
    let (g, k) = ext::key_share_server(sh.extensions.get(ext::typ::KEY_SHARE).unwrap()).unwrap();
    assert_eq!((g, k), (0x001d, hex(v::SERVER_X25519_PUBLIC).as_slice()));
    let mut out = Vec::new();
    sh.encode(&mut out).unwrap();
    assert_eq!(out, raw);

    // Server's encrypted flight, reassembled message by message.
    let mut j = HandshakeJoiner::new(1 << 16);
    j.push(&hex(v::SERVER_HS_PAYLOAD)).unwrap();
    let mut out = Vec::new();
    let msg = j.next_message().unwrap().unwrap();
    let ee = EncryptedExtensions::decode(split_message(&msg).unwrap().1).unwrap();
    assert!(ee.extensions.contains(ext::typ::SERVER_NAME));
    ee.encode(&mut out).unwrap();
    let msg = j.next_message().unwrap().unwrap();
    let cert = Certificate::decode(split_message(&msg).unwrap().1).unwrap();
    assert_eq!(cert.entries.len(), 1);
    assert!(cert.context.is_empty());
    cert.encode(&mut out).unwrap();
    let msg = j.next_message().unwrap().unwrap();
    let cv = CertificateVerify::decode(split_message(&msg).unwrap().1).unwrap();
    assert_eq!(cv.scheme, SignatureScheme::RsaPssRsaeSha256.to_u16());
    cv.encode(&mut out).unwrap();
    let msg = j.next_message().unwrap().unwrap();
    let (t, fin) = split_message(&msg).unwrap();
    assert_eq!(t, HandshakeType::Finished);
    encode_finished(fin, &mut out).unwrap();
    assert!(j.next_message().unwrap().is_none() && j.is_empty());
    assert_eq!(out, hex(v::SERVER_HS_PAYLOAD));

    // NewSessionTicket.
    let raw = hex(v::NST_PAYLOAD);
    let nst = NewSessionTicket::decode(split_message(&raw).unwrap().1).unwrap();
    assert_eq!((nst.lifetime, nst.nonce), (30, &[0u8, 0][..]));
    let mut out = Vec::new();
    nst.encode(&mut out).unwrap();
    assert_eq!(out, raw);
}
