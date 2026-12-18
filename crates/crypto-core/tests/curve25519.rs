//! X25519 / Ed25519: RFC 7748 and 8032 vectors, and comparison with
//! `openssl`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::*;
use crypto_core::curve25519::{
    Ed25519PrivateKey, Ed25519PublicKey, Ed25519Variant, X25519PrivateKey,
};

fn arr32(h: &str) -> [u8; 32] {
    unhex(h).try_into().unwrap()
}

#[test]
fn rfc7748_vectors() {
    let k = X25519PrivateKey::from_bytes(&arr32(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
    ));
    let out = k
        .diffie_hellman(&arr32(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        ))
        .unwrap();
    assert_eq!(
        hex(out.expose_secret()),
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    );
    // §6.1: Alice and Bob.
    let a = X25519PrivateKey::from_bytes(&arr32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let b = X25519PrivateKey::from_bytes(&arr32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    assert_eq!(
        hex(&a.public_key()),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        hex(&b.public_key()),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    );
    let s = a.diffie_hellman(&b.public_key()).unwrap();
    assert_eq!(
        hex(s.expose_secret()),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
    assert_eq!(
        s.expose_secret(),
        b.diffie_hellman(&a.public_key()).unwrap().expose_secret()
    );
    // Small-order point: all-zero secret refused (like OpenSSL).
    assert!(a.diffie_hellman(&[0u8; 32]).is_err());
    let mut one = [0u8; 32];
    one[0] = 1;
    assert!(a.diffie_hellman(&one).is_err());
}

#[test]
fn rfc8032_vectors() {
    let k = Ed25519PrivateKey::from_seed(&arr32(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    assert_eq!(
        hex(&k.public_key().to_bytes()),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let sig = k.sign(b"", Ed25519Variant::Pure).unwrap();
    assert_eq!(
        hex(&sig),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    k.public_key()
        .verify(b"", &sig, Ed25519Variant::Pure)
        .unwrap();
    // Test 2 (one byte).
    let k = Ed25519PrivateKey::from_seed(&arr32(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let sig = k.sign(&[0x72], Ed25519Variant::Pure).unwrap();
    assert_eq!(
        hex(&sig),
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    );
}

#[test]
fn verification_rules() {
    let k = Ed25519PrivateKey::generate().unwrap();
    let pk = k.public_key();
    let sig = k.sign(b"msg", Ed25519Variant::Pure).unwrap();
    pk.verify(b"msg", &sig, Ed25519Variant::Pure).unwrap();
    assert!(pk.verify(b"msh", &sig, Ed25519Variant::Pure).is_err());
    // S ≥ L refused (S + L).
    let mut bad = sig;
    let l = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(bad[32 + i]) + u16::from(l[i]) + carry;
        bad[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert!(pk.verify(b"msg", &bad, Ed25519Variant::Pure).is_err());
    // Public key off the curve.
    let mut p = pk.to_bytes();
    p[0] ^= 1;
    let maybe = Ed25519PublicKey::from_bytes(&p);
    assert!(maybe.verify(b"msg", &sig, Ed25519Variant::Pure).is_err());
}

fn pkcs8(oid_last: u8, seed: &[u8]) -> Vec<u8> {
    der_seq(&[
        der_uint(&[0]),
        der_seq(&[der_tlv(0x06, &[0x2b, 0x65, oid_last])]),
        der_tlv(0x04, &der_tlv(0x04, seed)),
    ])
}

fn spki(oid_last: u8, key: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend_from_slice(key);
    der_seq(&[
        der_seq(&[der_tlv(0x06, &[0x2b, 0x65, oid_last])]),
        der_tlv(0x03, &bits),
    ])
}

#[test]
fn ed25519_signatures_are_identical_to_openssl() {
    if !openssl_available() {
        return;
    }
    for i in 0..4u64 {
        let k = Ed25519PrivateKey::generate().unwrap();
        let path = temp_file("ed.der", &pkcs8(0x70, k.seed().expose_secret()));
        let msg = test_bytes(i as usize * 50, i);
        let msgp = temp_file("ed.msg", &msg);
        let run = |opts: &[&str]| {
            let mut a = vec![
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                path.to_str().unwrap(),
                "-keyform",
                "DER",
                "-in",
                msgp.to_str().unwrap(),
            ];
            a.extend_from_slice(opts);
            openssl(&a, b"")
        };
        let ours = k.sign(&msg, Ed25519Variant::Pure).unwrap();
        assert_eq!(hex(&ours), hex(&run(&[])));
        // The public key matches too.
        let pubder = openssl(
            &[
                "pkey",
                "-inform",
                "DER",
                "-in",
                path.to_str().unwrap(),
                "-pubout",
                "-outform",
                "DER",
            ],
            b"",
        );
        assert_eq!(&pubder[pubder.len() - 32..], &k.public_key().to_bytes());
    }
}

#[test]
fn x25519_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for _ in 0..4 {
        let theirs = openssl(&["genpkey", "-algorithm", "X25519", "-outform", "DER"], b"");
        let tpath = temp_file("x.der", &theirs);
        let tpub = openssl(
            &[
                "pkey",
                "-inform",
                "DER",
                "-in",
                tpath.to_str().unwrap(),
                "-pubout",
                "-outform",
                "DER",
            ],
            b"",
        );
        let their_pub: [u8; 32] = tpub[tpub.len() - 32..].try_into().unwrap();
        let ours = X25519PrivateKey::generate().unwrap();
        let opath = temp_file("x-ours.der", &spki(0x6e, &ours.public_key()));
        let z = openssl(
            &[
                "pkeyutl",
                "-derive",
                "-inkey",
                tpath.to_str().unwrap(),
                "-keyform",
                "DER",
                "-peerkey",
                opath.to_str().unwrap(),
                "-peerform",
                "DER",
            ],
            b"",
        );
        assert_eq!(
            hex(ours.diffie_hellman(&their_pub).unwrap().expose_secret()),
            hex(&z)
        );
        // Our private key loaded by OpenSSL yields the same public key.
        let ppath = temp_file("x-priv.der", &pkcs8(0x6e, ours.to_bytes().expose_secret()));
        let p = openssl(
            &[
                "pkey",
                "-inform",
                "DER",
                "-in",
                ppath.to_str().unwrap(),
                "-pubout",
                "-outform",
                "DER",
            ],
            b"",
        );
        assert_eq!(&p[p.len() - 32..], &ours.public_key());
    }
}
