//! X448 / Ed448: RFC 7748 and 8032 vectors, and comparison with `openssl`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::*;
use crypto_core::curve448::{Ed448PrivateKey, Ed448PublicKey, Ed448Variant, X448PrivateKey};

fn arr<const N: usize>(h: &str) -> [u8; N] {
    unhex(h).try_into().unwrap()
}

#[test]
fn rfc7748_x448() {
    let k = X448PrivateKey::from_bytes(&arr(
        "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3",
    ));
    let out = k
        .diffie_hellman(&arr(
            "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086",
        ))
        .unwrap();
    assert_eq!(
        hex(out.expose_secret()),
        "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f"
    );
    let a = X448PrivateKey::from_bytes(&arr(
        "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b",
    ));
    let b = X448PrivateKey::from_bytes(&arr(
        "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d",
    ));
    assert_eq!(
        hex(&a.public_key()),
        "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0"
    );
    assert_eq!(
        hex(&b.public_key()),
        "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
    );
    let s = a.diffie_hellman(&b.public_key()).unwrap();
    assert_eq!(
        hex(s.expose_secret()),
        "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d"
    );
    assert!(a.diffie_hellman(&[0u8; 56]).is_err());
}

#[test]
fn rfc8032_ed448() {
    for (sk, pk, msg, sig) in [
        (
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
            "",
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
        ),
        (
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
            "03",
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00",
        ),
    ] {
        let k = Ed448PrivateKey::from_seed(&arr(sk));
        assert_eq!(hex(&k.public_key().to_bytes()), pk);
        let m = unhex(msg);
        let s = k.sign(&m, Ed448Variant::Pure(b"")).unwrap();
        assert_eq!(hex(&s), sig);
        k.public_key()
            .verify(&m, &s, Ed448Variant::Pure(b""))
            .unwrap();
    }
}

#[test]
fn ed448_verification_rules() {
    let k = Ed448PrivateKey::generate().unwrap();
    let pk = k.public_key();
    let sig = k.sign(b"m", Ed448Variant::Pure(b"ctx")).unwrap();
    pk.verify(b"m", &sig, Ed448Variant::Pure(b"ctx")).unwrap();
    assert!(pk.verify(b"m", &sig, Ed448Variant::Pure(b"")).is_err());
    assert!(pk.verify(b"n", &sig, Ed448Variant::Pure(b"ctx")).is_err());
    let mut bad = sig;
    bad[113] = 1; // non-zero most significant byte of S
    assert!(pk.verify(b"m", &bad, Ed448Variant::Pure(b"ctx")).is_err());
    let mut bad = sig;
    bad[56] |= 1; // reserved bits of R
    assert!(pk.verify(b"m", &bad, Ed448Variant::Pure(b"ctx")).is_err());
    let mut p = pk.to_bytes();
    p[1] ^= 4;
    assert!(
        Ed448PublicKey::from_bytes(&p)
            .verify(b"m", &sig, Ed448Variant::Pure(b"ctx"))
            .is_err()
    );
    assert!(k.sign(b"m", Ed448Variant::Pure(&[0u8; 256])).is_err());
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
fn ed448_signatures_are_identical_to_openssl() {
    if !openssl_available() {
        return;
    }
    for i in 0..3u64 {
        let k = Ed448PrivateKey::generate().unwrap();
        let path = temp_file("ed448.der", &pkcs8(0x71, k.seed().expose_secret()));
        let msg = test_bytes(i as usize * 70, i);
        let msgp = temp_file("ed448.msg", &msg);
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
        assert_eq!(
            hex(&k.sign(&msg, Ed448Variant::Pure(b"")).unwrap()),
            hex(&run(&[]))
        );
        assert_eq!(
            hex(&k.sign(&msg, Ed448Variant::Pure(&[7, 8])).unwrap()),
            hex(&run(&["-pkeyopt", "hexcontext-string:0708"]))
        );
    }
}

#[test]
fn x448_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for _ in 0..3 {
        let theirs = openssl(&["genpkey", "-algorithm", "X448", "-outform", "DER"], b"");
        let tpath = temp_file("x448.der", &theirs);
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
        let their_pub: [u8; 56] = tpub[tpub.len() - 56..].try_into().unwrap();
        let ours = X448PrivateKey::generate().unwrap();
        let opath = temp_file("x448-ours.der", &spki(0x6f, &ours.public_key()));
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
    }
}
