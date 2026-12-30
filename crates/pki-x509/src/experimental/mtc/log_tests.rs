//! MTC log side: signed notes and checkpoints (C2SP examples), tile paths
//! and contents (`tlog-tiles` example sizes), landmarks documents
//! (`mtc-tlog` examples), the serving function, the `tlog-witness`
//! protocol between an `MtcCa` and a `Witness` (examples, round trips,
//! every refusal status), persistence round trips and tampering.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use crypto_core::curve25519::{Ed25519PublicKey, Ed25519Variant};
use crypto_core::pqc::mldsa::MlDsaParams;
use formats_store::base64;
use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey};
use formats_store::signature::SignatureAlgorithm;

use super::convert::{LandmarkConversion, log_id_of};
use super::issue::{MtcCa, TbsTemplate};
use super::landmark::LandmarkSequence;
use super::note::{
    self, Checkpoint, Note, NoteSignature, checkpoint_signature, note_key_id,
    parse_signature_lines, verify_checkpoint_note,
};
use super::proof::{CosignerKey, cosign};
use super::state::{decode_ca, decode_witness, encode_ca, encode_witness};
use super::tai::TrustAnchorId;
use super::tlog::{
    self, LandmarksDocument, ServeError, TileKind, TilePath, entry_bundle, parse_entry_bundle,
    parse_prefix_urls, parse_tile, prefix_urls_extension, serve, tile,
};
use super::tree::{MerkleTree, Subtree, hash_empty, hash_leaf};
use super::verify::{CosignerPolicy, MtcTrustAnchor};
use super::witness::{
    AddCheckpointOutcome, AddCheckpointRequest, SignSubtreeRequest, Witness, WitnessError,
    absorb_add_checkpoint, absorb_sign_subtree, add_checkpoint_request, parse_conflict_body,
    sign_subtree_requests,
};
use super::{MtcError, entry};
use crate::Error;
use crate::testpki::{dn, key};

/// Time used by the tests (2026-12-01).
const NOW: u64 = 1_796_083_200;

fn mldsa44() -> (PrivateKey, SignatureAlgorithm) {
    (
        PrivateKey::generate(KeySpec::MlDsa(MlDsaParams::MlDsa44)).unwrap(),
        SignatureAlgorithm::MlDsa(MlDsaParams::MlDsa44),
    )
}

fn ca_with(key: PrivateKey, alg: SignatureAlgorithm) -> MtcCa {
    MtcCa::new(TrustAnchorId::from_dotted("32473.1").unwrap(), 1, key, alg).unwrap()
}

fn template(cn: &str) -> TbsTemplate {
    TbsTemplate {
        subject: dn(cn),
        spki: key().public_key().to_der().unwrap(),
        not_before: Time::from_unix(NOW as i64).unwrap(),
        not_after: Time::from_unix((NOW + 7 * 86_400) as i64).unwrap(),
        extensions: Vec::new(),
    }
}

fn kind(e: Error) -> MtcError {
    match e {
        Error::Mtc(k) => k,
        other => panic!("{other:?}"),
    }
}

fn witness() -> Witness {
    let (k, a) = mldsa44();
    Witness::new(TrustAnchorId::from_dotted("44363.5").unwrap(), k, a).unwrap()
}

// ---------------------------------------------------------------- notes

#[test]
fn signed_note_examples() {
    // C2SP signed-note v1.1.0 §"Verifier keys" example: the key ID is the
    // recommended hash and the Ed25519 signature verifies over the text.
    let vkey = "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k";
    let text = "This is an example message.\n\n\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";
    let n = Note::parse(text.as_bytes()).unwrap();
    assert_eq!(n.text(), "This is an example message.\n");
    let s = &n.signatures()[0];
    assert_eq!(s.name, "example.com/foo");
    assert_eq!(s.key_id, 0x530d_903a);
    let parts: Vec<&str> = vkey.split('+').collect();
    let raw = base64::decode_to_vec(parts[2].as_bytes()).unwrap();
    assert_eq!(raw[0], 0x01);
    let mut h = crypto_core::digest::Sha256::new();
    h.update(b"example.com/foo\n");
    h.update(&raw);
    assert_eq!(&h.finalize()[..4], &0x530d_903au32.to_be_bytes());
    let pk = Ed25519PublicKey::from_bytes(raw[1..].try_into().unwrap());
    let sig: [u8; 64] = s.signature.as_slice().try_into().unwrap();
    pk.verify(n.text().as_bytes(), &sig, Ed25519Variant::Pure)
        .unwrap();
    assert_eq!(n.encode().unwrap(), text.as_bytes());

    // The text may contain blank lines: the last one separates.
    let poem = "Ognuno sta solo sul cuor della terra\ntrafitto da un raggio di sole:\n\ned \u{e8} subito sera.\n\n\u{2014} quasimodo.example/salvatore NnugSzTjtVAewIS+Z/iJhUPeFDkO/5QQ2i5ddnGITLlC+EhfLW9oJKONrMouFSQU0xMcXxj99ihAQwaqP3ZekRwNtIc=\n";
    let n = Note::parse(poem.as_bytes()).unwrap();
    assert!(n.text().ends_with("subito sera.\n"));
    assert_eq!(n.encode().unwrap(), poem.as_bytes());
}

#[test]
fn checkpoint_and_witness_examples() {
    // C2SP tlog-checkpoint v1.1.0 example.
    let cp = "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n\n\u{2014} example.com/behind-the-sofa Az3grlgtzPICa5OS8npVmf1Myq/5IZniMp+ZJurmRDeOoRDe4URYN7u5/Zhcyv2q1gGzGku9nTo+zyWE+xeMcTOAYQ8=\n";
    let n = Note::parse(cp.as_bytes()).unwrap();
    let c = Checkpoint::parse_text(n.text()).unwrap();
    assert_eq!(c.origin, "example.com/behind-the-sofa");
    assert_eq!(c.tree_size, 20_852_163);
    assert_eq!(c.to_text().unwrap(), n.text());

    // C2SP tlog-witness v1.1.0 add-checkpoint example request.
    let body = "old 20852014\nPlRNCrwHpqhGrupue0L7gxbjbMiKA9temvuZZDDpkaw=\njrJZDmY8Y7SyJE0MWLpLozkIVMSMZcD5kvuKxPC3swk=\n5+pKlUdi2LeF/BcMHBn+Ku6yhPGNCswZZD1X/6QgPd8=\n/6WVhPs2CwSsb5rYBH5cjHV/wSmA79abXAwhXw3Kj/0=\n\nexample.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n\n\u{2014} example.com/behind-the-sofa Az3grlgtzPICa5OS8npVmf1Myq/5IZniMp+ZJurmRDeOoRDe4URYN7u5/Zhcyv2q1gGzGku9nTo+zyWE+xeMcTOAYQ8=\n\u{2014} example.com/behind-the-sofa opLqBQsREYCgu6xQkYQwJr9fo45a62DN9EdmHXnZdXNqlcVGlCum2Wks+49/V6267UEjw6QUXTS5Rovnzv++qbSzm9Q=\n";
    let req = AddCheckpointRequest::parse(body.as_bytes()).unwrap();
    assert_eq!(req.old_size, 20_852_014);
    assert_eq!(req.proof.len(), 4);
    assert_eq!(req.checkpoint.signatures().len(), 2);
    assert_eq!(req.encode().unwrap(), body.as_bytes());

    // Example response: three lines, two from the same name.
    let resp = "\u{2014} witness.example/w1 CMp+6LWBU0anHGH5aNDTJkH/gj79sG+T6+iP2ThYN5krrDJbR1HDnucjL39QsZTSvVjyQLrdk3DXDqI5G2HgLatVs0pWh6Up69HVOw==\n\u{2014} witness.example/w1 I7rEps0pvK2UqkS2gSpVUDhrhVtQV9lgF6pRrWAvjJHjyWpW7VcE3SiOlVlbQNt64vWhO+DlkL0+UfzuOBMh9ChdMkP1vi/lCAsmlw==\n\u{2014} witness.example/w2 AWui8Sk55XjYLOijihBjhqEH6nS1ndDymE0a+6idX7pLcnoB+dhnz0854aLZgrrKbYKA7nC3HNJhm/kWl7oJlqU3rXXvpysAdyP3wQ==\n";
    assert_eq!(parse_signature_lines(resp.as_bytes()).unwrap().len(), 3);

    // sign-subtree request shape (the example's signature is elided, so a
    // real one is substituted).
    let sub = SignSubtreeRequest {
        start: 8,
        end: 13,
        hash: [7; 32],
        proof: vec![[1; 32], [2; 32]],
        checkpoint: n.clone(),
    };
    let enc = sub.encode().unwrap();
    assert!(enc.starts_with(b"subtree 8 13\n"));
    assert_eq!(SignSubtreeRequest::parse(&enc).unwrap(), sub);
    assert_eq!(parse_conflict_body(b"20852014\n").unwrap(), 20_852_014);
}

#[test]
fn note_refusals() {
    let good = "a\n1\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n\n\u{2014} k AAAAAQE=\n";
    assert!(Note::parse(good.as_bytes()).is_ok());
    for bad in [
        // No blank line, no signature, missing final newline.
        "a\n\u{2014} k AAAAAQE=\n",
        "a\n\n",
        "a\n\n\u{2014} k AAAAAQE=",
        // Control character, CR, tab.
        "a\u{1}\n\n\u{2014} k AAAAAQE=\n",
        "a\r\n\n\u{2014} k AAAAAQE=\n",
        // Bad prefixes, names, base64.
        "a\n\n- k AAAAAQE=\n",
        "a\n\n\u{2014} k+1 AAAAAQE=\n",
        "a\n\n\u{2014}  AAAAAQE=\n",
        "a\n\n\u{2014} k AAAAAQE\n",
        "a\n\n\u{2014} k AAAAAQF=\n",
        "a\n\n\u{2014} k AAAA AQE=\n",
        "a\n\n\u{2014} k AAAA\n",
        // Duplicate name and key ID.
        "a\n\n\u{2014} k AAAAAQE=\n\u{2014} k AAAAAQI=\n",
    ] {
        assert!(Note::parse(bad.as_bytes()).is_err(), "{bad:?}");
    }
    // Same name, different key IDs: allowed.
    assert!(Note::parse("a\n\n\u{2014} k AAAAAQE=\n\u{2014} k AAAAAgE=\n".as_bytes()).is_ok());
    for bad in [
        "a\n01\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n",
        "a\n1\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I\n",
        "a\n1\nCsUYapGG\n",
        "a\n1\n",
        "a\n1\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n\n",
        "a b\n1\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n",
        "a\n+1\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n",
        "a\n18446744073709551616\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n",
    ] {
        assert!(Checkpoint::parse_text(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn mtc_cosignatures_as_note_lines() {
    let (k, a) = mldsa44();
    let mut ca = ca_with(k, a);
    for i in 0..5 {
        ca.add(&template(&format!("n{i}.example"))).unwrap();
    }
    let (root, sig) = ca.checkpoint(NOW).unwrap();
    let me = ca.cosigner_key();
    // ML-DSA-44: tlog-checkpoint signature type 0x06 key ID.
    let mut h = crypto_core::digest::Sha256::new();
    h.update(b"oid/1.3.6.1.4.1.32473.1\n\x06");
    h.update(&me.key.key_bytes().unwrap());
    let id = u32::from_be_bytes(h.finalize()[..4].try_into().unwrap());
    assert_eq!(note_key_id(&me).unwrap(), id);

    let bytes = ca.checkpoint_note().unwrap();
    let text = core::str::from_utf8(&bytes).unwrap();
    assert!(text.starts_with("oid/1.3.6.1.4.1.32473.1.0.1\n5\n"));
    let n = Note::parse(&bytes).unwrap();
    let (cp, sigs) = verify_checkpoint_note(&n, ca.log_id(), std::slice::from_ref(&me)).unwrap();
    assert_eq!(cp.root_hash, root.hash);
    assert_eq!(sigs, vec![sig.clone()]);
    // The relying party accepts it as a cosigned checkpoint.
    let rp = MtcTrustAnchor::new(me.clone()).unwrap();
    rp.verify_checkpoint(1, cp.tree_size, &cp.root_hash, &sigs)
        .unwrap();

    // Unknown keys are ignored; none known → refused.
    let other = CosignerKey {
        id: TrustAnchorId::from_dotted("1.2").unwrap(),
        ..me.clone()
    };
    assert_eq!(
        kind(verify_checkpoint_note(&n, ca.log_id(), &[other]).unwrap_err()),
        MtcError::Untrusted
    );
    // A known key whose signature fails rejects the note.
    let mut bad = n.signatures()[0].clone();
    let last = bad.signature.len() - 1;
    bad.signature[last] ^= 1;
    let tampered = Note::new(n.text().to_owned(), vec![bad]).unwrap();
    assert_eq!(
        kind(
            verify_checkpoint_note(&tampered, ca.log_id(), std::slice::from_ref(&me)).unwrap_err()
        ),
        MtcError::Untrusted
    );
    // Wrong log.
    let other_log = TrustAnchorId::from_dotted("32473.1.0.2").unwrap();
    assert_eq!(
        kind(verify_checkpoint_note(&n, &other_log, std::slice::from_ref(&me)).unwrap_err()),
        MtcError::Malformed
    );
    // Line ↔ CheckpointSignature.
    let line = note::cosignature_line(&me, &sig).unwrap();
    assert_eq!(checkpoint_signature(&line).unwrap(), sig);
    assert!(
        note::cosignature_line(
            &me,
            &super::verify::CheckpointSignature {
                timestamp: 0,
                ..sig
            }
        )
        .is_err()
    );

    // Other algorithms get the private 0xFF key ID.
    let ed = ca_with(key(), SignatureAlgorithm::Ed25519).cosigner_key();
    let mut h = crypto_core::digest::Sha256::new();
    h.update(b"oid/1.3.6.1.4.1.32473.1\n\xff");
    h.update(note::PRIVATE_SIG_TYPE_ID);
    h.update(&ed.key.to_der().unwrap());
    let id = u32::from_be_bytes(h.finalize()[..4].try_into().unwrap());
    assert_eq!(note_key_id(&ed).unwrap(), id);
}

// ---------------------------------------------------------------- tiles

#[test]
fn tile_paths() {
    let p = TilePath::parse("tile/0/x001/x234/067").unwrap();
    assert_eq!(
        p,
        TilePath {
            kind: TileKind::Hashes(0),
            index: 1_234_067,
            partial: None
        }
    );
    assert_eq!(p.to_path(), "tile/0/x001/x234/067");
    let p = TilePath::parse("tile/1/001.p/17").unwrap();
    assert_eq!(
        (p.kind, p.index, p.partial),
        (TileKind::Hashes(1), 1, Some(17))
    );
    assert_eq!(p.to_path(), "tile/1/001.p/17");
    let p = TilePath::parse("tile/entries/x001/000.p/255").unwrap();
    assert_eq!(
        (p.kind, p.index, p.partial),
        (TileKind::Entries, 1000, Some(255))
    );
    assert_eq!(p.to_path(), "tile/entries/x001/000.p/255");
    assert_eq!(
        TilePath::parse("tile/63/000").unwrap().kind,
        TileKind::Hashes(63)
    );
    for bad in [
        "tile/0/5",
        "tile/0/0005",
        "tile/0/x000/005",
        "tile/0/001/002",
        "tile/0/x01/002",
        "tile/00/005",
        "tile/64/005",
        "tile/-1/005",
        "tile/0/005.p/0",
        "tile/0/005.p/256",
        "tile/0/005.p/07",
        "tile/0/005.p",
        "tile/0/005/",
        "tile/0/x005.p/3",
        "tile/0/",
        "tile/entries",
        "tiles/0/000",
        "tile/0/x001/x002/x003/x004/x005/x006/007",
    ] {
        assert!(TilePath::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn tiles_of_a_70000_entry_tree() {
    // tlog-tiles v1.0.0 §"Partial Tiles" example: 273 full level-0 tiles, a
    // level-0 partial of width 112, one full level-1 tile, a level-1
    // partial of width 17, a level-2 partial of width 1.
    let mut tree = MerkleTree::new();
    for i in 0u32..70_000 {
        tree.push(&i.to_be_bytes()).unwrap();
    }
    let size = 70_000;
    let t = |l: u8, i: u64, w: Option<u8>| TilePath {
        kind: TileKind::Hashes(l),
        index: i,
        partial: w,
    };
    let full0 = tile(&tree, size, &t(0, 272, None)).unwrap();
    assert_eq!(full0.len(), 8192);
    assert_eq!(&full0[..32], &hash_leaf(&(272u32 * 256).to_be_bytes()));
    assert!(tile(&tree, size, &t(0, 273, None)).is_err());
    assert_eq!(
        tile(&tree, size, &t(0, 273, Some(112))).unwrap().len(),
        112 * 32
    );
    assert!(tile(&tree, size, &t(0, 273, Some(113))).is_err());
    let l1 = tile(&tree, size, &t(1, 0, None)).unwrap();
    // Each level-1 hash is the hash of one full level-0 tile.
    assert_eq!(&l1[32..64], &tree.hash(256, 512).unwrap());
    assert!(tile(&tree, size, &t(1, 1, Some(17))).is_ok());
    assert!(tile(&tree, size, &t(1, 1, Some(18))).is_err());
    let l2 = tile(&tree, size, &t(2, 0, Some(1))).unwrap();
    assert_eq!(l2, tree.hash(0, 65_536).unwrap());
    assert!(tile(&tree, size, &t(2, 0, Some(2))).is_err());
    assert!(tile(&tree, size, &t(7, 0, Some(1))).is_err());
    assert!(tile(&tree, size + 1, &t(0, 0, None)).is_err());
    assert_eq!(
        parse_tile(&l1, 256).unwrap()[1],
        tree.hash(256, 512).unwrap()
    );
    assert!(parse_tile(&l1, 255).is_err());
    assert!(parse_tile(&l1[1..], 256).is_err());

    // Entry bundles.
    let entries: Vec<Vec<u8>> = (0u32..300).map(|i| i.to_be_bytes().to_vec()).collect();
    let b = TilePath {
        kind: TileKind::Entries,
        index: 1,
        partial: Some(44),
    };
    let bundle = entry_bundle(&entries, 300, &b).unwrap();
    let parsed = parse_entry_bundle(&bundle, 44).unwrap();
    assert_eq!(parsed[0], 256u32.to_be_bytes());
    assert!(parse_entry_bundle(&bundle, 43).is_err());
    assert!(parse_entry_bundle(&bundle[..bundle.len() - 1], 44).is_err());
    assert!(entry_bundle(&entries, 299, &b).is_err());
    assert!(entry_bundle(&entries, 301, &b).is_err());
}

// ------------------------------------------------------------ landmarks

#[test]
fn landmarks_documents() {
    // C2SP mtc-tlog v0.2.0 examples, published at 1700000000.
    let now = 1_700_000_000;
    let doc =
        "42\n1234567 1700009800\n1230000 1700006200\n1225000 1700002600\n1220000 1699999000\n";
    let d = LandmarksDocument::parse(doc.as_bytes(), now).unwrap();
    assert_eq!(d.latest, 42);
    assert_eq!(d.landmarks.len(), 4);
    assert_eq!(d.landmarks[3].number, 39);
    assert_eq!(d.encode(), doc);
    let act = d.active_subtrees(now).unwrap();
    assert_eq!(act.len(), 3);
    assert_eq!(act[0].0, 42);
    assert_eq!(
        act[0].1,
        super::tree::covering_subtrees(1_230_000, 1_234_567).unwrap()
    );
    let doc = "3\n1234567 1700009800\n1230000 1700006200\n1225000 1700002600\n0 0\n";
    assert_eq!(
        LandmarksDocument::parse(doc.as_bytes(), now)
            .unwrap()
            .landmarks
            .len(),
        4
    );
    let empty = LandmarksDocument::parse(b"0\n0 0\n", now).unwrap();
    assert_eq!(
        empty,
        LandmarksDocument::from_sequence(&LandmarkSequence::new(), now)
    );
    assert_eq!(empty.encode(), "0\n0 0\n");

    for bad in [
        "42\n1234567 1700009800\n",
        "42\n1234567 1700009800\n1230000 1700006200",
        "042\n1234567 1699999000\n",
        "42\n01234567 1699999000\n",
        "42\n1234567  1699999000\n",
        "42 \n1234567 1699999000\n",
        "42\r\n1234567 1699999000\n",
        "42\n\n",
        "42\n",
        "42\n1234567 1699999000\n1234567 1699999000\n",
        "42\n1234567 1699999000\n1234568 1699999000\n",
        "42\n1234567 1699999000\n1234560 1699999001\n",
        "1\n5 1699999000\n4 1699999000\n0 0\n",
        "0\n1 0\n",
        "1\n5 1699999000\n1 1\n",
        "281474976710656\n1 0\n",
        "1\n281474976710656 0\n",
    ] {
        assert!(
            LandmarksDocument::parse(bad.as_bytes(), now).is_err(),
            "{bad:?}"
        );
    }

    // From a sequence: active ones plus the first expired.
    let mut seq = LandmarkSequence::new();
    seq.push(10, now - 5).unwrap();
    seq.push(20, now + 5).unwrap();
    seq.push(30, now + 10).unwrap();
    let d = LandmarksDocument::from_sequence(&seq, now);
    assert_eq!(
        d.encode(),
        format!("3\n30 {}\n20 {}\n10 {}\n", now + 10, now + 5, now - 5)
    );
    let back = LandmarksDocument::parse(d.encode().as_bytes(), now).unwrap();
    let act = back.active_subtrees(now).unwrap();
    assert_eq!(
        act,
        vec![(3, seq.subtrees(3).unwrap()), (2, seq.subtrees(2).unwrap())]
    );
}

#[test]
fn prefix_urls() {
    let ext =
        prefix_urls_extension(&["https://ca.example/mtc", "https://mirror.example/x"]).unwrap();
    assert!(!ext.critical);
    assert_eq!(ext.oid, tlog::ID_MTC_TLOG_PREFIX_URLS.as_bytes());
    assert_eq!(
        parse_prefix_urls(&ext.value).unwrap(),
        vec!["https://ca.example/mtc", "https://mirror.example/x"]
    );
    assert!(prefix_urls_extension(&[]).is_err());
    assert!(prefix_urls_extension(&["https://ca.example/a b"]).is_err());
    assert!(prefix_urls_extension(&["https://\u{e9}.example"]).is_err());
    assert!(parse_prefix_urls(&[0x30, 0x00]).is_err());
    assert!(parse_prefix_urls(&[0x30, 0x03, 0x0C, 0x01, b'a']).is_err());
    assert!(parse_prefix_urls(&[0x30, 0x03, 0x16, 0x01, b'a', 0x00]).is_err());
}

// -------------------------------------------------------------- serving

#[test]
fn serve_log() {
    let mut ca = ca_with(key(), SignatureAlgorithm::Ed25519);
    assert_eq!(
        serve(&ca, "1/checkpoint", NOW).unwrap_err(),
        ServeError::NotFound
    );
    for i in 0..3 {
        ca.add(&template(&format!("s{i}.example"))).unwrap();
    }
    ca.add_null_entry().unwrap();
    ca.checkpoint(NOW).unwrap();
    ca.add(&template("late.example")).unwrap();

    let r = serve(&ca, "1/checkpoint", NOW).unwrap();
    assert_eq!(r.content_type, tlog::CONTENT_TYPE_TEXT);
    assert!(!r.immutable);
    let n = Note::parse(&r.body).unwrap();
    let (cp, _) = verify_checkpoint_note(&n, ca.log_id(), &[ca.cosigner_key()]).unwrap();
    assert_eq!(cp.tree_size, 4);

    // Level-0 tile and entry bundle of the published size.
    let t = serve(&ca, "/1/tile/0/000.p/4", NOW).unwrap();
    assert!(t.immutable);
    assert_eq!(t.content_type, tlog::CONTENT_TYPE_BINARY);
    let hashes = parse_tile(&t.body, 4).unwrap();
    let e = serve(&ca, "1/tile/entries/000.p/4", NOW).unwrap();
    let entries = parse_entry_bundle(&e.body, 4).unwrap();
    for (h, e) in hashes.iter().zip(&entries) {
        assert_eq!(*h, hash_leaf(e));
        entry::LogEntry::parse(e).unwrap();
    }
    // The checkpoint root follows from the tile.
    let mut tree = MerkleTree::new();
    for h in &hashes {
        tree.push_hash(*h).unwrap();
    }
    assert_eq!(tree.hash(0, 4).unwrap(), cp.root_hash);

    // Unpublished entry, full tile, other log, bad paths.
    for (p, err) in [
        ("1/tile/0/000.p/5", ServeError::NotFound),
        ("1/tile/entries/000.p/5", ServeError::NotFound),
        ("1/tile/0/000", ServeError::NotFound),
        ("1/tile/1/000.p/1", ServeError::NotFound),
        ("2/checkpoint", ServeError::NotFound),
        ("01/checkpoint", ServeError::BadRequest),
        ("1/tile/0/4", ServeError::BadRequest),
        ("1/other", ServeError::BadRequest),
        ("checkpoint", ServeError::BadRequest),
    ] {
        assert_eq!(serve(&ca, p, NOW).unwrap_err(), err, "{p}");
    }
    assert_eq!(ServeError::NotFound.status(), 404);

    // Landmarks.
    let l = ca.allocate_landmark(NOW + 3600).unwrap().unwrap();
    let r = serve(&ca, "1/landmarks", NOW).unwrap();
    let d = LandmarksDocument::parse(&r.body, NOW).unwrap();
    assert_eq!(d.latest, l);
    assert_eq!(
        d.active_subtrees(NOW).unwrap(),
        vec![(l, ca.landmarks().subtrees(l).unwrap())]
    );
}

// ----------------------------------------------- landmark conversion

/// Tile contents as the log serves them.
fn served(ca: &MtcCa, p: &TilePath) -> Result<Vec<u8>, MtcError> {
    serve(ca, &format!("{}/{}", ca.log_number(), p.to_path()), NOW)
        .map(|r| r.body)
        .map_err(|_| MtcError::InvalidSubtree)
}

#[test]
fn landmark_conversion_matches_the_ca() {
    // Three landmarks, the last two active, over more than one level-0
    // tile; every entry converted from tiles gives the CA's certificate.
    let mut ca = ca_with(key(), SignatureAlgorithm::Ed25519);
    let mut pending = Vec::new();
    for (count, expiry) in [(5u32, NOW - 1), (298, NOW + 10), (230, NOW + 20)] {
        for i in 0..count {
            pending.push(ca.add(&template(&format!("c{i}.example"))).unwrap());
        }
        ca.checkpoint(NOW).unwrap();
        ca.allocate_landmark(expiry).unwrap().unwrap();
    }
    ca.add_null_entry().unwrap();
    ca.checkpoint(NOW).unwrap();
    let late = ca.add(&template("late.example")).unwrap();
    ca.checkpoint(NOW).unwrap();
    let size = ca.latest_checkpoint().unwrap().tree_size;
    assert_eq!(size, 535);
    let doc = serve(&ca, "1/landmarks", NOW).unwrap();
    let doc = LandmarksDocument::parse(&doc.body, NOW).unwrap();

    for (i, p) in pending.iter().enumerate() {
        let standalone = ca.standalone_certificate(p).unwrap();
        let der = standalone.der();
        assert_eq!(log_id_of(der).unwrap(), (ca.log_id().clone(), i as u64));
        let c = LandmarkConversion::new(der, &doc);
        if i < 5 {
            // Only the expired landmark covers it.
            assert_eq!(kind(c.unwrap_err()), MtcError::InvalidLandmark);
            continue;
        }
        let c = c.unwrap();
        assert_eq!(c.log_id(), ca.log_id());
        let paths = c.tiles(size).unwrap();
        let mut asked = Vec::new();
        let (cert, st) = c
            .certificate(size, |t| {
                asked.push(*t);
                served(&ca, t)
            })
            .unwrap();
        assert_eq!(asked, paths);
        assert_eq!(cert.der(), ca.landmark_certificate(p).unwrap().der());
        assert_eq!((c.landmark(), st), ca.landmark_subtree(i as u64).unwrap());
    }

    // No landmark covers the last entry yet.
    let der = ca.standalone_certificate(&late).unwrap();
    assert_eq!(
        kind(LandmarkConversion::new(der.der(), &doc).unwrap_err()),
        MtcError::InvalidLandmark
    );
}

#[test]
fn landmark_conversion_refuses_bad_tiles() {
    let mut ca = ca_with(key(), SignatureAlgorithm::Ed25519);
    let p = ca.add(&template("a.example")).unwrap();
    for i in 0..9 {
        ca.add(&template(&format!("b{i}.example"))).unwrap();
    }
    ca.checkpoint(NOW).unwrap();
    ca.allocate_landmark(NOW + 10).unwrap();
    let doc = LandmarksDocument::from_sequence(ca.landmarks(), NOW);
    let der = ca.standalone_certificate(&p).unwrap();
    let c = LandmarkConversion::new(der.der(), &doc).unwrap();
    assert_eq!(c.tiles(10).unwrap()[0].to_path(), "tile/0/000.p/10");
    assert_eq!(c.tiles(7).unwrap_err(), MtcError::InvalidSubtree);
    assert_eq!(c.tiles(u64::MAX).unwrap_err(), MtcError::InvalidSubtree);

    // The full tile replaces a partial one that is gone.
    let good = ca.landmark_certificate(&p).unwrap();
    let full = |t: &TilePath| {
        let mut b = served(&ca, t)?;
        b.resize(256 * 32, 0xAA);
        Ok(b)
    };
    assert_eq!(c.certificate(10, full).unwrap().0.der(), good.der());

    // Entry hash missing from the tile; wrong tile size; source error.
    let flip = |at: usize| {
        let ca = &ca;
        move |t: &TilePath| {
            let mut b = served(ca, t)?;
            b[at] ^= 1;
            Ok(b)
        }
    };
    assert_eq!(
        kind(c.certificate(10, flip(0)).unwrap_err()),
        MtcError::InvalidProof
    );
    assert_eq!(
        kind(c.certificate(10, |_| Ok(vec![0; 32])).unwrap_err()),
        MtcError::Malformed
    );
    assert_eq!(
        kind(c.certificate(10, |_| Err(MtcError::Integrity)).unwrap_err()),
        MtcError::Integrity
    );
    // A wrong sibling gives another subtree hash: the caller's check.
    let (_, st) = c.certificate(10, flip(32)).unwrap();
    assert_ne!(st, ca.landmark_subtree(0).unwrap().1);

    // Not a Merkle Tree certificate.
    let junk = LandmarkConversion::new(&[0x30, 0x00], &doc);
    assert!(junk.is_err());
}

#[test]
fn landmark_conversion_over_large_trees() {
    // 70 000 entries: level-1 tiles are used, few tiles are read and the
    // proof equals the CA side one.
    let mut tree = MerkleTree::new();
    let mut ca = ca_with(key(), SignatureAlgorithm::Ed25519);
    let p = ca.add(&template("first.example")).unwrap();
    ca.checkpoint(NOW).unwrap();
    let entry = ca.entries()[0].clone();
    tree.push(&entry).unwrap();
    for i in 1u32..70_000 {
        tree.push(&i.to_be_bytes()).unwrap();
    }
    let doc = format!("1\n69999 {}\n0 0\n", NOW + 10);
    let doc = LandmarksDocument::parse(doc.as_bytes(), NOW).unwrap();
    let der = ca.standalone_certificate(&p).unwrap();
    let c = LandmarkConversion::new(der.der(), &doc).unwrap();
    let paths: Vec<String> = c
        .tiles(70_000)
        .unwrap()
        .iter()
        .map(TilePath::to_path)
        .collect();
    assert_eq!(paths, ["tile/0/000", "tile/1/000"]);
    let (cert, st) = c.certificate(70_000, |t| tile(&tree, 70_000, t)).unwrap();
    assert_eq!(st, tree.subtree(st.start, st.end).unwrap());
    let raw = super::super::raw::RawCert::parse(cert.der()).unwrap();
    let proof = super::proof::MtcProof::parse(raw.cert.signature).unwrap();
    assert_eq!(
        proof.inclusion_proof,
        tree.inclusion_proof(0, st.start, st.end).unwrap()
    );
}

// -------------------------------------------------------------- witness

/// CA with ML-DSA-44 cosigner, `n` entries and a checkpoint.
fn ca_mldsa(n: usize) -> MtcCa {
    let (k, a) = mldsa44();
    let mut ca = ca_with(k, a);
    for i in 0..n {
        ca.add(&template(&format!("w{i}.example"))).unwrap();
    }
    ca.checkpoint(NOW).unwrap();
    ca
}

#[test]
fn witness_round_trip() {
    let mut ca = ca_mldsa(5);
    let mut w = witness();
    let wk = w.cosigner_key();
    w.add_log(ca.log_id().clone(), vec![ca.cosigner_key()])
        .unwrap();

    // add-checkpoint from scratch.
    let req = add_checkpoint_request(&ca, 0).unwrap();
    let resp = w.add_checkpoint(&req, NOW + 1).unwrap();
    let out = absorb_add_checkpoint(&mut ca, &wk, 200, &resp).unwrap();
    let AddCheckpointOutcome::Cosigned(sigs) = out else {
        panic!()
    };
    assert_eq!(sigs[0].timestamp, NOW + 1);
    assert_eq!(w.logs()[0].size, 5);
    // The served checkpoint now carries both signatures, and the relying
    // party policy with the witness is met.
    let n = Note::parse(&ca.checkpoint_note().unwrap()).unwrap();
    assert_eq!(n.signatures().len(), 2);
    let (cp, sigs) =
        verify_checkpoint_note(&n, ca.log_id(), &[ca.cosigner_key(), wk.clone()]).unwrap();
    let mut rp = MtcTrustAnchor::new(ca.cosigner_key()).unwrap();
    rp.add_cosigner(wk.clone()).unwrap();
    rp.set_policy(CosignerPolicy {
        require_ca: true,
        quorum: 1,
    })
    .unwrap();
    rp.verify_checkpoint(1, cp.tree_size, &cp.root_hash, &sigs)
        .unwrap();
    // Monitoring endpoint.
    let oh: String = crypto_core::digest::Sha256::digest(ca.log_id().origin().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mon = Note::parse(w.monitor_checkpoint(&oh).unwrap()).unwrap();
    assert_eq!(mon.signatures().len(), 2);
    assert!(w.monitor_checkpoint("00").is_none());

    // sign-subtree for every signed subtree, then a standalone certificate
    // that satisfies the witness policy.
    ca.add(&template("x.example")).unwrap();
    let reqs = sign_subtree_requests(&ca, &wk).unwrap();
    assert!(!reqs.is_empty());
    for (s, e, body) in &reqs {
        let resp = w.sign_subtree(body).unwrap();
        absorb_sign_subtree(&mut ca, &wk, *s, *e, &resp).unwrap();
    }
    assert!(sign_subtree_requests(&ca, &wk).unwrap().is_empty());
    ca.checkpoint(NOW + 2).unwrap();

    // Second round: the CA does not know the witness size → 409 → retry.
    let req = add_checkpoint_request(&ca, 0).unwrap();
    let err = w.add_checkpoint(&req, NOW + 3).unwrap_err();
    assert_eq!(err, WitnessError::Conflict(5));
    assert_eq!(err.status(), 409);
    let (ct, body) = err.body().unwrap();
    assert_eq!(ct, "text/x.tlog.size");
    let out = absorb_add_checkpoint(&mut ca, &wk, 409, &body).unwrap();
    assert_eq!(out, AddCheckpointOutcome::Conflict(5));
    let req = add_checkpoint_request(&ca, 5).unwrap();
    let resp = w.add_checkpoint(&req, NOW + 3).unwrap();
    absorb_add_checkpoint(&mut ca, &wk, 200, &resp).unwrap();
    assert_eq!(w.logs()[0].size, 6);
    // Same checkpoint again (old == new): accepted.
    let req = add_checkpoint_request(&ca, 6).unwrap();
    assert!(w.add_checkpoint(&req, NOW + 4).is_ok());
    // The response is idempotent on the CA side.
    let resp = w.add_checkpoint(&req, NOW + 4).unwrap();
    absorb_add_checkpoint(&mut ca, &wk, 200, &resp).ok();
    assert_eq!(ca.latest_checkpoint().unwrap().signatures.len(), 2);

    // Persistence of the witness.
    let bytes = encode_witness(&w).unwrap();
    let wkey = PrivateKey::from_der(w.key.to_der().unwrap().expose_secret()).unwrap();
    let back = decode_witness(&bytes, wkey).unwrap();
    assert_eq!(encode_witness(&back).unwrap(), bytes);
    assert_eq!(back.logs()[0].size, 6);
    assert_eq!(
        kind(decode_witness(&bytes, mldsa44().0).unwrap_err()),
        MtcError::Integrity
    );
}

#[test]
fn witness_standalone_certificate() {
    let (k, a) = mldsa44();
    let mut ca = ca_with(k, a);
    let p = ca.add(&template("std.example")).unwrap();
    ca.add(&template("std2.example")).unwrap();
    ca.checkpoint(NOW).unwrap();
    let mut w = witness();
    let wk = w.cosigner_key();
    w.add_log(ca.log_id().clone(), vec![ca.cosigner_key()])
        .unwrap();
    let resp = w
        .add_checkpoint(&add_checkpoint_request(&ca, 0).unwrap(), NOW)
        .unwrap();
    absorb_add_checkpoint(&mut ca, &wk, 200, &resp).unwrap();
    for (s, e, body) in sign_subtree_requests(&ca, &wk).unwrap() {
        let resp = w.sign_subtree(&body).unwrap();
        absorb_sign_subtree(&mut ca, &wk, s, e, &resp).unwrap();
    }
    let cert = ca.standalone_certificate(&p).unwrap();
    let mut rp = MtcTrustAnchor::new(ca.cosigner_key()).unwrap();
    rp.add_cosigner(wk).unwrap();
    rp.set_policy(CosignerPolicy {
        require_ca: true,
        quorum: 1,
    })
    .unwrap();
    rp.verify_certificate(cert.der()).unwrap();
}

#[test]
fn witness_refusals() {
    let mut ca = ca_mldsa(4);
    let mut w = witness();
    let wk = w.cosigner_key();
    // Unknown origin.
    let req = add_checkpoint_request(&ca, 0).unwrap();
    assert_eq!(
        w.add_checkpoint(&req, NOW).unwrap_err(),
        WitnessError::NotFound
    );
    w.add_log(ca.log_id().clone(), vec![ca.cosigner_key()])
        .unwrap();
    assert!(
        w.add_log(ca.log_id().clone(), vec![ca.cosigner_key()])
            .is_err()
    );
    // Malformed.
    assert_eq!(
        w.add_checkpoint(b"old 0\n", NOW).unwrap_err(),
        WitnessError::BadRequest
    );
    // Checkpoint signed only by an unknown key → 403; tampered CA
    // signature → 403.
    let impostor = ca_mldsa(4);
    let req2 = add_checkpoint_request(&impostor, 0).unwrap();
    assert_eq!(
        w.add_checkpoint(&req2, NOW).unwrap_err(),
        WitnessError::Forbidden
    );
    let mut parsed = AddCheckpointRequest::parse(&req).unwrap();
    let mut sig = parsed.checkpoint.signatures()[0].clone();
    sig.signature[20] ^= 1;
    parsed.checkpoint = Note::new(parsed.checkpoint.text().to_owned(), vec![sig]).unwrap();
    assert_eq!(
        w.add_checkpoint(&parsed.encode().unwrap(), NOW)
            .unwrap_err(),
        WitnessError::Forbidden
    );
    // old 0 with a proof → 422; old above the size → 400.
    let mut parsed = AddCheckpointRequest::parse(&req).unwrap();
    parsed.proof.push([0; 32]);
    assert_eq!(
        w.add_checkpoint(&parsed.encode().unwrap(), NOW)
            .unwrap_err(),
        WitnessError::Unprocessable
    );
    parsed.proof.clear();
    parsed.old_size = 5;
    assert_eq!(
        w.add_checkpoint(&parsed.encode().unwrap(), NOW)
            .unwrap_err(),
        WitnessError::BadRequest
    );
    // Zero time: the witness cannot sign; the state is unchanged.
    assert_eq!(
        w.add_checkpoint(&req, 0).unwrap_err(),
        WitnessError::Internal
    );
    assert_eq!(w.logs()[0].size, 0);
    w.add_checkpoint(&req, NOW).unwrap();

    // The CA grows; a bad consistency proof → 422, state unchanged.
    for i in 0..3 {
        ca.add(&template(&format!("g{i}.example"))).unwrap();
    }
    ca.checkpoint(NOW + 1).unwrap();
    let req = add_checkpoint_request(&ca, 4).unwrap();
    let mut parsed = AddCheckpointRequest::parse(&req).unwrap();
    parsed.proof[0][0] ^= 1;
    assert_eq!(
        w.add_checkpoint(&parsed.encode().unwrap(), NOW)
            .unwrap_err(),
        WitnessError::Unprocessable
    );
    assert_eq!(w.logs()[0].size, 4);
    // A forked log (same CA key, other entries) cannot be cosigned.
    let fork_key = PrivateKey::from_der(ca.key.to_der().unwrap().expose_secret()).unwrap();
    let mut fork = ca_with(fork_key, SignatureAlgorithm::MlDsa(MlDsaParams::MlDsa44));
    for i in 0..7 {
        fork.add(&template(&format!("f{i}.example"))).unwrap();
    }
    fork.checkpoint(NOW + 1).unwrap();
    let freq = add_checkpoint_request(&fork, 4).unwrap();
    assert_eq!(
        w.add_checkpoint(&freq, NOW).unwrap_err(),
        WitnessError::Unprocessable
    );
    // Rollback (older checkpoint after a newer one) → 409.
    w.add_checkpoint(&req, NOW + 2).unwrap();
    let stale = AddCheckpointRequest::parse(&add_checkpoint_request(&ca, 4).unwrap()).unwrap();
    assert_eq!(
        w.add_checkpoint(&stale.encode().unwrap(), NOW).unwrap_err(),
        WitnessError::Conflict(7)
    );

    // sign-subtree refusals.
    let resp = w
        .add_checkpoint(&add_checkpoint_request(&ca, 7).unwrap(), NOW + 3)
        .unwrap();
    absorb_add_checkpoint(&mut ca, &wk, 200, &resp).unwrap();
    let reqs = sign_subtree_requests(&ca, &wk).unwrap();
    let (_, _, body) = &reqs[0];
    let good = SignSubtreeRequest::parse(body).unwrap();
    // Reference checkpoint signed by the CA instead of the witness → 403.
    let ca_line = ca.latest_checkpoint().unwrap().signatures[0].clone();
    let mut r = good.clone();
    r.checkpoint = Note::new(r.checkpoint.text().to_owned(), vec![ca_line.clone()]).unwrap();
    assert_eq!(
        w.sign_subtree(&r.encode().unwrap()).unwrap_err(),
        WitnessError::Forbidden
    );
    // Two signatures → 400.
    let mut r = good.clone();
    let mut lines = r.checkpoint.signatures().to_vec();
    lines.push(ca_line);
    r.checkpoint = Note::new(r.checkpoint.text().to_owned(), lines).unwrap();
    assert_eq!(
        w.sign_subtree(&r.encode().unwrap()).unwrap_err(),
        WitnessError::BadRequest
    );
    // Invalid subtree, beyond the checkpoint → 400.
    let mut r = good.clone();
    r.start = 1;
    r.end = 4;
    assert_eq!(
        w.sign_subtree(&r.encode().unwrap()).unwrap_err(),
        WitnessError::BadRequest
    );
    let mut r = good.clone();
    r.end = 8;
    r.start = 0;
    assert_eq!(
        w.sign_subtree(&r.encode().unwrap()).unwrap_err(),
        WitnessError::BadRequest
    );
    // Wrong hash → 422.
    let mut r = good.clone();
    r.hash[0] ^= 1;
    assert_eq!(
        w.sign_subtree(&r.encode().unwrap()).unwrap_err(),
        WitnessError::Unprocessable
    );
    // A response for another subtree does not verify on the CA side.
    let resp = w.sign_subtree(body).unwrap();
    let (s, e, _) = reqs[0];
    let other = ca
        .signed_subtrees()
        .iter()
        .map(|s| (s.subtree.start, s.subtree.end))
        .find(|&x| x != (s, e))
        .unwrap();
    assert!(absorb_sign_subtree(&mut ca, &wk, other.0, other.1, &resp).is_err());
    absorb_sign_subtree(&mut ca, &wk, s, e, &resp).unwrap();
    // Twice: refused (already present).
    assert!(absorb_sign_subtree(&mut ca, &wk, s, e, &resp).is_err());
    // Response refusals on the CA side.
    assert!(absorb_add_checkpoint(&mut ca, &wk, 500, b"").is_err());
    assert!(absorb_add_checkpoint(&mut ca, &wk, 409, b"07\n").is_err());
    let unrelated = "\u{2014} other.example AAAAAQE=\n";
    assert_eq!(
        kind(absorb_add_checkpoint(&mut ca, &wk, 200, unrelated.as_bytes()).unwrap_err()),
        MtcError::Untrusted
    );
}

#[test]
fn witness_empty_tree_root() {
    // A checkpoint of size 0 must carry the empty-tree hash (422).
    let (k, a) = mldsa44();
    let ca = ca_with(k, a);
    let mut w = witness();
    w.add_log(ca.log_id().clone(), vec![ca.cosigner_key()])
        .unwrap();
    let me = ca.cosigner_key();
    let bogus = Subtree {
        start: 0,
        end: 0,
        hash: [9; 32],
    };
    let c = cosign(&me.id, &ca.key, &ca.algorithm, NOW, ca.log_id(), &bogus).unwrap();
    let line = note::cosignature_line(
        &me,
        &super::verify::CheckpointSignature {
            cosigner_id: c.cosigner_id,
            timestamp: NOW,
            signature: c.signature,
        },
    )
    .unwrap();
    let text = Checkpoint {
        origin: ca.log_id().origin(),
        tree_size: 0,
        root_hash: bogus.hash,
        extensions: Vec::new(),
    }
    .to_text()
    .unwrap();
    let req = AddCheckpointRequest {
        old_size: 0,
        proof: Vec::new(),
        checkpoint: Note::new(text, vec![line]).unwrap(),
    };
    assert_eq!(
        w.add_checkpoint(&req.encode().unwrap(), NOW).unwrap_err(),
        WitnessError::Unprocessable
    );
    assert_eq!(w.logs()[0].root, hash_empty());
}

// ---------------------------------------------------------- persistence

fn reseal(mut b: Vec<u8>) -> Vec<u8> {
    let n = b.len() - 32;
    b.truncate(n);
    let d = crypto_core::digest::Sha256::digest(&b);
    b.extend_from_slice(&d);
    b
}

fn key_copy(ca: &MtcCa) -> PrivateKey {
    PrivateKey::from_der(ca.key.to_der().unwrap().expose_secret()).unwrap()
}

#[test]
fn ca_state_round_trip_and_tampering() {
    // Empty CA.
    let ca = ca_with(key(), SignatureAlgorithm::Ed25519);
    let b = encode_ca(&ca).unwrap();
    let back = decode_ca(&b, key_copy(&ca)).unwrap();
    assert_eq!(encode_ca(&back).unwrap(), b);

    // CA with entries, checkpoints, a witness, landmarks.
    let mut ca = ca_mldsa(5);
    let mut w = witness();
    let wk = w.cosigner_key();
    w.add_log(ca.log_id().clone(), vec![ca.cosigner_key()])
        .unwrap();
    let resp = w
        .add_checkpoint(&add_checkpoint_request(&ca, 0).unwrap(), NOW)
        .unwrap();
    absorb_add_checkpoint(&mut ca, &wk, 200, &resp).unwrap();
    for (s, e, body) in sign_subtree_requests(&ca, &wk).unwrap() {
        absorb_sign_subtree(&mut ca, &wk, s, e, &w.sign_subtree(&body).unwrap()).unwrap();
    }
    ca.allocate_landmark(NOW + 100).unwrap();
    let p = ca.add(&template("after.example")).unwrap();
    ca.add_null_entry().unwrap();
    ca.checkpoint(NOW + 1).unwrap();
    ca.allocate_landmark(NOW + 200).unwrap();

    let b = encode_ca(&ca).unwrap();
    let back = decode_ca(&b, key_copy(&ca)).unwrap();
    assert_eq!(encode_ca(&back).unwrap(), b);
    assert_eq!(
        back.checkpoint_note().unwrap(),
        ca.checkpoint_note().unwrap()
    );
    assert_eq!(back.tree().len(), 7);
    assert_eq!(
        back.landmark_certificate(&p).unwrap().der(),
        ca.landmark_certificate(&p).unwrap().der()
    );
    assert_eq!(
        serve(&back, "1/tile/entries/000.p/7", NOW).unwrap().body,
        serve(&ca, "1/tile/entries/000.p/7", NOW).unwrap().body
    );
    // The restored CA keeps issuing.
    let mut back = back;
    back.add(&template("more.example")).unwrap();
    back.checkpoint(NOW + 2).unwrap();

    // Another key → Integrity.
    assert_eq!(
        kind(decode_ca(&b, mldsa44().0).unwrap_err()),
        MtcError::Integrity
    );
    // Any flipped byte → refused (digest).
    for i in (0..b.len()).step_by(97) {
        let mut t = b.clone();
        t[i] ^= 0x40;
        assert!(decode_ca(&t, key_copy(&ca)).is_err(), "{i}");
    }
    // Truncated, empty.
    assert!(decode_ca(&b[..b.len() - 1], key_copy(&ca)).is_err());
    assert!(decode_ca(&[], key_copy(&ca)).is_err());
    // Re-sealed edits: version, trailing data.
    let mut t = b.clone();
    t[12] = 2;
    assert_eq!(
        kind(decode_ca(&reseal(t), key_copy(&ca)).unwrap_err()),
        MtcError::Malformed
    );
    let mut t = b[..b.len() - 32].to_vec();
    t.push(0);
    t.extend_from_slice(&[0; 32]);
    assert_eq!(
        kind(decode_ca(&reseal(t), key_copy(&ca)).unwrap_err()),
        MtcError::Malformed
    );
    // Re-sealed edit of an entry byte: the recomputed hashes or the CA
    // signatures no longer match.
    let entry0 = &ca.entries()[0];
    let pos = b
        .windows(entry0.len())
        .position(|w| w == entry0.as_slice())
        .unwrap();
    let mut t = b.clone();
    t[pos + entry0.len() - 1] ^= 1;
    assert!(decode_ca(&reseal(t), key_copy(&ca)).is_err());
    // Re-sealed edit of a witness cosignature is carried (not verifiable
    // here), but an edit of the CA's own cosignature is refused.
    let ca_sig = &ca.signed_subtrees()[0].cosignatures[0].signature;
    let pos = b
        .windows(ca_sig.len())
        .position(|w| w == ca_sig.as_slice())
        .unwrap();
    let mut t = b.clone();
    t[pos + 5] ^= 1;
    assert_eq!(
        kind(decode_ca(&reseal(t), key_copy(&ca)).unwrap_err()),
        MtcError::Integrity
    );
}

#[test]
fn note_signature_lines_bounds() {
    let line = NoteSignature {
        name: "n".into(),
        key_id: 1,
        signature: vec![1],
    };
    let many = line.to_line().unwrap().repeat(2);
    assert!(parse_signature_lines(many.as_bytes()).is_err());
    let lines: String = (0..=note::MAX_NOTE_SIGNATURES)
        .map(|i| {
            NoteSignature {
                key_id: i as u32,
                ..line.clone()
            }
            .to_line()
            .unwrap()
        })
        .collect();
    assert!(parse_signature_lines(lines.as_bytes()).is_err());
    assert!(
        NoteSignature {
            signature: Vec::new(),
            ..line
        }
        .to_line()
        .is_err()
    );
}
