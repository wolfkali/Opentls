//! Merkle Tree Certificates: CA → relying party round trips (standalone and
//! landmark-relative certificates, witness cosigners, CA certificate) and
//! refusals (tampered certificates and proofs, revoked serials, wrong
//! issuer, malformed structures). The draft's own vectors are in
//! `tests/mtc_draft09.rs`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use formats_store::der::Time;
use formats_store::key::{KeySpec, PrivateKey};
use formats_store::signature::SignatureAlgorithm;

use super::entry::{self, EntryExtension, LogEntry};
use super::issue::{MtcCa, PendingCertificate, TbsTemplate};
use super::landmark::{Landmark, LandmarkSequence};
use super::proof::{Cosignature, CosignerKey, MtcProof, cosign};
use super::tai::{
    TimestampedLandmarkGroups, TrustAnchorId, TrustAnchorIdPattern, pattern_contains,
};
use super::tree::Subtree;
use super::verify::{
    Authentication, CheckpointSignature, CosignerPolicy, ExtendingCheckpoint, MtcTrustAnchor,
    RevokedRange,
};
use super::{MAX_INDEX, MtcError};
use crate::issue::CertBuilder;
use crate::ocsp::OwnedExtension;
use crate::testpki::{dn, key};
use crate::{Error, X509};

/// Ed25519 cosigner key.
fn ed25519() -> (PrivateKey, SignatureAlgorithm) {
    (key(), SignatureAlgorithm::Ed25519)
}

/// CA `32473.1`, log 1.
fn ca() -> MtcCa {
    let (k, a) = ed25519();
    MtcCa::new(TrustAnchorId::from_dotted("32473.1").unwrap(), 1, k, a).unwrap()
}

/// `subjectAltName` with one DNS name.
fn san(dns: &str) -> OwnedExtension {
    let mut v = vec![0x30, (dns.len() + 2) as u8, 0x82, dns.len() as u8];
    v.extend_from_slice(dns.as_bytes());
    OwnedExtension {
        oid: vec![0x55, 0x1D, 0x11],
        critical: false,
        value: v,
    }
}

/// Template for `cn`, valid for a week from 2026-12-01.
fn template(cn: &str) -> TbsTemplate {
    TbsTemplate {
        subject: dn(cn),
        spki: key().public_key().to_der().unwrap(),
        not_before: Time::from_unix(1_796_083_200).unwrap(),
        not_after: Time::from_unix(1_796_688_000).unwrap(),
        extensions: vec![san(cn)],
    }
}

/// Relying party trusting only the CA cosigner.
fn rp(ca: &MtcCa) -> MtcTrustAnchor {
    MtcTrustAnchor::new(ca.cosigner_key()).unwrap()
}

/// Unwraps the MTC error kind.
fn kind(e: Error) -> MtcError {
    match e {
        Error::Mtc(k) => k,
        other => panic!("{other:?}"),
    }
}

#[test]
fn trust_anchor_ids() {
    // draft-ietf-tls-trust-anchor-ids-08 §4 and §4.1 examples.
    let id = TrustAnchorId::from_dotted("32473.1").unwrap();
    assert_eq!(id.as_bytes(), [0x81, 0xFD, 0x59, 0x01]);
    assert_eq!(id.to_string(), "32473.1");
    assert_eq!(id.origin(), "oid/1.3.6.1.4.1.32473.1");
    let name = id.to_name_der().unwrap();
    assert!(name.ends_with(&[0x0D, 0x04, 0x81, 0xFD, 0x59, 0x01]));
    assert_eq!(TrustAnchorId::from_name_der(&name).unwrap(), id);
    assert_eq!(id.log_id(1).unwrap().to_string(), "32473.1.0.1");
    assert_eq!(id.landmark_id(2, 7).unwrap().to_string(), "32473.1.1.2.7");
    assert_eq!(
        TrustAnchorId::from_arcs(&[u64::MAX]).unwrap().arcs().next(),
        Some(u64::MAX)
    );
    for bad in [&[][..], &[0x80, 0x01], &[0x81], &[0x01; 33], &[0xFF; 10]] {
        assert!(TrustAnchorId::from_bytes(bad).is_err(), "{bad:02x?}");
    }
    for bad in ["", "1.", "01", "a", "1..2"] {
        assert!(TrustAnchorId::from_dotted(bad).is_err(), "{bad}");
    }
    assert!(id.log_id(0).is_err());
    // A name with another attribute is not a trust anchor ID.
    assert!(TrustAnchorId::from_name_der(&dn("x")).is_err());
}

#[test]
fn log_entries() {
    let exts = [
        EntryExtension {
            extension_type: 1,
            data: b"a",
        },
        EntryExtension {
            extension_type: 0xF000,
            data: b"",
        },
    ];
    let enc = entry::encode_extensions(&exts).unwrap();
    assert_eq!(entry::parse_extensions(&enc).unwrap(), exts);
    let reversed = [exts[1], exts[0]];
    assert!(entry::encode_extensions(&reversed).is_err());
    let dup = [exts[0], exts[0]];
    assert!(entry::encode_extensions(&dup).is_err());
    // Unsorted on the wire.
    let bad = [0, 9, 0xF0, 0, 0, 0, 0, 1, 0, 1, b'a'];
    assert!(entry::parse_extensions(&bad).is_err());

    let e = entry::tbs_cert_log_entry(&enc, b"\x30\x00").unwrap();
    let parsed = LogEntry::parse(&e).unwrap();
    assert_eq!(parsed.entry_type, entry::TBS_CERT_ENTRY);
    assert_eq!(parsed.data, b"\x30\x00");
    assert_eq!(parsed.extensions, exts);
    assert!(LogEntry::parse(&[0, 0, 0, 0, 1]).is_err());
    assert_eq!(
        LogEntry::parse(&entry::null_log_entry())
            .unwrap()
            .entry_type,
        0
    );
    assert!(entry::tbs_cert_log_entry(&enc, &vec![0; 0x10000]).is_err());
}

#[test]
fn proof_encoding() {
    let id = |s: &str| TrustAnchorId::from_dotted(s).unwrap();
    let p = MtcProof {
        extensions: entry::encode_extensions(&[]).unwrap(),
        start: 8,
        end: 13,
        inclusion_proof: vec![7; 96],
        signatures: vec![
            Cosignature {
                cosigner_id: id("32473.1000"),
                signature: vec![1],
            },
            Cosignature {
                cosigner_id: id("32473.2"),
                signature: vec![2, 2],
            },
            Cosignature {
                cosigner_id: id("32473.1"),
                signature: vec![],
            },
        ],
    };
    let enc = p.encode().unwrap();
    let back = MtcProof::parse(&enc).unwrap();
    // Sorted: shorter IDs first, then lexicographic.
    let order: Vec<String> = back
        .signatures
        .iter()
        .map(|c| c.cosigner_id.to_string())
        .collect();
    assert_eq!(order, ["32473.1", "32473.2", "32473.1000"]);
    assert_eq!(back.encode().unwrap(), enc);

    let mut trailing = enc.clone();
    trailing.push(0);
    assert_eq!(MtcProof::parse(&trailing), Err(MtcError::Malformed));
    assert!(MtcProof::parse(&enc[..enc.len() - 1]).is_err());
    // Duplicate cosigner.
    let mut dup = p.clone();
    dup.signatures.push(dup.signatures[0].clone());
    assert!(dup.encode().is_err());
    // Out-of-order cosigners on the wire: swap the first two entries.
    let sig_list_start = 2 + 6 + 6 + 2 + 96 + 3;
    let first = &enc[sig_list_start..];
    let l1 = 1 + first[0] as usize + 2 + first[1 + first[0] as usize + 1] as usize;
    let (a, rest) = first.split_at(l1);
    let l2 = 1 + rest[0] as usize + 2 + rest[1 + rest[0] as usize + 1] as usize;
    let (b, tail) = rest.split_at(l2);
    let swapped = [&enc[..sig_list_start], b, a, tail].concat();
    assert_eq!(MtcProof::parse(&swapped), Err(MtcError::Malformed));
    // Proof that is not a whole number of hashes.
    let mut odd = p.clone();
    odd.inclusion_proof.push(0);
    assert_eq!(
        MtcProof::parse(&odd.encode().unwrap()),
        Err(MtcError::InvalidProof)
    );
}

/// Issues `n` entries and returns them.
fn issue(ca: &mut MtcCa, n: usize) -> Vec<PendingCertificate> {
    (0..n)
        .map(|i| ca.add(&template(&format!("h{i}.example"))).unwrap())
        .collect()
}

#[test]
fn standalone_round_trip() {
    let mut ca = ca();
    let rp = rp(&ca);
    let first = issue(&mut ca, 5);
    // No checkpoint yet: no certificate.
    assert!(ca.standalone_certificate(&first[0]).is_err());
    ca.checkpoint(1_796_083_300).unwrap();
    ca.add_null_entry().unwrap();
    let second = issue(&mut ca, 6);
    ca.checkpoint(1_796_083_400).unwrap();
    for p in first.iter().chain(&second) {
        let cert = ca.standalone_certificate(p).unwrap();
        // An ordinary certificate for the rest of the stack.
        let c = cert.cert().unwrap();
        assert_eq!(c.signature_algorithm.oid, super::ID_ALG_MTC_PROOF);
        let v = rp.verify_certificate(cert.der()).unwrap();
        assert_eq!((v.log_number, v.index), (1, p.index));
        assert_eq!(
            v.authentication,
            Authentication::Cosigners(vec![ca.ca_id().clone()])
        );
        assert_eq!(
            v.subtree.hash,
            ca.tree().hash(v.subtree.start, v.subtree.end).unwrap()
        );
    }
    // The second batch [5, 12) is covered by [4, 8) and [8, 12).
    let spans: Vec<(u64, u64)> = ca
        .signed_subtrees()
        .iter()
        .map(|s| (s.subtree.start, s.subtree.end))
        .collect();
    assert_eq!(spans, [(0, 4), (4, 5), (4, 8), (8, 12)]);
}

/// Replaces the first occurrence of `from` by `to` in `der`.
fn patch(der: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let pos = der.windows(from.len()).position(|w| w == from).unwrap();
    [&der[..pos], to, &der[pos + from.len()..]].concat()
}

#[test]
fn tampering_refused() {
    let mut ca = ca();
    let rp = rp(&ca);
    let p = issue(&mut ca, 3);
    ca.checkpoint(1_796_083_300).unwrap();
    let cert = ca.standalone_certificate(&p[1]).unwrap();
    let der = cert.der();
    rp.verify_certificate(der).unwrap();

    // Another subject name: the entry hash changes, the cosignature fails.
    let renamed = patch(der, b"h1.example", b"h9.example");
    assert_eq!(
        kind(rp.verify_certificate(&renamed).unwrap_err()),
        MtcError::Untrusted
    );
    // Another serial (index 2 instead of 1).
    let serial_1 = [0x02, 0x07, 0x01, 0, 0, 0, 0, 0, 0x01];
    let serial_2 = [0x02, 0x07, 0x01, 0, 0, 0, 0, 0, 0x02];
    let reindexed = patch(der, &serial_1, &serial_2);
    assert!(rp.verify_certificate(&reindexed).is_err());
    // Damaged cosignature (last byte of the certificate).
    let mut sig = der.to_vec();
    let n = sig.len();
    sig[n - 1] ^= 1;
    assert_eq!(
        kind(rp.verify_certificate(&sig).unwrap_err()),
        MtcError::Untrusted
    );
    // Revoked serial.
    let mut revoking = rp.clone();
    revoking
        .revoke(RevokedRange {
            first: (1 << 48) | 1,
            last: (1 << 48) | 1,
        })
        .unwrap();
    assert_eq!(
        kind(revoking.verify_certificate(der).unwrap_err()),
        MtcError::Revoked
    );
    // Another CA.
    let other = MtcCa::new(
        TrustAnchorId::from_dotted("32473.2").unwrap(),
        1,
        key(),
        SignatureAlgorithm::Ed25519,
    )
    .unwrap();
    assert_eq!(
        kind(rp_for(&other).verify_certificate(der).unwrap_err()),
        MtcError::WrongIssuer
    );
    // An ordinary certificate.
    let (root, _) = crate::testpki::chain_with_keys();
    assert_eq!(
        kind(rp.verify_certificate(root[0].der()).unwrap_err()),
        MtcError::NotMtcCertificate
    );
}

/// Relying party for `ca`.
fn rp_for(ca: &MtcCa) -> MtcTrustAnchor {
    rp(ca)
}

#[test]
fn witness_policy() {
    let mut ca = ca();
    let (wk, wa) = ed25519();
    let witness_id = TrustAnchorId::from_dotted("44363.5").unwrap();
    let mut rp = rp(&ca);
    rp.add_cosigner(CosignerKey {
        id: witness_id.clone(),
        key: wk.public_key(),
        algorithm: wa,
    })
    .unwrap();
    // A policy that requires nothing, or more witnesses than known: refused.
    assert!(
        rp.set_policy(CosignerPolicy {
            require_ca: false,
            quorum: 0
        })
        .is_err()
    );
    assert!(
        rp.set_policy(CosignerPolicy {
            require_ca: true,
            quorum: 2
        })
        .is_err()
    );
    rp.set_policy(CosignerPolicy {
        require_ca: true,
        quorum: 1,
    })
    .unwrap();

    let p = issue(&mut ca, 2);
    ca.checkpoint(1_796_083_300).unwrap();
    let only_ca = ca.standalone_certificate(&p[0]).unwrap();
    assert_eq!(
        kind(rp.verify_certificate(only_ca.der()).unwrap_err()),
        MtcError::Untrusted
    );

    // The witness cosigns the subtree; an unknown (GREASE-like) cosigner is
    // ignored.
    let st = ca.signed_subtrees()[0].subtree;
    let log_id = ca.log_id().clone();
    let w = cosign(&witness_id, &wk, &wa, 0, &log_id, &st).unwrap();
    ca.add_cosignature(st.start, st.end, w).unwrap();
    let grease = Cosignature {
        cosigner_id: TrustAnchorId::from_dotted("1.2.3").unwrap(),
        signature: vec![0xAA; 10],
    };
    ca.add_cosignature(st.start, st.end, grease).unwrap();
    let both = ca.standalone_certificate(&p[0]).unwrap();
    let v = rp.verify_certificate(both.der()).unwrap();
    let Authentication::Cosigners(ids) = v.authentication else {
        panic!("cosigners expected");
    };
    assert_eq!(ids.len(), 2);
    // A witness signature made with a non-zero timestamp does not count.
    let mut ca2 = self::ca();
    let p2 = issue(&mut ca2, 1);
    ca2.checkpoint(1_796_083_300).unwrap();
    let st2 = ca2.signed_subtrees()[0].subtree;
    assert_eq!(st2.start, 0);
    let stamped = cosign(&witness_id, &wk, &wa, 5, ca2.log_id(), &st2).unwrap();
    // A timestamp requires start == 0.
    let off = Subtree {
        start: 4,
        end: 8,
        hash: [0; 32],
    };
    assert!(cosign(&witness_id, &wk, &wa, 5, ca2.log_id(), &off).is_err());
    ca2.add_cosignature(st2.start, st2.end, stamped).unwrap();
    let mut rp2 = MtcTrustAnchor::new(ca2.cosigner_key()).unwrap();
    rp2.add_cosigner(CosignerKey {
        id: witness_id,
        key: wk.public_key(),
        algorithm: wa,
    })
    .unwrap();
    rp2.set_policy(CosignerPolicy {
        require_ca: true,
        quorum: 1,
    })
    .unwrap();
    let c2 = ca2.standalone_certificate(&p2[0]).unwrap();
    assert_eq!(
        kind(rp2.verify_certificate(c2.der()).unwrap_err()),
        MtcError::Untrusted
    );
}

#[test]
fn landmark_round_trip() {
    let mut ca = ca();
    let mut rp = rp(&ca);
    let first = issue(&mut ca, 5);
    ca.checkpoint(1_796_083_300).unwrap();
    assert_eq!(ca.allocate_landmark(1_796_700_000).unwrap(), Some(1));
    assert_eq!(ca.allocate_landmark(1_796_700_000).unwrap(), None);
    let second = issue(&mut ca, 8);
    assert!(ca.landmark_certificate(&second[0]).is_err());
    assert_eq!(ca.allocate_landmark(1_796_703_600).unwrap(), Some(2));
    let (root, root_sig) = ca.checkpoint(1_796_083_400).unwrap();

    // Relying party: checkpoint cosigned by the CA, landmark subtrees
    // checked against it with consistency proofs.
    let cp = rp
        .verify_checkpoint(1, root.end, &root.hash, std::slice::from_ref(&root_sig))
        .unwrap();
    for l in ca.landmarks().active(1_796_100_000) {
        for (s, e) in ca.landmarks().subtrees(l).unwrap() {
            if s == e {
                continue;
            }
            let st = ca.tree().subtree(s, e).unwrap();
            let proof = ca.tree().consistency_proof(s, e, root.end).unwrap();
            rp.trust_subtree(&cp, st, &proof).unwrap();
        }
    }
    assert_eq!(rp.trusted_subtrees().len(), 4);

    for p in first.iter().chain(&second) {
        let cert = ca.landmark_certificate(p).unwrap();
        let v = rp.verify_certificate(cert.der()).unwrap();
        assert_eq!(v.authentication, Authentication::TrustedSubtree);
        // Without trusted subtrees the certificate has no cosignature.
        assert_eq!(
            kind(self::rp(&ca).verify_certificate(cert.der()).unwrap_err()),
            MtcError::Untrusted
        );
    }

    // A forged checkpoint signature, and a subtree inconsistent with the
    // checkpoint, are refused.
    let mut forged = root_sig;
    forged.signature[0] ^= 1;
    assert!(
        rp.verify_checkpoint(1, root.end, &root.hash, &[forged])
            .is_err()
    );
    let wrong = Subtree {
        hash: [0; 32],
        ..ca.tree().subtree(0, 4).unwrap()
    };
    let proof = ca.tree().consistency_proof(0, 4, root.end).unwrap();
    assert_eq!(
        rp.trust_subtree(&cp, wrong, &proof),
        Err(MtcError::InvalidProof)
    );
    // Conflicting hash for an already trusted subtree.
    let (s, e) = ca.landmarks().subtrees(1).unwrap()[0];
    let conflicting = super::verify::TrustedSubtree {
        log_number: 1,
        subtree: Subtree {
            start: s,
            end: e,
            hash: [1; 32],
        },
    };
    assert!(rp.trust_subtree_unchecked(conflicting).is_err());
}

#[test]
fn landmark_sequences() {
    let mut seq = LandmarkSequence::new();
    assert!(seq.push(0, 10).is_err());
    assert_eq!(seq.push(13, 10).unwrap(), 1);
    assert!(seq.push(20, 9).is_err());
    assert_eq!(seq.push(20, 10).unwrap(), 2);
    assert_eq!(seq.subtrees(0).unwrap(), [(0, 0), (0, 0)]);
    assert_eq!(seq.subtrees(1).unwrap(), [(0, 8), (8, 13)]);
    assert_eq!(seq.landmark_for_index(12).unwrap(), (1, (8, 13)));
    assert_eq!(seq.subtrees(2).unwrap(), [(12, 16), (16, 20)]);
    assert_eq!(seq.landmark_for_index(13).unwrap(), (2, (12, 16)));
    assert_eq!(seq.landmark_for_index(0).unwrap(), (1, (0, 8)));
    assert!(seq.landmark_for_index(20).is_err());
    assert_eq!(seq.active(9).collect::<Vec<_>>(), [1, 2]);
    assert!(seq.active(10).next().is_none());
    let lm = |number, tree_size, expiry| Landmark {
        number,
        tree_size,
        expiry,
    };
    assert!(LandmarkSequence::from_landmarks(vec![lm(0, 0, 0), lm(1, 5, 3)]).is_ok());
    assert!(LandmarkSequence::from_landmarks(vec![lm(0, 1, 0)]).is_err());
    assert!(LandmarkSequence::from_landmarks(vec![lm(0, 0, 0), lm(2, 5, 3)]).is_err());
    assert!(LandmarkSequence::from_landmarks(vec![lm(0, 0, 0), lm(1, 0, 3)]).is_err());
    assert!(LandmarkSequence::from_landmarks(Vec::new()).is_err());
}

#[test]
fn ca_certificate() {
    let mut ca = ca();
    let root_key = key();
    let ca_name = ca.ca_name().unwrap();
    let ca_spki = ca.cosigner_key().key.to_der().unwrap();
    let build = |exts: Vec<OwnedExtension>| -> X509 {
        CertBuilder {
            serial: vec![1],
            issuer: dn("MTC trust root"),
            subject: ca_name.clone(),
            not_before: Time::from_unix(1_796_083_200).unwrap(),
            not_after: Time::from_unix(1_827_619_200).unwrap(),
            spki: ca_spki.clone(),
            extensions: exts,
            force_v1: false,
        }
        .sign(&root_key, None)
        .unwrap()
    };
    let bc = OwnedExtension {
        oid: vec![0x55, 0x1D, 0x13],
        critical: true,
        value: vec![0x30, 0x03, 0x01, 0x01, 0xFF],
    };
    let ku = OwnedExtension {
        oid: vec![0x55, 0x1D, 0x0F],
        critical: true,
        value: vec![0x03, 0x02, 0x02, 0x04],
    };
    let max = (3u64 << 48) - 1;
    let mtc = ca.ca_extension(1 << 48 | 2, max).unwrap();
    let cert = build(vec![bc.clone(), ku.clone(), mtc.clone()]);
    let rp = MtcTrustAnchor::from_ca_certificate(cert.der()).unwrap();
    assert_eq!(rp.ca_id(), ca.ca_id());
    assert_eq!(
        rp.revoked(),
        [
            RevokedRange {
                first: 0,
                last: (1 << 48) | 1
            },
            RevokedRange {
                first: max + 1,
                last: u64::MAX
            },
        ]
    );

    // Serial 1<<48 | 1 (index 1) is below minSerial; index 2 is accepted.
    let p = issue(&mut ca, 3);
    ca.checkpoint(1_796_083_300).unwrap();
    let c1 = ca.standalone_certificate(&p[1]).unwrap();
    let c2 = ca.standalone_certificate(&p[2]).unwrap();
    assert_eq!(
        kind(rp.verify_certificate(c1.der()).unwrap_err()),
        MtcError::Revoked
    );
    rp.verify_certificate(c2.der()).unwrap();

    // Missing pieces of §5.5.
    let non_critical = OwnedExtension {
        critical: false,
        ..mtc.clone()
    };
    for exts in [
        vec![bc.clone(), ku.clone()],
        vec![bc.clone(), ku.clone(), non_critical],
        vec![ku, mtc.clone()],
        vec![bc, mtc],
    ] {
        assert!(MtcTrustAnchor::from_ca_certificate(build(exts).der()).is_err());
    }
    assert!(ca.ca_extension(5, max).is_err());
}

#[test]
fn issuance_bounds() {
    assert!(
        MtcCa::new(
            TrustAnchorId::from_dotted("1").unwrap(),
            0,
            key(),
            SignatureAlgorithm::Ed25519
        )
        .is_err()
    );
    // Algorithm not matching the key.
    let ec = PrivateKey::generate(KeySpec::Ed448).unwrap();
    assert!(
        MtcCa::new(
            TrustAnchorId::from_dotted("1").unwrap(),
            1,
            ec,
            SignatureAlgorithm::Ed25519
        )
        .is_err()
    );
    let mut ca = ca();
    assert!(ca.checkpoint(0).is_err());
    // A template whose key is not an allowed key.
    let mut t = template("bad.example");
    t.spki = vec![0x30, 0x00];
    assert!(ca.add(&t).is_err());
    assert_eq!(MAX_INDEX, (1 << 48) - 1);
}

/// Hex string to bytes.
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn trust_anchor_id_patterns() {
    // draft-ietf-tls-trust-anchor-ids-08 §5.3.1 example and Appendix B.
    let p =
        TrustAnchorIdPattern::from_ranges(&[(32473, Some(32473)), (123, Some(456)), (789, None)])
            .unwrap();
    assert_eq!(p.as_bytes(), unhex("81fd5981fd597b8348861580"));
    let inside = [
        "81fd597b8615",
        "81fd59822c8704",
        "81fd598348868d1f",
        "81fd59834881ffffffffffffffff7f",
        "81fd59834882808080808080808000",
    ];
    for id in inside {
        assert!(p.contains(&unhex(id)), "{id}");
    }
    let outside = [
        "81fd597b",
        "81fd597b861500",
        "81fd5a7b8615",
        "81fd5983748615",
        "81fd597b853c",
        "8081fd597b8615",
        "81fd597b8695",
    ];
    for id in outside {
        assert!(!p.contains(&unhex(id)), "{id}");
    }
    // Components above 2^64.
    let big = unhex("81fd5981fd598280808080808080800182808080808080808003");
    let big_p = TrustAnchorIdPattern::from_bytes(&big).unwrap();
    for id in [
        "81fd5982808080808080808001",
        "81fd5982808080808080808002",
        "81fd5982808080808080808003",
    ] {
        assert!(big_p.contains(&unhex(id)), "{id}");
    }
    for id in [
        "81fd5902",
        "81fd5982808080808080808000",
        "81fd5982808080808080808004",
    ] {
        assert!(!big_p.contains(&unhex(id)), "{id}");
    }
    // B.1: invalid patterns never match and are refused by `from_bytes`.
    for (id, pat) in [
        ("81fd59", "81fd59"),
        ("81fd59", "81fd"),
        ("81fd59", "81fd5981ffff"),
        ("00", "8042"),
    ] {
        assert!(!pattern_contains(&unhex(pat), &unhex(id)), "{pat}");
        assert!(
            TrustAnchorIdPattern::from_bytes(&unhex(pat)).is_err(),
            "{pat}"
        );
    }
    assert!(TrustAnchorIdPattern::from_ranges(&[(5, Some(4))]).is_err());
    assert!(TrustAnchorIdPattern::from_ranges(&[]).is_err());

    // MTC draft-09 §8.2.1 example: CA 32473.100, landmark 42 of log 8.
    let ca = TrustAnchorId::from_dotted("32473.100").unwrap();
    let group = ca.landmark_group_id(8, 42).unwrap();
    assert_eq!(group.to_string(), "32473.100.2.8.42");
    let standalone = ca.standalone_group_pattern().unwrap();
    let landmark = ca.landmark_group_pattern(8, 42).unwrap();
    assert!(standalone.contains(group.as_bytes()));
    assert!(landmark.contains(group.as_bytes()));
    let older = ca.landmark_group_id(8, 41).unwrap();
    assert!(standalone.contains(older.as_bytes()));
    assert!(!landmark.contains(older.as_bytes()));
    let other_log = ca.landmark_group_id(9, 50).unwrap();
    assert!(!landmark.contains(other_log.as_bytes()));
    assert!(!standalone.contains(ca.as_bytes()));
    assert!(ca.landmark_group_id(0, 1).is_err());
    assert!(ca.landmark_group_pattern(0, 1).is_err());
}

#[test]
fn reference_checkpoint_through_consistency_proof() {
    // draft-09 §7.4: a witness that only cosigned a later checkpoint vouches
    // for the reference checkpoint through a Merkle consistency proof.
    let mut ca = ca();
    let (wk, wa) = ed25519();
    let witness_id = TrustAnchorId::from_dotted("44363.5").unwrap();
    let mut rp = rp(&ca);
    rp.add_cosigner(CosignerKey {
        id: witness_id.clone(),
        key: wk.public_key(),
        algorithm: wa,
    })
    .unwrap();
    rp.set_policy(CosignerPolicy {
        require_ca: true,
        quorum: 1,
    })
    .unwrap();

    let p = issue(&mut ca, 5);
    assert_eq!(ca.allocate_landmark(1_796_700_000).unwrap(), Some(1));
    let (reference, ca_sig) = ca.checkpoint(1_796_083_300).unwrap();
    issue(&mut ca, 6);
    let (later, _) = ca.checkpoint(1_796_083_400).unwrap();
    let w_sig = cosign(&witness_id, &wk, &wa, 1_796_083_401, ca.log_id(), &later).unwrap();
    let w_sig = CheckpointSignature {
        cosigner_id: w_sig.cosigner_id,
        timestamp: 1_796_083_401,
        signature: w_sig.signature,
    };
    let link = ca
        .tree()
        .consistency_proof(0, reference.end, later.end)
        .unwrap();
    let ext = |proof: &'static [u8], sigs: &'static [CheckpointSignature]| ExtendingCheckpoint {
        tree_size: later.end,
        root_hash: later.hash,
        signatures: sigs,
        consistency_proof: proof,
    };
    let link: &'static [u8] = Box::leak(link.into_boxed_slice());
    let w_sigs: &'static [CheckpointSignature] = Box::leak(vec![w_sig].into_boxed_slice());

    // The CA signature alone does not meet the quorum.
    assert_eq!(
        kind(
            rp.verify_checkpoint(
                1,
                reference.end,
                &reference.hash,
                std::slice::from_ref(&ca_sig)
            )
            .unwrap_err()
        ),
        MtcError::Untrusted
    );
    let cp = rp
        .verify_reference_checkpoint(
            1,
            reference.end,
            &reference.hash,
            std::slice::from_ref(&ca_sig),
            &[ext(link, w_sigs)],
        )
        .unwrap();
    assert_eq!(cp.tree_size(), reference.end);
    // The landmark subtrees are then trusted against the reference.
    for (s, e) in ca.landmarks().subtrees(1).unwrap() {
        if s == e {
            continue;
        }
        let st = ca.tree().subtree(s, e).unwrap();
        let proof = ca.tree().consistency_proof(s, e, reference.end).unwrap();
        rp.trust_subtree(&cp, st, &proof).unwrap();
    }
    let cert = ca.landmark_certificate(&p[0]).unwrap();
    assert_eq!(
        rp.verify_certificate(cert.der()).unwrap().authentication,
        Authentication::TrustedSubtree
    );

    // Tampered link, a link to a smaller checkpoint, a wrong reference root:
    // the witness does not count.
    let mut bad = link.to_vec();
    bad[0] ^= 1;
    let bad: &'static [u8] = Box::leak(bad.into_boxed_slice());
    let sig = std::slice::from_ref(&ca_sig);
    assert!(
        rp.verify_reference_checkpoint(1, reference.end, &reference.hash, sig, &[ext(bad, w_sigs)])
            .is_err()
    );
    let smaller = ExtendingCheckpoint {
        tree_size: reference.end - 1,
        ..ext(link, w_sigs)
    };
    assert!(
        rp.verify_reference_checkpoint(1, reference.end, &reference.hash, sig, &[smaller])
            .is_err()
    );
    let wrong_root = [0u8; 32];
    assert!(
        rp.verify_reference_checkpoint(1, reference.end, &wrong_root, &[], &[ext(link, w_sigs)])
            .is_err()
    );
    // The witness alone (CA signature required): refused.
    assert!(
        rp.verify_reference_checkpoint(
            1,
            reference.end,
            &reference.hash,
            &[],
            &[ext(link, w_sigs)]
        )
        .is_err()
    );
    // Same size: empty proof, the extending checkpoint is the reference.
    let same = ExtendingCheckpoint {
        tree_size: reference.end,
        root_hash: reference.hash,
        signatures: w_sigs,
        consistency_proof: &[],
    };
    assert!(
        rp.verify_reference_checkpoint(1, reference.end, &reference.hash, sig, &[same])
            .is_err(),
        "the witness signed the later checkpoint, not the reference"
    );
    // Bounds.
    let many = vec![ext(link, w_sigs); super::proof::MAX_COSIGNATURES + 1];
    assert_eq!(
        kind(
            rp.verify_reference_checkpoint(1, reference.end, &reference.hash, sig, &many)
                .unwrap_err()
        ),
        MtcError::Malformed
    );
}

#[test]
fn timestamped_landmark_groups() {
    // MTC draft-09 §8.2.2: base 32473.7, tick zero at 1_000_000, one hour.
    let base = TrustAnchorId::from_dotted("32473.7").unwrap();
    assert!(TimestampedLandmarkGroups::new(base.clone(), 0, 0).is_err());
    let g = TimestampedLandmarkGroups::new(base, 1_000_000, 3600).unwrap();
    assert_eq!(g.tick_at(999_999), None);
    assert_eq!(g.tick_at(1_000_000), Some(0));
    assert_eq!(g.tick_at(1_000_000 + 3 * 3600 + 5), Some(3));
    assert_eq!(g.version_group_id(4).unwrap().to_string(), "32473.7.4");
    assert_eq!(g.group_id(4, 10).unwrap().to_string(), "32473.7.4.10");
    assert_eq!(
        g.relying_party_id(4, Some(1_000_000 + 10 * 3600 + 1))
            .unwrap()
            .to_string(),
        "32473.7.4.10"
    );
    assert_eq!(
        g.relying_party_id(4, None).unwrap().to_string(),
        "32473.7.4"
    );
    assert_eq!(
        g.relying_party_id(4, Some(10)).unwrap().to_string(),
        "32473.7.4"
    );

    // CA added in version 2, still present.
    let [sa, sa_t] = g.standalone_patterns(2, None).unwrap();
    for (id, inside) in [
        ("32473.7.2", true),
        ("32473.7.9", true),
        ("32473.7.1", false),
        ("32473.7.2.0", false),
    ] {
        let id = TrustAnchorId::from_dotted(id).unwrap();
        assert_eq!(sa.contains(id.as_bytes()), inside, "{id}");
    }
    for (id, inside) in [
        ("32473.7.2.0", true),
        ("32473.7.5.123456", true),
        ("32473.7.1.3", false),
        ("32473.7.2", false),
    ] {
        let id = TrustAnchorId::from_dotted(id).unwrap();
        assert_eq!(sa_t.contains(id.as_bytes()), inside, "{id}");
    }
    // CA removed after version 5.
    let [sa_old, _] = g.standalone_patterns(2, Some(5)).unwrap();
    assert!(!sa_old.contains(TrustAnchorId::from_dotted("32473.7.6").unwrap().as_bytes()));
    assert!(g.standalone_patterns(5, Some(2)).is_err());

    // Landmark active from 1h30 after tick zero to 5h after (excluded):
    // ticks 2, 3 and 4.
    let lp = g
        .landmark_pattern(2, None, 1_000_000 + 5400, 1_000_000 + 5 * 3600)
        .unwrap();
    for (id, inside) in [
        ("32473.7.2.1", false),
        ("32473.7.2.2", true),
        ("32473.7.3.4", true),
        ("32473.7.3.5", false),
        ("32473.7.1.3", false),
        ("32473.7.3", false),
    ] {
        let id = TrustAnchorId::from_dotted(id).unwrap();
        assert_eq!(lp.contains(id.as_bytes()), inside, "{id}");
    }
    // Active exactly from a tick, and from before tick zero.
    let exact = g
        .landmark_pattern(0, None, 1_000_000 + 3600, 1_000_000 + 3601)
        .unwrap();
    assert!(exact.contains(g.group_id(0, 1).unwrap().as_bytes()));
    assert!(!exact.contains(g.group_id(0, 2).unwrap().as_bytes()));
    let early = g.landmark_pattern(0, None, 0, 1_000_001).unwrap();
    assert!(early.contains(g.group_id(0, 0).unwrap().as_bytes()));
    // No tick inside: refused.
    assert!(
        g.landmark_pattern(0, None, 1_000_000 + 1, 1_000_000 + 3600)
            .is_err()
    );
    assert!(g.landmark_pattern(0, None, 0, 1_000_000).is_err());
    assert!(g.landmark_pattern(0, None, 5, 5).is_err());
}
