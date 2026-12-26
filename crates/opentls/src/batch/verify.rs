//! Batch signature verification (`docs/specs/decisions.md` §1.38,
//! `docs/specs/opentls-api.md` §6.6).
//!
//! [`verify_many`] verifies many `(key, data, signature)` items in one
//! call. Ed25519 and ML-DSA items go through `crypto-core`'s batch
//! verifiers (Ed25519: one-by-one verification sharing key decoding and
//! the final inversions; ML-DSA: keys expanded once, hashes 8 items per
//! Keccak permutation); every other algorithm is verified one by one. An
//! item refused by a batch verifier is verified again alone, so its error
//! is exactly the one [`Verifier::verify`](crate::Verifier::verify) gives:
//! the verdicts are those of one call per item, never weaker.
//!
//! Validation: this module's tests (all valid, one invalid at each
//! position, mixed algorithms, algorithm mismatch, empty batch);
//! `crypto-core`'s `tests/batch_verify.rs` and Wycheproof batches.

use crate::error::Result;
use crate::keys::{PublicKey, PublicMaterial};
use crate::sign::{Signature, envelope_algorithm, verify_with};
use crypto_core::curve25519::ed25519_verify_batch;
use crypto_core::pqc::mldsa_verify_batch;
use formats_store::key::PublicKey as CorePublicKey;

/// Verdicts of [`verify_many`], one per item, in the order of the items.
///
/// ```
/// use opentls::batch::verify_many;
/// use opentls::{KeyPair, SecurityProfile, Signer};
///
/// let key = KeyPair::generate(SecurityProfile::Standard)?;
/// let public = key.public_key();
/// let messages: Vec<Vec<u8>> = (0..4u8).map(|i| vec![i; 16]).collect();
/// let signatures = messages
///     .iter()
///     .map(|m| key.sign(m))
///     .collect::<opentls::Result<Vec<_>>>()?;
/// let mut items: Vec<_> = messages
///     .iter()
///     .zip(&signatures)
///     .map(|(m, s)| (&public, m.as_slice(), s))
///     .collect();
/// assert!(verify_many(&items).all_valid());
///
/// items[2].1 = b"tampered";
/// let verdict = verify_many(&items);
/// assert!(!verdict.all_valid());
/// assert_eq!(verdict.invalid_indices(), [2]);
/// assert!(verdict.error(2).is_some());
/// # Ok::<(), opentls::Error>(())
/// ```
#[derive(Debug)]
pub struct BatchVerdict {
    /// Result of each item.
    results: Vec<Result<()>>,
    /// Number of failed items.
    invalid: usize,
}

impl BatchVerdict {
    /// `true` when every item verified (also for an empty batch).
    #[must_use]
    pub fn all_valid(&self) -> bool {
        self.invalid == 0
    }

    /// Number of items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.results.len()
    }

    /// `true` for an empty batch.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.results.is_empty()
    }

    /// `true` when item `index` verified (`false` past the end).
    #[must_use]
    pub fn is_valid(&self, index: usize) -> bool {
        matches!(self.results.get(index), Some(Ok(())))
    }

    /// Indices of the items that did not verify, in increasing order.
    #[must_use]
    pub fn invalid_indices(&self) -> Vec<usize> {
        self.results
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.is_err().then_some(i))
            .collect()
    }

    /// Error of item `index` (`None` if it verified or past the end): the
    /// error [`Verifier::verify`](crate::Verifier::verify) gives for it.
    #[must_use]
    pub fn error(&self, index: usize) -> Option<&crate::Error> {
        self.results.get(index).and_then(|r| r.as_ref().err())
    }

    /// The results, one per item.
    #[must_use]
    pub fn into_results(self) -> Vec<Result<()>> {
        self.results
    }
}

/// Verifies every `(key, data, signature)` item and returns one verdict
/// per item ([`BatchVerdict`]): item `i` is valid exactly when
/// `key.verify(data, signature)` ([`Verifier`](crate::Verifier)) accepts
/// it, with the same error otherwise. Items may mix keys and algorithms;
/// Ed25519 and ML-DSA items are verified together (faster than one call
/// each, `docs/performance-x86_64.md`, "Batch signature verification"),
/// the others one by one. The fast path is a batch whose items all verify:
/// [`BatchVerdict::all_valid`].
#[must_use]
pub fn verify_many(items: &[(&PublicKey, &[u8], &Signature)]) -> BatchVerdict {
    let mut done: Vec<bool> = vec![false; items.len()];
    // Items eligible for a batch verifier: the envelope names the key's
    // algorithm (otherwise single verification gives the mismatch error).
    let mut ed_idx = Vec::new();
    let mut ed_items = Vec::new();
    let mut ml_idx = Vec::new();
    let mut ml_items = Vec::new();
    for (i, &(key, data, sig)) in items.iter().enumerate() {
        let PublicMaterial::Core(core) = key.material() else {
            continue;
        };
        if envelope_algorithm(key.material()).ok() != Some(sig.algorithm()) {
            continue;
        }
        match core {
            CorePublicKey::Ed25519(k) => {
                if let Ok(v) = <&[u8; 64]>::try_from(sig.value()) {
                    ed_idx.push(i);
                    ed_items.push((k, data, v));
                }
            }
            CorePublicKey::MlDsa(k) => {
                ml_idx.push(i);
                ml_items.push((k, data, sig.value()));
            }
            _ => {}
        }
    }
    // Accepted items are final; refused ones are verified again alone
    // below, for their exact error.
    if let Ok(v) = ed25519_verify_batch(&ed_items) {
        mark(&mut done, &ed_idx, &v);
    }
    if let Ok(v) = mldsa_verify_batch(&ml_items) {
        mark(&mut done, &ml_idx, &v);
    }
    let mut invalid = 0;
    let results = items
        .iter()
        .zip(&done)
        .map(|(&(key, data, sig), &ok)| {
            if ok {
                return Ok(());
            }
            let r = verify_with(key.material(), data, sig);
            if r.is_err() {
                invalid += 1;
            }
            r
        })
        .collect();
    BatchVerdict { results, invalid }
}

/// `done[idx[j]] = verdicts[j]`.
fn mark(done: &mut [bool], idx: &[usize], verdicts: &[bool]) {
    for (&i, &ok) in idx.iter().zip(verdicts) {
        if let Some(d) = done.get_mut(i) {
            *d = ok;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErrorKind, KeyPair, SecurityProfile, Signer, Verifier};

    /// Keys of several algorithms: Ed25519 and ML-DSA (batch verifiers),
    /// ECDSA P-256 (one by one).
    fn keys() -> Vec<KeyPair> {
        let ed = |seed: u8| {
            // PKCS#8 Ed25519: 302e020100300506032b657004220420 ‖ seed.
            let mut der = vec![
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ];
            der.extend_from_slice(&[seed; 32]);
            KeyPair::from_pkcs8_der(&der).unwrap()
        };
        vec![
            ed(1),
            ed(2),
            KeyPair::generate(SecurityProfile::PostQuantumHybrid).unwrap(),
            KeyPair::generate(SecurityProfile::SovereignPqc).unwrap(),
            KeyPair::generate(SecurityProfile::Standard).unwrap(),
        ]
    }

    /// Verdicts equal one call per item, with the same error kinds.
    fn check(items: &[(&PublicKey, &[u8], &Signature)]) -> BatchVerdict {
        let v = verify_many(items);
        assert_eq!(v.len(), items.len());
        for (i, (k, d, s)) in items.iter().enumerate() {
            let single = k.verify(d, s);
            assert_eq!(single.is_ok(), v.is_valid(i), "item {i}");
            assert_eq!(
                single.err().map(|e| e.kind()),
                v.error(i).map(crate::Error::kind),
                "item {i}"
            );
        }
        assert_eq!(v.all_valid(), v.invalid_indices().is_empty());
        v
    }

    #[test]
    fn mixed_batches_match_single_verification() {
        let keys = keys();
        let publics: Vec<PublicKey> = keys.iter().map(KeyPair::public_key).collect();
        let n = 40;
        let msgs: Vec<Vec<u8>> = (0..n).map(|i| vec![i as u8; i % 7 + 1]).collect();
        let sigs: Vec<Signature> = (0..n)
            .map(|i| keys[i % keys.len()].sign(&msgs[i]).unwrap())
            .collect();
        let items: Vec<_> = (0..n)
            .map(|i| (&publics[i % keys.len()], msgs[i].as_slice(), &sigs[i]))
            .collect();
        assert!(check(&items).all_valid());
        // One invalid item at every position.
        for bad in 0..n {
            let mut it = items.clone();
            it[bad].1 = b"other data";
            let v = check(&it);
            assert_eq!(v.invalid_indices(), [bad]);
            assert_eq!(
                v.error(bad).map(crate::Error::kind),
                Some(ErrorKind::BadSignature)
            );
        }
        // Many invalid: wrong keys (algorithm mismatch or wrong key).
        let shifted: Vec<_> = (0..n)
            .map(|i| (&publics[(i + 1) % keys.len()], msgs[i].as_slice(), &sigs[i]))
            .collect();
        let v = check(&shifted);
        assert_eq!(v.invalid_indices().len(), n);
        // Half valid, half with another key of the same algorithm.
        let mixed: Vec<_> = (0..n)
            .map(|i| {
                let k = if i % 10 == 0 && i % keys.len() == 0 {
                    &publics[1]
                } else {
                    &publics[i % keys.len()]
                };
                (k, msgs[i].as_slice(), &sigs[i])
            })
            .collect();
        check(&mixed);
        // Empty batch.
        let empty = verify_many(&[]);
        assert!(empty.all_valid() && empty.is_empty());
        assert!(!empty.is_valid(0));
        assert!(empty.into_results().is_empty());
    }
}
