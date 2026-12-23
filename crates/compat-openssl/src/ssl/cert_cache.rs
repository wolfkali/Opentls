//! Cache of the certified key (`tls-proto` `CertifiedKey`) built from a
//! context's or connection's certificate, chain, private key and signature
//! restriction.
//!
//! Building it means re-encoding the certificates, rebuilding the private
//! key from the `EVP_PKEY` (d·G for ECDSA, Montgomery contexts for RSA) and
//! parsing the certificate's public key: done for every connection, that was
//! up to half of a server's handshake CPU. The cache keeps the result and
//! hands out the same `Arc` while its inputs are unchanged.
//!
//! An entry is reused only if every input matches, checked at each lookup,
//! so no setter has to invalidate anything and no stale key can be served:
//!
//! - the DER encodings of the certificate and of each chain element, compared
//!   with the cached chain (an `X509` is mutable in place through
//!   `X509_set_*` and the mutable accessors, so the address is not enough);
//! - the key's address **and** its material identity
//!   ([`EvpPkey::stamp`](crate::pkey::EvpPkey::stamp)), unique in the
//!   process and renewed by an in-place replacement (`EVP_PKEY_assign`): a
//!   key freed and reallocated at the same address does not match;
//! - the `SSL_CTX_set1_sigalgs_list` restriction;
//! - the serverinfo SCT list (Certificate Transparency) and its deliveries,
//!   carried by the cached key.
//!
//! The storage is per context: a context and the connections created from it
//! share one small set of entries (a connection with its own certificate,
//! a context switch by the server name callback and the context's own pair
//! each find theirs). Synchronisation is a lock of that context only, held
//! for a comparison or an insertion, never while building; no process-wide
//! lock. Building failures are not cached (rebuilt, and reported, each time,
//! as before). Cached keys are wiped when their last user goes (the signing
//! keys zeroize on drop).

use crate::pkey::EvpPkey;
use std::sync::{Arc, RwLock};
use tls_proto::sign::CertifiedKey;
use tls_proto::sigs::SignatureScheme;

/// Entries kept per context (the oldest is replaced).
const MAX_ENTRIES: usize = 4;

/// One cached certified key and the identity of its key.
struct Entry {
    /// Key address (identity only, never dereferenced).
    key_addr: usize,
    /// Material identity of the key.
    key_stamp: u64,
    /// Signature restriction it was built with.
    sigalgs: Option<Vec<SignatureScheme>>,
    /// Serverinfo SCT list and deliveries it carries.
    sct: Option<(Vec<u8>, bool, bool)>,
    /// Result (its chain is compared with the current encodings).
    certified: Arc<CertifiedKey>,
}

/// Shared cache (cloning shares the entries).
#[derive(Clone, Default)]
pub(crate) struct CertCache(Arc<RwLock<Vec<Entry>>>);

/// Inputs of a lookup, computed by the caller.
pub(crate) struct Inputs<'a> {
    /// Certificate then chain, DER.
    pub(crate) chain: &'a [Vec<u8>],
    /// Private key.
    pub(crate) key: &'a EvpPkey,
    /// Key address.
    pub(crate) key_addr: usize,
    /// Signature restriction.
    pub(crate) sigalgs: Option<&'a [SignatureScheme]>,
    /// Serverinfo SCT list and deliveries (TLS 1.3, TLS 1.2).
    pub(crate) sct: Option<(&'a [u8], bool, bool)>,
}

impl Entry {
    /// Built from exactly these inputs?
    fn matches(&self, i: &Inputs<'_>, stamp: u64) -> bool {
        self.key_addr == i.key_addr
            && self.key_stamp == stamp
            && self.sigalgs.as_deref() == i.sigalgs
            && self.sct.as_ref().map(|(l, a, b)| (l.as_slice(), *a, *b)) == i.sct
            && self.certified.chain() == i.chain
    }
}

impl CertCache {
    /// Cached certified key for `inputs`, if any.
    pub(crate) fn get(&self, inputs: &Inputs<'_>) -> Option<Arc<CertifiedKey>> {
        let stamp = inputs.key.stamp();
        let entries = self.0.read().ok()?;
        entries
            .iter()
            .find(|e| e.matches(inputs, stamp))
            .map(|e| Arc::clone(&e.certified))
    }

    /// Records `certified`, built from `inputs`.
    pub(crate) fn put(&self, inputs: &Inputs<'_>, certified: &Arc<CertifiedKey>) {
        let stamp = inputs.key.stamp();
        let Ok(mut entries) = self.0.write() else {
            return;
        };
        if entries.iter().any(|e| e.matches(inputs, stamp)) {
            return;
        }
        if entries.len() >= MAX_ENTRIES {
            entries.remove(0);
        }
        entries.push(Entry {
            key_addr: inputs.key_addr,
            key_stamp: stamp,
            sigalgs: inputs.sigalgs.map(<[SignatureScheme]>::to_vec),
            sct: inputs.sct.map(|(l, a, b)| (l.to_vec(), a, b)),
            certified: Arc::clone(certified),
        });
    }
}
