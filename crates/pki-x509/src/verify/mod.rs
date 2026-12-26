//! Certification path validation (RFC 5280 §6): chain building up to a trust
//! anchor, checks of extensions, usages, path lengths, signatures, dates,
//! name constraints and policies (`X509_verify_cert`).
//!
//! ## Contract (OpenSSL 4.0, `crypto/x509/x509_vfy.c`, documented port)
//!
//! The **order** of checks, the chosen chain, and the reported error code and
//! depth are observable (`openssl verify`, `s_client`,
//! `X509_STORE_CTX_get_error`): they match OpenSSL 4.0 exactly.
//!
//! 1. Building (`build_chain`): issuers are looked up first in the trust
//!    store (*trusted first*), then among the supplied untrusted
//!    certificates; an issuer valid at verification time is preferred,
//!    otherwise the one expiring last. An anchor is a self-signed store
//!    certificate (without auxiliary trust settings); with `partial_chain`,
//!    any store certificate.
//! 2. Extensions (`check_extensions`): unhandled critical extensions, CA
//!    required above the leaf, strict RFC 5280 checks (`x509_strict`),
//!    requested purpose, `pathLenConstraint`.
//! 3. Revocation (CRL) when requested.
//! 4. Signatures and dates, from the top down to the leaf
//!    (`internal_verify`): issuer `keyUsage`, signature, validity (the
//!    self-signed anchor's signature is only checked with `check_ss_sig`).
//! 5. Name constraints, then policies if requested.
//!
//! Step 4 may compute the chain's signatures **ahead, in parallel**
//! ([`VerifyParams::parallelism`], [`crypto_core::parallel`]): once the
//! path is built, the signature of every link (and of the anchor with
//! `check_ss_signature`) is a pure function of the subject and the issuer
//! key, so they are verified concurrently, then consumed by the unchanged
//! top-down loop. Callbacks, the reported error and its depth are those of
//! the sequential order; a failure stops nothing early but costs at most
//! the chain's own signatures. [`Parallelism::Auto`] (default) uses threads
//! only when the estimated saving exceeds the thread cost (e.g. two P-384
//! or SLH-DSA links; not for the usual two-link RSA, Ed25519 or ML-DSA
//! chains, whose verifications cost less than a thread).
//!
//! Each anomaly is passed to the caller's callback (`verify_cb`), which
//! decides whether to continue; the error is "sticky": verification
//! succeeds only if none was reported ([`VerifyOutcome::is_valid`]).
//!
//! ## Deliberate deviations (§1.7 item 5, §1.9)
//!
//! - SHA-1 and MD5 signatures: rejected (`X509_V_ERR_CA_MD_TOO_WEAK`, where
//!   OpenSSL succeeds at the default security level).
//! - Key security level: always enforced, with a fixed floor (OpenSSL only
//!   checks it with `-auth_level` ≥ 1). A key that does not decode or is
//!   refused by the key policy (RSA < 2048 bits, removed curve such as P-224
//!   or secp256k1: §1.9, §1.12) fails with `X509_V_ERR_EE_KEY_TOO_SMALL`
//!   for the leaf (depth 0, before chain building) and
//!   `X509_V_ERR_CA_KEY_TOO_SMALL` for an issuer (after the extension
//!   checks), like `check_key_level` / `check_auth_level`. For RSA this
//!   matches OpenSSL's `-auth_level 2`; removed curves are stricter.
//! - Cycles: a trusted issuer already present in the chain stops building
//!   with `X509_V_ERR_PATH_LOOP` (OpenSSL walks the cycle up to the depth
//!   limit and reports `X509_V_ERR_CERT_CHAIN_TOO_LONG`). Untrusted
//!   certificates cannot loop (each is used once, as in OpenSSL).
//! - Bounded building: at most `MAX_ISSUER_CANDIDATES` (4096) issuer
//!   candidates are examined per verification; beyond, the chain fails with
//!   `X509_V_ERR_CERT_CHAIN_TOO_LONG` (OpenSSL has no such bound).
//! - Auxiliary trust settings (`TRUSTED CERTIFICATE`), proxy certificates
//!   and RFC 3779: not supported (see `info.rs`).
//!
//! ## DANE (RFC 6698, RFC 7671, [`VerifyParams::dane`])
//!
//! With a non-empty TLSA set, verification follows OpenSSL's `dane_verify`:
//! a DANE-EE(3) match of the leaf ends it at once (one success callback at
//! depth 0, no chain, no dates; the name check is the caller's); otherwise
//! the chain is built with the records matched in line (DANE-TA(2) on the
//! untrusted certificates, PKIX-TA(0) / PKIX-EE(1) recorded and then
//! completed by ordinary PKIX trust, a `2 1 0` bare key signing the topmost
//! certificate as a last resort), and `X509_V_ERR_DANE_NO_MATCH` (65)
//! reports a set that nothing matched. The match is returned in
//! [`VerifyOutcome::dane`]. Deviation: policy checking does not account for
//! a bare trust anchor key (OpenSSL pushes a placeholder anchor).
//!
//! ## Guarantees
//!
//! No network access (CLAUDE.md §0.1); zero panics; no input data in errors.
//! `CApath` lookups are local reads.
//!
//! Validation: module tests; `tests/verify_oracles.rs` (verdict, code, depth
//! and chain compared with `openssl verify` on generated chains: success,
//! missing issuer, intermediate anchor, self-signed, expiry, purposes, path
//! length, `keyUsage`, critical extensions, name constraints, strict mode,
//! `CApath`, policies).

pub mod error;
mod info;
mod ncons;
pub mod policy;
mod revocation;

pub(crate) use revocation::crl_scope;

use std::path::{Path, PathBuf};

pub use crypto_core::parallel::Parallelism;
use formats_store::der::Time;
use formats_store::key::PublicKey;

pub use error::VerifyError;
use info::CertInfo;

use crate::X509;
use crate::extension::{NameConstraints, oids};

/// Verified purpose (`X509_PURPOSE_*`, `-purpose` option).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// `sslclient` (1).
    SslClient,
    /// `sslserver` (2).
    SslServer,
    /// `nssslserver` (3).
    NsSslServer,
    /// `smimesign` (4).
    SmimeSign,
    /// `smimeencrypt` (5).
    SmimeEncrypt,
    /// `crlsign` (6).
    CrlSign,
    /// `any` (7).
    Any,
    /// `ocsphelper` (8).
    OcspHelper,
    /// `timestampsign` (9).
    TimestampSign,
    /// `codesign` (10).
    CodeSign,
}

impl Purpose {
    /// All purposes, in OpenSSL's order.
    pub const ALL: [Self; 10] = [
        Self::SslClient,
        Self::SslServer,
        Self::NsSslServer,
        Self::SmimeSign,
        Self::SmimeEncrypt,
        Self::CrlSign,
        Self::Any,
        Self::OcspHelper,
        Self::TimestampSign,
        Self::CodeSign,
    ];

    /// OpenSSL identifier (`X509_PURPOSE_SSL_CLIENT` = 1, …).
    #[must_use]
    pub const fn id(self) -> i32 {
        match self {
            Self::SslClient => 1,
            Self::SslServer => 2,
            Self::NsSslServer => 3,
            Self::SmimeSign => 4,
            Self::SmimeEncrypt => 5,
            Self::CrlSign => 6,
            Self::Any => 7,
            Self::OcspHelper => 8,
            Self::TimestampSign => 9,
            Self::CodeSign => 10,
        }
    }

    /// Short name (`-purpose`).
    #[must_use]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::SslClient => "sslclient",
            Self::SslServer => "sslserver",
            Self::NsSslServer => "nssslserver",
            Self::SmimeSign => "smimesign",
            Self::SmimeEncrypt => "smimeencrypt",
            Self::CrlSign => "crlsign",
            Self::Any => "any",
            Self::OcspHelper => "ocsphelper",
            Self::TimestampSign => "timestampsign",
            Self::CodeSign => "codesign",
        }
    }

    /// Long name (`x509 -purpose`).
    #[must_use]
    pub const fn long_name(self) -> &'static str {
        match self {
            Self::SslClient => "SSL client",
            Self::SslServer => "SSL server",
            Self::NsSslServer => "Netscape SSL server",
            Self::SmimeSign => "S/MIME signing",
            Self::SmimeEncrypt => "S/MIME encryption",
            Self::CrlSign => "CRL signing",
            Self::Any => "Any Purpose",
            Self::OcspHelper => "OCSP helper",
            Self::TimestampSign => "Time Stamp signing",
            Self::CodeSign => "Code signing",
        }
    }

    /// Purpose by short name.
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.short_name() == s)
    }
}

/// Verification flags (`X509_V_FLAG_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct VerifyFlags {
    /// `X509_V_FLAG_PARTIAL_CHAIN`: a non-self-signed store certificate can be
    /// an anchor.
    pub partial_chain: bool,
    /// `X509_V_FLAG_X509_STRICT`: strict RFC 5280 checks.
    pub x509_strict: bool,
    /// `X509_V_FLAG_IGNORE_CRITICAL`.
    pub ignore_critical: bool,
    /// `X509_V_FLAG_CHECK_SS_SIGNATURE`: also verify the self-signed anchor's
    /// signature.
    pub check_ss_signature: bool,
    /// `X509_V_FLAG_NO_CHECK_TIME`.
    pub no_check_time: bool,
    /// `X509_V_FLAG_TRUSTED_FIRST` (default).
    pub trusted_first: bool,
    /// `X509_V_FLAG_NO_ALT_CHAINS`.
    pub no_alt_chains: bool,
    /// `X509_V_FLAG_POLICY_CHECK`.
    pub policy_check: bool,
    /// `X509_V_FLAG_EXPLICIT_POLICY`.
    pub explicit_policy: bool,
    /// `X509_V_FLAG_INHIBIT_ANY`.
    pub inhibit_any: bool,
    /// `X509_V_FLAG_INHIBIT_MAP`.
    pub inhibit_map: bool,
    /// `X509_V_FLAG_NOTIFY_POLICY`.
    pub notify_policy: bool,
    /// `X509_V_FLAG_CRL_CHECK`: leaf revocation via CRL.
    pub crl_check: bool,
    /// `X509_V_FLAG_CRL_CHECK_ALL`: revocation of the whole chain (with
    /// `crl_check`).
    pub crl_check_all: bool,
    /// `X509_V_FLAG_USE_DELTAS`: delta CRLs.
    pub use_deltas: bool,
    /// `X509_V_FLAG_EXTENDED_CRL_SUPPORT`: indirect and partial CRLs.
    pub extended_crl_support: bool,
    /// `X509_V_FLAG_OCSP_RESP_CHECK`: leaf revocation via the supplied OCSP
    /// responses ([`VerifyParams::ocsp_responses`]).
    pub ocsp_resp_check: bool,
    /// `X509_V_FLAG_OCSP_RESP_CHECK_ALL`: for the whole chain (with
    /// `ocsp_resp_check`).
    pub ocsp_resp_check_all: bool,
}

impl Default for VerifyFlags {
    fn default() -> Self {
        Self {
            partial_chain: false,
            x509_strict: false,
            ignore_critical: false,
            check_ss_signature: false,
            no_check_time: false,
            trusted_first: true,
            no_alt_chains: false,
            policy_check: false,
            explicit_policy: false,
            inhibit_any: false,
            inhibit_map: false,
            notify_policy: false,
            crl_check: false,
            crl_check_all: false,
            use_deltas: false,
            extended_crl_support: false,
            ocsp_resp_check: false,
            ocsp_resp_check_all: false,
        }
    }
}

/// Verification parameters (`X509_VERIFY_PARAM`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyParams {
    /// Verification time (`-attime`); `None`: the system clock, read once at
    /// the start of verification (OpenSSL default, kept for compatibility).
    /// Set it for reproducible results: it applies to certificate dates,
    /// CRLs, and OCSP responses with their responder chain.
    pub time: Option<Time>,
    /// Flags.
    pub flags: VerifyFlags,
    /// Verified purpose (none by default).
    pub purpose: Option<Purpose>,
    /// Maximum number of intermediate certificates (`-verify_depth`, 100 by
    /// default).
    pub depth: u32,
    /// Acceptable policies (`-policy`, DER content of the OIDs); empty:
    /// `anyPolicy`.
    pub policies: Vec<Vec<u8>>,
    /// Caller-supplied CRLs (`-CRLfile`, `X509_STORE_CTX_set0_crls`),
    /// consulted before the store's.
    pub crls: Vec<crate::Crl>,
    /// OCSP responses by depth (`X509_STORE_CTX_set_ocsp_resp`: the index is
    /// the depth of the target certificate; `None`: none).
    pub ocsp_responses: Vec<Option<crate::ocsp::OcspResponse>>,
    /// TLSA records of the peer (`X509_STORE_CTX_set0_dane`); `None` or an
    /// empty set: no DANE (module documentation).
    pub dane: Option<std::sync::Arc<crate::dane::Dane>>,
    /// **Experimental opt-in** (OpenTLS extension, no OpenSSL equivalent,
    /// decisions.md §1.36): accept FN-DSA keys and signatures, whose OIDs
    /// are provisional private values ([`formats_store::experimental`]) and
    /// not interoperable. Off by default: any certificate of the chain with
    /// an FN-DSA key or signature then fails with
    /// [`VerifyError::UNSUPPORTED_SIGNATURE_ALGORITHM`].
    pub experimental_fn_dsa: bool,
    /// Parallel verification of the chain's signatures once the path is
    /// built (OpenTLS extension, no OpenSSL equivalent; module
    /// documentation): [`Parallelism::Auto`] by default, same outcome in
    /// every mode.
    pub parallelism: Parallelism,
}

impl Default for VerifyParams {
    fn default() -> Self {
        Self {
            time: None,
            flags: VerifyFlags::default(),
            purpose: None,
            depth: 100,
            policies: Vec::new(),
            crls: Vec::new(),
            ocsp_responses: Vec::new(),
            dane: None,
            experimental_fn_dsa: false,
            parallelism: Parallelism::Auto,
        }
    }
}

/// Trust store (`X509_STORE`: `CAfile`, `CApath`).
#[derive(Clone, Debug, Default)]
pub struct TrustStore {
    /// Loaded certificates and the canonical form of their subject.
    certs: Vec<(Vec<u8>, X509)>,
    /// Loaded CRLs and the canonical form of their issuer.
    crls: Vec<(Vec<u8>, crate::Crl)>,
    /// Hashed directories (`CApath`).
    dirs: Vec<PathBuf>,
}

impl TrustStore {
    /// Empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a trusted certificate (duplicates ignored, like
    /// `X509_STORE_add_cert`). A certificate whose subject has no canonical
    /// form cannot be looked up and is not added: use [`TrustStore::try_add`]
    /// to be told.
    pub fn add(&mut self, x: X509) {
        let _ = self.try_add(x);
    }

    /// Adds a trusted certificate; `Ok(false)` if it was already present.
    ///
    /// # Errors
    ///
    /// [`crate::Error::InvalidName`] if the subject has no canonical form
    /// (the certificate is not added).
    pub fn try_add(&mut self, x: X509) -> Result<bool, crate::Error> {
        if self.certs.iter().any(|(_, c)| c.der() == x.der()) {
            return Ok(false);
        }
        let canon = crate::display::name_canonical(&x.cert()?.subject)
            .map_err(|_| crate::Error::InvalidName)?;
        self.certs.push((canon, x));
        Ok(true)
    }

    /// Adds a CRL (duplicates ignored, like `X509_STORE_add_crl`). A CRL
    /// whose issuer has no canonical form is not added: use
    /// [`TrustStore::try_add_crl`] to be told.
    pub fn add_crl(&mut self, crl: crate::Crl) {
        let _ = self.try_add_crl(crl);
    }

    /// Adds a CRL; `Ok(false)` if it was already present.
    ///
    /// # Errors
    ///
    /// [`crate::Error::InvalidName`] if the issuer has no canonical form
    /// (the CRL is not added).
    pub fn try_add_crl(&mut self, crl: crate::Crl) -> Result<bool, crate::Error> {
        if self.crls.iter().any(|(_, c)| c.der() == crl.der()) {
            return Ok(false);
        }
        let canon = crate::display::name_canonical(&crl.crl()?.issuer)
            .map_err(|_| crate::Error::InvalidName)?;
        self.crls.push((canon, crl));
        Ok(true)
    }

    /// Loads all PEM certificates and CRLs of a file (`-CAfile`,
    /// `X509_load_cert_crl_file`); returns their count.
    ///
    /// # Errors
    ///
    /// Unreadable file; [`crate::Error::NotFound`] if the file contains neither
    /// certificate nor CRL (OpenSSL's "no certificate found"); invalid object;
    /// [`crate::Error::InvalidName`] for an object whose name has no canonical
    /// form (objects before it stay added).
    pub fn load_file(&mut self, path: &Path) -> Result<usize, crate::Error> {
        let data = std::fs::read(path).map_err(|_| crate::Error::NotFound)?;
        let certs = X509::all_from_pem(&data)?;
        let crls = crate::Crl::all_from_pem(&data)?;
        let n = certs.len() + crls.len();
        if n == 0 {
            return Err(crate::Error::NotFound);
        }
        for c in certs {
            self.try_add(c)?;
        }
        for c in crls {
            self.try_add_crl(c)?;
        }
        Ok(n)
    }

    /// CRLs whose issuer has canonical form `canon`
    /// (`X509_STORE_CTX_get1_crls`), loaded on demand from the hashed
    /// directories (`<hash>.r<n>`).
    fn crls_by_issuer(&self, canon: &[u8]) -> Vec<crate::Crl> {
        let mut out: Vec<crate::Crl> = self
            .crls
            .iter()
            .filter(|(c, _)| c == canon)
            .map(|(_, x)| x.clone())
            .collect();
        let Some(h) = (!self.dirs.is_empty()).then(|| name_hash(canon)).flatten() else {
            return out;
        };
        for dir in &self.dirs {
            for k in 0u32.. {
                let Ok(data) = std::fs::read(dir.join(format!("{h:08x}.r{k}"))) else {
                    break;
                };
                for c in crate::Crl::all_from_pem(&data).unwrap_or_default() {
                    let same = c
                        .crl()
                        .ok()
                        .and_then(|l| crate::display::name_canonical(&l.issuer).ok())
                        .is_some_and(|l| l == canon);
                    if same && !out.iter().any(|o| o.der() == c.der()) {
                        out.push(c);
                    }
                }
            }
        }
        out
    }

    /// Adds a hashed directory (`-CApath`, `<hash>.<n>` files).
    pub fn add_dir(&mut self, dir: &Path) {
        self.dirs.push(dir.to_path_buf());
    }

    /// Trusted certificates, in insertion order (`X509_STORE_get1_objects`;
    /// hashed directories are not listed, as with OpenSSL before a lookup).
    pub fn certificates(&self) -> impl Iterator<Item = &X509> {
        self.certs.iter().map(|(_, c)| c)
    }

    /// Loaded CRLs, in insertion order.
    pub fn crls(&self) -> impl Iterator<Item = &crate::Crl> {
        self.crls.iter().map(|(_, c)| c)
    }

    /// Trusted certificates whose subject equals `name` (canonical
    /// comparison), hashed directories included (`X509_STORE_CTX_get1_issuer`
    /// candidates).
    #[must_use]
    pub fn by_subject_name(&self, name: &crate::name::Name<'_>) -> Vec<X509> {
        crate::display::name_canonical(name)
            .map(|c| self.by_subject(&c))
            .unwrap_or_default()
    }

    /// Content fingerprint: SHA-256 of the anchors, CRLs and hashed
    /// directory paths, in insertion order (each length-prefixed). Two
    /// stores built the same way share it, in any process; any addition
    /// changes it. Lets a TLS session ticket name the trust it was
    /// verified under (decisions.md §1.22). The files of a hashed
    /// directory are not covered (read on demand).
    ///
    /// # Errors
    ///
    /// Digest failure (not expected).
    pub fn fingerprint(&self) -> Result<[u8; 32], crate::Error> {
        let dirs: Vec<&[u8]> = self
            .dirs
            .iter()
            .map(|d| d.as_os_str().as_encoded_bytes())
            .collect();
        let items: Vec<(u8, &[u8])> = self
            .certs
            .iter()
            .map(|(_, c)| (1, c.der()))
            .chain(self.crls.iter().map(|(_, c)| (2, c.der())))
            .chain(dirs.iter().map(|d| (3, *d)))
            .collect();
        let heads: Vec<[u8; 9]> = items
            .iter()
            .map(|(tag, b)| {
                let mut h = [0u8; 9];
                h[0] = *tag;
                h[1..].copy_from_slice(&(b.len() as u64).to_be_bytes());
                h
            })
            .collect();
        let mut parts: Vec<&[u8]> = Vec::with_capacity(2 * items.len());
        for (h, (_, b)) in heads.iter().zip(&items) {
            parts.push(h);
            parts.push(b);
        }
        let d =
            formats_store::signature::digest(crypto_core::digest::DigestAlgorithm::Sha256, &parts)?;
        let mut out = [0u8; 32];
        for (o, b) in out.iter_mut().zip(&d) {
            *o = *b;
        }
        Ok(out)
    }

    /// Trusted certificates whose subject has canonical form `canon`, loaded on
    /// demand from the hashed directories.
    fn by_subject(&self, canon: &[u8]) -> Vec<X509> {
        let mut out: Vec<X509> = self
            .certs
            .iter()
            .filter(|(c, _)| c == canon)
            .map(|(_, x)| x.clone())
            .collect();
        let Some(h) = (!self.dirs.is_empty()).then(|| name_hash(canon)).flatten() else {
            return out;
        };
        for dir in &self.dirs {
            for k in 0u32.. {
                let path = dir.join(format!("{h:08x}.{k}"));
                let Ok(data) = std::fs::read(&path) else {
                    break;
                };
                for x in X509::all_from_pem(&data).unwrap_or_default() {
                    let same = x
                        .cert()
                        .ok()
                        .and_then(|c| crate::display::name_canonical(&c.subject).ok())
                        .is_some_and(|c| c == canon);
                    if same && !out.iter().any(|o| o.der() == x.der()) {
                        out.push(x);
                    }
                }
            }
        }
        out
    }
}

/// `X509_NAME_hash_ex` of a canonical form (`CApath` file names).
fn name_hash(canon: &[u8]) -> Option<u32> {
    // SHA-1: exception §1.11, case 1 (`CApath` index).
    let d =
        crypto_core::sha1_id::sha1_identifier(crypto_core::sha1_id::Sha1Use::CapathIndex, &[canon]);
    Some(u32::from_le_bytes([d[0], d[1], d[2], d[3]]))
}

/// Event passed to the verification callback (`verify_cb(ok, ctx)`).
#[derive(Clone, Copy, Debug)]
pub struct VerifyEvent<'a> {
    /// `ok`: `true` for a successful depth (`internal_verify`), `false` for an
    /// anomaly.
    pub ok: bool,
    /// Current error (sticky).
    pub error: VerifyError,
    /// Depth concerned (0: leaf).
    pub depth: usize,
    /// Certificate concerned (absent for a policy error).
    pub cert: Option<&'a X509>,
    /// Policy evaluation result, once computed.
    pub policy: Option<&'a policy::PolicyResult>,
    /// Event from the nested path validation of a CRL issuer
    /// (`X509_STORE_CTX_get0_parent_ctx` non-null: `[CRL path]` prefix of
    /// `openssl verify`).
    pub crl_path: bool,
}

/// Verification result.
#[derive(Clone, Debug)]
pub struct VerifyOutcome {
    /// Positive return value of `X509_verify_cert` (the callback let
    /// verification run to completion).
    pub completed: bool,
    /// Sticky error (`X509_STORE_CTX_get_error`).
    pub error: VerifyError,
    /// Error depth.
    pub error_depth: usize,
    /// Built chain, from leaf to anchor.
    pub chain: Vec<X509>,
    /// Number of untrusted certificates at the head of the chain.
    pub num_untrusted: usize,
    /// Policy evaluation, if it took place.
    pub policy: Option<policy::PolicyResult>,
    /// DANE match recorded during verification (OpenSSL's `mdpth`,
    /// `mtlsa`, `mcert`); meaningful when the verification succeeded.
    pub dane: Option<crate::dane::DaneMatch>,
}

impl VerifyOutcome {
    /// True if the chain is verified without any error.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.completed && self.error.is_ok()
    }
}

/// Trust state (`X509_TRUST_*`). `X509_TRUST_REJECTED` only exists with
/// auxiliary trust settings, which are not supported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trust {
    /// `X509_TRUST_TRUSTED`.
    Trusted,
    /// `X509_TRUST_UNTRUSTED`.
    Untrusted,
}

/// Internal error (OpenSSL returns -1): the error is already set.
#[derive(Debug)]
struct Internal;

/// Context certificate and its derived information.
struct Node {
    /// Certificate.
    x: X509,
    /// Derived information.
    info: CertInfo,
}

/// `notAfter` 99991231235959Z (no well-defined expiration date, RFC 5280
/// §4.1.2.5).
const NO_EXPIRY: i64 = 253_402_300_799;

/// Verification context (`X509_STORE_CTX`).
struct Ctx<'c> {
    /// Parameters.
    params: &'c VerifyParams,
    /// Trust store.
    store: &'c TrustStore,
    /// Callback.
    cb: &'c mut dyn FnMut(&VerifyEvent<'_>) -> bool,
    /// Known certificates (deduplicated by DER).
    pool: Vec<Node>,
    /// Chain (indices into `pool`).
    chain: Vec<usize>,
    /// Untrusted certificates at the head of the chain.
    num_untrusted: usize,
    /// Sticky error.
    error: VerifyError,
    /// Error depth.
    error_depth: usize,
    /// Verification time (seconds since the epoch) and whether the check is
    /// active.
    time: Option<i64>,
    /// Policy result.
    policy: Option<policy::PolicyResult>,
    /// Nested context validating a CRL issuer's path.
    parent: bool,
    /// Supplied untrusted certificates (pool indices).
    untrusted: Vec<usize>,
    /// Issuer of the current CRL (`current_issuer`).
    current_issuer: Option<usize>,
    /// Score of the current CRL (`current_crl_score`).
    current_crl_score: u32,
    /// Covered reasons (`current_reasons`).
    current_reasons: u16,
    /// Remaining issuer candidates that chain building may still examine
    /// ([`MAX_ISSUER_CANDIDATES`]).
    candidates_left: usize,
    /// The candidate budget ran out during chain building.
    budget_exhausted: bool,
    /// TLSA records (`DANETLS_ENABLED`: present and not empty; never in a
    /// nested CRL path context).
    dane: Option<&'c crate::dane::Dane>,
    /// DANE match: depth (`mdpth`), record index (`mtlsa`), certificate
    /// (`mcert`, pool index; `None` for a bare key).
    dane_match: Option<(usize, usize, Option<usize>)>,
    /// Depth of PKIX trust under DANE (`pdpth`).
    pdpth: Option<usize>,
    /// The top certificate is signed by a bare DANE-TA key.
    bare_ta_signed: bool,
}

/// Maximum number of issuer candidates examined while building one chain
/// (anti-explosion bound, spec §6): beyond it, lookups find nothing and the
/// chain fails with `X509_V_ERR_CERT_CHAIN_TOO_LONG`. Far above any real
/// PKI (depth ≤ 100 times a handful of same-subject certificates).
const MAX_ISSUER_CANDIDATES: usize = 4096;

impl<'c> Ctx<'c> {
    /// Context initialized to verify `leaf`.
    fn new(
        params: &'c VerifyParams,
        store: &'c TrustStore,
        cb: &'c mut dyn FnMut(&VerifyEvent<'_>) -> bool,
        parent: bool,
    ) -> Self {
        let time = if params.flags.no_check_time {
            None
        } else {
            Some(match params.time {
                Some(t) => t.unix(),
                None => Time::now().map_or(0, Time::unix),
            })
        };
        Self {
            params,
            store,
            cb,
            pool: Vec::new(),
            chain: Vec::new(),
            num_untrusted: 1,
            error: VerifyError::OK,
            error_depth: 0,
            time,
            policy: None,
            parent,
            untrusted: Vec::new(),
            current_issuer: None,
            current_crl_score: 0,
            current_reasons: 0,
            candidates_left: MAX_ISSUER_CANDIDATES,
            budget_exhausted: false,
            dane: if parent {
                None
            } else {
                params.dane.as_deref().filter(|d| !d.is_empty())
            },
            dane_match: None,
            pdpth: None,
            bare_ta_signed: false,
        }
    }

    /// `X509_verify_cert` on this context: `true` if the callback let
    /// verification run to completion.
    fn run(&mut self, leaf: &X509, untrusted: &[X509]) -> bool {
        let completed = match self.intern(leaf) {
            Some(i) => {
                self.chain.push(i);
                // If the peer's key is too weak, stop early (before chain
                // building, like `X509_verify_cert`).
                let weak = !self.info(i).is_some_and(CertInfo::key_level_ok);
                if weak && !self.fail(Some(i), Some(0), VerifyError::EE_KEY_TOO_SMALL) {
                    false
                } else if self.dane.is_some() {
                    matches!(self.dane_verify(untrusted), Ok(true))
                } else {
                    matches!(self.verify_chain(untrusted), Ok(true))
                }
            }
            None => {
                self.error = VerifyError::INVALID_CALL;
                false
            }
        };
        if !completed && self.error.is_ok() {
            self.error = VerifyError::UNSPECIFIED;
        }
        completed
    }

    /// Index of `x` in the pool (added if needed).
    fn intern(&mut self, x: &X509) -> Option<usize> {
        if let Some(i) = self.pool.iter().position(|n| n.x.der() == x.der()) {
            return Some(i);
        }
        let info = CertInfo::new(x)?;
        self.pool.push(Node { x: x.clone(), info });
        Some(self.pool.len() - 1)
    }

    /// Information of pool certificate `i`.
    fn info(&self, i: usize) -> Option<&CertInfo> {
        self.pool.get(i).map(|n| &n.info)
    }

    /// Pool index of the certificate at depth `depth`.
    fn at(&self, depth: usize) -> Option<usize> {
        self.chain.get(depth).copied()
    }

    /// Calls the callback.
    fn call(&mut self, ok: bool, depth: usize, cert: Option<usize>) -> bool {
        let x = cert.and_then(|i| self.pool.get(i)).map(|n| &n.x);
        let ev = VerifyEvent {
            ok,
            error: self.error,
            depth,
            cert: x,
            policy: self.policy.as_ref(),
            crl_path: self.parent,
        };
        (self.cb)(&ev)
    }

    /// `verify_cb_cert(ctx, x, depth, err)`: `false` to stop.
    fn fail(&mut self, cert: Option<usize>, depth: Option<usize>, err: VerifyError) -> bool {
        let depth = match depth {
            Some(d) => {
                self.error_depth = d;
                d
            }
            None => self.error_depth,
        };
        let cert = cert.or_else(|| self.at(depth));
        if !err.is_ok() {
            self.error = err;
        }
        self.call(false, depth, cert)
    }

    /// `check_issued(x, issuer)`.
    fn check_issued(&self, x: usize, issuer: usize) -> bool {
        match (self.info(issuer), self.info(x)) {
            (Some(i), Some(s)) => info::likely_issued(i, s, issuer == x).is_ok(),
            _ => false,
        }
    }

    /// `ossl_x509_check_cert_time(ctx, x, depth)`; `depth` absent: no
    /// callback.
    fn check_cert_time(&mut self, x: usize, depth: Option<usize>) -> bool {
        let Some(now) = self.time else {
            return true;
        };
        let Some((nb, na)) = self
            .info(x)
            .map(|i| (i.not_before.unix(), i.not_after.unix()))
        else {
            return false;
        };
        if now < nb {
            match depth {
                None => return false,
                Some(d) => {
                    if !self.fail(Some(x), Some(d), VerifyError::CERT_NOT_YET_VALID) {
                        return false;
                    }
                }
            }
        }
        if na == NO_EXPIRY {
            return true;
        }
        if now > na {
            match depth {
                None => return false,
                Some(d) => {
                    if !self.fail(Some(x), Some(d), VerifyError::CERT_HAS_EXPIRED) {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Best issuer of `x` among `cands` (`get0_best_issuer_sk`): the first one
    /// valid at verification time, otherwise the one expiring last (the first
    /// on a tie).
    fn best_issuer(&mut self, cands: &[usize], x: usize, no_dup: bool) -> Option<usize> {
        let si = self.info(x).is_some_and(|i| i.self_issued);
        let mut best: Option<usize> = None;
        for &c in cands {
            if no_dup && !(si && self.chain.len() == 1) && self.chain.contains(&c) {
                continue;
            }
            let Some(left) = self.candidates_left.checked_sub(1) else {
                self.budget_exhausted = true;
                break;
            };
            self.candidates_left = left;
            if !self.check_issued(x, c) {
                continue;
            }
            if self.check_cert_time(c, None) {
                return Some(c);
            }
            let later = match (best.and_then(|b| self.info(b)), self.info(c)) {
                (None, _) => true,
                (Some(b), Some(ci)) => ci.not_after.unix() > b.not_after.unix(),
                (Some(_), None) => false,
            };
            if later {
                best = Some(c);
            }
        }
        best
    }

    /// `X509_STORE_CTX_get1_issuer`: issuer of `x` in the store.
    fn trusted_issuer(&mut self, x: usize) -> Option<usize> {
        let issuer_canon = self.info(x)?.issuer.clone();
        let found = self.store.by_subject(&issuer_canon);
        let cands: Vec<usize> = found.iter().filter_map(|c| self.intern(c)).collect();
        self.best_issuer(&cands, x, false)
    }

    /// `X509_check_trust(x, trust, 0)` without auxiliary settings: trusted if
    /// the certificate is valid and self-signed.
    fn trust_of(&self, x: usize) -> Trust {
        if self.info(x).is_some_and(|i| !i.invalid && i.ss) {
            Trust::Trusted
        } else {
            Trust::Untrusted
        }
    }

    /// `check_trust(ctx, num_untrusted)`.
    fn check_trust(&mut self, num_untrusted: usize) -> Trust {
        let num = self.chain.len();
        // DANE-TA(2) issuer at depth 1 or more: done on a match.
        if self.dane_has(crate::dane::TA_MASK)
            && num_untrusted > 0
            && num_untrusted < num
            && self.check_dane_issuer(num_untrusted) == Trust::Trusted
        {
            return Trust::Trusted;
        }
        for i in num_untrusted..num {
            if let Some(x) = self.at(i)
                && self.trust_of(x) == Trust::Trusted
            {
                return self.pkix_trusted(num_untrusted);
            }
        }
        if num_untrusted < num {
            return if self.params.flags.partial_chain {
                self.pkix_trusted(num_untrusted)
            } else {
                Trust::Untrusted
            };
        }
        if num_untrusted == num && self.params.flags.partial_chain {
            // Last resort: the leaf itself in the store.
            let Some(leaf) = self.at(0) else {
                return Trust::Untrusted;
            };
            let Some(canon) = self.info(leaf).map(|i| i.subject.clone()) else {
                return Trust::Untrusted;
            };
            let der = self.pool.get(leaf).map(|n| n.x.der().to_vec());
            let found = self.store.by_subject(&canon);
            if found.iter().any(|c| Some(c.der()) == der.as_deref()) {
                self.num_untrusted = 0;
                return self.pkix_trusted(num_untrusted);
            }
        }
        Trust::Untrusted
    }

    /// End of `check_trust` for a PKIX-trusted chain: under DANE, trusted
    /// only once a TLSA record has matched as well.
    fn pkix_trusted(&mut self, num_untrusted: usize) -> Trust {
        if self.dane.is_none() {
            return Trust::Trusted;
        }
        if self.pdpth.is_none() {
            self.pdpth = Some(num_untrusted);
        }
        if self.dane_match.is_some() {
            Trust::Trusted
        } else {
            Trust::Untrusted
        }
    }

    /// Does the TLSA set have a usage in `mask` (`DANETLS_HAS_*`)?
    fn dane_has(&self, mask: u8) -> bool {
        self.dane.is_some_and(|d| d.has(mask))
    }

    /// `dane_match_cert(ctx, cert, depth)`: `true` for a DANE-TA / DANE-EE
    /// match; a PKIX-?? match is only recorded.
    fn dane_match_cert(&mut self, x: usize, depth: usize) -> bool {
        use crate::dane::{EE_MASK, PKIX_MASK, TA_MASK};
        let Some(dane) = self.dane else {
            return false;
        };
        let mut mask = if depth == 0 { EE_MASK } else { TA_MASK };
        // The trust store is not applicable with DANE-TA(2).
        if depth >= self.num_untrusted {
            mask &= PKIX_MASK;
        }
        if self.dane_match.is_some() {
            mask &= !PKIX_MASK;
        }
        let Some(node) = self.pool.get(x) else {
            return false;
        };
        let Ok(cert) = node.x.cert() else {
            return false;
        };
        let Some((i, is_dane)) = dane.find(node.x.der(), cert.spki, mask) else {
            return false;
        };
        if is_dane || self.dane_match.is_none() {
            self.dane_match = Some((depth, i, Some(x)));
        }
        is_dane
    }

    /// `check_dane_issuer(ctx, depth)`.
    fn check_dane_issuer(&mut self, depth: usize) -> Trust {
        if !self.dane_has(crate::dane::TA_MASK) || depth == 0 {
            return Trust::Untrusted;
        }
        if let Some(x) = self.at(depth)
            && self.dane_match_cert(x, depth)
        {
            // OpenSSL's value (`depth - 1`), kept for identical results.
            self.num_untrusted = depth - 1;
            return Trust::Trusted;
        }
        Trust::Untrusted
    }

    /// `check_dane_pkeys`: is the topmost untrusted certificate signed by
    /// the bare key of a DANE-TA(2) SPKI(1) Full(0) record?
    fn check_dane_pkeys(&mut self) -> Trust {
        let Some(dane) = self.dane else {
            return Trust::Untrusted;
        };
        let ix = self.num_untrusted.saturating_sub(1);
        let Some(x) = self.at(ix) else {
            return Trust::Untrusted;
        };
        let Some(Ok(cert)) = self.pool.get(x).map(|n| n.x.cert()) else {
            return Trust::Untrusted;
        };
        for (i, key) in dane.bare_keys() {
            if cert.verify_signature(key).is_err() {
                continue;
            }
            self.bare_ta_signed = true;
            self.dane_match = Some((ix, i, None));
            self.chain.truncate(ix + 1);
            return Trust::Trusted;
        }
        Trust::Untrusted
    }

    /// `dane_verify`: a DANE-EE(3) match of the leaf is enough (no chain,
    /// no dates); otherwise the chain is verified with the TA records.
    fn dane_verify(&mut self, untrusted: &[X509]) -> Result<bool, Internal> {
        let leaf = self.at(0).ok_or(Internal)?;
        let matched = self.dane_match_cert(leaf, 0);
        let done = matched || (!self.dane_has(crate::dane::TA_MASK) && self.dane_match.is_none());
        if matched {
            // The name check (`check_id`) belongs to the caller.
            self.error_depth = 0;
            return Ok(self.call(true, 0, Some(leaf)));
        }
        if done {
            return Ok(self.fail(Some(leaf), Some(0), VerifyError::DANE_NO_MATCH));
        }
        self.verify_chain(untrusted)
    }

    /// `build_chain`.
    fn build_chain(&mut self, untrusted: &[X509]) -> Result<bool, Internal> {
        const S_DOUNTRUSTED: u8 = 1;
        const S_DOTRUSTED: u8 = 2;
        const S_DOALTERNATE: u8 = 4;
        let flags = self.params.flags;
        // DANE: certificates of `x 0 0` trust anchor records first.
        let dane_certs = self.dane.map_or(&[][..], crate::dane::Dane::certs);
        let mut sk_untrusted: Vec<usize> = dane_certs
            .iter()
            .chain(untrusted)
            .filter_map(|x| self.intern(x))
            .collect();
        let mut search = if untrusted.is_empty() && dane_certs.is_empty() {
            0
        } else {
            S_DOUNTRUSTED
        };
        let mut may_alternate = false;
        let mut may_trusted = false;
        // With only DANE usages, the trust store is never consulted.
        if self.dane_has(crate::dane::PKIX_MASK) || !self.dane_has(crate::dane::DANE_MASK) {
            if search == 0 || flags.trusted_first {
                search |= S_DOTRUSTED;
            } else if !flags.no_alt_chains {
                may_alternate = true;
            }
            may_trusted = true;
        }
        let mut trust = Trust::Untrusted;
        let mut alt_untrusted = 0usize;
        // A trusted issuer already in the chain: cycle (deliberate deviation:
        // OpenSSL walks it up to the depth limit).
        let mut looped = false;
        let max_depth = usize::try_from(self.params.depth.min(i32::MAX as u32 / 2))
            .unwrap_or(usize::MAX)
            .saturating_add(1);

        while search != 0 {
            let mut num = self.chain.len();
            self.error_depth = num.saturating_sub(1);
            if search & S_DOTRUSTED != 0 {
                let i = if search & S_DOALTERNATE != 0 {
                    alt_untrusted
                } else {
                    num
                };
                let curr = self.at(i.wrapping_sub(1)).ok_or(Internal)?;
                let mut issuer = if num > max_depth {
                    None
                } else {
                    self.trusted_issuer(curr)
                };
                if let Some(c) = issuer
                    && c != curr
                    && self.chain.contains(&c)
                    && search & S_DOALTERNATE == 0
                {
                    looped = true;
                    issuer = None;
                }
                let mut ok = issuer.is_some();
                if let Some(issuer) = issuer {
                    let Some(mut self_signed) = self.info(curr).and_then(CertInfo::self_signed)
                    else {
                        self.error = VerifyError::UNSPECIFIED;
                        return Err(Internal);
                    };
                    if search & S_DOALTERNATE != 0 {
                        if !(num > i && i > 0 && !self_signed) {
                            self.error = VerifyError::UNSPECIFIED;
                            return Err(Internal);
                        }
                        search &= !S_DOALTERNATE;
                        self.chain.truncate(i);
                        num = i;
                        self.num_untrusted = num;
                        // A PKIX-TA match thrown away with the pruned
                        // certificates no longer counts.
                        if self.dane_match.is_some_and(|m| m.0 >= num) {
                            self.dane_match = None;
                        }
                        if self.pdpth.is_some_and(|d| d >= num) {
                            self.pdpth = None;
                        }
                    }
                    if !self_signed {
                        self.chain.push(issuer);
                        let Some(ss) = self.info(issuer).and_then(CertInfo::self_signed) else {
                            self.error = VerifyError::UNSPECIFIED;
                            return Err(Internal);
                        };
                        self_signed = ss;
                    } else if self.pool.get(curr).map(|n| n.x.der())
                        != self.pool.get(issuer).map(|n| n.x.der())
                    {
                        // Self-signed imitation of an anchor: rejected.
                        ok = false;
                    } else {
                        // Replaces the untrusted certificate with the anchor.
                        num -= 1;
                        self.num_untrusted = num;
                        if let Some(slot) = self.chain.get_mut(num) {
                            *slot = issuer;
                        }
                    }
                    if ok {
                        search &= !S_DOUNTRUSTED;
                        trust = self.check_trust(num);
                        if trust != Trust::Untrusted {
                            break;
                        }
                        if !self_signed {
                            continue;
                        }
                    }
                }
                if search & S_DOUNTRUSTED == 0 {
                    if search & S_DOALTERNATE != 0 {
                        alt_untrusted = alt_untrusted.saturating_sub(1);
                        if alt_untrusted > 0 {
                            continue;
                        }
                    }
                    if !may_alternate || search & S_DOALTERNATE != 0 || self.num_untrusted < 2 {
                        break;
                    }
                    search |= S_DOALTERNATE;
                    alt_untrusted = self.num_untrusted - 1;
                }
            }
            if search & S_DOUNTRUSTED != 0 {
                let num = self.chain.len();
                if num != self.num_untrusted {
                    self.error = VerifyError::UNSPECIFIED;
                    return Err(Internal);
                }
                let curr = self.at(num - 1).ok_or(Internal)?;
                let ss = self.info(curr).and_then(CertInfo::self_signed) == Some(true);
                let issuer = if ss || num > max_depth {
                    None
                } else {
                    let cands = sk_untrusted.clone();
                    self.best_issuer(&cands, curr, true)
                };
                let Some(issuer) = issuer else {
                    search &= !S_DOUNTRUSTED;
                    if may_trusted {
                        search |= S_DOTRUSTED;
                    }
                    continue;
                };
                if let Some(p) = sk_untrusted.iter().position(|&c| c == issuer) {
                    sk_untrusted.remove(p);
                }
                self.chain.push(issuer);
                self.num_untrusted += 1;
                // DANE-TA trust of the topmost untrusted certificate.
                trust = self.check_dane_issuer(self.num_untrusted - 1);
                if trust == Trust::Trusted {
                    break;
                }
            }
        }

        let num = self.chain.len();
        if num <= max_depth {
            if trust == Trust::Untrusted && self.dane_has(crate::dane::DANE_TA_MASK) {
                trust = self.check_dane_pkeys();
            }
            if trust == Trust::Untrusted && num == self.num_untrusted {
                trust = self.check_trust(num);
            }
        }
        match trust {
            Trust::Trusted => Ok(true),
            Trust::Untrusted => {
                match self.error {
                    VerifyError::ERROR_IN_CERT_NOT_BEFORE_FIELD
                    | VerifyError::CERT_NOT_YET_VALID
                    | VerifyError::ERROR_IN_CERT_NOT_AFTER_FIELD
                    | VerifyError::CERT_HAS_EXPIRED => return Ok(false),
                    VerifyError::OK => {}
                    e => return Ok(self.fail(None, Some(num - 1), e)),
                }
                if looped {
                    return Ok(self.fail(None, Some(num - 1), VerifyError::PATH_LOOP));
                }
                if (num > max_depth || self.budget_exhausted)
                    && !self.fail(None, Some(num - 1), VerifyError::CERT_CHAIN_TOO_LONG)
                {
                    return Ok(false);
                }
                if self.dane.is_some()
                    && (!self.dane_has(crate::dane::PKIX_MASK) || self.pdpth.is_some())
                    && !self.fail(None, Some(num - 1), VerifyError::DANE_NO_MATCH)
                {
                    return Ok(false);
                }
                let top = self.at(num - 1).ok_or(Internal)?;
                let err = if self.info(top).and_then(CertInfo::self_signed) == Some(true) {
                    if num == 1 {
                        VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT
                    } else {
                        VerifyError::SELF_SIGNED_CERT_IN_CHAIN
                    }
                } else if self.num_untrusted < num {
                    VerifyError::UNABLE_TO_GET_ISSUER_CERT
                } else {
                    VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY
                };
                Ok(self.fail(None, Some(num - 1), err))
            }
        }
    }

    /// `check_extensions`.
    fn check_extensions(&mut self) -> bool {
        let flags = self.params.flags;
        let num = self.chain.len();
        let mut must_be_ca = -1i32;
        let mut plen: u64 = 0;
        for i in 0..num {
            let Some(xi) = self.at(i) else { return false };
            let Some(x) = self.info(xi).cloned() else {
                return false;
            };
            let cb = |s: &mut Self, cond: bool, err: VerifyError| -> bool {
                !cond || s.fail(Some(xi), Some(i), err)
            };
            if !cb(
                self,
                !flags.ignore_critical && x.critical_unhandled,
                VerifyError::UNHANDLED_CRITICAL_EXTENSION,
            ) {
                return false;
            }
            if !cb(self, x.proxy, VerifyError::PROXY_CERTIFICATES_NOT_ALLOWED) {
                return false;
            }
            let ret = x.check_ca();
            let bad_ca = match must_be_ca {
                -1 => flags.x509_strict && ret != 1 && ret != 0,
                0 => false,
                _ => ret == 0 || ((i + 1 < num || flags.x509_strict) && ret != 1),
            };
            let code = if must_be_ca == 0 {
                VerifyError::INVALID_NON_CA
            } else {
                VerifyError::INVALID_CA
            };
            if !cb(self, bad_ca || (must_be_ca == 0 && ret != 0), code) {
                return false;
            }
            if num > 1 && !cb(self, x.ec_explicit, VerifyError::EC_KEY_EXPLICIT_PARAMS) {
                return false;
            }
            if flags.x509_strict && num > 1 && !self.strict_checks(xi, i, num, &x) {
                return false;
            }
            // CRL issuer path: `crlsign` purpose enforced.
            let purpose = if self.parent {
                Some(Purpose::CrlSign)
            } else {
                self.params.purpose
            };
            if let Some(p) = purpose {
                let r = x.check_purpose(p, must_be_ca > 0);
                // 1: accepted; 0: rejected; any other value ("probable" CA 2–5, invalid
                // certificate -1): accepted outside strict mode.
                let ok = r == 1 || (r != 0 && !flags.x509_strict);
                if !ok && !self.fail(Some(xi), Some(i), VerifyError::INVALID_PURPOSE) {
                    return false;
                }
            }
            let exceeded = i > 1 && x.pathlen.is_some_and(|p| plen > p);
            if !cb(self, exceeded, VerifyError::PATH_LENGTH_EXCEEDED) {
                return false;
            }
            if i > 0 && !x.self_issued {
                plen += 1;
            }
            must_be_ca = 1;
        }
        true
    }

    /// `check_auth_level`: issuer keys (the leaf's was checked before chain
    /// building). The signature-algorithm level is enforced by
    /// `internal_verify` (`CA_MD_TOO_WEAK`).
    fn check_auth_level(&mut self) -> bool {
        for i in 1..self.chain.len() {
            let Some(xi) = self.at(i) else { return false };
            let weak = !self.info(xi).is_some_and(CertInfo::key_level_ok);
            if weak && !self.fail(Some(xi), Some(i), VerifyError::CA_KEY_TOO_SMALL) {
                return false;
            }
        }
        true
    }

    /// Strict RFC 5280 checks of `check_extensions`.
    fn strict_checks(&mut self, xi: usize, i: usize, num: usize, x: &CertInfo) -> bool {
        use info::ku;
        let kus = x.kusage.unwrap_or(0);
        let mut checks: Vec<(bool, VerifyError)> = Vec::new();
        if x.pathlen.is_some() {
            checks.push((!x.ca, VerifyError::PATHLEN_INVALID_FOR_NON_CA));
            checks.push((
                kus & ku::KEY_CERT_SIGN == 0,
                VerifyError::PATHLEN_WITHOUT_KU_KEY_CERT_SIGN,
            ));
        }
        // OpenSSL 4.0 no longer reports CA_BCONS_NOT_CRITICAL,
        // EMPTY_SUBJECT_SAN_NOT_CRITICAL, AUTHORITY_KEY_IDENTIFIER_CRITICAL nor
        // SUBJECT_KEY_IDENTIFIER_CRITICAL (codes kept in the API).
        if x.ca {
            checks.push((x.kusage.is_none(), VerifyError::CA_CERT_MISSING_KEY_USAGE));
        } else {
            checks.push((
                kus & ku::KEY_CERT_SIGN != 0,
                VerifyError::KU_KEY_CERT_SIGN_INVALID_FOR_NON_CA,
            ));
        }
        checks.push((x.issuer_empty, VerifyError::ISSUER_NAME_EMPTY));
        checks.push((
            (x.ca || kus & ku::CRL_SIGN != 0 || x.san.is_none()) && x.subject_empty,
            VerifyError::SUBJECT_NAME_EMPTY,
        ));
        checks.push((x.san == Some(0), VerifyError::EMPTY_SUBJECT_ALT_NAME));
        // Inner and outer algorithms identical: guaranteed by parsing
        // (`Certificate::parse`), SIGNATURE_ALGORITHM_INCONSISTENCY
        // cannot occur.
        if x.version >= 2 {
            let check_akid = i + 1 < num && !x.ss;
            checks.push((
                check_akid && x.akid.is_none(),
                VerifyError::MISSING_AUTHORITY_KEY_IDENTIFIER,
            ));
            checks.push((
                check_akid
                    && x.akid
                        .as_ref()
                        .is_some_and(|a| a.keyid.is_none() && !a.has_issuer && a.serial.is_none()),
                VerifyError::EMPTY_AUTHORITY_KEY_IDENTIFIER,
            ));
            checks.push((
                x.akid
                    .as_ref()
                    .is_some_and(|a| a.has_issuer != a.serial.is_some()),
                VerifyError::AKID_ISSUER_SERIAL_NOT_PAIRED,
            ));
            checks.push((
                x.ca && x.skid.is_none(),
                VerifyError::MISSING_SUBJECT_KEY_IDENTIFIER,
            ));
        } else {
            checks.push((x.ext_count > 0, VerifyError::EXTENSIONS_REQUIRE_VERSION_3));
        }
        for (cond, err) in checks {
            if cond && !self.fail(Some(xi), Some(i), err) {
                return false;
            }
        }
        true
    }

    /// Refuses (through the callback) a certificate whose key or signature
    /// algorithm is experimental (FN-DSA, decisions.md §1.36) unless
    /// [`VerifyParams::experimental_fn_dsa`] is set; `false` to stop.
    fn experimental_allowed(&mut self, x: usize, depth: usize) -> bool {
        if self.params.experimental_fn_dsa || !self.info(x).is_some_and(CertInfo::is_experimental) {
            return true;
        }
        self.fail(
            Some(x),
            Some(depth),
            VerifyError::UNSUPPORTED_SIGNATURE_ALGORITHM,
        )
    }

    /// `internal_verify`: signatures and dates, from the top down to the leaf.
    fn internal_verify(&mut self) -> bool {
        let Some(mut n) = self.chain.len().checked_sub(1) else {
            return false;
        };
        let Some(mut xi) = self.at(n) else {
            return false;
        };
        let mut xs = xi;
        self.error_depth = n;
        // With a bare DANE-TA key, the top certificate's signature was
        // checked by `check_dane_pkeys`: only its dates remain.
        let mut bare = self.bare_ta_signed;
        let top_ok = self
            .info(xi)
            .is_some_and(|i| info::likely_issued(i, i, true).is_ok());
        if !bare && !top_ok && !self.params.flags.partial_chain {
            if n > 0 {
                n -= 1;
                self.error_depth = n;
                let Some(s) = self.at(n) else { return false };
                xs = s;
            } else if !self.fail(
                Some(xi),
                Some(0),
                VerifyError::UNABLE_TO_VERIFY_LEAF_SIGNATURE,
            ) {
                return false;
            }
        }
        let top_depth = self.chain.len().saturating_sub(1);
        if !self.experimental_allowed(xi, top_depth) {
            return false;
        }
        let ahead = self.signatures_ahead();
        loop {
            let (Some(ii), Some(si)) = (self.info(xi).cloned(), self.info(xs)) else {
                return false;
            };
            let si_proxy_ca = si.clone();
            // Experimental algorithms (FN-DSA, §1.36): explicit opt-in only
            // (the top certificate was checked before the loop).
            if xs != xi && !self.experimental_allowed(xs, n) {
                return false;
            }
            if !core::mem::take(&mut bare)
                && (xs != xi || (self.params.flags.check_ss_signature && ii.ss))
            {
                let issuer_depth = n + usize::from(xs != xi);
                let ret = if xs == xi && !ii.ca {
                    VerifyError::OK
                } else {
                    info::signing_allowed(&ii, &si_proxy_ca)
                };
                if !ret.is_ok() && !self.fail(Some(xi), Some(issuer_depth), ret) {
                    return false;
                }
                match &ii.key {
                    None => {
                        if !self.fail(
                            Some(xi),
                            Some(issuer_depth),
                            VerifyError::UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY,
                        ) {
                            return false;
                        }
                    }
                    Some(key) => {
                        let err = match ahead.iter().find(|l| l.0 == xs && l.1 == xi) {
                            Some(&(_, _, e)) => e,
                            None => link_signature(self.pool.get(xs), key),
                        };
                        if !err.is_ok() && !self.fail(Some(xs), Some(n), err) {
                            return false;
                        }
                    }
                }
            }
            if !self.check_cert_time(xs, Some(n)) {
                return false;
            }
            self.error_depth = n;
            if !self.call(true, n, Some(xs)) {
                return false;
            }
            if n == 0 {
                return true;
            }
            n -= 1;
            xi = xs;
            let Some(s) = self.at(n) else { return false };
            xs = s;
        }
    }

    /// Signatures of the built chain computed ahead, in parallel, when
    /// [`VerifyParams::parallelism`] says so: `(subject, issuer, result)`
    /// for every link (subject at depth `d`, issuer at `d + 1`) and, with
    /// `check_ss_signature`, the self-signed top. Empty when sequential:
    /// [`Self::internal_verify`] then verifies each link when it reaches it.
    /// Pure computation (no callback, no error state): the loop consumes the
    /// results in its own order, so the outcome is the sequential one.
    fn signatures_ahead(&self) -> Vec<(usize, usize, VerifyError)> {
        let mut links: Vec<(usize, usize)> = self
            .chain
            .windows(2)
            .filter_map(|w| match w {
                [s, i] => Some((*s, *i)),
                _ => None,
            })
            .collect();
        if self.params.flags.check_ss_signature
            && let Some(&top) = self.chain.last()
            && self.info(top).is_some_and(|i| i.ss)
        {
            links.push((top, top));
        }
        let jobs: Vec<(usize, usize, &Node, &PublicKey)> = links
            .into_iter()
            .filter_map(|(s, i)| {
                let key = self.info(i)?.key.as_ref()?;
                Some((s, i, self.pool.get(s)?, key))
            })
            .collect();
        let costs: Vec<u32> = jobs.iter().map(|j| verify_cost_us(j.3)).collect();
        if !self.params.parallelism.decide(&costs) {
            return Vec::new();
        }
        let results = crypto_core::parallel::map(true, &jobs, |j| link_signature(Some(j.2), j.3));
        jobs.iter()
            .zip(results)
            .map(|(j, e)| (j.0, j.1, e))
            .collect()
    }

    /// `check_name_constraints`.
    fn check_name_constraints(&mut self) -> Result<bool, Internal> {
        let num = self.chain.len();
        for i in (0..num).rev() {
            let Some(xi) = self.at(i) else { continue };
            let si = self.info(xi).is_some_and(|x| x.self_issued);
            if i != 0 && si {
                continue;
            }
            for j in ((i + 1)..num).rev() {
                let Some(cj) = self.at(j) else { continue };
                if !self.info(cj).is_some_and(|x| x.has_nc) {
                    continue;
                }
                let rv = {
                    let (Some(nx), Some(nj)) = (self.pool.get(xi), self.pool.get(cj)) else {
                        continue;
                    };
                    let (Ok(c), Ok(ca)) = (nx.x.cert(), nj.x.cert()) else {
                        continue;
                    };
                    let Some(nc) = ca
                        .extension(oids::NAME_CONSTRAINTS)
                        .and_then(|e| NameConstraints::parse(e.value).ok())
                    else {
                        continue;
                    };
                    let alt = info::subject_alt_names(&c);
                    let mut rv = ncons::check(&c, &nx.info.subject, &alt, &nc);
                    let has_dns = alt
                        .iter()
                        .any(|g| matches!(g, crate::general_name::GeneralName::Dns(_)));
                    if rv.is_ok() && i == 0 && !has_dns {
                        rv = ncons::check_cn(&c, &nc);
                    }
                    rv
                };
                match rv {
                    VerifyError::OK => {}
                    VerifyError::OUT_OF_MEM => {
                        self.error = VerifyError::OUT_OF_MEM;
                        return Err(Internal);
                    }
                    e => {
                        if !self.fail(Some(xi), Some(i), e) {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        Ok(true)
    }

    /// `check_policy`.
    fn check_policy(&mut self) -> Result<bool, Internal> {
        let certs: Vec<X509> = self
            .chain
            .iter()
            .filter_map(|&i| self.pool.get(i).map(|n| n.x.clone()))
            .collect();
        let res = policy::check(&certs, &self.params.policies, &self.params.flags);
        Ok(match res {
            policy::Outcome::Internal => {
                self.error = VerifyError::OUT_OF_MEM;
                return Err(Internal);
            }
            policy::Outcome::Invalid(bad) => {
                let mut called = false;
                for (i, is_bad) in bad.iter().enumerate() {
                    if *is_bad {
                        called = true;
                        let xi = self.at(i);
                        if !self.fail(xi, Some(i), VerifyError::INVALID_POLICY_EXTENSION) {
                            return Ok(false);
                        }
                    }
                }
                called
            }
            policy::Outcome::Failure(r) => {
                self.policy = Some(r);
                self.error = VerifyError::NO_EXPLICIT_POLICY;
                let d = self.error_depth;
                self.call(false, d, None)
            }
            policy::Outcome::Valid(r) => {
                self.policy = Some(r);
                if self.params.flags.notify_policy {
                    let d = self.error_depth;
                    // `verify_cb(2, ctx)`: success with notification.
                    return Ok(self.call(true, d, None));
                }
                true
            }
        })
    }

    /// `verify_chain`.
    fn verify_chain(&mut self, untrusted: &[X509]) -> Result<bool, Internal> {
        self.untrusted = untrusted.iter().filter_map(|x| self.intern(x)).collect();
        if !self.build_chain(untrusted)? || !self.check_extensions() || !self.check_auth_level() {
            return Ok(false);
        }
        if !self.check_revocation(untrusted) {
            return Ok(false);
        }
        if !self.internal_verify() {
            return Ok(false);
        }
        if !self.check_name_constraints()? {
            return Ok(false);
        }
        if self.params.flags.policy_check && !self.parent {
            return self.check_policy();
        }
        Ok(true)
    }
}

/// Signature of `subject` under the issuer key `key`, as the verification
/// error `internal_verify` reports (`OK` on success).
fn link_signature(subject: Option<&Node>, key: &PublicKey) -> VerifyError {
    match subject
        .and_then(|nd| nd.x.cert().ok())
        .map(|c| c.verify_signature(key))
    {
        Some(Ok(())) => VerifyError::OK,
        Some(Err(crate::Error::Format(formats_store::Error::Crypto(
            crypto_core::Error::Prohibited { .. },
        )))) => VerifyError::CA_MD_TOO_WEAK,
        _ => VerifyError::CERT_SIGNATURE_FAILURE,
    }
}

/// Estimated cost (microseconds, x86-64 reference machine of
/// `docs/performance-x86_64.md`, single core) of verifying one signature
/// with `key`: only orders of magnitude matter, for
/// [`Parallelism::decide`].
fn verify_cost_us(key: &PublicKey) -> u32 {
    use crypto_core::ec::EcCurve;
    use crypto_core::pqc::{MlDsaParams, SlhDsaParams as S};
    match key {
        PublicKey::Rsa(k) | PublicKey::RsaPss { key: k, .. } => {
            // ~9 µs at 2048 bits, ~29 µs at 4096 (cubic in the size).
            u32::try_from(k.bits() / 128).map_or(u32::MAX, |b| b.saturating_mul(b) / 28)
        }
        PublicKey::Ec(k) => match k.curve() {
            EcCurve::P256 => 180,
            _ => 690,
        },
        PublicKey::Ed25519(_) => 75,
        PublicKey::Ed448(_) => 245,
        PublicKey::MlDsa(k) => match k.params() {
            MlDsaParams::MlDsa44 => 30,
            MlDsaParams::MlDsa65 => 60,
            MlDsaParams::MlDsa87 => 110,
        },
        PublicKey::SlhDsa(k) => match k.params() {
            S::Sha2_128s | S::Sha2_192s | S::Sha2_256s => 250,
            S::Sha2_128f | S::Sha2_192f | S::Sha2_256f => 500,
            _ => 1500,
        },
        PublicKey::Hss(_) | PublicKey::Xmss(_) | PublicKey::XmssMt(_) => 300,
        // ML-DSA plus an ECDSA / EdDSA / RSA component.
        PublicKey::CompositeMlDsa(_) => 250,
        // FN-DSA, and keys that cannot sign (refused by the verification).
        _ => 40,
    }
}

/// Verifies `leaf` with the untrusted certificates `untrusted` (chain sent
/// by the peer) and the store `store` (`X509_verify_cert`).
///
/// `cb` receives each anomaly (`ok = false`) and each successfully verified
/// depth (`ok = true`); it returns `true` to continue. OpenSSL's default
/// callback returns `ok` (see [`verify`]).
#[must_use]
pub fn verify_with_callback(
    leaf: &X509,
    untrusted: &[X509],
    store: &TrustStore,
    params: &VerifyParams,
    cb: &mut dyn FnMut(&VerifyEvent<'_>) -> bool,
) -> VerifyOutcome {
    let mut ctx = Ctx::new(params, store, cb, false);
    let completed = ctx.run(leaf, untrusted);
    let chain = ctx
        .chain
        .iter()
        .filter_map(|&i| ctx.pool.get(i).map(|n| n.x.clone()))
        .collect();
    VerifyOutcome {
        completed,
        error: ctx.error,
        error_depth: ctx.error_depth,
        chain,
        num_untrusted: ctx.num_untrusted,
        dane: ctx
            .dane
            .zip(ctx.dane_match)
            .and_then(|(d, (depth, index, x))| {
                Some(crate::dane::DaneMatch {
                    depth,
                    index,
                    record: d.record(index)?.clone(),
                    certificate: x.and_then(|i| ctx.pool.get(i)).map(|n| n.x.clone()),
                })
            }),
        policy: ctx.policy,
    }
}

/// Verifies `leaf` with OpenSSL's default callback (stops at the first
/// anomaly).
#[must_use]
pub fn verify(
    leaf: &X509,
    untrusted: &[X509],
    store: &TrustStore,
    params: &VerifyParams,
) -> VerifyOutcome {
    verify_with_callback(leaf, untrusted, store, params, &mut |e| e.ok)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use crate::testpki;

    fn store(certs: &[&X509]) -> TrustStore {
        let mut s = TrustStore::new();
        for c in certs {
            s.add((*c).clone());
        }
        s
    }

    /// In-process chain: success, then missing intermediate.
    #[test]
    fn basic_chain() {
        let (root, int, leaf) = testpki::chain();
        let s = store(&[&root]);
        let p = VerifyParams::default();
        let ok = verify(&leaf, core::slice::from_ref(&int), &s, &p);
        assert!(ok.is_valid(), "{:?}", ok.error);
        assert_eq!(ok.chain.len(), 3);
        assert_eq!(ok.num_untrusted, 2);
        let ko = verify(&leaf, &[], &s, &p);
        assert_eq!(ko.error, VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
    }

    /// Content fingerprint: equal for stores built the same way, changed
    /// by an addition, unchanged by a duplicate.
    #[test]
    fn fingerprint_follows_content() {
        let (root, int, _) = testpki::chain();
        let empty = TrustStore::new().fingerprint().unwrap();
        let a = store(&[&root]).fingerprint().unwrap();
        assert_eq!(a, store(&[&root]).fingerprint().unwrap());
        assert_eq!(a, store(&[&root, &root]).fingerprint().unwrap());
        assert_ne!(a, empty);
        assert_ne!(a, store(&[&root, &int]).fingerprint().unwrap());
        assert_ne!(
            store(&[&root, &int]).fingerprint().unwrap(),
            store(&[&int, &root]).fingerprint().unwrap()
        );
    }

    /// OCSP in path validation without `openssl`: `good`, `revoked`, and
    /// CRL fallback without any CRL.
    #[test]
    fn revocation_in_process() {
        use crate::ocsp::{CertId, CertIdHash, CertStatus, ResponseBuilder, SingleResponseSpec};
        let ([root, int, leaf], [_, ik, _]) = testpki::chain_with_keys();
        let s = store(&[&root]);
        let id = CertId::new(
            CertIdHash::DEFAULT,
            &leaf.cert().unwrap(),
            &int.cert().unwrap(),
        )
        .unwrap();
        let now = Time::now().unwrap();
        let resp = |status| {
            ResponseBuilder {
                responses: vec![SingleResponseSpec {
                    cert_id: id.clone(),
                    status,
                    this_update: now,
                    next_update: Some(Time::from_unix(now.unix() + 3600).unwrap()),
                    extensions: Vec::new(),
                }],
                ..ResponseBuilder::default()
            }
            .sign(&ik, &int, None)
            .unwrap()
        };
        let run = |r: Option<crate::ocsp::OcspResponse>, crl: bool| {
            let mut p = VerifyParams::default();
            p.flags.ocsp_resp_check = r.is_some();
            p.flags.crl_check = crl;
            p.ocsp_responses = vec![r];
            verify(&leaf, core::slice::from_ref(&int), &s, &p)
        };
        let good = run(Some(resp(CertStatus::Good)), false);
        assert!(good.is_valid(), "{:?}", good.error);
        let revoked = run(
            Some(resp(CertStatus::Revoked {
                time: now,
                reason: None,
            })),
            false,
        );
        assert_eq!(revoked.error, VerifyError::OCSP_VERIFY_FAILED);
        let no_crl = run(None, true);
        assert_eq!(no_crl.error, VerifyError::UNABLE_TO_GET_CRL);
        assert_eq!(no_crl.error_depth, 0);
    }

    /// Policies without `openssl`: no `certificatePolicies` passes plain
    /// policy checking and fails an explicit policy requirement.
    #[test]
    fn policy_in_process() {
        let (root, int, leaf) = testpki::chain();
        let s = store(&[&root]);
        let mut p = VerifyParams::default();
        p.flags.policy_check = true;
        let r = verify(&leaf, core::slice::from_ref(&int), &s, &p);
        assert!(r.is_valid(), "{:?}", r.error);
        p.flags.explicit_policy = true;
        let r = verify(&leaf, core::slice::from_ref(&int), &s, &p);
        assert_eq!(r.error, VerifyError::NO_EXPLICIT_POLICY);
        let certs = [leaf, int, root];
        assert!(matches!(
            policy::check(&certs, &[], &p.flags),
            policy::Outcome::Failure(_)
        ));
    }

    /// `try_add` reports duplicates; `add` keeps the store deduplicated.
    #[test]
    fn store_add_reports() {
        let (root, int, _) = testpki::chain();
        let mut s = TrustStore::new();
        assert_eq!(s.try_add(root.clone()), Ok(true));
        assert_eq!(s.try_add(root.clone()), Ok(false));
        s.add(int);
        s.add(root);
        assert_eq!(s.certs.len(), 2);
    }

    /// The issuer-candidate budget bounds chain building: once exhausted,
    /// the chain fails with `CERT_CHAIN_TOO_LONG`.
    #[test]
    fn candidate_budget_is_enforced() {
        let (root, int, leaf) = testpki::chain();
        let s = store(&[&root]);
        let p = VerifyParams::default();
        let mut cb = |e: &VerifyEvent<'_>| e.ok;
        for budget in [0, 1] {
            let mut ctx = Ctx::new(&p, &s, &mut cb, false);
            ctx.candidates_left = budget;
            assert!(!ctx.run(&leaf, core::slice::from_ref(&int)));
            assert_eq!(ctx.error, VerifyError::CERT_CHAIN_TOO_LONG, "{budget}");
        }
        let mut ctx = Ctx::new(&p, &s, &mut cb, false);
        ctx.candidates_left = 2;
        assert!(ctx.run(&leaf, core::slice::from_ref(&int)));
        assert!(ctx.error.is_ok());
    }

    /// Association data of `x` (selector 0 / 1, matching type 0 / 1 / 2).
    fn tlsa(x: &X509, selector: u8, mtype: u8) -> Vec<u8> {
        let c = x.cert().unwrap();
        let input = if selector == 0 { x.der() } else { c.spki };
        let alg = match mtype {
            0 => return input.to_vec(),
            1 => crypto_core::digest::DigestAlgorithm::Sha256,
            _ => crypto_core::digest::DigestAlgorithm::Sha512,
        };
        let mut out = vec![0; alg.output_len()];
        crypto_core::digest::hash(alg, input, &mut out).unwrap();
        out
    }

    /// Verification with the records `recs` (usage, selector, mtype, data).
    fn with_dane(
        leaf: &X509,
        untrusted: &[X509],
        st: &TrustStore,
        recs: &[(u8, u8, u8, Vec<u8>)],
    ) -> VerifyOutcome {
        let mut d = crate::dane::Dane::new();
        for (u, s, m, data) in recs {
            d.add(*u, *s, *m, data).unwrap();
        }
        let p = VerifyParams {
            dane: Some(std::sync::Arc::new(d)),
            ..VerifyParams::default()
        };
        verify(leaf, untrusted, st, &p)
    }

    #[test]
    fn dane_usages() {
        let (root, int, leaf) = testpki::chain();
        let other = testpki::cert("other", &testpki::key(), None, testpki::CA, 9);
        let empty = TrustStore::new();
        let anchors = store(&[&root]);
        let inter = core::slice::from_ref(&int);
        for sel in 0..2u8 {
            for mt in 0..3u8 {
                // DANE-EE: the leaf alone, no chain, no store.
                let r = with_dane(&leaf, &[], &empty, &[(3, sel, mt, tlsa(&leaf, sel, mt))]);
                assert!(r.is_valid(), "3 {sel} {mt}: {:?}", r.error);
                assert_eq!(r.chain.len(), 1);
                let m = r.dane.unwrap();
                assert_eq!((m.depth, m.index, m.is_dane()), (0, 0, true));
                assert_eq!(m.certificate.as_ref(), Some(&leaf));
                let r = with_dane(&leaf, &[], &empty, &[(3, sel, mt, tlsa(&other, sel, mt))]);
                assert_eq!((r.error, r.error_depth), (VerifyError::DANE_NO_MATCH, 0));
                // DANE-TA on the presented intermediate, store ignored.
                let r = with_dane(&leaf, inter, &empty, &[(2, sel, mt, tlsa(&int, sel, mt))]);
                assert!(r.is_valid(), "2 {sel} {mt}: {:?}", r.error);
                assert_eq!(r.chain.len(), 2);
                assert_eq!(r.dane.unwrap().depth, 1);
                let r = with_dane(
                    &leaf,
                    inter,
                    &anchors,
                    &[(2, sel, mt, tlsa(&other, sel, mt))],
                );
                assert_eq!((r.error, r.error_depth), (VerifyError::DANE_NO_MATCH, 1));
                // PKIX-TA: the anchor must match, and the PKIX path exist.
                let r = with_dane(
                    &leaf,
                    inter,
                    &anchors,
                    &[(0, sel, mt, tlsa(&root, sel, mt))],
                );
                assert!(r.is_valid(), "0 {sel} {mt}: {:?}", r.error);
                assert_eq!(r.dane.unwrap().depth, 2);
                let r = with_dane(
                    &leaf,
                    inter,
                    &anchors,
                    &[(0, sel, mt, tlsa(&other, sel, mt))],
                );
                assert_eq!(r.error, VerifyError::DANE_NO_MATCH);
                // PKIX-EE: the leaf must match, and the PKIX path exist.
                let r = with_dane(
                    &leaf,
                    inter,
                    &anchors,
                    &[(1, sel, mt, tlsa(&leaf, sel, mt))],
                );
                assert!(r.is_valid(), "1 {sel} {mt}: {:?}", r.error);
                let m = r.dane.unwrap();
                assert_eq!((m.depth, m.is_dane()), (0, false));
                let r = with_dane(&leaf, inter, &empty, &[(1, sel, mt, tlsa(&leaf, sel, mt))]);
                assert_eq!(r.error, VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
                let r = with_dane(&leaf, inter, &anchors, &[(1, sel, mt, tlsa(&int, sel, mt))]);
                assert_eq!((r.error, r.error_depth), (VerifyError::DANE_NO_MATCH, 0));
            }
        }
    }

    #[test]
    fn dane_trust_anchors_outside_the_chain() {
        let (root, int, leaf) = testpki::chain();
        let empty = TrustStore::new();
        let inter = core::slice::from_ref(&int);
        // `2 1 0`: bare key of the root, which signs the intermediate.
        let r = with_dane(&leaf, inter, &empty, &[(2, 1, 0, tlsa(&root, 1, 0))]);
        assert!(r.is_valid(), "{:?}", r.error);
        let m = r.dane.unwrap();
        assert_eq!((m.depth, m.certificate), (1, None));
        assert_eq!(r.chain.len(), 2);
        // `2 0 0`: the root certificate comes with the record.
        let r = with_dane(&leaf, inter, &empty, &[(2, 0, 0, tlsa(&root, 0, 0))]);
        assert!(r.is_valid(), "{:?}", r.error);
        assert_eq!(r.dane.unwrap().depth, 2);
        assert_eq!(r.chain.len(), 3);
        // A bare key that signs nothing.
        let (k, _) = testpki::chain_with_keys();
        let r = with_dane(&leaf, inter, &empty, &[(2, 1, 0, tlsa(&k[0], 1, 0))]);
        assert_eq!(r.error, VerifyError::DANE_NO_MATCH);
        // Without DANE the same store fails as usual; an empty set is no
        // DANE.
        let r = with_dane(&leaf, inter, &empty, &[]);
        assert_eq!(r.error, VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
        assert!(r.dane.is_none());
    }

    /// Events seen by a callback: (ok, error, depth, subject DER prefix).
    type Log = Vec<(bool, VerifyError, usize, Option<Vec<u8>>)>;

    /// Verification of `leaf` with `p`, recording the callback events;
    /// `keep_going`: the callback accepts every anomaly.
    fn run_logged(
        leaf: &X509,
        untrusted: &[X509],
        st: &TrustStore,
        p: &VerifyParams,
        keep_going: bool,
    ) -> (bool, VerifyError, usize, usize, Log) {
        let mut log = Log::new();
        let out = verify_with_callback(leaf, untrusted, st, p, &mut |e| {
            log.push((e.ok, e.error, e.depth, e.cert.map(|c| c.der().to_vec())));
            keep_going || e.ok
        });
        (
            out.completed,
            out.error,
            out.error_depth,
            out.chain.len(),
            log,
        )
    }

    /// Flips one byte of the signature value (the DER ends with it).
    fn tamper(x: &X509) -> X509 {
        let mut der = x.der().to_vec();
        let n = der.len();
        der[n - 3] ^= 0x40;
        X509::from_der(der).unwrap()
    }

    #[test]
    fn parallel_signatures_match_sequential() {
        use crate::testpki::{CA, LEAF, cert};
        use crypto_core::ec::EcCurve;
        use crypto_core::pqc::MlDsaParams;
        use formats_store::key::{KeySpec, PrivateKey};
        let specs = [
            KeySpec::Ed25519,
            KeySpec::Ec(EcCurve::P384),
            KeySpec::Ec(EcCurve::P256),
            KeySpec::MlDsa(MlDsaParams::MlDsa44),
        ];
        let mut rnd = [0u8; 64];
        crypto_core::rand::bytes(&mut rnd).unwrap();
        let mut r = rnd.iter().copied().cycle();
        let mut pick = |n: usize| usize::from(r.next().unwrap()) % n;
        for _round in 0..6 {
            // Root → int1 → int2 → leaf, random key types.
            let keys: Vec<PrivateKey> = (0..4)
                .map(|_| PrivateKey::generate(specs[pick(specs.len())]).unwrap())
                .collect();
            let root = cert("Root", &keys[0], None, CA, 1);
            let i1 = cert("Int1", &keys[1], Some((&root, &keys[0])), CA, 2);
            let i2 = cert("Int2", &keys[2], Some((&i1, &keys[1])), CA, 3);
            let leaf = cert("leaf.example", &keys[3], Some((&i2, &keys[2])), LEAF, 4);
            // Random set of tampered signatures (bit i: certificate i,
            // leaf first; bit 3: the root, seen with check_ss_signature).
            for _case in 0..4 {
                let mask = pick(16);
                let t = |x: &X509, bit: usize| {
                    if mask >> bit & 1 == 1 {
                        tamper(x)
                    } else {
                        x.clone()
                    }
                };
                let (leaf, i2, i1, root) = (t(&leaf, 0), t(&i2, 1), t(&i1, 2), t(&root, 3));
                let st = store(&[&root]);
                for ss in [false, true] {
                    for keep_going in [false, true] {
                        let mut p = VerifyParams::default();
                        p.flags.check_ss_signature = ss;
                        p.parallelism = Parallelism::Sequential;
                        let seq = run_logged(&leaf, &[i1.clone(), i2.clone()], &st, &p, keep_going);
                        p.parallelism = Parallelism::Parallel;
                        let par = run_logged(&leaf, &[i1.clone(), i2.clone()], &st, &p, keep_going);
                        assert_eq!(seq, par, "mask {mask:#x} ss {ss} keep {keep_going}");
                        p.parallelism = Parallelism::Auto;
                        let auto =
                            run_logged(&leaf, &[i1.clone(), i2.clone()], &st, &p, keep_going);
                        assert_eq!(seq, auto);
                        let tampered = mask & 0b111 != 0 || (ss && mask & 0b1000 != 0);
                        assert_eq!(seq.1.is_ok(), !tampered, "mask {mask:#x}");
                    }
                }
            }
        }
    }

    #[test]
    fn first_error_is_the_topmost_bad_link() {
        // Every link tampered: the sequential top-down order reports the
        // link under the root first (depth 2), in parallel as well.
        use crate::testpki::{CA, LEAF, cert, key};
        let k: Vec<_> = (0..4).map(|_| key()).collect();
        let root = cert("Root", &k[0], None, CA, 1);
        let i1 = cert("Int1", &k[1], Some((&root, &k[0])), CA, 2);
        let i2 = cert("Int2", &k[2], Some((&i1, &k[1])), CA, 3);
        let leaf = cert("leaf.example", &k[3], Some((&i2, &k[2])), LEAF, 4);
        let st = store(&[&root]);
        for par in [Parallelism::Sequential, Parallelism::Parallel] {
            let p = VerifyParams {
                parallelism: par,
                ..VerifyParams::default()
            };
            let out = verify(&tamper(&leaf), &[tamper(&i1), tamper(&i2)], &st, &p);
            assert_eq!(out.error, VerifyError::CERT_SIGNATURE_FAILURE);
            assert_eq!(out.error_depth, 2, "{par:?}");
        }
    }

    #[test]
    fn auto_parallelism_follows_the_cost() {
        use crypto_core::ec::EcCurve;
        use crypto_core::pqc::{MlDsaParams, SlhDsaParams};
        use formats_store::key::{KeySpec, PrivateKey};
        let cost = |s: KeySpec| verify_cost_us(&PrivateKey::generate(s).unwrap().public_key());
        // Cheap links: never worth a thread.
        let ed = cost(KeySpec::Ed25519);
        let mldsa = cost(KeySpec::MlDsa(MlDsaParams::MlDsa65));
        assert!(!Parallelism::Auto.decide(&[ed, ed]));
        assert!(!Parallelism::Auto.decide(&[mldsa, mldsa]));
        // Two P-384 links or two SLH-DSA links: worth it (multi-core).
        let p384 = cost(KeySpec::Ec(EcCurve::P384));
        let slh = cost(KeySpec::SlhDsa(SlhDsaParams::Sha2_128s));
        let multi = crypto_core::parallel::available();
        assert_eq!(Parallelism::Auto.decide(&[p384, p384]), multi);
        assert_eq!(Parallelism::Auto.decide(&[slh, slh]), multi);
    }
}
