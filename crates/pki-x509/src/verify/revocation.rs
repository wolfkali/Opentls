//! CRL revocation during verification (RFC 5280 §6.3): CRL selection, scope,
//! delta CRLs, CRL checks, certificate lookup (`check_revocation`,
//! `check_cert_crl`, `get_crl_sk`, `get_crl_score`, `crl_akid_check`,
//! `crl_crldp_check`, `get_delta_sk`, `check_crl`, `cert_crl`,
//! `check_crl_path`).
//!
//! ## Contract (OpenSSL 4.0, `crypto/x509/x509_vfy.c`, documented port)
//!
//! - A CRL gets a score: same issuer as the certificate (or indirect CRL), no
//!   unhandled critical extension, valid dates, issuer found via the AKID (in
//!   the chain, or among untrusted certificates with extended support), scope
//!   (distribution points, `issuingDistributionPoint`, reasons). The best,
//!   then the most recent on equal score, is chosen; the caller's CRLs are
//!   consulted before the store's.
//! - Reasons are covered by successive iterations up to `ALL_REASONS`; an
//!   iteration without progress gives `X509_V_ERR_UNABLE_TO_GET_CRL`.
//! - Delta CRL (`use_deltas`): chosen if it complements the base CRL (same
//!   issuer, same AKID and IDP, consistent numbers); a certificate marked
//!   `removeFromCRL` in the delta is no longer revoked.
//! - A CRL issuer outside the chain is validated by a nested verification
//!   (`crlsign` purpose) that must reach the same anchor.
//! - Codes: `UNABLE_TO_GET_CRL`, `UNABLE_TO_GET_CRL_ISSUER`,
//!   `KEYUSAGE_NO_CRL_SIGN`, `DIFFERENT_CRL_SCOPE`, `CRL_PATH_VALIDATION_ERROR`,
//!   `INVALID_EXTENSION`, `CRL_NOT_YET_VALID`, `CRL_HAS_EXPIRED`,
//!   `UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY`, `CRL_SIGNATURE_FAILURE`,
//!   `UNHANDLED_CRITICAL_CRL_EXTENSION`, `CERT_REVOKED`.
//!
//! Supplied OCSP responses (`X509_V_FLAG_OCSP_RESP_CHECK`, OpenSSL 4.0): the
//! response for the certificate's depth is verified (`OCSP_basic_verify`
//! at the verification time), then its status is read; a fresh `good`
//! (300 s tolerance against the verification time, `VerifyParams::time`,
//! otherwise the system clock) is enough, `revoked`
//! gives `X509_V_ERR_OCSP_VERIFY_FAILED` (not `CERT_REVOKED`, like OpenSSL),
//! any other case falls back to CRLs if requested.
//!
//! Deliberate deviations: OpenSSL checks OCSP responses against the system
//! clock and the store's parameters even with `-attime`; OpenTLS uses the
//! explicit verification time throughout (reproducible results). A CRL signed with SHA-1 or MD5 is rejected
//! (`X509_V_ERR_CA_MD_TOO_WEAK`, §1.9).

use core::cmp::Ordering;

use formats_store::der::{Reader, Tag};

use super::info::{self, Akid, CertInfo};
use super::{Ctx, VerifyError};
use crate::X509;
use crate::crl::{ALL_REASONS, CertificateList, Crl, crl_oids, reason};
use crate::extension::{DistributionPoint, DistributionPointName, oids};
use crate::general_name::GeneralName;
use crate::name::Name;

/// `CRL_SCORE_NOCRITICAL`.
const SCORE_NOCRITICAL: u32 = 0x100;
/// `CRL_SCORE_SCOPE`.
const SCORE_SCOPE: u32 = 0x080;
/// `CRL_SCORE_TIME`.
const SCORE_TIME: u32 = 0x040;
/// `CRL_SCORE_ISSUER_NAME`.
const SCORE_ISSUER_NAME: u32 = 0x020;
/// `CRL_SCORE_VALID`.
const SCORE_VALID: u32 = SCORE_NOCRITICAL | SCORE_TIME | SCORE_SCOPE;
/// `CRL_SCORE_ISSUER_CERT`.
const SCORE_ISSUER_CERT: u32 = 0x018;
/// `CRL_SCORE_SAME_PATH`.
const SCORE_SAME_PATH: u32 = 0x008;
/// `CRL_SCORE_AKID`.
const SCORE_AKID: u32 = 0x004;
/// `CRL_SCORE_TIME_DELTA`.
const SCORE_TIME_DELTA: u32 = 0x002;

/// `check_cert_ocsp_resp` result relevant to `check_revocation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OcspCheck {
    /// `V_OCSP_CERTSTATUS_GOOD` (verified, fresh response).
    Good,
    /// `V_OCSP_CERTSTATUS_REVOKED`.
    Revoked,
    /// Any other case (unknown status, response missing, invalid or stale):
    /// fall back to CRLs if requested.
    Other,
}

/// Canonical form of a name (empty if badly encoded).
fn canon(n: &Name<'_>) -> Vec<u8> {
    crate::display::name_canonical(n).unwrap_or_default()
}

/// AKID of a CRL as an [`Akid`].
fn crl_akid(c: &CertificateList<'_>) -> Option<Akid> {
    c.akid.as_ref().map(|a| Akid {
        keyid: a.key_id.map(<[u8]>::to_vec),
        has_issuer: a.issuer.is_some(),
        issuer_dirname: a
            .issuer
            .as_deref()
            .and_then(crate::extension::first_directory_name)
            .map(canon),
        serial: a.serial.map(<[u8]>::to_vec),
    })
}

/// `IDP_INVALID`: several `onlyContains…`, or IDP without any field.
fn idp_invalid(c: &CertificateList<'_>) -> bool {
    c.idp.as_ref().is_some_and(|i| {
        let only = usize::from(i.only_user) + usize::from(i.only_ca) + usize::from(i.only_attr);
        only > 1
            || (only == 0
                && !i.indirect
                && i.only_some_reasons.is_none()
                && i.distribution_point.is_none())
    })
}

/// `crl->idp_reasons`.
fn idp_reasons(c: &CertificateList<'_>) -> u16 {
    c.idp
        .as_ref()
        .and_then(|i| i.only_some_reasons)
        .map_or(ALL_REASONS, |r| r & ALL_REASONS)
}

/// `ossl_dist_point_name_full`: issuer name followed by each attribute of
/// the relative fragment, each in its own RDN (canonical form).
fn dp_full_name(issuer: &Name<'_>, fragment: &[u8]) -> Option<Vec<u8>> {
    let mut seq = Vec::new();
    let mut r = Reader::new(issuer.raw);
    let outer = r.read(Tag::SEQUENCE).ok()?;
    seq.extend_from_slice(outer.value);
    let mut f = Reader::new(fragment);
    while !f.is_empty() {
        let atv = f.read(Tag::SEQUENCE).ok()?;
        seq.extend_from_slice(&crate::encode_tlv(Tag::SET, atv.raw).ok()?);
    }
    let der = crate::encode_tlv(Tag::SEQUENCE, &seq).ok()?;
    let name = Name::parse(&der).ok()?;
    crate::display::name_canonical(&name).ok()
}

/// `GENERAL_NAME_cmp(a, b) == 0`.
fn general_name_eq(a: &GeneralName<'_>, b: &GeneralName<'_>) -> bool {
    match (a, b) {
        (GeneralName::Dns(x), GeneralName::Dns(y))
        | (GeneralName::Rfc822(x), GeneralName::Rfc822(y))
        | (GeneralName::Uri(x), GeneralName::Uri(y)) => x == y,
        (GeneralName::Directory(x), GeneralName::Directory(y)) => canon(x) == canon(y),
        (GeneralName::Ip(x), GeneralName::Ip(y)) => x == y,
        (GeneralName::RegisteredId(x), GeneralName::RegisteredId(y)) => x == y,
        (
            GeneralName::OtherName { oid: o1, value: v1 },
            GeneralName::OtherName { oid: o2, value: v2 },
        ) => o1 == o2 && v1.raw == v2.raw,
        (GeneralName::X400(x), GeneralName::X400(y))
        | (GeneralName::EdiParty(x), GeneralName::EdiParty(y)) => x == y,
        _ => false,
    }
}

/// Distribution point name ready for comparison: full names, or resolved
/// relative name (`dpname`, `None` if unresolvable).
enum DpName<'n, 'a> {
    /// `fullName`.
    Full(&'n [GeneralName<'a>]),
    /// Resolved `nameRelativeToCRLIssuer`.
    Relative(Option<Vec<u8>>),
}

/// `idp_check_dp(a, aname, b)`.
fn idp_check_dp(a: Option<&DpName<'_, '_>>, b: Option<&DpName<'_, '_>>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return true;
    };
    let (nm, gens): (&[u8], &[GeneralName<'_>]) = match (a, b) {
        (DpName::Relative(aname), b) => {
            let Some(aname) = aname else { return false };
            match b {
                DpName::Relative(bname) => return bname.as_deref() == Some(aname.as_slice()),
                DpName::Full(g) => (aname, g),
            }
        }
        (DpName::Full(ga), DpName::Relative(bname)) => {
            let Some(bname) = bname else { return false };
            (bname, ga)
        }
        (DpName::Full(ga), DpName::Full(gb)) => {
            return ga.iter().any(|x| gb.iter().any(|y| general_name_eq(x, y)));
        }
    };
    gens.iter()
        .any(|g| matches!(g, GeneralName::Directory(d) if canon(d) == nm))
}

/// `crldp_check_crlissuer(dp, crl, score)`.
fn crldp_check_crlissuer(dp: &DistributionPoint<'_>, crl_issuer: &[u8], score: u32) -> bool {
    match &dp.crl_issuer {
        None => score & SCORE_ISSUER_NAME != 0,
        Some(names) => names
            .iter()
            .any(|g| matches!(g, GeneralName::Directory(d) if canon(d) == crl_issuer)),
    }
}

/// `crl_crldp_check(x, crl, score)`: reasons covered if the CRL is in the
/// certificate's scope.
fn crl_crldp_check(
    x: &crate::Certificate<'_>,
    xinfo: &CertInfo,
    crl: &CertificateList<'_>,
    score: u32,
) -> Option<u16> {
    let idp = crl.idp.as_ref();
    if idp.is_some_and(|i| i.only_attr) {
        return None;
    }
    if xinfo.ca {
        if idp.is_some_and(|i| i.only_user) {
            return None;
        }
    } else if idp.is_some_and(|i| i.only_ca) {
        return None;
    }
    let reasons = idp_reasons(crl);
    let crl_issuer = canon(&crl.issuer);
    let crl_dp = idp
        .and_then(|i| i.distribution_point.as_ref())
        .map(|n| match n {
            DistributionPointName::Full(g) => DpName::Full(g),
            DistributionPointName::RelativeToIssuer(f) => {
                DpName::Relative(dp_full_name(&crl.issuer, f))
            }
        });
    let dps = xinfo
        .crldp
        .as_deref()
        .and_then(|v| DistributionPoint::parse_list(v).ok())
        .unwrap_or_default();
    for dp in &dps {
        if !crldp_check_crlissuer(dp, &crl_issuer, score) {
            continue;
        }
        let matched = if idp.is_none() {
            true
        } else {
            let a = match &dp.name {
                Some(DistributionPointName::Full(g)) => Some(DpName::Full(g)),
                Some(DistributionPointName::RelativeToIssuer(f)) => {
                    // `crldp_full_name`: first dirName of the cRLIssuer, otherwise the
                    // certificate's issuer.
                    let base = dp
                        .crl_issuer
                        .as_deref()
                        .and_then(crate::extension::first_directory_name)
                        .unwrap_or(&x.issuer);
                    match dp_full_name(base, f) {
                        Some(n) => Some(DpName::Relative(Some(n))),
                        None => continue,
                    }
                }
                None => None,
            };
            idp_check_dp(a.as_ref(), crl_dp.as_ref())
        };
        if matched {
            let dp_reasons = dp.reasons.map_or(ALL_REASONS, |r| r & ALL_REASONS);
            return Some(reasons & dp_reasons);
        }
    }
    let no_dp = idp.is_none_or(|i| i.distribution_point.is_none());
    (no_dp && score & SCORE_ISSUER_NAME != 0).then_some(reasons)
}

/// Reasons for which `crl`, issued by `x`'s issuer, covers `x`
/// (distribution points, `issuingDistributionPoint`, reasons), or `None`
/// if it is outside the certificate's scope or the IDP is invalid. Used by
/// the direct status check of [`crate::revocation_status`], which has
/// already matched the CRL issuer with the certificate issuer.
pub(crate) fn crl_scope(x: &X509, crl: &CertificateList<'_>) -> Option<u16> {
    if idp_invalid(crl) {
        return None;
    }
    let info = CertInfo::new(x)?;
    let cert = x.cert().ok()?;
    crl_crldp_check(&cert, &info, crl, SCORE_ISSUER_NAME)
}

/// Compares two positive INTEGERs (minimal DER contents).
fn uint_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let strip = |v: &[u8]| -> Vec<u8> { v.iter().skip_while(|&&x| x == 0).copied().collect() };
    let (a, b) = (strip(a), strip(b));
    a.len().cmp(&b.len()).then_with(|| a.cmp(&b))
}

/// `crl_extension_match(a, b, nid)`: extension absent on both sides or with
/// the same value.
fn crl_extension_match(
    a: &CertificateList<'_>,
    b: &CertificateList<'_>,
    oid: formats_store::oid::Oid,
) -> bool {
    match (a.extension(oid), b.extension(oid)) {
        (None, None) => true,
        (Some(x), Some(y)) => x.value == y.value,
        _ => false,
    }
}

/// `check_delta_base(delta, base)`.
fn check_delta_base(delta: &CertificateList<'_>, base: &CertificateList<'_>) -> bool {
    let (Some(dbase), Some(bnum)) = (delta.base_crl_number, base.crl_number) else {
        return false;
    };
    if canon(&base.issuer) != canon(&delta.issuer)
        || !crl_extension_match(delta, base, oids::AUTHORITY_KEY_ID)
        || !crl_extension_match(delta, base, crl_oids::ISSUING_DISTRIBUTION_POINT)
        || uint_cmp(dbase, bnum) == Ordering::Greater
    {
        return false;
    }
    delta
        .crl_number
        .is_some_and(|dnum| uint_cmp(dnum, bnum) == Ordering::Greater)
}

impl Ctx<'_> {
    /// `verify_cb_crl(ctx, err)`: error at the current certificate's level.
    fn fail_crl(&mut self, x: usize, err: VerifyError) -> bool {
        self.error = err;
        let d = self.error_depth;
        self.call(false, d, Some(x))
    }

    /// `check_revocation`: supplied OCSP responses, then CRLs.
    pub(super) fn check_revocation(&mut self, untrusted: &[X509]) -> bool {
        let f = self.params.flags;
        let crl_all = f.crl_check && f.crl_check_all;
        let ocsp_all = f.ocsp_resp_check && f.ocsp_resp_check_all;
        if !f.crl_check && !f.ocsp_resp_check {
            return true;
        }
        if f.ocsp_resp_check {
            let mut last = 0;
            if ocsp_all {
                last = self.chain.len().saturating_sub(1);
            } else if !crl_all && self.parent {
                return true;
            }
            for i in 0..=last {
                self.error_depth = i;
                let Some(x) = self.at(i) else { return false };
                if self.info(x).is_some_and(|c| c.ss) {
                    continue;
                }
                let Some(issuer) = self.at(i + 1) else {
                    if self.params.flags.partial_chain {
                        continue;
                    }
                    return self.fail_crl(x, VerifyError::OCSP_VERIFY_FAILED);
                };
                match self.check_cert_ocsp_resp(x, issuer) {
                    OcspCheck::Revoked => {
                        let e = if self.error.is_ok() {
                            VerifyError::OCSP_VERIFY_FAILED
                        } else {
                            self.error
                        };
                        return self.fail_crl(x, e);
                    }
                    OcspCheck::Good => continue,
                    OcspCheck::Other => {
                        if crl_all || (f.crl_check && i == 0) {
                            if !self.check_cert_crl(i, untrusted) {
                                return false;
                            }
                        } else if !self.fail_crl(x, VerifyError::OCSP_VERIFY_FAILED) {
                            return false;
                        }
                    }
                }
            }
        }
        if f.crl_check && !ocsp_all {
            let last = if crl_all {
                self.chain.len().saturating_sub(1)
            } else {
                if self.parent {
                    return true;
                }
                0
            };
            let first = usize::from(f.ocsp_resp_check && crl_all);
            for i in first..=last {
                self.error_depth = i;
                if !self.check_cert_crl(i, untrusted) {
                    return false;
                }
            }
        }
        true
    }

    /// `check_cert_ocsp_resp`: status of certificate `x` (issued by `issuer`)
    /// in the OCSP response for its depth.
    fn check_cert_ocsp_resp(&mut self, x: usize, issuer: usize) -> OcspCheck {
        let Some(Some(resp)) = self.params.ocsp_responses.get(self.error_depth) else {
            return OcspCheck::Other;
        };
        let Ok(r) = resp.response() else {
            return OcspCheck::Other;
        };
        let Some(bs) = r.basic.as_ref() else {
            return OcspCheck::Other;
        };
        if bs.responses.is_empty() || r.status != crate::ocsp::status::SUCCESSFUL {
            return OcspCheck::Other;
        }
        let chain: Vec<X509> = self
            .chain
            .iter()
            .filter_map(|&i| self.pool.get(i).map(|n| n.x.clone()))
            .collect();
        // `OCSP_basic_verify(bs, ctx->chain, ctx->store, 0)`. Deliberate
        // deviation: the responder chain is validated at the caller's
        // verification time (`time`, `no_check_time`, `depth`) instead of the
        // store's parameters (system clock in OpenSSL), so that an explicit
        // validation time gives reproducible results.
        let store_params = super::VerifyParams {
            time: self.params.time,
            flags: super::VerifyFlags {
                no_check_time: self.params.flags.no_check_time,
                ..super::VerifyFlags::default()
            },
            depth: self.params.depth,
            parallelism: self.params.parallelism,
            ..super::VerifyParams::default()
        };
        if crate::ocsp::basic_verify(
            bs,
            &chain,
            self.store,
            &store_params,
            crate::ocsp::OcspVerifyFlags::default(),
        )
        .is_err()
        {
            return OcspCheck::Other;
        }
        let (Some(xn), Some(inode)) = (self.pool.get(x), self.pool.get(issuer)) else {
            return OcspCheck::Other;
        };
        let (Ok(xc), Ok(ic)) = (xn.x.cert(), inode.x.cert()) else {
            return OcspCheck::Other;
        };
        let mut found = None;
        for sr in &bs.responses {
            // Unknown or refused digest: this `CertID` cannot designate the
            // certificate.
            let Some(md) = sr.cert_id.digest() else {
                continue;
            };
            let Ok(id) = crate::ocsp::CertId::new(md, &xc, &ic) else {
                return OcspCheck::Other;
            };
            if id.matches(&sr.cert_id) {
                found = Some(id);
                break;
            }
        }
        let Some(id) = found else {
            return OcspCheck::Other;
        };
        let Some(sr) = bs.find_status(&id) else {
            return OcspCheck::Other;
        };
        match sr.status {
            crate::ocsp::CertStatus::Good => {
                // `OCSP_check_validity(…, 300, -1)` at the verification time
                // (`params.time`, otherwise the system clock). The response's
                // freshness is checked even with `no_check_time`.
                let now = match self.params.time {
                    Some(t) => t.unix(),
                    None => formats_store::der::Time::now().map_or(0, |t| t.unix()),
                };
                if crate::ocsp::check_validity(sr.this_update, sr.next_update, now, 300, -1).is_ok()
                {
                    OcspCheck::Good
                } else {
                    OcspCheck::Other
                }
            }
            crate::ocsp::CertStatus::Revoked { .. } => OcspCheck::Revoked,
            crate::ocsp::CertStatus::Unknown => OcspCheck::Other,
        }
    }

    /// `check_cert_crl`.
    fn check_cert_crl(&mut self, cnum: usize, untrusted: &[X509]) -> bool {
        let Some(x) = self.at(cnum) else { return false };
        self.current_issuer = None;
        self.current_crl_score = 0;
        self.current_reasons = 0;
        if self.info(x).is_some_and(|i| i.ss) {
            return true;
        }
        while self.current_reasons != ALL_REASONS {
            let last_reasons = self.current_reasons;
            let Some((crl, dcrl)) = self.get_crl_delta(x) else {
                return self.fail_crl(x, VerifyError::UNABLE_TO_GET_CRL);
            };
            if !self.check_crl(x, &crl, untrusted) {
                return false;
            }
            let mut ok = 1;
            if let Some(d) = &dcrl {
                if !self.check_crl(x, d, untrusted) {
                    return false;
                }
                ok = self.cert_crl(x, d);
                if ok == 0 {
                    return false;
                }
            }
            if ok != 2 && self.cert_crl(x, &crl) == 0 {
                return false;
            }
            if last_reasons == self.current_reasons {
                return self.fail_crl(x, VerifyError::UNABLE_TO_GET_CRL);
            }
        }
        true
    }

    /// `ossl_x509_check_crl_time(ctx, crl, notify)`.
    fn crl_time_ok(&mut self, x: usize, crl: &CertificateList<'_>, notify: bool) -> bool {
        let Some(now) = self.time else { return true };
        if now < crl.this_update.unix()
            && (!notify || !self.fail_crl(x, VerifyError::CRL_NOT_YET_VALID))
        {
            return false;
        }
        if let Some(next) = crl.next_update
            && now > next.unix()
            && self.current_crl_score & SCORE_TIME_DELTA == 0
            && (!notify || !self.fail_crl(x, VerifyError::CRL_HAS_EXPIRED))
        {
            return false;
        }
        true
    }

    /// `get_crl_delta`: CRL (and delta) chosen for `x`.
    fn get_crl_delta(&mut self, x: usize) -> Option<(Crl, Option<Crl>)> {
        let mut reasons = self.current_reasons;
        let (mut crl, mut dcrl, mut issuer, mut score) = (None, None, None, 0u32);
        let params_crls = self.params.crls.clone();
        let ok = self.get_crl_sk(
            x,
            &mut crl,
            &mut dcrl,
            &mut issuer,
            &mut score,
            &mut reasons,
            &params_crls,
        );
        if !ok {
            let issuer_canon = self.info(x)?.issuer.clone();
            let store_crls = self.store.crls_by_issuer(&issuer_canon);
            self.get_crl_sk(
                x,
                &mut crl,
                &mut dcrl,
                &mut issuer,
                &mut score,
                &mut reasons,
                &store_crls,
            );
        }
        let crl = crl?;
        self.current_issuer = issuer;
        self.current_crl_score = score;
        self.current_reasons = reasons;
        Some((crl, dcrl))
    }

    /// `get_crl_sk`.
    #[allow(clippy::too_many_arguments)]
    fn get_crl_sk(
        &mut self,
        x: usize,
        pcrl: &mut Option<Crl>,
        pdcrl: &mut Option<Crl>,
        pissuer: &mut Option<usize>,
        pscore: &mut u32,
        preasons: &mut u16,
        crls: &[Crl],
    ) -> bool {
        let mut best_score = *pscore;
        let mut best: Option<(usize, Option<usize>, u16)> = None;
        for (i, c) in crls.iter().enumerate() {
            let Ok(cl) = c.crl() else { continue };
            let mut reasons = *preasons;
            let mut issuer = None;
            let score = self.get_crl_score(x, &mut issuer, &mut reasons, &cl);
            if score < best_score || score == 0 {
                continue;
            }
            if score == best_score
                && let Some((bi, _, _)) = best
            {
                let newer = crls
                    .get(bi)
                    .and_then(|b| b.crl().ok())
                    .is_some_and(|b| cl.this_update.unix() > b.this_update.unix());
                if !newer {
                    continue;
                }
            }
            best = Some((i, issuer, reasons));
            best_score = score;
        }
        if let Some((bi, issuer, reasons)) = best {
            let Some(b) = crls.get(bi) else { return false };
            *pcrl = Some(b.clone());
            *pissuer = issuer;
            *pscore = best_score;
            *preasons = reasons;
            *pdcrl = None;
            self.get_delta_sk(x, pdcrl, pscore, b, crls);
        }
        best_score >= SCORE_VALID
    }

    /// `get_crl_score`.
    fn get_crl_score(
        &mut self,
        x: usize,
        pissuer: &mut Option<usize>,
        preasons: &mut u16,
        crl: &CertificateList<'_>,
    ) -> u32 {
        let mut score = 0;
        let mut tmp = *preasons;
        let f = self.params.flags;
        if idp_invalid(crl) || crl.base_crl_number.is_some() {
            return 0;
        }
        let indirect = crl.idp.as_ref().is_some_and(|i| i.indirect);
        let has_reasons = crl
            .idp
            .as_ref()
            .is_some_and(|i| i.only_some_reasons.is_some());
        if !f.extended_crl_support {
            if indirect || has_reasons {
                return 0;
            }
        } else if has_reasons && idp_reasons(crl) & !tmp == 0 {
            return 0;
        }
        let Some(xinfo) = self.info(x).cloned() else {
            return 0;
        };
        if xinfo.issuer != canon(&crl.issuer) {
            if !indirect {
                return 0;
            }
        } else {
            score |= SCORE_ISSUER_NAME;
        }
        if !crl.has_unhandled_critical() {
            score |= SCORE_NOCRITICAL;
        }
        if self.crl_time_ok(x, crl, false) {
            score |= SCORE_TIME;
        }
        self.crl_akid_check(crl, pissuer, &mut score);
        if score & SCORE_AKID == 0 {
            return 0;
        }
        let covered = self
            .pool
            .get(x)
            .and_then(|n| n.x.cert().ok())
            .and_then(|c| crl_crldp_check(&c, &xinfo, crl, score));
        if let Some(r) = covered {
            if r & !tmp == 0 {
                return 0;
            }
            tmp |= r;
            score |= SCORE_SCOPE;
        }
        *preasons = tmp;
        score
    }

    /// `crl_akid_check`.
    fn crl_akid_check(
        &self,
        crl: &CertificateList<'_>,
        pissuer: &mut Option<usize>,
        score: &mut u32,
    ) {
        let akid = crl_akid(crl);
        let cnm = canon(&crl.issuer);
        let n = self.chain.len();
        let mut cidx = self.error_depth;
        if cidx + 1 != n {
            cidx += 1;
        }
        let ok = |i: usize| {
            self.info(i)
                .is_some_and(|ci| info::check_akid(ci, akid.as_ref()).is_ok())
        };
        if let Some(ci) = self.at(cidx)
            && ok(ci)
            && *score & SCORE_ISSUER_NAME != 0
        {
            *score |= SCORE_AKID | SCORE_ISSUER_CERT;
            *pissuer = Some(ci);
            return;
        }
        for c in (cidx + 1)..n {
            let Some(ci) = self.at(c) else { continue };
            if self.info(ci).is_none_or(|i| i.subject != cnm) {
                continue;
            }
            if ok(ci) {
                *score |= SCORE_AKID | SCORE_SAME_PATH;
                *pissuer = Some(ci);
                return;
            }
        }
        if !self.params.flags.extended_crl_support {
            return;
        }
        for &u in &self.untrusted {
            if self.info(u).is_none_or(|i| i.subject != cnm) {
                continue;
            }
            if ok(u) {
                *pissuer = Some(u);
                *score |= SCORE_AKID;
                return;
            }
        }
    }

    /// `get_delta_sk`.
    fn get_delta_sk(
        &mut self,
        x: usize,
        dcrl: &mut Option<Crl>,
        pscore: &mut u32,
        base: &Crl,
        crls: &[Crl],
    ) {
        if !self.params.flags.use_deltas {
            return;
        }
        let Ok(b) = base.crl() else { return };
        let x_fresh = self.info(x).is_some_and(|i| i.freshest);
        if !x_fresh && !b.has_freshest() {
            return;
        }
        for d in crls {
            let Ok(dl) = d.crl() else { continue };
            if check_delta_base(&dl, &b) {
                *dcrl = Some(d.clone());
                if self.crl_time_ok(x, &dl, false) {
                    *pscore |= SCORE_TIME_DELTA;
                }
                return;
            }
        }
        *dcrl = None;
    }

    /// `check_crl`.
    fn check_crl(&mut self, x: usize, crl: &Crl, untrusted: &[X509]) -> bool {
        let Ok(c) = crl.crl() else { return false };
        let cnum = self.error_depth;
        let chnum = self.chain.len().saturating_sub(1);
        let issuer = if let Some(i) = self.current_issuer {
            i
        } else if cnum < chnum {
            match self.at(cnum + 1) {
                Some(i) => i,
                None => return false,
            }
        } else {
            let Some(top) = self.at(chnum) else {
                return false;
            };
            if !self.check_issued(top, top)
                && !self.fail_crl(x, VerifyError::UNABLE_TO_GET_CRL_ISSUER)
            {
                return false;
            }
            top
        };
        let Some(iinfo) = self.info(issuer).cloned() else {
            return false;
        };
        if c.base_crl_number.is_none() {
            if iinfo.ku_reject(info::ku::CRL_SIGN)
                && !self.fail_crl(x, VerifyError::KEYUSAGE_NO_CRL_SIGN)
            {
                return false;
            }
            if self.current_crl_score & SCORE_SCOPE == 0
                && !self.fail_crl(x, VerifyError::DIFFERENT_CRL_SCOPE)
            {
                return false;
            }
            if self.current_crl_score & SCORE_SAME_PATH == 0
                && !self.check_crl_path(self.current_issuer, untrusted)
                && !self.fail_crl(x, VerifyError::CRL_PATH_VALIDATION_ERROR)
            {
                return false;
            }
            if idp_invalid(&c) && !self.fail_crl(x, VerifyError::INVALID_EXTENSION) {
                return false;
            }
        }
        if self.current_crl_score & SCORE_TIME == 0 && !self.crl_time_ok(x, &c, true) {
            return false;
        }
        match &iinfo.key {
            None => {
                if !self.fail_crl(x, VerifyError::UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY) {
                    return false;
                }
            }
            Some(key) => {
                let err = match c.verify_signature(key) {
                    Ok(()) => VerifyError::OK,
                    Err(crate::Error::Format(formats_store::Error::Crypto(
                        crypto_core::Error::Prohibited { .. },
                    ))) => VerifyError::CA_MD_TOO_WEAK,
                    Err(_) => VerifyError::CRL_SIGNATURE_FAILURE,
                };
                if !err.is_ok() && !self.fail_crl(x, err) {
                    return false;
                }
            }
        }
        true
    }

    /// `cert_crl`: 0 to stop, 1 to continue, 2 if the delta lifts the hold
    /// (`removeFromCRL`).
    fn cert_crl(&mut self, x: usize, crl: &Crl) -> u8 {
        let Ok(c) = crl.crl() else { return 0 };
        if !self.params.flags.ignore_critical
            && c.has_unhandled_critical()
            && !self.fail_crl(x, VerifyError::UNHANDLED_CRITICAL_CRL_EXTENSION)
        {
            return 0;
        }
        let Some(xi) = self.info(x).cloned() else {
            return 0;
        };
        if let Some(rev) = c.find_revoked(&xi.serial, &xi.issuer) {
            if rev.reason == Some(reason::REMOVE_FROM_CRL) {
                return 2;
            }
            if !self.fail_crl(x, VerifyError::CERT_REVOKED) {
                return 0;
            }
        }
        1
    }

    /// `check_crl_path`: nested verification of the CRL issuer, which must
    /// reach the same anchor as the chain.
    fn check_crl_path(&mut self, issuer: Option<usize>, untrusted: &[X509]) -> bool {
        if self.parent {
            return false;
        }
        let Some(leaf) = issuer.and_then(|i| self.pool.get(i)).map(|n| n.x.clone()) else {
            return false;
        };
        let top = self
            .chain
            .last()
            .and_then(|&i| self.pool.get(i))
            .map(|n| n.x.der().to_vec());
        let (params, store) = (self.params, self.store);
        let mut nested = Ctx::new(params, store, &mut *self.cb, true);
        if !nested.run(&leaf, untrusted) {
            return false;
        }
        let ntop = nested
            .chain
            .last()
            .and_then(|&i| nested.pool.get(i))
            .map(|n| n.x.der().to_vec());
        top.is_some() && ntop == top
    }
}
