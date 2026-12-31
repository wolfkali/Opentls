//! Bounded marshalling of the TPM 2.0 structures used here (Part 1 §18,
//! Part 2, Part 3): command and response framing, public areas, PCR
//! selections.
//!
//! All integers are big-endian. Every size field is checked against a bound
//! and against the bytes really present before anything is copied; a
//! structure must be consumed to its last byte.
//!
//! Validation: byte-exact and truncation tests of this module; fuzz target
//! `fs-tpm`.

use super::error::TpmError;
use super::{NAME_LEN, PcrSelection, PrimaryName};
use crate::Error;
use crypto_core::digest::Sha256;
use crypto_core::ec::{EcCurve, EcPublicKey};

/// Largest response accepted (`TPM_BUFSIZE` of the Linux driver).
pub(super) const MAX_RESPONSE: usize = 4096;
/// Command or response header: tag, size, code.
pub(super) const HEADER_LEN: usize = 10;
/// SHA-256 output.
pub(super) const DIGEST_LEN: usize = 32;
/// Bound of a size-prefixed buffer inside a response.
const MAX_2B: usize = 1024;

/// `TPM_ST_NO_SESSIONS`.
pub(super) const ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_ST_SESSIONS`.
pub(super) const ST_SESSIONS: u16 = 0x8002;
/// `TPM_RH_OWNER`.
pub(super) const RH_OWNER: u32 = 0x4000_0001;
/// `TPM_RH_NULL`.
pub(super) const RH_NULL: u32 = 0x4000_0007;

/// `TPM_ALG_KEYEDHASH`.
const ALG_KEYEDHASH: u16 = 0x0008;
/// `TPM_ALG_XOR`.
pub(super) const ALG_XOR: u16 = 0x000A;
/// `TPM_ALG_SHA256`.
pub(super) const ALG_SHA256: u16 = 0x000B;
/// `TPM_ALG_NULL`.
const ALG_NULL: u16 = 0x0010;

/// Command codes (Part 2 §6.5.2).
pub(super) mod cc {
    /// `TPM2_CreatePrimary`.
    pub(in crate::tpm) const CREATE_PRIMARY: u32 = 0x131;
    /// `TPM2_Create`.
    pub(in crate::tpm) const CREATE: u32 = 0x153;
    /// `TPM2_Load`.
    pub(in crate::tpm) const LOAD: u32 = 0x157;
    /// `TPM2_Unseal`.
    pub(in crate::tpm) const UNSEAL: u32 = 0x15E;
    /// `TPM2_FlushContext`.
    pub(in crate::tpm) const FLUSH_CONTEXT: u32 = 0x165;
    /// `TPM2_PolicyAuthValue`.
    pub(in crate::tpm) const POLICY_AUTH_VALUE: u32 = 0x16B;
    /// `TPM2_StartAuthSession`.
    pub(in crate::tpm) const START_AUTH_SESSION: u32 = 0x176;
    /// `TPM2_PCR_Read`.
    pub(in crate::tpm) const PCR_READ: u32 = 0x17E;
    /// `TPM2_PolicyPCR`.
    pub(in crate::tpm) const POLICY_PCR: u32 = 0x17F;
}

/// `TPMA_SESSION` bits (Part 2 §8.4).
pub(super) mod session_attr {
    /// `continueSession`: always set, sessions are flushed explicitly.
    pub(in crate::tpm) const CONTINUE: u8 = 0x01;
    /// `auditExclusive`: may be set by the TPM in its response.
    pub(in crate::tpm) const AUDIT_EXCLUSIVE: u8 = 0x02;
    /// `decrypt`: first command parameter encrypted.
    pub(in crate::tpm) const DECRYPT: u8 = 0x20;
    /// `encrypt`: first response parameter encrypted.
    pub(in crate::tpm) const ENCRYPT: u8 = 0x40;
    /// `audit`: session present only to authenticate the exchange.
    pub(in crate::tpm) const AUDIT: u8 = 0x80;
}

/// Bounded reader; `None` when a field runs past the data or its bound.
#[derive(Clone)]
pub(super) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Reader over `data`.
    pub(super) const fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    /// Next `n` bytes.
    pub(super) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    /// Next `N` bytes as an array.
    pub(super) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    /// `UINT8`.
    pub(super) fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(u8::from_be_bytes)
    }

    /// `UINT16`.
    pub(super) fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    /// `UINT32`.
    pub(super) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// `TPM2B` of at most `max` bytes.
    pub(super) fn sized(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        if n > max {
            return None;
        }
        self.take(n)
    }

    /// Everything left.
    pub(super) fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }

    /// Succeeds only at the end of the data.
    pub(super) fn finish(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// Appends `data` as a `TPM2B`.
pub(super) fn put_sized(out: &mut Vec<u8>, data: &[u8]) -> Result<(), Error> {
    let n = u16::try_from(data.len()).map_err(|_| Error::TooLarge)?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Complete command: header, then `parts` one after another.
pub(super) fn command(tag: u16, code: u32, parts: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let body: usize = parts.iter().map(|p| p.len()).sum();
    let total = body.checked_add(HEADER_LEN).ok_or(Error::TooLarge)?;
    if total > MAX_RESPONSE {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(
        &u32::try_from(total)
            .map_err(|_| Error::TooLarge)?
            .to_be_bytes(),
    );
    out.extend_from_slice(&code.to_be_bytes());
    for p in parts {
        out.extend_from_slice(p);
    }
    Ok(out)
}

/// Checks the header of a complete response and returns its body. `tag` is
/// the tag of the command, which a successful response repeats; a failure is
/// always a bare 10-byte `TPM_ST_NO_SESSIONS` header (Part 3 §5.2).
pub(super) fn response_body(data: &[u8], tag: u16) -> Result<&[u8], TpmError> {
    let parse = || {
        let mut r = Reader::new(data);
        let (t, size, code) = (r.u16()?, r.u32()?, r.u32()?);
        (usize::try_from(size).ok()? == data.len()).then_some((t, code, r.rest()))
    };
    match parse() {
        Some((t, 0, body)) if t == tag => Ok(body),
        Some((ST_NO_SESSIONS, code, [])) if code != 0 => Err(TpmError::from_code(code)),
        _ => Err(TpmError::MalformedResponse),
    }
}

/// Body of a response to a command with one session, split up.
#[derive(Debug)]
pub(super) struct SessionResponse<'a> {
    /// Parameter area, covered by the HMAC.
    pub(super) params: &'a [u8],
    /// Nonce of the TPM.
    pub(super) nonce: &'a [u8],
    /// Session attributes.
    pub(super) attributes: u8,
    /// HMAC of the response.
    pub(super) hmac: &'a [u8],
}

/// Splits the body (after the handle, if any) of an authorized response.
pub(super) fn session_response(body: &[u8]) -> Option<SessionResponse<'_>> {
    let mut r = Reader::new(body);
    let n = usize::try_from(r.u32()?).ok()?;
    let params = r.take(n)?;
    let nonce = r.sized(DIGEST_LEN)?;
    let attributes = r.u8()?;
    let hmac = r.sized(DIGEST_LEN)?;
    r.finish()?;
    // A nonce below half the hash size would weaken the freshness.
    (nonce.len() >= DIGEST_LEN / 2 && hmac.len() == DIGEST_LEN).then_some(SessionResponse {
        params,
        nonce,
        attributes,
        hmac,
    })
}

/// Public area of the primary key up to its `unique` field: ECC, SHA-256
/// name, `fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth |
/// noDA | restricted | decrypt`, empty policy, AES-128-CFB protection of the
/// children (applied by the TPM internally; the only mode it allows), no
/// scheme, P-256, no KDF. It is the ECC storage-root template of the TCG
/// provisioning guidance.
const PRIMARY_PREFIX: [u8; 22] = [
    0x00, 0x23, // type: TPM_ALG_ECC
    0x00, 0x0B, // nameAlg: SHA-256
    0x00, 0x03, 0x04, 0x72, // objectAttributes
    0x00, 0x00, // authPolicy: empty
    0x00, 0x06, 0x00, 0x80, 0x00, 0x43, // symmetric: AES, 128, CFB
    0x00, 0x10, // scheme: null
    0x00, 0x03, // curveID: TPM_ECC_NIST_P256
    0x00, 0x10, // kdf: null
];

/// Template (`TPMT_PUBLIC`) given to `TPM2_CreatePrimary`: `unique` is two
/// 32-byte zero strings.
pub(super) fn primary_template() -> Result<Vec<u8>, Error> {
    let mut out = PRIMARY_PREFIX.to_vec();
    put_sized(&mut out, &[0; 32])?;
    put_sized(&mut out, &[0; 32])?;
    Ok(out)
}

/// Name of an object: `nameAlg ‖ SHA-256(public area)` (Part 1 §16).
pub(super) fn object_name(public: &[u8]) -> PrimaryName {
    let mut h = Sha256::default();
    h.update(public);
    let mut out = [0; NAME_LEN];
    let digest = h.finalize();
    for (o, b) in out
        .iter_mut()
        .zip(ALG_SHA256.to_be_bytes().iter().chain(digest.as_ref()))
    {
        *o = *b;
    }
    PrimaryName(out)
}

/// Answer of `TPM2_CreatePrimary`, checked against the template.
#[derive(Debug)]
pub(super) struct PrimaryPublic {
    /// Point, validated on the curve.
    pub(super) key: EcPublicKey,
    /// `x` exactly as encoded by the TPM (input of KDFe).
    pub(super) x: Vec<u8>,
    /// Name, recomputed from the public area.
    pub(super) name: PrimaryName,
}

/// Parses the parameters returned by `TPM2_CreatePrimary`.
pub(super) fn parse_primary(params: &[u8]) -> Option<PrimaryPublic> {
    let mut r = Reader::new(params);
    let public = r.sized(MAX_2B)?;
    skip_creation(&mut r)?;
    let name = r.sized(NAME_LEN)?;
    r.finish()?;

    let mut p = Reader::new(public);
    if p.take(PRIMARY_PREFIX.len())? != PRIMARY_PREFIX {
        return None;
    }
    let (x, y) = (p.sized(DIGEST_LEN)?, p.sized(DIGEST_LEN)?);
    p.finish()?;
    // Some TPMs drop leading zero bytes of a coordinate.
    let mut sec1 = vec![0x04];
    for c in [x, y] {
        sec1.resize(sec1.len() + DIGEST_LEN.checked_sub(c.len())?, 0);
        sec1.extend_from_slice(c);
    }
    let own = object_name(public);
    (own.0 == name).then_some(())?;
    Some(PrimaryPublic {
        key: EcPublicKey::from_sec1(EcCurve::P256, &sec1).ok()?,
        x: x.to_vec(),
        name: own,
    })
}

/// Skips `creationData`, `creationHash` and `creationTicket`, unused.
fn skip_creation(r: &mut Reader<'_>) -> Option<()> {
    r.sized(MAX_2B)?;
    r.sized(DIGEST_LEN)?;
    r.u16()?;
    r.u32()?;
    r.sized(2 * DIGEST_LEN)?;
    Some(())
}

/// Parses the parameters returned by `TPM2_Create`: private and public areas.
pub(super) fn parse_created(params: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut r = Reader::new(params);
    let private = r.sized(MAX_2B)?;
    let public = r.sized(MAX_2B)?;
    skip_creation(&mut r)?;
    r.finish()?;
    Some((private, public))
}

/// Parses parameters made of a single `TPM2B` of at most `max` bytes.
pub(super) fn parse_single(params: &[u8], max: usize) -> Option<&[u8]> {
    let mut r = Reader::new(params);
    let v = r.sized(max)?;
    r.finish()?;
    Some(v)
}

/// Public area (`TPMT_PUBLIC`) of the sealed data object, without its
/// `unique` field.
///
/// `fixedTPM | fixedParent` always. With a PCR policy, only the policy
/// authorizes (`adminWithPolicy`, no `userWithAuth`); otherwise the
/// authorization value does (`userWithAuth`). `noDA` is set when there is no
/// authorization value to guess, so that the lockout caused by another
/// program does not block the opening.
pub(super) fn sealed_public_prefix(auth: bool, policy: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let mut attributes: u32 = (1 << 1) | (1 << 4);
    attributes |= if policy.is_some() { 1 << 7 } else { 1 << 6 };
    if !auth {
        attributes |= 1 << 10;
    }
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&ALG_KEYEDHASH.to_be_bytes());
    out.extend_from_slice(&ALG_SHA256.to_be_bytes());
    out.extend_from_slice(&attributes.to_be_bytes());
    put_sized(&mut out, policy.unwrap_or_default())?;
    out.extend_from_slice(&ALG_NULL.to_be_bytes());
    Ok(out)
}

/// Checks that `public` is exactly a sealed data object of the given kind;
/// the policy digest is only checked for its size.
pub(super) fn check_sealed_public(public: &[u8], auth: bool, policy: bool) -> Option<()> {
    let mut r = Reader::new(public);
    let head = r.take(8)?;
    let digest = r.sized(DIGEST_LEN)?;
    let len = head.len() + 2 + digest.len() + 2;
    r.u16()?;
    (r.sized(DIGEST_LEN)?.len() == DIGEST_LEN).then_some(())?;
    r.finish()?;
    (digest.len() == if policy { DIGEST_LEN } else { 0 }).then_some(())?;
    let want = sealed_public_prefix(auth, policy.then_some(digest)).ok()?;
    (public.get(..len)? == want).then_some(())
}

/// `TPML_PCR_SELECTION` with the SHA-256 bank only.
pub(super) fn pcr_list(pcrs: PcrSelection) -> [u8; 10] {
    let [a, b, c] = pcrs.to_bytes();
    let [h, l] = ALG_SHA256.to_be_bytes();
    [0, 0, 0, 1, h, l, 3, a, b, c]
}

/// Parsed answer of `TPM2_PCR_Read`: update counter, PCRs really read and
/// their values, in increasing PCR order.
pub(super) fn parse_pcr_read(params: &[u8]) -> Option<(u32, u32, Vec<[u8; DIGEST_LEN]>)> {
    let mut r = Reader::new(params);
    let counter = r.u32()?;
    let mut read = 0;
    // At most the one selection asked for; an absent bank gives an empty
    // list or an empty bitmap.
    match r.u32()? {
        0 => {}
        1 => {
            (r.u16()? == ALG_SHA256).then_some(())?;
            let bitmap = r.take(usize::from(r.clone().u8()?).checked_add(1)?)?;
            for (i, b) in bitmap.iter().skip(1).enumerate() {
                match i {
                    0..=2 => read |= u32::from(*b) << (8 * i),
                    _ if *b != 0 => return None,
                    _ => {}
                }
            }
        }
        _ => return None,
    }
    let n = r.u32()?;
    if n > 8 || n != read.count_ones() {
        return None;
    }
    let mut values = Vec::with_capacity(8);
    for _ in 0..n {
        values.push(r.sized(DIGEST_LEN)?.try_into().ok()?);
    }
    r.finish()?;
    Some((counter, read, values))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hex string to bytes.
    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// `f` accepts `full` and refuses each of its truncations and one byte
    /// more.
    fn strict(full: &[u8], f: impl Fn(&[u8]) -> bool) {
        assert!(f(full));
        for n in 0..full.len() {
            assert!(!f(&full[..n]), "accepted {n} of {} bytes", full.len());
        }
        let mut long = full.to_vec();
        long.push(0);
        assert!(!f(&long));
    }

    #[test]
    fn command_header_is_exact() {
        // TPM2_FlushContext(0x80000000).
        let c = command(
            ST_NO_SESSIONS,
            cc::FLUSH_CONTEXT,
            &[&0x8000_0000u32.to_be_bytes()],
        )
        .unwrap();
        assert_eq!(c, hex("8001 0000000e 00000165 80000000"));
        assert_eq!(
            command(ST_NO_SESSIONS, 0, &[&[0; MAX_RESPONSE]]),
            Err(Error::TooLarge)
        );
        assert!(put_sized(&mut Vec::new(), &[0; 65_536]).is_err());
    }

    #[test]
    fn templates_are_exact() {
        let want = "0023 000b 00030472 0000 0006 0080 0043 0010 0003 0010 \
             0020 0000000000000000000000000000000000000000000000000000000000000000 \
             0020 0000000000000000000000000000000000000000000000000000000000000000";
        assert_eq!(primary_template().unwrap(), hex(want));
        assert_eq!(
            sealed_public_prefix(false, None).unwrap(),
            hex("0008 000b 00000452 0000 0010")
        );
        assert_eq!(
            sealed_public_prefix(true, None).unwrap(),
            hex("0008 000b 00000052 0000 0010")
        );
        let d = [0xAB; 32];
        let p = sealed_public_prefix(true, Some(&d)).unwrap();
        assert_eq!(p[..10], hex("0008 000b 00000092 0020"));
        assert_eq!(p[10..42], d);
        assert_eq!(p[42..], hex("0010"));
        assert_eq!(
            pcr_list(PcrSelection::new(&[0, 7, 8, 23]).unwrap()),
            *hex("00000001 000b 03 810180")
        );
    }

    #[test]
    fn response_header_is_strict() {
        let ok = hex("8001 0000000c 00000000 abcd");
        assert_eq!(response_body(&ok, ST_NO_SESSIONS), Ok(&[0xAB, 0xCD][..]));
        assert!(response_body(&ok, ST_SESSIONS).is_err());
        strict(&ok, |d| response_body(d, ST_NO_SESSIONS).is_ok());
        assert_eq!(
            response_body(&hex("8001 0000000a 00000921"), ST_SESSIONS),
            Err(TpmError::Lockout)
        );
        // A failure with a body, a TPM 1.2 answer.
        for bad in [
            "8001 0000000b 00000921 00",
            "00c4 0000000a 0000001e",
            "8002 0000000a 00000921",
        ] {
            assert_eq!(
                response_body(&hex(bad), ST_SESSIONS),
                Err(TpmError::MalformedResponse)
            );
        }
    }

    #[test]
    fn session_response_is_strict() {
        let mut full = hex("00000003 010203 0010");
        full.extend([7; 16]);
        full.push(0x41);
        put_sized(&mut full, &[9; 32]).unwrap();
        strict(&full, |d| session_response(d).is_some());
        let s = session_response(&full).unwrap();
        assert_eq!(
            (s.params, s.nonce, s.attributes, s.hmac),
            (&[1, 2, 3][..], &[7; 16][..], 0x41, &[9; 32][..])
        );
        // Oversized parameterSize, nonce and HMAC; short nonce; no HMAC.
        for (at, v) in [(0, 0xFF), (7, 0xFF), (8, 0x21), (8, 0x0F), (26, 0xFF)] {
            let mut bad = full.clone();
            bad[at] = v;
            assert!(session_response(&bad).is_none(), "byte {at}");
        }
    }

    /// Creation data, hash and ticket of a `Create` / `CreatePrimary`.
    fn creation() -> Vec<u8> {
        let mut v = Vec::new();
        put_sized(&mut v, &[1; 40]).unwrap();
        put_sized(&mut v, &[2; 32]).unwrap();
        v.extend(hex("8021 40000001"));
        put_sized(&mut v, &[3; 32]).unwrap();
        v
    }

    #[test]
    fn primary_is_checked_against_the_template() {
        let key = crypto_core::ec::EcPrivateKey::generate(EcCurve::P256).unwrap();
        let point = key.public_key().to_sec1(false);
        let build = |prefix: &[u8], name_ok: bool| {
            let mut public = prefix.to_vec();
            put_sized(&mut public, &point[1..33]).unwrap();
            put_sized(&mut public, &point[33..]).unwrap();
            let mut name = object_name(&public).0;
            if !name_ok {
                name[33] ^= 1;
            }
            let mut v = Vec::new();
            put_sized(&mut v, &public).unwrap();
            v.extend(creation());
            put_sized(&mut v, &name).unwrap();
            v
        };
        let full = build(&PRIMARY_PREFIX, true);
        strict(&full, |d| parse_primary(d).is_some());
        assert_eq!(parse_primary(&full).unwrap().x, point[1..33]);
        assert!(parse_primary(&build(&PRIMARY_PREFIX, false)).is_none());
        for i in 0..PRIMARY_PREFIX.len() {
            let mut p = PRIMARY_PREFIX;
            p[i] ^= 1;
            assert!(parse_primary(&build(&p, true)).is_none(), "byte {i}");
        }
        // Point off the curve.
        let mut bad = full.clone();
        bad[2 + 22 + 2 + 31] ^= 1;
        assert!(parse_primary(&bad).is_none());
    }

    #[test]
    fn create_and_single_are_strict() {
        let mut full = Vec::new();
        put_sized(&mut full, b"private").unwrap();
        put_sized(&mut full, b"public").unwrap();
        full.extend(creation());
        strict(&full, |d| parse_created(d).is_some());
        assert_eq!(
            parse_created(&full),
            Some((&b"private"[..], &b"public"[..]))
        );
        let mut one = Vec::new();
        put_sized(&mut one, &[5; 32]).unwrap();
        strict(&one, |d| parse_single(d, 32).is_some());
        assert!(parse_single(&one, 31).is_none());
    }

    #[test]
    fn sealed_public_is_strict() {
        for (auth, policy) in [(false, false), (false, true), (true, false), (true, true)] {
            let digest = [0x5A; 32];
            let mut p = sealed_public_prefix(auth, policy.then_some(&digest[..])).unwrap();
            let prefix = p.len();
            put_sized(&mut p, &[0xC3; 32]).unwrap();
            strict(&p, |d| check_sealed_public(d, auth, policy).is_some());
            assert!(check_sealed_public(&p, !auth, policy).is_none());
            assert!(check_sealed_public(&p, auth, !policy).is_none());
            for i in (0..prefix).filter(|i| !(policy && (10..42).contains(i))) {
                let mut bad = p.clone();
                bad[i] ^= 1;
                assert!(check_sealed_public(&bad, auth, policy).is_none(), "{i}");
            }
        }
    }

    #[test]
    fn pcr_read_is_strict() {
        let mut full = hex("00000014 00000001 000b 03 810000 00000002");
        put_sized(&mut full, &[1; 32]).unwrap();
        put_sized(&mut full, &[2; 32]).unwrap();
        strict(&full, |d| parse_pcr_read(d).is_some());
        assert_eq!(
            parse_pcr_read(&full),
            Some((0x14, 0x81, vec![[1; 32], [2; 32]]))
        );
        // Bank absent; count above 8; count not matching the bitmap.
        assert_eq!(
            parse_pcr_read(&hex("00000014 00000000 00000000")),
            Some((0x14, 0, vec![]))
        );
        for bad in [
            "00000014 00000001 000b 03 ffff00 00000010",
            "00000014 00000001 000b 03 810000 00000001",
            "00000014 00000002 000b 03 810000 000b 03 810000 00000000",
            "00000014 00000001 0004 03 000000 00000000",
            "00000014 00000001 000b 04 00000001 00000000",
        ] {
            assert_eq!(parse_pcr_read(&hex(bad)), None, "{bad}");
        }
    }
}
