//! TPM 2.0 client: the few commands needed to seal and unseal a key.
//!
//! Every command that matters runs under an HMAC or policy session salted
//! by ECDH to the primary key: only the TPM holding that key can compute the
//! session key, hence authenticate its responses and read or produce the
//! encrypted parameters. A session carries SHA-256 for its HMAC and the XOR
//! parameter obfuscation (AES-CFB is an unauthenticated mode excluded by
//! decisions.md §1.12; XOR needs nothing but HMAC-SHA-256).
//!
//! Handles are scoped: [`with_primary`], [`with_session`] and
//! [`with_object`] flush theirs on every path, errors included. A handle
//! whose creation response is lost or unreadable cannot be flushed; the
//! resource manager of the kernel frees it when the device is closed.
//!
//! Validation: `swtpm_tests` (real exchanges, handle leaks, recorded
//! transcript).

use super::error::TpmError;
use super::kdf::{kdfa, kdfe, xor_obfuscate};
use super::transport::{Transport, transact};
use super::wire::{
    self, ALG_SHA256, ALG_XOR, DIGEST_LEN, PrimaryPublic, RH_NULL, RH_OWNER, Reader,
    ST_NO_SESSIONS, ST_SESSIONS, cc, put_sized, session_attr,
};
use super::{PcrSelection, PrimaryName};
use crate::Error;
use crypto_core::digest::Sha256;
use crypto_core::ec::{EcCurve, EcPrivateKey};
use crypto_core::mac::Hmac;
use crypto_core::secret::SecretBytes;

/// Unreadable response.
const MALFORMED: Error = Error::Tpm(TpmError::MalformedResponse);

/// SHA-256 of the concatenation of `parts`.
fn sha256(parts: &[&[u8]]) -> [u8; DIGEST_LEN] {
    let mut h = Sha256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// Concatenation of secret `parts`, in protected memory.
pub(super) fn concat_secret(parts: &[&[u8]]) -> SecretBytes {
    let mut out = SecretBytes::zeroed(parts.iter().map(|p| p.len()).sum());
    let bytes = parts.iter().flat_map(|p| p.iter());
    for (o, b) in out.expose_secret_mut().iter_mut().zip(bytes) {
        *o = *b;
    }
    out
}

/// `value` without its trailing zero bytes: the TPM drops them from the
/// authorization values it stores (Part 1 §19.6.4.3).
pub(super) fn trim_auth(value: &[u8]) -> &[u8] {
    let zeros = value.iter().rev().take_while(|b| **b == 0).count();
    value.get(..value.len() - zeros).unwrap_or_default()
}

/// Entity acted upon by an authorized command.
struct Target<'a> {
    /// Handle.
    handle: u32,
    /// Name: the handle itself for a hierarchy, the object name otherwise.
    name: &'a [u8],
    /// Authorization value (already trimmed).
    auth: &'a [u8],
}

/// Command run under a session.
#[derive(Default)]
struct Authorized<'a> {
    /// Command code.
    code: u32,
    /// Entity authorized by the session; `None`: the session only
    /// authenticates the exchange (audit).
    target: Option<Target<'a>>,
    /// First parameter, sent encrypted.
    secret: Option<&'a SecretBytes>,
    /// Other parameters, marshalled.
    params: &'a [u8],
    /// Ask for the first response parameter to be encrypted.
    encrypt_response: bool,
    /// Whether the response starts with a new handle.
    returns_handle: bool,
}

/// Authenticated response.
#[derive(Debug)]
struct Reply {
    /// New handle (0 when the command returns none).
    handle: u32,
    /// Response parameters.
    params: Vec<u8>,
}

/// Started session.
pub(super) struct Session {
    /// Handle.
    handle: u32,
    /// Session key (empty for an unsalted session).
    key: SecretBytes,
    /// Last nonce received from the TPM.
    nonce_tpm: Vec<u8>,
    /// Last nonce sent (older nonce of the response encryption).
    nonce_caller: [u8; DIGEST_LEN],
}

/// Session kinds (`TPM_SE`).
#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum SessionKind {
    /// Authorization by HMAC.
    Hmac = 0x00,
    /// Authorization by policy.
    Policy = 0x01,
}

/// Primary key loaded in the TPM.
pub(super) struct Primary {
    /// Handle.
    handle: u32,
    /// Public part.
    public: PrimaryPublic,
}

impl Primary {
    /// Name of the key.
    pub(super) const fn name(&self) -> &PrimaryName {
        &self.public.name
    }
}

/// Sealed object loaded in the TPM.
pub(super) struct Object {
    /// Handle.
    handle: u32,
    /// Name, computed from the public area.
    name: PrimaryName,
}

/// Runs a command without session and returns the response body.
fn plain(tpm: &mut dyn Transport, code: u32, params: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let cmd = wire::command(ST_NO_SESSIONS, code, params)?;
    let resp = transact(tpm, &cmd)?;
    Ok(wire::response_body(&resp, ST_NO_SESSIONS)?.to_vec())
}

/// `TPM2_FlushContext`.
fn flush(tpm: &mut dyn Transport, handle: u32) -> Result<(), Error> {
    let body = plain(tpm, cc::FLUSH_CONTEXT, &[&handle.to_be_bytes()])?;
    if body.is_empty() {
        Ok(())
    } else {
        Err(MALFORMED)
    }
}

/// Flushes `handle` after `result` was obtained with it. The first error
/// wins; a failed flush alone is reported, never ignored.
fn release<R>(tpm: &mut dyn Transport, handle: u32, result: Result<R, Error>) -> Result<R, Error> {
    let flushed = flush(tpm, handle);
    let value = result?;
    flushed.map(|()| value)
}

/// Reads the leading handle of a successful response.
fn split_handle(body: &[u8]) -> Result<(u32, &[u8]), Error> {
    let mut r = Reader::new(body);
    let handle = r.u32().ok_or(MALFORMED)?;
    Ok((handle, r.rest()))
}

impl Session {
    /// Runs `cmd` under the session: encrypts, authenticates, sends, then
    /// checks the response HMAC in constant time before using the response.
    fn run(&mut self, tpm: &mut dyn Transport, cmd: &Authorized<'_>) -> Result<Reply, Error> {
        let auth = cmd.target.as_ref().map_or(&[][..], |t| t.auth);
        let key = concat_secret(&[self.key.expose_secret(), auth]);
        let mut nonce = [0; DIGEST_LEN];
        crypto_core::rand::bytes(&mut nonce)?;

        // Encryption, then authentication (Part 1 §21.1).
        let mut params = Vec::new();
        let mut attributes = session_attr::CONTINUE;
        if let Some(secret) = cmd.secret {
            attributes |= session_attr::DECRYPT;
            let mut buf = secret.duplicate();
            xor_obfuscate(
                key.expose_secret(),
                &nonce,
                &self.nonce_tpm,
                buf.expose_secret_mut(),
            )?;
            put_sized(&mut params, buf.expose_secret())?;
        }
        params.extend_from_slice(cmd.params);
        if cmd.encrypt_response {
            attributes |= session_attr::ENCRYPT;
        }
        if cmd.target.is_none() {
            attributes |= session_attr::AUDIT;
        }

        let code = cmd.code.to_be_bytes();
        let name = cmd.target.as_ref().map_or(&[][..], |t| t.name);
        let cp_hash = sha256(&[&code, name, &params]);
        let hmac = Hmac::<Sha256>::mac(
            key.expose_secret(),
            &[&cp_hash[..], &nonce, &self.nonce_tpm, &[attributes]].concat(),
        );
        let mut area = self.handle.to_be_bytes().to_vec();
        put_sized(&mut area, &nonce)?;
        area.push(attributes);
        put_sized(&mut area, &hmac)?;
        let area_len = u32::try_from(area.len()).map_err(|_| Error::TooLarge)?;
        let handle = cmd.target.as_ref().map(|t| t.handle.to_be_bytes());
        let sent = wire::command(
            ST_SESSIONS,
            cmd.code,
            &[
                handle.as_ref().map_or(&[][..], |h| h),
                &area_len.to_be_bytes(),
                &area,
                &params,
            ],
        )?;

        let resp = transact(tpm, &sent)?;
        let body = wire::response_body(&resp, ST_SESSIONS)?;
        let (handle, body) = if cmd.returns_handle {
            split_handle(body)?
        } else {
            (0, body)
        };
        let reply = self
            .check(key.expose_secret(), &code, &nonce, attributes, body)
            .map(|params| Reply { handle, params });
        if reply.is_err() && cmd.returns_handle {
            // The object exists although its response is refused.
            let _ = flush(tpm, handle);
        }
        reply
    }

    /// Authenticates the response `body` and returns its parameters.
    fn check(
        &mut self,
        key: &[u8],
        code: &[u8],
        nonce: &[u8; DIGEST_LEN],
        sent_attributes: u8,
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let r = wire::session_response(body).ok_or(MALFORMED)?;
        let rp_hash = sha256(&[&0u32.to_be_bytes(), code, r.params]);
        let mut h = Hmac::<Sha256>::new(key);
        for part in [&rp_hash[..], r.nonce, nonce, &[r.attributes]] {
            h.update(part);
        }
        h.verify(r.hmac)
            .map_err(|_| TpmError::ResponseAuthentication)?;
        if r.attributes & !session_attr::AUDIT_EXCLUSIVE != sent_attributes {
            return Err(MALFORMED);
        }
        self.nonce_tpm = r.nonce.to_vec();
        self.nonce_caller = *nonce;
        Ok(r.params.to_vec())
    }
}

/// `TPM2_StartAuthSession` with SHA-256 and XOR obfuscation, unbound.
/// With `salt_key`, the session key is derived from an ephemeral ECDH to
/// that key; without, it is empty and the HMAC only proves the
/// authorization value.
fn start_session(
    tpm: &mut dyn Transport,
    salt_key: Option<&Primary>,
    kind: SessionKind,
) -> Result<Session, Error> {
    let mut nonce = [0; DIGEST_LEN];
    crypto_core::rand::bytes(&mut nonce)?;
    let mut params = Vec::new();
    params.extend_from_slice(&salt_key.map_or(RH_NULL, |p| p.handle).to_be_bytes());
    params.extend_from_slice(&RH_NULL.to_be_bytes());
    put_sized(&mut params, &nonce)?;
    let salt = if let Some(primary) = salt_key {
        let ephemeral = EcPrivateKey::generate(EcCurve::P256)?;
        let point = ephemeral.public_key().to_sec1(false);
        let mut r = Reader::new(&point);
        let (Some(4), Some(x), Some(y)) = (r.u8(), r.take(32), r.take(32)) else {
            return Err(Error::Crypto(crypto_core::Error::FaultDetected));
        };
        let mut secret = Vec::new();
        put_sized(&mut secret, x)?;
        put_sized(&mut secret, y)?;
        put_sized(&mut params, &secret)?;
        let z = ephemeral.ecdh(&primary.public.key)?;
        Some(kdfe(z.expose_secret(), b"SECRET", x, &primary.public.x))
    } else {
        put_sized(&mut params, &[])?;
        None
    };
    params.push(kind as u8);
    params.extend_from_slice(&ALG_XOR.to_be_bytes());
    params.extend_from_slice(&ALG_SHA256.to_be_bytes());
    params.extend_from_slice(&ALG_SHA256.to_be_bytes());

    let body = plain(tpm, cc::START_AUTH_SESSION, &[&params])?;
    let (handle, rest) = split_handle(&body)?;
    let session = wire::parse_single(rest, DIGEST_LEN)
        .filter(|n| n.len() == DIGEST_LEN)
        .ok_or(MALFORMED)
        .and_then(|nonce_tpm| {
            let key = if let Some(salt) = salt {
                let mut key = SecretBytes::zeroed(DIGEST_LEN);
                kdfa(
                    salt.expose_secret(),
                    b"ATH",
                    nonce_tpm,
                    &nonce,
                    key.expose_secret_mut(),
                )?;
                key
            } else {
                SecretBytes::zeroed(0)
            };
            Ok(Session {
                handle,
                key,
                nonce_tpm: nonce_tpm.to_vec(),
                nonce_caller: nonce,
            })
        });
    if session.is_err() {
        let _ = flush(tpm, handle);
    }
    session
}

/// Runs `f` with a session salted by `primary`, then flushes the session.
pub(super) fn with_session<R>(
    tpm: &mut dyn Transport,
    primary: &Primary,
    kind: SessionKind,
    f: impl FnOnce(&mut dyn Transport, &mut Session) -> Result<R, Error>,
) -> Result<R, Error> {
    let mut session = start_session(tpm, Some(primary), kind)?;
    let result = f(tpm, &mut session);
    release(tpm, session.handle, result)
}

/// `TPM2_CreatePrimary` under the owner hierarchy, authorized by
/// `owner_auth` through an HMAC session, so that the value does not cross
/// the bus. No salt is possible yet: a weak owner authorization value could
/// be searched offline from a recorded exchange.
fn create_primary(tpm: &mut dyn Transport, owner_auth: &[u8]) -> Result<Primary, Error> {
    let mut params = Vec::new();
    put_sized(&mut params, &[0; 4])?; // inSensitive: no authorization, no data
    put_sized(&mut params, &wire::primary_template()?)?;
    params.extend_from_slice(&[0; 2 + 4]); // outsideInfo, creationPCR: empty
    let mut session = start_session(tpm, None, SessionKind::Hmac)?;
    let reply = session.run(
        tpm,
        &Authorized {
            code: cc::CREATE_PRIMARY,
            target: Some(Target {
                handle: RH_OWNER,
                name: &RH_OWNER.to_be_bytes(),
                auth: trim_auth(owner_auth),
            }),
            params: &params,
            returns_handle: true,
            ..Authorized::default()
        },
    );
    let flushed = flush(tpm, session.handle);
    let reply = reply.map_err(|e| match e {
        Error::Tpm(TpmError::AuthFailed) => TpmError::OwnerAuthFailed.into(),
        e => e,
    })?;
    let public = flushed.and_then(|()| wire::parse_primary(&reply.params).ok_or(MALFORMED));
    match public {
        Ok(public) => Ok(Primary {
            handle: reply.handle,
            public,
        }),
        Err(e) => {
            let _ = flush(tpm, reply.handle);
            Err(e)
        }
    }
}

/// Runs `f` with the primary key, then flushes the key. When `expected` is
/// given, any other key is refused before anything is sent to it.
pub(super) fn with_primary<R>(
    tpm: &mut dyn Transport,
    owner_auth: &[u8],
    expected: Option<&PrimaryName>,
    f: impl FnOnce(&mut dyn Transport, &Primary) -> Result<R, Error>,
) -> Result<R, Error> {
    let primary = create_primary(tpm, owner_auth)?;
    let result = if expected.is_some_and(|e| e != primary.name()) {
        Err(TpmError::WrongTpm.into())
    } else {
        f(tpm, &primary)
    };
    release(tpm, primary.handle, result)
}

/// The primary as target of a command (its authorization value is empty).
const fn parent(primary: &Primary) -> Target<'_> {
    Target {
        handle: primary.handle,
        name: &primary.public.name.0,
        auth: &[],
    }
}

/// `TPM2_PCR_Read`, repeated until every PCR of `pcrs` is read, in a session
/// that authenticates the values. Returns the digest of their concatenation.
pub(super) fn read_pcrs(
    tpm: &mut dyn Transport,
    session: &mut Session,
    pcrs: PcrSelection,
) -> Result<[u8; DIGEST_LEN], Error> {
    let mut left = pcrs.0;
    let mut counter = None;
    let mut hash = Sha256::default();
    while left != 0 {
        let reply = session.run(
            tpm,
            &Authorized {
                code: cc::PCR_READ,
                params: &wire::pcr_list(PcrSelection(left)),
                ..Authorized::default()
            },
        )?;
        let (count, read, values) = wire::parse_pcr_read(&reply.params).ok_or(MALFORMED)?;
        if read == 0 {
            return Err(TpmError::PcrUnavailable.into());
        }
        // Only the lowest remaining PCRs keep the concatenation in order.
        let below = u32::MAX.checked_shr(read.leading_zeros()).unwrap_or(0);
        if left & below != read {
            return Err(MALFORMED);
        }
        // A PCR extended between two reads: no consistent set of values.
        if *counter.get_or_insert(count) != count {
            return Err(TpmError::Busy.into());
        }
        for v in &values {
            hash.update(v);
        }
        left &= !read;
    }
    Ok(hash.finalize())
}

/// Policy digest of [`run_policy`] for the PCR digest `pcr_digest` (Part 3
/// §23.7 and §23.17).
pub(super) fn policy_digest(
    pcrs: PcrSelection,
    pcr_digest: &[u8; DIGEST_LEN],
    auth: bool,
) -> [u8; DIGEST_LEN] {
    let code = cc::POLICY_PCR.to_be_bytes();
    let d = sha256(&[&[0; DIGEST_LEN], &code, &wire::pcr_list(pcrs), pcr_digest]);
    if auth {
        sha256(&[&d, &cc::POLICY_AUTH_VALUE.to_be_bytes()])
    } else {
        d
    }
}

/// Satisfies the policy with the current PCR values: `TPM2_PolicyPCR`, then
/// `TPM2_PolicyAuthValue` if there is an authorization value. A change of
/// these commands on the bus only makes the policy fail.
pub(super) fn run_policy(
    tpm: &mut dyn Transport,
    session: &Session,
    pcrs: PcrSelection,
    auth: bool,
) -> Result<(), Error> {
    let handle = session.handle.to_be_bytes();
    // Empty pcrDigest: the TPM uses its current values.
    let mut body = plain(
        tpm,
        cc::POLICY_PCR,
        &[&handle, &[0, 0], &wire::pcr_list(pcrs)],
    )?;
    if auth {
        body.extend(plain(tpm, cc::POLICY_AUTH_VALUE, &[&handle])?);
    }
    if body.is_empty() {
        Ok(())
    } else {
        Err(MALFORMED)
    }
}

/// `TPM2_Create` of a data object holding `data`, with the public area
/// prefix `public` ([`wire::sealed_public_prefix`]). `data` and `auth`
/// travel encrypted. Returns the private and public areas.
pub(super) fn create_sealed(
    tpm: &mut dyn Transport,
    session: &mut Session,
    primary: &Primary,
    public: &[u8],
    auth: &[u8],
    data: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let len = |b: &[u8]| {
        u16::try_from(b.len())
            .map(u16::to_be_bytes)
            .map_err(|_| Error::TooLarge)
    };
    let sensitive = concat_secret(&[&len(auth)?, auth, &len(data)?, data]);
    let mut template = public.to_vec();
    put_sized(&mut template, &[])?; // unique
    let mut params = Vec::new();
    put_sized(&mut params, &template)?;
    params.extend_from_slice(&[0; 2 + 4]); // outsideInfo, creationPCR: empty
    let reply = session.run(
        tpm,
        &Authorized {
            code: cc::CREATE,
            target: Some(parent(primary)),
            secret: Some(&sensitive),
            params: &params,
            ..Authorized::default()
        },
    )?;
    let (private, public) = wire::parse_created(&reply.params).ok_or(MALFORMED)?;
    Ok((private.to_vec(), public.to_vec()))
}

/// `TPM2_Load`, then `f` with the object, then flush of the object.
pub(super) fn with_object<R>(
    tpm: &mut dyn Transport,
    session: &mut Session,
    primary: &Primary,
    private: &[u8],
    public: &[u8],
    f: impl FnOnce(&mut dyn Transport, &mut Session, &Object) -> Result<R, Error>,
) -> Result<R, Error> {
    let mut params = Vec::new();
    put_sized(&mut params, private)?;
    put_sized(&mut params, public)?;
    let reply = session.run(
        tpm,
        &Authorized {
            code: cc::LOAD,
            target: Some(parent(primary)),
            params: &params,
            returns_handle: true,
            ..Authorized::default()
        },
    )?;
    let object = Object {
        handle: reply.handle,
        name: wire::object_name(public),
    };
    // The handle is not covered by the HMAC; the name is, and the next
    // command on the object binds the handle to it (cpHash).
    let result = if wire::parse_single(&reply.params, super::NAME_LEN) == Some(&object.name.0) {
        f(tpm, session, &object)
    } else {
        Err(MALFORMED)
    };
    release(tpm, object.handle, result)
}

/// `TPM2_Unseal`: the data comes back encrypted for `session`, and only
/// leaves this function decrypted into protected memory.
pub(super) fn unseal(
    tpm: &mut dyn Transport,
    session: &mut Session,
    object: &Object,
    auth: &[u8],
) -> Result<SecretBytes, Error> {
    let reply = session.run(
        tpm,
        &Authorized {
            code: cc::UNSEAL,
            target: Some(Target {
                handle: object.handle,
                name: &object.name.0,
                auth,
            }),
            encrypt_response: true,
            ..Authorized::default()
        },
    )?;
    let data = wire::parse_single(&reply.params, DIGEST_LEN).ok_or(MALFORMED)?;
    let mut out = SecretBytes::from_slice(data);
    let key = concat_secret(&[session.key.expose_secret(), auth]);
    xor_obfuscate(
        key.expose_secret(),
        &session.nonce_tpm,
        &session.nonce_caller,
        out.expose_secret_mut(),
    )?;
    Ok(out)
}
