//! Encrypted Client Hello (RFC 9849; implemented from draft-ietf-tls-esni-25,
//! the OpenSSL 4.0 profile; decisions.md §1.20): configurations, HPKE
//! encryption of the `ClientHelloInner`, acceptance confirmation.
//!
//! - [`EchConfigList`] / [`EchConfig`]: strict parsing (version
//!   `0xfe0d`, supported HPKE KEMs and suites only, unknown mandatory
//!   extensions refused), identical re-serialisation.
//! - [`EchKey`] (server): HPKE private key and published configuration;
//!   [`EchKey::generate`] creates one.
//! - Client: the `ClientHelloInner` (real name, ALPN…) is encoded without
//!   `legacy_session_id`, padded (§6.1.3), then sealed by HPKE into the
//!   `encrypted_client_hello` extension of a `ClientHelloOuter` that carries
//!   the public name. Associated data: the `ClientHelloOuter` with a zeroed
//!   payload (§5.2). The second `ClientHello` (after `HelloRetryRequest`)
//!   reuses the HPKE context.
//! - Acceptance (§7.2): last 8 bytes of the `ServerHello` random (or
//!   of the `HelloRetryRequest` extension) =
//!   `HKDF-Expand-Label(HKDF-Extract(0, ClientHelloInner.random), "ech
//!   accept confirmation", transcript, 8)`.
//!
//! No `ech_outer_extensions` compression when sending; accepted on
//! receipt (references checked).

use crate::Error;
use crate::alert::AlertDescription;
use crate::codec::{LenPrefix, Reader, Writer};
use crate::handshake::ext::Extensions;
use crate::handshake::msgs::ClientHello;
use crate::transcript::HashValue;
use crypto_core::digest::DigestAlgorithm;
use crypto_core::hpke::{self, Aead, Kdf, Kem, PrivateKey, Suite};
use crypto_core::secret::SecretBytes;

/// ECH configuration version (RFC 9849 §4).
pub const ECH_VERSION: u16 = 0xfe0d;

/// Type of the `encrypted_client_hello` extension.
pub const ECH_EXT: u16 = 0xfe0d;

/// Type of the `ech_outer_extensions` extension.
pub const ECH_OUTER_EXTENSIONS: u16 = 0xfd00;

/// `ECHClientHello.type`: outer.
pub const OUTER: u8 = 0;

/// `ECHClientHello.type`: inner.
pub const INNER: u8 = 1;

/// Size of the acceptance confirmation.
pub const CONFIRMATION_LEN: usize = 8;

/// Configuration decoding error.
const fn bad(reason: &'static str) -> Error {
    Error::decode(reason)
}

/// ECH configuration published by a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchConfig {
    /// Configuration identifier.
    pub config_id: u8,
    /// KEM of the public key.
    pub kem: Kem,
    /// HPKE public key.
    pub public_key: Vec<u8>,
    /// Offered HPKE suites `(KDF, AEAD)` (supported ones only).
    pub suites: Vec<(Kdf, Aead)>,
    /// Longest expected server name (padding).
    pub maximum_name_length: u8,
    /// Public name (SNI of the `ClientHelloOuter`).
    pub public_name: String,
    /// Configuration as published (complete `ECHConfig`), for
    /// the HPKE `info`.
    pub raw: Vec<u8>,
}

impl EchConfig {
    /// Reads the content of an `ECHConfig` of version `version`; `None` for
    /// an unsupported version, KEM or suites (configuration
    /// ignored), error if malformed.
    fn decode(version: u16, body: &[u8]) -> Result<Option<Self>, Error> {
        if version != ECH_VERSION {
            return Ok(None);
        }
        let mut c = Reader::new(body);
        let config_id = c.u8()?;
        let kem_id = c.u16()?;
        let public_key = c.bytes(LenPrefix::U16, 1, 0xffff)?;
        let mut cs = c.sub(LenPrefix::U16, 4, 0xfffc)?;
        let mut suites = Vec::new();
        while !cs.is_empty() {
            let kdf = Kdf::from_id(cs.u16()?);
            let aead = Aead::from_id(cs.u16()?);
            if let (Some(k), Some(a)) = (kdf, aead) {
                suites.push((k, a));
            }
        }
        let maximum_name_length = c.u8()?;
        let public_name = c.bytes(LenPrefix::U8, 1, 255)?;
        let mut exts = c.sub(LenPrefix::U16, 0, 0xffff)?;
        let mut mandatory_unknown = false;
        while !exts.is_empty() {
            let t = exts.u16()?;
            let _ = exts.bytes(LenPrefix::U16, 0, 0xffff)?;
            // High-order bit: mandatory extension (§4.2).
            mandatory_unknown |= t & 0x8000 != 0;
        }
        c.finish()?;
        if !crate::handshake::ext::is_valid_host_name(public_name) {
            return Err(bad("ECHConfig: invalid public name"));
        }
        let Some(kem) = Kem::from_id(kem_id) else {
            return Ok(None);
        };
        if suites.is_empty() || mandatory_unknown || public_key.len() != kem.enc_len() {
            return Ok(None);
        }
        let mut raw = Vec::with_capacity(4 + body.len());
        raw.extend_from_slice(&version.to_be_bytes());
        raw.extend_from_slice(
            &u16::try_from(body.len())
                .map_err(|_| bad("ECHConfig too long"))?
                .to_be_bytes(),
        );
        raw.extend_from_slice(body);
        Ok(Some(Self {
            config_id,
            kem,
            public_key: public_key.to_vec(),
            suites,
            maximum_name_length,
            public_name: core::str::from_utf8(public_name)
                .map_err(|_| bad("ECHConfig : nom public"))?
                .to_owned(),
            raw,
        }))
    }

    /// Encodes the `ECHConfig` (version, length, content).
    ///
    /// # Errors
    ///
    /// Field too long.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.u16(ECH_VERSION);
        w.nested(LenPrefix::U16, |w| {
            w.u8(self.config_id);
            w.u16(self.kem.id());
            w.vec(LenPrefix::U16, &self.public_key)?;
            w.nested(LenPrefix::U16, |w| {
                for (k, a) in &self.suites {
                    w.u16(k.id());
                    w.u16(a.id());
                }
                Ok(())
            })?;
            w.u8(self.maximum_name_length);
            w.vec(LenPrefix::U8, self.public_name.as_bytes())?;
            w.vec(LenPrefix::U16, &[])
        })?;
        Ok(out)
    }

    /// Suites as published (KDF and AEAD identifiers, supported
    /// or not) and number of extensions, read back from the published form
    /// (display, `OSSL_ECHSTORE_get1_info`).
    #[must_use]
    pub fn published_suites_and_extensions(&self) -> (Vec<(u16, u16)>, usize) {
        let parse = || -> Result<(Vec<(u16, u16)>, usize), Error> {
            let mut r = Reader::new(&self.raw);
            let _version = r.u16()?;
            let mut c = r.sub(LenPrefix::U16, 0, 0xffff)?;
            let _id = c.u8()?;
            let _kem = c.u16()?;
            let _pk = c.bytes(LenPrefix::U16, 1, 0xffff)?;
            let mut cs = c.sub(LenPrefix::U16, 4, 0xfffc)?;
            let mut suites = Vec::new();
            while !cs.is_empty() {
                suites.push((cs.u16()?, cs.u16()?));
            }
            let _max = c.u8()?;
            let _name = c.bytes(LenPrefix::U8, 1, 255)?;
            let mut exts = c.sub(LenPrefix::U16, 0, 0xffff)?;
            let mut n = 0;
            while !exts.is_empty() {
                let _t = exts.u16()?;
                let _ = exts.bytes(LenPrefix::U16, 0, 0xffff)?;
                n += 1;
            }
            Ok((suites, n))
        };
        parse().unwrap_or_else(|_| {
            (
                self.suites.iter().map(|(k, a)| (k.id(), a.id())).collect(),
                0,
            )
        })
    }

    /// `info` HPKE : `"tls ech" ‖ 0 ‖ ECHConfig`.
    fn hpke_info(&self) -> Vec<u8> {
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&self.raw);
        info
    }
}

/// List of configurations (`ECHConfigList`), as published (DNS
/// `HTTPS`, `retry_configs`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EchConfigList {
    /// Supported configurations, in list order.
    pub configs: Vec<EchConfig>,
}

impl EchConfigList {
    /// Reads an `ECHConfigList`; unsupported configurations
    /// are ignored.
    ///
    /// # Errors
    ///
    /// Malformed list.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(data);
        let list = r.bytes(LenPrefix::U16, 1, 0xffff)?;
        r.finish()?;
        let mut l = Reader::new(list);
        let mut configs = Vec::new();
        while !l.is_empty() {
            let version = l.u16()?;
            let body = l.bytes(LenPrefix::U16, 0, 0xffff)?;
            if let Some(c) = EchConfig::decode(version, body)? {
                configs.push(c);
            }
        }
        Ok(Self { configs })
    }

    /// Encodes the list.
    ///
    /// # Errors
    ///
    /// List too long.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        Writer::new(&mut out).nested(LenPrefix::U16, |w| {
            for c in &self.configs {
                w.bytes(&c.raw);
            }
            Ok(())
        })?;
        Ok(out)
    }
}

/// A server's ECH key: published configuration and HPKE private key.
pub struct EchKey {
    /// Configuration (with its published form).
    pub config: EchConfig,
    /// HPKE private key.
    key: PrivateKey,
    /// Published in the `retry_configs` on refusal.
    pub retry: bool,
}

impl core::fmt::Debug for EchKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EchKey")
            .field("config_id", &self.config.config_id)
            .field("public_name", &self.config.public_name)
            .finish_non_exhaustive()
    }
}

impl EchKey {
    /// New key: X25519, HKDF-SHA256 suites with AES-128-GCM and
    /// ChaCha20-Poly1305, public name `public_name`.
    ///
    /// # Errors
    ///
    /// Invalid public name, random generator unavailable.
    pub fn generate(config_id: u8, public_name: &str) -> Result<Self, Error> {
        let key = PrivateKey::generate(Kem::X25519Sha256)?;
        Self::from_private(
            config_id,
            key,
            public_name,
            &[
                (Kdf::HkdfSha256, Aead::Aes128Gcm),
                (Kdf::HkdfSha256, Aead::ChaCha20Poly1305),
            ],
        )
    }

    /// New key for a chosen KEM and HPKE suite, with an advertised maximum
    /// name length (`OSSL_ECHSTORE_new_config`); KEM
    /// X25519 or P-256 (bounded HPKE, decisions.md §1.20).
    ///
    /// # Errors
    ///
    /// Invalid public name, random generator unavailable.
    pub fn generate_with(
        config_id: u8,
        public_name: &str,
        kem: Kem,
        suite: (Kdf, Aead),
        maximum_name_length: u8,
    ) -> Result<Self, Error> {
        let key = PrivateKey::generate(kem)?;
        let mut k = Self::from_private(config_id, key, public_name, &[suite])?;
        k.config.maximum_name_length = maximum_name_length;
        k.config.raw = k.config.encode()?;
        Ok(k)
    }

    /// Serialised HPKE private key (32 bytes).
    #[must_use]
    pub fn private_bytes(&self) -> SecretBytes {
        self.key.to_bytes()
    }

    /// PEM in the `openssl ech` format: `PRIVATE KEY` (PKCS#8) then
    /// `ECHCONFIG` (`ECHConfigList` of this configuration), in protected
    /// memory.
    ///
    /// # Errors
    ///
    /// Encoding impossible.
    pub fn to_pem(&self) -> Result<SecretBytes, Error> {
        use crypto_core::curve25519::X25519PrivateKey;
        use crypto_core::ec::{EcCurve, EcPrivateKey};
        use formats_store::key::PrivateKey as AnyKey;
        let bad = |_| Error::InvalidConfig("ECH: PEM encoding impossible");
        let sk = self.key.to_bytes();
        let any = match self.key.kem() {
            Kem::X25519Sha256 => {
                let k = <&[u8; 32]>::try_from(sk.expose_secret())
                    .map_err(|_| Error::internal("X25519 key"))?;
                AnyKey::X25519(Box::new(X25519PrivateKey::from_bytes(k)))
            }
            Kem::P256Sha256 => AnyKey::Ec(
                EcPrivateKey::from_bytes(EcCurve::P256, sk.expose_secret())
                    .map_err(|_| Error::internal("P-256 key"))?,
            ),
        };
        let key_pem = any.to_pem().map_err(bad)?;
        // Label unknown to formats-store: written through the cautious
        // (secret) path, the content is public.
        let list =
            formats_store::pem::encode_secret("ECHCONFIG", &self.config_list()?).map_err(bad)?;
        let list = list.expose_secret();
        let mut out = SecretBytes::zeroed(key_pem.expose_secret().len() + list.len());
        let (a, b) = out
            .expose_secret_mut()
            .split_at_mut(key_pem.expose_secret().len());
        a.copy_from_slice(key_pem.expose_secret());
        b.copy_from_slice(list);
        Ok(out)
    }

    /// Key from an HPKE private key.
    fn from_private(
        config_id: u8,
        key: PrivateKey,
        public_name: &str,
        suites: &[(Kdf, Aead)],
    ) -> Result<Self, Error> {
        if !crate::handshake::ext::is_valid_host_name(public_name.as_bytes()) {
            return Err(Error::InvalidConfig("ECH: invalid public name"));
        }
        let mut config = EchConfig {
            config_id,
            kem: key.kem(),
            public_key: key.public_key(),
            suites: suites.to_vec(),
            maximum_name_length: 0,
            public_name: public_name.to_owned(),
            raw: Vec::new(),
        };
        config.raw = config.encode()?;
        Ok(Self {
            config,
            key,
            retry: true,
        })
    }

    /// Key from its serialised private key (32 bytes, X25519 or P-256)
    /// and its published configuration (`ECHConfigList` of a single
    /// configuration, like `openssl ech`).
    ///
    /// # Errors
    ///
    /// Configuration absent or unsupported, private key that does not
    /// match the public key.
    pub fn from_parts(private: &[u8], config_list: &[u8]) -> Result<Self, Error> {
        let list = EchConfigList::decode(config_list)?;
        let config = list
            .configs
            .into_iter()
            .next()
            .ok_or(Error::InvalidConfig("ECH: unsupported configuration"))?;
        let key = PrivateKey::from_bytes(config.kem, private)
            .map_err(|_| Error::InvalidConfig("ECH: invalid private key"))?;
        if key.public_key() != config.public_key {
            return Err(Error::InvalidConfig(
                "ECH: private key unrelated to the configuration",
            ));
        }
        Ok(Self {
            config,
            key,
            retry: true,
        })
    }

    /// Key in the `openssl ech` PEM format: `PRIVATE KEY` (PKCS#8, X25519
    /// or P-256) followed by `ECHCONFIG` (`ECHConfigList` of one configuration).
    ///
    /// # Errors
    ///
    /// Invalid PEM, missing block, key of another type, configuration
    /// unsupported or unrelated to the key.
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        use formats_store::key::PrivateKey as AnyKey;
        let bad = |_| Error::InvalidConfig("ECH: invalid PEM");
        let (mut private, mut list) = (None, None);
        for block in formats_store::pem::iter(pem) {
            let block = block.map_err(bad)?;
            match block.label().as_str() {
                "PRIVATE KEY" => {
                    let der = block.decode_secret().map_err(bad)?;
                    let info = formats_store::pkcs8::PrivateKeyInfo::parse(der.expose_secret())
                        .map_err(bad)?;
                    private = Some(match AnyKey::from_pkcs8(&info).map_err(bad)? {
                        AnyKey::X25519(k) => SecretBytes::from_slice(k.to_bytes().expose_secret()),
                        AnyKey::Ec(k) => k.d(),
                        _ => {
                            return Err(Error::InvalidConfig("ECH: unsupported key type"));
                        }
                    });
                }
                // Label unknown to formats-store: read through the
                // cautious (secret) path, the content is public.
                "ECHCONFIG" => {
                    list = Some(block.decode_secret().map_err(bad)?.expose_secret().to_vec())
                }
                _ => {}
            }
        }
        match (private, list) {
            (Some(k), Some(l)) => Self::from_parts(k.expose_secret(), &l),
            _ => Err(Error::InvalidConfig(
                "ECH: PRIVATE KEY or ECHCONFIG missing",
            )),
        }
    }

    /// List of a single configuration (to publish).
    ///
    /// # Errors
    ///
    /// Encoding impossible.
    pub fn config_list(&self) -> Result<Vec<u8>, Error> {
        EchConfigList {
            configs: vec![self.config.clone()],
        }
        .encode()
    }
}

/// `encrypted_client_hello` extension of a `ClientHelloOuter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OuterExt<'a> {
    /// HPKE suite.
    pub kdf: u16,
    /// AEAD HPKE.
    pub aead: u16,
    /// Configuration identifier.
    pub config_id: u8,
    /// Encapsulated key (empty in the second `ClientHello`).
    pub enc: &'a [u8],
    /// Encrypted payload.
    pub payload: &'a [u8],
}

impl<'a> OuterExt<'a> {
    /// Reads the extension; `None` for the inner type.
    ///
    /// # Errors
    ///
    /// Malformed extension.
    pub fn decode(data: &'a [u8]) -> Result<Option<Self>, Error> {
        let mut r = Reader::new(data);
        match r.u8()? {
            OUTER => {}
            INNER => {
                r.finish()?;
                return Ok(None);
            }
            _ => return Err(Error::illegal("unknown ECHClientHello type")),
        }
        let kdf = r.u16()?;
        let aead = r.u16()?;
        let config_id = r.u8()?;
        let enc = r.bytes(LenPrefix::U16, 0, 0xffff)?;
        let payload = r.bytes(LenPrefix::U16, 1, 0xffff)?;
        r.finish()?;
        Ok(Some(Self {
            kdf,
            aead,
            config_id,
            enc,
            payload,
        }))
    }

    /// Encodes the extension.
    ///
    /// # Errors
    ///
    /// Field too long.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.u8(OUTER);
        w.u16(self.kdf);
        w.u16(self.aead);
        w.u8(self.config_id);
        w.vec(LenPrefix::U16, self.enc)?;
        w.vec(LenPrefix::U16, self.payload)
    }
}

/// Client ECH context: chosen configuration and HPKE context.
pub(crate) struct ClientEch {
    /// Chosen configuration.
    pub(crate) config: EchConfig,
    /// Chosen HPKE suite.
    pub(crate) suite: Suite,
    /// Sending HPKE context.
    pub(crate) ctx: hpke::Context,
    /// Encapsulated key (first `ClientHello`).
    pub(crate) enc: Vec<u8>,
}

impl ClientEch {
    /// Context for the first usable configuration of `list`.
    pub(crate) fn new(list: &EchConfigList) -> Result<Option<Self>, Error> {
        let Some((config, (kdf, aead))) = list
            .configs
            .iter()
            .find_map(|c| c.suites.first().map(|s| (c.clone(), *s)))
        else {
            return Ok(None);
        };
        let suite = Suite {
            kem: config.kem,
            kdf,
            aead,
        };
        let (enc, ctx) = hpke::setup_base_sender(suite, &config.public_key, &config.hpke_info())?;
        Ok(Some(Self {
            config,
            suite,
            ctx,
            enc,
        }))
    }
}

/// Padding size of the `EncodedClientHelloInner` of `len` bytes
/// whose SNI is `sni_len` bytes (§6.1.3).
pub(crate) fn padding_len(len: usize, sni_len: Option<usize>, max_name: u8) -> usize {
    let max = usize::from(max_name);
    let mut pad = match sni_len {
        Some(d) => max.saturating_sub(d),
        None => max + 9,
    };
    let total = len + pad;
    pad += 31 - (total.saturating_sub(1) % 32);
    pad
}

/// Acceptance confirmation (§7.2): `label` = `ech accept
/// confirmation` or `hrr ech accept confirmation`.
pub(crate) fn confirmation(
    alg: DigestAlgorithm,
    inner_random: &[u8; 32],
    label: &[u8],
    transcript: &HashValue,
) -> Result<[u8; CONFIRMATION_LEN], Error> {
    let mut prk = SecretBytes::zeroed(alg.output_len());
    let zeros = vec![0u8; alg.output_len()];
    crypto_core::kdf::hkdf_extract(alg, &zeros, inner_random, prk.expose_secret_mut())?;
    let mut out = [0u8; CONFIRMATION_LEN];
    crypto_core::kdf::tls13_expand_label(
        alg,
        prk.expose_secret(),
        b"tls13 ",
        label,
        transcript.as_slice(),
        &mut out,
    )?;
    Ok(out)
}

/// ECH outcome of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EchStatus {
    /// ECH not offered.
    #[default]
    NotOffered,
    /// Client: dummy extension sent (GREASE).
    Grease,
    /// Accepted: the handshake is over the `ClientHelloInner`.
    Accepted,
    /// Refused: handshake over the `ClientHelloOuter` (public name);
    /// the client then fails with `ech_required` after authenticating
    /// the public name.
    Rejected,
    /// Client: ECH offered, the server's `ServerHello` (acceptance
    /// confirmation or refusal) not processed yet.
    Offered,
}

/// ECH context accepted by the server (possible second `ClientHello`).
pub(crate) struct ServerEch {
    /// Receiving HPKE context.
    pub(crate) ctx: hpke::Context,
    /// Configuration identifier.
    pub(crate) config_id: u8,
    /// HPKE suite.
    pub(crate) suite: Suite,
    /// `ClientHelloInner` random (confirmation).
    pub(crate) inner_random: [u8; 32],
}

/// Server: decrypts the inner encoding of the extension `ext` of the
/// `ClientHelloOuter` `outer_body` (body without header) with the matching
/// key; `None`: refusal (handshake over the `ClientHelloOuter`).
pub(crate) fn server_open(
    keys: &[std::sync::Arc<EchKey>],
    ext: &OuterExt<'_>,
    outer_body: &[u8],
) -> Option<(Vec<u8>, hpke::Context, u8, Suite)> {
    let aad = zero_payload(outer_body, ext.payload)?;
    let kdf = Kdf::from_id(ext.kdf)?;
    let aead = Aead::from_id(ext.aead)?;
    for k in keys {
        let c = &k.config;
        if c.config_id != ext.config_id || !c.suites.contains(&(kdf, aead)) {
            continue;
        }
        let suite = Suite {
            kem: c.kem,
            kdf,
            aead,
        };
        let Ok(mut ctx) = hpke::setup_base_receiver(suite, ext.enc, &k.key, &c.hpke_info()) else {
            continue;
        };
        if let Ok(p) = ctx.open(&aad, ext.payload) {
            return Some((p, ctx, c.config_id, suite));
        }
    }
    None
}

/// Copy of `body` where the sub-slice `payload` (which must be part of it)
/// is replaced by zeros (`ClientHelloOuterAAD`).
pub(crate) fn zero_payload(body: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    let base = body.as_ptr() as usize;
    let p = payload.as_ptr() as usize;
    let off = p.checked_sub(base)?;
    let end = off.checked_add(payload.len())?;
    if end > body.len() {
        return None;
    }
    let mut aad = body.to_vec();
    aad.get_mut(off..end)?.fill(0);
    Some(aad)
}

/// `ech_required` error (client-side refusal after the handshake).
pub(crate) const fn ech_required() -> Error {
    Error::protocol(AlertDescription::EchRequired, "ECH refused by the server")
}

/// Length of the `ClientHello` body at the start of `buf` (followed by
/// padding).
fn client_hello_len(buf: &[u8]) -> Option<usize> {
    let mut at: usize = 2 + 32;
    let skip = |n: usize, at: &mut usize| -> Option<()> {
        let len = buf
            .get(*at..at.checked_add(n)?)?
            .iter()
            .fold(0usize, |a, b| (a << 8) | usize::from(*b));
        *at = at.checked_add(n)?.checked_add(len)?;
        Some(())
    };
    skip(1, &mut at)?;
    skip(2, &mut at)?;
    skip(1, &mut at)?;
    skip(2, &mut at)?;
    (at <= buf.len()).then_some(at)
}

/// Client: `EncodedClientHelloInner` of the message `inner` (with header):
/// body without `legacy_session_id`, padded (§5.1, §6.1.3).
pub(crate) fn encode_inner(
    inner: &[u8],
    sni_len: Option<usize>,
    max_name: u8,
) -> Result<Vec<u8>, Error> {
    let body = inner.get(4..).ok_or(Error::internal("ClientHelloInner"))?;
    let mut ch = ClientHello::decode(body)?;
    ch.session_id = &[];
    let mut msg = Vec::new();
    ch.encode(&mut msg)?;
    let mut out = msg.get(4..).unwrap_or_default().to_vec();
    let pad = padding_len(out.len(), sni_len, max_name);
    out.resize(out.len() + pad, 0);
    Ok(out)
}

/// Server: complete `ClientHelloInner` (message with header) from
/// the decrypted encoding `encoded` and the `ClientHelloOuter` `outer`:
/// `legacy_session_id` taken over, `ech_outer_extensions` expanded, zero
/// padding, inner `encrypted_client_hello` extension and TLS 1.3 in
/// `supported_versions` required (§7.1).
///
/// # Errors
///
/// `illegal_parameter` for an incorrect encoding.
pub(crate) fn decode_inner(encoded: &[u8], outer: &ClientHello<'_>) -> Result<Vec<u8>, Error> {
    let bad = || Error::illegal("malformed ClientHelloInner");
    let n = client_hello_len(encoded).ok_or_else(bad)?;
    let (body, pad) = encoded.split_at(n);
    if pad.iter().any(|&b| b != 0) {
        return Err(bad());
    }
    let inner = ClientHello::decode(body).map_err(|_| bad())?;
    if !inner.session_id.is_empty() {
        return Err(bad());
    }
    match inner.extensions.get(ECH_EXT) {
        Some([INNER]) => {}
        _ => return Err(bad()),
    }
    let mut ext = Extensions::new();
    for t in inner.extensions.types() {
        let data = inner.extensions.get(t).unwrap_or_default();
        if t == ECH_OUTER_EXTENSIONS {
            let mut r = Reader::new(data);
            let mut list = r.sub(LenPrefix::U8, 2, 254).map_err(|_| bad())?;
            r.finish().map_err(|_| bad())?;
            while !list.is_empty() {
                let ot = list.u16().map_err(|_| bad())?;
                if ot == ECH_EXT || inner.extensions.contains(ot) {
                    return Err(bad());
                }
                let od = outer.extensions.get(ot).ok_or_else(bad)?;
                ext.push_with(ot, |w| {
                    w.bytes(od);
                    Ok(())
                })?;
            }
        } else {
            ext.push_with(t, |w| {
                w.bytes(data);
                Ok(())
            })?;
        }
    }
    // §7.1: a ClientHelloInner that does not offer TLS 1.3 (TLS 1.2 or
    // below only) is refused with illegal_parameter.
    let tls13 = ext
        .get(crate::handshake::ext::typ::SUPPORTED_VERSIONS)
        .and_then(|d| crate::handshake::ext::supported_versions_client(d).ok())
        .is_some_and(|v| v.contains(&crate::suites::ProtocolVersion::TLS13_WIRE));
    if !tls13 {
        return Err(Error::illegal("ClientHelloInner without TLS 1.3"));
    }
    let full = ClientHello {
        legacy_version: inner.legacy_version,
        random: inner.random,
        session_id: outer.session_id,
        cookie: None,
        cipher_suites: inner.cipher_suites.clone(),
        compression_methods: inner.compression_methods,
        extensions: ext,
    };
    let mut out = Vec::new();
    full.encode(&mut out)?;
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::handshake::ext::typ;

    /// Encoded `ClientHelloInner` offering `versions` (empty
    /// `legacy_session_id`, no padding).
    fn inner(versions: Option<&[u8]>) -> Vec<u8> {
        let mut e = Extensions::new();
        e.push_with(ECH_EXT, |w| {
            w.bytes(&[INNER]);
            Ok(())
        })
        .unwrap();
        if let Some(v) = versions {
            e.push_with(typ::SUPPORTED_VERSIONS, |w| w.vec(LenPrefix::U8, v))
                .unwrap();
        }
        let ch = ClientHello {
            legacy_version: 0x0303,
            random: [7; 32],
            session_id: &[],
            cookie: None,
            cipher_suites: vec![0x1301, 0xc02b],
            compression_methods: &[0],
            extensions: e,
        };
        let mut msg = Vec::new();
        ch.encode(&mut msg).unwrap();
        msg[4..].to_vec()
    }

    /// §7.1: a `ClientHelloInner` offering TLS 1.2 only (or no
    /// `supported_versions`) is refused with `illegal_parameter`.
    #[test]
    fn inner_without_tls13_is_refused() {
        let outer_body = inner(Some(&[3, 4]));
        let outer = ClientHello::decode(&outer_body).unwrap();
        assert!(decode_inner(&inner(Some(&[3, 4, 3, 3])), &outer).is_ok());
        for v in [Some(&[3u8, 3][..]), None] {
            let e = decode_inner(&inner(v), &outer).unwrap_err();
            assert_eq!(e.alert(), Some(AlertDescription::IllegalParameter));
        }
    }
}
