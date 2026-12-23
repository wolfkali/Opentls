//! Oracle for the independent Python reference (`tools/mathref/`,
//! `docs/specs/mathref.md`): reads requests on stdin, one per line, and
//! writes one result line per request on stdout, through the **public**
//! crypto-core API only.
//!
//! Request: `<op> <arg> <arg> …`, arguments in lowercase hex (`-` for an
//! empty byte string) except names (digest, curve, parameter set) and
//! decimal integers. Response: space-separated hex values, `ok` for a
//! successful verification, or `ERR <error>`.
//!
//! Run: `cargo run --release -p crypto-core --example mathref_oracle <
//! requests.txt` (normally driven by `scripts/verify-mathref.sh`).

use crypto_core::Error;
use crypto_core::aead::{AesGcm, AesGcmSiv, ChaCha20Poly1305};
use crypto_core::cipher::Aes;
use crypto_core::cipher::keywrap::{aes_key_wrap, aes_key_wrap_pad};
use crypto_core::curve448::{Ed448PrivateKey, Ed448PublicKey, Ed448Variant, X448PrivateKey};
use crypto_core::curve25519::{
    Ed25519PrivateKey, Ed25519PublicKey, Ed25519Variant, X25519PrivateKey,
};
use crypto_core::digest::{DigestAlgorithm, Hasher, hash};
use crypto_core::ec::{EcCurve, EcPrivateKey, EcPublicKey, EcdsaNonce};
use crypto_core::kdf::{Argon2Params, Argon2Variant, argon2, hkdf, pbkdf2_hmac};
use crypto_core::mac::HmacAny;
use crypto_core::pqc::{
    MlDsaParams, MlDsaPrivateKey, MlDsaPublicKey, MlKemDecapsKey, MlKemEncapsKey, MlKemParams,
};
use crypto_core::rsa::{PssSaltLen, RsaPrivateKey};
use std::io::{BufRead, Write};

/// Result of one request: output fields, already encoded.
type Reply = Result<Vec<String>, String>;

/// Lowercase hex encoding (`-` for an empty string).
fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".to_owned();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Hex decoding (`-` = empty).
fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s == "-" {
        return Ok(Vec::new());
    }
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {s}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            s.get(i..i + 2)
                .and_then(|d| u8::from_str_radix(d, 16).ok())
                .ok_or_else(|| format!("bad hex: {s}"))
        })
        .collect()
}

/// Request arguments with typed accessors.
struct Args<'a>(Vec<&'a str>);

impl Args<'_> {
    /// Raw argument `i`.
    fn s(&self, i: usize) -> Result<&str, String> {
        self.0
            .get(i)
            .copied()
            .ok_or_else(|| format!("missing argument {i}"))
    }
    /// Hex argument `i`.
    fn b(&self, i: usize) -> Result<Vec<u8>, String> {
        unhex(self.s(i)?)
    }
    /// Hex argument `i` as a fixed-size array.
    fn a<const N: usize>(&self, i: usize) -> Result<[u8; N], String> {
        self.b(i)?
            .try_into()
            .map_err(|_| format!("argument {i}: {N} bytes expected"))
    }
    /// Decimal argument `i`.
    fn n(&self, i: usize) -> Result<usize, String> {
        self.s(i)?
            .parse()
            .map_err(|_| format!("argument {i}: integer expected"))
    }
    /// Digest name argument `i`.
    fn d(&self, i: usize) -> Result<DigestAlgorithm, String> {
        DigestAlgorithm::from_name(self.s(i)?).map_err(e)
    }
    /// Decimal `u32` argument `i`.
    fn u(&self, i: usize) -> Result<u32, String> {
        u32::try_from(self.n(i)?).map_err(|_| format!("argument {i}: u32 expected"))
    }
    /// Argon2 variant argument `i` (`d`, `i`, `id`).
    fn argon2_variant(&self, i: usize) -> Result<Argon2Variant, String> {
        match self.s(i)? {
            "d" => Ok(Argon2Variant::Argon2d),
            "i" => Ok(Argon2Variant::Argon2i),
            "id" => Ok(Argon2Variant::Argon2id),
            o => Err(format!("unknown Argon2 variant {o}")),
        }
    }
    /// Curve name argument `i`.
    fn curve(&self, i: usize) -> Result<EcCurve, String> {
        EcCurve::from_name(self.s(i)?).map_err(e)
    }
    /// ML-KEM parameter set argument `i` (`512`, `768`, `1024`).
    fn kem(&self, i: usize) -> Result<MlKemParams, String> {
        match self.s(i)? {
            "512" => Ok(MlKemParams::MlKem512),
            "768" => Ok(MlKemParams::MlKem768),
            "1024" => Ok(MlKemParams::MlKem1024),
            o => Err(format!("unknown ML-KEM set {o}")),
        }
    }
    /// ML-DSA parameter set argument `i` (`44`, `65`, `87`).
    fn dsa(&self, i: usize) -> Result<MlDsaParams, String> {
        match self.s(i)? {
            "44" => Ok(MlDsaParams::MlDsa44),
            "65" => Ok(MlDsaParams::MlDsa65),
            "87" => Ok(MlDsaParams::MlDsa87),
            o => Err(format!("unknown ML-DSA set {o}")),
        }
    }
}

/// Error to text.
fn e(err: Error) -> String {
    format!("{err:?}")
}

/// One hex field.
fn one(b: &[u8]) -> Reply {
    Ok(vec![hex(b)])
}

/// Verification outcome.
fn verdict(r: Result<(), Error>) -> Reply {
    r.map(|()| vec!["ok".to_owned()]).map_err(e)
}

/// RSA-PSS salt length: `digest`, `max`, `auto` or a decimal length.
fn salt_len(s: &str) -> Result<PssSaltLen, String> {
    match s {
        "digest" => Ok(PssSaltLen::Digest),
        "max" => Ok(PssSaltLen::Max),
        "auto" => Ok(PssSaltLen::Auto),
        n => n
            .parse()
            .map(PssSaltLen::Len)
            .map_err(|_| format!("bad salt length {n}")),
    }
}

/// Processes one request; `rsa` is the key loaded by `rsa_load`.
fn run(op: &str, a: &Args<'_>, rsa: &mut Option<RsaPrivateKey>) -> Reply {
    match op {
        "hash" => {
            let alg = a.d(0)?;
            if alg.is_xof() {
                let mut h = Hasher::new(alg);
                h.update(&a.b(1)?);
                let mut out = vec![0u8; a.n(2)?];
                h.finalize_xof_into(&mut out).map_err(e)?;
                return one(&out);
            }
            let mut out = vec![0u8; alg.output_len()];
            hash(alg, &a.b(1)?, &mut out).map_err(e)?;
            one(&out)
        }
        "hmac" => {
            let alg = a.d(0)?;
            let mut m = HmacAny::new(alg, &a.b(1)?).map_err(e)?;
            m.update(&a.b(2)?);
            let mut out = vec![0u8; alg.output_len()];
            let n = m.finalize_into(&mut out).map_err(e)?;
            one(out.get(..n).unwrap_or(&[]))
        }
        "hkdf" => {
            let mut out = vec![0u8; a.n(4)?];
            hkdf(a.d(0)?, &a.b(1)?, &a.b(2)?, &a.b(3)?, &mut out).map_err(e)?;
            one(&out)
        }
        "pbkdf2" => {
            let mut out = vec![0u8; a.n(4)?];
            pbkdf2_hmac(a.d(0)?, &a.b(1)?, &a.b(2)?, a.n(3)? as u64, &mut out).map_err(e)?;
            one(&out)
        }
        // argon2 <d|i|id> <version> <password> <salt> <secret> <ad>
        //        <passes> <memory KiB> <lanes> <tag length> <threads>
        "argon2" => {
            let (pw, salt, secret, ad) = (a.b(2)?, a.b(3)?, a.b(4)?, a.b(5)?);
            let p = Argon2Params {
                secret: &secret,
                ad: &ad,
                version: a.u(1)?,
                iterations: a.u(6)?,
                memory_kib: a.u(7)?,
                lanes: a.u(8)?,
                threads: a.u(10)?,
                ..Argon2Params::new(a.argon2_variant(0)?, &pw, &salt)
            };
            let mut out = vec![0u8; a.n(9)?];
            argon2(&p, &mut out).map_err(e)?;
            one(&out)
        }
        "gcm_seal" => {
            let g = AesGcm::new(Aes::new(&a.b(0)?).map_err(e)?);
            let mut buf = a.b(3)?;
            let tag = g.seal_in_place(&a.b(1)?, &a.b(2)?, &mut buf).map_err(e)?;
            Ok(vec![hex(&buf), hex(&tag)])
        }
        "gcm_open" => {
            let g = AesGcm::new(Aes::new(&a.b(0)?).map_err(e)?);
            let mut buf = a.b(3)?;
            g.open_in_place(&a.b(1)?, &a.b(2)?, &mut buf, &a.b(4)?)
                .map_err(e)?;
            one(&buf)
        }
        "gcmsiv_seal" => {
            let g = AesGcmSiv::new(&a.b(0)?).map_err(e)?;
            let mut buf = a.b(3)?;
            let tag = g.seal_in_place(&a.a(1)?, &a.b(2)?, &mut buf).map_err(e)?;
            Ok(vec![hex(&buf), hex(&tag)])
        }
        "gcmsiv_open" => {
            let g = AesGcmSiv::new(&a.b(0)?).map_err(e)?;
            let mut buf = a.b(3)?;
            g.open_in_place(&a.a(1)?, &a.b(2)?, &mut buf, &a.a(4)?)
                .map_err(e)?;
            one(&buf)
        }
        "chacha_seal" => {
            let c = ChaCha20Poly1305::new(&a.a(0)?);
            let mut buf = a.b(3)?;
            let tag = c.seal_in_place(&a.a(1)?, &a.b(2)?, &mut buf).map_err(e)?;
            Ok(vec![hex(&buf), hex(&tag)])
        }
        "chacha_open" => {
            let c = ChaCha20Poly1305::new(&a.a(0)?);
            let mut buf = a.b(3)?;
            c.open_in_place(&a.a(1)?, &a.b(2)?, &mut buf, &a.a(4)?)
                .map_err(e)?;
            one(&buf)
        }
        "kw" | "kwp" => {
            let aes = Aes::new(&a.b(0)?).map_err(e)?;
            let key = a.b(1)?;
            let mut out = vec![0u8; key.len() + 16];
            let n = if op == "kw" {
                aes_key_wrap(&aes, &key, &mut out)
            } else {
                aes_key_wrap_pad(&aes, &key, &mut out)
            }
            .map_err(e)?;
            one(out.get(..n).unwrap_or(&[]))
        }
        "x25519" => {
            let k = X25519PrivateKey::from_bytes(&a.a(0)?);
            let s = k.diffie_hellman(&a.a(1)?).map_err(e)?;
            one(s.expose_secret())
        }
        "x25519_pub" => one(&X25519PrivateKey::from_bytes(&a.a(0)?).public_key()),
        "x448" => {
            let k = X448PrivateKey::from_bytes(&a.a(0)?);
            let s = k.diffie_hellman(&a.a(1)?).map_err(e)?;
            one(s.expose_secret())
        }
        "x448_pub" => one(&X448PrivateKey::from_bytes(&a.a(0)?).public_key()),
        "ed25519_pub" => one(&Ed25519PrivateKey::from_seed(&a.a(0)?)
            .public_key()
            .to_bytes()),
        "ed25519_sign" => {
            let k = Ed25519PrivateKey::from_seed(&a.a(0)?);
            one(&k.sign(&a.b(1)?, Ed25519Variant::Pure).map_err(e)?)
        }
        "ed25519_verify" => verdict(Ed25519PublicKey::from_bytes(&a.a(0)?).verify(
            &a.b(1)?,
            &a.a(2)?,
            Ed25519Variant::Pure,
        )),
        "ed448_pub" => one(&Ed448PrivateKey::from_seed(&a.a(0)?).public_key().to_bytes()),
        "ed448_sign" => {
            let k = Ed448PrivateKey::from_seed(&a.a(0)?);
            let ctx = a.b(1)?;
            one(&k.sign(&a.b(2)?, Ed448Variant::Pure(&ctx)).map_err(e)?)
        }
        "ed448_verify" => {
            let ctx = a.b(1)?;
            verdict(Ed448PublicKey::from_bytes(&a.a(0)?).verify(
                &a.b(2)?,
                &a.a(3)?,
                Ed448Variant::Pure(&ctx),
            ))
        }
        "ec_pub" => {
            let k = EcPrivateKey::from_bytes(a.curve(0)?, &a.b(1)?).map_err(e)?;
            one(&k.public_key().to_sec1(false))
        }
        "ecdsa_sign" => {
            // `ecdsa_sign <curve> <d> <digest> <hash name | random>`.
            let k = EcPrivateKey::from_bytes(a.curve(0)?, &a.b(1)?).map_err(e)?;
            let nonce = match a.s(3)? {
                "random" => EcdsaNonce::Random,
                _ => EcdsaNonce::Deterministic(a.d(3)?),
            };
            let (r, s) = k.sign(&a.b(2)?, nonce).map_err(e)?;
            Ok(vec![hex(&r), hex(&s)])
        }
        "ecdsa_verify" => {
            let q = EcPublicKey::from_sec1(a.curve(0)?, &a.b(1)?).map_err(e)?;
            verdict(q.verify(&a.b(2)?, &a.b(3)?, &a.b(4)?))
        }
        "ecdh" => {
            let c = a.curve(0)?;
            let k = EcPrivateKey::from_bytes(c, &a.b(1)?).map_err(e)?;
            let q = EcPublicKey::from_sec1(c, &a.b(2)?).map_err(e)?;
            one(k.ecdh(&q).map_err(e)?.expose_secret())
        }
        "mlkem_keygen" => {
            let k = MlKemDecapsKey::from_seed(a.kem(0)?, &a.a(1)?);
            Ok(vec![
                hex(k.encaps_key().as_bytes()),
                hex(k.to_bytes().expose_secret()),
            ])
        }
        "mlkem_encaps" => {
            let ek = MlKemEncapsKey::from_bytes(a.kem(0)?, &a.b(1)?).map_err(e)?;
            let (c, k) = ek.encapsulate_deterministic(&a.a(2)?).map_err(e)?;
            Ok(vec![hex(&c), hex(k.expose_secret())])
        }
        "mlkem_decaps" => {
            let dk = MlKemDecapsKey::from_bytes(a.kem(0)?, &a.b(1)?).map_err(e)?;
            one(dk.decapsulate(&a.b(2)?).map_err(e)?.expose_secret())
        }
        "mldsa_keygen" => {
            let k = MlDsaPrivateKey::from_seed(a.dsa(0)?, &a.a(1)?);
            Ok(vec![
                hex(k.public_key().as_bytes()),
                hex(k.to_bytes().expose_secret()),
            ])
        }
        "mldsa_sign" => {
            // `mldsa_sign <set> <xi> <ctx> <msg> <det|hedged>`.
            let k = MlDsaPrivateKey::from_seed(a.dsa(0)?, &a.a(1)?);
            let det = a.s(4)? == "det";
            one(&k.sign(&a.b(3)?, &a.b(2)?, det).map_err(e)?)
        }
        "mldsa_verify" => {
            let pk = MlDsaPublicKey::from_bytes(a.dsa(0)?, &a.b(1)?).map_err(e)?;
            verdict(pk.verify(&a.b(3)?, &a.b(2)?, &a.b(4)?))
        }
        "rsa_load" => {
            // `rsa_load <n> <e> <d> <p> <q>`.
            let k = RsaPrivateKey::from_factors(&a.b(0)?, &a.b(1)?, &a.b(2)?, &a.b(3)?, &a.b(4)?)
                .map_err(e)?;
            *rsa = Some(k);
            Ok(vec!["ok".to_owned()])
        }
        _ => run_rsa(op, a, rsa.as_ref()),
    }
}

/// RSA operations on the key loaded by `rsa_load`.
fn run_rsa(op: &str, a: &Args<'_>, rsa: Option<&RsaPrivateKey>) -> Reply {
    let k = rsa.ok_or("no RSA key loaded")?;
    let mut out = vec![0u8; k.public_key().size()];
    match op {
        "rsa_sign_pkcs1" => {
            k.sign_pkcs1v15(Some(a.d(0)?), &a.b(1)?, &mut out)
                .map_err(e)?;
            one(&out)
        }
        "rsa_verify_pkcs1" => verdict(k.public_key().verify_pkcs1v15(
            Some(a.d(0)?),
            &a.b(1)?,
            &a.b(2)?,
        )),
        "rsa_sign_pss" => {
            // `rsa_sign_pss <hash> <salt len> <digest>` (MGF1 with the same hash).
            let h = a.d(0)?;
            k.sign_pss(h, h, &a.b(2)?, salt_len(a.s(1)?)?, &mut out)
                .map_err(e)?;
            one(&out)
        }
        "rsa_verify_pss" => {
            let h = a.d(0)?;
            verdict(
                k.public_key()
                    .verify_pss(h, h, &a.b(2)?, salt_len(a.s(1)?)?, &a.b(3)?),
            )
        }
        "rsa_encrypt_oaep" => {
            let h = a.d(0)?;
            k.public_key()
                .encrypt_oaep(h, h, &a.b(1)?, &a.b(2)?, &mut out)
                .map_err(e)?;
            one(&out)
        }
        "rsa_decrypt_oaep" => {
            let h = a.d(0)?;
            let n = k
                .decrypt_oaep(h, h, &a.b(1)?, &a.b(2)?, &mut out)
                .map_err(e)?;
            one(out.get(..n).unwrap_or(&[]))
        }
        o => Err(format!("unknown operation {o}")),
    }
}

fn main() -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut rsa = None;
    for line in stdin.lock().lines() {
        let line = line?;
        let mut words = line.split_whitespace();
        let Some(op) = words.next() else {
            continue;
        };
        let args = Args(words.collect());
        match run(op, &args, &mut rsa) {
            Ok(fields) => writeln!(out, "{}", fields.join(" "))?,
            Err(msg) => writeln!(out, "ERR {msg}")?,
        }
    }
    out.flush()
}
