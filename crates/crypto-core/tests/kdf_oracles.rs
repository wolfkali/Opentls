//! Active-set KDFs (Argon2, TLS 1.3) against `openssl kdf` (OpenSSL 4.0.3):
//! same bytes on success, failure in the same cases. Plus the RFC vectors.
//! Retired KDFs are refused by name (`policy`, `docs/specs/decisions.md`
//! §1.12).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    missing_docs
)]

mod common;

use common::{hex, openssl_available, test_bytes, try_openssl};
use crypto_core::Error;
use crypto_core::digest::DigestAlgorithm as D;
use crypto_core::kdf::*;

/// One `openssl kdf` call: name, length, `-kdfopt` options.
struct Case {
    name: &'static str,
    keylen: usize,
    opts: Vec<String>,
}

impl Case {
    fn new(name: &'static str, keylen: usize) -> Self {
        Self {
            name,
            keylen,
            opts: Vec::new(),
        }
    }
    fn opt(mut self, k: &str, v: impl std::fmt::Display) -> Self {
        self.opts.push(format!("{k}:{v}"));
        self
    }
    fn hex(self, k: &str, v: &[u8]) -> Self {
        let h = hex(v);
        self.opt(&format!("hex{k}"), h)
    }

    fn run(&self) -> Option<Vec<u8>> {
        let keylen = self.keylen.to_string();
        let mut args = vec!["kdf", "-binary", "-keylen", &keylen];
        for o in &self.opts {
            args.extend(["-kdfopt", o]);
        }
        args.push(self.name);
        try_openssl(&args, b"")
    }

    /// Compares our result with OpenSSL (success/failure and bytes).
    fn check(&self, ours: Result<Vec<u8>, Error>) {
        let theirs = self.run();
        match (&ours, &theirs) {
            (Ok(a), Some(b)) => assert_eq!(hex(a), hex(b), "{} {:?}", self.name, self.opts),
            (Err(_), None) => {}
            _ => panic!(
                "{} keylen={} {:?} : nous {:?}, OpenSSL {}",
                self.name,
                self.keylen,
                self.opts,
                ours.map(|v| hex(&v)),
                if theirs.is_some() { "OK" } else { "failure" }
            ),
        }
    }
}

fn out_with(len: usize, f: impl FnOnce(&mut [u8]) -> Result<(), Error>) -> Result<Vec<u8>, Error> {
    let mut v = vec![0u8; len];
    f(&mut v).map(|()| v)
}

#[test]
fn argon2_matches_openssl() {
    if !openssl_available() {
        return;
    }
    let variants = [
        ("ARGON2D", Argon2Variant::Argon2d),
        ("ARGON2I", Argon2Variant::Argon2i),
        ("ARGON2ID", Argon2Variant::Argon2id),
    ];
    let shapes = [
        // (iter, memcost, lanes, outlen, version, with secret/ad)
        (1u32, 8u32, 1u32, 32usize, 0x13u32, false),
        (3, 32, 4, 32, 0x13, true),
        (2, 64, 2, 64, 0x10, true),
        (1, 600, 3, 100, 0x13, false),
        (4, 129, 1, 4, 0x13, true),
        (1, 31, 4, 32, 0x13, false),
        (1, 8, 1, 3, 0x13, false),
        (0, 8, 1, 32, 0x13, false),
    ];
    for (name, variant) in variants {
        for (i, &(t, m, lanes, len, version, extra)) in shapes.iter().enumerate() {
            let pw = test_bytes(i * 7, 10);
            let salt = test_bytes(8 + i, 11);
            let (secret, ad) = if extra {
                (test_bytes(8, 12), test_bytes(12, 13))
            } else {
                (Vec::new(), Vec::new())
            };
            let mut params = Argon2Params::new(variant, &pw, &salt);
            params.secret = &secret;
            params.ad = &ad;
            params.iterations = t;
            params.memory_kib = m;
            params.lanes = lanes;
            params.version = version;
            let mut case = Case::new(name, len)
                .hex("pass", &pw)
                .hex("salt", &salt)
                .opt("iter", t)
                .opt("memcost", m)
                .opt("lanes", lanes)
                .opt("version", version);
            if extra {
                case = case.hex("secret", &secret).hex("ad", &ad);
            }
            let ours = out_with(len, |o| argon2(&params, o));
            // The thread count never changes the result.
            if let Ok(ref single) = ours {
                params.threads = 4;
                assert_eq!(*single, out_with(len, |o| argon2(&params, o)).unwrap());
            }
            case.check(ours);
        }
    }
    // Salt too short.
    let params = Argon2Params::new(Argon2Variant::Argon2id, b"password", b"somesal");
    Case::new("ARGON2ID", 32)
        .opt("pass", "password")
        .opt("salt", "somesal")
        .check(out_with(32, |o| argon2(&params, o)));
    // OpenSSL defaults.
    let params = Argon2Params::new(Argon2Variant::Argon2i, b"password", b"somesalt");
    Case::new("ARGON2I", 32)
        .opt("pass", "password")
        .opt("salt", "somesalt")
        .check(out_with(32, |o| argon2(&params, o)));
}

/// RFC 9106 §5.
#[test]
fn argon2_rfc_vectors() {
    let (pw, salt, secret, ad) = ([1u8; 32], [2u8; 16], [3u8; 8], [4u8; 12]);
    for (variant, expected) in [
        (
            Argon2Variant::Argon2d,
            "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
        ),
        (
            Argon2Variant::Argon2i,
            "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8",
        ),
        (
            Argon2Variant::Argon2id,
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
        ),
    ] {
        let mut p = Argon2Params::new(variant, &pw, &salt);
        p.secret = &secret;
        p.ad = &ad;
        p.iterations = 3;
        p.memory_kib = 32;
        p.lanes = 4;
        let mut out = [0u8; 32];
        argon2(&p, &mut out).unwrap();
        assert_eq!(hex(&out), expected, "{variant:?}");
    }
}

#[test]
fn tls_kdfs_match_openssl() {
    if !openssl_available() {
        return;
    }
    for (dname, alg) in [("SHA256", D::Sha256), ("SHA384", D::Sha384)] {
        let n = alg.output_len();
        let secret = test_bytes(n, 70);
        for (label, ctx, len) in [
            (&b"key"[..], &b""[..], 16usize),
            (b"c hs traffic", b"0123456789abcdef0123456789abcdef", 48),
            (b"iv", b"", 12),
        ] {
            Case::new("TLS13-KDF", len)
                .opt("mode", "EXPAND_ONLY")
                .opt("digest", dname)
                .hex("key", &secret)
                .opt("prefix", "tls13 ")
                .hex("label", label)
                .hex("data", ctx)
                .check(out_with(len, |o| {
                    tls13_expand_label(alg, &secret, b"tls13 ", label, ctx, o)
                }));
        }
        for (salt, key) in [
            (None, None),
            (Some(test_bytes(n, 71)), Some(test_bytes(n, 72))),
            (None, Some(test_bytes(5, 73))),
        ] {
            let mut case = Case::new("TLS13-KDF", n)
                .opt("mode", "EXTRACT_ONLY")
                .opt("digest", dname)
                .opt("prefix", "tls13 ")
                .opt("label", "derived");
            if let Some(s) = &salt {
                case = case.hex("salt", s);
            }
            if let Some(k) = &key {
                case = case.hex("key", k);
            }
            case.check(out_with(n, |o| {
                tls13_extract(
                    alg,
                    salt.as_deref(),
                    key.as_deref(),
                    b"tls13 ",
                    b"derived",
                    o,
                )
                .map(|_| ())
            }));
        }
    }
}

/// TLS 1.2 PRF (hardened profile, decisions.md §1.18): OpenSSL's `TLS1-PRF`
/// takes `label ‖ seed` as the seed.
#[test]
fn tls12_prf_matches_openssl() {
    if !openssl_available() {
        return;
    }
    for (dname, alg) in [("SHA256", D::Sha256), ("SHA384", D::Sha384)] {
        for (slen, label, seedlen, len) in [
            (48usize, &b"master secret"[..], 64usize, 48usize),
            (48, b"extended master secret", 48, 48),
            (48, b"key expansion", 64, 72),
            (48, b"client finished", 32, 12),
            (1, b"x", 1, 200),
        ] {
            let secret = test_bytes(slen, 80);
            let seed = test_bytes(seedlen, 81);
            let mut full = label.to_vec();
            full.extend_from_slice(&seed);
            Case::new("TLS1-PRF", len)
                .opt("digest", dname)
                .hex("secret", &secret)
                .hex("seed", &full)
                .check(out_with(len, |o| tls12_prf(alg, &secret, label, &seed, o)));
        }
    }
}
