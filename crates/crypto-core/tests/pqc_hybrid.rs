//! Hybrid KEMs against OpenSSL 4.0 `libcrypto`, driven from Python
//! (`ctypes`): OpenSSL has no file encoder for these keys (no OID), hence an
//! interactive oracle that keeps its keys in memory.
//!
//! For each variant, in both directions:
//! - OpenSSL encapsulates to our public key, we decapsulate;
//! - OpenSSL generates a key; we encapsulate to its public key
//!   (`encoded-pub-key`) and OpenSSL decapsulates;
//! - X25519/X448 variants: the exported private key (`priv`) is imported on
//!   our side (same recomputed public key, same export), and a tampered
//!   ML-KEM part yields the same implicit-rejection secret on both sides.
//!   OpenSSL 4.0.3 does not export the private key of the EC variants
//!   (`priv` filled with zeros): that step is skipped there;
//! - invalid ephemeral key and invalid public key: refused on both sides.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::expect_used,
    missing_docs
)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use common::{hex, unhex};
use crypto_core::pqc::{HybridDecapsKey, HybridEncapsKey, HybridKemParams};

const ORACLE: &str = r#"
import ctypes, ctypes.util, sys
lc = ctypes.CDLL(ctypes.util.find_library("crypto"))
V = ctypes.c_void_p; S = ctypes.c_size_t
class P(ctypes.Structure):
    _fields_ = [("key", ctypes.c_char_p), ("data_type", ctypes.c_uint), ("data", V),
                ("data_size", S), ("return_size", S)]
def sig(n, r, a):
    f = getattr(lc, n); f.restype = r; f.argtypes = a
sig("OSSL_PARAM_construct_octet_string", P, [ctypes.c_char_p, V, S])
sig("OSSL_PARAM_construct_end", P, [])
sig("EVP_PKEY_CTX_new_from_name", V, [V, ctypes.c_char_p, ctypes.c_char_p])
sig("EVP_PKEY_CTX_new_from_pkey", V, [V, V, ctypes.c_char_p])
sig("EVP_PKEY_CTX_free", None, [V])
sig("EVP_PKEY_keygen_init", ctypes.c_int, [V])
sig("EVP_PKEY_generate", ctypes.c_int, [V, ctypes.POINTER(V)])
sig("EVP_PKEY_fromdata_init", ctypes.c_int, [V])
sig("EVP_PKEY_fromdata", ctypes.c_int, [V, ctypes.POINTER(V), ctypes.c_int, ctypes.POINTER(P)])
sig("EVP_PKEY_get_octet_string_param", ctypes.c_int, [V, ctypes.c_char_p, ctypes.c_char_p, S, ctypes.POINTER(S)])
sig("EVP_PKEY_encapsulate_init", ctypes.c_int, [V, V])
sig("EVP_PKEY_decapsulate_init", ctypes.c_int, [V, V])
sig("EVP_PKEY_encapsulate", ctypes.c_int, [V, ctypes.c_char_p, ctypes.POINTER(S), ctypes.c_char_p, ctypes.POINTER(S)])
sig("EVP_PKEY_decapsulate", ctypes.c_int, [V, ctypes.c_char_p, ctypes.POINTER(S), ctypes.c_char_p, S])
keys = {}
def get(k, n):
    l = S(0); assert lc.EVP_PKEY_get_octet_string_param(k, n, None, 0, ctypes.byref(l)) == 1
    b = ctypes.create_string_buffer(l.value)
    lc.EVP_PKEY_get_octet_string_param(k, n, b, l.value, ctypes.byref(l)); return b.raw[:l.value]
def public(alg, pub):
    c = lc.EVP_PKEY_CTX_new_from_name(None, alg, None); assert lc.EVP_PKEY_fromdata_init(c) == 1
    b = ctypes.create_string_buffer(pub, len(pub))
    ps = (P * 2)(lc.OSSL_PARAM_construct_octet_string(b"pub", ctypes.cast(b, V), len(pub)),
                 lc.OSSL_PARAM_construct_end())
    k = V(); r = lc.EVP_PKEY_fromdata(c, ctypes.byref(k), 0x86, ps); lc.EVP_PKEY_CTX_free(c)
    return k if r == 1 else None
def encap(k):
    c = lc.EVP_PKEY_CTX_new_from_pkey(None, k, None); assert lc.EVP_PKEY_encapsulate_init(c, None) == 1
    wl = S(0); sl = S(0); lc.EVP_PKEY_encapsulate(c, None, ctypes.byref(wl), None, ctypes.byref(sl))
    w = ctypes.create_string_buffer(wl.value); s = ctypes.create_string_buffer(sl.value)
    r = lc.EVP_PKEY_encapsulate(c, w, ctypes.byref(wl), s, ctypes.byref(sl)); lc.EVP_PKEY_CTX_free(c)
    return (w.raw[:wl.value], s.raw[:sl.value]) if r == 1 else None
def decap(k, ct):
    c = lc.EVP_PKEY_CTX_new_from_pkey(None, k, None); assert lc.EVP_PKEY_decapsulate_init(c, None) == 1
    sl = S(0); lc.EVP_PKEY_decapsulate(c, None, ctypes.byref(sl), ct, len(ct))
    s = ctypes.create_string_buffer(max(sl.value, 1))
    r = lc.EVP_PKEY_decapsulate(c, s, ctypes.byref(sl), ct, len(ct)); lc.EVP_PKEY_CTX_free(c)
    return s.raw[:sl.value] if r == 1 else None
for line in sys.stdin:
    cmd, *a = line.split()
    if cmd == "gen":
        c = lc.EVP_PKEY_CTX_new_from_name(None, a[0].encode(), None); lc.EVP_PKEY_keygen_init(c)
        k = V(); assert lc.EVP_PKEY_generate(c, ctypes.byref(k)) == 1; lc.EVP_PKEY_CTX_free(c)
        keys[len(keys)] = k
        print(len(keys) - 1, get(k, b"priv").hex(), get(k, b"encoded-pub-key").hex())
    elif cmd == "encap":
        k = public(a[0].encode(), bytes.fromhex(a[1]))
        r = encap(k) if k else None
        print(f"{r[0].hex()} {r[1].hex()}" if r else "ERR")
    elif cmd == "decap":
        r = decap(keys[int(a[0])], bytes.fromhex(a[1]))
        print(r.hex() if r is not None else "ERR")
    sys.stdout.flush()
"#;

/// Interactive oracle (one command line → one response line).
struct Oracle {
    _child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

impl Oracle {
    /// `None` if python3 or the hybrid-capable `libcrypto` is unavailable.
    fn start() -> Option<Self> {
        let mut child = Command::new("python3")
            .args(["-I", "-c", ORACLE])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let input = child.stdin.take()?;
        let output = BufReader::new(child.stdout.take()?);
        let mut o = Self {
            _child: child,
            input,
            output,
        };
        o.ask("gen X25519MLKEM768").map(|_| o)
    }

    fn ask(&mut self, line: &str) -> Option<String> {
        writeln!(self.input, "{line}").ok()?;
        self.input.flush().ok()?;
        let mut r = String::new();
        self.output.read_line(&mut r).ok()?;
        let r = r.trim().to_owned();
        (!r.is_empty()).then_some(r)
    }
}

#[test]
fn hybrids_match_openssl() {
    let Some(mut o) = Oracle::start() else {
        eprintln!("OpenSSL oracle unavailable: test skipped");
        return;
    };
    for &p in HybridKemParams::ALL {
        let name = p.name();
        // 1. OpenSSL encapsulates to our public key.
        let ours = HybridDecapsKey::generate(p).unwrap();
        let ek = ours.encaps_key().unwrap();
        let r = o
            .ask(&format!("encap {name} {}", hex(ek.as_bytes())))
            .unwrap();
        let (ct, ss) = r.split_once(' ').expect(name);
        let ss_ours = ours.decapsulate(&unhex(ct)).unwrap();
        assert_eq!(hex(ss_ours.expose_secret()), ss, "{name} : OpenSSL → nous");

        // 2. OpenSSL's key imported on our side.
        let r = o.ask(&format!("gen {name}")).unwrap();
        let mut it = r.split(' ');
        let (id, priv_hex, pub_hex) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
        let exported = priv_hex.bytes().any(|c| c != b'0');
        let theirs = exported.then(|| {
            let k = HybridDecapsKey::from_bytes(p, &unhex(priv_hex)).expect(name);
            assert_eq!(
                hex(k.encaps_key().unwrap().as_bytes()),
                pub_hex,
                "{name}: public key"
            );
            assert_eq!(hex(k.to_bytes().expose_secret()), priv_hex);
            k
        });
        assert_eq!(exported, !name.starts_with("Sec"), "{name} : export");
        let their_ek = HybridEncapsKey::from_bytes(p, &unhex(pub_hex)).unwrap();
        // 3. We encapsulate, OpenSSL decapsulates.
        let (ct, ss) = their_ek.encapsulate().unwrap();
        let r = o.ask(&format!("decap {id} {}", hex(&ct))).unwrap();
        assert_eq!(r, hex(ss.expose_secret()), "{name} : nous → OpenSSL");

        // 4. Tampered ML-KEM part: identical implicit rejection.
        let mut bad = ct.clone();
        let ml_off = if name.starts_with("Sec") {
            p.ct_len() - 5
        } else {
            3
        };
        bad[ml_off] ^= 1;
        let r = o.ask(&format!("decap {id} {}", hex(&bad))).unwrap();
        assert_ne!(r, "ERR");
        assert_ne!(r, hex(ss.expose_secret()));
        if let Some(t) = &theirs {
            let ours_bad = t.decapsulate(&bad).unwrap();
            assert_eq!(r, hex(ours_bad.expose_secret()), "{name} : rejet implicite");
        }

        // 5. Invalid classical ephemeral key: refused on both sides.
        let mut bad = ct.clone();
        let cl_off = if name.starts_with("Sec") {
            1
        } else {
            p.ct_len() - 1
        };
        if name.starts_with("Sec") {
            // Coordinate off the curve.
            bad[cl_off] ^= 1;
        } else {
            // X25519/X448: small-order point (u = 0) → zero secret.
            let k = if name.starts_with("X25519") { 32 } else { 56 };
            let n = bad.len();
            bad[n - k..].fill(0);
        }
        assert_eq!(o.ask(&format!("decap {id} {}", hex(&bad))).unwrap(), "ERR");
        assert!(ours.decapsulate(&bad).is_err(), "{name}: ephemeral key");

        // 6. Invalid public key refused by both.
        let mut bad_ek = unhex(pub_hex);
        if name.starts_with("Sec") {
            bad_ek[1] ^= 1;
        } else {
            // ML-KEM coefficient ≥ q (modulus check).
            bad_ek[0] = 0xff;
            bad_ek[1] |= 0x0f;
        }
        assert_eq!(
            o.ask(&format!("encap {name} {}", hex(&bad_ek))).unwrap(),
            "ERR",
            "{name}"
        );
        assert!(HybridEncapsKey::from_bytes(p, &bad_ek).is_err(), "{name}");
    }
}
