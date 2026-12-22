#!/usr/bin/env python3
"""Compares crypto-core performance with `openssl speed`.

Usage: python3 -I scripts/bench_vs_openssl.py [filter] > report.md

Measurements:
- OpenTLS: `cargo run --release --example speed_all` (implementation chosen
  at run time, accelerated if the CPU allows);
- OpenSSL: `openssl speed`, twice: with hardware acceleration (AES-NI,
  AVX2, MULX/ADX, SHA-NI…) and without (`OPENSSL_ia32cap=0:0`), to separate
  the algorithmic gap from the gap due to CPU instructions.

Units: MB/s (16 KiB buffers) for symmetric ciphers and hashing, op/s for
asymmetric. Everything is single-threaded on both sides except the
`sign-mt` rows (SLH-DSA signing with its default thread pool, shown for
information only). `verify-coldkey` rows (ML-DSA) decode the public key for
every call, so no per-key precomputation is reused. Ratio = OpenTLS / OpenSSL (> 1: OpenTLS faster).
Measurements vary by ±15 % between runs on a desktop machine; only large
gaps are significant.
"""
import os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILTER = sys.argv[1] if len(sys.argv) > 1 else ""
SECONDS = "1"

# OpenTLS (category, algo, op) -> OpenSSL key
SYM = {  # algo -> EVP name
    "aes-128-gcm": "aes-128-gcm", "aes-192-gcm": "aes-192-gcm", "aes-256-gcm": "aes-256-gcm",
    "aes-128-gcm-siv": "aes-128-gcm-siv", "aes-256-gcm-siv": "aes-256-gcm-siv",
    "aes-128-siv": "aes-128-siv", "aes-256-siv": "aes-256-siv",
    "chacha20-poly1305": "chacha20-poly1305",
    # AES-CBC: PBES2 exception (docs/specs/decisions.md §1.12).
    "aes-128-cbc": "aes-128-cbc", "aes-256-cbc": "aes-256-cbc",
    "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
    "sha3-256": "sha3-256", "sha3-384": "sha3-384", "sha3-512": "sha3-512",
}
# Active-core curves (docs/specs/socle-actif.md §5).
EC = {"p256": "prime256v1", "p384": "secp384r1"}
EC_SPEED = {"p256": "p256", "p384": "p384"}


# Password-based derivations: `openssl kdf`, timed (best of 3, process
# start-up included, negligible against ≥ 50 ms).
KDF = {
    "argon2id": ["-kdfopt", "pass:password", "-kdfopt", "salt:somesalt0123456",
                 "-kdfopt", "memcost:65536", "-kdfopt", "iter:3", "-kdfopt", "lanes:1",
                 "-kdfopt", "threads:1", "ARGON2ID"],
    "pbkdf2-sha256": ["-kdfopt", "pass:password", "-kdfopt", "salt:somesalt0123456",
                      "-kdfopt", "iter:600000", "-kdfopt", "digest:SHA256", "PBKDF2"],
}


def run(cmd, env=None):
    e = dict(os.environ, **(env or {}))
    return subprocess.run(cmd, capture_output=True, text=True, env=e, cwd=ROOT).stdout


def ours():
    out = run(["cargo", "run", "-q", "--release", "-p", "crypto-core", "--example",
               "speed_all", "--", FILTER])
    res = {}
    for line in out.splitlines():
        p = line.split(";")
        if len(p) == 5:
            res[(p[1], p[2])] = (float(p[3]), p[4])
    return res


def openssl(env):
    res = {}
    for alg, evp in SYM.items():
        if FILTER not in alg:
            continue
        is_hash = alg.startswith("sha")
        for op, extra in ([("hash", [])] if is_hash else
                          [("enc", [])] + ([("dec", ["-decrypt"])] if "cbc" in alg else [])):
            o = run(["openssl", "speed", "-mr", "-seconds", SECONDS, "-bytes", "16384", *extra,
                     "-evp", evp], env)
            m = re.search(r"^\+F:\d+:[^:]+:([\d.]+)", o, re.M)
            if m:
                res[(alg, op)] = float(m.group(1)) / 1e6
    if FILTER in "hmac-sha256":
        o = run(["openssl", "speed", "-mr", "-seconds", SECONDS, "-bytes", "16384",
                 "-hmac", "sha256"], env)
        m = re.search(r"^\+F:\d+:[^:]+:([\d.]+)", o, re.M)
        if m:
            res[("hmac-sha256", "mac")] = float(m.group(1)) / 1e6
    algs = ["rsa2048", "rsa3072", "rsa4096", "ed25519", "ed448", "ecdhx25519", "ecdhx448"]
    for k, v in EC_SPEED.items():
        algs += [f"ecdsa{v}", f"ecdh{v}"]
    o = run(["openssl", "speed", "-seconds", SECONDS, *algs], env)
    for m in re.finditer(r"^rsa\s+(\d+) bits(?:\s+\S+s){4}\s+([\d.]+)\s+([\d.]+)", o, re.M):
        res[(f"rsa{m.group(1)}", "sign")] = float(m.group(2))
        res[(f"rsa{m.group(1)}", "verify")] = float(m.group(3))
    inv = {v: k for k, v in EC.items()}
    for m in re.finditer(r"^\s*\d+ bits EC \((\S+)\)\s+\S+s\s+\S+s\s+([\d.]+)\s+([\d.]+)", o, re.M):
        n = m.group(1)
        if n in inv:
            res[(inv[n], "ecdsa-sign")] = float(m.group(2))
            res[(inv[n], "ecdsa-verify")] = float(m.group(3))
        elif n in ("Ed25519", "Ed448"):
            res[(n.lower(), "sign")] = float(m.group(2))
            res[(n.lower(), "verify")] = float(m.group(3))
    for m in re.finditer(r"^\s*\d+ bits ecdh \((\S+)\)\s+\S+s\s+([\d.]+)", o, re.M):
        n = m.group(1)
        if n in inv:
            res[(inv[n], "ecdh")] = float(m.group(2))
        elif n in ("X25519", "X448"):
            res[(n.lower(), "derive")] = float(m.group(2))
    kems = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "SecP256r1MLKEM768"]
    o = run(["openssl", "speed", "-seconds", SECONDS, "-kem-algorithms", *kems], env)
    for m in re.finditer(r"^\s+(\S+)(?:\s+\S+s){3}\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)", o, re.M):
        a = m.group(1).lower()
        if not a.startswith("ml-kem"):
            res[(a, "encaps")] = float(m.group(3))
            res[(a, "decaps")] = float(m.group(4))
            continue
        res[(a, "keygen")] = float(m.group(2))
        res[(a, "encaps")] = float(m.group(3))
        res[(a, "decaps")] = float(m.group(4))
    sigs = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"]
    o = run(["openssl", "speed", "-seconds", SECONDS, "-signature-algorithms", *sigs], env)
    for m in re.finditer(r"^\s+(\S+)(?:\s+\S+s){3}\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)", o, re.M):
        a = m.group(1).lower()
        if a.startswith("ml-dsa"):
            res[(a, "keygen")] = float(m.group(2))
        res[(a, "sign")] = float(m.group(3))
        res[(a, "verify")] = float(m.group(4))
    import time
    for alg, args in KDF.items():
        if FILTER not in alg:
            continue
        best = None
        for _ in range(3):
            t = time.perf_counter()
            subprocess.run(["openssl", "kdf", "-keylen", "32", *args], capture_output=True,
                           env=dict(os.environ, **env), cwd=ROOT)
            d = time.perf_counter() - t
            best = d if best is None else min(best, d)
        if best:
            res[(alg, "derive")] = 1 / best
    return res


def fmt(v):
    return "—" if v is None else (f"{v:,.0f}".replace(",", " ") if v >= 100 else f"{v:.1f}")


def main():
    o = ours()
    acc = openssl({})
    noacc = openssl({"OPENSSL_ia32cap": "0:0"})
    print("| algorithm | operation | unit | OpenTLS | OpenSSL (accelerated) | ratio | "
          "OpenSSL (unaccelerated) | ratio |")
    print("|---|---|---|---:|---:|---:|---:|---:|")
    for (alg, op), (v, unit) in o.items():
        # Variants compared with the same OpenSSL operation: "-coldkey" (no
        # per-key cache), "-mt" (multi-threaded: NOT like for like).
        base = op.removesuffix("-coldkey").removesuffix("-mt")
        a, n = acc.get((alg, base)), noacc.get((alg, base))
        ra = f"{v / a:.2f}" if a else "—"
        rn = f"{v / n:.2f}" if n else "—"
        print(f"| {alg} | {op} | {unit} | {fmt(v)} | {fmt(a)} | {ra} | {fmt(n)} | {rn} |")


if __name__ == "__main__":
    main()
