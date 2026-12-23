"""Validation of the Python reference itself against published vectors
(before it is trusted to judge OpenTLS): NIST ACVP samples and Wycheproof
files present in `crates/crypto-core/tests/data/`, plus RFC 7748 / 8032
vectors. A failure here means the reference is wrong, not OpenTLS."""

import json
import os

import aes
import argon2
import chacha
import edwards
import hmackdf
import mldsa
import mlkem
import nist_ec
import rsa
import sha2
import sha3
from util import CORE, Recorder

DATA = os.path.join(CORE, "tests", "data")


def _load(*parts):
    with open(os.path.join(DATA, *parts), encoding="utf-8") as f:
        return json.load(f)


# Work split between worker processes: this process keeps the vectors whose
# running index is congruent to SHARD[0] modulo SHARD[1].
SHARD = [0, 1]
_COUNTER = [0]


def _mine():
    _COUNTER[0] += 1
    return _COUNTER[0] % SHARD[1] == SHARD[0]


def _first():
    """Single (non-file) vectors: checked by shard 0 only."""
    return SHARD[0] == 0


def _tests(d, results=("valid", "invalid")):
    for g in d["testGroups"]:
        for t in g["tests"]:
            if t.get("result", "valid") in results and _mine():
                yield g, t


B = bytes.fromhex

DIGESTS = {
    "SHA2-256": sha2.sha256,
    "SHA2-384": sha2.sha384,
    "SHA2-512": sha2.sha512,
    "SHA3-256": sha3.sha3_256,
    "SHA3-384": sha3.sha3_384,
    "SHA3-512": sha3.sha3_512,
}


def acvp(rep, quick):
    rep.section("KAT ACVP: SHA-2 / SHA-3 / SHAKE (AFT, VOT)")
    for name, f in DIGESTS.items():
        d = _load("acvp", f"{name}-{'1.0' if name.startswith('SHA2') else '2.0'}.json")
        for g in d["testGroups"]:
            if g["testType"] != "AFT":
                continue
            for t in g["tests"][: 8 if quick else None]:
                if not _mine():
                    continue
                rep.check(f(B(t["msg"])).hex() == t["md"].lower(), f"{name} tc {t['tcId']}")
    for name, f in (("SHAKE-128", sha3.shake128), ("SHAKE-256", sha3.shake256)):
        d = _load("acvp", f"{name}-1.0.json")
        for g in d["testGroups"]:
            if g["testType"] not in ("AFT", "VOT"):
                continue
            for t in g["tests"][: 8 if quick else None]:
                if not _mine():
                    continue
                n = int(t["outLen"]) // 8
                rep.check(f(B(t["msg"]), n).hex() == t["md"].lower(), f"{name} tc {t['tcId']}")

    rep.section("KAT ACVP: HMAC-SHA-2 / SHA-3")
    for name in DIGESTS:
        d = _load("acvp", f"HMAC-{name}-2.0.json")
        for _, t in _tests(d):
            mac = hmackdf.hmac(name, B(t["key"]), B(t["msg"]))
            rep.check(mac[: int(t["macLen"]) // 8].hex() == t["mac"].lower(), f"HMAC-{name} tc {t['tcId']}")

    rep.section("KAT ACVP: AES-GCM, AES-GCM-SIV")
    d = _load("acvp", "ACVP-AES-GCM-1.0.json")
    for g in d["testGroups"]:
        for t in filter(lambda _: _mine(), g["tests"]):
            key, iv, aad = B(t["key"]), B(t["iv"]), B(t["aad"])
            if g["direction"] == "encrypt":
                ct, tag = aes.gcm_seal(key, iv, aad, B(t["pt"]))
                rep.check(ct.hex() == t["ct"].lower() and tag[: len(B(t["tag"]))].hex() == t["tag"].lower(), f"GCM enc tc {t['tcId']}")
            else:
                pt = aes.gcm_open(key, iv, aad, B(t["ct"]), B(t["tag"]))
                ok = pt is None if t.get("testPassed") in (False, "False") else pt is not None and pt.hex() == t["pt"].lower()
                rep.check(ok, f"GCM dec tc {t['tcId']}")
    d = _load("acvp", "ACVP-AES-GCM-SIV-1.0.json")
    for g in d["testGroups"]:
        for t in filter(lambda _: _mine(), g["tests"]):
            key, iv, aad = B(t["key"]), B(t["iv"]), B(t["aad"])
            if g["direction"] == "encrypt":
                ct, tag = aes.gcm_siv_seal(key, iv, aad, B(t["pt"]))
                rep.check((ct + tag).hex() == t["ct"].lower(), f"GCM-SIV enc tc {t['tcId']}")
            else:
                c = B(t["ct"])
                pt = aes.gcm_siv_open(key, iv, aad, c[:-16], c[-16:])
                ok = pt is None if t.get("testPassed") in (False, "False") else pt is not None and pt.hex() == t["pt"].lower()
                rep.check(ok, f"GCM-SIV dec tc {t['tcId']}")


def wycheproof_sym(rep):
    rep.section("KAT Wycheproof: AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305, AES-KW/KWP")
    for fname, seal, opn, nonce_ok in (
        ("aes_gcm_test.json", aes.gcm_seal, aes.gcm_open, lambda n: len(n) > 0),
        ("aes_gcm_siv_test.json", aes.gcm_siv_seal, aes.gcm_siv_open, lambda n: len(n) == 12),
        ("chacha20_poly1305_test.json", chacha.seal, chacha.open_, lambda n: len(n) == 12),
    ):
        for g, t in _tests(_load("wycheproof", fname)):
            key, iv, aad, msg, ct, tag = (B(t[k]) for k in ("key", "iv", "aad", "msg", "ct", "tag"))
            if not nonce_ok(iv) or (fname.startswith("aes_gcm_siv") and len(key) not in (16, 32)):
                continue
            if t["result"] == "valid":
                c2, t2 = seal(key, iv, aad, msg)
                rep.check(c2 == ct and t2[: len(tag)] == tag, f"{fname} tc {t['tcId']}")
            elif len(tag) == 16:
                rep.check(opn(key, iv, aad, ct, tag) is None, f"{fname} tc {t['tcId']} (invalid)")
    for fname, wrap in (("aes_wrap_test.json", aes.kw_wrap), ("aes_kwp_test.json", aes.kwp_wrap)):
        for g, t in _tests(_load("wycheproof", fname), ("valid",)):
            rep.check(wrap(B(t["key"]), B(t["msg"])) == B(t["ct"]), f"{fname} tc {t['tcId']}")

    rep.section("KAT Wycheproof: HMAC, HKDF")
    for fname, name in (
        ("hmac_sha256_test.json", "SHA2-256"),
        ("hmac_sha384_test.json", "SHA2-384"),
        ("hmac_sha512_test.json", "SHA2-512"),
        ("hmac_sha3_256_test.json", "SHA3-256"),
        ("hmac_sha3_384_test.json", "SHA3-384"),
        ("hmac_sha3_512_test.json", "SHA3-512"),
    ):
        for g, t in _tests(_load("wycheproof", fname)):
            mac = hmackdf.hmac(name, B(t["key"]), B(t["msg"]))[: g["tagSize"] // 8]
            rep.check((mac == B(t["tag"])) == (t["result"] == "valid"), f"{fname} tc {t['tcId']}")
    for fname, name in (("hkdf_sha256_test.json", "SHA2-256"), ("hkdf_sha384_test.json", "SHA2-384"), ("hkdf_sha512_test.json", "SHA2-512")):
        for g, t in _tests(_load("wycheproof", fname), ("valid",)):
            okm = hmackdf.hkdf(name, B(t["salt"]), B(t["ikm"]), B(t["info"]), t["size"])
            rep.check(okm == B(t["okm"]), f"{fname} tc {t['tcId']}")


def _der_sig(b):
    """Strict DER ECDSA-Sig-Value -> (r, s) or None."""

    def item(b, i, tag):
        if i + 2 > len(b) or b[i] != tag:
            return None
        n, i = b[i + 1], i + 2
        if n & 0x80:
            k = n & 0x7F
            if k == 0 or k > 2 or i + k > len(b) or b[i] == 0:
                return None
            n, i = int.from_bytes(b[i : i + k], "big"), i + k
            if n < 128:
                return None
        if i + n > len(b):
            return None
        return b[i : i + n], i + n

    seq = item(b, 0, 0x30)
    if not seq or seq[1] != len(b):
        return None
    body, out, i = seq[0], [], 0
    for _ in range(2):
        it = item(body, i, 0x02)
        if not it or not it[0] or it[0][0] & 0x80 or (len(it[0]) > 1 and it[0][0] == 0 and not it[0][1] & 0x80):
            return None
        out.append(int.from_bytes(it[0], "big"))
        i = it[1]
    return tuple(out) if i == len(body) else None


def wycheproof_asym(rep, quick):
    rep.section("KAT Wycheproof: ECDSA P-256 / P-384 verify, ECDH")
    for fname, cname, hname in (
        ("ecdsa_secp256r1_sha256_test.json", "P-256", "SHA2-256"),
        ("ecdsa_secp384r1_sha384_test.json", "P-384", "SHA2-384"),
    ):
        c = nist_ec.curve(cname)
        for i, (g, t) in enumerate(_tests(_load("wycheproof", fname))):
            if quick and i % 8:
                continue
            Q = c.decode(B(g["publicKey"]["uncompressed"]))
            rs = _der_sig(B(t["sig"]))
            ok = rs is not None and nist_ec.ecdsa_verify(c, Q, DIGESTS[hname](B(t["msg"])), *rs)
            rep.check(ok == (t["result"] == "valid"), f"{fname} tc {t['tcId']}")
    for fname, cname in (("ecdh_secp256r1_ecpoint_test.json", "P-256"), ("ecdh_secp384r1_ecpoint_test.json", "P-384")):
        c = nist_ec.curve(cname)
        for i, (g, t) in enumerate(_tests(_load("wycheproof", fname))):
            if quick and i % 8:
                continue
            Q = c.decode(B(t["public"]))
            z = nist_ec.ecdh(c, int(t["private"], 16), Q)
            if t["result"] == "valid":
                rep.check(z == B(t["shared"]), f"{fname} tc {t['tcId']}")
            else:
                rep.check(z is None, f"{fname} tc {t['tcId']} (invalid)")

    rep.section("KAT RFC 7748 / RFC 8032 / Wycheproof: X25519, X448, Ed25519, Ed448")
    for i, (g, t) in enumerate(_tests(_load("wycheproof", "x25519_test.json"), ("valid", "acceptable"))):
        if quick and i % 8:
            continue
        rep.check(edwards.x25519(B(t["private"]), B(t["public"])) == B(t["shared"]), f"x25519 tc {t['tcId']}")
    if not _first():
        return _eddsa_rsa(rep, quick)
    rep.check(
        edwards.x448(
            B("3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3"),
            B("06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086"),
        ).hex()
        == "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f",
        "RFC 7748 §5.2 X448",
    )
    a = B("9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b")
    b = B("1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d")
    rep.check(
        edwards.x448(a, edwards.x448(b, edwards.X448_BASE)).hex()
        == "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d",
        "RFC 7748 §6.2 X448 Diffie-Hellman",
    )
    seed = B("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    rep.check(
        edwards.ed25519_sign(seed, b"").hex()
        == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        "RFC 8032 §7.1 Ed25519 test 1",
    )
    for sk, pk, msg, sig in (
        (
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
            "",
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
        ),
        (
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
            "03",
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00",
        ),
    ):
        rep.check(edwards.ed448_public(B(sk)).hex() == pk, f"RFC 8032 §7.4 Ed448 public key {pk[:8]}")
        rep.check(edwards.ed448_sign(B(sk), B(msg)).hex() == sig, f"RFC 8032 §7.4 Ed448 signature {pk[:8]}")
    _eddsa_rsa(rep, quick)


def _eddsa_rsa(rep, quick):
    """Wycheproof EdDSA verification, then the RSA section."""
    for fname, verify in (("ed25519_test.json", edwards.ed25519_verify), ("ed448_test.json", edwards.ed448_verify)):
        for i, (g, t) in enumerate(_tests(_load("wycheproof", fname))):
            if quick and i % 8:
                continue
            ok = verify(B(g["publicKey"]["pk"]), B(t["msg"]), B(t["sig"]))
            rep.check(ok == (t["result"] == "valid"), f"{fname} tc {t['tcId']}")

    rep.section("KAT Wycheproof: RSA PKCS#1 v1.5 / PSS verify, OAEP decrypt")
    for fname in ("rsa_signature_2048_sha256_test.json", "rsa_signature_3072_sha384_test.json"):
        d = _load("wycheproof", fname)
        for i, (g, t) in enumerate(_tests(d)):
            if quick and i % 8:
                continue
            k = rsa.Key(int(g["publicKey"]["modulus"], 16), int(g["publicKey"]["publicExponent"], 16), None)
            hname = {"SHA-256": "SHA2-256", "SHA-384": "SHA2-384"}[g["sha"]]
            ok = rsa.pkcs1_verify(k, hname, DIGESTS[hname](B(t["msg"])), B(t["sig"]))
            rep.check(ok == (t["result"] == "valid"), f"{fname} tc {t['tcId']}")
    for fname in ("rsa_pss_2048_sha256_mgf1_32_test.json", "rsa_pss_3072_sha256_mgf1_32_test.json"):
        d = _load("wycheproof", fname)
        for i, (g, t) in enumerate(_tests(d)):
            if quick and i % 4:
                continue
            k = rsa.Key(int(g["publicKey"]["modulus"], 16), int(g["publicKey"]["publicExponent"], 16), None)
            ok = rsa.pss_verify(k, "SHA2-256", sha2.sha256(B(t["msg"])), B(t["sig"]), g["sLen"])
            rep.check(ok == (t["result"] == "valid"), f"{fname} tc {t['tcId']}")
    for fname, hname in (("rsa_oaep_2048_sha256_mgf1sha256_test.json", "SHA2-256"), ("rsa_oaep_3072_sha512_mgf1sha512_test.json", "SHA2-512")):
        d = _load("wycheproof", fname)
        for i, (g, t) in enumerate(_tests(d)):
            if quick and i % 4:
                continue
            pk = g["privateKey"]
            k = rsa.Key(int(pk["modulus"], 16), int(pk["publicExponent"], 16), int(pk["privateExponent"], 16))
            m = rsa.oaep_decrypt(k, hname, B(t["label"]), B(t["ct"]))
            ok = m == B(t["msg"]) if t["result"] == "valid" else m is None
            rep.check(ok, f"{fname} tc {t['tcId']}")


def wycheproof_pqc(rep, quick):
    rep.section("KAT Wycheproof: ML-KEM-768 (seed key generation, decapsulation)")
    for i, (g, t) in enumerate(_tests(_load("wycheproof", "mlkem_768_test.json"), ("valid",))):
        if quick and i % 10:
            continue
        ek, dk = mlkem.keygen(768, B(t["seed"]))
        rep.check(ek == B(t["ek"]), f"ML-KEM-768 keygen tc {t['tcId']}")
        rep.check(mlkem.decaps(768, dk, B(t["c"])) == B(t["K"]), f"ML-KEM-768 decaps tc {t['tcId']}")

    rep.section("KAT Wycheproof: ML-DSA-65 (seed keygen, signing), ML-DSA-44 (verify)")
    d = _load("wycheproof", "mldsa_65_sign_seed_test.json")
    seen = set()
    for i, (g, t) in enumerate(_tests(d, ("valid",))):
        if quick and i % 10:
            continue
        pk, sk = mldsa.keygen(65, B(g["privateSeed"]))
        if g["privateSeed"] not in seen:
            seen.add(g["privateSeed"])
            rep.check(pk == B(g["publicKey"]), f"ML-DSA-65 keygen seed {g['privateSeed'][:8]}")
        rnd = B(t["rnd"]) if t.get("rnd") else b"\x00" * 32
        if "ctx" not in t and "msg" not in t:
            # External-mu vector: not exposed by the reference.
            continue
        sig = mldsa.sign(65, sk, B(t["msg"]), B(t.get("ctx", "")), rnd)
        rep.check(sig == B(t["sig"]), f"ML-DSA-65 sign tc {t['tcId']}")
    d = _load("wycheproof", "mldsa_44_verify_test.json")
    for i, (g, t) in enumerate(_tests(d)):
        if quick and i % 10:
            continue
        ok = mldsa.verify(44, B(g["publicKey"]), B(t["msg"]), B(t["sig"]), B(t.get("ctx", "")))
        rep.check(ok == (t["result"] == "valid"), f"ML-DSA-44 verify tc {t['tcId']}")


# RFC 9106 §5: password 0x01 x 32, salt 0x02 x 16, secret 0x03 x 8, associated
# data 0x04 x 12, 3 passes, 32 KiB, 4 lanes, 32-byte tag, version 0x13.
ARGON2_RFC9106 = (
    (argon2.ARGON2D, "Argon2d", "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"),
    (argon2.ARGON2I, "Argon2i", "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"),
    (argon2.ARGON2ID, "Argon2id", "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"),
)
# Reference implementation (phc-winner-argon2, `src/test.c`): Argon2i of
# "password" / "somesalt", 2 passes, 256 KiB: version 0x10 (no XOR with the
# previous pass) and 0x13, 1 and 2 lanes.
# Provenance: transcribed without the upstream file at hand (not vendored);
# re-check against phc-winner-argon2 `src/test.c` before relying on them alone.
ARGON2_PHC = (
    (0x10, 1, "fd4dd83d762c49bdeaf57c47bdcd0c2f1babf863fdeb490df63ede9975fccf06"),
    (0x13, 1, "89e9029f4637b295beb027056a7336c414fadd43f6b208645281cb214a56452f"),
    (0x13, 2, "4ff5ce2769a1d7f4c8a491df09d41a9fbe90e5eb02155a13e4c01e20cd4eab61"),
)


def argon2_kats(rep):
    rep.section("KAT RFC 9106 §5 and reference implementation: Argon2d / Argon2i / Argon2id")
    if not _first():
        return
    for variant, name, tag in ARGON2_RFC9106:
        out = argon2.argon2(variant, b"\x01" * 32, b"\x02" * 16, 3, 32, 4, 32, b"\x03" * 8, b"\x04" * 12)
        rep.check(out.hex() == tag, f"RFC 9106 §5 {name}")
    for version, lanes, tag in ARGON2_PHC:
        out = argon2.argon2(argon2.ARGON2I, b"password", b"somesalt", 2, 256, lanes, 32, version=version)
        rep.check(out.hex() == tag, f"phc-winner-argon2 Argon2i v{version:#x}, {lanes} lane(s)")


def shard_task(args):
    """Worker entry point: runs every section on one shard of the vectors
    and returns the recorded `(section, ok, label)` results."""
    quick, k, n = args
    SHARD[:] = [k, n]
    _COUNTER[0] = 0
    rec = Recorder()
    acvp(rec, quick)
    wycheproof_sym(rec)
    wycheproof_asym(rec, quick)
    wycheproof_pqc(rec, quick)
    argon2_kats(rec)
    return rec.records


def run(rep, quick, pool, shards):
    """Runs the KAT step on `shards` shards in `pool`, then reports in order."""
    merged = {}
    for records in pool.map(shard_task, [(quick, k, shards) for k in range(shards)], chunksize=1):
        for section, ok, what in records:
            merged.setdefault(section, []).append((ok, what))
    for section, checks in merged.items():
        rep.section(section)
        for ok, what in checks:
            rep.check(ok, what)
