"""Differential cross-checks: the Python reference against OpenTLS (through
`examples/mathref_oracle`, public crypto-core API) on pseudo-random inputs.

Each case returns items `(request line, kind, data)`:
- `("eq", fields)`: OpenTLS must return exactly these fields;
- `("err", None)`: OpenTLS must refuse;
- `("post", (checker, ctx))`: OpenTLS output is non-deterministic (random
  nonce, salt or seed): the named Python checker validates it (e.g. the
  reference verifies an OpenTLS signature or decrypts an OpenTLS
  ciphertext).

Inputs come from `random.Random(seed, family, case)`: every run is
reproducible with `--seed`.
"""

import random

import aes
import argon2
import chacha
import edwards
import hmackdf
import mldsa
import mlkem
import nist_ec
import rsa
import sha3
from util import h, unh

DIGESTS = ["SHA2-256", "SHA2-384", "SHA2-512", "SHA3-256", "SHA3-384", "SHA3-512"]


def _rng(seed, family, i):
    return random.Random(f"{seed}/{family}/{i}")


def _flip(b, rng):
    """Copy of b with one random bit flipped."""
    b = bytearray(b)
    i = rng.randrange(len(b))
    b[i] ^= 1 << rng.randrange(8)
    return bytes(b)


# --- Cases ---------------------------------------------------------------------


def case_hash(seed, i):
    rng = _rng(seed, "hash", i)
    msg = rng.randbytes(i % 300)
    out = [(f"hash {n} {h(msg)}", "eq", [hmackdf.HASHES[n][0](msg).hex()]) for n in DIGESTS]
    n128, n256 = rng.randrange(1, 600), rng.randrange(1, 600)
    out.append((f"hash SHAKE128 {h(msg)} {n128}", "eq", [sha3.shake128(msg, n128).hex()]))
    out.append((f"hash SHAKE256 {h(msg)} {n256}", "eq", [sha3.shake256(msg, n256).hex()]))
    return out


def case_mac_kdf(seed, i):
    rng = _rng(seed, "mac_kdf", i)
    out = []
    for n in DIGESTS:
        key, msg = rng.randbytes(rng.randrange(0, 200)), rng.randbytes(rng.randrange(0, 300))
        out.append((f"hmac {n} {h(key)} {h(msg)}", "eq", [hmackdf.hmac(n, key, msg).hex()]))
    n = DIGESTS[i % len(DIGESTS)]
    salt, ikm, info = (rng.randbytes(rng.randrange(0, 80)) for _ in range(3))
    ln = rng.randrange(1, min(600, 255 * hmackdf.HASHES[n][2]))
    out.append((f"hkdf {n} {h(salt)} {h(ikm)} {h(info)} {ln}", "eq", [hmackdf.hkdf(n, salt, ikm, info, ln).hex()]))
    if i % 5 == 0:
        pw, salt = rng.randbytes(rng.randrange(0, 40)), rng.randbytes(rng.randrange(1, 40))
        it, ln = rng.randrange(1, 40), rng.randrange(1, 150)
        out.append((f"pbkdf2 {n} {h(pw)} {h(salt)} {it} {ln}", "eq", [hmackdf.pbkdf2(n, pw, salt, it, ln).hex()]))
    return out


def case_aead(seed, i):
    rng = _rng(seed, "aead", i)
    out = []
    # AES-GCM, 96-bit IV mostly, other IV lengths (GHASH-derived J0) one time in four.
    key = rng.randbytes((16, 24, 32)[i % 3])
    iv = rng.randbytes(12 if i % 4 else rng.randrange(1, 64))
    aad, pt = rng.randbytes(rng.randrange(0, 80)), rng.randbytes(rng.randrange(0, 300))
    ct, tag = aes.gcm_seal(key, iv, aad, pt)
    out.append((f"gcm_seal {h(key)} {h(iv)} {h(aad)} {h(pt)}", "eq", [h(ct), tag.hex()]))
    out.append((f"gcm_open {h(key)} {h(iv)} {h(aad)} {h(ct)} {tag.hex()}", "eq", [h(pt)]))
    out.append((f"gcm_open {h(key)} {h(iv)} {h(aad)} {h(ct)} {_flip(tag, rng).hex()}", "err", None))
    # AES-GCM-SIV (128 / 256-bit keys).
    key, nonce = rng.randbytes((16, 32)[i % 2]), rng.randbytes(12)
    ct, tag = aes.gcm_siv_seal(key, nonce, aad, pt)
    out.append((f"gcmsiv_seal {h(key)} {h(nonce)} {h(aad)} {h(pt)}", "eq", [h(ct), tag.hex()]))
    if ct:
        out.append((f"gcmsiv_open {h(key)} {h(nonce)} {h(aad)} {h(_flip(ct, rng))} {tag.hex()}", "err", None))
    # ChaCha20-Poly1305.
    key, nonce = rng.randbytes(32), rng.randbytes(12)
    ct, tag = chacha.seal(key, nonce, aad, pt)
    out.append((f"chacha_seal {h(key)} {h(nonce)} {h(aad)} {h(pt)}", "eq", [h(ct), tag.hex()]))
    out.append((f"chacha_open {h(key)} {h(nonce)} {h(aad)} {h(ct)} {tag.hex()}", "eq", [h(pt)]))
    out.append((f"chacha_open {h(key)} {h(nonce)} {h(aad)} {h(ct)} {_flip(tag, rng).hex()}", "err", None))
    # AES-KW / KWP.
    if i % 4 == 0:
        kek = rng.randbytes((16, 24, 32)[i % 3])
        k = rng.randbytes(8 * rng.randrange(2, 9))
        out.append((f"kw {h(kek)} {h(k)}", "eq", [aes.kw_wrap(kek, k).hex()]))
        k = rng.randbytes(rng.randrange(1, 70))
        out.append((f"kwp {h(kek)} {h(k)}", "eq", [aes.kwp_wrap(kek, k).hex()]))
    return out


def case_argon2(seed, i):
    """Small parameter sets (memory 8p to 8p + 63 KiB, 1 to 3 passes, 1 to 4
    lanes, tags of 4 to 129 bytes: both branches of H'), every variant,
    both versions, with and without secret and associated data; the thread
    count (1 to lanes) must not change the result. Refusals: salt below 8
    bytes, memory below 8 x lanes, zero passes, tag below 4 bytes."""
    rng = _rng(seed, "argon2", i)
    out = []
    var = ("d", "i", "id")[i % 3]
    version = 0x10 if i % 7 == 0 else 0x13
    p = rng.randrange(1, 5)
    m, t = 8 * p + rng.randrange(0, 64), rng.randrange(1, 4)
    tag_len = rng.choice((4, 16, 32, 64, 65, rng.randrange(4, 130)))
    pw, salt = rng.randbytes(rng.randrange(0, 40)), rng.randbytes(rng.randrange(8, 40))
    secret = rng.randbytes(rng.randrange(0, 17)) if i % 2 else b""
    ad = rng.randbytes(rng.randrange(0, 17)) if i % 4 < 2 else b""
    threads = rng.randrange(1, p + 1)

    def req(pw_, salt_, t_, m_, p_, n_):
        return f"argon2 {var} {version} {h(pw_)} {h(salt_)} {h(secret)} {h(ad)} {t_} {m_} {p_} {n_} {threads}"

    tag = argon2.argon2(argon2.VARIANTS[var], pw, salt, t, m, p, tag_len, secret, ad, version)
    out.append((req(pw, salt, t, m, p, tag_len), "eq", [tag.hex()]))
    if i % 5 == 0:
        out.append((req(pw, salt[:7], t, m, p, tag_len), "err", None))
        out.append((req(pw, salt, t, 8 * p - 1, p, tag_len), "err", None))
        out.append((req(pw, salt, 0, m, p, tag_len), "err", None))
        out.append((req(pw, salt, t, m, p, 3), "err", None))
    return out


def case_xdh(seed, i):
    rng = _rng(seed, "xdh", i)
    out = []
    k, u = rng.randbytes(32), rng.randbytes(32)
    out.append((f"x25519_pub {h(k)}", "eq", [edwards.x25519(k, edwards.X25519_BASE).hex()]))
    s = edwards.x25519(k, u)
    out.append((f"x25519 {h(k)} {h(u)}", "err" if not any(s) else "eq", [s.hex()]))
    k, u = rng.randbytes(56), rng.randbytes(56)
    out.append((f"x448_pub {h(k)}", "eq", [edwards.x448(k, edwards.X448_BASE).hex()]))
    s = edwards.x448(k, u)
    out.append((f"x448 {h(k)} {h(u)}", "err" if not any(s) else "eq", [s.hex()]))
    return out


def case_eddsa(seed, i):
    rng = _rng(seed, "eddsa", i)
    out = []
    sd, msg = rng.randbytes(32), rng.randbytes(rng.randrange(0, 200))
    pk, sig = edwards.ed25519_public(sd), edwards.ed25519_sign(sd, msg)
    out.append((f"ed25519_pub {h(sd)}", "eq", [pk.hex()]))
    out.append((f"ed25519_sign {h(sd)} {h(msg)}", "eq", [sig.hex()]))
    out.append((f"ed25519_verify {h(pk)} {h(msg)} {h(sig)}", "eq", ["ok"]))
    out.append((f"ed25519_verify {h(pk)} {h(msg)} {h(_flip(sig, rng))}", "err", None))
    if i % 2 == 0:
        sd, ctx = rng.randbytes(57), rng.randbytes(rng.randrange(0, 20))
        pk, sig = edwards.ed448_public(sd), edwards.ed448_sign(sd, msg, ctx)
        out.append((f"ed448_pub {h(sd)}", "eq", [pk.hex()]))
        out.append((f"ed448_sign {h(sd)} {h(ctx)} {h(msg)}", "eq", [sig.hex()]))
        out.append((f"ed448_verify {h(pk)} {h(ctx)} {h(msg)} {h(sig)}", "eq", ["ok"]))
        out.append((f"ed448_verify {h(pk)} {h(ctx)} {h(msg)} {h(_flip(sig, rng))}", "err", None))
    return out


def case_ecdsa(seed, i):
    rng = _rng(seed, "ecdsa", i)
    cname = ("P-256", "P-384")[i % 2]
    c = nist_ec.curve(cname)
    hname = ("SHA2-256", "SHA2-384", "SHA2-512", "SHA3-256")[(i // 2) % 4]
    d = rng.randrange(1, c.n)
    db = d.to_bytes(c.size, "big")
    Q = c.mul(d, c.g)
    qb = c.encode(Q)
    digest = hmackdf.HASHES[hname][0](rng.randbytes(rng.randrange(0, 100)))
    out = [(f"ec_pub {cname} {h(db)}", "eq", [qb.hex()])]
    r, s = nist_ec.ecdsa_sign_det(c, d, digest, hname)
    rb, sb = r.to_bytes(c.size, "big"), s.to_bytes(c.size, "big")
    out.append((f"ecdsa_sign {cname} {h(db)} {h(digest)} {hname}", "eq", [rb.hex(), sb.hex()]))
    out.append((f"ecdsa_sign {cname} {h(db)} {h(digest)} random", "post", ("ecdsa", (cname, qb, digest))))
    # Python signature with an arbitrary nonce, verified by OpenTLS.
    sig = None
    while sig is None:
        sig = nist_ec.ecdsa_sign_k(c, d, digest, rng.randrange(1, c.n))
    rb, sb = (v.to_bytes(c.size, "big") for v in sig)
    out.append((f"ecdsa_verify {cname} {h(qb)} {h(digest)} {h(rb)} {h(sb)}", "eq", ["ok"]))
    # Flip a bit in the part of the digest ECDSA uses (leftmost bits of n's length).
    bad = _flip(digest[: c.size], rng) + digest[c.size :]
    out.append((f"ecdsa_verify {cname} {h(qb)} {h(bad)} {h(rb)} {h(sb)}", "err", None))
    # ECDH with a random peer.
    e = rng.randrange(1, c.n)
    P = c.encode(c.mul(e, c.g))
    out.append((f"ecdh {cname} {h(db)} {h(P)}", "eq", [nist_ec.ecdh(c, d, c.decode(P)).hex()]))
    return out


def case_mlkem(seed, i):
    rng = _rng(seed, "mlkem", i)
    lvl = (512, 768, 1024)[i % 3]
    sd, m = rng.randbytes(64), rng.randbytes(32)
    ek, dk = mlkem.keygen(lvl, sd)
    c, K = mlkem.encaps(lvl, ek, m)
    bad = _flip(c, rng)
    return [
        (f"mlkem_keygen {lvl} {h(sd)}", "eq", [ek.hex(), dk.hex()]),
        (f"mlkem_encaps {lvl} {h(ek)} {h(m)}", "eq", [c.hex(), K.hex()]),
        (f"mlkem_decaps {lvl} {h(dk)} {h(c)}", "eq", [K.hex()]),
        # Implicit rejection: K = J(z || c') for a modified ciphertext.
        (f"mlkem_decaps {lvl} {h(dk)} {h(bad)}", "eq", [mlkem.decaps(lvl, dk, bad).hex()]),
    ]


def case_mldsa(seed, i):
    rng = _rng(seed, "mldsa", i)
    lvl = (44, 65, 87)[i % 3]
    xi, msg, ctx = rng.randbytes(32), rng.randbytes(rng.randrange(0, 200)), rng.randbytes(rng.randrange(0, 16))
    pk, sk = mldsa.keygen(lvl, xi)
    sig = mldsa.sign(lvl, sk, msg, ctx)
    out = [
        (f"mldsa_keygen {lvl} {h(xi)}", "eq", [pk.hex(), sk.hex()]),
        (f"mldsa_sign {lvl} {h(xi)} {h(ctx)} {h(msg)} det", "eq", [sig.hex()]),
        (f"mldsa_verify {lvl} {h(pk)} {h(ctx)} {h(msg)} {h(sig)}", "eq", ["ok"]),
        (f"mldsa_verify {lvl} {h(pk)} {h(ctx)} {h(msg)} {h(_flip(sig, rng))}", "err", None),
    ]
    if i % 2 == 0:
        # Hedged signature (random rnd inside OpenTLS), verified by the reference.
        out.append((f"mldsa_sign {lvl} {h(xi)} {h(ctx)} {h(msg)} hedged", "post", ("mldsa", (lvl, pk, ctx, msg))))
        # Reference signature with a random rnd, verified by OpenTLS.
        sig2 = mldsa.sign(lvl, sk, msg, ctx, rng.randbytes(32))
        out.append((f"mldsa_verify {lvl} {h(pk)} {h(ctx)} {h(msg)} {h(sig2)}", "eq", ["ok"]))
    return out


def case_rsa(seed, i, per_key):
    rng = _rng(seed, "rsa", i)
    bits = (2048, 3072, 2048, 4096)[i % 4]
    k = rsa.generate(rng, bits)
    blen = lambda v: v.to_bytes((v.bit_length() + 7) // 8, "big")  # noqa: E731
    out = [(f"rsa_load {h(blen(k.n))} {h(blen(k.e))} {h(blen(k.d))} {h(blen(k.p))} {h(blen(k.q))}", "eq", ["ok"])]
    for j in range(per_key):
        hname = ("SHA2-256", "SHA2-384", "SHA2-512", "SHA3-256", "SHA3-512")[j % 5]
        hl = rsa.hlen(hname)
        digest = rsa.hash_(hname, rng.randbytes(rng.randrange(0, 64)))
        sig = rsa.pkcs1_sign(k, hname, digest)
        out.append((f"rsa_sign_pkcs1 {hname} {h(digest)}", "eq", [sig.hex()]))
        out.append((f"rsa_verify_pkcs1 {hname} {h(digest)} {h(sig)}", "eq", ["ok"]))
        # PSS: OpenTLS signs (random salt of the digest length), the reference verifies.
        out.append((f"rsa_sign_pss {hname} digest {h(digest)}", "post", ("pss", (k.n, k.e, hname, digest, hl))))
        # PSS: the reference signs with a random salt length, OpenTLS verifies.
        slen = rng.randrange(0, k.k - hl - 2 + 1 - (1 if (k.bits - 1) % 8 == 0 else 0))
        psig = rsa.pss_sign(k, hname, digest, rng.randbytes(slen))
        out.append((f"rsa_verify_pss {hname} {slen} {h(digest)} {h(psig)}", "eq", ["ok"]))
        out.append((f"rsa_verify_pss {hname} auto {h(digest)} {h(psig)}", "eq", ["ok"]))
        out.append((f"rsa_verify_pss {hname} {slen} {h(_flip(digest, rng))} {h(psig)}", "err", None))
        # OAEP both ways.
        label = rng.randbytes(rng.randrange(0, 20))
        msg = rng.randbytes(rng.randrange(0, k.k - 2 * hl - 2 + 1))
        ct = rsa.oaep_encrypt(k, hname, label, msg, rng.randbytes(hl))
        out.append((f"rsa_decrypt_oaep {hname} {h(label)} {h(ct)}", "eq", [h(msg)]))
        out.append((f"rsa_encrypt_oaep {hname} {h(label)} {h(msg)}", "post", ("oaep", (k.n, k.e, k.d, hname, label, msg))))
    return out


# --- Post-checks (OpenTLS output, Python judge) ---------------------------------


def post_check(args):
    checker, ctx, fields = args
    if fields and fields[0] == "ERR":
        return False
    if checker == "ecdsa":
        cname, qb, digest = ctx
        c = nist_ec.curve(cname)
        return nist_ec.ecdsa_verify(c, c.decode(qb), digest, int(fields[0], 16), int(fields[1], 16))
    if checker == "mldsa":
        lvl, pk, ctx_, msg = ctx
        return mldsa.verify(lvl, pk, msg, unh(fields[0]), ctx_)
    if checker == "pss":
        n, e, hname, digest, slen = ctx
        return rsa.pss_verify(rsa.Key(n, e, None), hname, digest, unh(fields[0]), slen)
    if checker == "oaep":
        n, e, d, hname, label, msg = ctx
        return rsa.oaep_decrypt(rsa.Key(n, e, d), hname, label, unh(fields[0])) == msg
    raise KeyError(checker)


# family -> (case function, number of cases as a function of (n_fast, n_pqc))
FAMILIES = {
    "SHA-2 / SHA-3 / SHAKE": (case_hash, lambda nf, npq: nf),
    "HMAC / HKDF / PBKDF2": (case_mac_kdf, lambda nf, npq: nf),
    "AES-GCM / AES-GCM-SIV / ChaCha20-Poly1305 / AES-KW / KWP": (case_aead, lambda nf, npq: nf),
    "Argon2d / Argon2i / Argon2id (versions 0x10, 0x13)": (case_argon2, lambda nf, npq: max(3, nf // 4)),
    "X25519 / X448": (case_xdh, lambda nf, npq: max(1, nf // 4)),
    "Ed25519 / Ed448": (case_eddsa, lambda nf, npq: max(1, nf // 4)),
    "ECDSA (RFC 6979 + random) / ECDH, P-256 / P-384": (case_ecdsa, lambda nf, npq: max(2, nf // 4)),
    "ML-KEM-512 / 768 / 1024": (case_mlkem, lambda nf, npq: npq),
    "ML-DSA-44 / 65 / 87": (case_mldsa, lambda nf, npq: npq),
    "RSA (PKCS#1 v1.5, PSS, OAEP; 2048 / 3072 / 4096)": (case_rsa, lambda nf, npq: max(1, npq // 5)),
}


def _run_case(args):
    family, seed, i, per_key = args
    fn = FAMILIES[family][0]
    return fn(seed, i, per_key) if fn is case_rsa else fn(seed, i)


def run(rep, oracle, pool, seed, n_fast, n_pqc, only=None):
    jobs = []
    for family, (_, count) in FAMILIES.items():
        if only and not any(o.lower() in family.lower() for o in only):
            continue
        jobs += [(family, seed, i, max(2, n_fast // 25)) for i in range(count(n_fast, n_pqc))]
    results = pool.map(_run_case, jobs, chunksize=1)
    items = [(job[0], job[2], it) for job, res in zip(jobs, results) for it in res]
    answers = oracle.batch([it[0] for _, _, it in items])
    posts = [(k, (it[2][0], it[2][1], ans)) for k, ((_, _, it), ans) in enumerate(zip(items, answers)) if it[1] == "post"]
    post_ok = dict(zip((k for k, _ in posts), pool.map(post_check, [p for _, p in posts], chunksize=1)))
    current = None
    for k, ((family, i, (line, kind, data)), ans) in enumerate(zip(items, answers)):
        if family != current:
            rep.section(f"Cross-check: {family}")
            current = family
        what = f"case {i}: {line[:90]}"
        if kind == "eq":
            rep.equal(data, ans, what)
        elif kind == "err":
            rep.check(ans[0] == "ERR", f"{what} (must be refused)")
        else:
            rep.check(post_ok[k], f"{what} (OpenTLS output checked by the reference: {data[0]})")
