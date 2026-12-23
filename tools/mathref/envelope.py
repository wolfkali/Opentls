"""Step 4: the known-answer vectors of the OpenTLS envelope
(`docs/specs/envelope.md`, `crates/opentls/src/seal.rs` tests), recomputed
from the specification with the reference primitives: Argon2id
(`argon2.py`), HMAC-SHA-256 (`hmackdf.py`) and AES-256-GCM-SIV (`aes.py`).

The expected values are read from the Rust test source (string constants),
so a vector changed on one side only is reported. The inputs (keys,
passwords, salts, nonces) are those stated in the Rust tests and repeated
here. Vectors with the minimum envelope parameters (19 MiB, 2 passes,
1 lane) take about 10 s each in pure Python and are always checked; the
profile parameters (64 MiB / 3 passes / 4 lanes, 128 MiB / 4 passes /
4 lanes) take about 1 and 3.5 min (in parallel) and are checked with `--slow`.
"""

import os
import re

import aes
import argon2
import hmackdf
from util import ROOT

SEAL_RS = os.path.join(ROOT, "crates", "opentls", "src", "seal.rs")

MAGIC, VERSION = b"OTLS", 1
# Kinds and algorithms (envelope.md §2, §3).
SEALED, PASSWORD_HASH, PROTECTED_KEY = 0x01, 0x03, 0x04
AES256_GCM_SIV, ARGON2ID, ARGON2ID_AES256_GCM_SIV = 0x0001, 0x0201, 0x0301
KEY_ID_LABEL = b"OpenTLS sealing key id v1"

# Argon2id costs (memory KiB, passes, lanes), envelope.md §2 and §6.
MIN = (19_456, 2, 1)
STANDARD = (65_536, 3, 4)
SOVEREIGN = (131_072, 4, 4)


def _field(v):
    return len(v).to_bytes(4, "big") + v


def prefix(kind, alg, fields):
    """Header followed by the given fields."""
    return MAGIC + bytes([VERSION, kind]) + alg.to_bytes(2, "big") + b"".join(_field(f) for f in fields)


def key_id(key):
    """envelope.md §5: first 8 bytes of HMAC-SHA-256(key, label)."""
    return hmackdf.hmac("SHA2-256", key, KEY_ID_LABEL)[:8]


def cost_bytes(cost):
    return b"".join(x.to_bytes(4, "big") for x in cost)


def _argon2id(password, salt, cost):
    m, t, p = cost
    return argon2.argon2id(password, salt, t, m, p, 32)


def sealed(key, nonce, aad, plaintext):
    """Sealed-data envelope: AAD = header, key id and nonce fields, then the
    application's AAD; last field = ciphertext || tag."""
    head = prefix(SEALED, AES256_GCM_SIV, [key_id(key), nonce])
    ct, tag = aes.gcm_siv_seal(key, nonce, head + aad, plaintext)
    return head + _field(ct + tag)


def password_hash(password, salt, cost):
    return prefix(PASSWORD_HASH, ARGON2ID, [cost_bytes(cost), salt, _argon2id(password, salt, cost)])


def protected_key(key, password, cost, salt, nonce):
    """Protected-key envelope: the Argon2id output seals the key; AAD =
    everything before the wrapped-key field."""
    head = prefix(PROTECTED_KEY, ARGON2ID_AES256_GCM_SIV, [cost_bytes(cost), salt, key_id(key), nonce])
    ct, tag = aes.gcm_siv_seal(_argon2id(password, salt, cost), nonce, head, key)
    return head + _field(ct + tag)


def kdf_key_id(password, salt, cost):
    """Id of the sealing key derived by `PasswordKdf` (the key itself never
    leaves the API; its HMAC id pins it)."""
    return key_id(_argon2id(password, salt, cost))


# (Rust constant in seal.rs, description, slow?, computation)
VECTORS = [
    ("SEALED_VECTOR", "sealed data: key 0x42 x 32, nonce 0x24 x 12, AAD \"aad\", \"OpenTLS\"", False,
     lambda: sealed(b"\x42" * 32, b"\x24" * 12, b"aad", b"OpenTLS")),
    ("PASSWORD_HASH_VECTOR", "password hash: \"password\", salt 0x01 x 16, 19 MiB / 2 / 1", False,
     lambda: password_hash(b"password", b"\x01" * 16, MIN)),
    ("PROTECTED_KEY_VECTOR", "protected key 0x42 x 32: \"password\", salt 0x03 x 16, nonce 0x04 x 12, 19 MiB / 2 / 1", False,
     lambda: protected_key(b"\x42" * 32, b"password", MIN, b"\x03" * 16, b"\x04" * 12)),
    ("KDF_KEY_ID_MIN", "PasswordKdf key id: \"password\", salt 0x09 x 16, 19 MiB / 2 / 1", False,
     lambda: kdf_key_id(b"password", b"\x09" * 16, MIN)),
    ("KDF_KEY_ID_STANDARD", "PasswordKdf Standard key id: \"password\", salt 0x09 x 16, 64 MiB / 3 / 4", True,
     lambda: kdf_key_id(b"password", b"\x09" * 16, STANDARD)),
    ("KDF_KEY_ID_SOVEREIGN", "PasswordKdf SovereignPqc key id: \"password\", salt 0x09 x 16, 128 MiB / 4 / 4", True,
     lambda: kdf_key_id(b"password", b"\x09" * 16, SOVEREIGN)),
]


def rust_str_const(src, name):
    """Value of `const <name>: &str = "..."` or `= concat!("...", ...)`."""
    m = re.search(r"const " + re.escape(name) + r"\s*:\s*&str\s*=\s*(concat!\((.*?)\)|\"[^\"]*\")\s*;", src, re.S)
    if not m:
        raise KeyError(name)
    return "".join(re.findall(r"\"([^\"]*)\"", m.group(1)))


def _compute(k):
    return VECTORS[k][3]().hex()


def start(pool, slow):
    """Starts the computations in `pool` (slowest first) and returns a
    handle for `report`: they overlap with the other steps."""
    todo = [k for k, v in enumerate(VECTORS) if slow or not v[2]]
    todo.sort(key=lambda k: -VECTORS[k][2])
    return todo, pool.map_async(_compute, todo, chunksize=1)


def report(rep, started, slow):
    todo, pending = started
    results = dict(zip(todo, pending.get()))
    with open(SEAL_RS, encoding="utf-8") as f:
        src = f.read()
    rep.section("OpenTLS envelope vectors (Argon2id, HMAC-SHA-256, AES-256-GCM-SIV)")
    for k, (name, what, _, _) in enumerate(VECTORS):
        if k not in results:
            continue
        try:
            expected = rust_str_const(src, name)
        except KeyError:
            rep.check(False, f"{name}: constant not found in crates/opentls/src/seal.rs")
            continue
        rep.equal([results[k]], [expected], f"{name} ({what})")
    if not slow:
        print("   (64 MiB and 128 MiB profile vectors skipped: add --slow)")
