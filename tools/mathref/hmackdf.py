"""HMAC (RFC 2104 / FIPS 198-1), HKDF (RFC 5869), PBKDF2 (RFC 8018 §5.2)."""

import sha2
import sha3

# name -> (function, block size in bytes, output size)
HASHES = {
    "SHA2-256": (sha2.sha256, 64, 32),
    "SHA2-384": (sha2.sha384, 128, 48),
    "SHA2-512": (sha2.sha512, 128, 64),
    "SHA3-256": (sha3.sha3_256, 136, 32),
    "SHA3-384": (sha3.sha3_384, 104, 48),
    "SHA3-512": (sha3.sha3_512, 72, 64),
}


def hmac(name, key, msg):
    f, block, _ = HASHES[name]
    if len(key) > block:
        key = f(key)
    key = key + b"\x00" * (block - len(key))
    ipad = bytes(k ^ 0x36 for k in key)
    opad = bytes(k ^ 0x5C for k in key)
    return f(opad + f(ipad + msg))


def hkdf_extract(name, salt, ikm):
    if not salt:
        salt = b"\x00" * HASHES[name][2]
    return hmac(name, salt, ikm)


def hkdf_expand(name, prk, info, length):
    hl = HASHES[name][2]
    assert 0 < length <= 255 * hl
    t, okm = b"", b""
    for i in range(1, -(-length // hl) + 1):
        t = hmac(name, prk, t + info + bytes([i]))
        okm += t
    return okm[:length]


def hkdf(name, salt, ikm, info, length):
    return hkdf_expand(name, hkdf_extract(name, salt, ikm), info, length)


def pbkdf2(name, password, salt, iterations, length):
    hl = HASHES[name][2]
    out = b""
    for i in range(1, -(-length // hl) + 1):
        u = hmac(name, password, salt + i.to_bytes(4, "big"))
        acc = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            u = hmac(name, password, u)
            acc ^= int.from_bytes(u, "big")
        out += acc.to_bytes(hl, "big")
    return out[:length]
