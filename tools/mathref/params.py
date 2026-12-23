"""Mathematical parameter checks (exact integer arithmetic) and comparison
of the constants recomputed from their definition with the tables of the
OpenTLS source (Rust literals parsed from the source, computed tables taken
from the `mathref_dump` test)."""

import random

import aes
import chacha
import edwards
import mldsa
import mlkem
import nist_ec
import nt
import sha2
import sha3
from util import limbs_to_int, read_source, rust_array, rust_scalar, rust_struct_field


def _ints(dump, name, base=16):
    return [int(x, base) for x in dump[name]]


# --- GF(2)[x] helpers (Rabin irreducibility test) ----------------------------


def _pmod(a, m):
    dm = m.bit_length() - 1
    while a and a.bit_length() - 1 >= dm:
        a ^= m << (a.bit_length() - 1 - dm)
    return a


def _pmulmod(a, b, m):
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a = _pmod(a << 1, m)
    return r


def _pgcd(a, b):
    while b:
        a, b = b, _pmod(a, b)
    return a


def rabin_irreducible(f):
    """Rabin's test: f of degree n is irreducible over GF(2) iff
    x^(2^n) = x mod f and gcd(x^(2^(n/r)) - x, f) = 1 for every prime r | n."""
    n = f.bit_length() - 1
    primes = [r for r in range(2, n + 1) if n % r == 0 and nt.is_prime_exhaustive(r)]

    def x_pow_2k(k):
        t = 2  # x
        for _ in range(k):
            t = _pmulmod(t, t, f)
        return t

    if x_pow_2k(n) != 2:
        return False
    return all(_pgcd(f, x_pow_2k(n // r) ^ 2) == 1 for r in primes)


def _reverse_poly(f):
    n = f.bit_length() - 1
    return int(f"{f:0{n + 1}b}"[::-1], 2)


# --- Sections ------------------------------------------------------------------


def nist_curves(rep):
    rep.section("Parameters: P-256, P-384 (SP 800-186)")
    src = read_source("ec/curves.rs")
    for name, rust in (("P-256", "P256"), ("P-384", "P384")):
        std = nist_ec.CURVES[name]
        c = nist_ec.curve(name)
        for f, key in (("p", "p"), ("b", "b"), ("gx", "gx"), ("gy", "gy"), ("n", "n")):
            rep.check(limbs_to_int(rust_struct_field(src, rust, f)) == std[key], f"{name}: OpenTLS {f} = SP 800-186 value")
        p, n, b = c.p, c.n, c.b
        rep.check(nt.is_probable_prime(p), f"{name}: p prime (BPSW)")
        rep.check(nt.is_probable_prime(n), f"{name}: n prime (BPSW)")
        rep.check(c.a == p - 3, f"{name}: a = -3")
        rep.check(p % 4 == 3, f"{name}: p = 3 mod 4 (square root by exponentiation)")
        rep.check((4 * pow(c.a, 3, p) + 27 * b * b) % p != 0, f"{name}: non-singular (4a^3 + 27b^2 != 0)")
        rep.check(c.on_curve(c.g), f"{name}: G on the curve")
        rep.check(c.mul(n, c.g) is None and c.mul(n - 1, c.g) is not None, f"{name}: n*G = O, (n-1)*G != O")
        rep.check(nt.hasse_cofactors(p, n) == [1], f"{name}: cofactor 1 (only multiple of n in the Hasse interval)")
        rep.check(n != p, f"{name}: not anomalous (n != p)")
        rep.check(all(pow(p, k, n) != 1 for k in range(1, 101)), f"{name}: embedding degree > 100 (MOV)")
    rep.check(nist_ec.CURVES["P-256"]["p"] == 2**256 - 2**224 + 2**192 + 2**96 - 1, "P-256: p = 2^256 - 2^224 + 2^192 + 2^96 - 1")


def curve25519(rep, dump):
    rep.section("Parameters: Curve25519 / edwards25519 (RFC 7748, RFC 8032)")
    p, L, d = edwards.P25519, edwards.L25519, edwards.D25519
    E = edwards.ED25519
    rep.check(nt.is_probable_prime(p), "p = 2^255 - 19 prime (BPSW)")
    rep.check(nt.is_probable_prime(L), "l prime (BPSW)")
    rep.check(limbs_to_int(_ints(dump, "ed25519.L")) == L, "OpenTLS l = 2^252 + 27742317777372353535851937790883648493")
    rep.check(d == 0x52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3, "d = -121665/121666 = RFC 8032 value")
    rep.check(not nt.is_square(d, p), "d non-square (complete addition law)")
    rep.check(nt.is_square(-1, p) and p % 4 == 1, "a = -1 square (p = 1 mod 4)")
    rep.check(edwards.SQRT_M1 ** 2 % p == p - 1, "sqrt(-1)^2 = -1")
    rep.check(E.on_curve(E.B), "base point (y = 4/5, x even) on the curve")
    rep.check(E.B[0] == 15112221349535400772501151409588531511454012693041857206046113283949847762202, "base point x = RFC 8032 value")
    rep.check(E.mul(L, E.B) == (0, 1) and E.mul(L - 1, E.B) != (0, 1), "l*B = O (neutral (0, 1)), (l-1)*B != O")
    rep.check(nt.hasse_cofactors(p, L) == [8], "cofactor 8 (only multiple of l in the Hasse interval)")
    A = edwards.A25519
    rep.check(2 * (E.a + d) * pow(E.a - d, -1, p) % p == A, "Montgomery A = 2(a + d)/(a - d) = 486662")
    rep.check((A - 2) // 4 == 121665 and (A - 2) % 4 == 0, "a24 = (A - 2)/4 = 121665")
    x, y = E.B
    u = (1 + y) * pow(1 - y, -1, p) % p
    rep.check(u == 9, "birational map u = (1 + y)/(1 - y) sends B to u = 9")
    v = nt.sqrt_mod(-(A + 2), p) * u * pow(x, -1, p) % p
    rep.check((v * v - (u**3 + A * u * u + u)) % p == 0, "image (u, v) of B on v^2 = u^3 + A u^2 + u")
    rng = random.Random(25519)
    for i in range(8):
        k = rng.randbytes(32)
        kk = int.from_bytes(k, "little") & ((1 << 254) - 8) | (1 << 254)
        _, ye = E.mul(kk, E.B)
        ue = (1 + ye) * pow(1 - ye, -1, p) % p
        rep.check(edwards.x25519(k, edwards.X25519_BASE) == ue.to_bytes(32, "little"), f"X25519(k, 9) = u(k*B_ed25519), sample {i}")


def curve448(rep, dump):
    rep.section("Parameters: Curve448 / edwards448 (RFC 7748, RFC 8032)")
    p, L, d = edwards.P448, edwards.L448, edwards.D448
    E = edwards.ED448
    src = read_source("curve448/mod.rs")
    rep.check(int.from_bytes(bytes(rust_array(src, "BX")), "little") == E.B[0], "OpenTLS base point x = RFC 8032 value")
    rep.check(int.from_bytes(bytes(rust_array(src, "BY")), "little") == E.B[1], "OpenTLS base point y = RFC 8032 value")
    rep.check(limbs_to_int(_ints(dump, "ed448.L")) == L, "OpenTLS l = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885")
    rep.check(nt.is_probable_prime(p), "p = 2^448 - 2^224 - 1 prime (BPSW)")
    rep.check(nt.is_probable_prime(L), "l prime (BPSW)")
    rep.check(not nt.is_square(d, p), "d = -39081 non-square (complete addition law)")
    rep.check(p % 4 == 3, "p = 3 mod 4 (a = 1 trivially square)")
    rep.check(E.on_curve(E.B), "base point on the curve")
    rep.check(edwards.recover_x448(E.B[1], E.B[0] & 1) == E.B[0], "base point x recovered from y (RFC 8032 §5.2.3)")
    rep.check(E.mul(L, E.B) == (0, 1) and E.mul(L - 1, E.B) != (0, 1), "l*B = O, (l-1)*B != O")
    rep.check(nt.hasse_cofactors(p, L) == [4], "cofactor 4 (only multiple of l in the Hasse interval)")
    A = edwards.A448
    rep.check((A - 2) // 4 == 39081 and (A - 2) % 4 == 0, "a24 = (A - 2)/4 = 39081 = -d")

    def iso(pt):
        x, y = pt
        u = y * y * pow(x * x, -1, p) % p
        v = (2 - x * x - y * y) * y * pow(x, -3, p) % p
        return u, v

    u, v = iso(E.B)
    rep.check(u == 5, "4-isogeny (u, v) = (y^2/x^2, (2 - x^2 - y^2) y/x^3) sends B to u = 5")
    rep.check((v * v - (u**3 + A * u * u + u)) % p == 0, "image of B on v^2 = u^3 + 156326 u^2 + u")
    rng = random.Random(448)
    for i in range(6):
        k = rng.randbytes(56)
        kb = bytearray(k)
        kb[0] &= 252
        kb[55] |= 128
        ue, _ = iso(E.mul(int.from_bytes(kb, "little"), E.B))
        rep.check(edwards.x448(k, edwards.X448_BASE) == ue.to_bytes(56, "little"), f"X448(k, 5) = u(isogeny(k*B_ed448)), sample {i}")


def _negacyclic(a, b, q):
    n = len(a)
    c = [0] * n
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                if i + j < n:
                    c[i + j] += x * y
                else:
                    c[i + j - n] -= x * y
    return [v % q for v in c]


def mlkem_params(rep, dump):
    rep.section("Parameters: ML-KEM (FIPS 203), q = 3329, zeta = 17")
    q = mlkem.Q
    rep.check(nt.is_prime_exhaustive(q), "q = 3329 prime (trial division: proof)")
    rep.check(nt.multiplicative_order(17, q) == 256, "17 has order 256 mod q (primitive 256th root of unity)")
    rep.check((q - 1) % 256 == 0 and (q - 1) % 512 != 0, "256 | q - 1, 512 does not: X^256 + 1 splits into 128 quadratics only")
    rep.check(pow(17, 128, q) == q - 1, "zeta^128 = -1")
    gammas = mlkem.GAMMAS
    rep.check(len(set(gammas)) == 128 and all(pow(g, 128, q) == q - 1 for g in gammas), "gamma_i = zeta^(2 BitRev7(i) + 1): the 128 distinct roots of Y^128 + 1, so X^256 + 1 = prod (X^2 - gamma_i)")

    def mont_centered(z):
        m = (z << 16) % q
        return m - q if m > q // 2 else m

    rep.equal([mont_centered(z) for z in mlkem.ZETAS], _ints(dump, "mlkem.zetas", 10), "ZETAS[i] = zeta^BitRev7(i) * 2^16 mod q (centred)")
    rep.equal([mont_centered(g) for g in mlkem.GAMMAS], _ints(dump, "mlkem.gammas", 10), "GAMMAS[i] = zeta^(2 BitRev7(i) + 1) * 2^16 mod q (centred)")
    qinv = _ints(dump, "mlkem.qinv", 10)[0]
    rep.check((qinv * q) % (1 << 16) == 1 and -(1 << 15) <= qinv < (1 << 15), "QINV = q^-1 mod 2^16 (signed 16-bit)")
    for rel in ("pqc/mlkem.rs", "arch/x86_64/mlkem_ntt.rs"):
        f = rust_scalar(read_source(rel), "F")
        rep.check(f % q == (pow(2, 32, q) * pow(128, -1, q)) % q, f"{rel}: F = {f} = 2^32/128 mod q (Montgomery factor and 128^-1)")
    v = ((1 << 26) + q // 2) // q
    rep.check(v == 20159, "Barrett V = floor((2^26 + q/2)/q) = 20159")
    ok = True
    for a in range(-(1 << 15), 1 << 15):
        t = ((a * v) >> 16) + (1 << 9) >> 10
        r = a - t * q
        if t != (a * v + (1 << 25)) >> 26 or r % q != a % q or not -(q - 1) // 2 <= r <= (q - 1) // 2:
            ok = False
            break
    rep.check(ok, "Barrett reduction exhaustive over all 2^16 i16 inputs: nested floors exact, output = a mod q in [-(q-1)/2, (q-1)/2]")
    rng = random.Random(3329)
    for i in range(3):
        a = [rng.randrange(q) for _ in range(256)]
        b = [rng.randrange(q) for _ in range(256)]
        rep.check(mlkem.intt(mlkem.ntt(a)) == a, f"reference NTT^-1(NTT(f)) = f, sample {i}")
        rep.check(mlkem.intt(mlkem.mul_ntt(mlkem.ntt(a), mlkem.ntt(b))) == _negacyclic(a, b, q), f"reference NTT product = product in Z_q[X]/(X^256 + 1), sample {i}")


def mldsa_params(rep, dump):
    rep.section("Parameters: ML-DSA (FIPS 204), q = 8380417, zeta = 1753")
    q = mldsa.Q
    rep.check(nt.is_prime_exhaustive(q), "q = 8380417 prime (trial division: proof)")
    rep.check(q == 2**23 - 2**13 + 1, "q = 2^23 - 2^13 + 1")
    rep.check(nt.multiplicative_order(1753, q) == 512, "1753 has order 512 mod q (primitive 512th root of unity)")
    rep.check(pow(1753, 256, q) == q - 1, "zeta^256 = -1: X^256 + 1 splits completely")
    rep.equal(mldsa.ZETAS, _ints(dump, "mldsa.zetas", 10), "ZETAS[m] = zeta^BitRev8(m) mod q")
    rep.equal([(z << 32) // q for z in mldsa.ZETAS], _ints(dump, "mldsa.zetas_shoup", 10), "ZETAS_SHOUP[m] = floor(zeta_m * 2^32 / q)")
    rep.equal([q - z for z in mldsa.ZETAS], _ints(dump, "mldsa.neg_z", 10), "NEG_Z[m] = -zeta_m mod q")
    rep.equal([((q - z) << 32) // q for z in mldsa.ZETAS], _ints(dump, "mldsa.neg_zs", 10), "NEG_ZS[m] = floor((-zeta_m mod q) * 2^32 / q)")
    for rel in ("pqc/mldsa.rs", "arch/x86_64/mldsa_ntt.rs", "arch/x86_64/mldsa_ntt_avx2.rs"):
        f = rust_scalar(read_source(rel), "F")
        rep.check(f * 256 % q == 1, f"{rel}: F = {f} = 256^-1 mod q")
    for lvl, (tau, lam, g1, g2, k, l, eta, beta, omega) in mldsa.PARAMS.items():
        rep.check(beta == tau * eta, f"ML-DSA-{lvl}: beta = tau * eta")
        rep.check((q - 1) % (2 * g2) == 0, f"ML-DSA-{lvl}: 2 gamma2 | q - 1")
    rng = random.Random(8380417)
    for i in range(3):
        a = [rng.randrange(q) for _ in range(256)]
        b = [rng.randrange(q) for _ in range(256)]
        rep.check(mldsa.intt(mldsa.ntt(a)) == a, f"reference NTT^-1(NTT(f)) = f, sample {i}")
        rep.check(mldsa.intt(mldsa.pmul(mldsa.ntt(a), mldsa.ntt(b))) == _negacyclic(a, b, q), f"reference NTT product = product in Z_q[X]/(X^256 + 1), sample {i}")


def hash_constants(rep, dump):
    rep.section("Parameters: SHA-2 constants (FIPS 180-4 §4.2, §5.3)")
    rep.equal(sha2.K256, _ints(dump, "sha256.K"), "SHA-256 K = first 32 bits of frac(cbrt(first 64 primes))")
    rep.equal(sha2.IV256, _ints(dump, "sha256.IV"), "SHA-256 H(0) = first 32 bits of frac(sqrt(first 8 primes))")
    rep.equal(sha2.K512, _ints(dump, "sha512.K"), "SHA-384/512 K = first 64 bits of frac(cbrt(first 80 primes))")
    rep.equal(sha2.IV512, _ints(dump, "sha512.IV"), "SHA-512 H(0) = first 64 bits of frac(sqrt(first 8 primes))")
    rep.equal(sha2.IV384, _ints(dump, "sha384.IV"), "SHA-384 H(0) = first 64 bits of frac(sqrt(9th..16th primes))")

    rep.section("Parameters: Keccak-f[1600] (FIPS 202 §3.2)")
    for rel in ("digest/sha3/keccak.rs", "arch/x86_64/keccak_x8.rs", "arch/x86_64/keccak_x4_avx2.rs", "arch/x86_64/keccak_avx512.rs"):
        rep.equal(sha3.RC, rust_array(read_source(rel), "RC"), f"{rel}: iota constants = LFSR rc(t) (algorithm 5)")
    offs = sorted(sha3.RHO[x][y] for x in range(5) for y in range(5))
    rep.check(sha3.RHO[0][0] == 0 and len(set(offs)) == 25, "rho offsets: 25 distinct values (walk of §3.2.2)")
    for seed in range(4):
        st = _ints(dump, f"keccak.in.{seed}")
        rep.equal(sha3.keccak_f(st), _ints(dump, f"keccak.out.{seed}"), f"dispatched Keccak-f[1600] permutation, state {seed}")
    rep.check(rabin_irreducible(0x11B), "AES/GF(2^8) modulus x^8 + x^4 + x^3 + x + 1 irreducible (Rabin)")


def keccak8(rep, dump):
    """8-way batch: inputs are derived like the dump test (SplitMix64)."""
    M = (1 << 64) - 1

    def splitmix(seed):
        out, x = [], seed
        for _ in range(25):
            x = (x + 0x9E3779B97F4A7C15) & M
            z = x
            z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M
            z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M
            out.append(z ^ (z >> 31))
        return out

    for i in range(100, 108):
        rep.equal(sha3.keccak_f(splitmix(i)), _ints(dump, f"keccak8.out.{i}"), f"8-way Keccak-f[1600] batch, lane {i - 100}")


def aes_constants(rep, dump):
    rep.section("Parameters: AES S-box (FIPS 197 §5.1.1), GHASH / POLYVAL fields")
    rep.equal(aes.SBOX, _ints(dump, "aes.sbox"), "S-box = affine(GF(2^8) inverse), all 256 inputs (exhaustive)")
    rep.equal(aes.INV_SBOX, _ints(dump, "aes.inv_sbox"), "inverse S-box, all 256 inputs (exhaustive)")
    rep.check(all(aes.gf8_mul(x, aes.gf8_inv(x)) == 1 for x in range(1, 256)), "x * x^-1 = 1 for all non-zero x in GF(2^8)")
    rep.check(all(s != x and s != x ^ 0xFF for x, s in enumerate(aes.SBOX)), "S-box has no fixed point and no opposite fixed point")
    ghash_poly = (1 << 128) | 0x87
    rep.check(rabin_irreducible(ghash_poly), "GHASH modulus x^128 + x^7 + x^2 + x + 1 irreducible (Rabin)")
    rep.check(rabin_irreducible(aes.POLYVAL_POLY), "POLYVAL modulus x^128 + x^127 + x^126 + x^121 + 1 irreducible (Rabin)")
    rep.check(_reverse_poly(ghash_poly) == aes.POLYVAL_POLY, "POLYVAL modulus = reciprocal of the GHASH modulus (RFC 8452 appendix A)")
    rep.check(aes.gf128_mulmod(aes.X_INV_128, 1 << 128, aes.POLYVAL_POLY) == 1, "x^-128 * x^128 = 1 in the POLYVAL field")
    rep.check(nt.is_probable_prime(chacha.P1305), "Poly1305 p = 2^130 - 5 prime (BPSW)")
    rep.check(b"expand 32-byte k" == b"".join(c.to_bytes(4, "little") for c in (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)), "ChaCha20 constants = 'expand 32-byte k'")


def run(rep, dump):
    nist_curves(rep)
    curve25519(rep, dump)
    curve448(rep, dump)
    mlkem_params(rep, dump)
    mldsa_params(rep, dump)
    hash_constants(rep, dump)
    keccak8(rep, dump)
    aes_constants(rep, dump)
