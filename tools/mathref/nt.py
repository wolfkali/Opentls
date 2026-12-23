"""Number theory for the parameter checks (exact integer arithmetic).

Primality: trial division (a proof below 2^32 when no divisor up to the
square root exists), otherwise Baillie-PSW (Miller-Rabin base 2 followed by
a strong Lucas test with Selfridge parameters, FIPS 186-5 B.3.3 / C.3.3),
plus extra Miller-Rabin rounds with fixed pseudo-random bases. BPSW is
probabilistic, but no composite passing it is known (verified for every
n < 2^64); with the extra rounds the error probability for a random
composite is far below 2^-100. This is NOT a primality certificate.
"""

import math
import random

SMALL_PRIMES = [p for p in range(2, 1000) if all(p % d for d in range(2, math.isqrt(p) + 1))]


def is_prime_exhaustive(n):
    """Trial division up to sqrt(n): a proof, only usable for small n."""
    if n < 2:
        return False
    for d in range(2, math.isqrt(n) + 1):
        if n % d == 0:
            return False
    return True


def _miller_rabin(n, a):
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    x = pow(a, d, n)
    if x in (1, n - 1):
        return True
    for _ in range(s - 1):
        x = x * x % n
        if x == n - 1:
            return True
    return False


def jacobi(a, n):
    """Jacobi symbol (a/n), n odd positive."""
    assert n > 0 and n % 2 == 1
    a %= n
    result = 1
    while a:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a %= n
    return result if n == 1 else 0


def _strong_lucas(n):
    """Strong Lucas probable-prime test, Selfridge method A (FIPS 186-5 B.3.3)."""
    if math.isqrt(n) ** 2 == n:
        return False
    d = 5
    while True:
        j = jacobi(d, n)
        if j == -1:
            break
        if j == 0 and abs(d) != n:
            return False
        d = -d - 2 if d > 0 else -d + 2
    p, q = 1, (1 - d) // 4
    # n + 1 = k * 2^s, k odd.
    k, s = n + 1, 0
    while k % 2 == 0:
        k //= 2
        s += 1

    def half(x):
        return (x + n) // 2 % n if x % 2 else x // 2 % n

    # Binary ladder on (U_k, V_k) with Q^k.
    u, v, qk = 0, 2, 1  # U_0, V_0, Q^0
    for bit in bin(k)[2:]:
        # Doubling.
        u, v = u * v % n, (v * v - 2 * qk) % n
        qk = qk * qk % n
        if bit == "1":
            u, v = half(p * u + v), half(d * u + p * v)
            qk = qk * q % n
    if u == 0 or v == 0:
        return True
    for _ in range(s - 1):
        v = (v * v - 2 * qk) % n
        qk = qk * qk % n
        if v == 0:
            return True
    return False


def is_probable_prime(n, extra_rounds=32):
    """BPSW + `extra_rounds` Miller-Rabin rounds with fixed random bases."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    if n < 1 << 32:
        return is_prime_exhaustive(n)
    if not _miller_rabin(n, 2) or not _strong_lucas(n):
        return False
    rng = random.Random(n & 0xFFFFFFFF)
    return all(_miller_rabin(n, rng.randrange(3, n - 1)) for _ in range(extra_rounds))


def inv(a, m):
    return pow(a, -1, m)


def is_square(a, p):
    """Euler's criterion (p odd prime)."""
    a %= p
    return a == 0 or pow(a, (p - 1) // 2, p) == 1


def sqrt_mod(a, p):
    """A square root of a mod p (Tonelli-Shanks), or None."""
    a %= p
    if a == 0:
        return 0
    if not is_square(a, p):
        return None
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while is_square(z, p):
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c, t, r = i, b * b % p, t * b * b % p, r * b % p
    return r


def hasse_cofactors(p, n):
    """Cofactors h such that h*n lies in the Hasse interval of a curve over F_p.

    If the curve has a point of prime order n, then n divides #E and
    #E = h*n for one of the returned h (Hasse: |#E - (p + 1)| <= 2*sqrt(p)).
    A single result proves the cofactor.
    """
    r = math.isqrt(p) + 1
    lo, hi = p + 1 - 2 * r, p + 1 + 2 * r
    return [h for h in range(max(1, lo // n), hi // n + 1) if lo <= h * n <= hi]


def multiplicative_order(g, q):
    """Order of g in (Z/qZ)* for a small prime q (factoring q - 1)."""
    m, fac, d = q - 1, [], 2
    while d * d <= m:
        if m % d == 0:
            fac.append(d)
            while m % d == 0:
                m //= d
        d += 1
    if m > 1:
        fac.append(m)
    order = q - 1
    for f in fac:
        while order % f == 0 and pow(g, order // f, q) == 1:
            order //= f
    return order
