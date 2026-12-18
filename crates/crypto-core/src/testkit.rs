//! Tools for internal verification tests (`proofs`): exact-integer oracle
//! (Python), deterministic generator, limb-representation conversions.
//! Compiled for tests only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

/// Deterministic xorshift64 generator (test inputs).
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    /// Next word.
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Runs `script` under Python (`-I`) with `input` on stdin; returns the
/// output lines. Python is the exact-integer oracle (native big integers),
/// independent of the code under test.
pub(crate) fn python(script: &str, input: &str) -> Vec<String> {
    let mut child = Command::new("python3")
        .args(["-I", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3 required for the verification tests");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "Python script failed");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// `limbs` of `radix` bits (not necessarily reduced) as decimal text
/// `l0,l1,…` (Python recombines the value: `Σ lᵢ·2^(radix·i)`).
pub(crate) fn limbs(l: &[u64]) -> String {
    let mut s = String::new();
    for (i, w) in l.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        write!(s, "{w}").unwrap();
    }
    s
}

/// Little-endian bytes as a hex integer (`0x…`).
pub(crate) fn le_hex(b: &[u8]) -> String {
    let mut s = String::from("0x0");
    for x in b.iter().rev() {
        write!(s, "{x:02x}").unwrap();
    }
    s
}

/// Normalizes a hex integer (`0x00ab` → `0xab`) for comparison.
pub(crate) fn norm_hex(s: &str) -> String {
    let t = s.trim_start_matches("0x").trim_start_matches('0');
    format!("0x{}", if t.is_empty() { "0" } else { t })
}

/// Little-endian 64-bit limbs as a hex integer (`0x…`).
pub(crate) fn words_hex(w: &[u64]) -> String {
    let mut s = String::from("0x0");
    for x in w.iter().rev() {
        write!(s, "{x:016x}").unwrap();
    }
    norm_hex(&s)
}

/// Curve parameter checks (Python): primality (Miller–Rabin, 64 bases),
/// generator on the curve, exact generator order (`n·G` neutral and
/// `G ≠` neutral), cofactor consistent with the Hasse bound. Each input
/// line: `w p a b gx gy n h` (Weierstrass form `y² = x³ + ax + b`) or
/// `e p d gx gy n h` (twisted Edwards `a·x² + y² = 1 + d·x²y²` with `a` =
/// `±1` in the leading field: `e1` or `e-1`). Output `ok` or the failure reason.
pub(crate) const CURVE_SCRIPT: &str = r"
import sys, random, math
def is_prime(n):
    if n < 2: return False
    d, s = n - 1, 0
    while d % 2 == 0: d //= 2; s += 1
    rnd = random.Random(7)
    for _ in range(64):
        a = rnd.randrange(2, n - 1); x = pow(a, d, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1: break
        else: return False
    return True
def wmul(k, P, a, p):
    R = None
    def add(P, Q):
        if P is None: return Q
        if Q is None: return P
        (x1, y1), (x2, y2) = P, Q
        if x1 == x2 and (y1 + y2) % p == 0: return None
        if P == Q: l = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
        else: l = (y2 - y1) * pow(x2 - x1, -1, p) % p
        x3 = (l * l - x1 - x2) % p
        return (x3, (l * (x1 - x3) - y1) % p)
    for bit in bin(k)[2:]:
        R = add(R, R)
        if bit == '1': R = add(R, P)
    return R
def emul(k, P, a, d, p):
    def add(P, Q):
        (x1, y1), (x2, y2) = P, Q
        t = d * x1 * x2 * y1 * y2 % p
        return ((x1 * y2 + y1 * x2) * pow(1 + t, -1, p) % p,
                (y1 * y2 - a * x1 * x2) * pow(1 - t, -1, p) % p)
    R = (0, 1)
    for bit in bin(k)[2:]:
        R = add(R, R)
        if bit == '1': R = add(R, P)
    return R
for line in sys.stdin:
    f = line.split()
    kind = f[0]; v = [int(x, 16) for x in f[1:]]
    if kind == 'w':
        p, a, b, gx, gy, n, h = v
        on = (gy * gy - gx ** 3 - a * gx - b) % p == 0
        order = wmul(n, (gx, gy), a, p) is None
        disc = (4 * a ** 3 + 27 * b * b) % p != 0
    else:
        a = 1 if kind == 'e1' else -1
        p, d, gx, gy, n, h = v
        on = (a * gx * gx + gy * gy - 1 - d * gx * gx * gy * gy) % p == 0
        order = emul(n, (gx, gy), a, d, p) == (0, 1) and (gx, gy) != (0, 1)
        disc = d % p not in (0, a % p)
    hasse = abs(p + 1 - h * n) <= 2 * math.isqrt(p) + 2
    checks = [('p prime', is_prime(p)), ('n prime', is_prime(n)), ('G on the curve', on),
              ('order of G', order), ('Hasse', hasse), ('non-singular', disc)]
    bad = [name for name, ok in checks if not ok]
    print('ok' if not bad else ','.join(bad))
";

/// Welford statistics (running mean and variance).
#[derive(Default, Clone, Copy)]
struct Stat {
    /// Count.
    n: f64,
    /// Mean.
    mean: f64,
    /// Sum of squared deviations.
    m2: f64,
}

impl Stat {
    /// Adds a sample.
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }

    /// Unbiased variance.
    fn var(&self) -> f64 {
        if self.n > 1.0 {
            self.m2 / (self.n - 1.0)
        } else {
            0.0
        }
    }
}

/// One dudect pass (Reparaz et al., 2017): inputs prepared in advance
/// (class 0 / 1 drawn at random), `run` timed `batch` times per sample,
/// Welch t-test after cropping at several percentiles; returns the worst
/// `|t|`.
fn dudect_pass<I>(
    samples: usize,
    batch: usize,
    seed: u64,
    prepare: &mut impl FnMut(u8, &mut Rng) -> I,
    run: &mut impl FnMut(&I),
) -> f64 {
    use std::hint::black_box;
    use std::time::Instant;
    let mut rng = Rng(seed);
    let inputs: Vec<(u8, I)> = (0..samples)
        .map(|_| {
            let class = (rng.next() & 1) as u8;
            (class, prepare(class, &mut rng))
        })
        .collect();
    for (_, i) in inputs.iter().take(samples / 20) {
        run(black_box(i));
    }
    let mut meas = Vec::with_capacity(samples);
    for (class, i) in &inputs {
        let t = Instant::now();
        for _ in 0..batch {
            run(black_box(i));
        }
        meas.push((*class, t.elapsed().as_nanos() as f64));
    }
    let mut sorted: Vec<f64> = meas.iter().map(|m| m.1).collect();
    sorted.sort_by(f64::total_cmp);
    let mut worst: f64 = 0.0;
    for pct in [1.0, 0.99, 0.95, 0.9, 0.75, 0.5] {
        let cut = sorted
            .get(((sorted.len() as f64 - 1.0) * pct) as usize)
            .copied()
            .unwrap_or(f64::MAX);
        let mut s = [Stat::default(); 2];
        for &(c, x) in &meas {
            if x <= cut {
                s[usize::from(c)].push(x);
            }
        }
        let se = (s[0].var() / s[0].n + s[1].var() / s[1].n).sqrt();
        let t = if se == 0.0 {
            0.0
        } else {
            (s[0].mean - s[1].mean) / se
        };
        if t.abs() > worst.abs() {
            worst = t;
        }
    }
    worst.abs()
}

/// Constant-time audit of an internal operation: `|t| > 4.5` flags a likely
/// leak. A single measurement above the threshold is replayed (at most
/// twice, with fresh draws): only a reproducible leak fails the test (system
/// noise produces isolated false positives). Run in release by
/// `scripts/ct-audit.sh`.
pub(crate) fn assert_constant_time<I>(
    name: &str,
    samples: usize,
    batch: usize,
    mut prepare: impl FnMut(u8, &mut Rng) -> I,
    mut run: impl FnMut(&I),
) {
    let mut ts = Vec::new();
    for seed in [
        0x9e37_79b9_7f4a_7c15u64,
        0x2545_f491_4f6c_dd1d,
        0x0123_4567_89ab_cdef,
    ] {
        let t = dudect_pass(samples, batch, seed, &mut prepare, &mut run);
        ts.push(t);
        if t < 4.5 {
            println!("{name:<48} |t| = {t:>6.2}  ok");
            return;
        }
    }
    panic!("{name}: reproducible leak, |t| = {ts:.2?}");
}

#[cfg(test)]
mod harness_controls {
    use super::*;
    use std::hint::black_box;

    /// Positive control: an early-exit comparison (equal / differs at the
    /// start) must be detected, otherwise the harness is blind.
    #[test]
    #[ignore = "dudect: scripts/ct-audit.sh"]
    fn harness_detects_early_exit() {
        let a = [0x5au8; 64];
        let mut prep = |c: u8, _: &mut Rng| {
            let mut b = a;
            if c == 1 {
                b[0] ^= 1;
            }
            b
        };
        let mut run = |b: &[u8; 64]| {
            black_box(a.iter().zip(b).all(|(x, y)| x == y));
        };
        let t = dudect_pass(200_000, 20, 1, &mut prep, &mut run);
        println!("positive control (early exit)                    |t| = {t:>6.2}");
        assert!(t > 4.5, "blind harness: |t| = {t}");
    }

    /// A/A negative control: two classes drawn from the same distribution must
    /// not be distinguished.
    #[test]
    #[ignore = "dudect: scripts/ct-audit.sh"]
    fn harness_aa_control() {
        let mut prep = |_: u8, r: &mut Rng| r.next();
        let mut run = |x: &u64| {
            black_box(x.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(17));
        };
        let t = (0..3)
            .map(|s| dudect_pass(200_000, 50, s + 11, &mut prep, &mut run))
            .fold(f64::MAX, f64::min);
        println!("A/A control                                      |t| = {t:>6.2}");
        assert!(t < 4.5, "A/A control failed: |t| = {t}");
    }
}
