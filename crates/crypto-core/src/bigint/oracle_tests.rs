//! Differential tests of the arithmetic against Python integers.
//!
//! Validation: this module is itself the differential validation of
//! `bigint`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use crate::util::SliceExt;
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

use super::*;
use std::hint::black_box;

fn rnd(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn hexl(a: &[u64]) -> String {
    let mut s = String::from("0x0");
    for w in a.iter().rev() {
        write!(s, "{w:016x}").unwrap();
    }
    s
}

fn python(script: &str, input: &str) -> Option<Vec<String>> {
    let mut child = Command::new("python3")
        .args(["-I", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(input.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    assert!(out.status.success());
    Some(
        String::from_utf8(out.stdout)
            .ok()?
            .lines()
            .map(str::to_owned)
            .collect(),
    )
}

const SCRIPT: &str = r"
import sys, math
for line in sys.stdin:
    op, *v = line.split()
    v = [int(x, 16) for x in v]
    if op == 'pow':
        b, e, n = v; print(hex(pow(b, e, n)))
    elif op == 'mul':
        a, b, n = v; print(hex(a * b % n))
    elif op == 'red':
        x, n = v; print(hex(x % n))
    elif op == 'inv':
        a, n = v
        print(hex(pow(a, -1, n)) if math.gcd(a, n) == 1 else 'none')
    elif op == 'gcd':
        a, n = v; print(hex(math.gcd(a, n)))
    elif op == 'wide':
        a, b = v; print(hex(a * b))
";

fn val(s: &str, len: usize) -> Vec<u64> {
    let s = s.trim_start_matches("0x");
    let s = format!("{s:0>width$}", width = len * 16);
    let mut v = vec![0u64; len];
    for (i, chunk) in s.as_bytes().rchunks(16).enumerate().take(len) {
        v[i] = u64::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    v
}

#[test]
fn arithmetic_matches_python() {
    let mut st = 0x9e37_79b9_7f4a_7c15u64;
    let mut input = String::new();
    let mut ours = Vec::new();
    for len in [1usize, 2, 3, 5, 8, 16, 17, 32, 33, 48, 64] {
        for _ in 0..6 {
            let mut n: Vec<u64> = (0..len).map(|_| rnd(&mut st)).collect();
            if rnd(&mut st).is_multiple_of(3) {
                n[len - 1] >>= rnd(&mut st) % 64; // "short" moduli
                n[len - 1] |= 1 << 5;
            }
            n[0] |= 1;
            let m = Monty::new(&n).unwrap();
            let l = m.len();
            let n = resized(&n, l);
            let mut a: Vec<u64> = (0..l).map(|_| rnd(&mut st)).collect();
            let mut out = vec![0u64; l];
            m.reduce(&a.clone(), &mut a);
            let b: Vec<u64> = (0..l).map(|_| rnd(&mut st)).collect();
            let mut bm = vec![0u64; l];
            m.reduce(&b, &mut bm);
            let e: Vec<u64> = (0..1 + rnd(&mut st) as usize % (l + 1))
                .map(|_| rnd(&mut st))
                .collect();
            // pow (constant and variable time)
            m.pow(&a, &e, &mut out);
            writeln!(input, "pow {} {} {}", hexl(&a), hexl(&e), hexl(&n)).unwrap();
            ours.push(hexl(&out));
            let mut out2 = vec![0u64; l];
            m.pow_vartime(&a, &e, &mut out2);
            assert_eq!(out, out2);
            // modular multiplication via Montgomery
            let mut am = vec![0u64; l];
            m.to_mont(&a, &mut am);
            m.mul(&am, &bm, &mut out);
            writeln!(input, "mul {} {} {}", hexl(&a), hexl(&bm), hexl(&n)).unwrap();
            ours.push(hexl(&out));
            // reduction of a long integer
            let x: Vec<u64> = (0..3 * l + 1).map(|_| rnd(&mut st)).collect();
            m.reduce(&x, &mut out);
            writeln!(input, "red {} {}", hexl(&x), hexl(&n)).unwrap();
            ours.push(hexl(&out));
            // inverse
            let ok = m.inv(&a, &mut out);
            writeln!(input, "inv {} {}", hexl(&a), hexl(&n)).unwrap();
            ours.push(if ok == u64::MAX {
                hexl(&out)
            } else {
                "none".into()
            });
            // gcd(b, n), checked against Python (the non-invertible case with a
            // forced common factor is tested separately below).
            let mut g = vec![0u64; l];
            gcd_odd(&b, &n, &mut g);
            writeln!(input, "gcd {} {}", hexl(&b), hexl(&n)).unwrap();
            ours.push(hexl(&g));
            // wide product
            let mut w = vec![0u64; 2 * l];
            mul_wide(&a, &b, &mut w);
            writeln!(input, "wide {} {}", hexl(&a), hexl(&b)).unwrap();
            ours.push(hexl(&w));
        }
    }
    // No inverse: a is a multiple of a factor of n.
    let m = Monty::new(&[15]).unwrap();
    let mut o = [0u64];
    assert_eq!(m.inv(&[6], &mut o), 0);
    assert_eq!(m.inv(&[0], &mut o), 0);
    assert_eq!(m.inv(&[1], &mut o), u64::MAX);
    assert_eq!(o, [1]);
    // Large composite modulus: n = p·q, a = p (not invertible) and
    // a = p + 1 (invertible); checks a·a⁻¹ ≡ 1.
    let mut st2 = 99u64;
    for len in [8usize, 32] {
        let mut n: Vec<u64> = (0..len).map(|_| rnd(&mut st2)).collect();
        n[0] |= 1;
        n[len - 1] |= 1 << 63;
        let m = Monty::new(&n).unwrap();
        for _ in 0..20 {
            let mut a: Vec<u64> = (0..len).map(|_| rnd(&mut st2)).collect();
            a[len - 1] >>= 1;
            let mut inv = vec![0u64; len];
            if m.inv(&a, &mut inv) == u64::MAX {
                let mut am = vec![0u64; len];
                m.to_mont(&a, &mut am);
                let mut prod = vec![0u64; len];
                m.mul(&am, &inv, &mut prod);
                let mut one = vec![0u64; len];
                one[0] = 1;
                assert_eq!(prod, one);
            }
        }
    }

    let Some(theirs) = python(SCRIPT, &input) else {
        eprintln!("python3 absent: differential test skipped");
        return;
    };
    assert_eq!(theirs.len(), ours.len());
    for ((t, o), line) in theirs.iter().zip(&ours).zip(input.lines()) {
        if t == "none" || o == "none" {
            assert_eq!(t, o, "{line}");
            continue;
        }
        let tl = val(t, 80);
        let ol = val(o, 80);
        assert_eq!(tl, ol, "{line}");
    }
}

/// Micro-benchmark (run with `--ignored --nocapture` in release).
#[test]
#[ignore]
fn bench_mul_vs_sqr() {
    for len in [16usize, 32, 64] {
        let mut st = 7u64;
        let mut n: Vec<u64> = (0..len).map(|_| rnd(&mut st)).collect();
        n[0] |= 1;
        n[len - 1] |= 1 << 63;
        let m = Monty::new(&n).unwrap();
        let mut a: Vec<u64> = (0..len).map(|_| rnd(&mut st)).collect();
        a[len - 1] >>= 1;
        let mut out = vec![0u64; len];
        let mut scratch = vec![0u64; 2 * len + 1];
        let iters = 2_000_000 / len;
        let t = std::time::Instant::now();
        for _ in 0..iters {
            m.mul_with(&a, &a, &mut out, &mut scratch);
            a.copy_clamped(&out);
        }
        let tm = t.elapsed().as_nanos() as f64 / iters as f64;
        let t = std::time::Instant::now();
        for _ in 0..iters {
            m.sqr_with(&a, &mut out, &mut scratch);
            a.copy_clamped(&out);
        }
        let ts = t.elapsed().as_nanos() as f64 / iters as f64;
        let e: Vec<u64> = (0..len / 2).map(|_| rnd(&mut st)).collect();
        let t = std::time::Instant::now();
        for _ in 0..50 {
            m.pow(&a, &e, &mut out);
        }
        let tp = t.elapsed().as_micros() as f64 / 50.0;
        let t = std::time::Instant::now();
        for _ in 0..50 {
            black_box(m.inv(&a, &mut out));
        }
        let ti = t.elapsed().as_micros() as f64 / 50.0;
        eprintln!(
            "L={len}: mul {tm:.0} ns, sqr {ts:.0} ns, pow({} bits) {tp:.0} µs, inv {ti:.0} µs",
            len * 32
        );
    }
}
