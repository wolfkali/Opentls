//! Montgomery product and squaring for moduli of `L` 64-bit words, `L ≥ 8`
//! a multiple of 4 (RSA: 2048 to 8192 bits and their CRT halves), in base A64
//! instructions (`MUL`, `UMULH`, `ADCS`; no detection).
//!
//! Implementation choice (§1.7): the double-width product first, then the
//! reduction, both in radix 2²⁵⁶ (digits of 4 words) around one kernel,
//! [`row4`]: `t ← t + d·a` for a 4-word digit `d`, one word of `a` at a time.
//! With the carry digit `r` in 4 registers, a step is
//! `(r, tᵢ) ← r + tᵢ + aᵢ·d`, below `2³²⁰` whatever the operands, hence two
//! carry chains and no overflow word: 8 products and 10 additions for 4 word
//! products, one load and one store of `t`. The portable code (column by
//! column, three-word accumulators) needs 3 additions per word product plus
//! the capture of each carry in a register.
//!
//! - **Squaring** (about 80 % of an RSA private operation): products of
//!   distinct digits once, doubled, plus the squares
//!   (`(L² + L)/2` word products instead of `L²`).
//! - **Reduction** by 4-word digits: `m = t mod 2²⁵⁶ · (−n⁻¹ mod 2²⁵⁶)`
//!   ([`low4`], 10 `MUL` and 6 `UMULH`), then `t ← t + m·n`; the four words
//!   cancelled need no special case.
//!
//! Rejected: interleaving product and reduction row by row (OpenSSL's
//! `bn_mul4x_mont`): two digits and two carry digits do not fit the
//! registers with their temporaries; NEON `UMULL` in radix 2³² or less
//! (OpenSSL `armv8-mont.pl`, 8-word NEON path): it only wins on cores with a
//! slow `UMULH` and is a second kernel to validate without hardware;
//! Karatsuba (extra carries, no gain at 16 to 32 words).
//!
//! Bounds: inputs `a < 2^(64·L)`, `b < n`; `(a·b + m·n) / 2^(64·L) < 2n`, one
//! conditional subtraction. Constant time: `MUL` and `UMULH` do not depend on
//! their operands on Arm's cores (`FEAT_DIT` lists both), the only branches
//! are loops on the public length, the last selection is a `CSEL`. The
//! double-width buffer is the caller's, who wipes it (same contract as
//! `bigint::mont_mul_fixed`).
//!
//! Validation: `bigint::tests::mont_hw_matches_portable` (every supported
//! length, extreme values), and the RSA vectors through `bigint::Monty`.

use core::arch::asm;

/// Is this length (in words) handled by [`mul`] and [`sqr`]?
pub(crate) const fn supported(len: usize) -> bool {
    len >= 8 && len.is_multiple_of(4)
}

/// `t ← low L words of t + d·a + r`, `r ←` the 4 words above (`L` = length of
/// `a`, multiple of 4); does nothing if `t` is shorter than `a`.
#[inline(always)]
fn row4(d: &[u64; 4], a: &[u64], t: &mut [u64], r: &mut [u64; 4]) {
    let groups = a.len() / 4;
    if groups == 0 || t.len() < a.len() {
        return;
    }
    /// One word: `$a` of `a`, `$t` of `t` (replaced by the result).
    macro_rules! step {
        ($a:literal, $t:literal) => {
            concat!(
                "mul {l0}, {d0}, ",
                $a,
                "\n",
                "mul {l1}, {d1}, ",
                $a,
                "\n",
                "mul {l2}, {d2}, ",
                $a,
                "\n",
                "mul {l3}, {d3}, ",
                $a,
                "\n",
                "adds {r0}, {r0}, {l0}\n",
                "umulh {l0}, {d0}, ",
                $a,
                "\n",
                "adcs {r1}, {r1}, {l1}\n",
                "umulh {l1}, {d1}, ",
                $a,
                "\n",
                "adcs {r2}, {r2}, {l2}\n",
                "umulh {l2}, {d2}, ",
                $a,
                "\n",
                "adcs {r3}, {r3}, {l3}\n",
                "umulh {l3}, {d3}, ",
                $a,
                "\n",
                "adc {top}, xzr, xzr\n",
                "adds ",
                $t,
                ", ",
                $t,
                ", {r0}\n",
                "adcs {r0}, {r1}, {l0}\n",
                "adcs {r1}, {r2}, {l1}\n",
                "adcs {r2}, {r3}, {l2}\n",
                "adc {r3}, {top}, {l3}\n",
            )
        };
    }
    let [d0, d1, d2, d3] = *d;
    let [r0, r1, r2, r3] = r;
    // SAFETY: (a) `a` and `t` come from live slices: non-null, 8-byte aligned;
    // (b) the loop reads `4·groups ≤ a.len()` words of `a` and reads and
    // writes as many of `t`, which is at least as long (checked above); (c)
    // `a` is a shared borrow, only read, `t` an exclusive one. Every register
    // written is declared, flags are clobbered by default, no stack.
    unsafe {
        asm!(
            "2:",
            "ldp {a0}, {a1}, [{a}], #16",
            "ldp {t0}, {t1}, [{t}]",
            step!("{a0}", "{t0}"),
            step!("{a1}", "{t1}"),
            "stp {t0}, {t1}, [{t}], #16",
            "ldp {a0}, {a1}, [{a}], #16",
            "ldp {t0}, {t1}, [{t}]",
            step!("{a0}", "{t0}"),
            step!("{a1}", "{t1}"),
            "stp {t0}, {t1}, [{t}], #16",
            "sub {n}, {n}, #1",
            "cbnz {n}, 2b",
            a = inout(reg) a.as_ptr() => _,
            t = inout(reg) t.as_mut_ptr() => _,
            n = inout(reg) groups => _,
            d0 = in(reg) d0, d1 = in(reg) d1, d2 = in(reg) d2, d3 = in(reg) d3,
            r0 = inout(reg) *r0, r1 = inout(reg) *r1,
            r2 = inout(reg) *r2, r3 = inout(reg) *r3,
            a0 = out(reg) _, a1 = out(reg) _, t0 = out(reg) _, t1 = out(reg) _,
            l0 = out(reg) _, l1 = out(reg) _, l2 = out(reg) _, l3 = out(reg) _,
            top = out(reg) _,
            options(nostack),
        );
    }
}

/// `t·v mod 2²⁵⁶`.
#[inline(always)]
fn low4(t: &[u64; 4], v: &[u64; 4]) -> [u64; 4] {
    let (m0, m1, m2, m3): (u64, u64, u64, u64);
    let ([t0, t1, t2, t3], [v0, v1, v2, v3]) = (*t, *v);
    // SAFETY: register-only arithmetic, every register written is declared
    // (outputs are not shared with inputs), no memory access, no stack.
    unsafe {
        asm!(
            "mul {m0}, {t0}, {v0}",
            "mul {m1}, {t0}, {v1}",
            "mul {m2}, {t0}, {v2}",
            "mul {m3}, {t0}, {v3}",
            "umulh {x}, {t0}, {v0}",
            "umulh {y}, {t0}, {v1}",
            "umulh {z}, {t0}, {v2}",
            "adds {m1}, {m1}, {x}",
            "mul {x}, {t1}, {v0}",
            "adcs {m2}, {m2}, {y}",
            "mul {y}, {t1}, {v1}",
            "adc {m3}, {m3}, {z}",
            "mul {z}, {t1}, {v2}",
            "adds {m1}, {m1}, {x}",
            "umulh {x}, {t1}, {v0}",
            "adcs {m2}, {m2}, {y}",
            "umulh {y}, {t1}, {v1}",
            "adc {m3}, {m3}, {z}",
            "adds {m2}, {m2}, {x}",
            "mul {x}, {t2}, {v0}",
            "adc {m3}, {m3}, {y}",
            "mul {y}, {t2}, {v1}",
            "adds {m2}, {m2}, {x}",
            "umulh {x}, {t2}, {v0}",
            "adc {m3}, {m3}, {y}",
            "madd {m3}, {t3}, {v0}, {m3}",
            "add {m3}, {m3}, {x}",
            t0 = in(reg) t0, t1 = in(reg) t1, t2 = in(reg) t2, t3 = in(reg) t3,
            v0 = in(reg) v0, v1 = in(reg) v1, v2 = in(reg) v2, v3 = in(reg) v3,
            m0 = out(reg) m0, m1 = out(reg) m1, m2 = out(reg) m2, m3 = out(reg) m3,
            x = out(reg) _, y = out(reg) _, z = out(reg) _,
            options(pure, nomem, nostack),
        );
    }
    [m0, m1, m2, m3]
}

/// Products of distinct words of the digit `a`: `t[1..4]` receives words 1 to 3
/// of `t + Σ_{i<j} aᵢaⱼ·2^(64(i+j))`; returns the words above (4 to 6, then 0).
#[inline(always)]
fn cross4(a: &[u64; 4], t: &mut [u64; 4]) -> [u64; 4] {
    let [a0, a1, a2, a3] = *a;
    let [_, t1, t2, t3] = t;
    let (x4, x5, x6): (u64, u64, u64);
    // SAFETY: register-only arithmetic, every register written is declared, no
    // memory access, no stack.
    unsafe {
        asm!(
            // a₀·(a₁, a₂, a₃) in words 1 to 4.
            "mul {x1}, {a0}, {a1}",
            "umulh {y}, {a0}, {a1}",
            "mul {x2}, {a0}, {a2}",
            "umulh {z}, {a0}, {a2}",
            "mul {x3}, {a0}, {a3}",
            "umulh {x4}, {a0}, {a3}",
            "adds {x2}, {x2}, {y}",
            "adcs {x3}, {x3}, {z}",
            "adc {x4}, {x4}, xzr",
            // a₁·(a₂, a₃) in words 3 to 5.
            "mul {y}, {a1}, {a2}",
            "mul {z}, {a1}, {a3}",
            "adds {x3}, {x3}, {y}",
            "umulh {y}, {a1}, {a2}",
            "adcs {x4}, {x4}, {z}",
            "umulh {z}, {a1}, {a3}",
            "adc {x5}, {z}, xzr",
            "adds {x4}, {x4}, {y}",
            // a₂·a₃ in words 5 and 6.
            "mul {y}, {a2}, {a3}",
            "umulh {x6}, {a2}, {a3}",
            "adcs {x5}, {x5}, {y}",
            "adc {x6}, {x6}, xzr",
            "adds {t1}, {t1}, {x1}",
            "adcs {t2}, {t2}, {x2}",
            "adcs {t3}, {t3}, {x3}",
            "adcs {x4}, {x4}, xzr",
            "adcs {x5}, {x5}, xzr",
            "adc {x6}, {x6}, xzr",
            a0 = in(reg) a0, a1 = in(reg) a1, a2 = in(reg) a2, a3 = in(reg) a3,
            t1 = inout(reg) *t1, t2 = inout(reg) *t2, t3 = inout(reg) *t3,
            x4 = out(reg) x4, x5 = out(reg) x5, x6 = out(reg) x6,
            x1 = out(reg) _, x2 = out(reg) _, x3 = out(reg) _,
            y = out(reg) _, z = out(reg) _,
            options(pure, nomem, nostack),
        );
    }
    [x4, x5, x6, 0]
}

/// `t ← 2t + Σ aᵢ²·2^(128i)` over `2·a.len()` words; does nothing if `t` is
/// shorter.
#[inline(always)]
fn double_add_squares(a: &[u64], t: &mut [u64]) {
    if a.is_empty() || t.len() < 2 * a.len() {
        return;
    }
    // SAFETY: (a) pointers of live slices, 8-byte aligned; (b) `a.len()`
    // iterations read one word of `a` and update two of `t` (length checked
    // above); (c) shared borrow of `a`, exclusive one of `t`. Every register
    // written is declared, no stack; `EXTR`, `SUB`, `CBNZ`, `MUL`, `UMULH`,
    // loads and stores leave the carry flag alone between two iterations.
    unsafe {
        asm!(
            "cmn xzr, xzr",
            "2:",
            "ldr {ai}, [{a}], #8",
            "ldp {t0}, {t1}, [{t}]",
            "mul {lo}, {ai}, {ai}",
            "umulh {hi}, {ai}, {ai}",
            "extr {prev}, {t0}, {prev}, #63",
            "extr {t0}, {t1}, {t0}, #63",
            "adcs {lo}, {lo}, {prev}",
            "mov {prev}, {t1}",
            "adcs {hi}, {hi}, {t0}",
            "stp {lo}, {hi}, [{t}], #16",
            "sub {n}, {n}, #1",
            "cbnz {n}, 2b",
            a = inout(reg) a.as_ptr() => _,
            t = inout(reg) t.as_mut_ptr() => _,
            n = inout(reg) a.len() => _,
            prev = inout(reg) 0u64 => _,
            ai = out(reg) _, t0 = out(reg) _, t1 = out(reg) _,
            lo = out(reg) _, hi = out(reg) _,
            options(nostack),
        );
    }
}

/// `out ← x − n` if `hi·2^(64·L) + x ≥ n`, else `x` (`L` = length of `n`); does
/// nothing if the lengths differ.
#[inline(always)]
fn final_sub(x: &[u64], n: &[u64], hi: u64, out: &mut [u64]) {
    let len = n.len();
    if len == 0 || x.len() != len || out.len() != len {
        return;
    }
    // SAFETY: (a) pointers of live slices, 8-byte aligned; (b) both loops
    // touch `len` words of each, all of that length (checked above); (c) `x`
    // and `n` are shared borrows, only read, `out` an exclusive one. Every
    // register written is declared, no stack.
    unsafe {
        asm!(
            "cmp xzr, xzr",
            "2:",
            "ldr {u}, [{x}], #8",
            "ldr {v}, [{n}], #8",
            "sbcs {u}, {u}, {v}",
            "str {u}, [{o}], #8",
            "sub {i}, {i}, #1",
            "cbnz {i}, 2b",
            // Carry set: no borrow, the difference is kept.
            "sbcs xzr, {hi}, xzr",
            "sub {x}, {x}, {len}, lsl #3",
            "sub {o}, {o}, {len}, lsl #3",
            "3:",
            "ldr {u}, [{x}], #8",
            "ldr {v}, [{o}]",
            "csel {u}, {v}, {u}, cs",
            "str {u}, [{o}], #8",
            "sub {len}, {len}, #1",
            "cbnz {len}, 3b",
            x = inout(reg) x.as_ptr() => _,
            n = inout(reg) n.as_ptr() => _,
            o = inout(reg) out.as_mut_ptr() => _,
            i = inout(reg) len => _,
            len = inout(reg) len => _,
            hi = in(reg) hi,
            u = out(reg) _, v = out(reg) _,
            options(nostack),
        );
    }
}

/// Montgomery reduction of the `2L`-word `t` (overwritten) into `out`.
#[inline(always)]
fn redc(t: &mut [u64], n: &[u64], nn: &[u64; 4], out: &mut [u64]) {
    let len = n.len();
    let mut carry = 0;
    for i in (0..len).step_by(4) {
        let Some((low, high)) = t.get_mut(i..).and_then(|w| w.split_at_mut_checked(len)) else {
            return;
        };
        let (Some(d), Some(up)) = (low.first_chunk::<4>(), high.first_chunk_mut::<4>()) else {
            return;
        };
        let m = low4(d, nn);
        let mut r = [0u64; 4];
        row4(&m, n, low, &mut r);
        for (u, r) in up.iter_mut().zip(r) {
            (*u, carry) = crate::bigint::adc(*u, r, carry);
        }
    }
    final_sub(t.get(len..).unwrap_or(&[]), n, carry, out);
}

/// Lengths accepted by [`mul`] and [`sqr`]: every operand of `L` words,
/// [`supported`], and a scratch of at least `2L` words, returned cut to `2L`
/// and zeroed.
#[inline(always)]
fn buffer<'a>(n: &[u64], ops: &[usize], scratch: &'a mut [u64]) -> Option<&'a mut [u64]> {
    let len = n.len();
    if !supported(len) || ops.iter().any(|&l| l != len) {
        return None;
    }
    let t = scratch.get_mut(..2 * len)?;
    t.fill(0);
    Some(t)
}

/// `out ← a·b·2^(−64·L) mod n` for `a < 2^(64·L)`, `b < n`;
/// `nn = −n⁻¹ mod 2²⁵⁶`. Returns `false`, `out` untouched, if a length is not
/// supported.
pub(crate) fn mul(
    a: &[u64],
    b: &[u64],
    n: &[u64],
    nn: &[u64; 4],
    out: &mut [u64],
    scratch: &mut [u64],
) -> bool {
    let len = n.len();
    let Some(t) = buffer(n, &[a.len(), b.len(), out.len()], scratch) else {
        return false;
    };
    for (i, d) in b.as_chunks::<4>().0.iter().enumerate() {
        let mut r = [0u64; 4];
        if let Some((low, high)) = t.get_mut(4 * i..).and_then(|w| w.split_at_mut_checked(len)) {
            row4(d, a, low, &mut r);
            if let Some(up) = high.first_chunk_mut::<4>() {
                *up = r;
            }
        }
    }
    redc(t, n, nn, out);
    true
}

/// `out ← a²·2^(−64·L) mod n` for `a < n`, same conventions as [`mul`].
pub(crate) fn sqr(
    a: &[u64],
    n: &[u64],
    nn: &[u64; 4],
    out: &mut [u64],
    scratch: &mut [u64],
) -> bool {
    let Some(t) = buffer(n, &[a.len(), out.len()], scratch) else {
        return false;
    };
    for (i, d) in a.as_chunks::<4>().0.iter().enumerate() {
        // Digit i against itself (distinct words), then against the next ones.
        let rest = a.get(4 * i + 4..).unwrap_or(&[]);
        let Some((own, up)) = t
            .get_mut(8 * i..)
            .and_then(|w| w.split_first_chunk_mut::<4>())
        else {
            return false;
        };
        let mut r = cross4(d, own);
        if let Some((low, high)) = up.split_at_mut_checked(rest.len()) {
            row4(d, rest, low, &mut r);
            if let Some(up) = high.first_chunk_mut::<4>() {
                *up = r;
            }
        }
    }
    double_add_squares(a, t);
    redc(t, n, nn, out);
    true
}
