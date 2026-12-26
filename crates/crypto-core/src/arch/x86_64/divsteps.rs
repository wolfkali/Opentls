//! 20 Bernstein–Yang *divsteps* on packed rows (`ec::modinv::divsteps_20`)
//! in base x86-64 assembly, selections by `CMOV`.
//!
//! The portable version selects with masks: the chain from one step's
//! parity test to the next step's `g` row is then six dependent
//! operations (mask, add to the `f` row, conditional negation by XOR and
//! subtraction, mask, add). Here the negated `f` row is carried alongside
//! (`CMOVS` picks `±f` from the sign of `ζ`), the swap is three `CMOVS` on
//! the sign of `ζ ∧ (g ≪ 63)`, and the parity of `g` selects the addend
//! by `CMOVZ`: the `g` chain is four operations (test, `CMOVZ`, add,
//! arithmetic shift) and the `ζ` chain three (`AND`, `CMOVS`, `DEC`).
//!
//! The 20 steps are unrolled; no branch and no memory access (the zero
//! operand is a register), so nothing depends on the values but the data
//! flow. `CMOVcc` is in the x86-64 base instruction set: no feature
//! detection is needed.
//!
//! Validation: `ec::modinv::tests::packed_divsteps_match_reference`
//! (portable mask version and a plain per-step reference, 200 000 random
//! inputs), `ec::modinv::tests::matches_fermat`; constant time:
//! `ec::modinv::ct_probes`.

use core::arch::asm;

/// One divstep on the packed rows `f` (with `nf = −f`), `g` and `ζ`
/// (register names of the `asm!` block below).
macro_rules! step {
    () => {
        concat!(
            // t: bit 63 = g odd; ng = −g; zn = ¬ζ = −ζ − 1.
            "mov {t}, {g}\n",
            "shl {t}, 63\n",
            "mov {ng}, {g}\n",
            "neg {ng}\n",
            "mov {zn}, {z}\n",
            "not {zn}\n",
            // y = (ζ < 0 ? −f : f), then 0 if g is even.
            "mov {y}, {f}\n",
            "test {z}, {z}\n",
            "cmovs {y}, {nf}\n",
            "test {g}, 1\n",
            "cmovz {y}, {zr}\n",
            // Swap iff ζ < 0 and g odd (sign of ζ ∧ t): f row ← g row,
            // ζ ← −ζ − 1; then ζ ← ζ − 1 in every case.
            "and {t}, {z}\n",
            "cmovs {f}, {g}\n",
            "cmovs {nf}, {ng}\n",
            "cmovs {z}, {zn}\n",
            "dec {z}\n",
            // g row ← (g row + y) / 2 (exact, see the portable version).
            "add {g}, {y}\n",
            "sar {g}, 1\n",
        )
    };
}

/// 20 divsteps on the packed rows `fp = f + u·2²⁰ + v·2⁴¹` and
/// `gp = g + q·2²⁰ + r·2⁴¹` from `ζ`; returns `(ζ, fp, gp)`. Same contract
/// and result as the portable `ec::modinv::divsteps_20` loop.
#[inline(always)]
pub(crate) fn divsteps_20(zeta: i64, fp: i64, gp: i64) -> (i64, i64, i64) {
    let (mut z, mut f, mut g) = (zeta, fp, gp);
    // SAFETY: register-only arithmetic and conditional moves (x86-64 base
    // instruction set): no memory access, no stack use, no branch; every
    // register written is declared (`inout` / `out`), and the flags are
    // clobbered (no `preserves_flags`).
    unsafe {
        asm!(
            step!(), step!(), step!(), step!(), step!(),
            step!(), step!(), step!(), step!(), step!(),
            step!(), step!(), step!(), step!(), step!(),
            step!(), step!(), step!(), step!(), step!(),
            f = inout(reg) f,
            nf = inout(reg) fp.wrapping_neg() => _,
            g = inout(reg) g,
            z = inout(reg) z,
            t = out(reg) _,
            ng = out(reg) _,
            zn = out(reg) _,
            y = out(reg) _,
            zr = in(reg) 0u64,
            options(pure, nomem, nostack),
        );
    }
    (z, f, g)
}
