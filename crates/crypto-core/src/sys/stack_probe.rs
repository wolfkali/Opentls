//! Test helper: what does an operation leave on the stack below its caller?
//!
//! The stack below the current frame is painted, the operation runs, then
//! the same area is read back. Used by the `*_leaves_no_secret_on_the_stack`
//! tests, which look for exact secret words: they check that
//! `secret::StackScrub` covers the frames of the operation (its own large
//! arrays included, which a guard declared inside it does not reach).

use core::mem::MaybeUninit;

/// Words painted and read back (512 KiB).
const WORDS: usize = 1 << 16;
/// Paint pattern.
const PAINT: u64 = 0x5a5a_c3c3_a5a5_3c3c;

/// Paints `WORDS` words below the caller's frame.
#[inline(never)]
fn paint() {
    let mut a: MaybeUninit<[u64; WORDS]> = MaybeUninit::uninit();
    let p = a.as_mut_ptr().cast::<u64>();
    for i in 0..WORDS {
        // SAFETY: `p` points to `WORDS` writable, aligned words of `a`,
        // exclusively borrowed.
        unsafe { core::ptr::write_volatile(p.wrapping_add(i), PAINT) };
    }
    core::hint::black_box(&a);
}

/// Words left below the caller's frame, at both 4-byte alignments (`u32`
/// arrays), zeros and paint excluded.
#[inline(never)]
fn collect() -> Vec<u64> {
    let mut out = Vec::with_capacity(2 * WORDS);
    let mut prev = 0u64;
    let a: MaybeUninit<[u64; WORDS]> = MaybeUninit::uninit();
    let p = core::hint::black_box(&a).as_ptr().cast::<u64>();
    for i in 0..WORDS {
        // SAFETY: `p` points to `WORDS` aligned words of `a`, inside the stack
        // of this thread; the contents, whatever earlier frames left there, are
        // read as integers by volatile accesses, the purpose of the probe.
        let v = unsafe { core::ptr::read_volatile(p.wrapping_add(i)) };
        for w in [v, (prev >> 32) | (v << 32)] {
            if w != 0 && w != PAINT && w != PAINT.rotate_left(32) {
                out.push(w);
            }
        }
        prev = v;
    }
    out
}

/// Words left on the stack by `f`, run in a thread of its own. `f` must drop
/// what it computes.
pub(crate) fn residue(f: impl Fn() + Sync + Send) -> std::collections::HashSet<u64> {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(4 << 20)
            .spawn_scoped(s, || {
                f(); // one-off initialisations
                paint();
                f();
                collect().into_iter().collect()
            })
            .unwrap()
            .join()
            .unwrap()
    })
}

/// Leaves `marks` in a dead frame of 1 KiB.
#[inline(never)]
fn leave(marks: &[u64; 128]) {
    let copy = *marks;
    core::hint::black_box(&copy);
}

/// Controls: words left in a dead frame are seen, at both alignments, and
/// `StackScrub` removes them. (Miri does not model dead frames.)
#[cfg_attr(miri, ignore)]
#[test]
fn probe_sees_residue_and_scrub_removes_it() {
    let marks: [u64; 128] = core::array::from_fn(|i| 0x9e37_79b9_7f4a_7c15 ^ (i as u64) << 20);
    let seen = |left: &std::collections::HashSet<u64>| {
        let shifted = (marks[4] >> 32) | (marks[5] << 32);
        (
            marks.iter().filter(|m| left.contains(m)).count(),
            left.contains(&shifted),
        )
    };
    let (n, shifted) = seen(&residue(|| leave(&marks)));
    assert!(n > 100 && shifted, "control: {n} words seen");
    let left = residue(|| {
        let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_SMALL }>;
        leave(&marks);
    });
    assert_eq!(seen(&left), (0, false));
}
