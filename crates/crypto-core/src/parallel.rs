//! Parallelism inside one operation (one handshake): run independent jobs
//! on scoped threads (`std::thread::scope`), with results identical to the
//! sequential order.
//!
//! Used by `tls-proto` (the halves of a hybrid key exchange) and `pki-x509`
//! (the signatures of a chain once the path is built). The callers decide
//! **whether** to parallelise ([`Parallelism`], with a cost estimate in
//! [`Parallelism::Auto`]); this module only runs the jobs:
//!
//! - no shared mutable state and no lock: each job owns its inputs and
//!   writes only its own result;
//! - the stack of each helper thread is wiped on exit
//!   (`StackScrub`): glibc reuses thread stacks without wiping
//!   them;
//! - results come back in job order, whatever the scheduling, so a caller
//!   that consumes them in order reports the same first error as a
//!   sequential run;
//! - if a helper thread cannot be created (`std::thread::Builder`
//!   returns an error, never a panic) or its job panicked, the job is run
//!   again in the calling thread: the result is the sequential one;
//! - never parallel on a single-core machine, nor with the `fuzzing-rng`
//!   feature (the deterministic seed stream of a fuzz run is per thread: a
//!   helper thread would draw from the kernel and break reproducibility).
//!
//! A helper thread starts without a random generator or locked-memory pool
//! of its own (both per thread, decisions.md §1.33): a job that draws
//! randomness or allocates a secret first seeds a generator and maps a
//! slab. That fixed cost (measured in `docs/performance-x86_64.md`,
//! "Parallelism inside one handshake") is why [`Parallelism::Auto`] only
//! parallelises jobs that are much more expensive.

/// Parallelism policy of an operation made of independent jobs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Parallelism {
    /// Always in the calling thread.
    Sequential,
    /// In parallel only if the caller's cost estimate says the saved time
    /// exceeds [`AUTO_THRESHOLD_US`] (default).
    #[default]
    Auto,
    /// In parallel whenever there are at least two jobs and two cores.
    Parallel,
}

/// Minimum estimated saving (microseconds, on the reference machine of
/// `docs/performance-x86_64.md`) for [`Parallelism::Auto`] to use threads:
/// several times the measured cost of creating, seeding and joining a helper
/// thread.
pub const AUTO_THRESHOLD_US: u32 = 150;

impl Parallelism {
    /// Should jobs of estimated costs `costs` (microseconds) run in
    /// parallel? The saving is the total minus the most expensive job (the
    /// one the calling thread waits for).
    #[must_use]
    pub fn decide(self, costs: &[u32]) -> bool {
        if costs.len() < 2 || !available() {
            return false;
        }
        match self {
            Self::Sequential => false,
            Self::Parallel => true,
            Self::Auto => {
                let total: u64 = costs.iter().map(|&c| u64::from(c)).sum();
                let max = costs.iter().copied().max().map_or(0, u64::from);
                total.saturating_sub(max) >= u64::from(AUTO_THRESHOLD_US)
            }
        }
    }
}

/// Number of logical cores (cached).
fn cores() -> usize {
    static CORES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CORES.get_or_init(|| std::thread::available_parallelism().map_or(1, usize::from))
}

/// Can this process run jobs in parallel (more than one core, not a fuzzing
/// build)?
#[must_use]
pub fn available() -> bool {
    !cfg!(feature = "fuzzing-rng") && cores() > 1
}

/// Runs `a` and `b`, concurrently if `parallel` (and [`available`]): `b` on
/// a helper thread, `a` in the calling thread. Returns both results.
pub fn join<A, B, RA, RB>(parallel: bool, a: A, b: B) -> (RA, RB)
where
    A: FnOnce() -> RA,
    B: Fn() -> RB + Sync,
    RB: Send,
{
    if !parallel || !available() {
        let ra = a();
        return (ra, b());
    }
    std::thread::scope(|sc| {
        let b = &b;
        let h = std::thread::Builder::new().spawn_scoped(sc, move || {
            let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
            b()
        });
        let ra = a();
        let rb = match h.map(std::thread::ScopedJoinHandle::join) {
            Ok(Ok(rb)) => rb,
            // Thread creation failed or the job panicked: sequential run.
            _ => b(),
        };
        (ra, rb)
    })
}

/// Applies `f` to every item, concurrently if `parallel` (and
/// [`available`]): at most one helper thread per item beyond the first, at
/// most the number of cores in all. Results are in item order.
pub fn map<T, R, F>(parallel: bool, items: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let threads = cores().min(items.len());
    if !parallel || !available() || threads < 2 {
        return items.iter().map(&f).collect();
    }
    let per = items.len().div_ceil(threads);
    std::thread::scope(|sc| {
        let f = &f;
        let mut groups = items.chunks(per);
        let first = groups.next().unwrap_or(&[]);
        let handles: Vec<_> = groups
            .map(|g| {
                let h = std::thread::Builder::new().spawn_scoped(sc, move || {
                    let _scrub = crate::secret::StackScrub::<{ crate::secret::SCRUB_LARGE }>;
                    g.iter().map(f).collect::<Vec<R>>()
                });
                (g, h)
            })
            .collect();
        let mut out: Vec<R> = first.iter().map(f).collect();
        for (g, h) in handles {
            match h.map(std::thread::ScopedJoinHandle::join) {
                Ok(Ok(rs)) if rs.len() == g.len() => out.extend(rs),
                // Thread creation failed or a job panicked: sequential run.
                _ => out.extend(g.iter().map(f)),
            }
        }
        out
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn join_and_map_keep_the_order() {
        for parallel in [false, true] {
            let (a, b) = join(parallel, || 1, || 2);
            assert_eq!((a, b), (1, 2));
            let items: Vec<u32> = (0..37).collect();
            let out = map(parallel, &items, |x| x * 3);
            assert_eq!(out, items.iter().map(|x| x * 3).collect::<Vec<_>>());
            assert!(map(parallel, &[] as &[u32], |x| *x).is_empty());
        }
    }

    #[test]
    fn decide_follows_the_policy() {
        let multi = available();
        assert!(!Parallelism::Sequential.decide(&[10_000, 10_000]));
        assert_eq!(Parallelism::Parallel.decide(&[1, 1]), multi);
        assert!(!Parallelism::Parallel.decide(&[10_000]));
        // Saving = total - max.
        assert!(!Parallelism::Auto.decide(&[10_000, AUTO_THRESHOLD_US - 1]));
        assert_eq!(
            Parallelism::Auto.decide(&[10_000, AUTO_THRESHOLD_US]),
            multi
        );
        assert_eq!(Parallelism::default(), Parallelism::Auto);
    }

    #[test]
    fn helper_jobs_run_on_another_thread() {
        if !available() {
            return;
        }
        let me = std::thread::current().id();
        let (a, b) = join(
            true,
            || std::thread::current().id(),
            || std::thread::current().id(),
        );
        assert_eq!(a, me);
        assert_ne!(b, me);
    }
}
