//! Protected memory for secrets (S5, decisions.md §1.1, §1.33).
//!
//! On Linux/Android, secrets live in private anonymous mappings
//! surrounded by two inaccessible **guard pages** (`PROT_NONE`); the
//! usable area is:
//!
//! - **locked in memory** (`mlock`): never written to swap;
//! - **excluded from core dumps** (`madvise(MADV_DONTDUMP)`): absent from
//!   `core` files;
//! - **wiped** (volatile writes) on release.
//!
//! Since decisions.md §1.33, small secrets (up to [`imp::MAX_CLASS`]
//! bytes) come from a **per-thread pool**: each thread keeps, per size
//! class, a few *slabs* (one mapping with its guard pages, locked and
//! excluded from dumps once) cut into fixed slots. Taking a slot costs no
//! system call; a slot is wiped before it is handed back, and a buffer may
//! be released from any thread (atomic bitmap, no lock). A slab is
//! unmapped once its last slot is released and its owning thread no
//! longer keeps it (at most one empty slab kept per class and thread).
//! The guard pages surround the slab, not each secret. Larger buffers
//! keep a dedicated mapping each.
//!
//! Like OpenSSL's secure heap (`CRYPTO_secure_malloc`), locking is
//! "best effort": if `RLIMIT_MEMLOCK` is reached, the area remains
//! usable (guards and dump exclusion kept) and
//! [`LockedBuf::is_locked`] reports it. On other systems, or if the
//! mapping fails, storage falls back to the ordinary heap (still
//! wiped on `Drop`).
//!
//! ## System call filters (seccomp)
//!
//! The unprivileged process of a server may run under a filter that
//! *kills* on `mlock` / `munlock` (OpenSSH's `sshd-auth`), and nothing
//! can ask the filter first (`prctl` is killed too). Hence:
//!
//! - a region is never unlocked explicitly: `munmap` does it;
//! - before `mlock`, one page is mapped with `MAP_LOCKED`: such filters
//!   answer `mmap` with an error for the flags they do not list. If the
//!   probe fails (filter, or `RLIMIT_MEMLOCK` reached), the area is used
//!   without being locked, as described above.
//!
//! Validation: tests `locked_buffers_work_and_are_zeroed`,
//! `wipe_covers_every_exposed_byte`, `pool_reuses_slots_zeroed`,
//! `pool_release_from_another_thread`, `pool_releases_empty_slabs`,
//! `works_under_a_filter_that_kills_mlock`.

use core::marker::PhantomData;

use super::zeroize;

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) use imp::page_size;

/// Buffer of `len` elements `T` in a protected area (or on the heap as a
/// fallback), wiped on release.
pub(crate) struct LockedBuf<T: Copy + Default> {
    /// Storage area.
    storage: Storage,
    /// Number of usable elements.
    len: usize,
    /// `true` if the area is locked in memory.
    locked: bool,
    /// Element type.
    _marker: PhantomData<T>,
}

/// Mapped and locked area (Linux) or ordinary heap (fallback).
enum Storage {
    /// Slot of a per-thread pool slab (small secrets).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Pooled(imp::Slot),
    /// Locked `mmap` area, surrounded by guard pages.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Mapped(imp::Region),
    /// Fallback to the ordinary heap (wiped on `Drop`, not locked).
    Heap(Box<[u64]>),
}

// SAFETY: `LockedBuf` solely owns its area (like a `Box`); no access
// is shared outside `&self` / `&mut self`, so sending and sharing
// across threads follow the ordinary borrowing rules.
unsafe impl<T: Copy + Default + Send> Send for LockedBuf<T> {}
// SAFETY: see above; `&LockedBuf` only grants read access.
unsafe impl<T: Copy + Default + Sync> Sync for LockedBuf<T> {}

impl<T: Copy + Default> LockedBuf<T> {
    /// Size of one element; only `u8` and `u64` are used (alignment
    /// ≤ 8, guaranteed by the `u64` heap as well as by a page).
    const ELEM: usize = core::mem::size_of::<T>();

    /// Zeroed buffer of `len` elements.
    pub(crate) fn zeroed(len: usize) -> Self {
        let bytes = len.saturating_mul(Self::ELEM).max(1);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if core::mem::align_of::<T>() <= 8
            && let Some(slot) = imp::Slot::take(bytes)
        {
            let locked = slot.is_locked();
            return Self {
                storage: Storage::Pooled(slot),
                len,
                locked,
                _marker: PhantomData,
            };
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if core::mem::align_of::<T>() <= 8
            && let Some((region, locked)) = imp::Region::new(bytes)
        {
            return Self {
                storage: Storage::Mapped(region),
                len,
                locked,
                _marker: PhantomData,
            };
        }
        Self {
            storage: Storage::Heap(vec![0u64; bytes.div_ceil(8)].into_boxed_slice()),
            len,
            locked: false,
            _marker: PhantomData,
        }
    }

    /// True if the area is actually locked in memory.
    pub(crate) fn is_locked(&self) -> bool {
        self.locked
    }

    /// Start of the usable area.
    fn base(&self) -> *const u8 {
        match &self.storage {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Storage::Mapped(r) => r.ptr(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Storage::Pooled(s) => s.ptr(),
            Storage::Heap(b) => b.as_ptr().cast(),
        }
    }

    /// Start of the usable area (mutable).
    fn base_mut(&mut self) -> *mut u8 {
        match &mut self.storage {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Storage::Mapped(r) => r.ptr(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Storage::Pooled(s) => s.ptr(),
            Storage::Heap(b) => b.as_mut_ptr().cast(),
        }
    }

    /// Read view.
    pub(crate) fn as_slice(&self) -> &[T] {
        let p = self.base().cast::<T>();
        // SAFETY: the area (mapped page or `u64` heap) is at least
        // `len · size_of::<T>()` bytes, is aligned for `T` (page or
        // `u64` alignment, and `align_of::<T>() ≤ 8` is checked for the
        // mapping; the fallback is a `u64` heap), fully initialised
        // (zeros then writes of `T`), and lives as long as `self`,
        // whose shared borrow forbids any concurrent write.
        unsafe { core::slice::from_raw_parts(p, self.len) }
    }

    /// Write view.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [T] {
        let len = self.len;
        let p = self.base_mut().cast::<T>();
        // SAFETY: same invariants as `as_slice`; the exclusive borrow of
        // `self` guarantees no aliasing for the lifetime of the slice.
        unsafe { core::slice::from_raw_parts_mut(p, len) }
    }
}

impl<T: Copy + Default> Drop for LockedBuf<T> {
    fn drop(&mut self) {
        // Wipe the bytes ever exposed (`as_slice` / `as_mut_slice` only
        // reach the first `len` elements; the rest of the mapping is
        // still the kernel's zero fill), then the mapping is unlocked and
        // released by `Region`, or the pool slot is handed back (still
        // zero beyond the exposed bytes). The heap fallback is wiped whole.
        let exposed = self.len.saturating_mul(Self::ELEM);
        match &mut self.storage {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Storage::Mapped(r) => r.wipe(exposed),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Storage::Pooled(s) => s.wipe(exposed),
            Storage::Heap(b) => zeroize(b),
        }
    }
}

/// `mmap` mapping with guard pages, `mlock` and `MADV_DONTDUMP`.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use core::cell::RefCell;
    use core::ffi::{c_int, c_long, c_void};
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use super::super::zeroize;

    /// `PROT_NONE` (Linux ABI, `<sys/mman.h>` / `<unistd.h>`).
    const PROT_NONE: c_int = 0;
    /// `PROT_READ` (Linux ABI, `<sys/mman.h>` / `<unistd.h>`).
    const PROT_READ: c_int = 1;
    /// `PROT_WRITE` (Linux ABI, `<sys/mman.h>` / `<unistd.h>`).
    const PROT_WRITE: c_int = 2;
    /// `MAP_PRIVATE` (Linux ABI, `<sys/mman.h>` / `<unistd.h>`).
    const MAP_PRIVATE: c_int = 0x02;
    /// `MAP_ANONYMOUS` (Linux ABI, `<sys/mman.h>` / `<unistd.h>`).
    const MAP_ANONYMOUS: c_int = 0x20;
    /// `MAP_LOCKED` (Linux ABI, `<sys/mman.h>`): same value on x86-64 and
    /// aarch64.
    const MAP_LOCKED: c_int = 0x2000;
    /// `MADV_DONTDUMP` (Linux ABI, `<sys/mman.h>` / `<unistd.h>`).
    const MADV_DONTDUMP: c_int = 16;
    /// `_SC_PAGESIZE` (Linux ABI, `<sys/mman.h>` / `<unistd.h>`).
    const SC_PAGESIZE: c_int = 30;

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: c_int,
            flags: c_int,
            fd: c_int,
            off: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> c_int;
        fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
        fn mlock(addr: *const c_void, len: usize) -> c_int;
        fn madvise(addr: *mut c_void, len: usize, advice: c_int) -> c_int;
        fn sysconf(name: c_int) -> c_long;
    }

    /// `MAP_FAILED`.
    const MAP_FAILED: usize = usize::MAX;

    /// Mapping: [guard | usable area | guard].
    pub(super) struct Region {
        /// Start of the whole mapping (first guard).
        map: NonNull<u8>,
        /// Total size of the mapping (guard pages included).
        map_len: usize,
        /// Size of the usable area (multiple of the page size).
        usable: usize,
        /// Size of one page (lower guard).
        page: usize,
        /// `true` if `mlock` succeeded.
        locked: bool,
    }

    /// System page size (`sysconf`).
    pub(in crate::sys) fn page_size() -> usize {
        // SAFETY: `sysconf` is safe to call with a valid constant;
        // it neither reads nor writes caller-provided memory.
        let p = unsafe { sysconf(SC_PAGESIZE) };
        usize::try_from(p)
            .ok()
            .filter(|&p| p.is_power_of_two())
            .unwrap_or(4096)
    }

    /// True if a locked mapping is possible: probe of one page, which also
    /// tells a system call filter that would kill `mlock` (module
    /// documentation).
    fn may_lock(page: usize) -> bool {
        // SAFETY: private anonymous mapping with no fixed address and no
        // descriptor, never accessed; the result is checked below.
        let p = unsafe {
            mmap(
                core::ptr::null_mut(),
                page,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED,
                -1,
                0,
            )
        };
        if p as usize == MAP_FAILED {
            return false;
        }
        // SAFETY: releases exactly the page just mapped, unused.
        let _ = unsafe { munmap(p, page) };
        true
    }

    impl Region {
        /// Maps an area of at least `bytes` bytes. Also returns
        /// the locking state.
        pub(super) fn new(bytes: usize) -> Option<(Self, bool)> {
            let page = page_size();
            let usable = bytes.checked_add(page - 1)? / page * page;
            let map_len = usable.checked_add(2 * page)?;
            // SAFETY: private anonymous mapping with no fixed address and no
            // descriptor: does not affect any existing memory. The result
            // is checked (MAP_FAILED) before any use.
            let raw = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    map_len,
                    PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if raw as usize == MAP_FAILED {
                return None;
            }
            let map = NonNull::new(raw.cast::<u8>())?;
            let mut region = Self {
                map,
                map_len,
                usable,
                page,
                locked: false,
            };
            let mid = region.mid().cast::<c_void>();
            // SAFETY: `mid .. mid + usable` lies within the mapping
            // created above (after the first guard page).
            let rw = unsafe { mprotect(mid, usable, PROT_READ | PROT_WRITE) };
            if rw != 0 {
                return None; // `Drop` releases the mapping.
            }
            // SAFETY: same range, now readable and writable;
            // a `madvise` failure has no safety consequence.
            let _ = unsafe { madvise(mid, usable, MADV_DONTDUMP) };
            // SAFETY: same valid range; a failure (RLIMIT_MEMLOCK)
            // simply leaves the area unlocked.
            region.locked = may_lock(page) && unsafe { mlock(mid, usable) } == 0;
            let locked = region.locked;
            Some((region, locked))
        }

        /// Start of the usable area, after the lower guard page.
        fn mid(&self) -> *mut u8 {
            // `page ≤ map_len`: the addition stays within the mapping.
            self.map.as_ptr().wrapping_add(self.page)
        }

        /// Start of the usable area.
        pub(super) fn ptr(&self) -> *mut u8 {
            self.mid()
        }

        /// Wipes the first `bytes` bytes of the usable area (all of it
        /// if `bytes` exceeds it).
        pub(super) fn wipe(&mut self, bytes: usize) {
            let mid = self.mid();
            let len = bytes.min(self.usable);
            // SAFETY: `mid .. mid + len` lies within the usable area
            // (`len ≤ usable`), readable and writable, exclusively owned
            // (`&mut self`).
            let s = unsafe { core::slice::from_raw_parts_mut(mid, len) };
            zeroize(s);
        }
    }

    /// Smallest pool slot, in bytes (also the slot alignment).
    const MIN_CLASS: usize = 32;
    /// Number of size classes: `32 << i` bytes for `i < CLASSES`.
    const CLASSES: usize = 11;
    /// Largest pooled request, in bytes; larger buffers get their own
    /// mapping.
    pub(super) const MAX_CLASS: usize = MIN_CLASS << (CLASSES - 1);
    /// Usable bytes of a slab, at most (before rounding to the page).
    const SLAB_BYTES: usize = 64 * 1024;
    /// Words of the slot bitmap (at most `64 · WORDS` slots per slab).
    const WORDS: usize = 32;

    /// One mapping (guard pages, `mlock`, `MADV_DONTDUMP`) cut into
    /// `slots` slots of `class` bytes. Bit `i` of `used` is set while slot
    /// `i` belongs to a buffer; bits beyond `slots` are always set.
    pub(super) struct Slab {
        /// The mapping.
        region: Region,
        /// Slot size in bytes (power of two, ≥ `MIN_CLASS`).
        class: usize,
        /// Slot bitmap.
        used: [AtomicU64; WORDS],
    }

    // SAFETY: a `Slab` owns its mapping like a `Box`; its slots are
    // disjoint and each one is reached only through the single `Slot`
    // that claimed it (atomic bitmap), so sharing the slab between
    // threads never aliases a slot.
    unsafe impl Send for Slab {}
    // SAFETY: see above; shared access only touches the atomic bitmap.
    unsafe impl Sync for Slab {}

    impl Slab {
        /// New slab of `class`-byte slots, or `None` if the mapping fails.
        fn new(class: usize) -> Option<Self> {
            let page = page_size();
            let want = class.checked_mul(64)?.clamp(page, SLAB_BYTES.max(page));
            let (region, _) = Region::new(want)?;
            let slots = (region.usable / class).min(64 * WORDS);
            if slots == 0 {
                return None;
            }
            let used = core::array::from_fn(|w| {
                let first = w * 64;
                let mask = if first >= slots {
                    u64::MAX
                } else if slots - first >= 64 {
                    0
                } else {
                    u64::MAX << (slots - first)
                };
                AtomicU64::new(mask)
            });
            Some(Self {
                region,
                class,
                used,
            })
        }

        /// Claims a free slot. Only the owning thread claims (through its
        /// pool), any thread may release.
        fn claim(&self) -> Option<usize> {
            for (w, word) in self.used.iter().enumerate() {
                let mut cur = word.load(Ordering::Relaxed);
                while cur != u64::MAX {
                    let bit = (!cur).trailing_zeros();
                    // `Acquire` pairs with the `Release` of `release`: the
                    // previous owner's wipe happens before our use.
                    match word.compare_exchange_weak(
                        cur,
                        cur | (1u64 << bit),
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => return Some(w * 64 + bit as usize),
                        Err(now) => cur = now,
                    }
                }
            }
            None
        }

        /// Start of slot `i`.
        fn slot_ptr(&self, i: usize) -> *mut u8 {
            // `i < slots` and `slots · class ≤ usable`: within the area.
            self.region.mid().wrapping_add(i.wrapping_mul(self.class))
        }

        /// Hands slot `i` back (already wiped by its owner).
        fn release(&self, i: usize) {
            if let Some(word) = self.used.get(i / 64) {
                word.fetch_and(!(1u64 << (i % 64)), Ordering::Release);
            }
        }
    }

    thread_local! {
        /// Per-thread pool: slabs of each size class.
        static POOL: RefCell<[Vec<Arc<Slab>>; CLASSES]> =
            const { RefCell::new([const { Vec::new() }; CLASSES]) };
    }

    /// A claimed slot: keeps its slab mapped until released.
    pub(super) struct Slot {
        /// Owning slab.
        slab: Arc<Slab>,
        /// Slot index.
        index: usize,
    }

    impl Slot {
        /// Slot of at least `bytes` bytes from the current thread's pool,
        /// or `None` (too large, pool unavailable, mapping failure).
        pub(super) fn take(bytes: usize) -> Option<Self> {
            if bytes > MAX_CLASS {
                return None;
            }
            let class_idx = (0..CLASSES).find(|&i| MIN_CLASS << i >= bytes)?;
            POOL.try_with(|pool| {
                let mut pool = pool.try_borrow_mut().ok()?;
                let list = pool.get_mut(class_idx)?;
                // Keep at most one slab that no buffer uses (a slab whose
                // only reference is the list cannot gain one elsewhere).
                let mut kept_idle = false;
                list.retain(|s| {
                    if Arc::strong_count(s) > 1 {
                        return true;
                    }
                    let keep = !kept_idle;
                    kept_idle = true;
                    keep
                });
                for slab in list.iter() {
                    if let Some(index) = slab.claim() {
                        return Some(Self {
                            slab: Arc::clone(slab),
                            index,
                        });
                    }
                }
                let slab = Arc::new(Slab::new(MIN_CLASS << class_idx)?);
                let index = slab.claim()?;
                list.push(Arc::clone(&slab));
                Some(Self { slab, index })
            })
            .ok()
            .flatten()
        }

        /// True if the slab is locked in memory.
        pub(super) fn is_locked(&self) -> bool {
            self.slab.region.locked
        }

        /// Start of the slot (aligned on `MIN_CLASS` bytes).
        pub(super) fn ptr(&self) -> *mut u8 {
            self.slab.slot_ptr(self.index)
        }

        /// Wipes the first `bytes` bytes of the slot (all of it if
        /// `bytes` exceeds it).
        pub(super) fn wipe(&mut self, bytes: usize) {
            let len = bytes.min(self.slab.class);
            // SAFETY: `ptr .. ptr + len` lies within this slot (`len ≤
            // class`, slot inside the readable and writable area), which
            // the claimed bitmap bit reserves to `self` alone; `&mut self`
            // excludes any other borrow of it.
            let s = unsafe { core::slice::from_raw_parts_mut(self.ptr(), len) };
            zeroize(s);
        }
    }

    impl Drop for Slot {
        fn drop(&mut self) {
            // The owner (`LockedBuf::drop`) wiped every exposed byte; the
            // rest of the slot was never written, so it is zero for the
            // next owner.
            self.slab.release(self.index);
        }
    }

    #[cfg(test)]
    /// Slabs the current thread keeps for the class serving `bytes`.
    pub(super) fn pool_slabs(bytes: usize) -> usize {
        let Some(i) = (0..CLASSES).find(|&i| MIN_CLASS << i >= bytes) else {
            return 0;
        };
        POOL.with(|p| p.borrow().get(i).map_or(0, Vec::len))
    }

    impl Drop for Region {
        fn drop(&mut self) {
            // SAFETY: releases exactly the mapping obtained from `mmap`
            // (and its lock); no reference points to it any more (end of
            // `self`'s lifetime).
            let _ = unsafe { munmap(self.map.as_ptr().cast(), self.map_len) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LockedBuf;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "Miri does not emulate mmap/mprotect with PROT_NONE guard pages"
    )]
    fn locked_buffers_work_and_are_zeroed() {
        let mut b = LockedBuf::<u64>::zeroed(100);
        assert!(b.as_slice().iter().all(|&x| x == 0));
        b.as_mut_slice()[99] = 7;
        assert_eq!(b.as_slice()[99], 7);
        let mut c = LockedBuf::<u8>::zeroed(5000);
        c.as_mut_slice()[4999] = 1;
        assert_eq!(c.as_slice().len(), 5000);
        #[cfg(target_os = "linux")]
        assert!(b.is_locked(), "mlock unavailable (RLIMIT_MEMLOCK?)");
        let empty = LockedBuf::<u8>::zeroed(0);
        assert!(empty.as_slice().is_empty());
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[cfg_attr(
        miri,
        ignore = "Miri does not emulate mmap/mprotect with PROT_NONE guard pages"
    )]
    fn wipe_covers_every_exposed_byte() {
        // `Drop` wipes `len · size_of::<T>()` bytes: all that `as_slice` /
        // `as_mut_slice` can ever reach.
        fn wipe(b: &mut LockedBuf<u64>, bytes: usize) {
            match &mut b.storage {
                super::Storage::Mapped(r) => r.wipe(bytes),
                super::Storage::Pooled(s) => s.wipe(bytes),
                super::Storage::Heap(_) => {}
            }
        }
        // Pooled (3 words) and dedicated mapping (beyond the largest class).
        for len in [3, super::imp::MAX_CLASS / 8 + 1] {
            let mut b = LockedBuf::<u64>::zeroed(len);
            b.as_mut_slice().fill(u64::MAX);
            let exposed = core::mem::size_of_val(b.as_slice());
            wipe(&mut b, exposed);
            assert!(b.as_slice().iter().all(|&x| x == 0));
            // A length beyond the usable area is clamped.
            b.as_mut_slice().fill(1);
            wipe(&mut b, usize::MAX);
            assert!(b.as_slice().iter().all(|&x| x == 0));
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[cfg_attr(miri, ignore = "Miri does not emulate mmap/mprotect")]
    fn pool_reuses_slots_zeroed() {
        let mut held = Vec::new();
        for round in 0..3u8 {
            for _ in 0..300 {
                let mut b = LockedBuf::<u8>::zeroed(48);
                assert!(matches!(b.storage, super::Storage::Pooled(_)));
                assert!(b.as_slice().iter().all(|&x| x == 0));
                b.as_mut_slice().fill(0xA5 ^ round);
                held.push(b);
            }
            // Distinct, non-overlapping slots.
            let mut ptrs: Vec<usize> = held
                .iter()
                .map(|b| b.as_slice().as_ptr() as usize)
                .collect();
            ptrs.sort_unstable();
            assert!(ptrs.windows(2).all(|w| w[1] - w[0] >= 64));
            held.clear();
        }
        // Large buffers still get their own mapping.
        let big = LockedBuf::<u8>::zeroed(super::imp::MAX_CLASS + 1);
        assert!(matches!(big.storage, super::Storage::Mapped(_)));
        let pooled = LockedBuf::<u32>::zeroed(17 * 256);
        assert!(matches!(pooled.storage, super::Storage::Pooled(_)));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[cfg_attr(miri, ignore = "Miri does not emulate mmap/mprotect")]
    fn pool_release_from_another_thread() {
        let bufs: Vec<LockedBuf<u64>> = (0..100)
            .map(|i| {
                let mut b = LockedBuf::<u64>::zeroed(4);
                b.as_mut_slice().fill(i);
                b
            })
            .collect();
        let r = std::thread::spawn(move || {
            for (i, b) in bufs.iter().enumerate() {
                assert!(b.as_slice().iter().all(|&x| x == i as u64));
            }
            drop(bufs);
        })
        .join();
        assert!(r.is_ok());
        // The slots released by the other thread come back zeroed.
        for _ in 0..200 {
            let b = LockedBuf::<u64>::zeroed(4);
            assert!(b.as_slice().iter().all(|&x| x == 0));
        }
    }

    /// Same answers as the filter of OpenSSH's `sshd-auth`: `mlock` and
    /// `munlock` kill, `mmap` with an unlisted flag fails with `EINVAL`.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn kill_on_mlock() -> bool {
        use core::ffi::{c_int, c_ulong, c_void};
        #[repr(C)]
        struct Insn(u16, u8, u8, u32);
        #[repr(C)]
        struct Prog(u16, *const Insn);
        unsafe extern "C" {
            fn prctl(op: c_int, a: c_ulong, b: *const c_void, c: c_ulong, d: c_ulong) -> c_int;
        }
        const LD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
        const JEQ: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
        const JSET: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
        const RET: u16 = 0x06; // BPF_RET | BPF_K
        let prog = [
            Insn(LD, 0, 0, 0),            // system call number
            Insn(JEQ, 6, 0, 149),         // mlock
            Insn(JEQ, 5, 0, 150),         // munlock
            Insn(JEQ, 4, 0, 325),         // mlock2
            Insn(JEQ, 0, 4, 9),           // mmap
            Insn(LD, 0, 0, 16 + 3 * 8),   // flags
            Insn(JSET, 0, 2, 0x2000),     // MAP_LOCKED
            Insn(RET, 0, 0, 0x0005_0016), // EINVAL
            Insn(RET, 0, 0, 0x8000_0000), // kill the process
            Insn(RET, 0, 0, 0x7fff_0000), // allow
        ];
        let p = Prog(prog.len() as u16, prog.as_ptr());
        // SAFETY: PR_SET_NO_NEW_PRIVS takes integers only.
        let privs = unsafe { prctl(38, 1, core::ptr::null(), 0, 0) };
        // SAFETY: PR_SET_SECCOMP / SECCOMP_MODE_FILTER reads `p` and the
        // program it points to, both alive.
        privs == 0 && unsafe { prctl(22, 2, (&raw const p).cast(), 0, 0) } == 0
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[cfg_attr(miri, ignore = "Miri does not emulate seccomp")]
    fn works_under_a_filter_that_kills_mlock() {
        const CHILD: &str = "OPENTLS_TEST_KILL_ON_MLOCK";
        if std::env::var_os(CHILD).is_some() {
            // The filter applies to this thread only.
            let before = LockedBuf::<u8>::zeroed(super::imp::MAX_CLASS + 1);
            assert!(kill_on_mlock());
            drop(before);
            for len in [48, super::imp::MAX_CLASS + 1] {
                let mut b = LockedBuf::<u8>::zeroed(len);
                assert!(!b.is_locked());
                assert!(!matches!(b.storage, super::Storage::Heap(_)));
                b.as_mut_slice().fill(1);
            }
            return;
        }
        // Child process: a kill would take the test runner with it.
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["works_under_a_filter_that_kills_mlock", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[cfg_attr(miri, ignore = "Miri does not emulate mmap/mprotect")]
    fn pool_releases_empty_slabs() {
        // 2 KiB slots: a slab holds at most 32 of them.
        let held: Vec<_> = (0..200).map(|_| LockedBuf::<u8>::zeroed(2000)).collect();
        assert!(super::imp::pool_slabs(2000) >= 4);
        drop(held);
        let _one = LockedBuf::<u8>::zeroed(2000);
        assert!(super::imp::pool_slabs(2000) <= 2);
    }
}
