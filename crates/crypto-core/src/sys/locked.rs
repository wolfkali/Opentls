//! Protected memory for long-lived secrets (S5, decisions.md §1.1).
//!
//! On Linux/Android, each [`LockedBuf`] is a private anonymous mapping
//! surrounded by two inaccessible **guard pages** (`PROT_NONE`);
//! the usable area is:
//!
//! - **locked in memory** (`mlock`): never written to swap;
//! - **excluded from core dumps** (`madvise(MADV_DONTDUMP)`): absent from
//!   `core` files;
//! - **wiped** (volatile writes), then unlocked and returned to the
//!   system on release.
//!
//! Like OpenSSL's secure heap (`CRYPTO_secure_malloc`), locking is
//! "best effort": if `RLIMIT_MEMLOCK` is reached, the area remains
//! usable (guards and dump exclusion kept) and
//! [`LockedBuf::is_locked`] reports it. On other systems, or if the
//! mapping fails, storage falls back to the ordinary heap (still
//! wiped on `Drop`).
//!
//! Reserved for **long-lived** secrets (keys): each allocation costs
//! a few system calls and at least three pages.
//!
//! Validation: test `locked_buffers_work_and_are_zeroed`.

use core::marker::PhantomData;

use super::zeroize;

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
            Storage::Heap(b) => b.as_ptr().cast(),
        }
    }

    /// Start of the usable area (mutable).
    fn base_mut(&mut self) -> *mut u8 {
        match &mut self.storage {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Storage::Mapped(r) => r.ptr(),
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
        // released by `Region`. The heap fallback is wiped whole.
        match &mut self.storage {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Storage::Mapped(r) => r.wipe(self.len.saturating_mul(Self::ELEM)),
            Storage::Heap(b) => zeroize(b),
        }
    }
}

/// `mmap` mapping with guard pages, `mlock` and `MADV_DONTDUMP`.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use core::ffi::{c_int, c_long, c_void};
    use core::ptr::NonNull;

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
        fn munlock(addr: *const c_void, len: usize) -> c_int;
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
    fn page_size() -> usize {
        // SAFETY: `sysconf` is safe to call with a valid constant;
        // it neither reads nor writes caller-provided memory.
        let p = unsafe { sysconf(SC_PAGESIZE) };
        usize::try_from(p)
            .ok()
            .filter(|&p| p.is_power_of_two())
            .unwrap_or(4096)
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
            region.locked = unsafe { mlock(mid, usable) } == 0;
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

    impl Drop for Region {
        fn drop(&mut self) {
            let mid = self.mid().cast::<c_void>();
            if self.locked {
                // SAFETY: range locked by `mlock` in `new`.
                let _ = unsafe { munlock(mid, self.usable) };
            }
            // SAFETY: releases exactly the mapping obtained from `mmap`;
            // no reference points to it any more (end of `self`'s lifetime).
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
        let mut b = LockedBuf::<u64>::zeroed(3);
        b.as_mut_slice().fill(u64::MAX);
        let exposed = core::mem::size_of_val(b.as_slice());
        if let super::Storage::Mapped(r) = &mut b.storage {
            r.wipe(exposed);
        }
        assert!(b.as_slice().iter().all(|&x| x == 0));
        // A length beyond the usable area is clamped.
        b.as_mut_slice().fill(1);
        if let super::Storage::Mapped(r) = &mut b.storage {
            r.wipe(usize::MAX);
        }
        assert!(b.as_slice().iter().all(|&x| x == 0));
    }
}
