//! Secret buffer whose pages are removed from the kernel's direct map
//! (`memfd_secret(2)`, Linux 5.14; decisions.md §1.4, §1.39).
//!
//! [`super::locked`] keeps secrets out of swap and core dumps, but its pages
//! stay mapped in the kernel's linear map: a kernel read gadget, `ptrace`,
//! `process_vm_readv` or `/proc/<pid>/mem` still reach them. The kernel
//! removes `memfd_secret` pages from that map and refuses every
//! `get_user_pages` access to them. They are also unevictable (never
//! swapped), never dumped, and zeroed by the kernel when freed.
//!
//! **Opt-in, for a few long-lived secrets** (vault master key). It is not the
//! storage of the per-thread pool (§1.33) because, as long as one such buffer
//! exists anywhere on the machine, the kernel **refuses to hibernate**; each
//! buffer also costs several system calls, and may split the kernel's
//! huge mappings.
//!
//! The area counts against `RLIMIT_MEMLOCK`: at `mmap`, per process and guard
//! pages included, on older kernels (seen in 6.12); page by page on first
//! access, for all the processes of the user together, on recent ones (seen in
//! 7.3, which no longer shows the mapping as `VM_LOCKED`). Both refusals lead
//! to the fallback.
//!
//! # Layout
//!
//! One `MAP_SHARED` mapping of the secret file, `[guard | secret | guard]`.
//! The guards are the first and last pages of that same mapping, left
//! `PROT_NONE` and never populated. Mapping the file with `MAP_FIXED` inside an
//! anonymous reservation was rejected: when the kernel refuses such a mapping
//! (`RLIMIT_MEMLOCK`), it may already have removed the reservation, and the
//! cleanup would then unmap a range another thread may have obtained.
//!
//! # `fork()`
//!
//! `memfd_secret` only accepts `MAP_SHARED`: without precaution a child would
//! share the parent's pages, and its `Drop` would wipe the parent's secret.
//! `MADV_DONTFORK` removes the mapping from children, so they cannot read it;
//! the inherited address then designates a hole, or whatever the child mapped
//! there since. Each buffer therefore carries a [`imp::Detector`]: a private,
//! read-only page holding a constant, marked `MADV_WIPEONFORK`, checked before
//! every access, wipe or unmap. In a child, `with` / `with_mut` return
//! [`Error::Unsupported`] and `Drop` only releases the detector page.
//!
//! Why the kernel's own marking rather than:
//! - `getpid()`: a pid is reused after the parent exits, and is equal on both
//!   sides when the child enters a new pid namespace whose pid matches (pid 1
//!   of a container starting another one);
//! - `pthread_atfork` ([`super::entropy::fork_token`]): not run by a raw
//!   `clone` / `clone3` system call.
//!
//! The page is wiped exactly when the kernel duplicates the address space, the
//! event that also removes the secret mapping. With `vfork` or
//! `clone(CLONE_VM)` nothing is duplicated: both tasks use the same memory,
//! like two threads, and the detector rightly stays valid.
//!
//! # Limits
//!
//! - The closure given to `with` / `with_mut` must not `fork` and go on using
//!   the slice in the child: the child then gets `SIGSEGV` (never the secret).
//! - A `fork` by another thread inside `new`, between `mmap` and
//!   `MADV_DONTFORK` (or before the descriptor is closed), leaves the child
//!   with a mapping (or a descriptor) of the pages that no `IsolatedBuf`
//!   refers to. No system call closes this window; the ordinary pool gives
//!   every child a copy of all its secrets.
//! - The process itself reads the area normally: this does not protect against
//!   an over-read inside the process, nor against code executing in it.
//! - The slice must not be given to `O_DIRECT`, `vmsplice` or similar calls:
//!   they pin user pages, which the kernel refuses here.
//! - A seccomp filter that kills (instead of returning an error) on unknown
//!   system calls kills the process; hence Android always uses the fallback.
//! - The fallback is a [`LockedBuf`], with its semantics: a child has its own
//!   copy-on-write copy, which `with` can read. [`IsolatedBuf::is_isolated`]
//!   tells the two apart.
//!
//! Sources: `mm/secretmem.c`, `mm/gup.c` (`check_vma_flags`),
//! `kernel/power/hibernate.c` (`hibernation_available`), `memfd_secret(2)`,
//! `madvise(2)`.
//!
//! Validation: this module's tests, among them
//! `child_gets_an_error_and_leaves_the_parent_intact`,
//! `child_drop_spares_a_reused_address`, `unreadable_through_proc_mem`,
//! `memlock_limit_refuses_the_area`.

use core::fmt;

use super::locked::LockedBuf;
use crate::Error;

/// Fixed-size secret buffer, outside the kernel's direct map when the system
/// allows it, in locked memory otherwise. Wiped on release.
pub(crate) struct IsolatedBuf {
    /// Storage area.
    storage: Storage,
}

/// Where the secret lives.
enum Storage {
    /// `memfd_secret` mapping.
    Isolated(imp::Area),
    /// Fallback: locked memory.
    Locked(LockedBuf<u8>),
}

impl IsolatedBuf {
    /// Largest accepted length, in bytes. The area counts against
    /// `RLIMIT_MEMLOCK` (often 8 MiB).
    pub(crate) const MAX_LEN: usize = 1 << 20;

    /// Zero-filled buffer of `len` bytes, in a `memfd_secret` area, or in a
    /// [`LockedBuf`] if the system refuses one (old kernel, `secretmem`
    /// disabled, seccomp, `RLIMIT_MEMLOCK`, other system).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLength`] if `len` exceeds [`Self::MAX_LEN`].
    pub(crate) fn new(len: usize) -> Result<Self, Error> {
        if len > Self::MAX_LEN {
            return Err(Error::InvalidLength);
        }
        Ok(Self::from_area(imp::Area::new(len), len))
    }

    /// Buffer over `area`, or over the fallback without one.
    fn from_area(area: Option<imp::Area>, len: usize) -> Self {
        let storage = match area {
            Some(area) => Storage::Isolated(area),
            None => Storage::Locked(LockedBuf::zeroed(len)),
        };
        Self { storage }
    }

    /// True only if the buffer really is in a `memfd_secret` area.
    pub(crate) fn is_isolated(&self) -> bool {
        matches!(self.storage, Storage::Isolated(_))
    }

    /// Runs `f` on the content. `f` must not fork and use the slice in the
    /// child (see the module documentation).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] in a child process that inherited an isolated
    /// buffer through `fork()`: the secret does not exist there.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Result<R, Error> {
        match &self.storage {
            Storage::Isolated(a) => a.as_slice().map(f).ok_or(Error::Unsupported),
            Storage::Locked(b) => Ok(f(b.as_slice())),
        }
    }

    /// Runs `f` on the content, writable. Same rule for `f` as [`Self::with`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::with`].
    pub(crate) fn with_mut<R>(&mut self, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, Error> {
        match &mut self.storage {
            Storage::Isolated(a) => a.as_mut_slice().map(f).ok_or(Error::Unsupported),
            Storage::Locked(b) => Ok(f(b.as_mut_slice())),
        }
    }
}

impl fmt::Debug for IsolatedBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IsolatedBuf")
            .field("isolated", &self.is_isolated())
            .finish_non_exhaustive()
    }
}

/// `memfd_secret` area and its fork detector.
#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod imp {
    use core::ffi::{c_int, c_long, c_void};
    use core::ptr::NonNull;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::super::locked::page_size;
    use super::super::zeroize_bytes;

    /// `__NR_memfd_secret` (`<asm/unistd_64.h>` on x86_64,
    /// `<asm-generic/unistd.h>` on aarch64).
    const SYS_MEMFD_SECRET: c_long = 447;
    /// `__NR_getrandom`.
    #[cfg(target_arch = "x86_64")]
    const SYS_GETRANDOM: c_long = 318;
    /// `__NR_getrandom`.
    #[cfg(target_arch = "aarch64")]
    const SYS_GETRANDOM: c_long = 278;
    /// `O_CLOEXEC` (same value on x86_64 and aarch64), the only accepted flag.
    const O_CLOEXEC: c_long = 0o2_000_000;
    /// `PROT_NONE`.
    const PROT_NONE: c_int = 0;
    /// `PROT_READ`.
    const PROT_READ: c_int = 1;
    /// `PROT_WRITE`.
    const PROT_WRITE: c_int = 2;
    /// `MAP_SHARED`.
    const MAP_SHARED: c_int = 0x01;
    /// `MAP_PRIVATE`.
    const MAP_PRIVATE: c_int = 0x02;
    /// `MAP_ANONYMOUS`.
    const MAP_ANONYMOUS: c_int = 0x20;
    /// `MAP_FAILED`.
    const MAP_FAILED: usize = usize::MAX;
    /// `MADV_DONTFORK`.
    const MADV_DONTFORK: c_int = 10;
    /// `MADV_WIPEONFORK` (Linux 4.14).
    const MADV_WIPEONFORK: c_int = 18;
    /// `GRND_NONBLOCK | GRND_INSECURE` (Linux 5.6): never blocks.
    const GRND_PROBE: c_long = 0x0001 | 0x0004;

    unsafe extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
        fn ftruncate(fd: c_int, len: i64) -> c_int;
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
        fn madvise(addr: *mut c_void, len: usize, advice: c_int) -> c_int;
    }

    /// New mapping of `len` bytes at an address chosen by the kernel.
    fn map(len: usize, prot: c_int, flags: c_int, fd: c_int) -> Option<NonNull<u8>> {
        // SAFETY: no address is imposed (null, no `MAP_FIXED`), so no existing
        // mapping is affected; the result is checked before any use.
        let raw = unsafe { mmap(core::ptr::null_mut(), len, prot, flags, fd, 0) };
        if raw as usize == MAP_FAILED {
            return None;
        }
        NonNull::new(raw.cast())
    }

    /// Private page that tells the process that created it from its forked
    /// children: the kernel replaces it with zeros in every copy of the address
    /// space (`MADV_WIPEONFORK`).
    pub(super) struct Detector {
        /// The page, holding [`Self::TOKEN`], read-only.
        page: NonNull<u64>,
        /// Size of the mapping (one page).
        len: usize,
    }

    impl Detector {
        /// Non-zero content of the page in the creating process.
        const TOKEN: u64 = 0x4F54_4C53_464F_524B;

        /// Maps and arms the page; `None` if any step fails (there is no
        /// usable area without a working detector).
        fn new(page: usize) -> Option<Self> {
            let p = map(
                page,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
            )?;
            // From here on, `Drop` releases the page on failure.
            let d = Self {
                page: p.cast(),
                len: page,
            };
            let addr = d.page.as_ptr();
            // SAFETY: exactly the page mapped above, owned by `d`.
            if unsafe { madvise(addr.cast(), d.len, MADV_WIPEONFORK) } != 0 {
                return None;
            }
            // SAFETY: (a) non-null, page-aligned; (b) one `u64` in a writable
            // page; (c) mapping owned by `d`, not shared yet.
            unsafe { addr.write_volatile(Self::TOKEN) };
            // Read-only: a stray write cannot disarm the check.
            // SAFETY: exactly the page mapped above, owned by `d`.
            if unsafe { mprotect(addr.cast(), d.len, PROT_READ) } != 0 {
                return None;
            }
            Some(d)
        }

        /// True in the process that created the page (and in tasks sharing its
        /// address space), false in a forked child.
        fn in_creator(&self) -> bool {
            // Volatile: the kernel changes the page behind the compiler's back.
            // SAFETY: (a) non-null, page-aligned; (b) one initialised `u64` in
            // a readable page; (c) the page is mapped as long as `self` lives,
            // in children too (only its content is wiped), never written again.
            let token = unsafe { self.page.as_ptr().read_volatile() };
            token == Self::TOKEN
        }
    }

    impl Drop for Detector {
        fn drop(&mut self) {
            // SAFETY: exactly the page mapped by `new`; a forked child inherits
            // it as its own private mapping, so unmapping it is valid there too
            // and does not affect the parent. No reference to it remains.
            let _ = unsafe { munmap(self.page.as_ptr().cast(), self.len) };
        }
    }

    /// `memfd_secret` mapping: `[guard | usable area | guard]`.
    pub(super) struct Area {
        /// Start of the mapping (first guard page).
        map: NonNull<u8>,
        /// Size of the mapping, guard pages included.
        map_len: usize,
        /// Size of one page (lower guard).
        page: usize,
        /// Exposed bytes; 0 until the area is readable and writable.
        len: usize,
        /// Tells whether `map` still belongs to this address space.
        detector: Detector,
    }

    // SAFETY: `Area` solely owns its mappings, like a `Box`; they are not tied
    // to a thread.
    unsafe impl Send for Area {}
    // SAFETY: `&Area` only grants reads, `&mut Area` is needed to write.
    unsafe impl Sync for Area {}

    impl Area {
        /// Zero-filled area of `len` bytes, or `None` if the system refuses any
        /// step. Neither allocates nor locks (usable in a forked child).
        pub(super) fn new(len: usize) -> Option<Self> {
            let page = page_size();
            let usable = len.max(1).checked_next_multiple_of(page)?;
            let map_len = usable.checked_add(page.checked_mul(2)?)?;

            // SAFETY: `memfd_secret(flags)` takes one integer and no pointer.
            let fd = unsafe { syscall(SYS_MEMFD_SECRET, O_CLOEXEC) };
            let fd = c_int::try_from(fd).ok().filter(|&fd| fd >= 0)?;
            // SAFETY: `fd` was just returned by the kernel: open and owned by
            // nobody else.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: `fd` is open; no memory is involved.
            if unsafe { ftruncate(fd.as_raw_fd(), i64::try_from(map_len).ok()?) } != 0 {
                return None;
            }

            let detector = Detector::new(page)?;
            // Fails beyond RLIMIT_MEMLOCK on the kernels that check it here;
            // the others check it in `populate`.
            let map = map(map_len, PROT_NONE, MAP_SHARED, fd.as_raw_fd())?;
            // From here on, `Drop` releases the mapping on failure.
            let mut area = Self {
                map,
                map_len,
                page,
                len: 0,
                detector,
            };
            // First of all, to keep the window described above short.
            // SAFETY: exactly the mapping obtained above, owned by `area`.
            if unsafe { madvise(area.map.as_ptr().cast(), map_len, MADV_DONTFORK) } != 0 {
                return None;
            }
            // The mapping keeps the file alive; no descriptor remains to be
            // inherited or reopened through /proc/self/fd.
            drop(fd);
            let mid = area.mid();
            // SAFETY: `mid .. mid + usable` lies within the mapping, between
            // the two guard pages.
            if unsafe { mprotect(mid.cast(), usable, PROT_READ | PROT_WRITE) } != 0 {
                return None;
            }
            for offset in (0..usable).step_by(page) {
                populate(mid.wrapping_add(offset))?;
            }
            area.len = len;
            Some(area)
        }

        /// Start of the usable area, after the lower guard page.
        fn mid(&self) -> *mut u8 {
            // `page ≤ map_len`: stays within the mapping.
            self.map.as_ptr().wrapping_add(self.page)
        }

        /// Content, or `None` in a forked child.
        pub(super) fn as_slice(&self) -> Option<&[u8]> {
            if !self.detector.in_creator() {
                return None;
            }
            // SAFETY: (a) `mid` is non-null and `u8` needs no alignment;
            // (b) `len ≤ usable` bytes, readable, initialised (zero-filled by
            // the kernel); (c) the detector shows that the mapping belongs to
            // this address space, it lives as long as `self`, and the shared
            // borrow excludes any write.
            Some(unsafe { core::slice::from_raw_parts(self.mid(), self.len) })
        }

        /// Writable content, or `None` in a forked child.
        pub(super) fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
            if !self.detector.in_creator() {
                return None;
            }
            // SAFETY: same as `as_slice`, on a writable range; the exclusive
            // borrow of `self` excludes any other access.
            Some(unsafe { core::slice::from_raw_parts_mut(self.mid(), self.len) })
        }

        /// Wipes every byte ever exposed (nothing in a forked child).
        pub(super) fn wipe(&mut self) {
            if let Some(s) = self.as_mut_slice() {
                zeroize_bytes(s);
            }
        }
    }

    /// Allocates the page starting at `p`, leaving it zero-filled.
    ///
    /// Pages are allocated on first access. If that fails (no memory, or
    /// `RLIMIT_MEMLOCK` on the kernels that check it at this point), an access
    /// from user mode gets a `SIGBUS`; letting the kernel make it turns the
    /// failure into an `EFAULT`, hence the fallback. `getrandom` serves only as
    /// a call that writes to user memory, and must be the raw system call: the
    /// libc function may write from user mode (vDSO). `MADV_POPULATE_WRITE` is
    /// refused on this kind of memory. Pages are never evicted afterwards.
    fn populate(p: *mut u8) -> Option<()> {
        let one: c_long = 1;
        // SAFETY: (a) `p` is the non-null start of a page of the area under
        // construction; (b) the kernel writes at most one byte, there, and
        // reports a fault as an error; (c) nobody else knows the area yet.
        if unsafe { syscall(SYS_GETRANDOM, p.cast::<c_void>(), one, GRND_PROBE) } != 1 {
            return None;
        }
        // SAFETY: same byte, in a writable page which is now present.
        unsafe { p.write_volatile(0) };
        Some(())
    }

    impl Drop for Area {
        fn drop(&mut self) {
            // Forked child: the range is a hole, or belongs to something else.
            if !self.detector.in_creator() {
                return;
            }
            self.wipe();
            // SAFETY: exactly the mapping obtained in `new`, still in this
            // address space (checked above); no reference to it remains.
            let _ = unsafe { munmap(self.map.as_ptr().cast(), self.map_len) };
        }
    }

    #[cfg(test)]
    impl Area {
        /// Address of the first usable byte, and page size.
        pub(super) fn location(&self) -> (usize, usize) {
            (self.mid() as usize, self.page)
        }
    }
}

/// Systems without `memfd_secret`: always the fallback.
#[cfg(not(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod imp {
    /// Never constructed.
    pub(super) enum Area {}

    impl Area {
        /// Always `None`.
        pub(super) fn new(_len: usize) -> Option<Self> {
            None
        }

        /// Unreachable by construction.
        pub(super) fn as_slice(&self) -> Option<&[u8]> {
            match *self {}
        }

        /// Unreachable by construction.
        pub(super) fn as_mut_slice(&mut self) -> Option<&mut [u8]> {
            match *self {}
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::IsolatedBuf;
    use crate::Error;

    /// Behaviour common to both storages.
    fn exercise(mut b: IsolatedBuf, len: usize) {
        assert_eq!(b.with(|s| s.to_vec()), Ok(vec![0; len]));
        let pattern: Vec<u8> = (0..len).map(|i| (i % 251) as u8 + 1).collect();
        assert_eq!(b.with_mut(|s| s.copy_from_slice(&pattern)), Ok(()));
        assert_eq!(b.with(|s| s == pattern), Ok(true));
        // Shared between threads, then released by another one.
        std::thread::scope(|t| {
            for _ in 0..2 {
                t.spawn(|| assert_eq!(b.with(|s| s == pattern), Ok(true)));
            }
        });
        let moved = std::thread::spawn(move || b.with(|s| s.len()));
        assert_eq!(moved.join().unwrap(), Ok(len));
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not emulate memfd_secret")]
    fn content_round_trip() {
        for len in [0, 1, 32, 4096, 4097, 100_000] {
            exercise(IsolatedBuf::new(len).unwrap(), len);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not emulate PROT_NONE guard pages")]
    fn forced_fallback_round_trip() {
        for len in [0, 1, 32, 100_000] {
            let b = IsolatedBuf::from_area(None, len);
            assert!(!b.is_isolated());
            exercise(b, len);
        }
    }

    #[test]
    fn oversized_length_is_refused() {
        let r = IsolatedBuf::new(IsolatedBuf::MAX_LEN + 1);
        assert_eq!(r.err(), Some(Error::InvalidLength));
        assert_eq!(
            IsolatedBuf::new(usize::MAX).err(),
            Some(Error::InvalidLength)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri does not emulate PROT_NONE guard pages")]
    fn debug_is_redacted() {
        for mut b in [
            IsolatedBuf::new(4).unwrap(),
            IsolatedBuf::from_area(None, 4),
        ] {
            b.with_mut(|s| s.fill(0xA7)).unwrap();
            let expected = format!("IsolatedBuf {{ isolated: {}, .. }}", b.is_isolated());
            assert_eq!(format!("{b:?}"), expected);
        }
    }

    /// Tests of the `memfd_secret` area itself.
    ///
    /// The fork tests fork the multi-threaded test harness: another thread may
    /// hold the allocator's or stdio's lock at that instant, and the child
    /// would wait for it forever. The child therefore only performs
    /// async-signal-safe work: `with`, `drop` and `Area::new` make raw system
    /// calls and neither allocate nor lock, nothing in the child may panic, and
    /// it ends with `_exit` (no destructor, no `atexit`), its exit code
    /// carrying the result. Re-executing the test binary would not do: `execve`
    /// discards the inherited mappings, which are what is tested.
    #[cfg(all(
        target_os = "linux",
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) mod area {
        use core::ffi::{c_int, c_void};
        use core::mem::ManuallyDrop;
        use std::os::unix::fs::FileExt;

        use super::super::imp::Area;
        use super::{Error, IsolatedBuf};

        unsafe extern "C" {
            fn fork() -> c_int;
            fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
            fn _exit(code: c_int) -> !;
            fn setrlimit(resource: c_int, limit: *const [u64; 2]) -> c_int;
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: c_int,
                flags: c_int,
                fd: c_int,
                off: i64,
            ) -> *mut c_void;
        }

        /// Isolated buffer filled with `0xA5`, or `None` with a message.
        fn isolated(len: usize) -> Option<IsolatedBuf> {
            let mut b = IsolatedBuf::new(len).unwrap();
            if !b.is_isolated() {
                eprintln!("skipped: memfd_secret unavailable (kernel, seccomp or RLIMIT_MEMLOCK)");
                return None;
            }
            b.with_mut(|s| s.fill(0xA5)).unwrap();
            Some(b)
        }

        /// Address of the content and page size.
        fn location(b: &IsolatedBuf) -> (usize, usize) {
            match &b.storage {
                super::super::Storage::Isolated(a) => a.location(),
                super::super::Storage::Locked(_) => panic!("not isolated"),
            }
        }

        /// Exit code of a forked child running `f` (async-signal-safe, no
        /// panic), or 1000 + the signal that killed it.
        pub(crate) fn in_child(f: impl FnOnce() -> c_int) -> c_int {
            // SAFETY: the child only runs `f`, async-signal-safe by contract,
            // and never returns from this function.
            let pid = unsafe { fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                let code = f();
                // SAFETY: ends the child at once, without running destructors.
                unsafe { _exit(code) };
            }
            let mut status = 0;
            // SAFETY: `pid` is our child; `status` is a live local.
            let r = unsafe { waitpid(pid, &raw mut status, 0) };
            assert_eq!(r, pid);
            match status & 0x7F {
                0 => (status >> 8) & 0xFF,
                signal => 1000 + signal,
            }
        }

        #[test]
        #[cfg_attr(miri, ignore = "Miri does not emulate memfd_secret")]
        fn wipe_covers_every_exposed_byte() {
            for len in [1, 33, 4096, 9001] {
                let Some(mut b) = isolated(len) else { return };
                if let super::super::Storage::Isolated(a) = &mut b.storage {
                    a.wipe();
                }
                assert_eq!(b.with(|s| s.iter().all(|&x| x == 0)), Ok(true));
            }
        }

        #[test]
        #[cfg_attr(miri, ignore = "Miri does not emulate fork")]
        fn child_gets_an_error_and_leaves_the_parent_intact() {
            let Some(b) = isolated(5000) else { return };
            let mut b = ManuallyDrop::new(b);
            let code = in_child(|| {
                let read = b.with(|_| ());
                let write = b.with_mut(|s| s.fill(0));
                // SAFETY: dropped once in this process, which then exits.
                unsafe { ManuallyDrop::drop(&mut b) };
                c_int::from(read != Err(Error::Unsupported))
                    | c_int::from(write != Err(Error::Unsupported)) << 1
            });
            assert_eq!(code, 0);
            let intact = |s: &[u8]| s.len() == 5000 && s.iter().all(|&x| x == 0xA5);
            assert_eq!(b.with(intact), Ok(true));
            drop(ManuallyDrop::into_inner(b));
        }

        #[test]
        #[cfg_attr(miri, ignore = "Miri does not emulate fork")]
        fn child_drop_spares_a_reused_address() {
            /// `MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE`.
            const FLAGS: c_int = 0x02 | 0x20 | 0x10_0000;
            let Some(b) = isolated(32) else { return };
            let (addr, page) = location(&b);
            let mut b = ManuallyDrop::new(b);
            let code = in_child(|| {
                let want = core::ptr::without_provenance_mut::<c_void>(addr);
                // Succeeds only if the child has nothing mapped there.
                // SAFETY: `MAP_FIXED_NOREPLACE` replaces no existing mapping.
                let p = unsafe { mmap(want, page, 3, FLAGS, -1, 0) };
                if p as usize != addr {
                    return 1;
                }
                let p = p.cast::<u8>();
                // SAFETY: first byte of the page just mapped read-write.
                unsafe { p.write_volatile(0x3C) };
                let refused = b.with(|_| ()) == Err(Error::Unsupported);
                // SAFETY: dropped once in this process, which then exits.
                unsafe { ManuallyDrop::drop(&mut b) };
                // Neither unmapped (SIGSEGV here) nor wiped.
                // SAFETY: same byte, in a mapping owned by this function.
                let kept = unsafe { p.read_volatile() } == 0x3C;
                c_int::from(!refused) << 1 | c_int::from(!kept) << 2
            });
            assert_eq!(code, 0);
            assert_eq!(b.with(|s| s == [0xA5; 32]), Ok(true));
            drop(ManuallyDrop::into_inner(b));
        }

        #[test]
        #[cfg_attr(miri, ignore = "Miri does not emulate fork")]
        fn child_creates_its_own_area() {
            let Some(_b) = isolated(32) else { return };
            let code = in_child(|| {
                let Some(mut own) = Area::new(32) else {
                    return 1;
                };
                let Some(s) = own.as_mut_slice() else {
                    return 2;
                };
                s.fill(1);
                0
            });
            assert_eq!(code, 0);
        }

        #[test]
        #[cfg_attr(miri, ignore = "Miri does not emulate fork")]
        fn memlock_limit_refuses_the_area() {
            /// `RLIMIT_MEMLOCK`.
            const RLIMIT_MEMLOCK: c_int = 8;
            let Some(_b) = isolated(32) else { return };
            // In a child: the limit is process-wide.
            let code = in_child(|| {
                let zero = [0u64; 2];
                // SAFETY: `struct rlimit` is two 64-bit integers on 64-bit
                // Linux; `zero` is a live local, only read.
                if unsafe { setrlimit(RLIMIT_MEMLOCK, &raw const zero) } != 0 {
                    return 1;
                }
                if Area::new(32).is_some() { 2 } else { 0 }
            });
            if code == 2 {
                eprintln!("skipped: RLIMIT_MEMLOCK not enforced (CAP_IPC_LOCK)");
                return;
            }
            assert_eq!(code, 0);
        }

        #[test]
        #[cfg_attr(miri, ignore = "Miri does not emulate memfd_secret")]
        fn unreadable_through_proc_mem() {
            let Some(b) = isolated(32) else { return };
            let Ok(mem) = std::fs::File::open("/proc/self/mem") else {
                eprintln!("skipped: /proc/self/mem unavailable");
                return;
            };
            let mut out = [0u8; 32];
            // Control: an ordinary locked buffer is readable that way.
            let mut plain = IsolatedBuf::from_area(None, 32);
            plain.with_mut(|s| s.fill(0x5A)).unwrap();
            let addr = plain.with(|s| s.as_ptr() as u64).unwrap();
            if mem.read_exact_at(&mut out, addr).is_err() {
                eprintln!("skipped: /proc/self/mem not readable here");
                return;
            }
            assert_eq!(out, [0x5A; 32]);

            out = [0; 32];
            let (addr, _) = location(&b);
            assert!(mem.read_at(&mut out, addr as u64).is_err());
            assert_eq!(out, [0; 32]);
        }

        #[test]
        #[cfg_attr(miri, ignore = "Miri does not emulate memfd_secret")]
        fn mapping_flags_and_guard_pages() {
            let Some(b) = isolated(32) else { return };
            let (addr, page) = location(&b);
            let Ok(smaps) = std::fs::read_to_string("/proc/self/smaps") else {
                eprintln!("skipped: /proc/self/smaps unavailable");
                return;
            };
            let entry = |start: usize| {
                let head = format!("{start:x}-{:x} ", start + page);
                let from = smaps.find(&head).unwrap_or_else(|| panic!("no {head}"));
                let text = &smaps[from + head.len()..];
                let flags = text.find("VmFlags:").unwrap();
                let end = flags + text[flags..].find('\n').unwrap();
                (text[..4].to_owned(), text[flags..end].to_owned())
            };
            let (perms, flags) = entry(addr);
            assert_eq!(perms, "rw-s");
            // Not dumped, not copied on fork. `lo` (locked) is not checked:
            // recent kernels keep these pages in memory without that flag.
            for flag in [" dd", " dc"] {
                assert!(flags.contains(flag), "{flag} missing: {flags}");
            }
            assert_eq!(entry(addr - page).0, "---s");
            assert_eq!(entry(addr + page).0, "---s");
        }
    }
}
