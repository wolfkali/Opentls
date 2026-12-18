//! After `fork()`, the child must never replay the parent's stream
//! (CLAUDE.md §7.9). Separate file: a single test in this process.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::undocumented_unsafe_blocks,
    missing_docs
)]
#![cfg(target_os = "linux")]

use core::ffi::{c_int, c_void};
use crypto_core::rand;

unsafe extern "C" {
    fn fork() -> c_int;
    fn pipe(fds: *mut c_int) -> c_int;
    fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    fn waitpid(pid: c_int, status: *mut c_int, opts: c_int) -> c_int;
    fn _exit(code: c_int) -> !;
}

#[test]
fn child_stream_differs_from_parent() {
    for which in [rand::bytes as fn(&mut [u8]) -> _, rand::priv_bytes] {
        // Instantiates the thread state before the fork.
        let mut warm = [0u8; 16];
        which(&mut warm).unwrap();
        let mut fds = [0 as c_int; 2];
        assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
        let pid = unsafe { fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let mut out = [0u8; 32];
            let code = if which(&mut out).is_ok() { 0 } else { 1 };
            unsafe { write(fds[1], out.as_ptr().cast(), out.len()) };
            unsafe { _exit(code) };
        }
        let mut parent = [0u8; 32];
        which(&mut parent).unwrap();
        let mut child = [0u8; 32];
        let n = unsafe { read(fds[0], child.as_mut_ptr().cast(), child.len()) };
        let mut status = 0;
        unsafe { waitpid(pid, &mut status, 0) };
        assert_eq!(n, 32);
        assert_eq!(status, 0);
        assert_ne!(parent, child, "the child replayed the parent's stream");
    }
}
