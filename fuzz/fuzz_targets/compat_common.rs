//! Shared by the `compat-*` targets: the C ABI entry points catch panics
//! (`ffi::guard`) and turn them into error codes, so a panic hook aborts the
//! process first to make libFuzzer report it.

use std::sync::Once;

static HOOK: Once = Once::new();

/// Aborts on any panic, before `catch_unwind` swallows it.
pub fn abort_on_panic() {
    HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            eprintln!("panic inside the C ABI: {info}");
            std::process::abort();
        }));
    });
}

/// NUL-terminated copy of `data` up to its first NUL.
#[allow(dead_code)] // not every target reads text
pub fn c_string(data: &[u8]) -> Vec<u8> {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let mut v = data[..end].to_vec();
    v.push(0);
    v
}
