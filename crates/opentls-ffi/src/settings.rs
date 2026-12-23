//! Configuration settings added after the first ABI release
//! (`docs/specs/opentls-ffi.md` §7): DTLS datagram size and retransmission
//! timer, early data (0-RTT, used by QUIC-TLS). Values are checked by
//! `*_build` (`OTLS_ERR_CONFIG` out of bounds), as in the native API.

use crate::config::{
    OtlsClientConfigBuilder, OtlsServerConfigBuilder, client_update, server_update,
};
use core::ffi::c_int;
use std::time::Duration;

/// Maximum size of the DTLS datagrams produced (path MTU), 256 to 16,384
/// bytes (default 1200); checked by `otls_client_config_builder_build`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_dtls_max_datagram_size(
    b: *mut OtlsClientConfigBuilder,
    bytes: usize,
) -> c_int {
    crate::ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().dtls_max_datagram_size(bytes);
                Ok(())
            })
        }
    })
}

/// DTLS retransmission timer: first delay `initial_ms` (100 to 10,000,
/// default 1000), doubling up to `max_ms` (`initial_ms` to 120,000,
/// default 60,000); checked by `otls_client_config_builder_build`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_set_dtls_retransmission_timeout(
    b: *mut OtlsClientConfigBuilder,
    initial_ms: u32,
    max_ms: u32,
) -> c_int {
    crate::ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().dtls_retransmission_timeout(
                    Duration::from_millis(u64::from(initial_ms)),
                    Duration::from_millis(u64::from(max_ms)),
                );
                Ok(())
            })
        }
    })
}

/// Offers early data (0-RTT) when resuming a session that allows it
/// (QUIC-TLS: `OTLS_LEVEL_ZERO_RTT` secret).
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_client_config_builder_enable_early_data(
    b: *mut OtlsClientConfigBuilder,
) -> c_int {
    crate::ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            client_update(b, |b| {
                b.inner = b.inner.clone().enable_early_data();
                Ok(())
            })
        }
    })
}

/// Maximum size of the DTLS datagrams, as the client setting; checked by
/// `otls_server_config_builder_build`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_dtls_max_datagram_size(
    b: *mut OtlsServerConfigBuilder,
    bytes: usize,
) -> c_int {
    crate::ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().dtls_max_datagram_size(bytes);
                Ok(())
            })
        }
    })
}

/// DTLS retransmission timer, as the client setting; checked by
/// `otls_server_config_builder_build`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_dtls_retransmission_timeout(
    b: *mut OtlsServerConfigBuilder,
    initial_ms: u32,
    max_ms: u32,
) -> c_int {
    crate::ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().dtls_retransmission_timeout(
                    Duration::from_millis(u64::from(initial_ms)),
                    Duration::from_millis(u64::from(max_ms)),
                );
                Ok(())
            })
        }
    })
}

/// Accepts up to `max_bytes` of early data (0-RTT) per resumed connection
/// (each ticket once, anti-replay registry; QUIC-TLS: 0-RTT is accepted
/// only with the same transport parameters). Needs session tickets;
/// `max_bytes` = 0 is refused by `otls_server_config_builder_build`.
///
/// # Safety
///
/// `b` NULL or live, not used concurrently.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn otls_server_config_builder_set_early_data(
    b: *mut OtlsServerConfigBuilder,
    max_bytes: u32,
) -> c_int {
    crate::ffi::call(|| {
        // SAFETY: `b` contract passed on.
        unsafe {
            server_update(b, |b| {
                b.inner = b.inner.clone().early_data(max_bytes);
                Ok(())
            })
        }
    })
}
