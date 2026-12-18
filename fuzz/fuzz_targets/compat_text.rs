//! Text entry points: `OBJ_txt2obj` (both modes), `BN_hex2bn`, `BN_bin2bn`,
//! and `SSL_CONF_cmd` (first line: command, rest: value) on a server context.
#![no_main]

#[path = "compat_common.rs"]
mod common;

use opentls_crypto::{bn, obj, ssl};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::abort_on_panic();
    let s = common::c_string(data);
    // SAFETY: NUL-terminated strings and slices owned here, alive during the
    // calls; every object is freed by its own `*_free`.
    unsafe {
        for no_name in [0, 1] {
            obj::ASN1_OBJECT_free(obj::OBJ_txt2obj(s.as_ptr().cast(), no_name));
        }
        let mut b = std::ptr::null_mut();
        bn::BN_hex2bn(&raw mut b, s.as_ptr().cast());
        bn::BN_free(b);
        if let Ok(len) = std::ffi::c_int::try_from(data.len()) {
            bn::BN_free(bn::BN_bin2bn(data.as_ptr(), len, std::ptr::null_mut()));
        }

        let split = data.iter().position(|&c| c == b'\n').unwrap_or(data.len());
        let cmd = common::c_string(&data[..split]);
        let value = common::c_string(data.get(split + 1..).unwrap_or_default());
        let ctx = ssl::ctx::SSL_CTX_new(ssl::TLS_server_method());
        let conf = ssl::conf::SSL_CONF_CTX_new();
        // SSL_CONF_FLAG_FILE | SERVER | CERTIFICATE, then command-line style.
        for flags in [0x2 | 0x8 | 0x20, 0x1 | 0x8 | 0x20] {
            ssl::conf::SSL_CONF_CTX_set_flags(conf, flags);
            ssl::conf::SSL_CONF_CTX_set_ssl_ctx(conf, ctx);
            ssl::conf::SSL_CONF_cmd(conf, cmd.as_ptr().cast(), value.as_ptr().cast());
        }
        ssl::conf::SSL_CONF_CTX_free(conf);
        ssl::ctx::SSL_CTX_free(ctx);
        opentls_crypto::err::ERR_clear_error();
    }
});
