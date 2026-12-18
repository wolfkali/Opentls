//! Secret log (NSS `SSLKEYLOGFILE` format), for decrypting
//! captures while debugging.
//!
//! Disabled by default: only an application that explicitly sets a
//! [`KeyLog`] (`ClientConfig::with_key_log`, `ServerConfig::with_key_log`)
//! receives the secrets. They are lent to it for the duration of the call;
//! the stack keeps no copy of them for the log.
//!
//! Labels emitted:
//! - TLS 1.3: [`CLIENT_EARLY_TRAFFIC_SECRET`] (0-RTT),
//!   [`CLIENT_HANDSHAKE_TRAFFIC_SECRET`],
//!   [`SERVER_HANDSHAKE_TRAFFIC_SECRET`], [`CLIENT_TRAFFIC_SECRET_0`],
//!   [`SERVER_TRAFFIC_SECRET_0`], [`EXPORTER_SECRET`];
//! - TLS 1.2: [`CLIENT_RANDOM`] (master secret, resumption included).

use crypto_core::secret::SecretBytes;

/// Client early data traffic secret (TLS 1.3, 0-RTT).
pub const CLIENT_EARLY_TRAFFIC_SECRET: &str = "CLIENT_EARLY_TRAFFIC_SECRET";
/// Client handshake traffic secret (TLS 1.3).
pub const CLIENT_HANDSHAKE_TRAFFIC_SECRET: &str = "CLIENT_HANDSHAKE_TRAFFIC_SECRET";
/// Server handshake traffic secret (TLS 1.3).
pub const SERVER_HANDSHAKE_TRAFFIC_SECRET: &str = "SERVER_HANDSHAKE_TRAFFIC_SECRET";
/// First client application traffic secret (TLS 1.3).
pub const CLIENT_TRAFFIC_SECRET_0: &str = "CLIENT_TRAFFIC_SECRET_0";
/// First server application traffic secret (TLS 1.3).
pub const SERVER_TRAFFIC_SECRET_0: &str = "SERVER_TRAFFIC_SECRET_0";
/// Exporter master secret (TLS 1.3).
pub const EXPORTER_SECRET: &str = "EXPORTER_SECRET";
/// Master secret (TLS 1.2).
pub const CLIENT_RANDOM: &str = "CLIENT_RANDOM";

/// Receiver of the secret log.
pub trait KeyLog: Send + Sync {
    /// Secret `secret` with label `label`, for the connection whose client
    /// random is `client_random`.
    fn log(&self, label: &'static str, client_random: &[u8; 32], secret: &[u8]);
}

/// `SSLKEYLOGFILE` line: `<label> <client random hex> <secret hex>`, without
/// a line terminator (ASCII text), in a buffer wiped on release.
#[must_use]
pub fn format_line(label: &str, client_random: &[u8; 32], secret: &[u8]) -> SecretBytes {
    let mut out = SecretBytes::zeroed(label.len() + 2 + 2 * (32 + secret.len()));
    let mut it = out.expose_secret_mut().iter_mut();
    let mut put = |c: u8| {
        if let Some(d) = it.next() {
            *d = c;
        }
    };
    label.bytes().for_each(&mut put);
    put(b' ');
    for (i, part) in [client_random.as_slice(), secret].into_iter().enumerate() {
        if i == 1 {
            put(b' ');
        }
        for b in part {
            for n in [b >> 4, b & 15] {
                put(if n < 10 { b'0' + n } else { b'a' + n - 10 });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_format() {
        let mut r = [0u8; 32];
        r[0] = 0xab;
        r[31] = 0x01;
        let l = format_line(CLIENT_RANDOM, &r, &[0x00, 0xff]);
        assert_eq!(
            core::str::from_utf8(l.expose_secret()).unwrap(),
            "CLIENT_RANDOM ab00000000000000000000000000000000000000000000000000000000000001 00ff"
        );
    }
}
