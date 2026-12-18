//! `SSL_CONF`: settings through text commands (`SSL_CONF_cmd`), in
//! configuration file form (`MinProtocol`, `Options`...) or command-line
//! form (`-min_protocol`, `-no_ticket`...), like OpenSSL's `ssl/ssl_conf.c`:
//! same names, same return codes (2: value used, 1: option without value,
//! 0: value rejected, -2: unknown command, -3: missing value), same per-role
//! restrictions (`SSL_CONF_FLAG_CLIENT` / `SERVER` / `CERTIFICATE`).
//!
//! Commands apply to the context settings (`SSL_CONF_CTX_set_ssl_ctx`) or the
//! connection settings (`SSL_CONF_CTX_set_ssl`) through the same paths as the
//! dedicated functions, so the security policy applies identically
//! (`MinProtocol TLSv1` refused, suites and groups limited to the active
//! core).
//!
//! Intentional differences: `DHParameters` (finite-field DH removed),
//! `ServerInfoFile` and the `*CAStore` stores (URI) refused with an explicit
//! text; `RecordPadding`, `RequestCAFile` / `ClientCAFile` (file checked) and
//! non-verification `*CAPath` accepted with no effect; `ChainCAFile` adds the
//! file's certificates to the sent chain; `VerifyCAFile` / `VerifyCAPath`
//! load the context's store (context only); `SSL_config` / `SSL_CTX_config`
//! (`conf` module removed) refused.

use super::conn::{Ssl, ssl_settings_pub};
use super::ctx::{
    CTRL_SET_MAX_PROTO_VERSION, CTRL_SET_MIN_PROTO_VERSION, Settings, SslCtx, ctx_settings,
    load_chain_file, load_key_file, open, parse_cipher_list, parse_ciphersuites, read_all_certs,
    settings_ctrl,
};
use super::{raise_ssl, reason};
use crate::ffi;
use core::ffi::{CStr, c_char, c_int, c_long, c_uint};
use std::ffi::CString;

/// `SSL_CONF_FLAG_CMDLINE`.
const FLAG_CMDLINE: c_uint = 0x1;
/// `SSL_CONF_FLAG_FILE`.
const FLAG_FILE: c_uint = 0x2;
/// `SSL_CONF_FLAG_CLIENT`.
const FLAG_CLIENT: c_uint = 0x4;
/// `SSL_CONF_FLAG_SERVER`.
const FLAG_SERVER: c_uint = 0x8;
/// `SSL_CONF_FLAG_SHOW_ERRORS`.
const FLAG_SHOW_ERRORS: c_uint = 0x10;
/// `SSL_CONF_FLAG_CERTIFICATE`.
const FLAG_CERTIFICATE: c_uint = 0x20;
/// `SSL_CONF_FLAG_REQUIRE_PRIVATE`.
const FLAG_REQUIRE_PRIVATE: c_uint = 0x40;

/// `SSL_CONF_TYPE_UNKNOWN`.
const TYPE_UNKNOWN: c_int = 0;
/// `SSL_CONF_TYPE_STRING`.
const TYPE_STRING: c_int = 1;
/// `SSL_CONF_TYPE_FILE`.
const TYPE_FILE: c_int = 2;
/// `SSL_CONF_TYPE_DIR`.
const TYPE_DIR: c_int = 3;
/// `SSL_CONF_TYPE_NONE`.
const TYPE_NONE: c_int = 4;
/// `SSL_CONF_TYPE_STORE`.
const TYPE_STORE: c_int = 5;

/// `SSL_R_BAD_VALUE`.
const R_BAD_VALUE: c_int = 384;
/// `SSL_R_INVALID_NULL_CMD_NAME`.
const R_INVALID_NULL_CMD_NAME: c_int = 385;
/// `SSL_R_UNKNOWN_CMD_NAME`.
const R_UNKNOWN_CMD_NAME: c_int = 386;

/// Longest command or value read.
const MAX_ARG: usize = 4096;

/// `SSL_OP_*` used by the tables.
mod op {
    /// `SSL_OP_NO_EXTENDED_MASTER_SECRET`.
    pub(super) const NO_EMS: u64 = 1 << 0;
    /// `SSL_OP_LEGACY_SERVER_CONNECT`.
    pub(super) const LEGACY_SERVER_CONNECT: u64 = 1 << 2;
    /// `SSL_OP_ENABLE_KTLS`.
    pub(super) const ENABLE_KTLS: u64 = 1 << 3;
    /// `SSL_OP_IGNORE_UNEXPECTED_EOF`.
    pub(super) const IGNORE_UNEXPECTED_EOF: u64 = 1 << 7;
    /// `SSL_OP_ALLOW_CLIENT_RENEGOTIATION`.
    pub(super) const ALLOW_CLIENT_RENEGOTIATION: u64 = 1 << 8;
    /// `SSL_OP_DISABLE_TLSEXT_CA_NAMES`.
    pub(super) const DISABLE_TLSEXT_CA_NAMES: u64 = 1 << 9;
    /// `SSL_OP_ALLOW_NO_DHE_KEX`.
    pub(super) const ALLOW_NO_DHE_KEX: u64 = 1 << 10;
    /// `SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS`.
    pub(super) const DONT_INSERT_EMPTY_FRAGMENTS: u64 = 1 << 11;
    /// `SSL_OP_NO_TICKET`.
    pub(super) const NO_TICKET: u64 = 1 << 14;
    /// `SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION`.
    pub(super) const NO_RESUMPTION_ON_RENEG: u64 = 1 << 16;
    /// `SSL_OP_NO_COMPRESSION`.
    pub(super) const NO_COMPRESSION: u64 = 1 << 17;
    /// `SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION`.
    pub(super) const UNSAFE_LEGACY_RENEGOTIATION: u64 = 1 << 18;
    /// `SSL_OP_NO_ENCRYPT_THEN_MAC`.
    pub(super) const NO_ETM: u64 = 1 << 19;
    /// `SSL_OP_ENABLE_MIDDLEBOX_COMPAT`.
    pub(super) const MIDDLEBOX_COMPAT: u64 = 1 << 20;
    /// `SSL_OP_PRIORITIZE_CHACHA`.
    pub(super) const PRIORITIZE_CHACHA: u64 = 1 << 21;
    /// `SSL_OP_CIPHER_SERVER_PREFERENCE`.
    pub(super) const SERVER_PREFERENCE: u64 = 1 << 22;
    /// `SSL_OP_NO_ANTI_REPLAY`.
    pub(super) const NO_ANTI_REPLAY: u64 = 1 << 24;
    /// `SSL_OP_NO_SSLv3`.
    pub(super) const NO_SSLV3: u64 = 1 << 25;
    /// `SSL_OP_NO_TLSv1`.
    pub(super) const NO_TLSV1: u64 = 1 << 26;
    /// `SSL_OP_NO_TLSv1_2`.
    pub(super) const NO_TLSV1_2: u64 = 1 << 27;
    /// `SSL_OP_NO_TLSv1_1`.
    pub(super) const NO_TLSV1_1: u64 = 1 << 28;
    /// `SSL_OP_NO_TLSv1_3`.
    pub(super) const NO_TLSV1_3: u64 = 1 << 29;
    /// `SSL_OP_NO_RENEGOTIATION`.
    pub(super) const NO_RENEGOTIATION: u64 = 1 << 30;
    /// `SSL_OP_NO_TX_CERTIFICATE_COMPRESSION`.
    pub(super) const NO_TX_CERT_COMP: u64 = 1 << 32;
    /// `SSL_OP_NO_RX_CERTIFICATE_COMPRESSION`.
    pub(super) const NO_RX_CERT_COMP: u64 = 1 << 33;
    /// `SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE`.
    pub(super) const KTLS_ZEROCOPY: u64 = 1 << 34;
    /// `SSL_OP_PREFER_NO_DHE_KEX`.
    pub(super) const PREFER_NO_DHE_KEX: u64 = 1 << 35;
    /// `SSL_OP_ALL`.
    pub(super) const ALL: u64 = (1 << 31) | (1 << 11) | (1 << 4) | (1 << 6);
    /// All versions (`Protocol ALL`).
    pub(super) const ALL_VERSIONS: u64 = NO_SSLV3 | NO_TLSV1 | NO_TLSV1_1 | NO_TLSV1_2 | NO_TLSV1_3;
}

/// Role required by a table entry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    /// Client or server.
    Any,
    /// `SSL_CONF_FLAG_CLIENT`.
    Client,
    /// `SSL_CONF_FLAG_SERVER`.
    Server,
}

/// Option: name, bits, inverted sense, role.
type OptEntry = (&'static str, u64, bool, Need);

/// `Options` values (file).
const OPTIONS: &[OptEntry] = &[
    ("SessionTicket", op::NO_TICKET, true, Need::Any),
    (
        "EmptyFragments",
        op::DONT_INSERT_EMPTY_FRAGMENTS,
        true,
        Need::Any,
    ),
    ("Bugs", op::ALL, false, Need::Any),
    ("Compression", op::NO_COMPRESSION, true, Need::Any),
    (
        "ServerPreference",
        op::SERVER_PREFERENCE,
        false,
        Need::Server,
    ),
    (
        "NoResumptionOnRenegotiation",
        op::NO_RESUMPTION_ON_RENEG,
        false,
        Need::Server,
    ),
    ("DHSingle", 0, false, Need::Server),
    ("ECDHSingle", 0, false, Need::Server),
    (
        "UnsafeLegacyRenegotiation",
        op::UNSAFE_LEGACY_RENEGOTIATION,
        false,
        Need::Any,
    ),
    (
        "UnsafeLegacyServerConnect",
        op::LEGACY_SERVER_CONNECT,
        false,
        Need::Any,
    ),
    ("NoRenegotiation", op::NO_RENEGOTIATION, false, Need::Any),
    ("EncryptThenMac", op::NO_ETM, true, Need::Any),
    ("AllowNoDHEKEX", op::ALLOW_NO_DHE_KEX, false, Need::Any),
    ("PreferNoDHEKEX", op::PREFER_NO_DHE_KEX, false, Need::Any),
    (
        "PrioritizeChaCha",
        op::PRIORITIZE_CHACHA,
        false,
        Need::Server,
    ),
    ("MiddleboxCompat", op::MIDDLEBOX_COMPAT, false, Need::Any),
    ("AntiReplay", op::NO_ANTI_REPLAY, true, Need::Server),
    ("ExtendedMasterSecret", op::NO_EMS, true, Need::Any),
    ("CANames", op::DISABLE_TLSEXT_CA_NAMES, true, Need::Any),
    ("KTLS", op::ENABLE_KTLS, false, Need::Any),
    (
        "ClientRenegotiation",
        op::ALLOW_CLIENT_RENEGOTIATION,
        false,
        Need::Server,
    ),
    (
        "IgnoreUnexpectedEOF",
        op::IGNORE_UNEXPECTED_EOF,
        false,
        Need::Any,
    ),
    (
        "TxCertificateCompression",
        op::NO_TX_CERT_COMP,
        true,
        Need::Any,
    ),
    (
        "RxCertificateCompression",
        op::NO_RX_CERT_COMP,
        true,
        Need::Any,
    ),
    (
        "KTLSTxZerocopySendfile",
        op::KTLS_ZEROCOPY,
        false,
        Need::Any,
    ),
];

/// `Protocol` values (inverted sense: naming a version enables it).
const PROTOCOLS: &[OptEntry] = &[
    ("ALL", op::ALL_VERSIONS, true, Need::Any),
    ("SSLv2", 0, true, Need::Any),
    ("SSLv3", op::NO_SSLV3, true, Need::Any),
    ("TLSv1", op::NO_TLSV1, true, Need::Any),
    ("TLSv1.1", op::NO_TLSV1_1, true, Need::Any),
    ("TLSv1.2", op::NO_TLSV1_2, true, Need::Any),
    ("TLSv1.3", op::NO_TLSV1_3, true, Need::Any),
    ("DTLSv1", op::NO_TLSV1, true, Need::Any),
    ("DTLSv1.2", op::NO_TLSV1_2, true, Need::Any),
];

/// Command-line options (without value).
const SWITCHES: &[OptEntry] = &[
    ("no_ssl3", op::NO_SSLV3, false, Need::Any),
    ("no_tls1", op::NO_TLSV1, false, Need::Any),
    ("no_tls1_1", op::NO_TLSV1_1, false, Need::Any),
    ("no_tls1_2", op::NO_TLSV1_2, false, Need::Any),
    ("no_tls1_3", op::NO_TLSV1_3, false, Need::Any),
    ("bugs", op::ALL, false, Need::Any),
    ("no_comp", op::NO_COMPRESSION, false, Need::Any),
    ("comp", op::NO_COMPRESSION, true, Need::Any),
    ("no_ticket", op::NO_TICKET, false, Need::Any),
    ("serverpref", op::SERVER_PREFERENCE, false, Need::Server),
    (
        "legacy_renegotiation",
        op::UNSAFE_LEGACY_RENEGOTIATION,
        false,
        Need::Any,
    ),
    (
        "client_renegotiation",
        op::ALLOW_CLIENT_RENEGOTIATION,
        false,
        Need::Server,
    ),
    (
        "legacy_server_connect",
        op::LEGACY_SERVER_CONNECT,
        false,
        Need::Client,
    ),
    ("no_renegotiation", op::NO_RENEGOTIATION, false, Need::Any),
    (
        "no_resumption_on_reneg",
        op::NO_RESUMPTION_ON_RENEG,
        false,
        Need::Server,
    ),
    (
        "no_legacy_server_connect",
        op::LEGACY_SERVER_CONNECT,
        true,
        Need::Client,
    ),
    ("allow_no_dhe_kex", op::ALLOW_NO_DHE_KEX, false, Need::Any),
    ("prefer_no_dhe_kex", op::PREFER_NO_DHE_KEX, false, Need::Any),
    (
        "prioritize_chacha",
        op::PRIORITIZE_CHACHA,
        false,
        Need::Server,
    ),
    ("strict", 0, false, Need::Any),
    ("no_middlebox", op::MIDDLEBOX_COMPAT, true, Need::Any),
    ("anti_replay", op::NO_ANTI_REPLAY, true, Need::Server),
    ("no_anti_replay", op::NO_ANTI_REPLAY, false, Need::Server),
    ("no_etm", op::NO_ETM, false, Need::Any),
    ("no_ems", op::NO_EMS, false, Need::Any),
    ("no_tx_cert_comp", op::NO_TX_CERT_COMP, false, Need::Any),
    ("no_rx_cert_comp", op::NO_RX_CERT_COMP, false, Need::Any),
];

/// Command with a value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cmd {
    /// `SignatureAlgorithms`.
    Sigalgs,
    /// `ClientSignatureAlgorithms`.
    ClientSigalgs,
    /// `Groups` / `Curves`.
    Groups,
    /// `ECDHParameters`.
    EcdhParams,
    /// `CipherString`.
    CipherString,
    /// `Ciphersuites`.
    Ciphersuites,
    /// `Protocol`.
    Protocol,
    /// `MinProtocol`.
    MinProtocol,
    /// `MaxProtocol`.
    MaxProtocol,
    /// `Options`.
    Options,
    /// `VerifyMode`.
    VerifyMode,
    /// `Certificate`.
    Certificate,
    /// `PrivateKey`.
    PrivateKey,
    /// `ServerInfoFile`.
    ServerInfo,
    /// `ChainCAFile`.
    ChainCaFile,
    /// `VerifyCAFile`.
    VerifyCaFile,
    /// `VerifyCAPath`.
    VerifyCaPath,
    /// `RequestCAFile`, `ClientCAFile`.
    CaNamesFile,
    /// `*CAPath` with no effect.
    IgnoredPath,
    /// `*CAStore`.
    Store,
    /// `DHParameters`.
    DhParams,
    /// `RecordPadding`.
    RecordPadding,
    /// `NumTickets`.
    NumTickets,
}

/// Entry: file name, command-line name, type, command, role, certificate
/// required.
type CmdEntry = (&'static str, Option<&'static str>, c_int, Cmd, Need, bool);

/// Commands with a value (`ssl_conf_cmds`).
const CMDS: &[CmdEntry] = &[
    (
        "SignatureAlgorithms",
        Some("sigalgs"),
        TYPE_STRING,
        Cmd::Sigalgs,
        Need::Any,
        false,
    ),
    (
        "ClientSignatureAlgorithms",
        Some("client_sigalgs"),
        TYPE_STRING,
        Cmd::ClientSigalgs,
        Need::Any,
        false,
    ),
    (
        "Curves",
        Some("curves"),
        TYPE_STRING,
        Cmd::Groups,
        Need::Any,
        false,
    ),
    (
        "Groups",
        Some("groups"),
        TYPE_STRING,
        Cmd::Groups,
        Need::Any,
        false,
    ),
    (
        "ECDHParameters",
        Some("named_curve"),
        TYPE_STRING,
        Cmd::EcdhParams,
        Need::Server,
        false,
    ),
    (
        "CipherString",
        Some("cipher"),
        TYPE_STRING,
        Cmd::CipherString,
        Need::Any,
        false,
    ),
    (
        "Ciphersuites",
        Some("ciphersuites"),
        TYPE_STRING,
        Cmd::Ciphersuites,
        Need::Any,
        false,
    ),
    (
        "Protocol",
        None,
        TYPE_STRING,
        Cmd::Protocol,
        Need::Any,
        false,
    ),
    (
        "MinProtocol",
        Some("min_protocol"),
        TYPE_STRING,
        Cmd::MinProtocol,
        Need::Any,
        false,
    ),
    (
        "MaxProtocol",
        Some("max_protocol"),
        TYPE_STRING,
        Cmd::MaxProtocol,
        Need::Any,
        false,
    ),
    ("Options", None, TYPE_STRING, Cmd::Options, Need::Any, false),
    (
        "VerifyMode",
        None,
        TYPE_STRING,
        Cmd::VerifyMode,
        Need::Any,
        false,
    ),
    (
        "Certificate",
        Some("cert"),
        TYPE_FILE,
        Cmd::Certificate,
        Need::Any,
        true,
    ),
    (
        "PrivateKey",
        Some("key"),
        TYPE_FILE,
        Cmd::PrivateKey,
        Need::Any,
        true,
    ),
    (
        "ServerInfoFile",
        None,
        TYPE_FILE,
        Cmd::ServerInfo,
        Need::Server,
        true,
    ),
    (
        "ChainCAPath",
        Some("chainCApath"),
        TYPE_DIR,
        Cmd::IgnoredPath,
        Need::Any,
        true,
    ),
    (
        "ChainCAFile",
        Some("chainCAfile"),
        TYPE_FILE,
        Cmd::ChainCaFile,
        Need::Any,
        true,
    ),
    (
        "ChainCAStore",
        Some("chainCAstore"),
        TYPE_STORE,
        Cmd::Store,
        Need::Any,
        true,
    ),
    (
        "VerifyCAPath",
        Some("verifyCApath"),
        TYPE_DIR,
        Cmd::VerifyCaPath,
        Need::Any,
        true,
    ),
    (
        "VerifyCAFile",
        Some("verifyCAfile"),
        TYPE_FILE,
        Cmd::VerifyCaFile,
        Need::Any,
        true,
    ),
    (
        "VerifyCAStore",
        Some("verifyCAstore"),
        TYPE_STORE,
        Cmd::Store,
        Need::Any,
        true,
    ),
    (
        "RequestCAFile",
        Some("requestCAFile"),
        TYPE_FILE,
        Cmd::CaNamesFile,
        Need::Any,
        true,
    ),
    (
        "ClientCAFile",
        None,
        TYPE_FILE,
        Cmd::CaNamesFile,
        Need::Server,
        true,
    ),
    (
        "RequestCAPath",
        None,
        TYPE_DIR,
        Cmd::IgnoredPath,
        Need::Any,
        true,
    ),
    (
        "ClientCAPath",
        None,
        TYPE_DIR,
        Cmd::IgnoredPath,
        Need::Server,
        true,
    ),
    (
        "DHParameters",
        Some("dhparam"),
        TYPE_FILE,
        Cmd::DhParams,
        Need::Server,
        true,
    ),
    (
        "RecordPadding",
        Some("record_padding"),
        TYPE_STRING,
        Cmd::RecordPadding,
        Need::Any,
        false,
    ),
    (
        "NumTickets",
        Some("num_tickets"),
        TYPE_STRING,
        Cmd::NumTickets,
        Need::Server,
        false,
    ),
];

/// `SSL_CONF_CTX`.
pub struct SslConfCtx {
    /// `SSL_CONF_FLAG_*`.
    flags: c_uint,
    /// Command prefix.
    prefix: Option<Vec<u8>>,
    /// Target context (not reference-counted, like OpenSSL).
    ctx: *mut SslCtx,
    /// Target connection (not reference-counted).
    ssl: *mut Ssl,
    /// Accumulated verification mode (`VerifyMode`).
    verify_mode: c_int,
    /// Certificate files loaded without a key (`SSL_CONF_CTX_finish`).
    cert_files: Vec<CString>,
    /// Private key loaded.
    key_loaded: bool,
}

impl SslConfCtx {
    /// Role allowed by the flags.
    const fn allowed(&self, need: Need) -> bool {
        match need {
            Need::Any => true,
            Need::Client => self.flags & FLAG_CLIENT != 0,
            Need::Server => self.flags & FLAG_SERVER != 0,
        }
    }

    /// Command name without prefix; `None` if the prefix does not match
    /// (command line: `-` by default).
    fn strip<'a>(&self, cmd: &'a [u8]) -> Option<&'a [u8]> {
        let file = self.flags & FLAG_FILE != 0;
        match &self.prefix {
            Some(p) => {
                let head = cmd.get(..p.len())?;
                let ok = if file {
                    head.eq_ignore_ascii_case(p)
                } else {
                    head == p.as_slice()
                };
                ok.then(|| cmd.get(p.len()..)).flatten()
            }
            None if self.flags & FLAG_CMDLINE != 0 => cmd.strip_prefix(b"-"),
            None => Some(cmd),
        }
    }

    /// Value-command entry for `name` (prefix already removed).
    fn lookup(&self, name: &[u8]) -> Option<&'static CmdEntry> {
        let file = self.flags & FLAG_FILE != 0;
        let cmdline = self.flags & FLAG_CMDLINE != 0;
        CMDS.iter().find(|e| {
            let named = (file && e.0.as_bytes().eq_ignore_ascii_case(name))
                || (cmdline && e.1.is_some_and(|c| c.as_bytes() == name));
            named && self.allowed(e.4) && (!e.5 || self.flags & FLAG_CERTIFICATE != 0)
        })
    }

    /// Valueless option `name` (command line).
    fn switch(&self, name: &[u8]) -> Option<&'static OptEntry> {
        if self.flags & FLAG_CMDLINE == 0 {
            return None;
        }
        SWITCHES
            .iter()
            .find(|e| e.0.as_bytes() == name && self.allowed(e.3))
    }

    /// Applies `f` to the target settings.
    fn with_settings<R>(&self, f: impl FnOnce(&mut Settings) -> R) -> Option<R> {
        if !self.ssl.is_null() {
            // SAFETY: connection set by `SSL_CONF_CTX_set_ssl` (contract: alive
            // while the configuration context is in use).
            return unsafe { ssl_settings_pub(self.ssl) }.map(|mut s| f(&mut s));
        }
        // SAFETY: context set by `SSL_CONF_CTX_set_ssl_ctx` (same contract).
        unsafe { ctx_settings(self.ctx) }.map(f)
    }

    /// Sets or clears options.
    fn set_option(&self, bits: u64, inverted: bool, negated: bool) {
        let set = inverted == negated;
        self.with_settings(|s| {
            if set {
                s.options |= bits;
            } else {
                s.options &= !bits;
            }
        });
    }

    /// `Options` / `Protocol` list: items separated by `,` (or whitespace),
    /// `-` prefix to clear, optional `+`.
    fn option_list(&self, value: &str, table: &[OptEntry]) -> bool {
        for item in value.split([',', ' ', '\t']).filter(|i| !i.is_empty()) {
            let (negated, name) = match item.as_bytes().first() {
                Some(b'-') => (true, item.get(1..).unwrap_or_default()),
                Some(b'+') => (false, item.get(1..).unwrap_or_default()),
                _ => (false, item),
            };
            let Some(e) = table
                .iter()
                .find(|e| e.0.eq_ignore_ascii_case(name) && self.allowed(e.3))
            else {
                return false;
            };
            self.set_option(e.1, e.2, negated);
        }
        true
    }

    /// Runs a value command: `true` if accepted.
    ///
    /// # Safety
    ///
    /// `value`: (bounded) C string read by the caller.
    unsafe fn run(&mut self, cmd: Cmd, value: &str, raw: *const c_char) -> bool {
        match cmd {
            Cmd::Sigalgs | Cmd::ClientSigalgs => {
                let Some(v) = super::parse_sigalgs(value) else {
                    return false;
                };
                if cmd == Cmd::Sigalgs {
                    self.with_settings(|s| s.sigalgs = Some(v));
                } else {
                    self.with_settings(|s| s.client_sigalgs = Some(v));
                }
                true
            }
            Cmd::Groups | Cmd::EcdhParams => {
                let Ok(c) = CString::new(value) else {
                    return false;
                };
                self.ctrl(
                    super::ctx::CTRL_SET_GROUPS_LIST,
                    0,
                    c.as_ptr().cast_mut().cast(),
                ) > 0
            }
            Cmd::CipherString => {
                let v = parse_cipher_list(value);
                if v.is_empty() {
                    raise_ssl(reason::NO_CIPHER_MATCH, c"SSL_CTX_set_cipher_list", None);
                    return false;
                }
                self.with_settings(|s| s.suites12 = v).is_some()
            }
            Cmd::Ciphersuites => {
                let v = parse_ciphersuites(value);
                if v.is_empty() && !value.is_empty() {
                    raise_ssl(reason::NO_CIPHER_MATCH, c"SSL_CTX_set_ciphersuites", None);
                    return false;
                }
                self.with_settings(|s| s.suites13 = v).is_some()
            }
            Cmd::Protocol => self.option_list(value, PROTOCOLS),
            Cmd::Options => self.option_list(value, OPTIONS),
            Cmd::MinProtocol | Cmd::MaxProtocol => {
                let v: c_long = match value.to_ascii_lowercase().as_str() {
                    "none" => 0,
                    "sslv3" => 0x0300,
                    "tlsv1" => 0x0301,
                    "tlsv1.1" => 0x0302,
                    "tlsv1.2" => 0x0303,
                    "tlsv1.3" => 0x0304,
                    "dtlsv1" => 0xfeff,
                    "dtlsv1.2" => 0xfefd,
                    _ => return false,
                };
                let c = if cmd == Cmd::MinProtocol {
                    CTRL_SET_MIN_PROTO_VERSION
                } else {
                    CTRL_SET_MAX_PROTO_VERSION
                };
                self.ctrl(c, v, core::ptr::null_mut()) > 0
            }
            Cmd::VerifyMode => {
                for item in value.split([',', ' ', '\t']).filter(|i| !i.is_empty()) {
                    let (mode, need) = match item {
                        "Peer" => (1, Need::Any),
                        "Request" => (1, Need::Server),
                        "Require" => (3, Need::Server),
                        "Once" => (5, Need::Server),
                        "RequestPostHandshake" => (9, Need::Server),
                        "RequirePostHandshake" => (11, Need::Server),
                        _ => return false,
                    };
                    if !self.allowed(need) {
                        return false;
                    }
                    self.verify_mode |= mode;
                }
                let mode = self.verify_mode;
                self.with_settings(|s| s.verify_mode = mode).is_some()
            }
            Cmd::Certificate => {
                // SAFETY: C string read by the caller.
                let ok = self.with_settings(|s| unsafe { load_chain_file(s, raw) }) == Some(1);
                if ok && let Ok(c) = CString::new(value) {
                    self.cert_files.push(c);
                }
                ok
            }
            Cmd::PrivateKey => {
                // SAFETY: C string read by the caller; PEM.
                let ok = self.with_settings(|s| unsafe { load_key_file(s, raw, 1) }) == Some(1);
                self.key_loaded |= ok;
                ok
            }
            Cmd::ChainCaFile => {
                // SAFETY: C string read by the caller.
                let bio = unsafe { open(raw) };
                if bio.is_null() {
                    return false;
                }
                // SAFETY: open, owned BIO.
                let certs = unsafe { read_all_certs(bio) };
                self.with_settings(|s| s.chain.extend(certs)).is_some()
            }
            Cmd::CaNamesFile => {
                // CA names not sent: file only checked.
                // SAFETY: C string read by the caller.
                let bio = unsafe { open(raw) };
                if bio.is_null() {
                    return false;
                }
                // SAFETY: open, owned BIO.
                let certs = unsafe { read_all_certs(bio) };
                let ok = !certs.is_empty();
                for x in certs {
                    // SAFETY: local references.
                    unsafe { crate::x509::X509_free(x) };
                }
                ok
            }
            Cmd::VerifyCaFile | Cmd::VerifyCaPath => {
                if self.ctx.is_null() {
                    raise_ssl(
                        crate::err::reason::PASSED_INVALID_ARGUMENT,
                        c"SSL_CONF_cmd",
                        Some("OpenTLS: context verification store only"),
                    );
                    return false;
                }
                let r = if cmd == Cmd::VerifyCaFile {
                    // SAFETY: context set; C string read by the caller.
                    unsafe { super::ctx::SSL_CTX_load_verify_file(self.ctx, raw) }
                } else {
                    // SAFETY: (a)–(c) the pointer arguments come unchanged from
                    // this function's caller: its `# Safety` contract (pointers
                    // null or valid for their lengths, exclusive access for the
                    // call) covers that of `SSL_CTX_load_verify_dir`.
                    unsafe { super::ctx::SSL_CTX_load_verify_dir(self.ctx, raw) }
                };
                // Like OpenSSL: a directory is only read when used.
                r == 1 || cmd == Cmd::VerifyCaPath
            }
            Cmd::IgnoredPath | Cmd::RecordPadding => true,
            Cmd::Store | Cmd::ServerInfo | Cmd::DhParams => {
                let why = match cmd {
                    Cmd::DhParams => "OpenTLS: finite-field DH removed (decisions.md §1.12)",
                    Cmd::ServerInfo => "OpenTLS: ServerInfoFile not supported",
                    _ => "OpenTLS: stores by URI not supported",
                };
                raise_ssl(crate::err::reason::UNSUPPORTED, c"SSL_CONF_cmd", Some(why));
                false
            }
            Cmd::NumTickets => {
                let n = value.trim().parse::<usize>().unwrap_or(0);
                self.with_settings(|s| s.num_tickets = n.min(8)).is_some()
            }
        }
    }

    /// `SSL_CTX_ctrl` / `SSL_ctrl` on the target settings.
    fn ctrl(&self, cmd: c_int, larg: c_long, parg: *mut core::ffi::c_void) -> c_long {
        self.with_settings(|s| {
            // SAFETY: `parg` depends on the command (C string for groups).
            unsafe { settings_ctrl(s, cmd, larg, parg, c"SSL_CONF_cmd") }.unwrap_or(0)
        })
        .unwrap_or(0)
    }
}

/// `SSL_CONF_CTX *` → `&mut SslConfCtx`.
///
/// # Safety
///
/// `p`: null or a valid context, with no other access during `'a`.
unsafe fn conf<'a>(p: *mut SslConfCtx) -> Option<&'a mut SslConfCtx> {
    // SAFETY: (a) `p`: null (gives `None`) or a live object handed out by this
    // library (C contract), aligned by its `Box`; (b) valid for the whole
    // object; (c) exclusive borrow for the call (the C API forbids concurrent
    // use of one object).
    unsafe { ffi::handle_mut(p) }
}

/// `SSL_CONF_CTX_new`.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_CTX_new")]
pub extern "C" fn SSL_CONF_CTX_new() -> *mut SslConfCtx {
    ffi::guard(core::ptr::null_mut(), || {
        ffi::into_raw(SslConfCtx {
            flags: 0,
            prefix: None,
            ctx: core::ptr::null_mut(),
            ssl: core::ptr::null_mut(),
            verify_mode: 0,
            cert_files: Vec::new(),
            key_loaded: false,
        })
    })
}

/// `SSL_CONF_CTX_free`.
///
/// # Safety
///
/// `c`: null or a valid context, not used afterwards.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_CTX_free")]
pub unsafe extern "C" fn SSL_CONF_CTX_free(c: *mut SslConfCtx) {
    ffi::guard((), || {
        // SAFETY: (a)–(b) `c`: null or allocated by the matching constructor
        // and not yet freed (C contract); (c) ownership handed over, not used
        // afterwards.
        unsafe { ffi::free(c) };
    });
}

/// `SSL_CONF_CTX_set_flags`: new flags.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_CTX_set_flags")]
pub unsafe extern "C" fn SSL_CONF_CTX_set_flags(c: *mut SslConfCtx, flags: c_uint) -> c_uint {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { conf(c) }.map_or(0, |c| {
            c.flags |= flags;
            c.flags
        })
    })
}

/// `SSL_CONF_CTX_clear_flags`.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_CTX_clear_flags")]
pub unsafe extern "C" fn SSL_CONF_CTX_clear_flags(c: *mut SslConfCtx, flags: c_uint) -> c_uint {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        unsafe { conf(c) }.map_or(0, |c| {
            c.flags &= !flags;
            c.flags
        })
    })
}

/// `SSL_CONF_CTX_set1_prefix` (copied; null: none).
///
/// # Safety
///
/// `c`: null or a valid context; `pre`: null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_CTX_set1_prefix")]
pub unsafe extern "C" fn SSL_CONF_CTX_set1_prefix(c: *mut SslConfCtx, pre: *const c_char) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { conf(c) }) else {
            return 0;
        };
        // SAFETY: bounded C string.
        c.prefix = unsafe { ffi::cstr_bounded(pre, MAX_ARG) }.map(<[u8]>::to_vec);
        1
    })
}

/// `SSL_CONF_CTX_set_ssl_ctx`: commands applied to the context.
///
/// # Safety
///
/// `c`: null or a valid context; `ctx` alive while `c` is in use.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_CTX_set_ssl_ctx")]
pub unsafe extern "C" fn SSL_CONF_CTX_set_ssl_ctx(c: *mut SslConfCtx, ctx: *mut SslCtx) {
    ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { conf(c) } {
            c.ctx = ctx;
            c.ssl = core::ptr::null_mut();
        }
    });
}

/// `SSL_CONF_CTX_set_ssl`: commands applied to the connection.
///
/// # Safety
///
/// `c`: null or a valid context; `ssl` alive while `c` is in use.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_CTX_set_ssl")]
pub unsafe extern "C" fn SSL_CONF_CTX_set_ssl(c: *mut SslConfCtx, ssl: *mut Ssl) {
    ffi::guard((), || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(c) = unsafe { conf(c) } {
            c.ssl = ssl;
            c.ctx = core::ptr::null_mut();
        }
    });
}

/// `SSL_CONF_cmd`.
///
/// # Safety
///
/// `c`: null or a valid context; `cmd`, `value`: null or C strings.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_cmd")]
pub unsafe extern "C" fn SSL_CONF_cmd(
    c: *mut SslConfCtx,
    cmd: *const c_char,
    value: *const c_char,
) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { conf(c) }) else {
            return 0;
        };
        // SAFETY: bounded C string.
        let Some(name) = (unsafe { ffi::cstr_bounded(cmd, MAX_ARG) }) else {
            raise_ssl(R_INVALID_NULL_CMD_NAME, c"SSL_CONF_cmd", None);
            return 0;
        };
        let show = c.flags & FLAG_SHOW_ERRORS != 0;
        let shown = String::from_utf8_lossy(name).into_owned();
        let Some(bare) = c.strip(name) else {
            return -2;
        };
        if let Some(e) = c.lookup(bare) {
            // SAFETY: bounded C string.
            let Some(v) = (unsafe { ffi::cstr_bounded(value, MAX_ARG) }) else {
                return -3;
            };
            let text = String::from_utf8_lossy(v).into_owned();
            // SAFETY: `value` read above (bounded C string).
            if unsafe { c.run(e.3, &text, value) } {
                return 2;
            }
            if show {
                raise_ssl(
                    R_BAD_VALUE,
                    c"SSL_CONF_cmd",
                    Some(&format!("cmd={shown}, value={text}")),
                );
            }
            return 0;
        }
        if let Some(e) = c.switch(bare) {
            c.set_option(e.1, e.2, false);
            return 1;
        }
        if show {
            raise_ssl(
                R_UNKNOWN_CMD_NAME,
                c"SSL_CONF_cmd",
                Some(&format!("cmd={shown}")),
            );
        }
        -2
    })
}

/// `SSL_CONF_cmd_argv`: processes `argv[0]` (and its value `argv[1]`) in
/// command-line mode; advances `argv` by the number of items consumed.
///
/// # Safety
///
/// `c`: null or a valid context; `pargc` null or writable; `pargv` writable,
/// an array of `*pargc` C strings.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_cmd_argv")]
pub unsafe extern "C" fn SSL_CONF_cmd_argv(
    c: *mut SslConfCtx,
    pargc: *mut c_int,
    pargv: *mut *mut *mut c_char,
) -> c_int {
    ffi::guard(0, || {
        if pargv.is_null() {
            return 0;
        }
        // SAFETY: `pargc` null or readable (contract).
        let argc = unsafe { pargc.as_ref() }.copied();
        if argc == Some(0) {
            return 0;
        }
        // SAFETY: `pargv` readable (contract).
        let argv = unsafe { pargv.read() };
        if argv.is_null() {
            return 0;
        }
        // SAFETY: at least one item (`argc` > 0 or unknown).
        let arg = unsafe { argv.read() };
        if arg.is_null() {
            return 0;
        }
        let argn = if argc.is_none_or(|n| n > 1) {
            // SAFETY: second item present (`argc` > 1 or NULL-terminated array,
            // contract).
            unsafe { argv.wrapping_add(1).read() }
        } else {
            core::ptr::null_mut()
        };
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        if let Some(cc) = unsafe { conf(c) } {
            cc.flags &= !FLAG_FILE;
            cc.flags |= FLAG_CMDLINE;
        }
        // SAFETY: the caller's C strings.
        let rv = unsafe { SSL_CONF_cmd(c, arg, argn) };
        match rv {
            1 | 2 => {
                let n = usize::try_from(rv).unwrap_or(0);
                // SAFETY: `n` ≤ remaining items (at most 2, present).
                unsafe { pargv.write(argv.wrapping_add(n)) };
                if !pargc.is_null() {
                    // SAFETY: `pargc` writable (contract).
                    unsafe { pargc.write(argc.unwrap_or(0) - rv) };
                }
                rv
            }
            -2 => 0,
            0 => -1,
            r => r,
        }
    })
}

/// `SSL_CONF_cmd_value_type`.
///
/// # Safety
///
/// `c`: null or a valid context; `cmd`: null or a C string.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_cmd_value_type")]
pub unsafe extern "C" fn SSL_CONF_cmd_value_type(c: *mut SslConfCtx, cmd: *const c_char) -> c_int {
    ffi::guard(TYPE_UNKNOWN, || {
        // SAFETY: (a)–(c) the pointer arguments come unchanged from this
        // function's caller: its `# Safety` contract (pointers null or valid
        // for their lengths, exclusive access for the call) covers that of
        // `conf`, `cstr_bounded`.
        let (Some(c), Some(name)) = (unsafe { conf(c) }, unsafe {
            ffi::cstr_bounded(cmd, MAX_ARG)
        }) else {
            return TYPE_UNKNOWN;
        };
        let Some(bare) = c.strip(name) else {
            return TYPE_UNKNOWN;
        };
        if let Some(e) = c.lookup(bare) {
            return e.2;
        }
        if c.switch(bare).is_some() {
            return TYPE_NONE;
        }
        TYPE_UNKNOWN
    })
}

/// `SSL_CONF_CTX_finish`: with `SSL_CONF_FLAG_REQUIRE_PRIVATE`, loads the
/// private key from the certificate file if none was given.
///
/// # Safety
///
/// `c`: null or a valid context.
#[unsafe(export_name = "opentls_libssl_SSL_CONF_CTX_finish")]
pub unsafe extern "C" fn SSL_CONF_CTX_finish(c: *mut SslConfCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: (a) `c`: null (gives `None`) or a live object handed out by
        // this library (C contract), aligned by its `Box`; (b) valid for the
        // whole object; (c) exclusive borrow for the call (the C API forbids
        // concurrent use of one object).
        let Some(c) = (unsafe { conf(c) }) else {
            return 0;
        };
        let wants = c.flags & (FLAG_CERTIFICATE | FLAG_REQUIRE_PRIVATE)
            == FLAG_CERTIFICATE | FLAG_REQUIRE_PRIVATE;
        if wants && !c.key_loaded {
            let files = core::mem::take(&mut c.cert_files);
            for f in &files {
                // SAFETY: local C string; PEM.
                if c.with_settings(|s| unsafe { load_key_file(s, f.as_ptr(), 1) }) != Some(1) {
                    return 0;
                }
            }
        }
        1
    })
}

/// Rejection of `SSL_config` / `SSL_CTX_config` (`conf` module removed).
fn config_refused(func: &CStr) -> c_int {
    raise_ssl(
        crate::err::reason::UNSUPPORTED,
        func,
        Some(
            "OpenTLS: configuration through an openssl.cnf file not supported (conf module removed); use SSL_CONF_cmd",
        ),
    );
    0
}

/// `SSL_config`: refused (`conf` module removed, decisions.md §1.12).
#[unsafe(export_name = "opentls_libssl_SSL_config")]
pub extern "C" fn SSL_config(_s: *mut Ssl, _name: *const c_char) -> c_int {
    ffi::guard(0, || config_refused(c"SSL_config"))
}

/// `SSL_CTX_config`: refused (`conf` module removed).
#[unsafe(export_name = "opentls_libssl_SSL_CTX_config")]
pub extern "C" fn SSL_CTX_config(_c: *mut SslCtx, _name: *const c_char) -> c_int {
    ffi::guard(0, || config_refused(c"SSL_CTX_config"))
}
