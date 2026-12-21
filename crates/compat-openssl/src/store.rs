//! `OSSL_STORE`: loading certificates, keys and CRLs from a URI
//! (`crypto/store/store_lib.c`, file store of the default provider), as
//! nginx (`store:` paths), lighttpd, Apache `mod_ssl` and libcurl use it.
//!
//! ## Scope
//!
//! - `file:` URIs (`file:/abs`, `file:///abs`, `file://localhost/abs`,
//!   `file:rel`) and plain paths; any other scheme is refused as OpenSSL
//!   does when no loader is available (`STORE routines::unsupported`, "No
//!   store loader found…"). A directory lists its entries as
//!   `OSSL_STORE_INFO_NAME`.
//! - Contents: PEM (each block is one object, in order) or DER (one
//!   object, or the contents of a PKCS#12), recognised by the
//!   `formats-store` decoder (no parsing here). Certificates, private keys
//!   (PKCS#8 encrypted with PBES2 included), public keys and CRLs are
//!   returned; requests and parameters are skipped.
//! - Passphrase: asked through the `UI_METHOD` given to `OSSL_STORE_open`
//!   (none: "No password method specified", as OpenSSL; the default UI
//!   method is not used), only when an encrypted object is met,
//!   then kept for the rest of the store (as OpenSSL's passphrase
//!   caching). With `OSSL_STORE_expect`, objects of another type are not
//!   decoded (no prompt for a key when certificates are expected).
//! - Policy refusals (legacy PEM encryption, removed algorithms, DH
//!   parameters) are reported with the usual explicit text.
//!
//! Like OpenSSL, `OSSL_STORE_load` returns `NULL` once after the last
//! object (or after a failed object) before `OSSL_STORE_eof` becomes true.

use core::ffi::{CStr, c_char, c_int, c_void};
use std::collections::VecDeque;
use std::ffi::CString;

use crypto_core::secret::SecretBytes;
use formats_store::Error as FsError;
use formats_store::decoder::{self, LoadOptions, Object};
use formats_store::pem::{self as fpem, Label};

use crate::err::{lib, raise, reason};
use crate::ffi;
use crate::ui::{self, UiMethod};

/// `ERR_LIB_OSSL_STORE`.
const LIB_STORE: c_int = 44;
/// `OSSL_STORE_R_NOT_A_CERTIFICATE`.
const R_NOT_A_CERTIFICATE: c_int = 100;
/// `OSSL_STORE_R_NOT_A_PRIVATE_KEY`.
const R_NOT_A_PRIVATE_KEY: c_int = 102;
/// `OSSL_STORE_R_URI_AUTHORITY_UNSUPPORTED`.
const R_URI_AUTHORITY_UNSUPPORTED: c_int = 111;
/// `OSSL_STORE_R_LOADING_STARTED`.
const R_LOADING_STARTED: c_int = 117;
/// `OSSL_STORE_R_NOT_A_PUBLIC_KEY`.
const R_NOT_A_PUBLIC_KEY: c_int = 122;
/// Prompts of one failed passphrase request (OpenSSL 4.0's file loader
/// asks once per candidate decoder of an encrypted key).
const PASS_ATTEMPTS: usize = 3;
/// `PROV_R_UNABLE_TO_GET_PASSPHRASE`.
const PROV_R_UNABLE_TO_GET_PASSPHRASE: c_int = 159;
/// Largest file read (64 MiB).
const MAX_FILE: u64 = 64 << 20;

/// `OSSL_STORE_INFO_NAME`.
const INFO_NAME: c_int = 1;
/// `OSSL_STORE_INFO_PARAMS`.
const INFO_PARAMS: c_int = 2;
/// `OSSL_STORE_INFO_PUBKEY`.
const INFO_PUBKEY: c_int = 3;
/// `OSSL_STORE_INFO_PKEY`.
const INFO_PKEY: c_int = 4;
/// `OSSL_STORE_INFO_CERT`.
const INFO_CERT: c_int = 5;
/// `OSSL_STORE_INFO_CRL`.
const INFO_CRL: c_int = 6;

/// `OSSL_STORE_post_process_info_fn`.
pub type PostProcess = Option<unsafe extern "C" fn(*mut StoreInfo, *mut c_void) -> *mut StoreInfo>;

/// Object carried by an `OSSL_STORE_INFO`.
enum Payload {
    /// Name (directory entry); kept for its type only
    /// (`OSSL_STORE_INFO_get0_NAME` is not exported in v1).
    #[allow(dead_code)]
    Name(CString),
    /// `EVP_PKEY *` (private or public key).
    Pkey(*mut crate::pkey::EvpPkey),
    /// `X509 *`.
    Cert(*mut crate::x509::X509),
    /// `X509_CRL *`.
    Crl(*mut crate::crl::X509Crl),
}

/// `OSSL_STORE_INFO`.
pub struct StoreInfo {
    /// `OSSL_STORE_INFO_*`.
    kind: c_int,
    /// Object (one reference owned).
    payload: Payload,
}

impl Drop for StoreInfo {
    fn drop(&mut self) {
        // SAFETY: each object is owned by the information (one reference).
        match self.payload {
            Payload::Name(_) => {}
            // SAFETY: as above.
            Payload::Pkey(k) => unsafe { crate::pkey::EVP_PKEY_free(k) },
            // SAFETY: as above.
            Payload::Cert(c) => unsafe { crate::x509::X509_free(c) },
            // SAFETY: as above.
            Payload::Crl(c) => unsafe { crate::crl::X509_CRL_free(c) },
        }
    }
}

/// Object still to decode.
enum Pending {
    /// One PEM block (text) or a whole DER file.
    Data(SecretBytes),
    /// Directory entry.
    Name(CString),
}

/// `OSSL_STORE_CTX`.
pub struct StoreCtx {
    /// `UI_METHOD` (null: no passphrase can be asked).
    ui_method: *const UiMethod,
    /// Its data.
    ui_data: *mut c_void,
    /// Post-processing callback.
    post: PostProcess,
    /// Its data.
    post_data: *mut c_void,
    /// `OSSL_STORE_expect` (0: anything).
    expect: c_int,
    /// A load has been made.
    started: bool,
    /// Objects still to decode.
    pending: VecDeque<Pending>,
    /// Decoded objects not returned yet.
    ready: VecDeque<StoreInfo>,
    /// Passphrase obtained (reused for the following objects).
    password: Option<SecretBytes>,
    /// End reached.
    eof: bool,
}

/// Path designated by a URI, or the error to record.
enum Target {
    /// Local path.
    Path(String),
    /// Scheme other than `file` (already reported as unsupported).
    Refused,
}

/// "No store loader found" for `scheme`.
fn no_loader(scheme: &str) {
    raise!(
        LIB_STORE,
        reason::UNSUPPORTED,
        c"OSSL_STORE_open_ex",
        &format!(
            "No store loader found. For standard store loaders you need at least one of the default or base providers available. Did you forget to load them? Info: Global default library context, Scheme ({scheme} : 0), Properties (<null>)"
        )
    );
}

/// `stat` error for `path`.
fn stat_error(path: &str, e: &std::io::Error) {
    raise!(
        lib::SYS,
        e.raw_os_error().unwrap_or(0),
        c"file_open",
        &format!("calling stat({path})")
    );
}

/// Resolves `uri`, recording OpenSSL's errors on failure.
fn resolve(uri: &str) -> Target {
    let scheme = uri.split_once(':');
    if let Some((s, rest)) = scheme
        && s.eq_ignore_ascii_case("file")
    {
        let Some(auth) = rest.strip_prefix("//") else {
            return Target::Path(rest.to_owned());
        };
        if auth.starts_with('/') {
            return Target::Path(auth.to_owned());
        }
        if let Some(p) = auth.strip_prefix("localhost/") {
            return Target::Path(format!("/{p}"));
        }
        raise!(LIB_STORE, R_URI_AUTHORITY_UNSUPPORTED, c"file_open");
        return Target::Refused;
    }
    if let Some((s, rest)) = scheme
        && rest.starts_with("//")
    {
        no_loader(s);
        return Target::Refused;
    }
    // A plain path, or `scheme:…` tried first as a file (OpenSSL).
    match std::fs::metadata(uri) {
        Ok(_) => Target::Path(uri.to_owned()),
        Err(e) => {
            stat_error(uri, &e);
            if let Some((s, _)) = scheme {
                no_loader(s);
            }
            Target::Refused
        }
    }
}

/// Objects to decode from `path` (`None`: error recorded).
fn read_target(path: &str) -> Option<VecDeque<Pending>> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            stat_error(path, &e);
            return None;
        }
    };
    if meta.is_dir() {
        let mut names: Vec<String> = std::fs::read_dir(path)
            .ok()?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let sep = if path.ends_with('/') { "" } else { "/" };
        return Some(
            names
                .into_iter()
                .filter_map(|n| CString::new(format!("{path}{sep}{n}")).ok())
                .map(Pending::Name)
                .collect(),
        );
    }
    if meta.len() > MAX_FILE {
        raise!(lib::BIO, 102, c"file_open");
        return None;
    }
    let data = match std::fs::read(path) {
        Ok(d) => SecretBytes::from_vec(d),
        Err(e) => {
            raise!(
                lib::SYS,
                e.raw_os_error().unwrap_or(0),
                c"file_open",
                &format!("calling fopen({path}, rb)")
            );
            return None;
        }
    };
    let bytes = data.expose_secret();
    let mut out = VecDeque::new();
    if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
        let mut rest = bytes;
        while let Ok((_, after)) = fpem::parse(rest) {
            let used = rest.len() - after.len();
            out.push_back(Pending::Data(SecretBytes::from_slice(
                rest.get(..used).unwrap_or_default(),
            )));
            rest = after;
        }
    } else if !bytes.is_empty() {
        out.push_back(Pending::Data(data));
    }
    Some(out)
}

/// `OSSL_STORE_INFO_*` type of a PEM label (`None`: not returned).
fn label_kind(l: Label<'_>) -> Option<c_int> {
    match l {
        Label::Certificate | Label::X509Certificate | Label::TrustedCertificate => Some(INFO_CERT),
        Label::X509Crl => Some(INFO_CRL),
        Label::PublicKey | Label::RsaPublicKey => Some(INFO_PUBKEY),
        Label::PrivateKey
        | Label::EncryptedPrivateKey
        | Label::RsaPrivateKey
        | Label::EcPrivateKey
        | Label::DsaPrivateKey => Some(INFO_PKEY),
        Label::EcParameters | Label::DhParameters | Label::X942DhParameters => Some(INFO_PARAMS),
        _ => None,
    }
}

impl StoreCtx {
    /// Passphrase from the store's UI method (`ossl_pw_get_passphrase`).
    /// Without a method, refused as OpenSSL ("No password method
    /// specified": the default UI method is not used, no terminal read).
    /// A failed prompt is asked again, up to `PASS_ATTEMPTS` times, as
    /// OpenSSL's file loader does once per candidate decoder; only the
    /// errors of the last attempt are kept.
    fn ask_passphrase(&self) -> Option<SecretBytes> {
        if self.ui_method.is_null() {
            raise!(
                lib::CRYPTO,
                reason::PASSED_INVALID_ARGUMENT,
                c"ossl_pw_get_passphrase",
                "No password method specified"
            );
            return None;
        }
        for attempt in 1..=PASS_ATTEMPTS {
            // With an empty stack, popping clears it: only this attempt's
            // errors are removed either way.
            crate::err::ERR_set_mark();
            match ui::passphrase(self.ui_method, self.ui_data, None) {
                Ok(pw) => return Some(pw),
                Err(_) if attempt < PASS_ATTEMPTS => {
                    crate::err::ERR_pop_to_mark();
                }
                Err(_) => {}
            }
        }
        None
    }

    /// Decodes `data` (one PEM block or a DER file): objects returned, or
    /// `Err` after recording the error.
    fn decode(&mut self, data: &[u8]) -> Result<Vec<StoreInfo>, ()> {
        if self.expect != 0
            && let Ok((block, _)) = fpem::parse(data)
            && label_kind(block.label()) != Some(self.expect)
        {
            // Not of the expected type: not decoded (no prompt). OpenSSL's
            // file loader reports some of these as a failed load (its
            // decoders for the expected structure reject them).
            let structure = match (self.expect, label_kind(block.label())) {
                (INFO_CERT, _) => Some("Certificate"),
                (INFO_PKEY, Some(INFO_PUBKEY)) => Some("EncryptedPrivateKeyInfo"),
                _ => None,
            };
            if let Some(st) = structure {
                raise!(
                    lib::DECODER,
                    reason::UNSUPPORTED,
                    c"OSSL_DECODER_from_bio",
                    &format!("No supported data to decode. Input structure: {st}")
                );
                return Err(());
            }
            return Ok(Vec::new());
        }
        let first = {
            let opts = LoadOptions {
                password: self.password.as_ref().map(SecretBytes::expose_secret),
                ..LoadOptions::default()
            };
            decoder::load(data, &opts)
        };
        let objects = match first {
            Err(FsError::PasswordRequired) if self.password.is_none() => {
                let Some(pw) = self.ask_passphrase() else {
                    raise!(lib::PROV, PROV_R_UNABLE_TO_GET_PASSPHRASE, c"file_load");
                    return Err(());
                };
                let r = decoder::load(
                    data,
                    &LoadOptions {
                        password: Some(pw.expose_secret()),
                        ..LoadOptions::default()
                    },
                );
                if !matches!(r, Err(FsError::DecryptionFailed)) {
                    self.password = Some(pw.duplicate());
                }
                if let Err(FsError::DecryptionFailed) = r {
                    crate::pem::bad_decrypt(pw.is_empty());
                    return Err(());
                }
                r
            }
            Err(FsError::DecryptionFailed) => {
                crate::pem::bad_decrypt(self.password.as_ref().is_some_and(SecretBytes::is_empty));
                return Err(());
            }
            r => r,
        };
        let objects = match objects {
            Ok(o) => o,
            Err(e) if crate::pem::policy_error(c"OSSL_STORE_load", "", &e) => return Err(()),
            Err(FsError::Crypto(crypto_core::Error::Prohibited { .. })) => return Err(()),
            // Unrecognised or invalid object: skipped, as the decoders do.
            Err(_) => return Ok(Vec::new()),
        };
        Ok(objects.into_iter().filter_map(|o| self.info(o)).collect())
    }

    /// Information for a decoded object (`None`: not returned).
    fn info(&self, o: Object) -> Option<StoreInfo> {
        let (kind, payload) = match o {
            Object::PrivateKey(k) => (
                INFO_PKEY,
                Payload::Pkey(crate::pkey::from_store_private(*k, c"OSSL_STORE_load")?),
            ),
            Object::PublicKey(k) => (
                INFO_PUBKEY,
                Payload::Pkey(crate::pkey::from_store_public(k, c"OSSL_STORE_load")?),
            ),
            Object::Certificate(der) => {
                let mut p = der.as_ptr();
                let len = core::ffi::c_long::try_from(der.len()).ok()?;
                // SAFETY: `p` reads `der`, alive for the call.
                let c = unsafe { crate::x509::d2i_X509(core::ptr::null_mut(), &raw mut p, len) };
                (INFO_CERT, Payload::Cert((!c.is_null()).then_some(c)?))
            }
            Object::Crl(der) => {
                let mut p = der.as_ptr();
                let len = core::ffi::c_long::try_from(der.len()).ok()?;
                // SAFETY: `p` reads `der`, alive for the call.
                let c = unsafe { crate::crl::d2i_X509_CRL(core::ptr::null_mut(), &raw mut p, len) };
                (INFO_CRL, Payload::Crl((!c.is_null()).then_some(c)?))
            }
            _ => return None,
        };
        (self.expect == 0 || self.expect == kind).then_some(StoreInfo { kind, payload })
    }

    /// Next object, or `None` (error recorded, or end).
    fn next(&mut self) -> Option<StoreInfo> {
        loop {
            if let Some(i) = self.ready.pop_front() {
                return Some(i);
            }
            let Some(p) = self.pending.pop_front() else {
                self.eof = true;
                return None;
            };
            match p {
                Pending::Name(n) => {
                    if self.expect == 0 || self.expect == INFO_NAME {
                        if self.pending.is_empty() {
                            self.eof = true;
                        }
                        return Some(StoreInfo {
                            kind: INFO_NAME,
                            payload: Payload::Name(n),
                        });
                    }
                }
                Pending::Data(d) => match self.decode(d.expose_secret()) {
                    Ok(v) => self.ready.extend(v),
                    Err(()) => return None,
                },
            }
        }
    }
}

/// `OSSL_STORE_open_ex` (context and properties ignored, `params`
/// unused).
///
/// # Safety
///
/// `uri`: null or a C string; `ui_method`: null or a live method;
/// `post_process`: null or a callback of the OpenSSL prototype.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn OSSL_STORE_open_ex(
    uri: *const c_char,
    _libctx: *mut c_void,
    _propq: *const c_char,
    ui_method: *const UiMethod,
    ui_data: *mut c_void,
    _params: *const c_void,
    post_process: PostProcess,
    post_process_data: *mut c_void,
) -> *mut StoreCtx {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: bounded C string or null (contract).
        let Some(u) = (unsafe { ffi::cstr(uri) }) else {
            raise!(
                LIB_STORE,
                reason::PASSED_NULL_PARAMETER,
                c"OSSL_STORE_open_ex"
            );
            return core::ptr::null_mut();
        };
        let u = String::from_utf8_lossy(u).into_owned();
        let Target::Path(path) = resolve(&u) else {
            return core::ptr::null_mut();
        };
        let Some(pending) = read_target(&path) else {
            return core::ptr::null_mut();
        };
        ffi::into_raw(StoreCtx {
            ui_method,
            ui_data,
            post: post_process,
            post_data: post_process_data,
            expect: 0,
            started: false,
            pending,
            ready: VecDeque::new(),
            password: None,
            eof: false,
        })
    })
}

/// `OSSL_STORE_open`.
///
/// # Safety
///
/// See [`OSSL_STORE_open_ex`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_open(
    uri: *const c_char,
    ui_method: *const UiMethod,
    ui_data: *mut c_void,
    post_process: PostProcess,
    post_process_data: *mut c_void,
) -> *mut StoreCtx {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        unsafe {
            OSSL_STORE_open_ex(
                uri,
                core::ptr::null_mut(),
                core::ptr::null(),
                ui_method,
                ui_data,
                core::ptr::null(),
                post_process,
                post_process_data,
            )
        }
    })
}

/// Store behind `c`.
///
/// # Safety
///
/// `c`: null or a live store, not borrowed elsewhere.
unsafe fn store<'a>(c: *mut StoreCtx) -> Option<&'a mut StoreCtx> {
    // SAFETY: (a)–(c) contract.
    unsafe { ffi::handle_mut(c) }
}

/// `OSSL_STORE_expect`: before the first load only.
///
/// # Safety
///
/// `ctx`: null or a live store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_expect(ctx: *mut StoreCtx, expected_type: c_int) -> c_int {
    ffi::guard(0, || {
        // SAFETY: contract.
        let Some(c) = (unsafe { store(ctx) }) else {
            raise!(
                LIB_STORE,
                reason::PASSED_NULL_PARAMETER,
                c"OSSL_STORE_expect"
            );
            return 0;
        };
        if c.started {
            raise!(LIB_STORE, R_LOADING_STARTED, c"OSSL_STORE_expect");
            return 0;
        }
        if !(0..=INFO_CRL).contains(&expected_type) {
            raise!(
                LIB_STORE,
                reason::PASSED_INVALID_ARGUMENT,
                c"OSSL_STORE_expect"
            );
            return 0;
        }
        c.expect = expected_type;
        1
    })
}

/// `OSSL_STORE_load`: next object (owned by the caller), or `NULL`.
///
/// # Safety
///
/// `ctx`: null or a live store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_load(ctx: *mut StoreCtx) -> *mut StoreInfo {
    ffi::guard(core::ptr::null_mut(), || {
        loop {
            let (info, post, data) = {
                // SAFETY: contract; the borrow ends before the callback.
                let Some(c) = (unsafe { store(ctx) }) else {
                    return core::ptr::null_mut();
                };
                c.started = true;
                if c.eof {
                    return core::ptr::null_mut();
                }
                let Some(i) = c.next() else {
                    return core::ptr::null_mut();
                };
                (ffi::into_raw(i), c.post, c.post_data)
            };
            let Some(f) = post else {
                return info;
            };
            // SAFETY: application callback, owning the information.
            let r = unsafe { f(info, data) };
            if !r.is_null() {
                return r;
            }
        }
    })
}

/// `OSSL_STORE_eof`.
///
/// # Safety
///
/// `ctx`: null or a live store.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_eof(ctx: *mut StoreCtx) -> c_int {
    ffi::guard(1, || {
        // SAFETY: contract.
        unsafe { store(ctx) }.map_or(1, |c| c_int::from(c.eof))
    })
}

/// `OSSL_STORE_close`.
///
/// # Safety
///
/// `ctx`: null or a live store, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_close(ctx: *mut StoreCtx) -> c_int {
    ffi::guard(0, || {
        // SAFETY: ownership handed over (contract).
        unsafe { ffi::free(ctx) };
        1
    })
}

/// Information behind `i`.
///
/// # Safety
///
/// `i`: null or a live information.
unsafe fn info<'a>(i: *const StoreInfo) -> Option<&'a StoreInfo> {
    // SAFETY: (a)–(c) contract.
    unsafe { ffi::handle(i) }
}

/// `OSSL_STORE_INFO_get_type` (0 for null).
///
/// # Safety
///
/// `i`: null or a live information.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_INFO_get_type(i: *const StoreInfo) -> c_int {
    // SAFETY: contract.
    ffi::guard(0, || unsafe { info(i) }.map_or(0, |x| x.kind))
}

/// `OSSL_STORE_INFO_free`.
///
/// # Safety
///
/// `i`: null or a live information, not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_INFO_free(i: *mut StoreInfo) {
    // SAFETY: ownership handed over (contract).
    ffi::guard((), || unsafe { ffi::free(i) });
}

/// New reference to the key of `i` if it is of type `kind`.
///
/// # Safety
///
/// `i`: null or a live information.
unsafe fn get1_key(i: *const StoreInfo, kind: c_int, r: c_int, func: &CStr) -> *mut c_void {
    // SAFETY: contract.
    match unsafe { info(i) } {
        Some(StoreInfo {
            kind: k,
            payload: Payload::Pkey(p),
        }) if *k == kind => {
            // SAFETY: key owned by the information.
            unsafe { crate::pkey::EVP_PKEY_up_ref(*p) };
            p.cast()
        }
        _ => {
            raise!(LIB_STORE, r, func);
            core::ptr::null_mut()
        }
    }
}

/// `OSSL_STORE_INFO_get1_PKEY`.
///
/// # Safety
///
/// `i`: null or a live information.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_INFO_get1_PKEY(i: *const StoreInfo) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        unsafe {
            get1_key(
                i,
                INFO_PKEY,
                R_NOT_A_PRIVATE_KEY,
                c"OSSL_STORE_INFO_get1_PKEY",
            )
        }
    })
}

/// `OSSL_STORE_INFO_get1_PUBKEY`.
///
/// # Safety
///
/// `i`: null or a live information.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_INFO_get1_PUBKEY(i: *const StoreInfo) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract forwarded.
        unsafe {
            get1_key(
                i,
                INFO_PUBKEY,
                R_NOT_A_PUBLIC_KEY,
                c"OSSL_STORE_INFO_get1_PUBKEY",
            )
        }
    })
}

/// `OSSL_STORE_INFO_get1_CERT`.
///
/// # Safety
///
/// `i`: null or a live information.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn OSSL_STORE_INFO_get1_CERT(i: *const StoreInfo) -> *mut c_void {
    ffi::guard(core::ptr::null_mut(), || {
        // SAFETY: contract.
        match unsafe { info(i) } {
            Some(StoreInfo {
                payload: Payload::Cert(c),
                ..
            }) => {
                // SAFETY: certificate owned by the information.
                unsafe { crate::x509::X509_up_ref(*c) };
                c.cast()
            }
            _ => {
                raise!(LIB_STORE, R_NOT_A_CERTIFICATE, c"OSSL_STORE_INFO_get1_CERT");
                core::ptr::null_mut()
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_resolution() {
        assert!(matches!(resolve("file:///etc/hosts"), Target::Path(p) if p == "/etc/hosts"));
        assert!(
            matches!(resolve("file://localhost/etc/hosts"), Target::Path(p) if p == "/etc/hosts")
        );
        assert!(matches!(resolve("file:rel.pem"), Target::Path(p) if p == "rel.pem"));
        assert!(matches!(resolve("pkcs11:token=x"), Target::Refused));
        assert!(matches!(resolve("http://h/x"), Target::Refused));
        crate::err::clear();
    }

    #[test]
    fn label_kinds() {
        assert_eq!(label_kind(Label::Certificate), Some(INFO_CERT));
        assert_eq!(label_kind(Label::EncryptedPrivateKey), Some(INFO_PKEY));
        assert_eq!(label_kind(Label::PublicKey), Some(INFO_PUBKEY));
    }
}
