//! # compat-openssl: C ABI of `libcrypto` (OpenSSL 4.0)
//!
//! Thin layer translating OpenSSL 4.0 C calls (`libcrypto.so.4`, symbol
//! version node `OPENSSL_4.0.0`) to `crypto-core`; it contains no
//! cryptographic logic (CLAUDE.md §0.3, `docs/specs/compat-openssl.md`).
//!
//! ## Contract
//!
//! Same call, same observable result (decisions.md §1.2): same return
//! codes, same error codes (`ERR_get_error`) and same texts. The intended
//! deviations are security policy refusals: a prohibited algorithm (§0.2,
//! decisions.md §1.9, §1.11, §1.12) is refused with the code OpenSSL uses
//! for an unavailable algorithm
//! (`error:0308010C:digital envelope routines::unsupported`), followed by
//! an explicit text ("`MD5 is prohibited by the OpenTLS security policy: …`"),
//! see `err::prohibited`.
//!
//! ## Layout
//!
//! - [`err`]: per-thread error stack (`ERR_*`);
//! - [`mem`]: allocation and wiping (`CRYPTO_malloc`, `OPENSSL_cleanse`,
//!   `CRYPTO_memcmp`);
//! - [`version`]: initialization and version (`OPENSSL_init_crypto`,
//!   `OpenSSL_version`);
//! - [`rand`]: `RAND_bytes`, `RAND_priv_bytes`;
//! - [`digest`]: `EVP_MD`, `EVP_MD_CTX`, `EVP_Digest*`;
//! - [`cipher`]: `EVP_CIPHER`, `EVP_CIPHER_CTX`, `EVP_Encrypt*` /
//!   `EVP_Decrypt*` (AEAD: decryption in a single `Update`, tag set
//!   beforehand, decisions.md §1.16);
//! - [`hmac`]: `HMAC`, `HMAC_CTX`;
//! - [`kdf`]: PBKDF2 (`PKCS5_PBKDF2_HMAC`);
//! - [`mac`]: `EVP_MAC` (HMAC), `EVP_Q_mac`;
//! - [`evp_kdf`]: `EVP_KDF` (HKDF, TLS13-KDF, PBKDF2, Argon2id);
//! - [`ex_data`]: application data of objects (`CRYPTO_EX_DATA`);
//! - [`pkey`]: `EVP_PKEY`, `EVP_PKEY_CTX`, `EVP_DigestSign*` (X25519,
//!   X448, Ed25519, Ed448, EC P-256/P-384, RSA, RSA-PSS, ML-KEM, ML-DSA,
//!   SLH-DSA, hybrid KEMs);
//! - [`bn`]: minimal `BIGNUM` (container, no arithmetic);
//! - [`obj`]: object identifiers (`OBJ_*`, `ASN1_OBJECT`);
//! - [`bio`]: memory and file `BIO`;
//! - [`asn1`]: ASN.1 strings (`ASN1_STRING`, `ASN1_INTEGER`, `ASN1_TIME`);
//! - [`asn1_type`]: generic values (`ASN1_TYPE`), `X509_ALGOR`,
//!   `X509_ATTRIBUTE`;
//! - [`x509`]: certificates, names, extensions, peer identity (RFC 9525);
//! - [`x509_set`]: certificate building and signing (`X509_new`,
//!   `X509_set_*`, `X509_sign`);
//! - [`x509v3`]: extensions described by text (`X509V3_EXT_conf_nid`…);
//! - [`x509_req`]: certificate requests (`X509_REQ_*`);
//! - [`x509_vfy`]: `X509_STORE`, `X509_STORE_CTX`, `X509_verify_cert`;
//! - [`stack`]: generic stacks (`OPENSSL_sk_*`);
//! - [`pem`]: keys in PEM and DER (`PEM_read_bio_PrivateKey`,
//!   `i2d_PrivateKey`, …; PBES2 encryption with AES-CBC only);
//! - [`decoder`]: `OSSL_DECODER_CTX` (keys and parameters from PEM or DER);
//! - [`params`]: reading `OSSL_PARAM`s;
//! - [`ssl`]: `libssl` ABI (`SSL_CTX`, `SSL`, `SSL_SESSION`, `SSL_CIPHER`)
//!   over `tls-proto`, exported under private `opentls_libssl_*` names that
//!   `libssl.so.4` relays (`scripts/build-libssl.sh`);
//! - `ffi`: shared safeguards (panics, pointers, lengths).
//!
//! Variadic C functions (`ERR_set_error`, `ERR_add_error_data`,
//! `BIO_printf`…) are written in C (`c/varargs.c`), since stable Rust cannot
//! define them; they only format then call [`err`] or `BIO_write`.
//!
//! ## `unsafe`
//!
//! The only crate where `unsafe` is structurally required (CLAUDE.md
//! §0.1): every entry point receives raw pointers. All access goes through
//! the `ffi` functions, which check nullness, lengths and (`ffi::overlap`,
//! for in / out buffer pairs) overlap; every
//! block carries a `// SAFETY:` comment. Every entry point is wrapped in
//! `catch_unwind`: no panic crosses the C boundary.
//!
//! Building the shared library: `scripts/build-libcrypto.sh`; differential
//! tests against OpenSSL: `scripts/compat-openssl-diff.sh`.

// The C ABI requires raw pointers (CLAUDE.md §0.1: the only crate allowed).
#![allow(unsafe_code)]
// Exported names are those of the OpenSSL C API (`EVP_MD_fetch`, …).
#![allow(non_snake_case)]

pub mod asn1;
pub mod asn1_print;
pub mod asn1_type;
pub mod bio;
pub mod bio_addr;
pub mod bn;
pub mod cipher;
pub mod conf_empty;
pub mod crl;
pub mod ct;
pub mod decoder;
pub mod digest;
pub mod ec_key;
pub mod err;
pub mod evp_kdf;
pub mod ex_data;
mod ffi;
pub mod hmac;
pub mod kdf;
pub mod legacy;
pub mod mac;
pub mod mem;
pub mod obj;
pub mod ocsp;
pub mod ocsp_req;
pub mod params;
pub mod pem;
pub mod pem_info;
pub mod pkcs12;
pub mod pkey;
pub mod provider;
pub mod rand;
pub mod rsa_key;
pub mod srp_v1;
pub mod ssl;
pub mod stack;
pub mod store;
pub mod ui;
pub mod version;
pub mod x509;
pub mod x509_lookup;
pub mod x509_more;
pub mod x509_req;
pub mod x509_set;
pub mod x509_vfy;
pub mod x509v3;
pub mod x509v3_ext;
