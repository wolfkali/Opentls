# Specification — `cli` (program `opentls`)

Command-line program whose subcommands and options are compatible with
`openssl`'s (CLAUDE.md §0.4). It contains no cryptographic or format logic:
it parses options and calls `crypto-core`, `formats-store` and `pki-x509`
(decisions.md §1.23). No third-party dependency (decisions.md §1.3);
`#![forbid(unsafe_code)]`.

## 1. Common rules

- **Options** in `openssl` style: `-name` or `-name value`; any unknown
  option is refused.
- **Policy**: a proscribed algorithm (MD5, SHA-1, DSA, DH, SM2, RSA <
  2048 bits, P-521, secp256k1…) is refused with the `Error::Prohibited`
  text and exit code 1.
- **Inputs** bounded to 64 MiB (file or standard input), except the
  files of a plain `dgst` digest, read in 64 KiB blocks (no size limit, as
  in OpenSSL).
- **Passwords** (`-pass`, `-passin`, `-passout`, `pkcs12 -password`):
  `pass:text`, `env:VARIABLE`, `file:path`, `fd:n`, `stdin` (first line,
  final `\r` kept as by OpenSSL), read by `formats_store::password` into
  protected memory; the same `file:` / `fd:` / `stdin` source for
  `-passin` and `-passout` gives its first line to the input and its
  second to the output (`pkey`, `pkcs12`), as in OpenSSL. Stored in a vault
  (`crypto_core::vault`) as soon as they are read, read through
  `with_secret`, then removed. No interactive prompt (see §3).
- **Secret arguments** (`dgst -hmac` key, password sources such as
  `pass:…`): the arguments are moved, never copied, and these values go
  at once into protected memory (`SecretBytes`), the original buffer
  wiped; the copy kept by the operating system in the process arguments
  is out of reach (as in OpenSSL): prefer `env:`, `file:`, `fd:`.
- **Output files**: atomic replacement
  (`formats_store::store::write_atomic_parts`: `O_EXCL` temporary file
  created with its final mode, then `rename`). A private key is written as
  `0600` even if the existing file had wider permissions; a symbolic link
  is replaced, never followed; only an existing special file (`/dev/null`,
  pipe, terminal) is written directly. The parts (key, text) are written
  one after another without a shared buffer that would copy the key.
  PBES2 encryption only (`-aes256`, `-aes128`: AES-CBC internal to PBES2,
  PBKDF2-HMAC-SHA256 with 600,000 iterations, decisions.md §1.10);
  encrypted `-traditional` refused (`Proc-Type` / `DEK-Info` headers
  proscribed).

- **Contradictory or unused options** (checked against OpenSSL 4.0.3):
  where OpenSSL errors, OpenTLS errors too (`dgst -hmac` with `-sign` /
  `-verify`, a `genpkey` / `req -newkey` `-pkeyopt` foreign to the key
  type); `dgst -sign` with `-verify` / `-prverify` and `req -keyout`
  without `-newkey` are refused (OpenSSL mixes the two modes, or
  re-exports the `-key` key); `req -days` / `-not_before` / `-not_after`
  without `-x509` print OpenSSL's warning and are ignored. Ignored
  silently, as by OpenSSL: `dgst -signature` without `-verify` /
  `-prverify`, `dgst -passin` without a private key, `genpkey -pass`
  without a cipher, `req -passout` without `-newkey`, `req -set_serial`
  without `-x509`. `x509 -checkend` refuses a negative number of seconds
  (OpenSSL 4.0 answers inconsistently, sometimes with no output). A
  repeated option keeps its last value.

## 2. Key and digest subcommands (batch CLI-1)

| Command | Options |
| :--- | :--- |
| `dgst` | `-<digest>` (SHA-2, SHA-3, SHAKE with mandatory `-xoflen`), `-hex`, `-c`, `-binary`, `-r`, `-out`, `-hmac key` (key in the vault), `-sign key [-passin]`, `-verify pub` / `-prverify key` with `-signature`, `-keyform PEM` (only PEM accepted) |
| `genpkey` | `-algorithm` (RSA, RSA-PSS, EC, X25519, X448, ED25519, ED448, ML-KEM-*, ML-DSA-*, SLH-DSA-*, composite ML-DSA of RFC 10073 by RFC name with or without `id-`, case-insensitive, or OID, e.g. `MLDSA65-ECDSA-P256-SHA512`: OpenSSL 4.0 has no names for them; then usable by `pkey`, `pkcs8`, `req`, `x509`, `dgst -sign` / `-verify`, without explicit digest), `-pkeyopt rsa_keygen_bits:n` / `ec_paramgen_curve:P-256\|P-384`, `-out`, `-outform`, `-aes256`/`-aes128` + `-pass`, `-text`, `-quiet` (no effect: no progress output) |
| `pkey` | `-in`, `-inform`, `-passin`, `-pubin`, `-out`, `-outform`, `-pubout`, `-traditional`, `-aes256`/`-aes128` + `-passout`, `-text`, `-text_pub`, `-noout` |
| `pkcs8` | `-in`, `-inform`, `-passin`, `-out`, `-outform`, `-topk8`, `-nocrypt`, `-traditional`, `-passout`, `-v2` (`aes-128-cbc`, `aes-192-cbc`, `aes-256-cbc`), `-v2prf` (`hmacWithSHA256/384/512`), `-iter`, `-noiter`, `-saltlen`; refused: `-v1`, `-scrypt`, `-scrypt_N/r/p` (decisions.md §1.26) |

`-experimental` (`genpkey`, `pkey`, `req`, `x509`, `pkcs12`; decisions.md §1.36): allows FN-DSA (`-algorithm FN-DSA-512` / `FN-DSA-1024` or the provisional OID), whose OIDs are **provisional private values, not interoperable** (`formats_store::experimental`). Without it, every command refuses FN-DSA keys, certificates and requests (`dgst`, `pkcs8`, `paseto`, which have no such option, refuse FN-DSA private keys and `dgst` FN-DSA public keys). `pkcs12`: `-export` refuses an FN-DSA key (`-inkey`, `-in`) or certificate (`-in`, `-certfile`), and reading refuses a PFX holding an FN-DSA key or certificate before writing anything (also with `-noout`), unless `-experimental` is given. The switch is per command run.

`dgst -sign` signing: RSA PKCS#1 v1.5 and ECDSA with the chosen digest,
RSA-PSS per the key's parameters, EdDSA / ML-DSA / SLH-DSA over the whole
message (like `openssl dgst`, which also refuses an explicit digest for
these keys). Signing and verification cover a single file (more are
refused, as in OpenSSL 4.0).

`pkcs8` follows `openssl pkcs8` (checked against OpenSSL 4.0): without
`-topk8` the input must be PKCS#8, encrypted (`-passin`) or with
`-nocrypt` in plaintext, other PEM blocks skipped; the output is plaintext
PKCS#8, the traditional form with `-traditional`, and in DER the traditional
form whenever the type has one (RSA, EC), as `i2d_PrivateKey`. With
`-topk8` any private key is read and written as PBES2-encrypted PKCS#8
(`-passout`, 600,000 iterations by default, decisions.md §1.10) or in
plaintext with `-nocrypt`. Deviation: `-traditional` (PEM, without
`-topk8`) for a type without a traditional form (EdDSA, X25519 / X448,
ML-KEM, ML-DSA, SLH-DSA, RSA-PSS) is an error; OpenSSL writes nothing and
exits with 0.

`enc` is refused with an explicit text (decisions.md §1.26): `openssl enc`
offers only unauthenticated modes and refuses AEAD ciphers, so no form of
it is both compatible and allowed by the policy. Files are encrypted with
`paseto -encrypt` (§5), private keys with `pkcs8 -topk8` or `-aes256`.

## 3. PKI subcommands (batches CLI-2 and CLI-3)

| Command | Options |
| :--- | :--- |
| `req` | `-new`, `-newkey alg[:bits]` (+ `-pkeyopt`, mandatory `-keyout`, `-passout` or `-noenc`/`-nodes`), `-key [-keyform] [-passin]`, `-subj` (mandatory with `-new`), `-x509` (`-days`, `-set_serial`, `-not_before`, `-not_after`, `-addext`, `-copy_extensions copy`), `-in [-inform]`, `-verify`, `-out`, `-outform`, `-text`, `-noout`, `-pubkey`, `-subject`, `-nameopt`, `-<digest>`; accepted with no effect: `-batch` (never interactive), `-quiet`, `-utf8` (`-subj` is always read as UTF-8) |
| `x509` | display in option order: `-text`, `-subject`, `-issuer`, `-serial`, `-startdate`, `-enddate`, `-dates`, `-fingerprint`, `-hash`/`-subject_hash`, `-issuer_hash`, `-pubkey`, `-ext list`, `-nameopt`, `-checkend n`; `-in`, `-inform` (PEM then DER by default), `-out`, `-outform`, `-noout`/`-nocert`; issuance: `-req` via `-CA [-CAkey] [-CAserial f] [-CAcreateserial]` or `-key`/`-signkey`, `-new -key -subj`, `-x509toreq -key`; `-days`, `-not_before`, `-not_after`, `-set_serial`, `-subj`/`-set_subject`, `-addext`, `-copy_extensions copy`, `-clrext`, `-<digest>`; `-keyform`, `-CAkeyform` (PEM or DER), `-passin` (key and CA key), `-CAform` (checked, no effect: PEM then DER tried) |
| `pkcs12` | reading: `-in`, `-passin` (mandatory), `-nokeys`, `-nocerts`, `-clcerts`, `-cacerts`, `-noout`, `-noenc`/`-nodes` or `-passout`; `-export`: `-in` (certificates, and key without `-inkey`), `-inkey`, `-certfile`, `-name`, `-passin`, `-passout` (mandatory), `-nokeys`, `-keypbe`/`-certpbe` (`AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`, `NONE`), `-iter`, `-macalg` (SHA-256/384/512), `-pbmac1_pbkdf2` (no effect); `-password` (as in OpenSSL: replaces `-passout` with `-export`, `-passin` otherwise) |

`-nameopt` (`req`, `x509`) takes OpenSSL's comma-separated list of names
(case-insensitive, `-name` clears, `+name` or `name` sets): `RFC2253`,
`oneline`, `multiline`, `ca_default`, `compat`, `esc_2253`, `esc_2254`,
`esc_ctrl`, `esc_msb`, `use_quote`, `utf8`, `ignore_type`, `show_type`,
`dump_all`, `dump_nostr`, `dump_der`, `sep_comma_plus`,
`sep_comma_plus_space`, `sep_semi_plus_space`, `sep_multiline`, `dn_rev`,
`nofname`, `sname`, `lname`, `align`, `oid`, `space_eq`, `dump_unknown`;
repeated options add up, starting from `0` as in OpenSSL (a list without a
separator prints with `sep_comma_plus_space`); an unknown name is refused.

Deliberate deviations from OpenSSL:

- **No configuration file** (`conf` removed, decisions.md §1.12):
  `-config`, `-extfile`, `-extensions` do not exist. Default extensions are
  OpenSSL's: section `v3_ca` for `req -x509`
  (`subjectKeyIdentifier = hash`, `authorityKeyIdentifier = keyid:nonss,
  issuer:nonss`, `basicConstraints = critical, CA:true`);
  `subjectKeyIdentifier` and `authorityKeyIdentifier` (except self-signed)
  for `x509`. `-addext name = value` replaces a default extension of the
  same type, in place; `x509 -addext` is OpenTLS-specific.
- **`subjectKeyIdentifier = hash`** follows RFC 7093 (truncated SHA-256);
  `hash:sha1` on request (decisions.md §1.11, case 2).
- **CSRs without attributes**: `req -addext` without `-x509` is refused
  (`extensionRequest` not written, decisions.md §1.13).
- **`-copy_extensions copy`** copies, after checks, only
  `subjectAltName`, `extendedKeyUsage`, `keyUsage` without CA bits and
  `basicConstraints` without `cA`; discarded extensions are reported on
  standard error; `copyall` is refused (decisions.md §1.13).
- **Proof of possession**: `req -x509 -in` and `x509 -req` refuse a CSR
  with an invalid signature, even without `-verify`.
- **CA key checked** against the CA certificate (`CA certificate and CA
  private key do not match`); the `-CAserial` number is recorded after
  the certificate is built and before it is output, never on failure.
- **No orphan key**: `req -newkey` writes `-keyout` only once the whole
  command has succeeded, `-out` included (written first); if writing
  `-keyout` fails, the `-out` file just written is removed; `-keyout` and
  `-out` must differ.
- **Fingerprints**: `x509 -fingerprint` uses SHA-256 by default (OpenSSL:
  SHA-1); `-fingerprint -sha1` stays allowed, for display only
  (decisions.md §1.11, case 4); `-sha1` is refused for signing.
  `-subject_hash_old` / `-issuer_hash_old` (MD5) are refused.
- **`x509 -x509toreq -key`** refuses a key that does not match the
  certificate (OpenSSL silently builds a request for the key's public key).
- **`x509 -clrext`** (as in OpenSSL 4.0): refused with `-copy_extensions
  copy` whatever the order, and outside issuance / `-x509toreq`; the
  default extensions are kept; `-x509toreq` never copies extensions
  (decisions.md §1.13), so `-clrext` changes nothing there.
- **Re-signing a certificate** (`x509 -in cert -key`/`-CA`) is not
  supported: issue from a CSR. `x509 -new` is self-signed only.
- **PKCS#12** (decisions.md §1.10, §1.14): 600,000 iterations by default,
  PBMAC1 MAC only; classic MAC (OpenSSL's default PFX, without
  `-pbmac1_pbkdf2`), PKCS#12 PBE (`PBE-SHA1-3DES`…), `-legacy` and `-nomac`
  refused; `localKeyID` = SHA-256 of the certificate; `-info` not
  supported. `friendlyName` is displayed as OpenSSL does (low byte of each
  UTF-16 unit).
- **No interactive input**: `-subj`, `-keyout`, `-passin`, `-passout` are
  given on the command line.


## 4. Validation

`scripts/cli-diff.sh` (run by `scripts/check.sh` if `openssl` is
present): output identical to `openssl` (digests, HMAC, SHAKE, `pkey
-pubout`, `-text`, PEM, DER, `req -text`, `x509` in all its display forms,
`pkcs12`), keys, signatures, CSRs, certificates and PFX files read and
verified in both directions, cross-encrypted keys, consecutive `-CAserial`
serial numbers, `0600` mode, policy refusals; `pkcs8` conversions
identical for every key family and encrypted files read in both
directions; `paseto` round trips with OpenTLS and OpenSSL ML-DSA keys,
version and policy refusals.

## 5. PASETO tokens (`paseto`)

OpenTLS-specific subcommand (no `openssl` equivalent), on
`formats_store::paseto` (decisions.md §1.24, §1.26). Exactly one mode:

| Mode | Options | Result |
| :--- | :--- | :--- |
| `-genkey` | `-out` (required) | random `v5.local` key: 32 raw bytes, mode `0600` |
| `-encrypt` | `-keyfile`, `-in`, `-out`, `-footer`, `-implicit` | `v5.local` token (one line) |
| `-decrypt` | `-keyfile`, `-in`, `-out`, `-footer` (expected), `-implicit` | payload, written as a private output (`0600`) |
| `-sign` | `-inkey`, `-keyform`, `-passin`, `-in`, `-out`, `-footer`, `-implicit` | `v5.public` (ML-DSA-87 key) or `v6.public` (ML-DSA-44 key) token |
| `-verify` | `-inkey` (`-pubin` for an SPKI), `-keyform`, `-passin`, `-in`, `-out`, `-footer` (expected), `-implicit` | payload |

- **Keys**: `v5.local` key file of exactly 32 raw bytes (`paseto -genkey`,
  or `openssl rand -out FILE 32`), stored in the vault as soon as it is
  read. Signing keys: PKCS#8 / SPKI from `genpkey -algorithm ML-DSA-87 |
  ML-DSA-44` (OpenTLS or OpenSSL, seed or expanded form). The version is
  chosen by the key, never by the token or an option; an ML-DSA-65,
  EdDSA, RSA… key is refused. PASERK is out of scope.
- **Footer**: on opening, `-footer` is the expected footer (constant-time
  comparison); without it any footer is accepted (it is always
  authenticated). The `-implicit` assertion must be identical on both
  sides.
- **Input / output**: the token is read as text (a final newline is
  ignored) and written followed by a newline; plaintext to encrypt is read
  into protected memory.
- **Refusals**: tokens v1 to v4 and `v6.local` with the policy text; token
  of another version or purpose than the key, malformed token, wrong footer
  or assertion: `invalid PASETO token`; options foreign to the mode are
  refused rather than ignored.
