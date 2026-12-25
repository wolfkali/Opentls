# Specification — `pki-x509` (v1 active)

`pki-x509` handles parsing, building, serialisation and validation of X.509 v3 certificates, certificate signing requests (CSRs), certification chains, extensions and revocation status (CRL / OCSP).

- **Dependencies**: builds on `crypto-core` (signatures, hashes, keys) and `formats-store` (strict DER, PEM, SPKI, `display`); depends on neither `tls-proto`, `compat-openssl` nor `cli`.
- **Safety & performance**: `#![forbid(unsafe_code)]` mandatory; no `unwrap`/`expect`/`panic!`/`slice[i]` in production; *zero-copy* parsing over `&[u8]` slices; immutable `Send + Sync` structures allowing parallel validation without a global lock; no blocking network call on the hot path.

---

## 1. X.509 v3 certificates & PKCS#10 CSRs

### 1.1 X.509 v3 certificates (*RFC 5280*)
- **Version & encoding**: **strict DER** (non-canonical BER forms or trailing bytes rejected). Issuance emits version `v3` (`2` in ASN.1 encoding) unless `v1` is requested explicitly without extensions; reading accepts v1–v3 like OpenSSL (legacy v1 trust anchors): in path validation a v1 certificate can only be a self-signed anchor or a leaf (see §7).
- **Mandatory fields**: `version`, `serialNumber` (positive, non-zero integer **at issuance**; read and validated as encoded, see §7), `signature` (consistency between the `signatureAlgorithm` inside `TBSCertificate` and the outer envelope), `issuer`, `validity` (`notBefore` / `notAfter`), `subject`, `subjectPublicKeyInfo`, and v3 `extensions`.
- **Allowed algorithms**: strictly reject any certificate or intermediate signature using `MD5` or `SHA-1`, or an RSA key `< 2048` bits. Accept only keys/signatures from the active scope (`P-256/384`, `Ed25519/Ed448`, `RSA-PSS` / `RSASSA-PKCS1-v1_5` with SHA-2 $\ge 2048$ bits, `ML-DSA`, `SLH-DSA`, composite ML-DSA of RFC 10073), plus HSS / LMS, XMSS and XMSS^MT signatures and keys for **verification only** (RFC 9802, decisions.md §1.35): certificates, CRLs and chains signed with them verify; nothing can be signed or issued with them, since no stateful private key can be imported. The RFC 9802 Appendix A–C example certificates and generated XMSS / XMSS^MT CA → EC leaf chains are verified by `tests/hbs_certs.rs`. Not enforced (as OpenSSL): the RFC 9802 §6 restriction of the `keyUsage` bits of these keys.
- **Composite ML-DSA (RFC 10073, decisions.md §1.35)**: certificates, CSRs, CRLs and OCSP requests / responses signed with a composite key, and composite subject keys, through the generic signature path (`formats_store::signature::SignatureAlgorithm::CompositeMlDsa`, same OID as the key, parameters absent, empty context): parsing, signature verification, chain verification (`check_sig_alg_match` requires the issuer key of the same variant), issuance (`CertBuilder::sign`), CSR signing (`RequestBuilder::sign`), OCSP signing. Validation: `tests/composite_rfc10073.rs` (the 15 appendix E certificates verify, alone and as one-certificate chains; their PKCS#8 keys match and re-encode byte for byte; root / intermediate / leaf chain over three variants; CSR and OCSP; parameters present and the Brainpool / P-521 variants refused). OpenSSL 4.0 has no implementation: no differential test.

### 1.2 Certificate signing requests — CSR (*RFC 2986*)
- Parsing and generation of `CertificationRequest` in strict DER / PEM (`CERTIFICATE REQUEST`).
- Systematic verification of the CSR's cryptographic signature with the public key it contains (`subjectPublicKeyInfo`) before any use.

---

## 2. X.509 v3 extensions & *fail-closed* rules

- **`critical` flag**: any unknown or unsupported extension marked `critical` must fail validation (`fail-closed`).
- **`Basic Constraints`**:
  - Every certificate used as a certification authority (CA) must carry `BasicConstraints` with `cA = true`. Exception kept for OpenSSL compatibility (§7): outside `x509_strict`, a trust anchor (or the top certificate of the chain) without `BasicConstraints` is accepted as a CA if it is a v1 self-signed root or carries `keyUsage` with `keyCertSign` (or Netscape CA bits).
  - An end-entity (*leaf*) certificate must not be treated as a CA (`cA` absent or `false`).
  - Strictly enforce `pathLenConstraint` on subordinate intermediate CAs.
- **`Key Usage`**: check consistency with the required usage (`keyCertSign` to sign certificates, `cRLSign` to sign CRLs, `digitalSignature` for TLS authentication/signing).
- **`Extended Key Usage` (`EKU`)**: filter by expected usage (`serverAuth`, `clientAuth`, `codeSigning`, `OCSPSigning`, etc.); `anyExtendedKeyUsage` has a **fixed behaviour**, identical to OpenSSL 4.0 (which has no flag for it): it satisfies no specific purpose (`xku_reject`), and a `codesign` leaf carrying it is refused; there is no configuration knob (see §7).
- **`Subject Alternative Name` (`SAN`)**:
  - Apply strict verification per **RFC 9525** (`dNSName` with strict *wildcard* rules, IPv4/IPv6 `iPAddress`).
  - **No fallback to the `CommonName` (`CN`)** for host/service identity.
- **`Name Constraints`**: apply `permittedSubtrees` and `excludedSubtrees` (DNS, IP, email, DN) to certificates issued by a constrained CA.
- **Key identifiers (`SKI` / `AKI`)**: check `AKI` / `SKI` matching when present.
- **`TLS Feature` (*RFC 7633*, must-staple)**: decoded by `extension::tls_features` (`SEQUENCE OF INTEGER`, malformed → `InvalidExtension`) and printed like OpenSSL (`status_request`, `status_request_v2`, otherwise the number); not a path-validation constraint in `pki-x509`: `tls-proto` enforces `status_request` against the stapled OCSP response of the handshake (`docs/specs/tls-proto.md` §1.4).

---

## 3. Chain validation & trust stores

- **Path building and verification**:
  - Validate from explicit trust anchors (*Trust Anchors* / *Root CAs*) and the supplied intermediate certificates.
  - Support multiple paths (e.g. *cross-signing* or intermediate certificate renewal) and reject if no valid path is found.
  - Check `notBefore` and `notAfter` against the supplied/system reference time.
- **Trust stores**: loading of PEM bundles (`CAfile`) and directories (`CApath` / subject hash); no automatic network download (`AIA` `caIssuers`) in the validation core.
- **DANE / TLSA (*RFC 6698*, *RFC 7671*, decisions.md §1.32)** — 2026-12-23, module `dane`: `TlsaRecord` (RDATA `usage ‖ selector ‖ mtype ‖ data`, `from_rdata` / `to_rdata`), `Dane` (record set with OpenSSL's matching-type table `MatchingTypes`: Full(0), SHA2-256(1, ordinal 1), SHA2-512(2, ordinal 2); `set` refuses to override Full and refuses extendable-output digests; SHA-1 is not a `DigestAlgorithm`). Records with an unknown usage (> 3), selector (> 1) or matching type (no digest) are *unusable* (`TlsaError::is_unusable`, RFC 7671 §4: ignored by callers); a digest of the wrong length, a Full certificate or SPKI that does not decode (or holds a key the policy refuses) is malformed. Records are kept sorted as OpenSSL's `dane_tlsa_add` (usage, selector, digest ordinal descending) and matched with digest agility (only the strongest matching type of a usage/selector pair is tried). No DNS / DNSSEC: the caller supplies validated records. Verification (`VerifyParams::dane`, result `VerifyOutcome::dane: DaneMatch { depth, index, record, certificate }`) follows OpenSSL's `x509_vfy.c` (`dane_verify`, `check_dane_issuer`, `check_dane_pkeys`, `dane_match_cert`): a DANE-EE(3) match on the leaf ends verification at depth 0 without chain, dates or purpose; DANE-TA(2) certificates are offered as untrusted issuers and a matching TA (or a bare `2 1 0` key signing the top of the chain) becomes the trust anchor; PKIX-TA(0) / PKIX-EE(1) add a constraint to a chain that must still validate against the store; no match → `X509_V_ERR_DANE_NO_MATCH` (65, depth 0). Name checks stay the caller's (`Dane::ee_name_checks`, `matches_end_entity`); `match_raw_public_key` matches an RFC 7250 key against the DANE-EE SPKI records. Known deviation: with a bare DANE-TA key, the policy check (`policy_check`) is not adjusted for the missing anchor certificate. Validation: unit tests for every usage × selector × matching type, unusable / malformed records, ordering and agility, bare keys; `verify` tests `dane_usages`, `dane_trust_anchors_outside_the_chain`; fuzz target `dane-tlsa`.

---

## 4. Revocation (CRL & OCSP — *RFC 5280* / *RFC 6960*)

- **CRL v2** (v1 CRLs without extensions are also read and used, like OpenSSL, see §7): check the DER encoding, the signature of the authorised issuer (with `cRLSign` if applicable), the time window (`thisUpdate` / `nextUpdate`) and whether the certificate's serial number is among the revoked entries.
- **OCSP**: parsing and generation of OCSP requests/responses, verification of the responder signature (`OCSPSigning` or issuer), freshness check (`thisUpdate` / `nextUpdate`) and support for *nonce* / *stapled* response supplied by the caller.
- **Network decoupling**: `pki-x509` evaluates CRLs/OCSP responses supplied in memory or locally; any HTTP/LDAP retrieval belongs to a higher layer or to the CLI/application.

## 4 bis. Certificate Transparency (*RFC 6962*, decisions.md §1.32) — 2026-12-23

Module `ct`, no network access (no log list download, no inclusion proof).

- **Sources**: SCT lists from the certificate extension `1.3.6.1.4.1.11129.2.4.2` (precertificate SCTs: signed over the TBS without that extension and the SHA-256 of the issuer's `SubjectPublicKeyInfo`), the TLS `signed_certificate_timestamp` extension (18) and the OCSP `SingleResponse` extension `1.3.6.1.4.1.11129.2.4.5` (certificate SCTs). `certificate_scts`, `ocsp_response_scts`, `parse_sct_list`, `encode_sct_list`, `extension_value`, `precert_tbs`.
- **Strictness and caps**: list ≤ 65535 bytes and ≤ 1024 SCTs, every element non-empty and length-exact; v1 SCTs must use SHA-256 with ECDSA or RSA, trailing bytes refused; SCTs of another version are kept raw (status `UnknownVersion`, as OpenSSL). A certificate carrying both the poison and the SCT extension cannot be verified (`Unverified`).
- **Logs**: `CtLog` (identifier = SHA-256 of the DER `SubjectPublicKeyInfo`; keys ECDSA P-256 or RSA ≥ 2048 bits only, `Error::InvalidCtLog` otherwise; optional validity interval). `parse_log_list_file` reads OpenSSL's `ct_log_list.cnf` format (strict subset: comments, sections, `name = value`; no variables, quotes or escapes; `enabled_logs`, `description`, `key`, default-section fallback; ≤ 1 MiB, ≤ 4096 logs) and reports invalid entries one by one (`LogEntryProblem`).
- **Verification** (`SctVerifier`, OpenSSL's `SCT_validate` order): unknown version → `UnknownVersion`; unknown log → `UnknownLog`; precertificate SCT without issuer key → `Unverified`; otherwise the signature (algorithm byte matching the log key type), a timestamp not in the future and inside the log's validity interval → `Valid`, else `Invalid` (also a precertificate SCT on a certificate without the SCT extension, or a certificate SCT on a precertificate).
- **Policy** (`CtPolicy::evaluate`): "at least N valid SCTs from distinct logs" over the three sources (malformed sources contribute nothing); off unless configured.
- Validation: `src/ct/tests.rs` (wire round trip and strictness, every status, RSA log, refused log keys, embedded precertificate SCTs, OCSP SCTs and policy, log list files), fuzz target `ct_sct_list`, C ABI differential test `libssl_ct.c`.

## 4 ter. Experimental drafts (decisions.md §1.35) — 2026-12-25

Module `experimental` (`#[doc(hidden)]`, no semver promise, reached only by explicit calls: path validation does not know these formats). Each part is pinned to the revision cited below and changes with it until an RFC is published. Certificates are read in strict DER: on top of `Certificate::parse`, the explicit v1 version and explicit `critical FALSE` tolerated for OpenSSL compatibility are refused.

**Merkle Tree Certificates** (`experimental::mtc`, `draft-ietf-plants-merkle-tree-certs-09` of 2 December 2026; trust anchor IDs per `draft-ietf-tls-trust-anchor-ids-08`). SHA-256 trees only (`id-pe-mtcCertificationAuthority-SHA256`, the only type the draft defines); code points as printed in the draft: `id-alg-mtcProof` `1.3.6.1.5.5.7.6.67`, `id-pe-mtcCertificationAuthority-SHA256` `1.3.6.1.5.5.7.1.38`, `id-rdna-trustAnchorID` `1.3.6.1.5.5.7.25.3`.

- `tree`: subtree validity (§4.1, no overflow up to 2^64 - 1), inclusion proof evaluation (§4.3.2), consistency proof verification (§4.4.3), covering subtrees (§4.5.1); `MerkleTree` (CA side) keeps every complete node, so subtree hashes and proofs cost `O(log n)`. Proofs ≤ 128 hashes, whole number of hashes.
- `tai`: trust anchor IDs (binary ≤ 32 bytes, minimal arcs within `u64`, ASCII, distinguished name with a single `RELATIVE-OID` attribute), log IDs `{caID 0 N}`, landmark IDs `{caID 1 N L}`, `oid/1.3.6.1.4.1.` origins; landmark group IDs `{caID 2 N L}` and the §8.2.1 group patterns of standalone (`caID.2.{0-}.{0-}`) and landmark-relative (`caID.2.N.{L-}`) certificates; `TrustAnchorIdPattern` and `pattern_contains` (trust-anchor-ids-08 §5.3.1, procedure on arbitrary bytes, components beyond `u64` compared in encoded form; Appendix B vectors pass).
- `entry`: `MTCLogEntry` (≤ 65,535 bytes, entry extensions strictly ascending) and `TBSCertificateLogEntry` derived from a `TBSCertificate` by the same code on the CA and relying-party sides (§7.2 step 7).
- `proof`: `MTCProof` (cosignatures strictly ordered by ID — shorter first, then lexicographic —, ≤ 64, no trailing data) and `CosignedSubtree` (`subtree/v1\n\0` label; non-zero timestamp only with `start = 0`).
- `landmark`: landmark sequences (§6.4.1 rules), landmark subtrees, landmark lookup for an entry, active landmarks.
- `verify`: `MtcTrustAnchor` from a CA certificate (§5.5: critical MTC extension, `keyCertSign`, `cA`, serial bounds in [2^48, 2^64 - 1] → revoked ranges) or explicitly; cosigner policy (CA cosignature required by default, quorum of additional cosigners; a policy that requires no signature is refused); `verify_checkpoint` + `trust_subtree` (subtree consistency proof against a checkpoint whose cosignatures satisfy the policy, §7.4; bounded list); `verify_reference_checkpoint` (2026-12-26): the second path of §7.4, where a cosigner counts for a reference checkpoint either by signing it or by signing a larger checkpoint of the same log linked to it by a Merkle consistency proof (RFC 9162 §2.1.4, checked as the subtree consistency proof of `[0, m)`); a cosigner counts once, links that do not verify are ignored like bad signatures, at most 64 extending checkpoints; `verify_certificate` = §7.2 steps 1–12 (unknown cosigners and invalid signatures ignored, the policy decides). It replaces only the signature check: dates, names and usages stay with the caller.
- `issue`: `MtcCa` (one in-memory issuance log): `add` (TBS with serial `log_number << 48 | index` and `id-alg-mtcProof`, entry appended; no entry extension, none being defined, §5.4), `checkpoint` (CA cosignature on the checkpoint and on the subtrees covering new entries), `add_cosignature`, `standalone_certificate`, `allocate_landmark`, `landmark_certificate`, `ca_extension`.
- TLS integration (§8): `tls-proto` module `trust_anchors` (experimental, off by default), see `tls-proto.md` §1.4.
- Not done: log / landmark serving and cosigner request protocols, persistence, timestamped landmark groups (§8.2.2).
- Validation: `src/experimental/mtc/tests.rs` (standalone and landmark-relative round trips, witness quorum, CA certificate, tampered subject / serial / cosignature, revoked serial, wrong CA, malformed proofs and entries, landmark rules, reference checkpoints through consistency proofs, trust anchor ID patterns with the trust-anchor-ids-08 Appendix B vectors); `tests/mtc_draft09.rs` (Appendix C.1 accumulated vectors for subtree hashes, inclusion and consistency proofs with the draft's truncation / extension / bit-flip checks, covering subtrees; C.2.1 and C.2.4; C.2.2 / C.2.3 large proofs from `tests/data/mtc`); fuzz target `x509-mtc`.

**Chameleon certificates** (`experimental::chameleon`, `draft-bonnell-lamps-chameleon-certs-07`, expired 21 April 2026, the latest revision; DCD OID `2.16.840.1.114027.80.6.1`, the draft's temporary arc).

- `DeltaCertificateDescriptor::parse` / `encode`; `reconstruct_delta` (§4.3): optional fields equal to the base refused (MUST be absent), same key refused, descriptor extensions must exist in the base, differ from it, not be the DCD and follow the base order; the rebuilt certificate must parse in strict DER.
- `issue_base` (§4.2): DCD computed from an issued delta certificate and a `CertBuilder` with the same extension types in the same order (no unique identifiers, v3 only), appended non-critical, signed, then rebuilt and compared byte for byte; `descriptor_for`; `verify_paired` (both signatures; path validation still required, §6).
- Not done: the §5 CSR attributes (`deltaCertificateRequest`, `deltaCertificateRequestSignature`).
- Validation: module tests (issuance with one and two CAs, refusals); `tests/chameleon_draft07.rs` (Appendix B: B.1.2 → B.1.1, B.2.2 → B.2.1, B.3.2 → B.3.1 rebuilt byte-exact; ML-DSA-65 signatures of B.1.2 and the rebuilt B.2.1 verified — the P-521 ones cannot be, P-521 being removed; descriptor round trips and rule violations); fuzz target `x509-chameleon`.

---

## 5. `display` module & tests

- **Shared display**: text printing functions for certificates/CSRs/CRLs (`X509_print_ex` and equivalents shared between `cli` and `compat-openssl`) live in a `display` submodule of `pki-x509`.
- **Tests & fuzzing**: test expired/future certificates, cyclic or truncated chains, exceeded `pathLen`, unknown critical extensions, invalid `SAN`s, revoked or badly signed CRL/OCSP, with differential comparison against `openssl` and under *fuzzing* (`fuzz/`).

## 6. Advanced requirements (bounded building, RFC 9525, diagnostics & determinism)

- **Bounded chain building & anti-explosion**: frame path resolution with strict limits on depth and explored candidates (notably with multiple intermediate certificates or *cross-signing*), reject any cycle, check consistency of signature cryptographic parameters and require an explicit validation time to guarantee reproducible results.
- **Strengthened identity and constraint rules**: apply `RFC 9525` (`SAN` mandatory, no `CN` fallback, strict *wildcard* rules and IPv4/IPv6 normalisation), check `EKU` consistency along the chain (including targeted usages such as `RFC 9336`), apply `NameConstraints` (`permittedSubtrees` / `excludedSubtrees`). `SCT`s (*Certificate Transparency*): see §4 bis (decisions.md §1.32).
- **Precise error diagnostics & `fail-closed`**: expose typed, unambiguous error reasons (expiry, validity window, `pathLen`, unhandled critical extension, `SAN`/`EKU`/`NameConstraints` violation, invalid signature, CRL/OCSP status), never relaxing the policy in case of ambiguity or missing revocation evidence when the policy requires it.

## 7. Implemented behaviour & documented deviations from OpenSSL

- **Key security floor (always on)**: every key of the chain must decode and be allowed by the key policy (RSA ≥ 2048 bits, P-256 / P-384, X25519 / X448, Ed25519 / Ed448, ML-DSA, SLH-DSA, ML-KEM). Otherwise the leaf fails with `X509_V_ERR_EE_KEY_TOO_SMALL` (depth 0, before chain building) and an issuer or anchor with `X509_V_ERR_CA_KEY_TOO_SMALL`. OpenSSL applies this check only with `-auth_level` ≥ 1; the RSA results match `openssl verify -auth_level 2`, removed curves (P-224, P-521, secp256k1, Brainpool) are refused whatever the level.
- **Serial numbers**: the certificate builder refuses to emit a zero or negative serial (`Error::InvalidSerialNumber`); OpenSSL emits them. Reading and path validation accept them, even with `x509_strict`, like OpenSSL 4.0 (which has no verification code for them).
- **Explicit validation time**: `VerifyParams::time` drives every time check of a verification — certificate dates, CRL windows, OCSP response freshness and the OCSP responder chain. `None` keeps OpenSSL's default (system clock, read once per verification) for compatibility; callers needing reproducible results set it. OpenSSL checks OCSP responses against the system clock even with `-attime` (deviation).
- **RFC 9336 `id-kp-documentSigning`**: exposed as `extension::oids::DOCUMENT_SIGNING` and read like any extended usage. OpenSSL 4.0 has no name and no `X509_PURPOSE` for it, so it is displayed in dotted form, refused by name in `-addext`, and satisfies no verification purpose (a leaf restricted to it fails `sslserver` / `sslclient`, passes `any`), exactly as OpenSSL; applications needing document signing check the EKU themselves.
- **`anyExtendedKeyUsage`**: never accepted in place of a specific usage (fixed, OpenSSL `xku_reject` semantics); no `VerifyParams` option, since OpenSSL offers none.
- **Bounded chain building & cycles**: depth limited by `VerifyParams::depth` (100 by default, `X509_V_ERR_CERT_CHAIN_TOO_LONG`); at most 4096 issuer candidates examined per verification (same code when exhausted; OpenSSL has no such bound); a trusted issuer already in the chain stops building with `X509_V_ERR_PATH_LOOP`, where OpenSSL walks the cycle to the depth limit (`CERT_CHAIN_TOO_LONG` at depth 101). Untrusted certificates are used at most once, as in OpenSSL, so they cannot loop.
- **Issuance key check**: `CertBuilder::sign` refuses a subject SPKI that does not decode into an allowed key (malformed, unknown algorithm, RSA < 2048 bits, removed curve); OpenSSL certifies such keys.
- **Anchors without `BasicConstraints`** (deliberate deviation from §2, mirroring OpenSSL): outside `x509_strict`, `X509_check_ca`'s "probable CA" values (v1 self-signed root, `keyUsage keyCertSign` without `basicConstraints`, `nsCertType` CA bits) are accepted for the top of the chain; intermediates always need `cA = TRUE`. With `x509_strict` every CA needs `cA = TRUE` (`X509_V_ERR_INVALID_CA`).
- **CRL versions**: v1 CRLs (no extensions) are read and applied, as in OpenSSL; extensions require v2.
