/*
 * Additions of decisions.md §1.35 to blocks 1 and 2 of the C ABI: key
 * encapsulation (ML-KEM, HQC, Classic McEliece), FN-DSA raw keys (official
 * Falcon round-3 KAT key), composite ML-DSA keys and certificates (RFC
 * 10073 Appendix E), hash-based certificates verified only (RFC 9802
 * examples, generated XMSS chain), with their refusal paths. The vectors
 * are read from the source tree (the script runs from its root).
 */
#include "common.h"

static const uint8_t PW[] = "a long test password";
#define PWLEN (sizeof PW - 1)

/* 2027-01-15, inside the validity of every vendored certificate. */
static const int64_t AT = 1800000000;

static int buf_eq(const otls_buffer *a, const otls_buffer *b) {
    return otls_buffer_len(a) == otls_buffer_len(b) &&
           memcmp(otls_buffer_data(a), otls_buffer_data(b),
                  otls_buffer_len(a)) == 0;
}

/* Encapsulates with `ek`, decapsulates with `dk`: same secret. */
static void kem_pair(const otls_decapsulation_key *dk,
                     const otls_encapsulation_key *ek) {
    otls_buffer *ct = NULL, *ss = NULL, *back = NULL;
    CHECK_OK(otls_encapsulation_key_encapsulate(ek, &ct, &ss));
    CHECK(otls_buffer_len(ss) == 32);
    CHECK_OK(otls_decapsulation_key_decapsulate(dk, otls_buffer_data(ct),
                                                otls_buffer_len(ct), &back));
    CHECK(buf_eq(ss, back));
    /* Wrong size: refused; NULL output: refused before any work. */
    otls_buffer *bad = NULL;
    CHECK_ST(otls_decapsulation_key_decapsulate(
                 dk, otls_buffer_data(ct), otls_buffer_len(ct) - 1, &bad),
             OTLS_ERR_INVALID_INPUT);
    CHECK(bad == NULL);
    CHECK_ST(otls_decapsulation_key_decapsulate(dk, otls_buffer_data(ct),
                                                otls_buffer_len(ct), NULL),
             OTLS_ERR_NULL_POINTER);
    otls_buffer_free(ct);
    otls_buffer_free(ss);
    otls_buffer_free(back);
}

static void kem(void) {
    /* Profile: ML-KEM-768. */
    otls_decapsulation_key *dk = NULL;
    CHECK_OK(otls_decapsulation_key_generate(OTLS_PROFILE_STANDARD, &dk));
    int alg = 0;
    CHECK_OK(otls_decapsulation_key_algorithm(dk, &alg));
    CHECK(alg == OTLS_KEM_ML_KEM_768);
    otls_decapsulation_key_free(dk);
    CHECK_OK(otls_decapsulation_key_generate(OTLS_PROFILE_SOVEREIGN_PQC, &dk));
    CHECK_OK(otls_decapsulation_key_algorithm(dk, &alg));
    CHECK(alg == OTLS_KEM_ML_KEM_1024);
    otls_decapsulation_key_free(dk);

    const int algs[] = {OTLS_KEM_ML_KEM_512, OTLS_KEM_HQC_1, OTLS_KEM_HQC_5,
                        OTLS_KEM_MCELIECE_348864F};
    for (size_t i = 0; i < sizeof algs / sizeof algs[0]; i++) {
        dk = NULL;
        CHECK_OK(otls_decapsulation_key_generate_with(algs[i], &dk));
        CHECK_OK(otls_decapsulation_key_algorithm(dk, &alg));
        CHECK(alg == algs[i]);
        otls_encapsulation_key *ek = NULL;
        CHECK_OK(otls_decapsulation_key_encapsulation_key(dk, &ek));
        CHECK_OK(otls_encapsulation_key_algorithm(ek, &alg));
        CHECK(alg == algs[i]);
        kem_pair(dk, ek);

        /* Public key round trip through its raw encoding. */
        otls_buffer *raw = NULL;
        CHECK_OK(otls_encapsulation_key_to_bytes(ek, &raw));
        otls_encapsulation_key *ek2 = NULL;
        CHECK_OK(otls_encapsulation_key_from_bytes(
            algs[i], otls_buffer_data(raw), otls_buffer_len(raw), &ek2));
        kem_pair(dk, ek2);
        otls_encapsulation_key *bad_ek = NULL;
        CHECK_ST(otls_encapsulation_key_from_bytes(algs[i],
                                                   otls_buffer_data(raw),
                                                   otls_buffer_len(raw) - 1,
                                                   &bad_ek),
                 OTLS_ERR_INVALID_INPUT);
        CHECK(bad_ek == NULL);

        /* Protected export (the only one), wrong password, tampering. */
        otls_buffer *prot = NULL;
        CHECK_OK(otls_decapsulation_key_to_protected(dk, PW, PWLEN, &prot));
        int kind = 0;
        CHECK_OK(otls_envelope_kind(otls_buffer_data(prot),
                                    otls_buffer_len(prot), &kind));
        CHECK(kind == OTLS_ENVELOPE_PROTECTED_KEM_KEY);
        otls_decapsulation_key *dk2 = NULL, *bad = NULL;
        CHECK_OK(otls_decapsulation_key_from_protected(
            otls_buffer_data(prot), otls_buffer_len(prot), PW, PWLEN, &dk2));
        kem_pair(dk2, ek);
        CHECK_ST(otls_decapsulation_key_from_protected(
                     otls_buffer_data(prot), otls_buffer_len(prot),
                     (const uint8_t *)"wrong", 5, &bad),
                 OTLS_ERR_DECRYPTION);
        CHECK(bad == NULL);
        uint8_t *copy = malloc(otls_buffer_len(prot));
        memcpy(copy, otls_buffer_data(prot), otls_buffer_len(prot));
        copy[otls_buffer_len(prot) - 1] ^= 1;
        CHECK_ST(otls_decapsulation_key_from_protected(
                     copy, otls_buffer_len(prot), PW, PWLEN, &bad),
                 OTLS_ERR_DECRYPTION);
        free(copy);
        otls_buffer *none = NULL;
        CHECK_ST(otls_decapsulation_key_to_protected(dk, PW, 0, &none),
                 OTLS_ERR_INVALID_INPUT);
        CHECK(none == NULL);

        otls_buffer_free(prot);
        otls_buffer_free(raw);
        otls_decapsulation_key_free(dk2);
        otls_encapsulation_key_free(ek2);
        otls_encapsulation_key_free(ek);
        otls_decapsulation_key_free(dk);
    }

    /* Names; unknown algorithm values. */
    otls_buffer *name = NULL;
    CHECK_OK(otls_kem_algorithm_name(OTLS_KEM_HQC_3, &name));
    CHECK(strcmp((const char *)otls_buffer_data(name), "HQC-3") == 0);
    otls_buffer_free(name);
    CHECK_OK(otls_kem_algorithm_name(OTLS_KEM_MCELIECE_8192128F, &name));
    CHECK(strcmp((const char *)otls_buffer_data(name), "mceliece8192128f") == 0);
    otls_buffer_free(name);
    name = NULL;
    CHECK_ST(otls_kem_algorithm_name(0, &name), OTLS_ERR_INVALID_INPUT);
    CHECK(name == NULL);
    dk = NULL;
    CHECK_ST(otls_decapsulation_key_generate_with(17, &dk),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_decapsulation_key_generate(42, &dk), OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_decapsulation_key_from_bytes(OTLS_KEM_HQC_1,
                                               (const uint8_t *)"short", 5,
                                               &dk),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_decapsulation_key_generate_with(OTLS_KEM_HQC_1, NULL),
             OTLS_ERR_NULL_POINTER);
    CHECK(dk == NULL);
    /* PKCS#8 import is ML-KEM only: an ECDSA key is refused. */
    otls_key_pair *ec = NULL;
    CHECK_OK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &ec));
    otls_buffer *pem = NULL;
    CHECK_OK(otls_key_pair_to_encrypted_pkcs8_pem(ec, PW, PWLEN, &pem));
    CHECK_ST(otls_decapsulation_key_from_pem(otls_buffer_data(pem),
                                             otls_buffer_len(pem), PW, PWLEN,
                                             &dk),
             OTLS_ERR_INVALID_INPUT);
    CHECK(dk == NULL);
    otls_buffer_free(pem);
    otls_key_pair_free(ec);
    otls_decapsulation_key_free(NULL);
    otls_encapsulation_key_free(NULL);
}

/* Value of `name = <hex>` in the first block of a Falcon .rsp file. */
static uint8_t *kat_hex(const char *text, const char *name, size_t *len) {
    char key[32];
    snprintf(key, sizeof key, "\n%s = ", name);
    const char *p = strstr(text, key);
    if (!p) {
        fprintf(stderr, "no %s in the KAT file\n", name);
        exit(2);
    }
    p += strlen(key);
    size_t n = strcspn(p, "\r\n") / 2;
    uint8_t *out = malloc(n);
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        sscanf(p + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    *len = n;
    return out;
}

static void fn_dsa(void) {
    size_t n;
    uint8_t *text = read_file("crates/crypto-core/tests/data/fndsa",
                              "falcon512-KAT-subset.rsp", &n);
    size_t pkl, skl;
    uint8_t *pk = kat_hex((const char *)text, "pk", &pkl);
    uint8_t *sk = kat_hex((const char *)text, "sk", &skl);
    free(text);

    otls_key_pair *k = NULL;
    CHECK_OK(otls_key_pair_from_raw_private_key(sk, skl, &k));
    int p = 0;
    CHECK_OK(otls_key_pair_profile(k, &p));
    CHECK(p == OTLS_PROFILE_UNKNOWN);
    otls_public_key *pub = NULL, *from_raw = NULL;
    CHECK_OK(otls_key_pair_public_key(k, &pub));
    CHECK_OK(otls_public_key_from_raw(pk, pkl, &from_raw));
    otls_buffer *raw = NULL;
    CHECK_OK(otls_public_key_to_raw(pub, &raw));
    CHECK(otls_buffer_len(raw) == pkl &&
          memcmp(otls_buffer_data(raw), pk, pkl) == 0);
    otls_buffer_free(raw);

    const uint8_t msg[] = "firmware";
    otls_buffer *sig = NULL;
    CHECK_OK(otls_key_pair_sign(k, msg, 8, &sig));
    /* Envelope code 0x0115 (FN-DSA-512), 666-byte value. */
    CHECK(otls_buffer_data(sig)[6] == 0x01 && otls_buffer_data(sig)[7] == 0x15);
    otls_buffer *value = NULL;
    CHECK_OK(otls_signature_raw_value(otls_buffer_data(sig),
                                      otls_buffer_len(sig), &value));
    CHECK(otls_buffer_len(value) == 666);
    CHECK_OK(otls_public_key_verify(from_raw, msg, 8, otls_buffer_data(sig),
                                    otls_buffer_len(sig)));
    CHECK_ST(otls_public_key_verify(from_raw, msg, 7, otls_buffer_data(sig),
                                    otls_buffer_len(sig)),
             OTLS_ERR_BAD_SIGNATURE);
    /* Re-wrapped value: same envelope. */
    otls_buffer *rewrapped = NULL;
    CHECK_OK(otls_signature_from_raw(from_raw, otls_buffer_data(value),
                                     otls_buffer_len(value), &rewrapped));
    CHECK(buf_eq(sig, rewrapped));

    /* No DER, no PEM, no export. */
    otls_buffer *out = NULL;
    CHECK_ST(otls_public_key_to_pem(pub, &out), OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_key_pair_to_encrypted_pkcs8_pem(k, PW, PWLEN, &out),
             OTLS_ERR_INVALID_INPUT);
    CHECK(out == NULL);
    /* Malformed raw keys. */
    otls_key_pair *bad = NULL;
    CHECK_ST(otls_key_pair_from_raw_private_key(sk, skl - 1, &bad),
             OTLS_ERR_INVALID_INPUT);
    sk[0] ^= 0x03;
    CHECK_ST(otls_key_pair_from_raw_private_key(sk, skl, &bad),
             OTLS_ERR_INVALID_INPUT);
    CHECK(bad == NULL);
    otls_public_key *badp = NULL;
    CHECK_ST(otls_public_key_from_raw(pk, 10, &badp), OTLS_ERR_INVALID_INPUT);
    CHECK(badp == NULL);
    /* An ECDSA key has no raw form: NULL. */
    otls_key_pair *ec = NULL;
    otls_public_key *ecp = NULL;
    CHECK_OK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &ec));
    CHECK_OK(otls_key_pair_public_key(ec, &ecp));
    raw = (otls_buffer *)1;
    CHECK_OK(otls_public_key_to_raw(ecp, &raw));
    CHECK(raw == NULL);
    CHECK_ST(otls_public_key_to_raw(ecp, NULL), OTLS_ERR_NULL_POINTER);
    /* An FN-DSA signature checked with the ECDSA key: other algorithm. */
    CHECK_ST(otls_public_key_verify(ecp, msg, 8, otls_buffer_data(sig),
                                    otls_buffer_len(sig)),
             OTLS_ERR_BAD_SIGNATURE);
    CHECK_ST(otls_signature_raw_value((const uint8_t *)"xx", 2, &out),
             OTLS_ERR_INVALID_INPUT);

    otls_public_key_free(ecp);
    otls_key_pair_free(ec);
    otls_buffer_free(rewrapped);
    otls_buffer_free(value);
    otls_buffer_free(sig);
    otls_public_key_free(from_raw);
    otls_public_key_free(pub);
    otls_key_pair_free(k);
    free(pk);
    free(sk);
}

/* PEM block of `label` around one base64 line (64-character lines). */
static char *pem_of(const char *label, const char *b64, size_t len) {
    size_t cap = len + len / 64 + 128;
    char *out = malloc(cap);
    size_t o = (size_t)snprintf(out, cap, "-----BEGIN %s-----\n", label);
    for (size_t i = 0; i < len; i += 64) {
        size_t chunk = len - i < 64 ? len - i : 64;
        memcpy(out + o, b64 + i, chunk);
        o += chunk;
        out[o++] = '\n';
    }
    snprintf(out + o, cap - o, "-----END %s-----\n", label);
    return out;
}

/* Base64 value of `field = ` after `from` in the composite vectors. */
static const char *field(const char *from, const char *name, size_t *len) {
    char key[32];
    snprintf(key, sizeof key, "\n%s = ", name);
    const char *p = strstr(from, key);
    if (!p) {
        fprintf(stderr, "no %s in the composite vectors\n", name);
        exit(2);
    }
    p += strlen(key);
    *len = strcspn(p, "\r\n");
    return p;
}

static void composite(void) {
    size_t n;
    uint8_t *text = read_file("crates/pki-x509/tests/data/composite_mldsa_rfc10073",
                              "vectors.txt", &n);
    /* Two variants: ML-DSA-65 + ECDSA P-256 and ML-DSA-87 + Ed448. */
    const char *ids[] = {"id-MLDSA65-ECDSA-P256-SHA512",
                         "id-MLDSA87-Ed448-SHAKE256"};
    for (size_t i = 0; i < 2; i++) {
        const char *rec = strstr((const char *)text, ids[i]);
        CHECK(rec != NULL);
        if (!rec)
            continue;
        size_t cl, kl;
        const char *c64 = field(rec, "x5c", &cl);
        const char *k64 = field(rec, "sk_pkcs8", &kl);
        char *cert_pem = pem_of("CERTIFICATE", c64, cl);
        char *key_pem = pem_of("PRIVATE KEY", k64, kl);

        otls_certificate *cert = NULL;
        CHECK_OK(otls_certificate_from_pem((const uint8_t *)cert_pem,
                                           strlen(cert_pem), &cert));
        otls_key_pair *k = NULL;
        CHECK_OK(otls_key_pair_from_pem((const uint8_t *)key_pem,
                                        strlen(key_pem), NULL, 0, &k));
        int p = 0;
        CHECK_OK(otls_key_pair_profile(k, &p));
        CHECK(p == OTLS_PROFILE_UNKNOWN);
        const uint8_t msg[] = "composite";
        otls_buffer *sig = NULL;
        CHECK_OK(otls_key_pair_sign(k, msg, 9, &sig));
        CHECK(otls_buffer_data(sig)[6] == 0x01 &&
              otls_buffer_data(sig)[7] == (i == 0 ? 0x1F : 0x23));
        CHECK_OK(otls_certificate_verify(cert, msg, 9, otls_buffer_data(sig),
                                         otls_buffer_len(sig)));
        CHECK_ST(otls_certificate_verify(cert, msg, 8, otls_buffer_data(sig),
                                         otls_buffer_len(sig)),
                 OTLS_ERR_BAD_SIGNATURE);
        /* Self-signed: a chain of one with itself as the anchor. */
        otls_trust_store *store = NULL;
        CHECK_OK(otls_trust_store_new(&store));
        CHECK_OK(otls_trust_store_add_certificate(store, cert));
        otls_certificate_chain *chain = NULL;
        CHECK_OK(otls_certificate_chain_from_pem((const uint8_t *)cert_pem,
                                                 strlen(cert_pem), &chain));
        otls_verified_chain *v = NULL;
        CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_ANY,
                                               NULL, &AT, &v));
        otls_verified_chain_free(v);
        otls_certificate_chain_free(chain);
        otls_trust_store_free(store);
        otls_buffer_free(sig);
        otls_key_pair_free(k);
        otls_certificate_free(cert);
        free(cert_pem);
        free(key_pem);
    }
    free(text);
}

/* (header length, content length) of the DER TLV at `b`. */
static void tlv(const uint8_t *b, size_t *hl, size_t *cl) {
    if (b[1] < 0x80) {
        *hl = 2;
        *cl = b[1];
        return;
    }
    size_t k = b[1] & 0x7F, len = 0;
    for (size_t i = 0; i < k; i++)
        len = (len << 8) | b[2 + i];
    *hl = 2 + k;
    *cl = len;
}

static void hash_based(void) {
    const char *files[] = {"rfc9802-hss.pem", "rfc9802-xmss.pem",
                           "rfc9802-xmssmt.pem"};
    const uint8_t codes[] = {0x26, 0x27, 0x28};
    for (size_t i = 0; i < 3; i++) {
        size_t n;
        uint8_t *pem = read_file("crates/pki-x509/tests/data/hbs", files[i], &n);
        otls_certificate *cert = NULL;
        CHECK_OK(otls_certificate_from_pem(pem, n, &cert));
        otls_public_key *pk = NULL;
        CHECK_OK(otls_certificate_public_key(cert, &pk));
        /* tbsCertificate and signatureValue of the certificate. */
        otls_buffer *der = NULL;
        CHECK_OK(otls_certificate_to_der(cert, &der));
        const uint8_t *d = otls_buffer_data(der);
        size_t h, l, th, tl, ah, al, bh, bl;
        tlv(d, &h, &l);
        const uint8_t *tbs = d + h;
        tlv(tbs, &th, &tl);
        const uint8_t *alg = tbs + th + tl;
        tlv(alg, &ah, &al);
        const uint8_t *bits = alg + ah + al;
        tlv(bits, &bh, &bl);
        otls_buffer *sig = NULL;
        CHECK_OK(otls_signature_from_raw(pk, bits + bh + 1, bl - 1, &sig));
        CHECK(otls_buffer_data(sig)[7] == codes[i]);
        CHECK_OK(otls_public_key_verify(pk, tbs, th + tl, otls_buffer_data(sig),
                                        otls_buffer_len(sig)));
        CHECK_ST(otls_public_key_verify(pk, tbs, th + tl - 1,
                                        otls_buffer_data(sig),
                                        otls_buffer_len(sig)),
                 OTLS_ERR_BAD_SIGNATURE);
        CHECK_OK(otls_certificate_verify(cert, tbs, th + tl,
                                         otls_buffer_data(sig),
                                         otls_buffer_len(sig)));
        /* Chain of one, anchored on itself. */
        otls_trust_store *store = NULL;
        CHECK_OK(otls_trust_store_new(&store));
        CHECK_OK(otls_trust_store_add_certificate(store, cert));
        otls_certificate_chain *chain = NULL;
        CHECK_OK(otls_certificate_chain_from_pem(pem, n, &chain));
        otls_verified_chain *v = NULL;
        CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_ANY,
                                               NULL, &AT, &v));
        otls_verified_chain_free(v);
        otls_certificate_chain_free(chain);
        otls_trust_store_free(store);
        otls_buffer_free(sig);
        otls_buffer_free(der);
        otls_public_key_free(pk);
        otls_certificate_free(cert);
        free(pem);
    }

    /* XMSS CA -> EC leaf, for a server name. */
    size_t cn, ln;
    uint8_t *ca = read_file("crates/pki-x509/tests/data/hbs", "xmss-ca.pem", &cn);
    uint8_t *leaf =
        read_file("crates/pki-x509/tests/data/hbs", "xmss-leaf.pem", &ln);
    otls_trust_store *store = NULL;
    CHECK_OK(otls_trust_store_new(&store));
    CHECK_OK(otls_trust_store_add_pem(store, ca, cn, NULL));
    otls_certificate_chain *chain = NULL;
    CHECK_OK(otls_certificate_chain_from_pem(leaf, ln, &chain));
    otls_verified_chain *v = NULL;
    CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_SERVER,
                                           "leaf.example", &AT, &v));
    size_t len = 0;
    CHECK_OK(otls_verified_chain_len(v, &len));
    CHECK(len == 2);
    otls_verified_chain_free(v);
    v = NULL;
    CHECK_ST(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_SERVER,
                                           "other.example", &AT, &v),
             OTLS_ERR_CERTIFICATE);
    CHECK(v == NULL);
    otls_certificate_chain_free(chain);
    otls_trust_store_free(store);
    free(ca);
    free(leaf);
}

/* Composite key generation outside the profiles (decisions.md §1.36). */
static void composite_generate(void) {
    const int algs[] = {OTLS_COMPOSITE_MLDSA44_ED25519,
                        OTLS_COMPOSITE_MLDSA65_ECDSA_P256,
                        OTLS_COMPOSITE_MLDSA87_ED448};
    const char *names[] = {"MLDSA44-Ed25519-SHA512", "MLDSA65-ECDSA-P256-SHA512",
                           "MLDSA87-Ed448-SHAKE256"};
    static const uint8_t msg[] = "composite";
    for (size_t i = 0; i < sizeof algs / sizeof algs[0]; i++) {
        otls_buffer *name = NULL;
        CHECK_OK(otls_composite_algorithm_name(algs[i], &name));
        CHECK(otls_buffer_len(name) == strlen(names[i]) &&
              memcmp(otls_buffer_data(name), names[i], strlen(names[i])) == 0);
        otls_buffer_free(name);
        otls_key_pair *kp = NULL;
        CHECK_OK(otls_key_pair_generate_composite(algs[i], &kp));
        int v = -1;
        CHECK_OK(otls_key_pair_composite_algorithm(kp, &v));
        CHECK(v == algs[i]);
        CHECK_OK(otls_key_pair_profile(kp, &v));
        CHECK(v == OTLS_PROFILE_UNKNOWN);
        otls_public_key *pk = NULL;
        CHECK_OK(otls_key_pair_public_key(kp, &pk));
        CHECK_OK(otls_public_key_composite_algorithm(pk, &v));
        CHECK(v == algs[i]);
        otls_buffer *sig = NULL;
        CHECK_OK(otls_key_pair_sign(kp, msg, sizeof msg - 1, &sig));
        CHECK_OK(otls_public_key_verify(pk, msg, sizeof msg - 1,
                                        otls_buffer_data(sig),
                                        otls_buffer_len(sig)));
        /* Encrypted PKCS#8 export and import: same public key. */
        otls_buffer *der = NULL;
        CHECK_OK(otls_key_pair_to_encrypted_pkcs8_der(kp, PW, PWLEN, &der));
        otls_key_pair *back = NULL;
        CHECK_OK(otls_key_pair_from_encrypted_pkcs8_der(
            otls_buffer_data(der), otls_buffer_len(der), PW, PWLEN, &back));
        CHECK_OK(otls_key_pair_composite_algorithm(back, &v));
        CHECK(v == algs[i]);
        otls_public_key *pk2 = NULL;
        CHECK_OK(otls_key_pair_public_key(back, &pk2));
        CHECK_OK(otls_public_key_verify(pk2, msg, sizeof msg - 1,
                                        otls_buffer_data(sig),
                                        otls_buffer_len(sig)));
        otls_public_key_free(pk2);
        otls_key_pair_free(back);
        otls_buffer_free(der);
        otls_buffer_free(sig);
        otls_public_key_free(pk);
        otls_key_pair_free(kp);
    }
    /* Profile key: not composite. */
    otls_key_pair *kp = NULL;
    CHECK_OK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &kp));
    int v = -1;
    CHECK_OK(otls_key_pair_composite_algorithm(kp, &v));
    CHECK(v == OTLS_COMPOSITE_UNKNOWN);
    otls_key_pair_free(kp);
    /* Refusals. */
    otls_key_pair *none = NULL;
    CHECK_ST(otls_key_pair_generate_composite(0, &none), OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_key_pair_generate_composite(16, &none),
             OTLS_ERR_INVALID_INPUT);
    CHECK(none == NULL);
    CHECK_ST(otls_key_pair_generate_composite(OTLS_COMPOSITE_MLDSA44_ED25519,
                                              NULL),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_key_pair_composite_algorithm(NULL, &v), OTLS_ERR_NULL_POINTER);
    otls_buffer *name = NULL;
    CHECK_ST(otls_composite_algorithm_name(99, &name), OTLS_ERR_INVALID_INPUT);
    CHECK(name == NULL);
}

int main(int argc, char **argv) {
    /* argv[1]: the test PKI, unused (the vectors come from the source
     * tree). */
    (void)argv;
    if (argc < 2)
        return 2;
    kem();
    fn_dsa();
    composite();
    composite_generate();
    hash_based();
    return finish("test_pqc");
}
