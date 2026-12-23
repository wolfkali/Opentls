/*
 * Blocks 1 and 2 of the C ABI: key pairs, public keys, signatures,
 * identities (PKCS#8 / PKCS#12), sealing keys, envelopes, password hashes
 * and password-derived keys, with their refusal paths.
 */
#include "common.h"

static const uint8_t PW[] = "a long test password";
#define PWLEN (sizeof PW - 1)

static int buf_eq(const otls_buffer *a, const otls_buffer *b) {
    return otls_buffer_len(a) == otls_buffer_len(b) &&
           memcmp(otls_buffer_data(a), otls_buffer_data(b),
                  otls_buffer_len(a)) == 0;
}

static void key_pairs(void) {
    const int profiles[] = {OTLS_PROFILE_STANDARD,
                            OTLS_PROFILE_POST_QUANTUM_HYBRID,
                            OTLS_PROFILE_SOVEREIGN_PQC};
    for (size_t i = 0; i < 3; i++) {
        otls_key_pair *k = NULL;
        CHECK_OK(otls_key_pair_generate(profiles[i], &k));
        int p = -2;
        CHECK_OK(otls_key_pair_profile(k, &p));
        CHECK(p == profiles[i]);

        /* Sign / verify, then the failure paths. */
        const uint8_t msg[] = "message";
        otls_buffer *sig = NULL;
        CHECK_OK(otls_key_pair_sign(k, msg, 7, &sig));
        int kind = 0;
        CHECK_OK(otls_envelope_kind(otls_buffer_data(sig),
                                    otls_buffer_len(sig), &kind));
        CHECK(kind == OTLS_ENVELOPE_SIGNATURE);
        otls_public_key *pk = NULL;
        CHECK_OK(otls_key_pair_public_key(k, &pk));
        CHECK_OK(otls_public_key_profile(pk, &p));
        CHECK(p == profiles[i]);
        CHECK_OK(otls_public_key_verify(pk, msg, 7, otls_buffer_data(sig),
                                        otls_buffer_len(sig)));
        CHECK_ST(otls_public_key_verify(pk, msg, 6, otls_buffer_data(sig),
                                        otls_buffer_len(sig)),
                 OTLS_ERR_BAD_SIGNATURE);
        CHECK_ST(otls_public_key_verify(pk, msg, 7, (const uint8_t *)"xx", 2),
                 OTLS_ERR_INVALID_INPUT);

        /* Public key round trips. */
        otls_buffer *pem = NULL, *der = NULL;
        CHECK_OK(otls_public_key_to_pem(pk, &pem));
        CHECK_OK(otls_public_key_to_der(pk, &der));
        otls_public_key *pk2 = NULL, *pk3 = NULL;
        CHECK_OK(otls_public_key_from_pem(otls_buffer_data(pem),
                                          otls_buffer_len(pem), &pk2));
        CHECK_OK(otls_public_key_from_der(otls_buffer_data(der),
                                          otls_buffer_len(der), &pk3));
        CHECK_OK(otls_public_key_verify(pk3, msg, 7, otls_buffer_data(sig),
                                        otls_buffer_len(sig)));

        /* Encrypted PKCS#8 export / import; wrong password refused. */
        otls_buffer *enc = NULL, *encd = NULL;
        CHECK_OK(otls_key_pair_to_encrypted_pkcs8_pem(k, PW, PWLEN, &enc));
        CHECK_OK(otls_key_pair_to_encrypted_pkcs8_der(k, PW, PWLEN, &encd));
        otls_key_pair *k2 = NULL, *k3 = NULL, *bad = NULL;
        CHECK_OK(otls_key_pair_from_pem(otls_buffer_data(enc),
                                        otls_buffer_len(enc), PW, PWLEN, &k2));
        CHECK_OK(otls_key_pair_from_encrypted_pkcs8_der(
            otls_buffer_data(encd), otls_buffer_len(encd), PW, PWLEN, &k3));
        CHECK_ST(otls_key_pair_from_pem(otls_buffer_data(enc),
                                        otls_buffer_len(enc),
                                        (const uint8_t *)"wrong", 5, &bad),
                 OTLS_ERR_DECRYPTION);
        CHECK(bad == NULL);
        otls_buffer *sig2 = NULL;
        CHECK_OK(otls_key_pair_sign(k2, msg, 7, &sig2));
        CHECK_OK(otls_public_key_verify(pk, msg, 7, otls_buffer_data(sig2),
                                        otls_buffer_len(sig2)));

        otls_buffer_free(sig2);
        otls_buffer_free(enc);
        otls_buffer_free(encd);
        otls_buffer_free(pem);
        otls_buffer_free(der);
        otls_buffer_free(sig);
        otls_public_key_free(pk);
        otls_public_key_free(pk2);
        otls_public_key_free(pk3);
        otls_key_pair_free(k);
        otls_key_pair_free(k2);
        otls_key_pair_free(k3);
    }
    otls_key_pair *k = NULL;
    CHECK_ST(otls_key_pair_generate(42, &k), OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_key_pair_generate(OTLS_PROFILE_STANDARD, NULL),
             OTLS_ERR_NULL_POINTER);
}

static void identities(const char *dir) {
    size_t n;
    uint8_t *pem = read_file(dir, "server.pem", &n);
    otls_certificate_chain *chain = NULL;
    CHECK_OK(otls_certificate_chain_from_pem(pem, n, &chain));
    free(pem);
    uint8_t *kpem = read_file(dir, "server.key", &n);
    otls_key_pair *key = NULL;
    CHECK_OK(otls_key_pair_from_pem(kpem, n, NULL, 0, &key));
    free(kpem);

    otls_identity *id = NULL;
    CHECK_OK(otls_identity_from_key_pair(chain, key, &id));
    /* A key that does not match the certificate is refused. */
    otls_key_pair *other = NULL;
    otls_identity *bad = NULL;
    CHECK_OK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &other));
    CHECK(otls_identity_from_key_pair(chain, other, &bad) != OTLS_OK);
    CHECK(bad == NULL);

    /* Identity signature verified with the certificate. */
    otls_certificate *cert = NULL;
    CHECK_OK(otls_certificate_chain_get(chain, 0, &cert));
    otls_buffer *sig = NULL;
    CHECK_OK(otls_identity_sign(id, (const uint8_t *)"data", 4, &sig));
    CHECK_OK(otls_certificate_verify(cert, (const uint8_t *)"data", 4,
                                     otls_buffer_data(sig),
                                     otls_buffer_len(sig)));
    CHECK_ST(otls_certificate_verify(cert, (const uint8_t *)"Data", 4,
                                     otls_buffer_data(sig),
                                     otls_buffer_len(sig)),
             OTLS_ERR_BAD_SIGNATURE);
    otls_public_key *pk = NULL;
    CHECK_OK(otls_certificate_public_key(cert, &pk));
    CHECK_OK(otls_public_key_verify(pk, (const uint8_t *)"data", 4,
                                    otls_buffer_data(sig),
                                    otls_buffer_len(sig)));

    /* PKCS#12 and encrypted PKCS#8 round trips. */
    otls_buffer *p12 = NULL, *p8 = NULL;
    CHECK_OK(otls_identity_to_pkcs12(id, PW, PWLEN, &p12));
    CHECK_OK(otls_identity_to_encrypted_pkcs8_pem(id, PW, PWLEN, &p8));
    otls_identity *id2 = NULL, *id3 = NULL;
    CHECK_OK(otls_identity_from_pkcs12(otls_buffer_data(p12),
                                       otls_buffer_len(p12), PW, PWLEN, &id2));
    CHECK_ST(otls_identity_from_pkcs12(otls_buffer_data(p12),
                                       otls_buffer_len(p12),
                                       (const uint8_t *)"nope", 4, &id3),
             OTLS_ERR_DECRYPTION);
    CHECK(id3 == NULL);
    otls_key_pair *k8 = NULL;
    CHECK_OK(otls_key_pair_from_pem(otls_buffer_data(p8), otls_buffer_len(p8),
                                    PW, PWLEN, &k8));

    otls_key_pair_free(k8);
    otls_identity_free(id2);
    otls_buffer_free(p12);
    otls_buffer_free(p8);
    otls_public_key_free(pk);
    otls_buffer_free(sig);
    otls_certificate_free(cert);
    otls_identity_free(id);
    otls_key_pair_free(other);
    otls_key_pair_free(key);
    otls_certificate_chain_free(chain);
}

static void sealing(void) {
    otls_sealing_key *k = NULL, *other = NULL;
    CHECK_OK(otls_sealing_key_generate(&k));
    CHECK_OK(otls_sealing_key_generate(&other));
    otls_buffer *id = NULL;
    CHECK_OK(otls_sealing_key_id(k, &id));
    CHECK(otls_buffer_len(id) == 8);

    const uint8_t pt[] = "secret payload";
    otls_buffer *env = NULL;
    CHECK_OK(otls_sealing_key_seal(k, pt, sizeof pt, (const uint8_t *)"ctx",
                                   3, &env));
    int kind = 0;
    CHECK_OK(otls_envelope_kind(otls_buffer_data(env), otls_buffer_len(env),
                                &kind));
    CHECK(kind == OTLS_ENVELOPE_SEALED);
    otls_buffer *out = NULL;
    CHECK_OK(otls_sealing_key_open(k, otls_buffer_data(env),
                                   otls_buffer_len(env),
                                   (const uint8_t *)"ctx", 3, &out));
    CHECK(otls_buffer_len(out) == sizeof pt &&
          memcmp(otls_buffer_data(out), pt, sizeof pt) == 0);
    otls_buffer_free(out);
    out = NULL;
    /* Wrong AAD, wrong key, tampered envelope. */
    CHECK_ST(otls_sealing_key_open(k, otls_buffer_data(env),
                                   otls_buffer_len(env),
                                   (const uint8_t *)"CTX", 3, &out),
             OTLS_ERR_DECRYPTION);
    CHECK_ST(otls_sealing_key_open(other, otls_buffer_data(env),
                                   otls_buffer_len(env),
                                   (const uint8_t *)"ctx", 3, &out),
             OTLS_ERR_DECRYPTION);
    size_t n = otls_buffer_len(env);
    uint8_t *t = malloc(n);
    memcpy(t, otls_buffer_data(env), n);
    t[n - 1] ^= 1;
    CHECK_ST(otls_sealing_key_open(k, t, n, (const uint8_t *)"ctx", 3, &out),
             OTLS_ERR_DECRYPTION);
    CHECK(out == NULL);
    free(t);
    /* A NULL output is refused before any work: even a valid envelope
     * (which would decrypt) or an invalid one gives NULL_POINTER. */
    CHECK_ST(otls_sealing_key_open(k, otls_buffer_data(env),
                                   otls_buffer_len(env),
                                   (const uint8_t *)"ctx", 3, NULL),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_sealing_key_open(k, (const uint8_t *)"junk", 4, NULL, 0,
                                   NULL),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_envelope_kind((const uint8_t *)"junk", 4, &kind),
             OTLS_ERR_INVALID_INPUT);

    /* Protected export. */
    otls_buffer *prot = NULL;
    CHECK_OK(otls_sealing_key_to_protected(k, PW, PWLEN, &prot));
    CHECK_OK(otls_envelope_kind(otls_buffer_data(prot), otls_buffer_len(prot),
                                &kind));
    CHECK(kind == OTLS_ENVELOPE_PROTECTED_KEY);
    otls_sealing_key *k2 = NULL, *bad = NULL;
    CHECK_OK(otls_sealing_key_from_protected(
        otls_buffer_data(prot), otls_buffer_len(prot), PW, PWLEN, &k2));
    CHECK_ST(otls_sealing_key_from_protected(otls_buffer_data(prot),
                                             otls_buffer_len(prot),
                                             (const uint8_t *)"x", 1, &bad),
             OTLS_ERR_DECRYPTION);
    otls_buffer *id2 = NULL;
    CHECK_OK(otls_sealing_key_id(k2, &id2));
    CHECK(buf_eq(id, id2));
    CHECK_OK(otls_sealing_key_open(k2, otls_buffer_data(env),
                                   otls_buffer_len(env),
                                   (const uint8_t *)"ctx", 3, &out));
    otls_buffer_free(out);

    /* Password-derived keys: same inputs, same key. */
    const uint8_t salt[] = "0123456789abcdef";
    otls_sealing_key *d1 = NULL, *d2 = NULL, *d3 = NULL;
    CHECK_OK(otls_password_kdf_derive(OTLS_PROFILE_STANDARD, PW, PWLEN, salt,
                                      16, &d1));
    CHECK_OK(otls_password_kdf_derive(OTLS_PROFILE_STANDARD, PW, PWLEN, salt,
                                      16, &d2));
    otls_buffer *i1 = NULL, *i2 = NULL;
    CHECK_OK(otls_sealing_key_id(d1, &i1));
    CHECK_OK(otls_sealing_key_id(d2, &i2));
    CHECK(buf_eq(i1, i2));
    CHECK(otls_password_kdf_derive(OTLS_PROFILE_STANDARD, PW, PWLEN, salt, 8,
                                   &d3) == OTLS_ERR_INVALID_INPUT);

    otls_buffer_free(i1);
    otls_buffer_free(i2);
    otls_sealing_key_free(d1);
    otls_sealing_key_free(d2);
    otls_buffer_free(id2);
    otls_sealing_key_free(k2);
    otls_buffer_free(prot);
    otls_buffer_free(env);
    otls_buffer_free(id);
    otls_sealing_key_free(other);
    otls_sealing_key_free(k);
}

static void passwords(void) {
    otls_buffer *h = NULL;
    CHECK_OK(otls_password_hash(PW, PWLEN, &h));
    int kind = 0;
    CHECK_OK(otls_envelope_kind(otls_buffer_data(h), otls_buffer_len(h),
                                &kind));
    CHECK(kind == OTLS_ENVELOPE_PASSWORD_HASH);
    CHECK_OK(otls_password_verify(otls_buffer_data(h), otls_buffer_len(h), PW,
                                  PWLEN));
    CHECK_ST(otls_password_verify(otls_buffer_data(h), otls_buffer_len(h),
                                  (const uint8_t *)"guess", 5),
             OTLS_ERR_DECRYPTION);
    otls_buffer_free(h);
}

static void names(void) {
    otls_buffer *b = NULL;
    CHECK_OK(otls_protocol_version_name(0x0304, &b));
    CHECK(strcmp((const char *)otls_buffer_data(b), "TLSv1.3") == 0);
    otls_buffer_free(b);
    CHECK_OK(otls_cipher_suite_name(0x1302, &b));
    CHECK(strcmp((const char *)otls_buffer_data(b), "TLS_AES_256_GCM_SHA384") ==
          0);
    otls_buffer_free(b);
    CHECK_OK(otls_key_exchange_group_name(0x11EC, &b));
    CHECK(strcmp((const char *)otls_buffer_data(b), "X25519MLKEM768") == 0);
    otls_buffer_free(b);
    b = NULL;
    CHECK_ST(otls_protocol_version_name(0x0300, &b), OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_cipher_suite_name(0x0005, &b), OTLS_ERR_INVALID_INPUT);
    CHECK(b == NULL);
}

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    key_pairs();
    identities(argv[1]);
    sealing();
    passwords();
    names();
    return finish("test_keys");
}
