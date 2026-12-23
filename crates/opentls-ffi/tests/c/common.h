/*
 * Shared helpers of the opentls-ffi C tests (scripts/opentls-ffi-tests.sh).
 * Each test takes the test PKI directory (examples/gen_test_pki.rs) as
 * argv[1] and exits with 0 on success.
 */
#ifndef OTLS_TEST_COMMON_H
#define OTLS_TEST_COMMON_H

#include "opentls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                       \
    do {                                                                  \
        if (!(cond)) {                                                    \
            fprintf(stderr, "%s:%d: CHECK failed: %s (last error: %s)\n", \
                    __FILE__, __LINE__, #cond, otls_last_error_message()); \
            failures++;                                                   \
        }                                                                 \
    } while (0)

/* Status `st` must equal `want`. */
#define CHECK_ST(st, want)                                                  \
    do {                                                                    \
        otls_status got_ = (st);                                            \
        if (got_ != (want)) {                                               \
            fprintf(stderr, "%s:%d: %s returned %d, expected %d (%s)\n",    \
                    __FILE__, __LINE__, #st, got_, (int)(want),             \
                    otls_last_error_message());                             \
            failures++;                                                     \
        }                                                                   \
    } while (0)

#define CHECK_OK(st) CHECK_ST(st, OTLS_OK)

/* Whole content of `dir/name`, NUL-terminated; exits on failure. */
static inline uint8_t *read_file(const char *dir, const char *name, size_t *len) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        exit(2);
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)n + 1);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        perror(path);
        exit(2);
    }
    buf[n] = 0;
    fclose(f);
    *len = (size_t)n;
    return buf;
}

/* Identity from `dir/<cert>` and `dir/<key>` (unencrypted). */
static inline otls_identity *load_identity(const char *dir, const char *cert,
                                    const char *key) {
    size_t cl, kl;
    uint8_t *c = read_file(dir, cert, &cl);
    uint8_t *k = read_file(dir, key, &kl);
    otls_identity *id = NULL;
    CHECK_OK(otls_identity_from_pem(c, cl, k, kl, &id));
    free(c);
    free(k);
    return id;
}

/* Trust store made of `dir/<name>`. */
static inline otls_trust_store *load_store(const char *dir, const char *name) {
    size_t n;
    uint8_t *pem = read_file(dir, name, &n);
    otls_trust_store *s = NULL;
    CHECK_OK(otls_trust_store_new(&s));
    size_t added = 0;
    CHECK_OK(otls_trust_store_add_pem(s, pem, n, &added));
    CHECK(added == 1);
    free(pem);
    return s;
}

static inline int finish(const char *name) {
    if (failures) {
        fprintf(stderr, "%s: %d failure(s)\n", name, failures);
        return 1;
    }
    printf("%s: ok\n", name);
    return 0;
}

#endif
