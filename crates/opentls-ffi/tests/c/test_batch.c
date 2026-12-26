/*
 * Batch signature verification (otls_verify_many, section 1.38): Ed25519,
 * ML-DSA and ECDSA items mixed, all valid, one invalid at every position,
 * malformed envelopes, argument errors (NULL arrays and keys, count above
 * OTLS_MAX_BATCH, verdicts overlapping an input).
 */
#include "common.h"

#define N 24
#define NKEYS 4

/* PKCS#8 Ed25519 private key with a fixed seed. */
static otls_key_pair *ed25519_key(uint8_t seed) {
    uint8_t der[48] = {0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                       0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
    memset(der + 16, seed, 32);
    otls_key_pair *k = NULL;
    CHECK_OK(otls_key_pair_from_pkcs8_der(der, sizeof der, &k));
    return k;
}

int main(int argc, char **argv) {
    if (argc < 2 || argv[1] == NULL)
        return 2;
    otls_key_pair *keys[NKEYS] = {ed25519_key(1), ed25519_key(2), NULL, NULL};
    CHECK_OK(otls_key_pair_generate(OTLS_PROFILE_POST_QUANTUM_HYBRID, &keys[2]));
    CHECK_OK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &keys[3]));
    otls_public_key *pks[NKEYS];
    for (int k = 0; k < NKEYS; k++)
        CHECK_OK(otls_key_pair_public_key(keys[k], &pks[k]));

    uint8_t msgs[N][8];
    otls_buffer *sigs[N];
    const otls_public_key *item_keys[N];
    const uint8_t *data[N];
    size_t data_lens[N];
    const uint8_t *sig_ptrs[N];
    size_t sig_lens[N];
    int verdicts[N];
    for (int i = 0; i < N; i++) {
        memset(msgs[i], i, sizeof msgs[i]);
        CHECK_OK(otls_key_pair_sign(keys[i % NKEYS], msgs[i], sizeof msgs[i],
                                    &sigs[i]));
        item_keys[i] = pks[i % NKEYS];
        data[i] = msgs[i];
        data_lens[i] = sizeof msgs[i];
        sig_ptrs[i] = otls_buffer_data(sigs[i]);
        sig_lens[i] = otls_buffer_len(sigs[i]);
    }

    /* All valid. */
    CHECK_OK(otls_verify_many(item_keys, data, data_lens, sig_ptrs, sig_lens,
                              N, verdicts));
    for (int i = 0; i < N; i++)
        CHECK(verdicts[i] == OTLS_OK);

    /* One invalid item at every position: only its verdict fails. */
    for (int bad = 0; bad < N; bad++) {
        data_lens[bad] = 7;
        CHECK_ST(otls_verify_many(item_keys, data, data_lens, sig_ptrs,
                                  sig_lens, N, verdicts),
                 OTLS_ERR_BAD_SIGNATURE);
        for (int i = 0; i < N; i++)
            CHECK(verdicts[i] == (i == bad ? OTLS_ERR_BAD_SIGNATURE : OTLS_OK));
        data_lens[bad] = sizeof msgs[bad];
    }

    /* Wrong key (algorithm mismatch) and malformed envelope bytes. */
    item_keys[1] = pks[2];
    sig_lens[5] = 3;
    CHECK_ST(otls_verify_many(item_keys, data, data_lens, sig_ptrs, sig_lens, N,
                              verdicts),
             OTLS_ERR_BAD_SIGNATURE);
    CHECK(verdicts[1] == OTLS_ERR_BAD_SIGNATURE);
    CHECK(verdicts[5] == OTLS_ERR_INVALID_INPUT);
    CHECK(verdicts[0] == OTLS_OK && verdicts[N - 1] == OTLS_OK);
    item_keys[1] = pks[1];
    sig_lens[5] = otls_buffer_len(sigs[5]);

    /* Empty batch: NULL arrays accepted. */
    CHECK_OK(otls_verify_many(NULL, NULL, NULL, NULL, NULL, 0, NULL));

    /* Argument errors leave the verdicts untouched. */
    for (int i = 0; i < N; i++)
        verdicts[i] = -7;
    CHECK_ST(otls_verify_many(NULL, data, data_lens, sig_ptrs, sig_lens, N,
                              verdicts),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_verify_many(item_keys, data, data_lens, sig_ptrs, sig_lens, N,
                              NULL),
             OTLS_ERR_NULL_POINTER);
    item_keys[3] = NULL;
    CHECK_ST(otls_verify_many(item_keys, data, data_lens, sig_ptrs, sig_lens, N,
                              verdicts),
             OTLS_ERR_NULL_POINTER);
    item_keys[3] = pks[3];
    data[4] = NULL;
    CHECK_ST(otls_verify_many(item_keys, data, data_lens, sig_ptrs, sig_lens, N,
                              verdicts),
             OTLS_ERR_NULL_POINTER);
    data[4] = msgs[4];
    CHECK_ST(otls_verify_many(item_keys, data, data_lens, sig_ptrs, sig_lens,
                              OTLS_MAX_BATCH + 1, verdicts),
             OTLS_ERR_INVALID_INPUT);
    /* verdicts over the data lengths array. */
    CHECK_ST(otls_verify_many(item_keys, data, data_lens, sig_ptrs, sig_lens, 2,
                              (int *)(void *)data_lens),
             OTLS_ERR_INVALID_INPUT);
    for (int i = 0; i < N; i++)
        CHECK(verdicts[i] == -7);

    for (int i = 0; i < N; i++)
        otls_buffer_free(sigs[i]);
    for (int k = 0; k < NKEYS; k++) {
        otls_public_key_free(pks[k]);
        otls_key_pair_free(keys[k]);
    }
    return finish("test_batch");
}
