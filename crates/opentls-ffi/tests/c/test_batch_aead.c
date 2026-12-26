/*
 * Batch API of the C ABI (decisions.md §1.38): AEAD keys, batch sealing and
 * opening with mixed algorithms and per-item failures, batch hashing, and
 * the refusal paths (NULL, overlapping buffers, bad lengths).
 */
#include "common.h"

#define N 21

/* RFC 8439 section 2.8.2 test vector (ChaCha20-Poly1305). */
static void chacha_vector(void) {
    static const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a,
        0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95,
        0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f};
    static const uint8_t nonce[12] = {0x07, 0x00, 0x00, 0x00, 0x40, 0x41,
                                      0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
    static const uint8_t aad[12] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1,
                                    0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
    static const uint8_t tag_expected[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91};
    const char *pt =
        "Ladies and Gentlemen of the class of '99: If I could offer you only "
        "one tip for the future, sunscreen would be it.";
    size_t len = strlen(pt);
    uint8_t buf[256];
    memcpy(buf, pt, len);
    otls_aead_key *k = NULL;
    CHECK_OK(otls_aead_key_new(OTLS_AEAD_CHACHA20_POLY1305, key, 32, &k));
    uint8_t tag[16];
    otls_aead_item item = {k, nonce, aad, 12, buf, len, tag, -1};
    CHECK_OK(otls_aead_seal_many(&item, 1));
    CHECK(item.status == OTLS_OK);
    CHECK(memcmp(tag, tag_expected, 16) == 0);
    CHECK(buf[0] == 0xd3 && buf[1] == 0x1a);
    CHECK_OK(otls_aead_open_many(&item, 1));
    CHECK(memcmp(buf, pt, len) == 0);
    otls_aead_key_free(k);
}

static void mixed_batch(void) {
    const int algs[3] = {OTLS_AEAD_AES_128_GCM, OTLS_AEAD_AES_256_GCM,
                         OTLS_AEAD_CHACHA20_POLY1305};
    const size_t klen[3] = {16, 32, 32};
    uint8_t keybytes[32];
    otls_aead_key *keys[3];
    for (int a = 0; a < 3; a++) {
        memset(keybytes, a + 1, sizeof keybytes);
        CHECK_OK(otls_aead_key_new(algs[a], keybytes, klen[a], &keys[a]));
    }
    static uint8_t pts[N][600], bufs[N][600], nonces[N][12], tags[N][16];
    otls_aead_item items[N];
    for (int i = 0; i < N; i++) {
        size_t len = (size_t)i * 29;
        for (size_t j = 0; j < len; j++)
            pts[i][j] = (uint8_t)(i * 7 + j);
        memcpy(bufs[i], pts[i], len);
        memset(nonces[i], i, 12);
        items[i] = (otls_aead_item){keys[i % 3], nonces[i], (const uint8_t *)"hdr",
                                    3, bufs[i], len, tags[i], -1};
    }
    CHECK_OK(otls_aead_seal_many(items, N));
    for (int i = 0; i < N; i++) {
        CHECK(items[i].status == OTLS_OK);
        /* Same bytes as a batch of one. */
        uint8_t one[600], t1[16];
        memcpy(one, pts[i], items[i].len);
        otls_aead_item it = {keys[i % 3], nonces[i], (const uint8_t *)"hdr", 3,
                             one, items[i].len, t1, -1};
        CHECK_OK(otls_aead_seal_many(&it, 1));
        CHECK(memcmp(one, bufs[i], items[i].len) == 0);
        CHECK(memcmp(t1, tags[i], 16) == 0);
    }
    /* Two forged items fail alone and keep their ciphertext. */
    tags[4][0] ^= 1;
    tags[11][15] ^= 1;
    uint8_t ct11[600];
    memcpy(ct11, bufs[11], items[11].len);
    CHECK_ST(otls_aead_open_many(items, N), OTLS_ERR_DECRYPTION);
    for (int i = 0; i < N; i++) {
        if (i == 4 || i == 11) {
            CHECK(items[i].status == OTLS_ERR_DECRYPTION);
        } else {
            CHECK(items[i].status == OTLS_OK);
            CHECK(memcmp(bufs[i], pts[i], items[i].len) == 0);
        }
    }
    CHECK(memcmp(bufs[11], ct11, items[11].len) == 0);

    /* Refusals: NULL array, NULL nonce, overlapping buffers. */
    CHECK_ST(otls_aead_seal_many(NULL, 3), OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_aead_seal_many(NULL, 0));
    otls_aead_item two[2] = {items[1], items[2]};
    two[1].nonce = NULL;
    CHECK_ST(otls_aead_seal_many(two, 2), OTLS_ERR_NULL_POINTER);
    two[1] = items[2];
    two[1].buf = two[0].buf + 1;
    CHECK_ST(otls_aead_seal_many(two, 2), OTLS_ERR_INVALID_INPUT);
    two[1] = items[2];
    two[1].tag = two[0].buf;
    CHECK_ST(otls_aead_seal_many(two, 2), OTLS_ERR_INVALID_INPUT);
    two[1] = items[2];
    two[1].buf = (uint8_t *)&two[0];
    two[1].len = 8;
    CHECK_ST(otls_aead_seal_many(two, 2), OTLS_ERR_INVALID_INPUT);
    otls_aead_key *bad = NULL;
    CHECK_ST(otls_aead_key_new(OTLS_AEAD_AES_256_GCM, keybytes, 16, &bad),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_aead_key_new(99, keybytes, 16, &bad), OTLS_ERR_INVALID_INPUT);
    CHECK(bad == NULL);
    for (int a = 0; a < 3; a++)
        otls_aead_key_free(keys[a]);
    otls_aead_key_free(NULL);
}

static void hashing(void) {
    static const uint8_t abc_sha256[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
        0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
        0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    otls_hash_input msgs[10];
    static uint8_t data[10][300];
    for (int i = 0; i < 10; i++) {
        memset(data[i], i, sizeof data[i]);
        msgs[i] = (otls_hash_input){data[i], (size_t)i * 30};
    }
    msgs[3] = (otls_hash_input){(const uint8_t *)"abc", 3};
    msgs[0] = (otls_hash_input){NULL, 0};
    uint8_t out[10 * 64];
    CHECK_OK(otls_hash_many(OTLS_HASH_SHA256, msgs, 10, 32, out, 320));
    CHECK(memcmp(out + 3 * 32, abc_sha256, 32) == 0);
    for (int alg = OTLS_HASH_SHA256; alg <= OTLS_HASH_SHAKE256; alg++) {
        size_t ol = alg == OTLS_HASH_SHA384 || alg == OTLS_HASH_SHA3_384 ? 48
                    : alg == OTLS_HASH_SHA512 || alg == OTLS_HASH_SHA3_512 ? 64
                    : 32;
        CHECK_OK(otls_hash_many(alg, msgs, 10, ol, out, 10 * ol));
        /* Message i alone gives digest i. */
        uint8_t one[64];
        CHECK_OK(otls_hash_many(alg, &msgs[7], 1, ol, one, ol));
        CHECK(memcmp(one, out + 7 * ol, ol) == 0);
    }
    CHECK_ST(otls_hash_many(OTLS_HASH_SHA256, msgs, 10, 31, out, 310),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_hash_many(OTLS_HASH_SHA256, msgs, 10, 32, out, 300),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_hash_many(42, msgs, 10, 32, out, 320), OTLS_ERR_INVALID_INPUT);
    /* Output over a message: refused. */
    CHECK_ST(otls_hash_many(OTLS_HASH_SHA256, &msgs[5], 1, 32, data[5], 32),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_hash_many(OTLS_HASH_SHA256, NULL, 0, 32, NULL, 0));
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc < 2)
        return 2;
    chacha_vector();
    mixed_batch();
    hashing();
    return finish("test_batch_aead");
}
