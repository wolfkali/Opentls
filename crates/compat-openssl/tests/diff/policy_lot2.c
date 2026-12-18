/*
 * Batch 2 (EVP_CIPHER): policy refusals and intended OpenTLS deviations,
 * run only with OpenTLS (output compared with policy_lot2.expected).
 *
 * - proscribed ciphers or ciphers outside the base: NULL + explicit text;
 * - AEAD decryption: tag set before the ciphertext, a single Update,
 *   no plaintext byte written if the tag is wrong;
 * - short tags, encryption without a key or IV, custom wrap IV, copy
 *   during encryption: refused;
 * - GCM-SIV: full round trip (OpenSSL 4.0.3 does not allow it).
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static void errs(const char *tag)
{
    const char *file, *func, *data;
    int line, flags;
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(&file, &line, &func, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
}

static void hex(const char *label, const unsigned char *b, int n)
{
    printf("%s=", label);
    for (int i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

static unsigned char KEY[32], IV[16], PT[64], AAD[16];

/*
 * Refused constructor: unusable object (never NULL, which would mean
 * "no encryption" for PEM_write_bio_PrivateKey), refused at
 * initialisation with the policy text.
 */
#define REFUSED(f)                                                                              \
    do {                                                                                        \
        const EVP_CIPHER *c_ = f();                                                             \
        EVP_CIPHER_CTX *x_ = EVP_CIPHER_CTX_new();                                              \
        printf(#f "()=%s ", c_ == NULL ? "NULL" : "non-NULL");                                  \
        errs(#f);                                                                               \
        printf("  init=%d ", EVP_EncryptInit_ex2(x_, c_, KEY, IV, NULL));                       \
        errs("init");                                                                           \
        EVP_CIPHER_CTX_free(x_);                                                                \
    } while (0)

static void section_refused(void)
{
    static const char *names[] = {"AES-128-CBC", "des-ede3-cbc", "RC4", "aes-256-ecb", "ChaCha20",
                                  "AES-128-CTR", "aes-128-ccm", "AES-256-OCB", "aes-128-xts",
                                  "BF-CBC", "CAMELLIA-256-CBC", "ARIA-128-GCM", "SM4-GCM",
                                  "SEED-CBC", "IDEA-CBC", "CAST5-CBC", "RC2-CBC", "RC5-CBC",
                                  "AES-128-CBC-HMAC-SHA256", "NULL", NULL};

    printf("== refused fetch\n");
    for (int i = 0; names[i] != NULL; i++) {
        printf("fetch(%s)=%s ", names[i],
               EVP_CIPHER_fetch(NULL, names[i], NULL) == NULL ? "NULL" : "non-NULL");
        errs("fetch");
        printf("byname(%s)=%s ", names[i],
               EVP_get_cipherbyname(names[i]) == NULL ? "NULL" : "non-NULL");
        errs("byname");
    }
    printf("== refused constructors\n");
    REFUSED(EVP_aes_128_cbc);
    REFUSED(EVP_aes_256_ecb);
    REFUSED(EVP_aes_128_ctr);
    REFUSED(EVP_aes_256_cfb128);
    REFUSED(EVP_aes_128_ofb);
    REFUSED(EVP_aes_256_xts);
    REFUSED(EVP_aes_128_ccm);
    REFUSED(EVP_aes_256_ocb);
    REFUSED(EVP_aes_128_cbc_hmac_sha1);
    REFUSED(EVP_aes_256_cbc_hmac_sha256);
    REFUSED(EVP_aria_256_gcm);
    REFUSED(EVP_bf_cbc);
    REFUSED(EVP_camellia_128_cbc);
    REFUSED(EVP_cast5_cbc);
    REFUSED(EVP_chacha20);
    REFUSED(EVP_des_cbc);
    REFUSED(EVP_des_ede3_cbc);
    REFUSED(EVP_des_ede3_wrap);
    REFUSED(EVP_desx_cbc);
    REFUSED(EVP_enc_null);
    REFUSED(EVP_idea_cbc);
    REFUSED(EVP_rc2_cbc);
    REFUSED(EVP_rc4);
    REFUSED(EVP_rc4_hmac_md5);
    REFUSED(EVP_rc5_32_12_16_cbc);
    REFUSED(EVP_seed_cbc);
}

/* Encrypts PT[0..n] (16-byte AAD) and returns the tag. */
static int seal(const EVP_CIPHER *c, int n, unsigned char *ct, unsigned char *tag)
{
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int ol, ok;

    ok = EVP_EncryptInit_ex2(x, c, KEY, IV, NULL) && EVP_EncryptUpdate(x, NULL, &ol, AAD, 16) &&
         (n == 0 || EVP_EncryptUpdate(x, ct, &ol, PT, n)) && EVP_EncryptFinal_ex(x, ct + n, &ol) &&
         EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    errs("seal");
    EVP_CIPHER_CTX_free(x);
    return ok;
}

static void section_decrypt_rule(void)
{
    static const char *names[] = {"AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305",
                                  "AES-128-GCM-SIV", "AES-192-GCM-SIV", "AES-256-GCM-SIV", NULL};

    printf("== decrypt rule\n");
    for (int k = 0; names[k] != NULL; k++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, names[k], NULL);
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        unsigned char ct[64], tag[16], out[64];
        int ol = -1, r;

        printf("-- %s\n", names[k]);
        printf("seal=%d\n", seal(c, 40, ct, tag));
        hex("ct", ct, 40);
        hex("tag", tag, 16);

        /* Accepted form: tag, AAD, a single Update, Final. */
        EVP_DecryptInit_ex2(x, c, KEY, IV, NULL);
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
        EVP_DecryptUpdate(x, NULL, &ol, AAD, 16);
        r = EVP_DecryptUpdate(x, out, &ol, ct, 40);
        printf("open upd=%d ol=%d same=%d", r, ol, memcmp(out, PT, 40) == 0);
        printf(" final=%d\n", EVP_DecryptFinal_ex(x, out + 40, &ol));
        errs("open");

        /* Tag set after the ciphertext: refusal, nothing is written. */
        memset(out, 0xEE, sizeof(out));
        EVP_DecryptInit_ex2(x, NULL, KEY, IV, NULL);
        EVP_DecryptUpdate(x, NULL, &ol, AAD, 16);
        r = EVP_DecryptUpdate(x, out, &ol, ct, 40);
        printf("tag after data: upd=%d ol=%d untouched=%d\n", r, ol, out[0] == 0xEE && out[39] == 0xEE);
        errs("late tag");

        /* Two data Updates: the second is refused. */
        EVP_DecryptInit_ex2(x, NULL, KEY, IV, NULL);
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
        EVP_DecryptUpdate(x, NULL, &ol, AAD, 16);
        r = EVP_DecryptUpdate(x, out, &ol, ct, 20);
        printf("chunked: first=%d ol=%d", r, ol);
        r = EVP_DecryptUpdate(x, out + 20, &ol, ct + 20, 20);
        printf(" second=%d ol=%d", r, ol);
        printf(" final=%d\n", EVP_DecryptFinal_ex(x, out, &ol));
        errs("chunked");

        /* Wrong tag: Update fails, no byte written, Final 0. */
        memset(out, 0xEE, sizeof(out));
        tag[3] ^= 1;
        EVP_DecryptInit_ex2(x, NULL, KEY, IV, NULL);
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
        EVP_DecryptUpdate(x, NULL, &ol, AAD, 16);
        r = EVP_DecryptUpdate(x, out, &ol, ct, 40);
        printf("bad tag: upd=%d ol=%d untouched=%d", r, ol, out[0] == 0xEE && out[39] == 0xEE);
        printf(" final=%d\n", EVP_DecryptFinal_ex(x, out, &ol));
        errs("bad tag");
        tag[3] ^= 1;

        /* Modified AAD. */
        EVP_DecryptInit_ex2(x, NULL, KEY, IV, NULL);
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
        EVP_DecryptUpdate(x, NULL, &ol, AAD, 15);
        r = EVP_DecryptUpdate(x, out, &ol, ct, 40);
        printf("bad aad: upd=%d ol=%d\n", r, ol);
        errs("bad aad");

        /* Empty message: checked in Final. */
        seal(c, 0, ct, tag);
        EVP_DecryptInit_ex2(x, NULL, KEY, IV, NULL);
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
        EVP_DecryptUpdate(x, NULL, &ol, AAD, 16);
        printf("empty: final=%d", EVP_DecryptFinal_ex(x, out, &ol));
        tag[0] ^= 1;
        EVP_DecryptInit_ex2(x, NULL, KEY, IV, NULL);
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
        EVP_DecryptUpdate(x, NULL, &ol, AAD, 16);
        printf(" bad=%d\n", EVP_DecryptFinal_ex(x, out, &ol));
        errs("empty");

        /* Short tags on decryption. */
        for (int tl = 4; tl <= 16; tl += 4) {
            EVP_DecryptInit_ex2(x, NULL, KEY, IV, NULL);
            printf("settag(%d)=%d ", tl, EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, tl, tag));
            errs("short");
        }

        /* Encryption without a key, then without an IV. */
        EVP_CIPHER_CTX_reset(x);
        EVP_EncryptInit_ex2(x, c, NULL, IV, NULL);
        printf("no key: upd=%d ", EVP_EncryptUpdate(x, out, &ol, PT, 8));
        errs("nokey");
        EVP_CIPHER_CTX_reset(x);
        EVP_EncryptInit_ex2(x, c, KEY, NULL, NULL);
        printf("no iv: upd=%d", EVP_EncryptUpdate(x, out, &ol, PT, 8));
        printf(" final=%d ", EVP_EncryptFinal_ex(x, out, &ol));
        errs("noiv");

        /* Tag before Final (ChaCha: OpenSSL returns a value). */
        EVP_EncryptInit_ex2(x, c, KEY, IV, NULL);
        EVP_EncryptUpdate(x, out, &ol, PT, 8);
        printf("tag before final=%d ", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag));
        errs("early tag");

        /* Copy in the middle of a streaming encryption. */
        {
            EVP_CIPHER_CTX *y = EVP_CIPHER_CTX_new();

            printf("copy mid-stream=%d ", EVP_CIPHER_CTX_copy(y, x));
            errs("copy");
            EVP_CIPHER_CTX_free(y);
        }
        EVP_CIPHER_CTX_free(x);
        EVP_CIPHER_free(c);
    }
}

static void section_misc(void)
{
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    unsigned char buf[32];

    printf("== misc\n");
    printf("wrap custom iv=%d ", EVP_EncryptInit_ex2(x, EVP_aes_128_wrap(), KEY, IV, NULL));
    errs("wrap iv");
    EVP_EncryptInit_ex2(x, EVP_aes_128_gcm(), KEY, IV, NULL);
    printf("gcm TLS1_AAD=%d ", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_TLS1_AAD, 13, buf));
    errs("tls");
    printf("gcm SET_IV_FIXED=%d ", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IV_FIXED, 4, buf));
    errs("tls");
    EVP_EncryptInit_ex2(x, EVP_CIPHER_fetch(NULL, "AES-128-GCM-SIV", NULL), NULL, NULL, NULL);
    printf("siv setivlen(16)=%d ", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, 16, NULL));
    errs("siv iv");
    EVP_CIPHER_CTX_free(x);
}

int main(void)
{
    for (int i = 0; i < 32; i++)
        KEY[i] = (unsigned char)(i + 1);
    for (int i = 0; i < 16; i++)
        IV[i] = (unsigned char)(0x30 + i);
    for (int i = 0; i < 64; i++)
        PT[i] = (unsigned char)(i * 9);
    for (int i = 0; i < 16; i++)
        AAD[i] = (unsigned char)(0x80 | i);
    section_refused();
    section_decrypt_rule();
    section_misc();
    return 0;
}
