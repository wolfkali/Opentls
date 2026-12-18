/*
 * Differential test of compat-openssl batch 2 (EVP_CIPHER): same binary run
 * with the OpenSSL 4.0 libcrypto and with OpenTLS's, outputs compared byte
 * for byte (scripts/compat-openssl-diff.sh).
 *
 * Covers only the common behaviour. The intended deviations (AEAD
 * decryption in a single Update with the tag set beforehand, refusal
 * without a key or IV, short tags, GCM-SIV) are checked by policy_lot2.c.
 */
#include <openssl/core_names.h>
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
        printf(" {%s|data=%s|text=%d}", buf, data, (flags & ERR_TXT_STRING) != 0);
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

static unsigned char KEY[32], IV[128], PT[1100], AAD[300];

static void fill(void)
{
    for (int i = 0; i < 32; i++)
        KEY[i] = (unsigned char)(i * 13 + 7);
    for (int i = 0; i < 128; i++)
        IV[i] = (unsigned char)(0xa0 ^ (i * 5));
    for (int i = 0; i < 1100; i++)
        PT[i] = (unsigned char)(i * 7 + (i >> 3));
    for (int i = 0; i < 300; i++)
        AAD[i] = (unsigned char)(i * 3 + 1);
}

/* ------------------------------------------------------------------ */

static void name_cb(const char *name, void *arg)
{
    (void)arg;
    printf(" <%s>", name);
}

static void show(const char *tag, const EVP_CIPHER *c)
{
    if (c == NULL) {
        printf("%s NULL ", tag);
        errs("show");
        return;
    }
    printf("%s name=%s desc=%s nid=%d type=%d bs=%d kl=%d ivl=%d mode=%x flags=%lx names:",
           tag, EVP_CIPHER_get0_name(c), EVP_CIPHER_get0_description(c),
           EVP_CIPHER_get_nid(c), EVP_CIPHER_get_type(c), EVP_CIPHER_get_block_size(c),
           EVP_CIPHER_get_key_length(c), EVP_CIPHER_get_iv_length(c), EVP_CIPHER_get_mode(c),
           EVP_CIPHER_get_flags(c));
    printf(" r=%d\n", EVP_CIPHER_names_do_all(c, name_cb, NULL));
}

static const char *FETCH[] = {
    "AES-128-GCM", "aes-256-gcm", "id-aes128-GCM", "2.16.840.1.101.3.4.1.46",
    "ChaCha20-Poly1305", "chacha20-poly1305", "AES-128-GCM-SIV", "aes-256-gcm-siv",
    "aes-192-gcm-siv", "AES-128-WRAP", "id-aes256-wrap", "AES128-WRAP", "aes-128-wrap-pad",
    "AES256-WRAP-PAD", "2.16.840.1.101.3.4.1.48", NULL};

static void section_objects(void)
{
    char t[96];

    printf("== objects\n");
    for (int i = 0; FETCH[i] != NULL; i++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, FETCH[i], NULL);

        snprintf(t, sizeof(t), "fetch(%s)", FETCH[i]);
        show(t, c);
        printf("  is_a: %d %d %d %d\n", EVP_CIPHER_is_a(c, FETCH[i]),
               EVP_CIPHER_is_a(c, "AES-128-GCM"), EVP_CIPHER_is_a(c, "aes-128-wrap"),
               EVP_CIPHER_is_a(c, "SHA2-256"));
        printf("  up_ref=%d\n", EVP_CIPHER_up_ref(c));
        EVP_CIPHER_free(c);
        EVP_CIPHER_free(c);
        snprintf(t, sizeof(t), "byname(%s)", FETCH[i]);
        show(t, EVP_get_cipherbyname(FETCH[i]));
    }
    show("EVP_aes_128_gcm", EVP_aes_128_gcm());
    show("EVP_aes_256_gcm", EVP_aes_256_gcm());
    show("EVP_chacha20_poly1305", EVP_chacha20_poly1305());
    show("EVP_aes_128_wrap", EVP_aes_128_wrap());
    show("EVP_aes_256_wrap", EVP_aes_256_wrap());
    show("EVP_aes_128_wrap_pad", EVP_aes_128_wrap_pad());
    show("EVP_aes_256_wrap_pad", EVP_aes_256_wrap_pad());
    printf("legacy is_a: %d %d\n", EVP_CIPHER_is_a(EVP_aes_128_gcm(), "AES-128-GCM"),
           EVP_CIPHER_is_a(EVP_aes_128_gcm(), "id-aes128-GCM"));
    show("fetch(FOO)", EVP_CIPHER_fetch(NULL, "FOO", NULL));
    show("fetch(NULL name)", EVP_CIPHER_fetch(NULL, NULL, "provider=default"));
    show("byname(FOO)", EVP_get_cipherbyname("FOO"));
    show("byname(NULL)", EVP_get_cipherbyname(NULL));
    /* The other accessors (name, description, sizes) dereference NULL
     * in OpenSSL: not tested. */
    printf("null getters: %d %lx\n", EVP_CIPHER_get_nid(NULL), EVP_CIPHER_get_flags(NULL));
}

/* ------------------------------------------------------------------ */

/* Encrypts with splits: AAD in chunks of `as`, plaintext in `ps`. */
static int seal(const EVP_CIPHER *c, int ivlen, const unsigned char *key, int aadlen, int as,
                int ptlen, int ps, unsigned char *ct, unsigned char *tag)
{
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int ol, tot = 0, r = 1;

    r &= EVP_EncryptInit_ex2(x, c, NULL, NULL, NULL);
    if (ivlen != 12)
        r &= EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, ivlen, NULL) == 1;
    r &= EVP_EncryptInit_ex2(x, NULL, key, IV, NULL);
    for (int at = 0; at < aadlen; at += as) {
        int n = aadlen - at < as ? aadlen - at : as;
        r &= EVP_EncryptUpdate(x, NULL, &ol, AAD + at, n);
        r &= ol == n;
    }
    for (int at = 0; at < ptlen; at += ps) {
        int n = ptlen - at < ps ? ptlen - at : ps;
        r &= EVP_EncryptUpdate(x, ct + tot, &ol, PT + at, n);
        tot += ol;
    }
    r &= EVP_EncryptFinal_ex(x, ct + tot, &ol);
    r &= ol == 0;
    r &= EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    r &= tot == ptlen;
    EVP_CIPHER_CTX_free(x);
    return r;
}

/* Decrypts in a single Update, tag set beforehand (form accepted by
 * both libraries). */
static void open_once(const EVP_CIPHER *c, int ivlen, const unsigned char *key, int aadlen,
                      const unsigned char *ct, int ctlen, const unsigned char *tag, int taglen)
{
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    unsigned char out[1200];
    int ol = -1, ol2 = -1, r1, r2, r3;

    EVP_DecryptInit_ex2(x, c, NULL, NULL, NULL);
    if (ivlen != 12)
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, ivlen, NULL);
    EVP_DecryptInit_ex2(x, NULL, key, IV, NULL);
    r1 = EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, taglen, (void *)tag);
    r2 = EVP_DecryptUpdate(x, NULL, &ol, AAD, aadlen);
    r3 = ctlen > 0 ? EVP_DecryptUpdate(x, out, &ol, ct, ctlen) : 1;
    printf("  open settag=%d aad=%d upd=%d ol=%d final=%d", r1, r2, r3, ctlen > 0 ? ol : 0,
           EVP_DecryptFinal_ex(x, out + (ctlen > 0 ? ol : 0), &ol2));
    printf(" ol2=%d same=%d\n", ol2, ctlen == 0 || memcmp(out, PT, (size_t)ctlen) == 0);
    errs("open");
    EVP_CIPHER_CTX_free(x);
}

static void section_aead(void)
{
    static const char *names[] = {"AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", NULL};
    static const int lens[][2] = {{0, 0}, {0, 1}, {5, 0}, {13, 47}, {16, 16},
                                  {20, 64}, {1, 255}, {300, 1100}};
    static const int splits[][2] = {{1, 1}, {7, 13}, {16, 16}, {1000, 1000}};
    unsigned char ct[1200], tag[16], ref[1200], reftag[16];

    printf("== aead\n");
    for (int k = 0; names[k] != NULL; k++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, names[k], NULL);
        int is_gcm = strncmp(names[k], "AES", 3) == 0;
        static const int ivs[] = {12, 1, 8, 13, 16, 64, 128};
        int nivs = is_gcm ? 7 : 1;

        for (int v = 0; v < nivs; v++) {
            for (size_t l = 0; l < sizeof(lens) / sizeof(lens[0]); l++) {
                int aadlen = lens[l][0], ptlen = lens[l][1];

                if (!seal(c, ivs[v], KEY, aadlen, 1000, ptlen, 1000, ref, reftag))
                    printf("seal failed\n");
                printf("%s iv=%d aad=%d pt=%d\n", names[k], ivs[v], aadlen, ptlen);
                hex("  ct", ref, ptlen > 64 ? 64 : ptlen);
                hex("  tag", reftag, 16);
                for (size_t s = 0; s < sizeof(splits) / sizeof(splits[0]); s++) {
                    int ok = seal(c, ivs[v], KEY, aadlen, splits[s][0], ptlen, splits[s][1], ct,
                                  tag);
                    printf("  split(%d,%d) ok=%d same=%d\n", splits[s][0], splits[s][1], ok,
                           memcmp(ct, ref, (size_t)ptlen) == 0 && memcmp(tag, reftag, 16) == 0);
                }
                open_once(c, ivs[v], KEY, aadlen, ref, ptlen, reftag, 16);
                if (is_gcm)
                    open_once(c, ivs[v], KEY, aadlen, ref, ptlen, reftag, 12);
            }
        }
        /* Tag truncated on encryption. */
        {
            EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
            int ol;

            EVP_EncryptInit_ex2(x, c, KEY, IV, NULL);
            EVP_EncryptUpdate(x, ct, &ol, PT, 33);
            /* ChaCha20-Poly1305: OpenSSL returns a tag before Final
             * (intended deviation, policy_lot2.c). */
            if (is_gcm) {
                printf("gettag before final=%d\n",
                       EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag));
                errs("gtbf");
            }
            EVP_EncryptFinal_ex(x, ct + 33, &ol);
            for (int tl = 0; tl <= 17; tl++) {
                memset(tag, 0, 16);
                printf("gettag(%d)=%d ", tl, EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, tl, tag));
                hex("tag", tag, 16);
                errs("gt");
            }
            {
                OSSL_PARAM p[2];
                unsigned char t2[16];
                size_t v = 0;

                p[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, t2, 16);
                p[1] = OSSL_PARAM_construct_end();
                printf("get_params(tag)=%d", EVP_CIPHER_CTX_get_params(x, p));
                printf(" same=%d\n", memcmp(t2, tag, 16) == 0);
                p[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, &v);
                printf("taglen=%d %zu", EVP_CIPHER_CTX_get_params(x, p), v);
                p[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_IVLEN, &v);
                printf(" ivlen=%d %zu", EVP_CIPHER_CTX_get_params(x, p), v);
                p[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_KEYLEN, &v);
                printf(" keylen=%d %zu\n", EVP_CIPHER_CTX_get_params(x, p), v);
                errs("params");
            }
            printf("upd after final=%d\n", EVP_EncryptUpdate(x, ct, &ol, PT, 3));
            errs("uaf");
            EVP_CIPHER_CTX_free(x);
        }
        /* AAD after the data, empty update, null input. */
        {
            EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
            int ol = -1;

            EVP_EncryptInit_ex2(x, c, KEY, IV, NULL);
            printf("aad NULL,0=%d", EVP_EncryptUpdate(x, NULL, &ol, NULL, 0));
            printf(" ol=%d", ol);
            printf("\n");
            errs("aadnull");
            printf("data=%d", EVP_EncryptUpdate(x, ct, &ol, PT, 17));
            printf(" ol=%d", ol);
            printf(" empty=%d", EVP_EncryptUpdate(x, ct, &ol, PT, 0));
            printf(" ol=%d", ol);
            printf(" late aad=%d\n", EVP_EncryptUpdate(x, NULL, &ol, AAD, 4));
            errs("late");
            EVP_CIPHER_CTX_free(x);
        }
        EVP_CIPHER_free(c);
    }
}

/* ------------------------------------------------------------------ */

static void section_ctrl(void)
{
    static const char *names[] = {"AES-128-GCM", "ChaCha20-Poly1305", "AES-128-GCM-SIV",
                                  "AES-128-WRAP", "AES-256-WRAP-PAD", NULL};

    printf("== ctrl\n");
    for (int k = 0; names[k] != NULL; k++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, names[k], NULL);
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(), *y;
        int r, il = -5, ol = -9;
        unsigned char kbuf[32];

        printf("-- %s\n", names[k]);
        r = EVP_EncryptInit_ex2(x, c, KEY, NULL, NULL);
        printf("init=%d tag=%d iv=%d key=%d bs=%d nid=%d enc=%d\n", r,
               EVP_CIPHER_CTX_get_tag_length(x), EVP_CIPHER_CTX_get_iv_length(x),
               EVP_CIPHER_CTX_get_key_length(x), EVP_CIPHER_CTX_get_block_size(x),
               EVP_CIPHER_CTX_get_nid(x), EVP_CIPHER_CTX_is_encrypting(x));
        printf("same cipher=%d\n", EVP_CIPHER_CTX_get0_cipher(x) == c);
        r = EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GET_IVLEN, 0, &il);
        printf("GET_IVLEN=%d il=%d\n", r, il);
        errs("getivlen");
        printf("IV_GEN=%d RAND_KEY=%d INIT=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_IV_GEN, 0, kbuf),
               EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_RAND_KEY, 0, kbuf), EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_INIT, 0, NULL));
        errs("misc");
        printf("ctrl(0x999)=%d\n", EVP_CIPHER_CTX_ctrl(x, 0x999, 0, NULL));
        errs("unknown");
        printf("set_key_length(own)=%d", EVP_CIPHER_CTX_set_key_length(x, EVP_CIPHER_get_key_length(c)));
        printf(" (24)=%d\n", EVP_CIPHER_CTX_set_key_length(x, 24));
        errs("kl");
        printf("set_padding=%d %d\n", EVP_CIPHER_CTX_set_padding(x, 0), EVP_CIPHER_CTX_set_padding(x, 1));
        printf("decrypt on enc=%d", EVP_DecryptUpdate(x, kbuf, &ol, PT, 16));
        printf(" ol=%d\n", ol);
        errs("wrongdir");
        printf("inl -1=%d", EVP_EncryptUpdate(x, kbuf, &ol, PT, -1));
        printf(" ol=%d\n", ol);
        errs("neg");
        printf("outl NULL=%d\n", EVP_EncryptUpdate(x, kbuf, NULL, PT, 16));
        errs("outl");
        printf("final outl NULL=%d\n", EVP_EncryptFinal_ex(x, kbuf, NULL));
        errs("foutl");
        printf("decrypt final on enc=%d\n", EVP_DecryptFinal_ex(x, kbuf, &ol));
        errs("dfe");
        y = EVP_CIPHER_CTX_new();
        printf("copy=%d nid=%d\n", EVP_CIPHER_CTX_copy(y, x), EVP_CIPHER_CTX_get_nid(y));
        EVP_CIPHER_CTX_free(y);
        y = EVP_CIPHER_CTX_dup(x);
        printf("dup nid=%d\n", EVP_CIPHER_CTX_get_nid(y));
        EVP_CIPHER_CTX_free(y);
        errs("copy");
        EVP_CIPHER_CTX_set_flags(x, 0x5);
        printf("flags=%d", EVP_CIPHER_CTX_test_flags(x, 0xff));
        EVP_CIPHER_CTX_clear_flags(x, 0x1);
        printf(" %d\n", EVP_CIPHER_CTX_test_flags(x, 0xff));
        EVP_CIPHER_CTX_set_app_data(x, (void *)x);
        printf("app_data=%d\n", EVP_CIPHER_CTX_get_app_data(x) == (void *)x);
        printf("reset=%d nid=%d iv=%d\n", EVP_CIPHER_CTX_reset(x), EVP_CIPHER_CTX_get_nid(x),
               EVP_CIPHER_CTX_get_iv_length(x));
        EVP_CIPHER_CTX_free(x);
        EVP_CIPHER_free(c);
    }
    /* IV and tags: values accepted by both libraries. */
    {
        EVP_CIPHER *g = EVP_CIPHER_fetch(NULL, "AES-128-GCM", NULL);
        EVP_CIPHER *ch = EVP_CIPHER_fetch(NULL, "ChaCha20-Poly1305", NULL);
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        static const int ivs[] = {-1, 0, 1, 12, 13, 128};
        unsigned char tag[16] = {0};

        for (int i = 0; i < 6; i++) {
            EVP_EncryptInit_ex2(x, g, NULL, NULL, NULL);
            printf("gcm setivlen(%d)=%d", ivs[i], EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, ivs[i], NULL));
            printf(" ivl=%d\n", EVP_CIPHER_CTX_get_iv_length(x));
            errs("ivl");
            EVP_EncryptInit_ex2(x, ch, NULL, NULL, NULL);
            printf("chacha setivlen(%d)=%d", ivs[i], EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, ivs[i], NULL));
            printf(" ivl=%d\n", EVP_CIPHER_CTX_get_iv_length(x));
            errs("ivl");
        }
        EVP_EncryptInit_ex2(x, g, KEY, IV, NULL);
        printf("gcm setivlen after key=%d ivl=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, 16, NULL),
               EVP_CIPHER_CTX_get_iv_length(x));
        static const int tls[] = {0, 12, 16, 17};
        for (int i = 0; i < 4; i++) {
            EVP_DecryptInit_ex2(x, g, KEY, IV, NULL);
            printf("gcm settag(%d)=%d", tls[i], EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, tls[i], tag));
            printf(" taglen=%d\n", EVP_CIPHER_CTX_get_tag_length(x));
            errs("st");
            /* ChaCha20-Poly1305: truncated tag refused by OpenTLS. */
            if (tls[i] == 12)
                continue;
            EVP_DecryptInit_ex2(x, ch, KEY, IV, NULL);
            printf("chacha settag(%d)=%d", tls[i], EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, tls[i], tag));
            printf(" taglen=%d\n", EVP_CIPHER_CTX_get_tag_length(x));
            errs("st");
        }
        EVP_DecryptInit_ex2(x, g, KEY, IV, NULL);
        printf("gcm settag(16,NULL) dec=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, NULL));
        errs("stn");
        EVP_DecryptInit_ex2(x, ch, KEY, IV, NULL);
        printf("chacha settag(16,NULL) dec=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, NULL));
        errs("stn");
        EVP_EncryptInit_ex2(x, g, KEY, IV, NULL);
        printf("gcm settag on enc=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag));
        errs("ste");
        printf("gcm settag(12,NULL) on enc=%d taglen=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 12, NULL),
               EVP_CIPHER_CTX_get_tag_length(x));
        errs("ste");
        EVP_EncryptInit_ex2(x, ch, KEY, IV, NULL);
        printf("chacha settag on enc=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag));
        errs("ste");
        printf("chacha settag(12,NULL) on enc=%d taglen=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 12, NULL),
               EVP_CIPHER_CTX_get_tag_length(x));
        errs("ste");
        printf("chacha SET_KEY_LENGTH(16)=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_SET_KEY_LENGTH, 16, NULL));
        errs("skl");
        EVP_DecryptInit_ex2(x, g, KEY, IV, NULL);
        printf("gcm final without tag=%d\n", EVP_DecryptFinal_ex(x, tag, &(int){0}));
        errs("fnt");
        EVP_CIPHER_CTX_free(x);
        EVP_CIPHER_free(g);
        EVP_CIPHER_free(ch);
    }
    /* Context without an algorithm, and the `enc` initialisation parameter. */
    {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        unsigned char out[32];
        int ol = -3;

        printf("noc upd=%d\n", EVP_EncryptUpdate(x, out, &ol, PT, 16));
        errs("noc");
        printf("noc final=%d\n", EVP_EncryptFinal_ex(x, out, &ol));
        errs("noc");
        printf("noc init=%d\n", EVP_EncryptInit_ex2(x, NULL, KEY, IV, NULL));
        errs("noc");
        printf("noc ctrl=%d\n", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL));
        errs("noc");
        printf("noc getters=%d %d %d %d %d %d %p\n", EVP_CIPHER_CTX_get_tag_length(x),
               EVP_CIPHER_CTX_get_iv_length(x), EVP_CIPHER_CTX_get_key_length(x),
               EVP_CIPHER_CTX_get_block_size(x), EVP_CIPHER_CTX_get_nid(x),
               EVP_CIPHER_CTX_is_encrypting(x), (void *)EVP_CIPHER_CTX_get0_cipher(x));
        printf("enc -1: %d", EVP_CipherInit_ex2(x, EVP_aes_128_gcm(), KEY, IV, -1, NULL));
        printf(" %d", EVP_CIPHER_CTX_is_encrypting(x));
        printf(" enc 0: %d", EVP_CipherInit_ex2(x, NULL, NULL, NULL, 0, NULL));
        printf(" %d", EVP_CIPHER_CTX_is_encrypting(x));
        printf(" enc 5: %d", EVP_CipherInit_ex2(x, NULL, NULL, NULL, 5, NULL));
        printf(" %d\n", EVP_CIPHER_CTX_is_encrypting(x));
        printf("legacy init nid=%d name=%s\n", EVP_CIPHER_CTX_get_nid(x),
               EVP_CIPHER_get0_name(EVP_CIPHER_CTX_get0_cipher(x)));
        errs("enc");
        EVP_CIPHER_CTX_free(x);
        EVP_CIPHER_CTX_free(NULL);
    }
}

/* ------------------------------------------------------------------ */

static void section_wrap(void)
{
    static const char *names[] = {"AES-128-WRAP", "AES-256-WRAP", "AES-128-WRAP-PAD",
                                  "AES-256-WRAP-PAD", NULL};
    static const int lens[] = {0, 1, 7, 8, 15, 16, 17, 24, 40, 64, 1000};
    static const int ulens[] = {0, 8, 15, 16, 20, 24, 32};

    printf("== wrap\n");
    for (int k = 0; names[k] != NULL; k++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, names[k], NULL);
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        unsigned char w[1100], u[1100];
        int r, ol = -1, ol2 = -1, wl;

        for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
            EVP_EncryptInit_ex2(x, c, KEY, NULL, NULL);
            r = EVP_EncryptUpdate(x, NULL, &ol, PT, lens[i]);
            printf("%s wrap(%d) size=%d %d", names[k], lens[i], r, ol);
            r = EVP_EncryptUpdate(x, w, &ol, PT, lens[i]);
            printf(" r=%d ol=%d", r, ol);
            wl = ol;
            printf(" final=%d", EVP_EncryptFinal_ex(x, w + (wl > 0 ? wl : 0), &ol2));
            printf(" ol2=%d\n", ol2);
            errs("w");
            if (r != 1 || wl <= 0)
                continue;
            hex("  w", w, wl > 48 ? 48 : wl);
            printf("  second upd=%d\n", EVP_EncryptUpdate(x, w, &ol, PT, 16));
            errs("w2");
            EVP_DecryptInit_ex2(x, c, KEY, NULL, NULL);
            r = EVP_DecryptUpdate(x, u, &ol, w, wl);
            printf("  unwrap r=%d ol=%d same=%d", r, ol, ol >= 0 && memcmp(u, PT, (size_t)ol) == 0);
            printf(" final=%d\n", EVP_DecryptFinal_ex(x, u, &ol2));
            errs("u");
            w[wl / 2] ^= 0x40;
            EVP_DecryptInit_ex2(x, c, KEY, NULL, NULL);
            printf("  tampered r=%d", EVP_DecryptUpdate(x, u, &ol, w, wl));
            printf(" ol=%d\n", ol);
            errs("ut");
        }
        for (size_t i = 0; i < sizeof(ulens) / sizeof(ulens[0]); i++) {
            EVP_DecryptInit_ex2(x, c, KEY, NULL, NULL);
            r = EVP_DecryptUpdate(x, NULL, &ol, w, ulens[i]);
            printf("%s unwrap size(%d)=%d ol=%d\n", names[k], ulens[i], r, ol);
            errs("us");
            EVP_DecryptInit_ex2(x, c, KEY, NULL, NULL);
            r = EVP_DecryptUpdate(x, u, &ol, w, ulens[i]);
            printf("%s unwrap(%d)=%d ol=%d\n", names[k], ulens[i], r, ol);
            errs("ul");
        }
        EVP_CIPHER_CTX_free(x);
        EVP_CIPHER_free(c);
    }
}

/* ------------------------------------------------------------------ */

static void section_siv(void)
{
    static const char *names[] = {"AES-128-GCM-SIV", "AES-192-GCM-SIV", "AES-256-GCM-SIV", NULL};
    static const int lens[] = {1, 16, 33, 300};

    printf("== gcm-siv (encryption only)\n");
    for (int k = 0; names[k] != NULL; k++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, names[k], NULL);
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        unsigned char ct[400];
        int ol;

        for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
            EVP_EncryptInit_ex2(x, c, KEY, IV, NULL);
            printf("%s pt=%d aad=%d", names[k], lens[i], EVP_EncryptUpdate(x, NULL, &ol, AAD, 7));
            printf(" %d", EVP_EncryptUpdate(x, NULL, &ol, AAD + 7, 9));
            printf(" upd=%d", EVP_EncryptUpdate(x, ct, &ol, PT, lens[i]));
            printf(" ol=%d", ol);
            printf(" second=%d\n", EVP_EncryptUpdate(x, ct + ol, &ol, PT, 5));
            hex("  ct", ct, lens[i] > 48 ? 48 : lens[i]);
            errs("siv");
        }
        EVP_CIPHER_CTX_free(x);
        EVP_CIPHER_free(c);
    }
}

int main(void)
{
    fill();
    section_objects();
    section_aead();
    section_ctrl();
    section_wrap();
    section_siv();
    return 0;
}
