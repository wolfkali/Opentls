/*
 * Differential test of compat-openssl batch 3 (EVP_MAC, EVP_KDF): same binary
 * run with the OpenSSL 4.0 libcrypto and with OpenTLS's, outputs compared
 * byte for byte (scripts/compat-openssl-diff.sh).
 *
 * Intended deviations excluded from here (policy_lot3.c): proscribed digests
 * (HMAC-MD5, HKDF-SHA1…), PBKDF2 without a digest (OpenSSL's default SHA-1),
 * removed KDFs and MACs.
 */
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <stdint.h>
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

static void hex(const char *label, const unsigned char *b, size_t n)
{
    printf("%s=", label);
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

static void name_cb(const char *name, void *arg)
{
    (void)arg;
    printf(" <%s>", name);
}

static unsigned char KEY[300], SALT[100], INFO[100], MSG[2000];

/* ------------------------------------------------------------------ */

static void section_mac(void)
{
    static const char *digests[] = {"SHA256", "SHA2-384", "sha512", "SHA3-256", "SHA3-384",
                                    "SHA3-512", NULL};
    static const size_t keylens[] = {0, 1, 16, 64, 65, 136, 200, 300};
    static const size_t msglens[] = {0, 1, 63, 64, 65, 1000, 2000};
    unsigned char out[128];
    size_t ol;
    EVP_MAC *m;
    EVP_MAC_CTX *c, *d;
    OSSL_PARAM p[3];

    printf("== mac\n");
    m = EVP_MAC_fetch(NULL, "hmac", NULL);
    printf("fetch name=%s desc=%p is_a=%d %d names:", EVP_MAC_get0_name(m),
           (const void *)EVP_MAC_get0_description(m), EVP_MAC_is_a(m, "HMAC"),
           EVP_MAC_is_a(m, "CMAC"));
    printf(" r=%d\n", EVP_MAC_names_do_all(m, name_cb, NULL));
    printf("up_ref=%d\n", EVP_MAC_up_ref(m));
    EVP_MAC_free(m);
    printf("fetch(FOO)=%p\n", (void *)EVP_MAC_fetch(NULL, "FOO", NULL));
    errs("foo");

    c = EVP_MAC_CTX_new(m);
    printf("get0_mac same=%d\n", EVP_MAC_CTX_get0_mac(c) == m);
    printf("size before=%zu", EVP_MAC_CTX_get_mac_size(c));
    printf(" bs=%zu\n", EVP_MAC_CTX_get_block_size(c));
    errs("size0");
    printf("init no digest=%d\n", EVP_MAC_init(c, KEY, 16, NULL));
    errs("init0");
    printf("update no init=%d\n", EVP_MAC_update(c, MSG, 3));
    errs("upd0");
    /* OpenSSL then leaves an undefined value in `ol`: not compared. */
    printf("final no init=%d\n", EVP_MAC_final(c, out, &ol, sizeof(out)));
    errs("fin0");

    for (int i = 0; digests[i] != NULL; i++) {
        p[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)digests[i], 0);
        p[1] = OSSL_PARAM_construct_end();
        printf("%s set=%d", digests[i], EVP_MAC_CTX_set_params(c, p));
        printf(" bs=%zu\n", EVP_MAC_CTX_get_block_size(c));
        printf("  size before init=%zu\n", EVP_MAC_CTX_get_mac_size(c));
        errs("sz");
        for (size_t k = 0; k < sizeof(keylens) / sizeof(keylens[0]); k++) {
            for (size_t l = 0; l < sizeof(msglens) / sizeof(msglens[0]); l++) {
                int r = EVP_MAC_init(c, KEY, keylens[k], NULL);

                r &= EVP_MAC_update(c, MSG, msglens[l] / 2);
                r &= EVP_MAC_update(c, MSG + msglens[l] / 2, msglens[l] - msglens[l] / 2);
                ol = 0;
                r &= EVP_MAC_final(c, out, &ol, sizeof(out));
                printf("  k=%zu m=%zu r=%d size=%zu ", keylens[k], msglens[l], r,
                       EVP_MAC_CTX_get_mac_size(c));
                hex("mac", out, ol);
            }
        }
        errs("loop");
    }

    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0);
    p[1] = OSSL_PARAM_construct_end();
    EVP_MAC_CTX_set_params(c, p);
    EVP_MAC_init(c, KEY, 20, NULL);
    printf("reuse key init=%d", EVP_MAC_init(c, NULL, 0, NULL));
    EVP_MAC_update(c, MSG, 10);
    EVP_MAC_final(c, out, &ol, sizeof(out));
    hex(" mac", out, ol);
    ol = 99;
    printf("final NULL out=%d", EVP_MAC_final(c, NULL, &ol, 0));
    printf(" ol=%zu\n", ol);
    errs("fnull");
    EVP_MAC_init(c, NULL, 0, NULL);
    ol = 99;
    printf("final NULL out (fresh)=%d", EVP_MAC_final(c, NULL, &ol, 0));
    printf(" ol=%zu\n", ol);
    ol = 99;
    printf("final small=%d", EVP_MAC_final(c, out, &ol, 16));
    printf(" ol=%zu\n", ol);
    errs("fsmall");
    printf("final=%d", EVP_MAC_final(c, out, &ol, sizeof(out)));
    printf(" ol=%zu\n", ol);
    printf("final again=%d\n", EVP_MAC_final(c, out, &ol, sizeof(out)));
    errs("fagain");
    printf("update after final=%d\n", EVP_MAC_update(c, MSG, 3));
    errs("uaf");
    printf("finalXOF=%d\n", EVP_MAC_finalXOF(c, out, 32));
    errs("xof");

    /* Key through a parameter. */
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, KEY, 33);
    p[1] = OSSL_PARAM_construct_end();
    printf("key param init=%d", EVP_MAC_init(c, NULL, 0, p));
    EVP_MAC_update(c, MSG, 50);
    EVP_MAC_final(c, out, &ol, sizeof(out));
    hex(" mac", out, ol);
    {
        size_t sz = 0, bs = 0;
        OSSL_PARAM g[3];

        g[0] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &sz);
        g[1] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, &bs);
        g[2] = OSSL_PARAM_construct_end();
        printf("get_params=%d size=%zu bs=%zu\n", EVP_MAC_CTX_get_params(c, g), sz, bs);
    }

    /* Copy in the middle of a computation. */
    EVP_MAC_init(c, KEY, 16, NULL);
    EVP_MAC_update(c, MSG, 7);
    d = EVP_MAC_CTX_dup(c);
    EVP_MAC_update(d, MSG + 7, 9);
    EVP_MAC_final(d, out, &ol, sizeof(out));
    hex("dup", out, ol);
    EVP_MAC_update(c, MSG + 7, 9);
    EVP_MAC_final(c, out, &ol, sizeof(out));
    hex("orig", out, ol);
    EVP_MAC_CTX_free(d);

    /* Fresh key without a key. */
    d = EVP_MAC_CTX_new(m);
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA384", 0);
    p[1] = OSSL_PARAM_construct_end();
    EVP_MAC_CTX_set_params(d, p);
    printf("fresh init NULL key=%d\n", EVP_MAC_init(d, NULL, 0, NULL));
    printf("fresh update=%d\n", EVP_MAC_update(d, MSG, 1));
    errs("fresh");
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "NOPE", 0);
    printf("set unknown digest=%d\n", EVP_MAC_CTX_set_params(d, p));
    errs("unknown");
    EVP_MAC_CTX_free(d);
    EVP_MAC_CTX_free(c);
    EVP_MAC_CTX_free(NULL);

    /* EVP_Q_mac. */
    {
        unsigned char *q;

        ol = 0;
        q = EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, KEY, 16, MSG, 100, out, sizeof(out), &ol);
        printf("Q_mac=%d ol=%zu ", q == out, ol);
        hex("mac", out, ol);
        q = EVP_Q_mac(NULL, "HMAC", NULL, "SHA3-512", NULL, KEY, 0, MSG, 0, out, sizeof(out), &ol);
        printf("Q_mac sha3=%d ol=%zu ", q == out, ol);
        hex("mac", out, ol);
        q = EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, KEY, 16, MSG, 3, out, 16, &ol);
        printf("Q_mac small=%p\n", (void *)q);
        errs("qsmall");
        q = EVP_Q_mac(NULL, "HMAC", NULL, "SHA512", NULL, KEY, 16, MSG, 3, NULL, 0, &ol);
        printf("Q_mac alloc ol=%zu ", ol);
        hex("mac", q, ol);
        OPENSSL_free(q);
        q = EVP_Q_mac(NULL, "HMAC", NULL, NULL, NULL, KEY, 16, MSG, 3, out, sizeof(out), &ol);
        printf("Q_mac no digest=%p\n", (void *)q);
        errs("qnod");
        q = EVP_Q_mac(NULL, "FOO", NULL, "SHA256", NULL, KEY, 16, MSG, 3, out, sizeof(out), &ol);
        printf("Q_mac FOO=%p\n", (void *)q);
        errs("qfoo");
    }
}

/* ------------------------------------------------------------------ */

static void run(const char *alg, OSSL_PARAM *p, size_t len, const char *tag)
{
    EVP_KDF *k = EVP_KDF_fetch(NULL, alg, NULL);
    EVP_KDF_CTX *c = EVP_KDF_CTX_new(k);
    static unsigned char out[8200];
    int r1, r;

    r1 = EVP_KDF_CTX_set_params(c, p);
    memset(out, 0, sizeof(out));
    r = EVP_KDF_derive(c, out, len, NULL);
    printf("%s %s set=%d size=%zu derive(%zu)=%d ", alg, tag, r1, EVP_KDF_CTX_get_kdf_size(c), len, r);
    hex("out", out, len > 64 ? 64 : len);
    errs(tag);
    EVP_KDF_CTX_free(c);
    EVP_KDF_free(k);
}

#define P_UTF8(n, v) OSSL_PARAM_construct_utf8_string(n, (char *)(v), 0)
#define P_OCT(n, v, l) OSSL_PARAM_construct_octet_string(n, (void *)(v), l)

static void section_kdf_objects(void)
{
    static const char *names[] = {"HKDF", "hkdf-sha256", "HKDF-SHA384", "id-alg-hkdf-with-sha512",
                                  "1.2.840.113549.1.9.16.3.28", "TLS13-KDF", "pbkdf2",
                                  "1.2.840.113549.1.5.12", "ARGON2ID", "ARGON2I", "argon2d", NULL};

    printf("== kdf objects\n");
    for (int i = 0; names[i] != NULL; i++) {
        EVP_KDF *k = EVP_KDF_fetch(NULL, names[i], NULL);

        printf("fetch(%s) name=%s desc=%p is_a=%d %d names:", names[i], EVP_KDF_get0_name(k),
               (const void *)EVP_KDF_get0_description(k), EVP_KDF_is_a(k, names[i]),
               EVP_KDF_is_a(k, "PBKDF2"));
        printf(" r=%d up=%d\n", EVP_KDF_names_do_all(k, name_cb, NULL), EVP_KDF_up_ref(k));
        EVP_KDF_free(k);
        EVP_KDF_free(k);
    }
    printf("fetch(FOO)=%p\n", (void *)EVP_KDF_fetch(NULL, "FOO", NULL));
    errs("foo");
}

static void section_hkdf(void)
{
    static const char *digests[] = {"SHA256", "SHA384", "SHA2-512", "SHA3-256", NULL};
    static const size_t lens[] = {1, 16, 32, 42, 64, 100, 255};
    OSSL_PARAM p[8];
    int n, mode;

    printf("== hkdf\n");
    for (int d = 0; digests[d] != NULL; d++) {
        for (size_t l = 0; l < sizeof(lens) / sizeof(lens[0]); l++) {
            n = 0;
            p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, digests[d]);
            p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
            p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 13);
            p[n++] = P_OCT(OSSL_KDF_PARAM_INFO, INFO, 10);
            p[n] = OSSL_PARAM_construct_end();
            run("HKDF", p, lens[l], digests[d]);
        }
    }
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 13);
    p[n++] = P_OCT(OSSL_KDF_PARAM_INFO, INFO, 4);
    p[n++] = P_OCT(OSSL_KDF_PARAM_INFO, INFO + 4, 6);
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF", p, 42, "info-split");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF", p, 32, "nosalt-noinfo");
    p[1] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 0);
    run("HKDF", p, 32, "emptykey");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 13);
    p[n++] = P_UTF8(OSSL_KDF_PARAM_MODE, "EXTRACT_ONLY");
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF", p, 32, "extract");
    run("HKDF", p, 31, "extract31");
    run("HKDF", p, 33, "extract33");
    mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA384");
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 48);
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n++] = P_OCT(OSSL_KDF_PARAM_INFO, INFO, 10);
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF", p, 100, "expand-int");
    p[2] = P_UTF8(OSSL_KDF_PARAM_MODE, "expand_only");
    run("HKDF", p, 100, "expand-lower");
    p[2] = P_UTF8(OSSL_KDF_PARAM_MODE, "EXTRACT_AND_EXPAND");
    run("HKDF", p, 50, "both-str");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF", p, 8160, "max");
    run("HKDF", p, 8161, "toolong");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF", p, 32, "nokey");
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF", p, 32, "nodigest");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHAKE256");
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF", p, 32, "shake");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_MODE, "BOGUS");
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF", p, 32, "badmode");
    mode = 7;
    p[0] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    run("HKDF", p, 32, "badmode-int");
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 13);
    p[n++] = P_OCT(OSSL_KDF_PARAM_INFO, INFO, 10);
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF-SHA256", p, 42, "fixed");
    run("HKDF-SHA384", p, 42, "fixed");
    run("HKDF-SHA512", p, 42, "fixed");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA512");
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
    p[n] = OSSL_PARAM_construct_end();
    run("HKDF-SHA256", p, 42, "fixed-setdigest");
}

static void section_tls13(void)
{
    OSSL_PARAM p[8];
    int n, mode;

    printf("== tls13\n");
    mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n] = OSSL_PARAM_construct_end();
    run("TLS13-KDF", p, 32, "early-secret");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA384");
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 48);
    p[n] = OSSL_PARAM_construct_end();
    run("TLS13-KDF", p, 48, "extract-key");
    run("TLS13-KDF", p, 32, "extract-badlen");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 32);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 32);
    p[n++] = P_OCT(OSSL_KDF_PARAM_PREFIX, "tls13 ", 6);
    p[n++] = P_OCT(OSSL_KDF_PARAM_LABEL, "derived", 7);
    p[n] = OSSL_PARAM_construct_end();
    run("TLS13-KDF", p, 32, "handshake-secret");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 32);
    p[n] = OSSL_PARAM_construct_end();
    run("TLS13-KDF", p, 32, "salt-nolabel-nokey");
    mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 32);
    p[n++] = P_OCT(OSSL_KDF_PARAM_PREFIX, "tls13 ", 6);
    p[n++] = P_OCT(OSSL_KDF_PARAM_LABEL, "key", 3);
    p[n++] = P_OCT(OSSL_KDF_PARAM_DATA, INFO, 0);
    p[n] = OSSL_PARAM_construct_end();
    run("TLS13-KDF", p, 16, "expand-key");
    run("TLS13-KDF", p, 12, "expand-iv");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA384");
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 48);
    p[n++] = P_OCT(OSSL_KDF_PARAM_PREFIX, "tls13 ", 6);
    p[n++] = P_OCT(OSSL_KDF_PARAM_LABEL, "c hs traffic", 12);
    p[n++] = P_OCT(OSSL_KDF_PARAM_DATA, INFO, 48);
    p[n] = OSSL_PARAM_construct_end();
    run("TLS13-KDF", p, 48, "expand-ctx");
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n++] = P_OCT(OSSL_KDF_PARAM_LABEL, "key", 3);
    p[n] = OSSL_PARAM_construct_end();
    run("TLS13-KDF", p, 16, "expand-nokey");
    mode = 0;
    n = 0;
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 32);
    p[n] = OSSL_PARAM_construct_end();
    run("TLS13-KDF", p, 32, "mode0");
}

static void section_pbkdf2(void)
{
    static const unsigned int iters[] = {1, 2, 999, 1000, 4096};
    OSSL_PARAM p[8];
    unsigned int it;
    int n, pk;

    printf("== pbkdf2\n");
    for (size_t i = 0; i < sizeof(iters) / sizeof(iters[0]); i++) {
        it = iters[i];
        n = 0;
        p[n++] = P_OCT(OSSL_KDF_PARAM_PASSWORD, "password", 8);
        p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 16);
        p[n++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &it);
        p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, i % 2 ? "SHA512" : "SHA256");
        p[n] = OSSL_PARAM_construct_end();
        run("PBKDF2", p, 13 + 20 * i, "iters");
    }
    it = 1000;
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_PASSWORD, "password", 8);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 4);
    p[n++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &it);
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA3-256");
    pk = 1;
    p[n++] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5, &pk);
    p[n] = OSSL_PARAM_construct_end();
    run("PBKDF2", p, 8, "pkcs5");
    /* digest before iter: the failure on iter does not leave OpenSSL's
     * default SHA-1 (proscribed, policy_lot3.c). */
    it = 0;
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_PASSWORD, "password", 8);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 16);
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &it);
    p[n] = OSSL_PARAM_construct_end();
    run("PBKDF2", p, 32, "iter0");
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 16);
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n] = OSSL_PARAM_construct_end();
    run("PBKDF2", p, 32, "nopass");
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_PASSWORD, "password", 8);
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n] = OSSL_PARAM_construct_end();
    run("PBKDF2", p, 32, "nosalt");
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_PASSWORD, "", 0);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 16);
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA384");
    p[n] = OSSL_PARAM_construct_end();
    run("PBKDF2", p, 48, "emptypass-default-iter");
}

static void section_argon2(void)
{
    OSSL_PARAM p[10];
    uint32_t it = 3, mem = 32, lanes = 4, thr, ver;
    int n;

    printf("== argon2id\n");
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_PASSWORD, KEY, 32);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 16);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SECRET, INFO, 8);
    p[n++] = P_OCT(OSSL_KDF_PARAM_ARGON2_AD, INFO + 8, 12);
    p[n++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &it);
    p[n++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem);
    p[n++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes);
    p[n] = OSSL_PARAM_construct_end();
    run("ARGON2ID", p, 32, "rfc9106");
    run("ARGON2ID", p, 4, "out4");
    run("ARGON2ID", p, 100, "out100");
    /* decisions.md §1.17: Argon2i and Argon2d (RFC 9106 §5.1, §5.2). */
    run("ARGON2I", p, 32, "rfc9106");
    run("ARGON2D", p, 32, "rfc9106");
    run("ARGON2D", p, 4, "out4");
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_PASSWORD, KEY, 32);
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 16);
    p[n] = OSSL_PARAM_construct_end();
    run("ARGON2ID", p, 32, "defaults");
    run("ARGON2ID", p, 3, "out3");
    run("ARGON2I", p, 32, "defaults");
    run("ARGON2D", p, 3, "out3");
    p[1] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 7);
    run("ARGON2ID", p, 32, "salt7");
    p[1] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 8);
    run("ARGON2ID", p, 32, "salt8");
    thr = 2;
    n = 2;
    p[n++] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &thr);
    p[n] = OSSL_PARAM_construct_end();
    run("ARGON2ID", p, 32, "threads2");
    ver = 0x10;
    p[2] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &ver);
    run("ARGON2ID", p, 32, "v10");
    mem = 7;
    p[2] = OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem);
    run("ARGON2ID", p, 32, "mem7");
    mem = 64;
    run("ARGON2ID", p, 32, "mem64");
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_SALT, SALT, 16);
    p[n] = OSSL_PARAM_construct_end();
    run("ARGON2ID", p, 32, "nopass");
    n = 0;
    p[n++] = P_OCT(OSSL_KDF_PARAM_PASSWORD, KEY, 32);
    p[n] = OSSL_PARAM_construct_end();
    run("ARGON2ID", p, 32, "nosalt");
}

static void section_kdf_ctx(void)
{
    EVP_KDF *k = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *c = EVP_KDF_CTX_new(k), *d;
    unsigned char out[64];
    OSSL_PARAM p[4], g[2];
    char dn[64] = "";
    int n = 0;

    printf("== kdf ctx\n");
    printf("size empty=%zu\n", EVP_KDF_CTX_get_kdf_size(c));
    p[n++] = P_UTF8(OSSL_KDF_PARAM_DIGEST, "SHA256");
    p[n++] = P_OCT(OSSL_KDF_PARAM_KEY, KEY, 22);
    p[n] = OSSL_PARAM_construct_end();
    EVP_KDF_CTX_set_params(c, p);
    d = EVP_KDF_CTX_dup(c);
    printf("dup derive=%d ", EVP_KDF_derive(d, out, 16, NULL));
    hex("out", out, 16);
    EVP_KDF_CTX_free(d);
    printf("kdf same=%d\n", EVP_KDF_CTX_kdf(c) == k);
    g[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, dn, sizeof(dn));
    g[1] = OSSL_PARAM_construct_end();
    printf("get digest=%d '%s'\n", EVP_KDF_CTX_get_params(c, g), dn);
    EVP_KDF_CTX_reset(c);
    printf("after reset derive=%d\n", EVP_KDF_derive(c, out, 16, NULL));
    errs("reset");
    printf("derive with params=%d ", EVP_KDF_derive(c, out, 16, p));
    hex("out", out, 16);
    printf("derive 0=%d\n", EVP_KDF_derive(c, out, 0, NULL));
    errs("d0");
    printf("derive NULL out=%d\n", EVP_KDF_derive(c, NULL, 16, NULL));
    errs("dnull");
    EVP_KDF_CTX_free(c);
    EVP_KDF_CTX_free(NULL);
    EVP_KDF_free(k);
}

int main(void)
{
    for (int i = 0; i < 300; i++)
        KEY[i] = (unsigned char)(i * 11 + 3);
    for (int i = 0; i < 100; i++) {
        SALT[i] = (unsigned char)(0x40 + i);
        INFO[i] = (unsigned char)(0x80 ^ (i * 3));
    }
    for (int i = 0; i < 2000; i++)
        MSG[i] = (unsigned char)(i * 7 + (i >> 4));
    section_mac();
    section_kdf_objects();
    section_hkdf();
    section_tls13();
    section_pbkdf2();
    section_argon2();
    section_kdf_ctx();
    return 0;
}
