/*
 * Differential test of the libcrypto ABI (compat-openssl batch 1): ERR_*, memory,
 * version, RAND, EVP_MD / EVP_Digest*, HMAC, PKCS5_PBKDF2_HMAC.
 *
 * The same binary, compiled and linked against OpenSSL 4.0, is run with the
 * system libcrypto then with OpenTLS's (LD_LIBRARY_PATH); both outputs
 * must be identical (scripts/compat-openssl-diff.sh). Only excluded from
 * the output: the thread identifier and, for errors raised inside the
 * library, the internal file, line and function (decisions.md §1.2). No
 * proscribed algorithm is used here: policy refusals are checked by
 * policy.c.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/params.h>
#include <openssl/rand.h>

static void hex(const char *tag, const unsigned char *p, size_t n)
{
    printf("%s ", tag);
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

/*
 * Drains the stack: code, library, reason, text and ERR_TXT_STRING flag.
 * ERR_TXT_MALLOCED alone (empty buffer left in a reused slot of the ring)
 * depends on the internal error traffic of each library: it is not
 * compared.
 */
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

/* ERR_print_errors_cb callback: line without the thread identifier. */
static int print_cb(const char *str, size_t len, void *u)
{
    const char *colon = memchr(str, ':', len);

    (void)u;
    printf("cb(%zu) %s", len - (size_t)(colon - str), colon);
    return 1;
}

static void section_err(void)
{
    char buf[512];
    unsigned long codes[] = {
        0, 0x0308010CUL, 0x0300009CUL, 0x1C80007BUL, 0x12000070UL,
        0x31800005UL, 0x0300270FUL, 0x80000002UL, 0x8000000DUL,
        ERR_PACK(ERR_LIB_EVP, 0, ERR_R_MALLOC_FAILURE),
        ERR_PACK(ERR_LIB_CRYPTO, 0, ERR_R_INTERNAL_ERROR),
        ERR_PACK(ERR_LIB_X509, 0, ERR_R_PASSED_NULL_PARAMETER),
    };

    puts("== ERR");
    /* All known reasons of the usual libraries. */
    for (int lib = 1; lib < 64; lib++)
        for (int r = 1; r < 300; r++) {
            unsigned long e = ERR_PACK(lib, 0, r);
            const char *rs = ERR_reason_error_string(e);
            if (rs != NULL)
                printf("R %08lX %s|%s\n", e, ERR_lib_error_string(e), rs);
        }
    for (int r = 256; r < 300; r++) {
        unsigned long e = ERR_PACK(ERR_LIB_EVP, 0, r | ERR_R_FATAL);
        unsigned long f = ERR_PACK(ERR_LIB_EVP, 0, r | ERR_RFLAG_COMMON);
        printf("C %d %s %s\n", r, ERR_reason_error_string(e) ? ERR_reason_error_string(e) : "-",
            ERR_reason_error_string(f) ? ERR_reason_error_string(f) : "-");
    }
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        printf("S %s\n", ERR_error_string(codes[i], buf));
        printf("L %s R %s F %s\n",
            ERR_lib_error_string(codes[i]) ? ERR_lib_error_string(codes[i]) : "(null)",
            ERR_reason_error_string(codes[i]) ? ERR_reason_error_string(codes[i]) : "(null)",
            ERR_func_error_string(codes[i]) ? "?" : "(null)");
        for (size_t n = 0; n < 64; n++) {
            memset(buf, 'Z', sizeof(buf));
            ERR_error_string_n(codes[i], buf, n);
            printf("  n=%zu [%.*s]\n", n, n ? (int)strlen(buf) : 0, buf);
        }
    }
    for (int en = 1; en < 40; en++) {
        ERR_error_string_n(ERR_SYSTEM_FLAG | (unsigned)en, buf, sizeof(buf));
        printf("E %s\n", buf);
    }

    /* Ring: 15 errors kept out of 20. */
    for (int i = 0; i < 20; i++)
        ERR_raise(ERR_LIB_EVP, 100 + i);
    printf("peek=%lX last=%lX\n", ERR_peek_error(), ERR_peek_last_error());
    errs("ring");

    /* Marques. */
    printf("mark-empty=%d\n", ERR_set_mark());
    ERR_raise(ERR_LIB_EVP, 100);
    printf("pop-no-mark=%d\n", ERR_pop_to_mark());
    printf("after=%lX\n", ERR_peek_error());
    ERR_raise(ERR_LIB_EVP, 101);
    printf("mark=%d\n", ERR_set_mark());
    ERR_raise(ERR_LIB_EVP, 103);
    ERR_raise(ERR_LIB_EVP, 106);
    printf("count=%d\n", ERR_count_to_mark());
    printf("mark2=%d\n", ERR_set_mark());
    ERR_raise(ERR_LIB_EVP, 107);
    printf("count=%d\n", ERR_count_to_mark());
    printf("clear-last=%d\n", ERR_clear_last_mark());
    printf("count=%d\n", ERR_count_to_mark());
    printf("pop-to-mark=%d\n", ERR_pop_to_mark());
    printf("last=%lX\n", ERR_peek_last_error());
    printf("pop=%d\n", ERR_pop());
    printf("clear-last=%d\n", ERR_clear_last_mark());
    errs("marks");
    printf("pop-empty=%d count-empty=%d\n", ERR_pop(), ERR_count_to_mark());

    /* Texts: formatted, appended, too long, system. */
    ERR_raise_data(ERR_LIB_EVP, EVP_R_UNSUPPORTED_ALGORITHM, "x=%d s=%s", 42, "abc");
    ERR_add_error_data(3, "-a", NULL, "-c");
    ERR_raise(ERR_LIB_EVP, EVP_R_BAD_DECRYPT);
    ERR_add_error_data(1, "only");
    ERR_raise(ERR_LIB_EVP, EVP_R_BAD_DECRYPT);
    ERR_add_error_data(0);
    {
        char big[2000];
        memset(big, 'q', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        ERR_raise_data(ERR_LIB_EVP, 100, "%s", big);
        ERR_raise_data(ERR_LIB_EVP, 101, "%.1023s", big);
        ERR_raise_data(ERR_LIB_EVP, 102, "%.1022s", big);
    }
    ERR_raise(ERR_LIB_SYS, ENOENT);
    ERR_raise_data(ERR_LIB_SYS, EACCES, "open(%s)", "/x");
    ERR_raise(200, 7);
    errs("data");

    /* Detailed reading. */
    ERR_raise_data(ERR_LIB_EVP, 100, "first");
    ERR_raise(ERR_LIB_EVP, 101);
    {
        const char *file, *func, *data;
        int line, flags;
        unsigned long e;

        e = ERR_peek_error_data(&data, &flags);
        printf("peek-data %lX %s %d\n", e, data, flags);
        e = ERR_peek_last_error_data(&data, &flags);
        printf("peek-last-data %lX [%s] %d\n", e, data, flags);
        e = ERR_peek_error_func(&func);
        printf("peek-func %lX %s\n", e, func);
        e = ERR_peek_last_error_line(&file, &line);
        printf("peek-last-line %lX %s %d\n", e, file, line);
        e = ERR_get_error_line_data(&file, &line, &data, &flags);
        printf("get-line-data %lX %s %d %s %d\n", e, file, line, data, flags);
        e = ERR_get_error_line(&file, &line);
        printf("get-line %lX %s %d\n", e, file, line);
        e = ERR_get_error_all(&file, &line, &func, &data, &flags);
        printf("empty %lX\n", e);
    }

    /* Printing (full format, without the thread identifier). */
    ERR_raise_data(ERR_LIB_EVP, EVP_R_UNSUPPORTED_ALGORITHM, "hello %d", 5);
    ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
    ERR_raise(ERR_LIB_SYS, ENOENT);
    ERR_print_errors_cb(print_cb, NULL);
    ERR_clear_error();
    printf("cleared=%lX\n", ERR_peek_error());
}

static void section_mem(void)
{
    char *s;
    unsigned char a[5] = { 1, 2, 3, 4, 5 }, b[5] = { 1, 2, 7, 4, 1 };

    puts("== MEM");
    printf("malloc0=%d zalloc0=%d\n", CRYPTO_malloc(0, __FILE__, __LINE__) == NULL,
        CRYPTO_zalloc(0, __FILE__, __LINE__) == NULL);
    s = OPENSSL_strdup("hello");
    printf("strdup=%s\n", s);
    OPENSSL_free(s);
    s = OPENSSL_strndup("hello", 3);
    printf("strndup=%s\n", s);
    s = OPENSSL_clear_realloc(s, 4, 64);
    printf("clear_realloc=%s\n", s);
    OPENSSL_clear_free(s, 64);
    s = OPENSSL_memdup("abc", 4);
    printf("memdup=%s\n", s);
    OPENSSL_free(s);
    printf("memdup-null=%d\n", OPENSSL_memdup(NULL, 3) == NULL);
    printf("strdup-null=%d\n", OPENSSL_strdup(NULL) == NULL);
    s = OPENSSL_zalloc(16);
    printf("zalloc=%d\n", s[0] == 0 && s[15] == 0);
    OPENSSL_cleanse(s, 16);
    OPENSSL_free(s);
    OPENSSL_free(NULL);
    printf("memcmp=%d %d %d\n", CRYPTO_memcmp(a, b, 5), CRYPTO_memcmp(a, b, 2), CRYPTO_memcmp(a, b, 0));
    errs("mem");
}

static void section_version(void)
{
    puts("== VERSION");
    printf("num=%lx major=%u minor=%u patch=%u pre=[%s] meta=[%s]\n", OpenSSL_version_num(),
        OPENSSL_version_major(), OPENSSL_version_minor(), OPENSSL_version_patch(),
        OPENSSL_version_pre_release(), OPENSSL_version_build_metadata());
    printf("vs=%s full=%s winctx=%s other=%s\n", OpenSSL_version(OPENSSL_VERSION_STRING),
        OpenSSL_version(OPENSSL_FULL_VERSION_STRING), OpenSSL_version(OPENSSL_WINCTX),
        OpenSSL_version(99));
    printf("init=%d\n", OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL));
}

static void section_rand(void)
{
    static unsigned char big[100000];
    unsigned char a[64], b[64];

    puts("== RAND");
    printf("status=%d poll=%d\n", RAND_status(), RAND_poll());
    printf("bytes0=%d bytes1=%d bytes-big=%d bytes-neg=%d\n", RAND_bytes(a, 0), RAND_bytes(a, 1),
        RAND_bytes(big, (int)sizeof(big)), RAND_bytes(a, -1));
    printf("priv=%d ex=%d priv-ex=%d ex-strength=%d\n", RAND_priv_bytes(a, 64),
        RAND_bytes_ex(NULL, a, 64, 0), RAND_priv_bytes_ex(NULL, b, 64, 256),
        RAND_bytes_ex(NULL, a, 64, 512));
    printf("differ=%d\n", memcmp(a, b, 64) != 0);
    RAND_seed(a, 64);
    RAND_add(a, 64, 32.0);
    errs("rand");
}

static void fill(unsigned char *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        p[i] = (unsigned char)(i * 7 + (i >> 8) * 13 + 1);
}

static void names_cb(const char *name, void *data)
{
    char *acc = data;

    strcat(acc, name);
    strcat(acc, ",");
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Sorted names (the enumeration order is not contractual). */
static void print_names(const EVP_MD *md)
{
    char acc[512] = "", *v[16], *save = NULL;
    int n = 0;

    EVP_MD_names_do_all(md, names_cb, acc);
    for (char *t = strtok_r(acc, ",", &save); t != NULL && n < 16; t = strtok_r(NULL, ",", &save))
        v[n++] = t;
    qsort(v, (size_t)n, sizeof(v[0]), cmp_str);
    printf("  names:");
    for (int i = 0; i < n; i++)
        printf(" %s", v[i]);
    printf("\n");
}

static void md_meta(const char *tag, const EVP_MD *md)
{
    if (md == NULL) {
        printf("%s NULL\n", tag);
        return;
    }
    printf("%s name=%s desc=%s size=%d block=%d type=%d pkey=%d flags=%lx xof=%d\n", tag,
        EVP_MD_get0_name(md), EVP_MD_get0_description(md), EVP_MD_get_size(md),
        EVP_MD_get_block_size(md), EVP_MD_get_type(md), EVP_MD_get_pkey_type(md),
        EVP_MD_get_flags(md), EVP_MD_xof(md));
    print_names(md);
}

static void section_digest(void)
{
    static unsigned char data[300000];
    const char *names[] = { "SHA256", "SHA384", "SHA512", "SHA3-256", "SHA3-384", "SHA3-512",
        "sha2-256", "SHA-384", "sha512", "2.16.840.1.101.3.4.2.10", NULL };
    const char *xofs[] = { "SHAKE128", "SHAKE256", "shake-128", "2.16.840.1.101.3.4.2.12", NULL };
    size_t lens[] = { 0, 1, 3, 55, 56, 63, 64, 65, 71, 72, 103, 104, 111, 112, 127, 128, 129,
        135, 136, 137, 167, 168, 169, 1000, 4096, 299999 };
    const EVP_MD *legacy[] = { EVP_sha256(), EVP_sha384(), EVP_sha512(), EVP_sha3_256(),
        EVP_sha3_384(), EVP_sha3_512(), EVP_shake128(), EVP_shake256() };
    unsigned char out[1100], out2[1100];
    unsigned int ol;
    size_t sl;

    puts("== DIGEST");
    fill(data, sizeof(data));
    for (size_t i = 0; i < sizeof(legacy) / sizeof(legacy[0]); i++)
        md_meta("legacy", legacy[i]);
    for (int i = 0; names[i] != NULL; i++) {
        EVP_MD *f = EVP_MD_fetch(NULL, names[i], NULL);
        const EVP_MD *g = EVP_get_digestbyname(names[i]);

        printf("-- %s\n", names[i]);
        md_meta(" fetch", f);
        md_meta(" byname", g);
        printf("  is_a: %d %d %d\n", EVP_MD_is_a(f, names[i]), EVP_MD_is_a(f, "SHA256"),
            EVP_MD_is_a(f, "nope"));
        for (size_t j = 0; j < sizeof(lens) / sizeof(lens[0]); j++) {
            EVP_MD_CTX *c = EVP_MD_CTX_new(), *d;
            char tag[64];
            int r1, r2, r3, r4;

            r1 = EVP_Digest(data, lens[j], out, &ol, f, NULL);
            snprintf(tag, sizeof(tag), "  %zu r=%d l=%u", lens[j], r1, ol);
            hex(tag, out, ol);
            /* Split stream, copy halfway, finalisation of both. */
            r1 = EVP_DigestInit_ex(c, g, NULL);
            r2 = EVP_DigestUpdate(c, data, lens[j] / 3);
            d = EVP_MD_CTX_dup(c);
            r3 = EVP_DigestUpdate(c, data + lens[j] / 3, lens[j] - lens[j] / 3);
            r4 = EVP_DigestFinal_ex(c, out2, &ol);
            printf("  stream %d%d%d%d same=%d\n", r1, r2, r3, r4, memcmp(out, out2, ol) == 0);
            r1 = EVP_DigestUpdate(d, data + lens[j] / 3, lens[j] - lens[j] / 3);
            r2 = EVP_DigestFinal(d, out2, &ol);
            printf("  dup %d%d same=%d\n", r1, r2, memcmp(out, out2, ol) == 0);
            r1 = EVP_Q_digest(NULL, names[i], NULL, data, lens[j], out2, &sl);
            printf("  q %d %zu same=%d\n", r1, sl, memcmp(out, out2, sl) == 0);
            EVP_MD_CTX_free(c);
            EVP_MD_CTX_free(d);
        }
        EVP_MD_free(f);
    }
    for (int i = 0; xofs[i] != NULL; i++) {
        EVP_MD *f = EVP_MD_fetch(NULL, xofs[i], NULL);
        size_t outs[] = { 0, 1, 16, 32, 64, 168, 169, 1000 };

        printf("-- %s\n", xofs[i]);
        md_meta(" fetch", f);
        md_meta(" byname", EVP_get_digestbyname(xofs[i]));
        for (size_t j = 0; j < sizeof(lens) / sizeof(lens[0]); j += 3)
            for (size_t k = 0; k < sizeof(outs) / sizeof(outs[0]); k++) {
                EVP_MD_CTX *c = EVP_MD_CTX_new();
                char tag[64];
                int r1, r2, r3;

                memset(out, 0, sizeof(out));
                r1 = EVP_DigestInit_ex(c, f, NULL);
                r2 = EVP_DigestUpdate(c, data, lens[j]);
                r3 = EVP_DigestFinalXOF(c, out, outs[k]);
                snprintf(tag, sizeof(tag), "  %zu/%zu r=%d%d%d", lens[j], outs[k], r1, r2, r3);
                hex(tag, out, outs[k]);
                EVP_MD_CTX_free(c);
            }
        printf("  digest-on-xof=%d\n", EVP_Digest("abc", 3, out, &ol, f, NULL));
        printf("  q-on-xof=%d\n", EVP_Q_digest(NULL, xofs[i], NULL, "abc", 3, out, &sl));
        EVP_MD_free(f);
        errs("xof");
    }

    /* Error cases and life cycle. */
    {
        EVP_MD_CTX *c = EVP_MD_CTX_new(), *d = EVP_MD_CTX_new();
        size_t xl = 20;
        OSSL_PARAM pr[2] = { OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_XOFLEN, &xl),
            OSSL_PARAM_construct_end() };

        printf("init-null=%d\n", EVP_DigestInit_ex(c, NULL, NULL));
        errs("init-null");
        printf("update-uninit=%d update0=%d\n", EVP_DigestUpdate(c, "a", 1), EVP_DigestUpdate(c, NULL, 0));
        errs("update-uninit");
        printf("final-uninit=%d\n", EVP_DigestFinal_ex(c, out, &ol));
        errs("final-uninit");
        printf("xof-uninit=%d\n", EVP_DigestFinalXOF(c, out, 4));
        errs("xof-uninit");
        printf("copy-uninit=%d md=%d\n", EVP_MD_CTX_copy_ex(d, c), EVP_MD_CTX_get0_md(d) == NULL);
        errs("copy-uninit");
        printf("size-uninit=%d\n", EVP_MD_CTX_get_size_ex(c));
        errs("size-uninit");
        EVP_DigestInit_ex(c, EVP_sha256(), NULL);
        printf("size=%d block=%d type=%d name=%s\n", EVP_MD_CTX_get_size(c), EVP_MD_CTX_get_block_size(c),
            EVP_MD_CTX_get_type(c), EVP_MD_CTX_get0_name(c));
        printf("reinit-null=%d\n", EVP_DigestInit_ex(c, NULL, NULL));
        EVP_DigestUpdate(c, "abc", 3);
        printf("final=%d l=%u\n", EVP_DigestFinal_ex(c, out, &ol), ol);
        hex("  abc", out, ol);
        printf("update-after=%d\n", EVP_DigestUpdate(c, "a", 1));
        errs("update-after");
        printf("final-again=%d\n", EVP_DigestFinal_ex(c, out, &ol));
        errs("final-again");
        printf("xof-on-sha256=%d\n", EVP_DigestFinalXOF(c, out, 4));
        errs("xof-on-sha256");
        EVP_DigestInit_ex(c, EVP_sha256(), NULL);
        printf("xof-on-sha256-fresh=%d\n", EVP_DigestFinalXOF(c, out, 4));
        errs("xof-on-sha256-fresh");
        EVP_DigestInit_ex(c, EVP_shake128(), NULL);
        printf("final-on-shake=%d size=%d\n", EVP_DigestFinal_ex(c, out, &ol), EVP_MD_CTX_get_size_ex(c));
        errs("final-on-shake");
        printf("xof=%d xof-again=%d\n", EVP_DigestFinalXOF(c, out, 5), EVP_DigestFinalXOF(c, out, 5));
        errs("xof-again");
        printf("init2=%d size=%d\n", EVP_DigestInit_ex2(c, EVP_shake256(), pr), EVP_MD_CTX_get_size_ex(c));
        errs("init2");
        printf("flags=%d ", EVP_MD_CTX_test_flags(c, 0xff));
        EVP_MD_CTX_set_flags(c, 0x8);
        printf("%d ", EVP_MD_CTX_test_flags(c, 0xff));
        EVP_MD_CTX_clear_flags(c, 0x8);
        printf("%d\n", EVP_MD_CTX_test_flags(c, 0xff));
        EVP_MD_CTX_reset(c);
        printf("reset-md-null=%d\n", EVP_MD_CTX_get0_md(c) == NULL);
        /* OpenSSL dereferences NULL in EVP_MD_get_type / get0_name: not tested. */
        printf("md-null size=%d block=%d\n", EVP_MD_get_size(NULL), EVP_MD_get_block_size(NULL));
        errs("md-null");
        printf("init-legacy=%d\n", EVP_DigestInit(c, EVP_sha512()));
        EVP_DigestUpdate(c, "", 0);
        printf("final-legacy=%d l=%u\n", EVP_DigestFinal(c, out, &ol), ol);
        hex("  empty512", out, ol);
        printf("after-final-md-null=%d\n", EVP_MD_CTX_get0_md(c) == NULL);
        EVP_MD_CTX_free(c);
        EVP_MD_CTX_free(d);
        EVP_MD_CTX_free(NULL);
    }

    /* Unknown names. */
    printf("fetch-foo=%d\n", EVP_MD_fetch(NULL, "FOO", NULL) == NULL);
    errs("fetch-foo");
    printf("fetch-foo-props=%d\n", EVP_MD_fetch(NULL, "BAR-1", "provider=default") == NULL);
    errs("fetch-foo-props");
    printf("byname-foo=%d\n", EVP_get_digestbyname("FOO") == NULL);
    errs("byname-foo");
    printf("q-foo=%d\n", EVP_Q_digest(NULL, "FOO", NULL, "a", 1, out, &sl));
    errs("q-foo");
}

static void section_hmac(void)
{
    static unsigned char key[300], msg[5000];
    const EVP_MD *mds[] = { EVP_sha256(), EVP_sha384(), EVP_sha512(), EVP_sha3_256(),
        EVP_sha3_384(), EVP_sha3_512() };
    int klens[] = { 0, 1, 20, 63, 64, 65, 72, 104, 128, 131, 136, 200, 300 };
    size_t mlens[] = { 0, 1, 50, 127, 128, 1000, 5000 };
    unsigned char out[64], out2[64], *p;
    unsigned int ol, ol2;

    puts("== HMAC");
    fill(key, sizeof(key));
    fill(msg, sizeof(msg));
    for (size_t m = 0; m < sizeof(mds) / sizeof(mds[0]); m++)
        for (size_t k = 0; k < sizeof(klens) / sizeof(klens[0]); k++)
            for (size_t j = 0; j < sizeof(mlens) / sizeof(mlens[0]); j++) {
                HMAC_CTX *c = HMAC_CTX_new();
                char tag[96];

                p = HMAC(mds[m], key, klens[k], msg, mlens[j], out, &ol);
                snprintf(tag, sizeof(tag), "%s k=%d m=%zu ok=%d", EVP_MD_get0_name(mds[m]), klens[k],
                    mlens[j], p == out);
                hex(tag, out, ol);
                HMAC_Init_ex(c, key, klens[k], mds[m], NULL);
                HMAC_Update(c, msg, mlens[j] / 2);
                HMAC_Update(c, msg + mlens[j] / 2, mlens[j] - mlens[j] / 2);
                HMAC_Final(c, out2, &ol2);
                printf("  ctx same=%d size=%zu\n", ol == ol2 && memcmp(out, out2, ol) == 0, HMAC_size(c));
                HMAC_CTX_free(c);
            }
    {
        HMAC_CTX *c = HMAC_CTX_new(), *d = HMAC_CTX_new();

        p = HMAC(EVP_sha256(), "k", 1, (const unsigned char *)"abc", 3, NULL, &ol);
        hex("static", p, ol);
        printf("shake=%d\n", HMAC(EVP_shake128(), "k", 1, (const unsigned char *)"a", 1, out, &ol) == NULL);
        printf("neg-key=%d\n", HMAC(EVP_sha256(), "k", -1, (const unsigned char *)"a", 1, out, &ol) == NULL);
        errs("hmac-oneshot");
        printf("init-nomd=%d\n", HMAC_Init_ex(c, "k", 1, NULL, NULL));
        printf("init-nokey=%d\n", HMAC_Init_ex(c, NULL, 0, EVP_sha256(), NULL));
        printf("update-uninit=%d final-uninit=%d size=%zu md=%d\n", HMAC_Update(c, (const unsigned char *)"a", 1),
            HMAC_Final(c, out, &ol), HMAC_size(c), HMAC_CTX_get_md(c) == NULL);
        errs("hmac-uninit");
        printf("init-shake=%d\n", HMAC_Init_ex(c, "k", 1, EVP_shake256(), NULL));
        printf("init=%d\n", HMAC_Init_ex(c, "key", 3, EVP_sha384(), NULL));
        printf("md=%s\n", EVP_MD_get0_name(HMAC_CTX_get_md(c)));
        HMAC_Update(c, (const unsigned char *)"msg", 3);
        printf("copy=%d\n", HMAC_CTX_copy(d, c));
        HMAC_Final(c, out, &ol);
        hex("first", out, ol);
        printf("update-after=%d\n", HMAC_Update(c, (const unsigned char *)"a", 1));
        printf("final-again=%d\n", HMAC_Final(c, out, &ol));
        errs("hmac-after");
        HMAC_Final(d, out2, &ol2);
        printf("copy-same=%d\n", memcmp(out, out2, ol) == 0);
        printf("restart=%d\n", HMAC_Init_ex(c, NULL, 0, NULL, NULL));
        HMAC_Update(c, (const unsigned char *)"msg", 3);
        HMAC_Final(c, out2, &ol2);
        printf("restart-same=%d\n", memcmp(out, out2, ol) == 0);
        printf("switch-md-nokey=%d\n", HMAC_Init_ex(c, NULL, 0, EVP_sha256(), NULL));
        printf("same-md-nokey=%d\n", HMAC_Init_ex(c, NULL, 0, EVP_sha384(), NULL));
        printf("reset=%d size=%zu\n", HMAC_CTX_reset(c), HMAC_size(c));
        errs("hmac-reset");
        HMAC_CTX_free(c);
        HMAC_CTX_free(d);
        HMAC_CTX_free(NULL);
    }
}

static void section_pbkdf2(void)
{
    const EVP_MD *mds[] = { EVP_sha256(), EVP_sha512(), EVP_sha3_256() };
    int iters[] = { 1, 2, 1000 };
    int klens[] = { 0, 1, 20, 32, 33, 64, 65, 100 };
    unsigned char out[128];

    puts("== PBKDF2");
    for (size_t m = 0; m < sizeof(mds) / sizeof(mds[0]); m++)
        for (size_t i = 0; i < sizeof(iters) / sizeof(iters[0]); i++)
            for (size_t k = 0; k < sizeof(klens) / sizeof(klens[0]); k++) {
                char tag[96];
                int r = PKCS5_PBKDF2_HMAC("password", -1, (const unsigned char *)"saltSALT", 8, iters[i],
                    mds[m], klens[k], out);

                snprintf(tag, sizeof(tag), "%s it=%d k=%d r=%d", EVP_MD_get0_name(mds[m]), iters[i], klens[k], r);
                hex(tag, out, (size_t)klens[k]);
            }
    printf("null-pass=%d ", PKCS5_PBKDF2_HMAC(NULL, 0, (const unsigned char *)"s", 1, 2, EVP_sha256(), 16, out));
    hex("", out, 16);
    printf("null-salt=%d ", PKCS5_PBKDF2_HMAC("p", 1, NULL, 0, 2, EVP_sha256(), 16, out));
    hex("", out, 16);
    printf("embedded-nul=%d ", PKCS5_PBKDF2_HMAC("p\0q", 3, (const unsigned char *)"s", 1, 2, EVP_sha256(), 16, out));
    hex("", out, 16);
    printf("iter0=%d\n", PKCS5_PBKDF2_HMAC("p", 1, (const unsigned char *)"s", 1, 0, EVP_sha256(), 16, out));
    errs("iter0");
    printf("iter-neg=%d\n", PKCS5_PBKDF2_HMAC("p", 1, (const unsigned char *)"s", 1, -5, EVP_sha256(), 16, out));
    errs("iter-neg");
}

int main(void)
{
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    section_version();
    section_err();
    section_mem();
    section_rand();
    section_digest();
    section_hmac();
    section_pbkdf2();
    errs("end");
    return 0;
}
