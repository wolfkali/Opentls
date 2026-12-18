/*
 * libcrypto differential: exports not covered by the batch programs.
 * Generic stacks (OPENSSL_sk_*), application ex_data (CRYPTO_*_ex_data),
 * X509_EXTENSION building, PEM / DER *_ex readers and writers,
 * EVP_PKEY_derive_*_ex and EVP_PKEY_CTX_dup, digest / cipher context
 * accessors, ERR_peek_* variants, OSSL_PARAM_construct_* integers, and a few
 * ASN.1 / X509 helpers. Outputs are compared between OpenSSL 4.0 and OpenTLS.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/stack.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void show_stack(const char *what, OPENSSL_STACK *st)
{
    printf("  %s (%d):", what, OPENSSL_sk_num(st));
    for (int i = 0; i < OPENSSL_sk_num(st); i++)
        printf(" %s", (const char *)OPENSSL_sk_value(st, i));
    printf("\n");
}

static void stacks(void)
{
    printf("Stacks\n");
    OPENSSL_STACK *st = OPENSSL_sk_new(cmp_str);
    OPENSSL_sk_push(st, "delta");
    OPENSSL_sk_push(st, "alpha");
    OPENSSL_sk_unshift(st, "charlie");
    OPENSSL_sk_insert(st, "bravo", 1);
    OPENSSL_sk_insert(st, "echo", 99);
    show_stack("built", st);
    printf("  sorted %d", OPENSSL_sk_is_sorted(st));
    OPENSSL_sk_sort(st);
    printf(" after sort %d\n", OPENSSL_sk_is_sorted(st));
    show_stack("sorted", st);
    printf("  find delta %d find zulu %d\n", OPENSSL_sk_find(st, "delta"),
           OPENSSL_sk_find(st, "zulu"));
    OPENSSL_STACK *dup = OPENSSL_sk_dup(st);
    printf("  delete 1 %s", (const char *)OPENSSL_sk_delete(st, 1));
    printf(" delete 42 %d\n", OPENSSL_sk_delete(st, 42) == NULL);
    const char *e = OPENSSL_sk_value(st, 3);
    printf("  delete_ptr %s", (const char *)OPENSSL_sk_delete_ptr(st, e));
    printf(" shift %s", (const char *)OPENSSL_sk_shift(st));
    printf(" pop %s\n", (const char *)OPENSSL_sk_pop(st));
    show_stack("remaining", st);
    printf("  set %s\n", (const char *)OPENSSL_sk_set(dup, 0, "zulu"));
    show_stack("copy", dup);
    printf("  copy sorted %d\n", OPENSSL_sk_is_sorted(dup));
    OPENSSL_sk_zero(dup);
    printf("  zero %d\n", OPENSSL_sk_num(dup));
    OPENSSL_sk_free(dup);
    OPENSSL_sk_free(st);
    OPENSSL_STACK *r = OPENSSL_sk_new_reserve(NULL, 8);
    printf("  new_reserve %d reserve %d negative %d num %d\n", r != NULL,
           OPENSSL_sk_reserve(r, 16), OPENSSL_sk_reserve(r, -1), OPENSSL_sk_num(r));
    OPENSSL_sk_free(r);
}

static int frees;

static void ex_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl, void *argp)
{
    (void)parent;
    (void)ad;
    (void)idx;
    (void)argp;
    if (ptr != NULL)
        frees += (int)argl;
}

static void ex_data(void)
{
    printf("ex_data\n");
    int idx = CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_APP, 7, NULL, NULL, NULL, ex_free);
    printf("  index %d\n", idx >= 0);
    CRYPTO_EX_DATA ad;
    memset(&ad, 0, sizeof ad);
    static int obj, marker;
    printf("  new %d", CRYPTO_new_ex_data(CRYPTO_EX_INDEX_APP, &obj, &ad));
    printf(" get before %d", CRYPTO_get_ex_data(&ad, idx) == NULL);
    printf(" set %d", CRYPTO_set_ex_data(&ad, idx, &marker));
    printf(" get %d\n", CRYPTO_get_ex_data(&ad, idx) == &marker);
    CRYPTO_free_ex_data(CRYPTO_EX_INDEX_APP, &obj, &ad);
    printf("  free callback total %d\n", frees);
    printf("  free_ex_index %d\n", CRYPTO_free_ex_index(CRYPTO_EX_INDEX_APP, idx));
}

static void extensions(void)
{
    printf("X509_EXTENSION\n");
    X509_EXTENSION *ex = X509_EXTENSION_new();
    ASN1_OBJECT *o = OBJ_nid2obj(NID_basic_constraints);
    /* BasicConstraints cA=TRUE. */
    static const unsigned char der[] = {0x30, 0x03, 0x01, 0x01, 0xff};
    ASN1_OCTET_STRING *v = ASN1_OCTET_STRING_new();
    ASN1_OCTET_STRING_set(v, der, sizeof der);
    printf("  set_object %d", X509_EXTENSION_set_object(ex, o));
    printf(" set_data %d", X509_EXTENSION_set_data(ex, v));
    printf(" set_critical %d\n", X509_EXTENSION_set_critical(ex, 1));
    X509_EXTENSION *d = X509_EXTENSION_dup(ex);
    printf("  dup nid %d critical %d length %d\n",
           OBJ_obj2nid(X509_EXTENSION_get_object(d)), X509_EXTENSION_get_critical(d),
           ASN1_STRING_length(X509_EXTENSION_get_data(d)));
    const ASN1_OCTET_STRING *dv = X509_EXTENSION_get_data(d);
    printf("  value:");
    for (int i = 0; i < ASN1_STRING_length(dv); i++)
        printf("%02x", ASN1_STRING_get0_data(dv)[i]);
    printf("\n");
    ASN1_OCTET_STRING *v2 = ASN1_OCTET_STRING_dup(v);
    printf("  octet string dup cmp %d\n", ASN1_OCTET_STRING_cmp(v, v2));
    ASN1_OCTET_STRING_free(v2);
    ASN1_OCTET_STRING_free(v);
    X509_EXTENSION_free(d);
    X509_EXTENSION_free(ex);
}

static void hex(const char *what, const unsigned char *p, size_t n)
{
    printf("  %s %zu:", what, n);
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static void keys(void)
{
    printf("PEM / DER _ex\n");
    /* Deterministic X25519 keys (RFC 7748 §6.1). */
    static const unsigned char a_priv[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
    static const unsigned char b_priv[32] = {
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
        0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb};
    EVP_PKEY *a = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL, a_priv, 32);
    EVP_PKEY *b = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", NULL, b_priv, 32);

    BIO *m = BIO_new(BIO_s_mem());
    printf("  write PrivateKey_ex %d", PEM_write_bio_PrivateKey_ex(m, a, NULL, NULL, 0, NULL, NULL,
                                                                    NULL, NULL));
    printf(" PUBKEY_ex %d\n", PEM_write_bio_PUBKEY_ex(m, b, NULL, NULL));
    EVP_PKEY *a2 = PEM_read_bio_PrivateKey_ex(m, NULL, NULL, NULL, NULL, NULL);
    EVP_PKEY *b2 = PEM_read_bio_PUBKEY_ex(m, NULL, NULL, NULL, NULL, NULL);
    printf("  read back private %d public %d\n", EVP_PKEY_eq(a, a2), EVP_PKEY_eq(b, b2));
    BIO_free(m);

    unsigned char *der = NULL;
    int n = i2d_PrivateKey(a, &der);
    const unsigned char *p = der;
    EVP_PKEY *a3 = d2i_PrivateKey_ex(EVP_PKEY_X25519, NULL, &p, n, NULL, NULL);
    p = der;
    EVP_PKEY *a4 = d2i_AutoPrivateKey_ex(NULL, &p, n, NULL, NULL);
    printf("  d2i_PrivateKey_ex %d d2i_AutoPrivateKey_ex %d consumed %d\n", EVP_PKEY_eq(a, a3),
           EVP_PKEY_eq(a, a4), (int)(p - der) == n);
    OPENSSL_free(der);
    der = NULL;
    n = i2d_PUBKEY(b, &der);
    p = der;
    EVP_PKEY *b3 = d2i_PUBKEY_ex(NULL, &p, n, NULL, NULL);
    printf("  d2i_PUBKEY_ex %d\n", EVP_PKEY_eq(b, b3));
    OPENSSL_free(der);

    printf("Derivation _ex\n");
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, a, NULL);
    printf("  init_ex %d", EVP_PKEY_derive_init_ex(c, NULL));
    printf(" set_peer_ex %d\n", EVP_PKEY_derive_set_peer_ex(c, b2, 1));
    EVP_PKEY_CTX *c2 = EVP_PKEY_CTX_dup(c);
    unsigned char s1[32], s2[32];
    size_t l1 = sizeof s1, l2 = sizeof s2;
    printf("  derive %d", EVP_PKEY_derive(c, s1, &l1));
    printf(" dup derive %d\n", c2 != NULL && EVP_PKEY_derive(c2, s2, &l2) == 1);
    hex("shared", s1, l1);
    printf("  dup identical %d\n", l1 == l2 && memcmp(s1, s2, l1) == 0);
    EVP_PKEY_CTX_free(c2);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    EVP_PKEY_free(a2);
    EVP_PKEY_free(b2);
    EVP_PKEY_free(a3);
    EVP_PKEY_free(a4);
    EVP_PKEY_free(b3);
}

static void contexts(void)
{
    printf("Digest and cipher contexts\n");
    EVP_MD_CTX *m = EVP_MD_CTX_new(), *m2 = EVP_MD_CTX_new();
    EVP_DigestInit_ex(m, EVP_sha256(), NULL);
    EVP_DigestUpdate(m, "abc", 3);
    printf("  copy %d", EVP_MD_CTX_copy(m2, m));
    printf(" md %s", EVP_MD_get0_name(EVP_MD_CTX_md(m2)));
    EVP_MD *md = EVP_MD_CTX_get1_md(m2);
    printf(" get1_md %s up_ref %d\n", EVP_MD_get0_name(md), EVP_MD_up_ref(md));
    EVP_MD_free(md);
    EVP_MD_free(md);
    unsigned char d[32];
    unsigned int dl = 0;
    EVP_DigestFinal_ex(m2, d, &dl);
    hex("sha256(abc) from copy", d, dl);
    EVP_MD_CTX_free(m);
    EVP_MD_CTX_free(m2);

    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    static const unsigned char key[32] = {1}, iv[12] = {2};
    EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv);
    printf("  cipher %s", EVP_CIPHER_get0_name(EVP_CIPHER_CTX_cipher(c)));
    EVP_CIPHER *ci = EVP_CIPHER_CTX_get1_cipher(c);
    printf(" get1 %s\n", EVP_CIPHER_get0_name(ci));
    EVP_CIPHER_free(ci);
    size_t taglen = 12;
    OSSL_PARAM ps[2] = {OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, &taglen),
                        OSSL_PARAM_END};
    printf("  set_params tag length on encryption %d\n", EVP_CIPHER_CTX_set_params(c, ps));
    ERR_clear_error();
    EVP_CIPHER_CTX_free(c);

    HMAC_CTX *h = HMAC_CTX_new();
    HMAC_CTX_set_flags(h, 0);
    printf("  HMAC_Init %d", HMAC_Init(h, "key", 3, EVP_sha256()));
    HMAC_Update(h, (const unsigned char *)"abc", 3);
    unsigned char mac[32];
    unsigned int ml = 0;
    HMAC_Final(h, mac, &ml);
    printf("\n");
    hex("HMAC-SHA256", mac, ml);
    HMAC_CTX_free(h);
}

static void errors(void)
{
    printf("ERR_peek_*\n");
    ERR_clear_error();
    ERR_raise_data(ERR_LIB_USER, 100, "value=%d", 5);
    ERR_raise(ERR_LIB_USER, 101);
    const char *file = NULL, *func = NULL, *data = NULL;
    int line = 0, flags = 0;
    unsigned long e = ERR_peek_error_all(&file, &line, &func, &data, &flags);
    printf("  first %08lx func %s data %s line>0 %d file %d\n", e, func, data, line > 0,
           strstr(file, "libcrypto_misc.c") != NULL);
    e = ERR_peek_error_line(&file, &line);
    printf("  first line %08lx %d\n", e, line > 0);
    e = ERR_peek_error_line_data(&file, &line, &data, &flags);
    printf("  first data %08lx %s %d\n", e, data, (flags & ERR_TXT_STRING) != 0);
    e = ERR_peek_last_error_all(&file, &line, &func, &data, &flags);
    printf("  last %08lx func %s data [%s]\n", e, func, data);
    e = ERR_peek_last_error_func(&func);
    printf("  last func %08lx %s\n", e, func);
    e = ERR_peek_last_error_line_data(&file, &line, &data, &flags);
    printf("  last line data %08lx [%s]\n", e, data);
    ERR_clear_error();
}

static void params(void)
{
    printf("OSSL_PARAM_construct_*\n");
    int32_t i32 = -5;
    int64_t i64 = -6;
    long l = -7;
    uint64_t u64 = 8;
    unsigned long ul = 9;
    OSSL_PARAM p[5] = {OSSL_PARAM_construct_int32("i32", &i32),
                       OSSL_PARAM_construct_int64("i64", &i64),
                       OSSL_PARAM_construct_long("l", &l),
                       OSSL_PARAM_construct_uint64("u64", &u64),
                       OSSL_PARAM_construct_ulong("ul", &ul)};
    for (int i = 0; i < 5; i++)
        printf("  %s type %u size %zu\n", p[i].key, p[i].data_type, p[i].data_size);
}

static void bio_printf(BIO *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    BIO_vprintf(b, fmt, ap);
    va_end(ap);
}

static int bio_snprintf(char *buf, size_t n, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = BIO_vsnprintf(buf, n, fmt, ap);
    va_end(ap);
    return r;
}

static void misc(void)
{
    printf("Miscellaneous\n");
    BIO *b = BIO_new_ex(NULL, BIO_s_mem());
    BIO_set_flags(b, BIO_FLAGS_READ);
    printf("  flags %d", BIO_test_flags(b, BIO_FLAGS_READ) != 0);
    BIO_clear_flags(b, BIO_FLAGS_READ);
    printf(" cleared %d\n", BIO_test_flags(b, BIO_FLAGS_READ) != 0);
    bio_printf(b, "%s-%d", "vprintf", 42);
    char buf[64];
    int n = BIO_read(b, buf, sizeof buf - 1);
    printf("  vprintf [%.*s]\n", n, buf);
    printf("  vsnprintf %d", bio_snprintf(buf, sizeof buf, "%05d", 7));
    printf(" [%s]\n", buf);
    BIO_vfree(b);
    printf("  s_fd %d\n", BIO_s_fd() != NULL);

    static const unsigned char le[4] = {0x01, 0x02, 0x00, 0x00};
    BIGNUM *bn = BN_native2bn(le, sizeof le, NULL);
    char *h = BN_bn2hex(bn);
    printf("  native2bn %s\n", h);
    OPENSSL_free(h);
    BN_free(bn);

    char *r = OPENSSL_malloc(4);
    memcpy(r, "abc", 4);
    r = OPENSSL_realloc(r, 64);
    printf("  realloc [%s]\n", r);
    OPENSSL_free(r);

    ASN1_TIME *t = ASN1_TIME_new();
    ASN1_TIME_set_string(t, "20300101000000Z");
    ASN1_TIME *t2 = ASN1_TIME_dup(t);
    printf("  time dup cmp %d\n", ASN1_TIME_compare(t, t2));

    X509_NAME *nm = X509_NAME_new();
    X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)"exemple", -1, -1, 0);
    unsigned char *der = NULL;
    int len = i2d_X509_NAME(nm, &der);
    const unsigned char *p = der;
    X509_NAME *nm2 = d2i_X509_NAME(NULL, &p, len);
    printf("  d2i_X509_NAME cmp %d\n", X509_NAME_cmp(nm, nm2));
    OPENSSL_free(der);
    ASN1_OBJECT *o = OBJ_nid2obj(NID_organizationName);
    X509_NAME_ENTRY *ne = X509_NAME_ENTRY_create_by_OBJ(NULL, o, MBSTRING_ASC,
                                                        (const unsigned char *)"Org", -1);
    X509_NAME_ENTRY *ne2 = X509_NAME_ENTRY_dup(ne);
    printf("  entry dup nid %d", OBJ_obj2nid(X509_NAME_ENTRY_get_object(ne2)));
    printf(" set_object %d", X509_NAME_ENTRY_set_object(ne2, OBJ_nid2obj(NID_commonName)));
    printf(" nid %d\n", OBJ_obj2nid(X509_NAME_ENTRY_get_object(ne2)));
    X509_NAME_ENTRY_free(ne);
    X509_NAME_ENTRY_free(ne2);

    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    X509 *x = X509_new();
    X509_set_pubkey(x, k);
    printf("  set1_notAfter %d", X509_set1_notAfter(x, t));
    printf(" cmp_current_time %d", X509_cmp_current_time(X509_get0_notAfter(x)));
    EVP_PKEY *pub = X509_get_pubkey(x);
    printf(" get_pubkey %d\n", EVP_PKEY_eq(pub, k));
    EVP_PKEY_free(pub);
    X509_free(x);
    EVP_PKEY_free(k);
    X509_NAME_free(nm);
    X509_NAME_free(nm2);
    ASN1_TIME_free(t);
    ASN1_TIME_free(t2);
}

int main(void)
{
    stacks();
    ex_data();
    extensions();
    keys();
    contexts();
    errors();
    params();
    misc();
    return 0;
}
