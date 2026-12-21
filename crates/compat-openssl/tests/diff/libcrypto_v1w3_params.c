/*
 * v1 worker 3: OSSL_PARAM_BLD (BIGNUM, UTF-8 and octet strings),
 * OSSL_PARAM_locate / locate_const / merge / get_BN /
 * get_octet_string_ptr / free.
 */
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <stdio.h>
#include <string.h>

static void errs(const char *tag)
{
    unsigned long e;
    const char *data;
    int flags;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
}

static void show(const OSSL_PARAM *p)
{
    for (; p != NULL && p->key != NULL; p++)
        printf("  %s type %u size %zu\n", p->key, p->data_type, p->data_size);
}

static void get_bn(const OSSL_PARAM *p, const char *key)
{
    BIGNUM *bn = NULL;
    const OSSL_PARAM *q = OSSL_PARAM_locate_const(p, key);
    int r = OSSL_PARAM_get_BN(q, &bn);
    char *hex = bn != NULL ? BN_bn2hex(bn) : NULL;

    printf("get_BN %s: %d %s\n", key, r, hex != NULL ? hex : "-");
    OPENSSL_free(hex);
    BN_free(bn);
    errs(key);
}

int main(void)
{
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    BIGNUM *big = NULL, *neg = NULL, *zero = BN_new();
    OSSL_PARAM *p, *p2, *m;
    const void *ptr = NULL;
    size_t len = 0;
    unsigned char oct[5] = {1, 2, 3, 4, 5};
    unsigned char ptrval[3] = {9, 8, 7};
    void *ptrv = ptrval;
    OSSL_PARAM extra[3];

    BN_hex2bn(&big, "0102030405060708090A0B0C0D0E0F1011");
    BN_hex2bn(&neg, "-80");
    /* One push per statement: argument evaluation order is unspecified. */
    printf("push BN %d", OSSL_PARAM_BLD_push_BN(bld, "big", big));
    printf(" %d", OSSL_PARAM_BLD_push_BN(bld, "neg", neg));
    printf(" %d", OSSL_PARAM_BLD_push_BN(bld, "zero", zero));
    printf(" utf8 %d", OSSL_PARAM_BLD_push_utf8_string(bld, "group", "P-256", 0));
    printf(" %d", OSSL_PARAM_BLD_push_utf8_string(bld, "part", "abcdef", 3));
    printf(" octet %d\n", OSSL_PARAM_BLD_push_octet_string(bld, "oct", oct, sizeof(oct)));
    p = OSSL_PARAM_BLD_to_param(bld);
    show(p);
    printf("group '%s' part '%.*s'\n", (const char *)OSSL_PARAM_locate(p, "group")->data,
           (int)OSSL_PARAM_locate(p, "part")->data_size, (const char *)OSSL_PARAM_locate(p, "part")->data);
    printf("return_size unmodified %d\n", OSSL_PARAM_locate(p, "big")->return_size == OSSL_PARAM_UNMODIFIED);
    printf("locate missing %d\n", OSSL_PARAM_locate(p, "nothing") == NULL);
    get_bn(p, "big");
    get_bn(p, "neg");
    get_bn(p, "zero");
    get_bn(p, "group");
    printf("octet ptr %d", OSSL_PARAM_get_octet_string_ptr(OSSL_PARAM_locate_const(p, "oct"), &ptr, &len));
    printf(" len %zu same %d\n", len, ptr != NULL && memcmp(ptr, oct, 5) == 0);
    printf("octet ptr on utf8 %d\n", OSSL_PARAM_get_octet_string_ptr(OSSL_PARAM_locate_const(p, "group"), &ptr, &len));
    errs("octet on utf8");
    /* OSSL_PARAM_construct_octet_ptr, spelt out. */
    extra[0].key = "optr";
    extra[0].data_type = OSSL_PARAM_OCTET_PTR;
    extra[0].data = &ptrv;
    extra[0].data_size = sizeof(ptrval);
    extra[0].return_size = OSSL_PARAM_UNMODIFIED;
    extra[1] = OSSL_PARAM_construct_utf8_string("Group", (char *)"P-384", 0);
    extra[2] = OSSL_PARAM_construct_end();
    printf("octet_ptr %d", OSSL_PARAM_get_octet_string_ptr(&extra[0], &ptr, &len));
    printf(" len %zu same %d\n", len, ptr == ptrval);

    /* The builder is reusable after to_param. */
    OSSL_PARAM_BLD_push_utf8_string(bld, "again", "x", 0);
    p2 = OSSL_PARAM_BLD_to_param(bld);
    printf("second build:\n");
    show(p2);

    m = OSSL_PARAM_merge(p, extra);
    printf("merged:\n");
    show(m);
    OSSL_PARAM_free(m);
    m = OSSL_PARAM_merge(NULL, extra);
    printf("merged one side:\n");
    show(m);
    OSSL_PARAM_free(m);
    printf("merge NULL NULL %d\n", OSSL_PARAM_merge(NULL, NULL) == NULL);
    errs("merge");
    printf("get_BN NULL %d\n", OSSL_PARAM_get_BN(NULL, NULL));
    errs("get_BN NULL");

    OSSL_PARAM_free(p);
    OSSL_PARAM_free(p2);
    OSSL_PARAM_free(NULL);
    OSSL_PARAM_BLD_free(bld);
    OSSL_PARAM_BLD_free(NULL);
    BN_free(big);
    BN_free(neg);
    BN_free(zero);
    return 0;
}
