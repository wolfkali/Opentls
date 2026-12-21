/*
 * Differential test of the v1 ABI extension, worker 5 (decisions.md §1.28):
 * constant-time BIGNUM arithmetic (BN_sub, BN_div, BN_cmp, BN_is_bit_set,
 * BN_CTX_*, BN_print), low-level EC objects (EC_GROUP, EC_POINT, EC_KEY,
 * ECDSA_SIG, d2i/i2d_ECDSA_SIG, d2i_ECPKParameters) and RSA objects, as
 * libssh / libfido2 use them. Same binary run with the OpenSSL 4.0
 * libcrypto and with OpenTLS's, outputs compared byte for byte.
 * Intended deviations: policy_v1w5_refused.c.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <string.h>

static void reason(const char *tag)
{
    unsigned long e = ERR_peek_last_error();
    printf("[%s] lib=%d reason=%d\n", tag, ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();
}

static void hex(const char *label, const unsigned char *b, size_t n)
{
    printf("%s=", label);
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

static void bn(const char *label, const BIGNUM *a)
{
    char *s = a ? BN_bn2hex(a) : NULL;
    printf("%s=%s\n", label, s ? s : "(null)");
    OPENSSL_free(s);
}

static BIGNUM *H(const char *h)
{
    BIGNUM *b = NULL;
    BN_hex2bn(&b, h);
    return b;
}

static void bn_tests(void)
{
    static const char *vals[] = {
        "0", "1", "-1", "7", "-7", "FF", "100", "-10001",
        "123456789ABCDEF0123456789ABCDEF", "-FEDCBA98765432100011",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "100000000000000000000000000000005", "100000001",
    };
    size_t n = sizeof(vals) / sizeof(vals[0]);
    BN_CTX *ctx = BN_CTX_new();
    BIO *out = BIO_new_fp(stdout, BIO_NOCLOSE);

    printf("== bn\n");
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            BN_CTX_start(ctx);
            BIGNUM *a = BN_CTX_get(ctx), *b = BN_CTX_get(ctx);
            BIGNUM *q = BN_CTX_get(ctx), *r = BN_CTX_get(ctx);
            BIGNUM *t = H(vals[i]), *u = H(vals[j]);
            BN_copy(a, t);
            BN_copy(b, u);
            printf("%s ? %s: cmp=%d ucmp=%d", vals[i], vals[j], BN_cmp(a, b), BN_ucmp(a, b));
            printf(" sub=%d ", BN_sub(r, a, b));
            BN_print(out, r);
            BIO_flush(out);
            int ok = BN_div(q, r, a, b, ctx);
            printf(" div=%d", ok);
            if (ok) {
                printf(" q=");
                BN_print(out, q);
                BIO_flush(out);
                printf(" r=");
                BN_print(out, r);
                BIO_flush(out);
            } else {
                unsigned long e = ERR_get_error();
                printf(" err=%d/%d", ERR_GET_LIB(e), ERR_GET_REASON(e));
                ERR_clear_error();
            }
            printf("\n");
            BN_free(t);
            BN_free(u);
            BN_CTX_end(ctx);
        }
    }
    /* Aliasing: a = a - b, b = a - b; quotient only, remainder only. */
    BIGNUM *a = H("-7"), *b = H("2"), *q = BN_new();
    printf("alias sub=%d ", BN_sub(a, a, b));
    BN_print(out, a);
    BIO_flush(out);
    printf(" sub=%d ", BN_sub(a, b, a));
    BN_print(out, a);
    BIO_flush(out);
    printf(" qonly=%d ", BN_div(q, NULL, a, b, ctx));
    BN_print(out, q);
    BIO_flush(out);
    printf(" ronly=%d ", BN_div(NULL, q, a, b, ctx));
    BN_print(out, q);
    BIO_flush(out);
    printf("\n");
    for (int i = -1; i < 10; i++)
        printf("bit%d=%d ", i, BN_is_bit_set(a, i));
    printf("\n");
    printf("one: is_one=%d cmp=%d\n", BN_is_one(BN_value_one()), BN_cmp(BN_value_one(), b));
    BN_set_flags(a, BN_FLG_CONSTTIME);
    printf("consttime sub=%d ", BN_sub(a, a, BN_value_one()));
    BN_print(out, a);
    BIO_flush(out);
    printf("\n");
    BN_zero(q);
    printf("print zero: ");
    BN_print(out, q);
    BIO_flush(out);
    printf("\n");
    BN_free(a);
    BN_free(b);
    BN_free(q);
    BIO_free(out);
    BN_CTX_free(ctx);
}

static void point_print(const char *tag, const EC_GROUP *g, const EC_POINT *p)
{
    unsigned char buf[200];
    for (int form = 2; form <= 6; form += 2) {
        size_t need = EC_POINT_point2oct(g, p, form, NULL, 0, NULL);
        size_t n = EC_POINT_point2oct(g, p, form, buf, sizeof(buf), NULL);
        printf("%s form%d need=%zu ", tag, form, need);
        hex("oct", buf, n);
    }
    BIGNUM *x = BN_new(), *y = BN_new();
    int ok = EC_POINT_get_affine_coordinates_GFp(g, p, x, y, NULL);
    printf("%s affine=%d\n", tag, ok);
    if (ok) {
        bn(" x", x);
        bn(" y", y);
    } else {
        reason("affine");
    }
    printf("%s on_curve=%d\n", tag, EC_POINT_is_on_curve(g, p, NULL));
    BN_free(x);
    BN_free(y);
}

static void ec_tests(int nid)
{
    printf("== ec %d (%s)\n", nid, OSSL_EC_curve_nid2name(nid));
    EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);
    EC_GROUP *g2 = EC_GROUP_new_by_curve_name_ex(NULL, NULL, nid);
    printf("curve=%d %d\n", EC_GROUP_get_curve_name(g), EC_GROUP_get_curve_name(g2));
    EC_POINT *p = EC_POINT_new(g), *q = EC_POINT_new(g);
    point_print("inf", g, p);

    /* Scalars: small, large (≥ n), negative; n·G, m·Q, both. */
    static const char *ks[] = {
        "1", "2", "3", "DEADBEEF",
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "-5", "0",
    };
    for (size_t i = 0; i < sizeof(ks) / sizeof(ks[0]); i++) {
        BIGNUM *k = H(ks[i]);
        printf("mul(%s)=%d\n", ks[i], EC_POINT_mul(g, p, k, NULL, NULL, NULL));
        point_print("kG", g, p);
        BN_free(k);
    }
    BIGNUM *k = H("1234567890ABCDEF"), *m = H("FEDCBA987654321");
    EC_POINT_mul(g, q, k, NULL, NULL, NULL);
    printf("mul(mQ)=%d\n", EC_POINT_mul(g, p, NULL, q, m, NULL));
    point_print("mQ", g, p);
    printf("mul(nG+mQ)=%d\n", EC_POINT_mul(g, p, k, q, m, NULL));
    point_print("nG+mQ", g, p);
    printf("mul(none)=%d\n", EC_POINT_mul(g, p, NULL, NULL, NULL, NULL));
    point_print("none", g, p);

    /* Encodings back: compressed, uncompressed, hybrid, infinity, bad. */
    unsigned char buf[200];
    for (int form = 2; form <= 6; form += 2) {
        size_t len = EC_POINT_point2oct(g, q, form, buf, sizeof(buf), NULL);
        printf("o2p form%d=%d\n", form, EC_POINT_oct2point(g, p, buf, len, NULL));
        point_print("back", g, p);
    }
    size_t len = EC_POINT_point2oct(g, q, 4, buf, sizeof(buf), NULL);
    buf[len - 1] ^= 1;
    printf("o2p offcurve=%d\n", EC_POINT_oct2point(g, p, buf, len, NULL));
    reason("offcurve");
    buf[0] = 9;
    printf("o2p badform=%d\n", EC_POINT_oct2point(g, p, buf, len, NULL));
    reason("badform");
    printf("o2p empty=%d\n", EC_POINT_oct2point(g, p, buf, 0, NULL));
    reason("empty");
    buf[0] = 0;
    printf("o2p inf=%d\n", EC_POINT_oct2point(g, p, buf, 1, NULL));
    printf("p2o small=%zu\n", EC_POINT_point2oct(g, q, 4, buf, 10, NULL));
    reason("small");
    printf("p2o badform=%zu\n", EC_POINT_point2oct(g, q, 5, buf, sizeof(buf), NULL));
    ERR_clear_error();

    /* Affine coordinates in. */
    BIGNUM *x = BN_new(), *y = BN_new();
    EC_POINT_get_affine_coordinates_GFp(g, q, x, y, NULL);
    printf("set_affine=%d\n", EC_POINT_set_affine_coordinates_GFp(g, p, x, y, NULL));
    point_print("set", g, p);
    BN_sub(y, y, BN_value_one());
    printf("set_affine(bad)=%d\n", EC_POINT_set_affine_coordinates_GFp(g, p, x, y, NULL));
    reason("set_affine");

    /* EC_KEY. */
    EC_KEY *ek = EC_KEY_new_by_curve_name(nid);
    printf("key group=%d priv=%s pub=%s\n", EC_GROUP_get_curve_name(EC_KEY_get0_group(ek)),
           EC_KEY_get0_private_key(ek) ? "set" : "null",
           EC_KEY_get0_public_key(ek) ? "set" : "null");
    printf("set_priv=%d\n", EC_KEY_set_private_key(ek, k));
    bn("priv", EC_KEY_get0_private_key(ek));
    printf("set_pub=%d\n", EC_KEY_set_public_key(ek, q));
    point_print("pub", g, EC_KEY_get0_public_key(ek));
    printf("set_priv(NULL)=%d priv=%s\n", EC_KEY_set_private_key(ek, NULL),
           EC_KEY_get0_private_key(ek) ? "set" : "null");
    ERR_clear_error();

    /* EVP_PKEY_assign / get0_EC_KEY. */
    EC_KEY_set_private_key(ek, k);
    EVP_PKEY *pk = EVP_PKEY_new();
    printf("assign=%d", EVP_PKEY_assign(pk, EVP_PKEY_EC, ek));
    printf(" id=%d bits=%d\n", EVP_PKEY_get_id(pk), EVP_PKEY_get_bits(pk));
    const EC_KEY *back = EVP_PKEY_get0_EC_KEY(pk);
    printf("get0 same=%d\n", back == ek);
    bn("get0 priv", EC_KEY_get0_private_key(back));
    point_print("get0 pub", g, EC_KEY_get0_public_key(back));
    char gname[64];
    size_t glen = 0;
    printf("group_name=%d ", EVP_PKEY_get_group_name(pk, gname, sizeof(gname), &glen));
    printf("%s %zu\n", gname, glen);
    EVP_PKEY_free(pk);

    /* get0_EC_KEY of a generated key: public part consistent. */
    EVP_PKEY *gen = EVP_PKEY_Q_keygen(NULL, NULL, "EC", nid == 415 ? "P-256" : "P-384");
    const EC_KEY *gk = EVP_PKEY_get0_EC_KEY(gen);
    EC_POINT *chk = EC_POINT_new(g);
    EC_POINT_mul(g, chk, EC_KEY_get0_private_key(gk), NULL, NULL, NULL);
    unsigned char b1[200], b2[200];
    size_t l1 = EC_POINT_point2oct(g, chk, 4, b1, sizeof(b1), NULL);
    size_t l2 = EC_POINT_point2oct(g, EC_KEY_get0_public_key(gk), 4, b2, sizeof(b2), NULL);
    printf("generated d*G==Q: %d\n", l1 == l2 && memcmp(b1, b2, l1) == 0);
    printf("get0_RSA(EC)=%s\n", EVP_PKEY_get0_RSA(gen) ? "set" : "null");
    reason("get0_RSA");
    EC_POINT_free(chk);
    EVP_PKEY_free(gen);

    /* d2i_ECPKParameters (named curve, trailing data allowed). */
    static const unsigned char p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0xff};
    static const unsigned char p384[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22};
    const unsigned char *pp = nid == 415 ? p256 : p384;
    const unsigned char *start = pp;
    EC_GROUP *dg = d2i_ECPKParameters(NULL, &pp, nid == 415 ? sizeof(p256) : sizeof(p384));
    printf("d2i_ECPKParameters=%d used=%d\n", dg ? EC_GROUP_get_curve_name(dg) : 0, (int)(pp - start));
    EC_GROUP_free(dg);

    BN_free(k);
    BN_free(m);
    BN_free(x);
    BN_free(y);
    EC_POINT_free(p);
    EC_POINT_free(q);
    EC_GROUP_free(g);
    EC_GROUP_free(g2);
}

static void sig_tests(void)
{
    printf("== ecdsa_sig\n");
    ECDSA_SIG *s = ECDSA_SIG_new();
    const BIGNUM *r = NULL, *t = NULL;
    ECDSA_SIG_get0(s, &r, &t);
    printf("new: r=%s s=%s\n", r ? "set" : "null", t ? "set" : "null");
    printf("set0(NULL)=%d\n", ECDSA_SIG_set0(s, NULL, NULL));
    printf("set0=%d\n", ECDSA_SIG_set0(s, H("80"), H("0123456789ABCDEF0123456789ABCDEF")));
    ECDSA_SIG_get0(s, &r, NULL);
    bn("r", r);
    ECDSA_SIG_get0(s, NULL, &t);
    bn("s", t);
    printf("i2d len=%d\n", i2d_ECDSA_SIG(s, NULL));
    unsigned char *der = NULL;
    int n = i2d_ECDSA_SIG(s, &der);
    hex("der", der, n);
    unsigned char buf[100], *w = buf;
    printf("i2d into=%d advanced=%d\n", i2d_ECDSA_SIG(s, &w), (int)(w - buf));
    unsigned char ext[100];
    memcpy(ext, der, n);
    ext[n] = 0x42;
    const unsigned char *p = ext;
    ECDSA_SIG *back = d2i_ECDSA_SIG(NULL, &p, n + 1);
    printf("d2i=%s used=%d\n", back ? "ok" : "NULL", (int)(p - ext));
    ECDSA_SIG_get0(back, &r, &t);
    bn("r", r);
    bn("s", t);
    /* Reuse of *a. */
    p = der;
    ECDSA_SIG *again = d2i_ECDSA_SIG(&back, &p, n);
    printf("d2i reuse=%d\n", again == back);
    p = der;
    printf("d2i truncated=%s\n", d2i_ECDSA_SIG(NULL, &p, n - 1) ? "ok" : "NULL");
    ERR_clear_error();
    OPENSSL_free(der);
    ECDSA_SIG_free(s);
    ECDSA_SIG_free(back);
}

static void rsa_tests(void)
{
    printf("== rsa\n");
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    const RSA *r = EVP_PKEY_get0_RSA(k);
    const BIGNUM *n = NULL, *e = NULL, *d = NULL;
    RSA_get0_key(r, &n, &e, &d);
    printf("bits=%d flags=%x n=%d e=%s d=%s\n", RSA_bits(r), RSA_flags(r), BN_num_bits(n),
           BN_bn2hex(e), d ? "set" : "null");
    RSA *r1 = EVP_PKEY_get1_RSA(k);
    printf("get1 same=%d\n", r1 == r);
    RSA_free(r1);

    /* Public key rebuilt through RSA_set0_key + EVP_PKEY_assign. */
    RSA *pub = RSA_new();
    printf("set0_key(NULL)=%d\n", RSA_set0_key(pub, NULL, NULL, NULL));
    printf("set0_key=%d\n", RSA_set0_key(pub, BN_dup(n), BN_dup(e), NULL));
    printf("pub bits=%d\n", RSA_bits(pub));
    EVP_PKEY *pk = EVP_PKEY_new();
    printf("assign=%d", EVP_PKEY_assign(pk, EVP_PKEY_RSA, pub));
    printf(" id=%d bits=%d eq=%d\n", EVP_PKEY_get_id(pk), EVP_PKEY_get_bits(pk), EVP_PKEY_eq(pk, k));
    printf("get0 same=%d\n", EVP_PKEY_get0_RSA(pk) == pub);
    printf("get0_EC_KEY(RSA)=%s\n", EVP_PKEY_get0_EC_KEY(pk) ? "set" : "null");
    reason("get0_EC_KEY");
    EVP_PKEY_free(pk);
    EVP_PKEY_free(k);
}

int main(void)
{
    bn_tests();
    ec_tests(415);
    ec_tests(715);
    sig_tests();
    rsa_tests();
    return 0;
}
