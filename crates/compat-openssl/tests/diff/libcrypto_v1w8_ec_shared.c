/*
 * Differential test, worker 8 (decisions.md §1.29, deviations aligned with
 * OpenSSL 4.0):
 * - EC_KEY_set_private_key stores any value (0, n, n + 1, negative, wider
 *   than the order) and EVP_PKEY_assign accepts such an EC_KEY; the use of
 *   the invalid scalar is checked in policy_v1w8_ec_scalar.c (OpenSSL
 *   signs with it, OpenTLS refuses);
 * - EVP_PKEY_assign and EVP_PKEY_copy_parameters modify a shared key in
 *   place (every holder sees the new material).
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>

/* P-256 order and generator (uncompressed). */
static const char N_HEX[] = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
static const unsigned char G_OCT[] = {
    0x04, 0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63,
    0xA4, 0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39,
    0x45, 0xD8, 0x98, 0xC2, 0x96, 0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E,
    0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E,
    0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5};

/* Value of a hexadecimal string (into *d, reused). */
static BIGNUM *num(BIGNUM **d, const char *hexs)
{
    BN_hex2bn(d, hexs);
    return *d;
}

static void errs(const char *tag)
{
    unsigned long e;
    printf(" [%s", tag);
    while ((e = ERR_get_error()) != 0)
        printf(" lib=%d reason=%d", ERR_GET_LIB(e), ERR_GET_REASON(e));
    printf("]\n");
}

static void scalar(const char *label, const BIGNUM *d, int with_pub)
{
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP *g = EC_KEY_get0_group(k);
    if (with_pub) {
        EC_POINT *p = EC_POINT_new(g);
        EC_POINT_oct2point(g, p, G_OCT, sizeof(G_OCT), NULL);
        EC_KEY_set_public_key(k, p);
        EC_POINT_free(p);
    }
    int r = EC_KEY_set_private_key(k, d);
    printf("%s pub=%d set=%d", label, with_pub, r);
    const BIGNUM *got = EC_KEY_get0_private_key(k);
    char *h = got ? BN_bn2hex(got) : NULL;
    printf(" stored=%s", h ? h : "(null)");
    OPENSSL_free(h);
    printf(" cmp=%d", got ? BN_cmp(got, d) : -2);
    errs("set");
    EVP_PKEY *pk = EVP_PKEY_new();
    int a = EVP_PKEY_assign(pk, EVP_PKEY_EC, k);
    printf("  assign=%d", a);
    printf(" id=%d bits=%d", EVP_PKEY_get_id(pk), EVP_PKEY_get_bits(pk));
    printf(" same=%d", EVP_PKEY_get0_EC_KEY(pk) == k);
    errs("assign");
    if (!a)
        EC_KEY_free(k);
    EVP_PKEY_free(pk);
}

static void scalars(void)
{
    printf("== EC_KEY_set_private_key\n");
    static const char *const values[][2] = {
        {"0", "0"},
        {"1", "1"},
        {"n-1", "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550"},
        {"n", N_HEX},
        {"n+1", "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632552"},
        {"2^300", "1000000000000000000000000000000000000000000000000000000000000000000000000000"},
        {"-1", "-1"},
        {"-n", "-FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"},
    };
    BIGNUM *d = NULL;
    for (int wp = 0; wp < 2; wp++)
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++)
            scalar(values[i][0], num(&d, values[i][1]), wp);
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_set_private_key(k, num(&d, "1"));
    int r = EC_KEY_set_private_key(k, NULL);
    printf("set(NULL)=%d priv=%s", r, EC_KEY_get0_private_key(k) ? "set" : "null");
    errs("null");
    EC_KEY_free(k);
    BN_free(d);
}

/* EC_KEY with private scalar d and public point d.G. */
static EC_KEY *pair(int nid, const char *d_hex)
{
    BIGNUM *d = NULL;
    EC_KEY *k = EC_KEY_new_by_curve_name(nid);
    const EC_GROUP *g = EC_KEY_get0_group(k);
    EC_POINT *q = EC_POINT_new(g);
    BN_hex2bn(&d, d_hex);
    int ok = EC_POINT_mul(g, q, d, NULL, NULL, NULL);
    ok &= EC_KEY_set_private_key(k, d);
    ok &= EC_KEY_set_public_key(k, q);
    printf("pair(%d)=%d ", nid, ok);
    EC_POINT_free(q);
    BN_free(d);
    return k;
}

static void shared(void)
{
    printf("== shared keys\n");
    EVP_PKEY *pk = EVP_PKEY_new();
    printf("up_ref=%d ", EVP_PKEY_up_ref(pk));
    EVP_PKEY *other = pk; /* second holder */
    EC_KEY *e256 = pair(NID_X9_62_prime256v1, "C0FFEE");
    int r = EVP_PKEY_assign(pk, EVP_PKEY_EC, e256);
    printf("assign=%d", r);
    printf(" id=%d bits=%d", EVP_PKEY_get_id(other), EVP_PKEY_get_bits(other));
    printf(" same=%d", EVP_PKEY_get0_EC_KEY(other) == e256);
    errs("assign shared");

    /* Replaced again, while shared, with a P-384 key. */
    EC_KEY *e384 = pair(NID_secp384r1, "BADC0FFEE0DDF00D");
    r = EVP_PKEY_assign(pk, EVP_PKEY_EC, e384);
    printf("reassign=%d", r);
    printf(" bits=%d", EVP_PKEY_get_bits(other));
    printf(" same=%d", EVP_PKEY_get0_EC_KEY(other) == e384);
    errs("reassign shared");

    /* The new material is used for signing by every holder. */
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(other, NULL);
    unsigned char dg[48] = {1}, sig[160];
    size_t sl = sizeof(sig);
    printf("sign init=%d", EVP_PKEY_sign_init(c));
    printf(" sign=%d", EVP_PKEY_sign(c, sig, &sl, dg, sizeof(dg)));
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new(pk, NULL);
    printf(" verify init=%d", EVP_PKEY_verify_init(c));
    printf(" verify=%d", EVP_PKEY_verify(c, sig, sl, dg, sizeof(dg)));
    EVP_PKEY_CTX_free(c);
    errs("sign");
    EVP_PKEY_free(other);
    EVP_PKEY_free(pk);

    /* copy_parameters into a shared empty key. */
    EVP_PKEY *from = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    EVP_PKEY *to = EVP_PKEY_new();
    EVP_PKEY_up_ref(to);
    r = EVP_PKEY_copy_parameters(to, from);
    printf("copy shared=%d", r);
    printf(" id=%d bits=%d", EVP_PKEY_get_id(to), EVP_PKEY_get_bits(to));
    errs("copy shared");
    printf("copy again=%d", EVP_PKEY_copy_parameters(to, from));
    errs("copy again");
    EVP_PKEY_free(to);
    EVP_PKEY_free(to);
    EVP_PKEY_free(from);
}

int main(void)
{
    scalars();
    shared();
    return 0;
}
