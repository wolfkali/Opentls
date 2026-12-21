/*
 * Policy test, worker 8 (decisions.md §1.29): EC_KEY_set_private_key and
 * EVP_PKEY_assign accept an out-of-range scalar, as OpenSSL 4.0
 * (libcrypto_v1w8_ec_shared.c), but the scalar is checked when the key is
 * used: OpenSSL signs with d = 0, n, n + 1 or -1 and derives with some of
 * them; OpenTLS fails cleanly (provider signature or derivation failure) and never produces a
 * signature or a shared secret from an invalid scalar. A scalar that does
 * not match the public point is treated the same way. A valid key still
 * signs and derives.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>

static void errs(const char *tag)
{
    unsigned long e;
    printf(" [%s", tag);
    while ((e = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" %s", buf);
    }
    printf("]\n");
}

/* d.G for a valid scalar given in hexadecimal. */
static EC_POINT *mul_g(const EC_GROUP *g, const char *d_hex)
{
    BIGNUM *d = NULL;
    EC_POINT *q = EC_POINT_new(g);
    BN_hex2bn(&d, d_hex);
    EC_POINT_mul(g, q, d, NULL, NULL, NULL);
    BN_free(d);
    return q;
}

static void use(const char *label, const char *d_hex, const char *pub_hex)
{
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP *g = EC_KEY_get0_group(k);
    BIGNUM *d = NULL;
    BN_hex2bn(&d, d_hex);
    printf("%s: set=%d", label, EC_KEY_set_private_key(k, d));
    BN_free(d);
    if (pub_hex != NULL) {
        EC_POINT *q = mul_g(g, pub_hex);
        printf(" set_pub=%d", EC_KEY_set_public_key(k, q));
        EC_POINT_free(q);
    }
    EVP_PKEY *pk = EVP_PKEY_new();
    printf(" assign=%d", EVP_PKEY_assign(pk, EVP_PKEY_EC, k));
    errs("assign");

    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL);
    unsigned char dg[32] = {1}, sig[128];
    size_t sl = sizeof(sig);
    printf("  sign_init=%d", EVP_PKEY_sign_init(c));
    printf(" sign=%d", EVP_PKEY_sign(c, sig, &sl, dg, sizeof(dg)));
    errs("sign");
    EVP_PKEY_CTX_free(c);

    EVP_MD_CTX *m = EVP_MD_CTX_new();
    sl = sizeof(sig);
    printf("  digest_sign_init=%d", EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, pk));
    printf(" digest_sign=%d", EVP_DigestSign(m, sig, &sl, dg, sizeof(dg)));
    errs("digest_sign");
    EVP_MD_CTX_free(m);

    EVP_PKEY *peer = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    unsigned char sec[64];
    size_t secl = sizeof(sec);
    c = EVP_PKEY_CTX_new(pk, NULL);
    printf("  derive_init=%d", EVP_PKEY_derive_init(c));
    printf(" set_peer=%d", EVP_PKEY_derive_set_peer(c, peer));
    printf(" derive=%d", EVP_PKEY_derive(c, sec, &secl));
    errs("derive");
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(pk);
}

int main(void)
{
    static const char n[] = "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551";
    use("valid d=C0FFEE", "C0FFEE", NULL);
    use("valid d=C0FFEE with Q", "C0FFEE", "C0FFEE");
    use("d=0", "0", NULL);
    use("d=n", n, NULL);
    use("d=n+1", "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632552", NULL);
    use("d=-1", "-1", NULL);
    use("d=2^300", "1000000000000000000000000000000000000000000000000000000000000000000000000000", NULL);
    use("d=0 with Q=G", "0", "1");
    use("d=n with Q=G", n, "1");
    use("d=-1 with Q=G", "-1", "1");
    use("d=C0FFEE with Q=2G (mismatch)", "C0FFEE", "2");
    return 0;
}
