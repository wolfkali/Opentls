/*
 * libcrypto differential: the remaining functions HAProxy 3.4 imports.
 * ECDSA_SIG_get0_r / _s, EC_POINT_set_affine_coordinates, i2a_ASN1_STRING,
 * PEM_read_PrivateKey, NCONF_new / NCONF_free (empty object given to
 * X509V3_EXT_nconf), OSSL_PROVIDER_do_all / get0_name /
 * set_default_search_path, EVP_set_default_properties (queries both accept),
 * RAND_keep_random_devices_open. The key is generated at run time.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/conf.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>

static int show(OSSL_PROVIDER *p, void *arg)
{
    printf("  %s\n", OSSL_PROVIDER_get0_name(p));
    ++*(int *)arg;
    return 1;
}

static int stop(OSSL_PROVIDER *p, void *arg)
{
    (void)p;
    ++*(int *)arg;
    return 0;
}

int main(void)
{
    printf("== providers\n");
    int n = 0;
    printf("do_all %d", OSSL_PROVIDER_do_all(NULL, show, &n));
    printf(" count %d\n", n);
    n = 0;
    printf("stopped %d", OSSL_PROVIDER_do_all(NULL, stop, &n));
    printf(" count %d\n", n);
    OSSL_PROVIDER *d = OSSL_PROVIDER_load(NULL, "default"), *b = OSSL_PROVIDER_load(NULL, "base");
    n = 0;
    printf("do_all %d", OSSL_PROVIDER_do_all(NULL, show, &n));
    printf(" count %d name %s\n", n, OSSL_PROVIDER_get0_name(b));
    OSSL_PROVIDER_unload(b);
    OSSL_PROVIDER_unload(d);
    printf("search path %d %d\n", OSSL_PROVIDER_set_default_search_path(NULL, "/nonexistent"),
           OSSL_PROVIDER_set_default_search_path(NULL, NULL));

    printf("== default properties\n");
    static const char *const q[] = {"provider=default", "?fips=yes", "fips=no", ""};
    for (size_t i = 0; i < sizeof q / sizeof *q; i++) {
        int r = EVP_set_default_properties(NULL, q[i]);
        EVP_MD *md = EVP_MD_fetch(NULL, "SHA256", NULL);
        printf("%s: %d fetch %d\n", q[i], r, md != NULL);
        EVP_MD_free(md);
    }
    printf("malformed %d", EVP_set_default_properties(NULL, "a b=c"));
    printf(" error %d\n", ERR_peek_error() != 0);
    ERR_clear_error();

    printf("== ECDSA signature\n");
    ECDSA_SIG *sig = ECDSA_SIG_new();
    printf("empty %d %d\n", ECDSA_SIG_get0_r(sig) != NULL, ECDSA_SIG_get0_s(sig) != NULL);
    BIGNUM *r = BN_new(), *s = BN_new();
    BN_set_word(r, 1234);
    BN_set_word(s, 5678);
    printf("set0 %d\n", ECDSA_SIG_set0(sig, r, s));
    printf("same %d %d value %lu %lu\n", ECDSA_SIG_get0_r(sig) == r, ECDSA_SIG_get0_s(sig) == s,
           BN_get_word(ECDSA_SIG_get0_r(sig)), BN_get_word(ECDSA_SIG_get0_s(sig)));
    ECDSA_SIG_free(sig);

    printf("== affine coordinates\n");
    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT *p = EC_POINT_new(g);
    /* The generator (public constant). */
    BIGNUM *x = NULL, *y = NULL;
    BN_hex2bn(&x, "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296");
    BN_hex2bn(&y, "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
    printf("generator %d", EC_POINT_set_affine_coordinates(g, p, x, y, NULL));
    unsigned char enc[65], want[65] = {4};
    BN_bn2binpad(x, want + 1, 32);
    BN_bn2binpad(y, want + 33, 32);
    size_t len = EC_POINT_point2oct(g, p, POINT_CONVERSION_UNCOMPRESSED, enc, sizeof enc, NULL);
    printf(" same %d\n", len == 65 && memcmp(enc, want, 65) == 0);
    BN_hex2bn(&y, "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F6");
    printf("off the curve %d", EC_POINT_set_affine_coordinates(g, p, x, y, NULL));
    printf(" error %d\n", ERR_GET_REASON(ERR_peek_last_error()));
    ERR_clear_error();
    BN_free(x);
    BN_free(y);
    EC_POINT_free(p);
    EC_GROUP_free(g);

    printf("== i2a_ASN1_STRING\n");
    BIO *out = BIO_new_fp(stdout, BIO_NOCLOSE);
    ASN1_STRING *a = ASN1_STRING_type_new(V_ASN1_OCTET_STRING);
    unsigned char data[80];
    for (size_t i = 0; i < sizeof data; i++)
        data[i] = (unsigned char)(i * 7);
    static const int lens[] = {0, 1, 35, 36, 80};
    for (size_t i = 0; i < sizeof lens / sizeof *lens; i++) {
        ASN1_STRING_set(a, data, lens[i]);
        int w = i2a_ASN1_STRING(out, a, V_ASN1_OCTET_STRING);
        BIO_flush(out);
        printf(" -> %d\n", w);
    }
    printf("null %d\n", i2a_ASN1_STRING(out, NULL, 0));
    ASN1_STRING_free(a);
    BIO_free(out);

    printf("== private key from a FILE\n");
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    FILE *f = tmpfile();
    BIO *w = BIO_new_fp(f, BIO_NOCLOSE);
    PEM_write_bio_PrivateKey(w, k, EVP_aes_256_cbc(), NULL, 0, NULL, (void *)"mot de passe");
    BIO_free(w);
    rewind(f);
    EVP_PKEY *k2 = PEM_read_PrivateKey(f, NULL, NULL, (void *)"mot de passe");
    printf("read %d same %d\n", k2 != NULL, k2 && EVP_PKEY_eq(k, k2) == 1);
    printf("at the end %d", PEM_read_PrivateKey(f, NULL, NULL, NULL) != NULL);
    printf(" error %d\n", ERR_GET_REASON(ERR_peek_last_error()));
    ERR_clear_error();
    rewind(f);
    printf("wrong password %d", PEM_read_PrivateKey(f, NULL, NULL, (void *)"autre") != NULL);
    printf(" error %d\n", ERR_peek_error() != 0);
    ERR_clear_error();
    fclose(f);
    EVP_PKEY_free(k);
    EVP_PKEY_free(k2);

    printf("== empty configuration\n");
    CONF *c = NCONF_new(NULL);
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, NULL, NULL, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_nconf(c, &ctx, "basicConstraints", "CA:FALSE");
    printf("new %d extension %d\n", c != NULL, e != NULL);
    X509_EXTENSION_free(e);
    NCONF_free(c);
    NCONF_free(NULL);

    RAND_keep_random_devices_open(0);
    RAND_keep_random_devices_open(1);
    unsigned char rnd[8];
    printf("random %d\n", RAND_bytes(rnd, sizeof rnd));
    return 0;
}
