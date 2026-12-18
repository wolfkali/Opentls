/*
 * libcrypto differential: PKCS#12 made and read by the same library
 * (PKCS12_create with PBES2 AES-256-CBC bags, explicit iteration counts),
 * DER and BIO round trips, PKCS12_verify_mac, PKCS12_mac_present and
 * PKCS12_parse (key, matching certificate, other certificates appended to
 * *ca, partial outputs, wrong password), files without MAC or encryption,
 * mismatched key and certificate. Keys and certificates are generated at
 * run time. The bytes differ (OpenTLS writes a PBMAC1 MAC, OpenSSL a
 * classic one): only the observable results are compared.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

static X509 *make_cert(EVP_PKEY *key, const char *cn, long serial)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), serial);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    X509_sign(c, key, EVP_sha256());
    return c;
}

static void errors(const char *what)
{
    unsigned long e;
    printf("  [%s]", what);
    while ((e = ERR_get_error()) != 0)
        printf(" lib=%d reason=%d", ERR_GET_LIB(e), ERR_GET_REASON(e));
    printf("\n");
}

static void show(const char *label, int r, EVP_PKEY *k, EVP_PKEY *want_k, X509 *c, X509 *want_c,
                 STACK_OF(X509) *ca)
{
    char name[128] = "-";
    printf("%s: %d key %s cert %s ca %d", label, r,
           k == NULL ? "none" : (EVP_PKEY_eq(k, want_k) == 1 ? "match" : "other"),
           c == NULL ? "none" : (X509_cmp(c, want_c) == 0 ? "match" : "other"),
           ca == NULL ? -1 : sk_X509_num(ca));
    for (int i = 0; ca != NULL && i < sk_X509_num(ca); i++) {
        X509_NAME_oneline(X509_get_subject_name(sk_X509_value(ca, i)), name, sizeof(name));
        printf(" %s", name);
    }
    printf("\n");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    EVP_PKEY *k1 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *k2 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *c1 = make_cert(k1, "entity", 1), *c2 = make_cert(k2, "extra", 2);
    STACK_OF(X509) *chain = sk_X509_new_null();
    sk_X509_push(chain, c2);

    printf("== create\n");
    PKCS12 *p12 = PKCS12_create("secret", "friendly", k1, c1, chain, NID_aes_256_cbc,
                                NID_aes_256_cbc, 2048, 2048, 0);
    printf("create %d mac_present %d\n", p12 != NULL, PKCS12_mac_present(p12));
    printf("verify_mac right %d wrong %d explicit length %d\n",
           PKCS12_verify_mac(p12, "secret", -1), PKCS12_verify_mac(p12, "wrong", -1),
           PKCS12_verify_mac(p12, "secretXYZ", 6));
    errors("verify_mac");

    printf("== encoding\n");
    unsigned char *der = NULL;
    int n = i2d_PKCS12(p12, &der);
    const unsigned char *p = der;
    PKCS12 *again = d2i_PKCS12(NULL, &p, n);
    printf("i2d>0 %d d2i %d consumed all %d\n", n > 0, again != NULL, (int)(p - der) == n);
    BIO *mem = BIO_new(BIO_s_mem());
    printf("i2d_bio %d", i2d_PKCS12_bio(mem, again));
    PKCS12 *from_bio = d2i_PKCS12_bio(mem, NULL);
    printf(" d2i_bio %d\n", from_bio != NULL);
    BIO_free(mem);
    OPENSSL_free(der);

    printf("== parse\n");
    int r;
    EVP_PKEY *k = NULL;
    X509 *c = NULL;
    STACK_OF(X509) *ca = NULL;
    r = PKCS12_parse(from_bio, "secret", &k, &c, &ca);
    show("all outputs", r, k, k1, c, c1, ca);
    EVP_PKEY_free(k);
    X509_free(c);
    sk_X509_pop_free(ca, X509_free);
    k = (EVP_PKEY *)1;
    c = (X509 *)1;
    ca = NULL;
    r = PKCS12_parse(from_bio, "nope", &k, &c, &ca);
    show("wrong password", r, k, k1, c, c1, ca);
    errors("wrong password");
    ca = NULL;
    r = PKCS12_parse(again, "secret", NULL, NULL, &ca);
    show("certificates only", r, NULL, k1, NULL, c1, ca);
    sk_X509_pop_free(ca, X509_free);
    k = NULL;
    r = PKCS12_parse(again, "secret", &k, NULL, NULL);
    show("key only", r, k, k1, NULL, c1, NULL);
    EVP_PKEY_free(k);
    k = NULL;
    c = NULL;
    ca = sk_X509_new_null();
    sk_X509_push(ca, X509_dup(c1));
    r = PKCS12_parse(again, "secret", &k, &c, &ca);
    show("appended to *ca", r, k, k1, c, c1, ca);
    EVP_PKEY_free(k);
    X509_free(c);
    sk_X509_pop_free(ca, X509_free);
    printf("parse NULL %d\n", PKCS12_parse(NULL, "secret", NULL, NULL, NULL));
    errors("NULL");

    printf("== without encryption or MAC\n");
    PKCS12 *bare = PKCS12_create(NULL, NULL, k1, c1, NULL, -1, -1, 2048, -1, 0);
    printf("create %d mac_present %d verify_mac %d\n", bare != NULL, PKCS12_mac_present(bare),
           PKCS12_verify_mac(bare, NULL, 0));
    errors("no MAC");
    k = NULL;
    c = NULL;
    r = PKCS12_parse(bare, NULL, &k, &c, NULL);
    show("parse", r, k, k1, c, c1, NULL);
    EVP_PKEY_free(k);
    X509_free(c);

    printf("== errors\n");
    PKCS12 *bad = PKCS12_create("x", NULL, k2, c1, NULL, 0, 0, 2048, 2048, 0);
    printf("mismatched key %d\n", bad != NULL);
    errors("mismatch");
    printf("nothing %d\n", PKCS12_create("x", NULL, NULL, NULL, NULL, 0, 0, 2048, 2048, 0) != NULL);
    errors("nothing");
    static const unsigned char junk[] = {0x30, 0x03, 0x02, 0x01, 0x01};
    p = junk;
    printf("d2i junk %d\n", d2i_PKCS12(NULL, &p, sizeof(junk)) != NULL);
    ERR_clear_error();

    PKCS12_free(p12);
    PKCS12_free(again);
    PKCS12_free(from_bio);
    PKCS12_free(bare);
    sk_X509_free(chain);
    X509_free(c1);
    X509_free(c2);
    EVP_PKEY_free(k1);
    EVP_PKEY_free(k2);
    return 0;
}
