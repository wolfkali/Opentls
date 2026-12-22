/*
 * PEM_X509_INFO_read_bio on a bundle holding an encrypted PKCS#8 key
 * (ENCRYPTED PRIVATE KEY): OpenSSL 4.0.4 skips the block without calling the
 * password callback (a CA bundle never makes a server prompt), and keeps
 * reading the certificates, unencrypted keys and CRLs around it. Keys,
 * certificates are generated at run time; the CRL is a fixed public one.
 * The encrypted data is kept as DER in enc_data (enc_len), dec_pkey NULL.
 * Also the grouping rule: a new X509_INFO only when the slot of the object
 * read (certificate, CRL or key) is already taken.
 */
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>

static int calls;

static int pw_cb(char *buf, int size, int rwflag, void *u)
{
    (void)rwflag;
    (void)u;
    calls++;
    if (size < 9)
        return 0;
    memcpy(buf, "password", 8);
    return 8;
}

static void errs(const char *tag)
{
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s}", buf);
    }
    printf("\n");
}

static X509 *make_cert(EVP_PKEY *key, const char *cn)
{
    X509 *c = X509_new();
    X509_NAME *n = X509_NAME_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 7);
    X509_gmtime_adj(X509_getm_notBefore(c), 0);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    X509_sign(c, key, EVP_sha256());
    return c;
}

/* Public test CRL (issuer CN=crl-ca, empty), generated with openssl ca. */
static const char CRL[] = "-----BEGIN X509 CRL-----\n"
                          "MIGnMFACAQEwCgYIKoZIzj0EAwIwETEPMA0GA1UEAwwGY3JsLWNhFw0yNjEyMjIw\n"
                          "NTMyMTlaFw0zNjEyMTkwNTMyMTlaoA4wDDAKBgNVHRQEAwIBATAKBggqhkjOPQQD\n"
                          "AgNHADBEAiA0ScvK8nZ60d9AX2IyeDSXgFmdBlR10XnkPBXAFRDEFwIgMSq/8hkO\n"
                          "kip2YnbdoCr+V4NWM/2B+yS0bhIsoo1Wa70=\n"
                          "-----END X509 CRL-----\n";

/* DER of the (skip+1)-th ENCRYPTED PRIVATE KEY block in `mem`. */
static long der_of(const char *mem, long n, int skip, unsigned char **der)
{
    BIO *in = BIO_new_mem_buf(mem, (int)n);
    long len = 0;
    for (int i = 0; i <= skip; i++) {
        OPENSSL_secure_clear_free(*der, (size_t)len);
        *der = NULL;
        if (!PEM_bytes_read_bio_secmem(der, &len, NULL, PEM_STRING_PKCS8, in, NULL, NULL))
            len = 0;
    }
    BIO_free(in);
    return len;
}

static void info(const char *mem, long n, const char *tag, pem_password_cb *cb)
{
    BIO *in = BIO_new_mem_buf(mem, (int)n);
    STACK_OF(X509_INFO) *sk;
    int i;

    calls = 0;
    sk = PEM_X509_INFO_read_bio(in, NULL, cb, NULL);
    printf("%s: %d entries, callback calls %d\n", tag, sk != NULL ? sk_X509_INFO_num(sk) : -1, calls);
    for (i = 0; sk != NULL && i < sk_X509_INFO_num(sk); i++) {
        X509_INFO *x = sk_X509_INFO_value(sk, i);
        char cn[64] = "-";
        if (x->x509 != NULL)
            X509_NAME_oneline(X509_get_subject_name(x->x509), cn, sizeof(cn));
        /* enc_len not printed: each library writes its own encrypted key. */
        printf("  [%d] cert %s crl %d key %d bits %d enc_data %d\n", i, cn, x->crl != NULL,
               x->x_pkey != NULL,
               x->x_pkey && x->x_pkey->dec_pkey ? EVP_PKEY_get_bits(x->x_pkey->dec_pkey) : 0,
               x->enc_data != NULL);
        if (x->enc_data != NULL) {
            /* First and second encrypted keys of the bundle. */
            unsigned char *der = NULL;
            long l = der_of(mem, n, i == 0 ? 0 : 1, &der);
            printf("      enc_data is the block DER: %d\n",
                   l == x->enc_len && memcmp(der, x->enc_data, (size_t)l) == 0);
            OPENSSL_secure_clear_free(der, (size_t)l);
        }
    }
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
    BIO_free(in);
    errs(tag);
}

int main(void)
{
    EVP_PKEY *k1 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *k2 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    X509 *c1 = make_cert(k1, "first"), *c2 = make_cert(k2, "second");
    BIO *cb = BIO_new_mem_buf(CRL, -1);
    X509_CRL *crl = PEM_read_bio_X509_CRL(cb, NULL, NULL, NULL);
    BIO *b = BIO_new(BIO_s_mem());
    char *mem;
    long n;

    /* cert, encrypted key, CRL, cert, unencrypted key, encrypted key */
    PEM_write_bio_X509(b, c1);
    PEM_write_bio_PKCS8PrivateKey(b, k2, EVP_aes_256_cbc(), "password", 8, NULL, NULL);
    PEM_write_bio_X509_CRL(b, crl);
    PEM_write_bio_X509(b, c2);
    PEM_write_bio_PrivateKey(b, k2, NULL, NULL, 0, NULL, NULL);
    PEM_write_bio_PKCS8PrivateKey(b, k1, EVP_aes_256_cbc(), "password", 8, NULL, NULL);
    n = BIO_get_mem_data(b, &mem);
    info(mem, n, "with callback", pw_cb);
    info(mem, n, "without callback", NULL);

    /* Grouping: a new entry only when the object's own slot is taken. */
    {
        BIO *g = BIO_new(BIO_s_mem());
        PEM_write_bio_X509_CRL(g, crl);
        PEM_write_bio_X509(g, c1);
        PEM_write_bio_X509_CRL(g, crl);
        PEM_write_bio_X509_CRL(g, crl);
        PEM_write_bio_PrivateKey(g, k1, NULL, NULL, 0, NULL, NULL);
        PEM_write_bio_X509(g, c2);
        n = BIO_get_mem_data(g, &mem);
        info(mem, n, "crl cert crl crl key cert", NULL);
        BIO_free(g);
    }

    BIO_free(b);
    BIO_free(cb);
    X509_CRL_free(crl);
    X509_free(c1);
    X509_free(c2);
    EVP_PKEY_free(k1);
    EVP_PKEY_free(k2);
    return 0;
}
