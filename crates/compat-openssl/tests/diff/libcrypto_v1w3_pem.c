/*
 * v1 worker 3: PEM_X509_INFO_read_bio / X509_INFO_free (libcurl, mod_ssl
 * CA bundles), PEM_bytes_read_bio_secmem (lighttpd),
 * PEM_ASN1_read_bio, PEM_read_bio_Parameters (EC parameters),
 * PEM_write_bio_X509_AUX, and PEM_read_bio_DHparams on a file without DH
 * parameters. Keys and certificates are generated at run time.
 */
/* PEM_read_bio_DHparams and X509_NAME_get_text_by_NID are deprecated. */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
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

static X509 *make_cert(EVP_PKEY *key, const char *cn)
{
    X509 *c = X509_new();
    X509_NAME *n = X509_NAME_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 5);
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

static const char EC_P256[] = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n";
static const char EC_P384[] = "-----BEGIN EC PARAMETERS-----\nBgUrgQQAIg==\n-----END EC PARAMETERS-----\n";

static void info(BIO *in, const char *tag)
{
    STACK_OF(X509_INFO) *sk = PEM_X509_INFO_read_bio(in, NULL, NULL, NULL);
    int i;

    printf("%s: %d entries\n", tag, sk != NULL ? sk_X509_INFO_num(sk) : -1);
    for (i = 0; sk != NULL && i < sk_X509_INFO_num(sk); i++) {
        X509_INFO *x = sk_X509_INFO_value(sk, i);
        char cn[64] = "";
        if (x->x509 != NULL)
            X509_NAME_get_text_by_NID(X509_get_subject_name(x->x509), NID_commonName, cn, sizeof(cn));
        printf("  [%d] cert %s crl %d key %d bits %d enc_data %d\n", i, x->x509 ? cn : "-",
               x->crl != NULL, x->x_pkey != NULL,
               x->x_pkey && x->x_pkey->dec_pkey ? EVP_PKEY_get_bits(x->x_pkey->dec_pkey) : 0,
               x->enc_data != NULL);
    }
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
    errs(tag);
}

int main(void)
{
    EVP_PKEY *k1 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *k2 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    X509 *c1 = make_cert(k1, "first"), *c2 = make_cert(k2, "second");
    BIO *b = BIO_new(BIO_s_mem());
    char *mem;
    long n;

    /* key + cert, cert, key alone, cert */
    PEM_write_bio_PrivateKey(b, k1, NULL, NULL, 0, NULL, NULL);
    PEM_write_bio_X509(b, c1);
    PEM_write_bio_X509(b, c2);
    PEM_write_bio_PrivateKey(b, k2, NULL, NULL, 0, NULL, NULL);
    PEM_write_bio_PrivateKey(b, k1, NULL, NULL, 0, NULL, NULL);
    BIO_puts(b, "trailing text\n");
    n = BIO_get_mem_data(b, &mem);
    {
        BIO *in = BIO_new_mem_buf(mem, (int)n);
        info(in, "bundle");
        BIO_free(in);
    }
    {
        BIO *in = BIO_new_mem_buf("no pem at all\n", -1);
        info(in, "empty");
        BIO_free(in);
    }
    {
        /* Append to an existing stack. */
        BIO *in = BIO_new_mem_buf(mem, (int)n);
        STACK_OF(X509_INFO) *sk = sk_X509_INFO_new_null();
        STACK_OF(X509_INFO) *r = PEM_X509_INFO_read_bio(in, sk, NULL, NULL);
        printf("append same %d n %d\n", r == sk, sk_X509_INFO_num(sk));
        sk_X509_INFO_pop_free(sk, X509_INFO_free);
        BIO_free(in);
    }

    {
        BIO *in = BIO_new_mem_buf(mem, (int)n);
        unsigned char *data = NULL;
        long len = 0;
        char *name = NULL;
        int r = PEM_bytes_read_bio_secmem(&data, &len, &name, PEM_STRING_X509, in, NULL, NULL);
        const unsigned char *p = data;
        X509 *x = r ? d2i_X509(NULL, &p, len) : NULL;
        printf("bytes cert %d name %s same %d\n", r, name ? name : "-", x != NULL && X509_cmp(x, c1) == 0);
        X509_free(x);
        OPENSSL_secure_clear_free(data, len);
        OPENSSL_free(name);
        BIO_free(in);
        errs("bytes cert");
    }
    {
        BIO *in = BIO_new_mem_buf(mem, (int)n);
        unsigned char *data = NULL;
        long len = 0;
        char *name = NULL;
        int r = PEM_bytes_read_bio_secmem(&data, &len, &name, "ANY PRIVATE KEY", in, NULL, NULL);
        printf("bytes any key %d name %s len>0 %d\n", r, name ? name : "-", len > 0);
        OPENSSL_secure_clear_free(data, len);
        OPENSSL_free(name);
        BIO_free(in);
        r = PEM_bytes_read_bio_secmem(&data, &len, NULL, "X509 CRL",
                                      (in = BIO_new_mem_buf(mem, (int)n)), NULL, NULL);
        printf("bytes crl %d\n", r);
        BIO_free(in);
        errs("bytes crl");
    }
    {
        BIO *in = BIO_new_mem_buf(mem, (int)n);
        X509 *x = PEM_ASN1_read_bio((d2i_of_void *)d2i_X509, PEM_STRING_X509, in, NULL, NULL, NULL);
        printf("ASN1_read cert same %d\n", x != NULL && X509_cmp(x, c1) == 0);
        X509_free(x);
        BIO_free(in);
        errs("ASN1_read");
    }
    {
        BIO *in = BIO_new_mem_buf(EC_P256, -1);
        EVP_PKEY *p = PEM_read_bio_Parameters(in, NULL);
        printf("params P-256 %d id %d bits %d\n", p != NULL, p ? EVP_PKEY_get_base_id(p) : 0,
               p ? EVP_PKEY_get_bits(p) : 0);
        EVP_PKEY_free(p);
        BIO_free(in);
        in = BIO_new_mem_buf(EC_P384, -1);
        p = NULL;
        printf("params P-384 into %d", PEM_read_bio_Parameters(in, &p) == p);
        printf(" bits %d\n", p ? EVP_PKEY_get_bits(p) : 0);
        EVP_PKEY_free(p);
        BIO_free(in);
        in = BIO_new_mem_buf(mem, (int)n);
        printf("params in bundle %d\n", PEM_read_bio_Parameters(in, NULL) != NULL);
        BIO_free(in);
        errs("params");
    }
    {
        BIO *in = BIO_new_mem_buf(mem, (int)n);
        printf("DHparams on certs %d\n", PEM_read_bio_DHparams(in, NULL, NULL, NULL) != NULL);
        BIO_free(in);
        errs("DHparams");
    }
    {
        BIO *out = BIO_new(BIO_s_mem());
        X509 *back;
        char *t;
        long tl;
        printf("write AUX %d\n", PEM_write_bio_X509_AUX(out, c1));
        tl = BIO_get_mem_data(out, &t);
        printf("header %d\n", tl > 40 && strncmp(t, "-----BEGIN TRUSTED CERTIFICATE-----\n", 36) == 0);
        back = PEM_read_bio_X509_AUX(out, NULL, NULL, NULL);
        printf("read back same %d\n", back != NULL && X509_cmp(back, c1) == 0);
        X509_free(back);
        BIO_free(out);
        errs("AUX");
    }

    BIO_free(b);
    X509_free(c1);
    X509_free(c2);
    EVP_PKEY_free(k1);
    EVP_PKEY_free(k2);
    return 0;
}
