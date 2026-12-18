/*
 * Sub-batch 4c (RSA EVP_PKEY): policy refusals, run only
 * with OpenTLS (output compared with policy_lot4c.expected).
 *
 * - RSAES-PKCS1-v1_5 (OpenSSL's default encryption padding,
 *   Bleichenbacher), raw RSA, X9.31;
 * - RSA-OAEP with SHA-1 (OpenSSL's default OAEP digest);
 * - keys below 2048 bits (generation and import).
 */
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stdio.h>

static void errs(const char *tag)
{
    const char *file, *func, *data;
    int line, flags;
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(&file, &line, &func, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
}

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    EVP_PKEY_CTX *c;
    EVP_MD_CTX *m;
    unsigned char out[512];
    size_t len;

    printf("== encryption padding\n");
    c = EVP_PKEY_CTX_new(k, NULL);
    EVP_PKEY_encrypt_init(c);
    len = sizeof(out);
    printf("encrypt default (PKCS#1 v1.5)=%d ", EVP_PKEY_encrypt(c, out, &len, (const unsigned char *)"x", 1));
    errs("default");
    printf("set PKCS1 padding=%d ", EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING));
    errs("pkcs1");
    printf("set NO_PADDING=%d ", EVP_PKEY_CTX_set_rsa_padding(c, RSA_NO_PADDING));
    errs("nopad");
    EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING);
    len = sizeof(out);
    printf("OAEP without md (SHA-1)=%d ", EVP_PKEY_encrypt(c, out, &len, (const unsigned char *)"x", 1));
    errs("oaepsha1");
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new(k, NULL);
    EVP_PKEY_decrypt_init(c);
    len = sizeof(out);
    printf("decrypt default (PKCS#1 v1.5)=%d ", EVP_PKEY_decrypt(c, out, &len, out, 256));
    errs("decdefault");
    EVP_PKEY_CTX_free(c);

    printf("== signature padding\n");
    m = EVP_MD_CTX_new();
    EVP_DigestSignInit(m, &c, EVP_sha256(), NULL, k);
    printf("X9.31=%d ", EVP_PKEY_CTX_set_rsa_padding(c, RSA_X931_PADDING));
    errs("x931");
    EVP_MD_CTX_free(m);

    printf("== key size\n");
    printf("Q_keygen(1024)=%s ", EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)1024) == NULL ? "NULL" : "non-NULL");
    errs("q1024");
    c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(c);
    printf("set_rsa_keygen_bits(1024)=%d ", EVP_PKEY_CTX_set_rsa_keygen_bits(c, 1024));
    errs("bits");
    EVP_PKEY_CTX_free(c);
    {
        unsigned char n[128], e[3] = {1, 0, 1};
        OSSL_PARAM p[3];
        EVP_PKEY *f = NULL;

        for (int i = 0; i < 128; i++)
            n[i] = (unsigned char)(0xC3 ^ i);
        p[0] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_N, n, sizeof(n));
        p[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_E, e, sizeof(e));
        p[2] = OSSL_PARAM_construct_end();
        c = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
        EVP_PKEY_fromdata_init(c);
        printf("fromdata 1024-bit=%d ", EVP_PKEY_fromdata(c, &f, EVP_PKEY_PUBLIC_KEY, p));
        errs("fromdata");
        EVP_PKEY_CTX_free(c);
    }
    EVP_PKEY_free(k);
    return 0;
}
