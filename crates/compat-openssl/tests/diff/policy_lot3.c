/*
 * Batch 3 (EVP_MAC, EVP_KDF): policy refusals, run only with
 * OpenTLS (output compared with policy_lot3.expected).
 *
 * - removed MACs (CMAC, GMAC, KMAC, SipHash, Poly1305, BLAKE2-MAC);
 * - removed KDFs (scrypt, TLS1-PRF, specialised KDFs) or not provided
 *   (Argon2i, Argon2d);
 * - proscribed digests in HMAC / HKDF / PBKDF2 / TLS13-KDF (MD5, SHA-1,
 *   SHA-224…);
 * - PBKDF2 without a digest (OpenSSL: HMAC-SHA1 by default).
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <stdio.h>
#include <string.h>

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
    static const char *macs[] = {"CMAC", "GMAC", "KMAC-128", "KMAC256", "SIPHASH", "POLY1305",
                                 "BLAKE2BMAC", "BLAKE2SMAC", NULL};
    static const char *kdfs[] = {"SCRYPT", "id-scrypt", "TLS1-PRF", "SSHKDF", "KBKDF", "X963KDF",
                                 "X942KDF-ASN1", "SSKDF", "KRB5KDF", "SRTPKDF", "SNMPKDF",
                                 "PKCS12KDF", "HMAC-DRBG-KDF", NULL};
    static const char *digests[] = {"MD5", "SHA1", "SHA-1", "SHA224", "SHA512-256", "SHA3-224",
                                    "RIPEMD160", "SM3", "SHAKE128", NULL};
    static const char *kdf_algs[] = {"HKDF", "TLS13-KDF", "PBKDF2", NULL};
    unsigned char key[32] = {1, 2, 3}, out[64];
    unsigned int iter = 1000;
    size_t ol;
    OSSL_PARAM p[5];
    EVP_MAC *m;
    EVP_MAC_CTX *mc;

    printf("== mac fetch\n");
    for (int i = 0; macs[i] != NULL; i++) {
        printf("EVP_MAC_fetch(%s)=%s ", macs[i],
               EVP_MAC_fetch(NULL, macs[i], NULL) == NULL ? "NULL" : "non-NULL");
        errs("mac");
    }
    printf("EVP_Q_mac(CMAC)=%s ",
           EVP_Q_mac(NULL, "CMAC", NULL, "AES-128-CBC", NULL, key, 16, key, 3, out, sizeof(out), &ol)
                   == NULL
               ? "NULL"
               : "non-NULL");
    errs("qmac");

    printf("== hmac digests\n");
    m = EVP_MAC_fetch(NULL, "HMAC", NULL);
    mc = EVP_MAC_CTX_new(m);
    for (int i = 0; digests[i] != NULL; i++) {
        p[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)digests[i], 0);
        p[1] = OSSL_PARAM_construct_end();
        printf("HMAC digest=%s set=%d ", digests[i], EVP_MAC_CTX_set_params(mc, p));
        errs("hmac");
        printf("EVP_Q_mac(HMAC, %s)=%s ", digests[i],
               EVP_Q_mac(NULL, "HMAC", NULL, digests[i], NULL, key, 16, key, 3, out, sizeof(out),
                         &ol) == NULL
                   ? "NULL"
                   : "non-NULL");
        errs("qmac");
    }
    EVP_MAC_CTX_free(mc);
    EVP_MAC_free(m);

    printf("== kdf fetch\n");
    for (int i = 0; kdfs[i] != NULL; i++) {
        printf("EVP_KDF_fetch(%s)=%s ", kdfs[i],
               EVP_KDF_fetch(NULL, kdfs[i], NULL) == NULL ? "NULL" : "non-NULL");
        errs("kdf");
    }

    printf("== kdf digests\n");
    for (int a = 0; kdf_algs[a] != NULL; a++) {
        EVP_KDF *k = EVP_KDF_fetch(NULL, kdf_algs[a], NULL);

        for (int i = 0; digests[i] != NULL; i++) {
            EVP_KDF_CTX *c = EVP_KDF_CTX_new(k);

            p[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)digests[i], 0);
            p[1] = OSSL_PARAM_construct_end();
            printf("%s digest=%s set=%d ", kdf_algs[a], digests[i], EVP_KDF_CTX_set_params(c, p));
            errs("kdf");
            EVP_KDF_CTX_free(c);
        }
        EVP_KDF_free(k);
    }

    printf("== pbkdf2 default digest\n");
    {
        EVP_KDF *k = EVP_KDF_fetch(NULL, "PBKDF2", NULL);
        EVP_KDF_CTX *c = EVP_KDF_CTX_new(k);

        p[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, "password", 8);
        p[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, key, 16);
        p[2] = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter);
        p[3] = OSSL_PARAM_construct_end();
        memset(out, 0xEE, sizeof(out));
        printf("derive without digest=%d untouched=%d ", EVP_KDF_derive(c, out, 32, p),
               out[0] == 0xEE && out[31] == 0xEE);
        errs("pbkdf2");
        EVP_KDF_CTX_free(c);
        EVP_KDF_free(k);
    }
    return 0;
}
