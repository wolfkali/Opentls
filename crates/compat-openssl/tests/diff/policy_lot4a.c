/*
 * Sub-batch 4a (EVP_PKEY): policy refusals and intended deviations,
 * run only with OpenTLS (output compared with policy_lot4a.expected).
 *
 * - proscribed key types (DSA, DH, SM2); RSA-PSS, provided since
 *   batch 6a, stays in the list as a control for an accepted type;
 * - proscribed EdDSA variants (Ed25519ph, Ed25519ctx, Ed448ph);
 * - immutable keys: *ppkey must be null.
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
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
    static const char *names[] = {"DSA", "DH", "DHX", "SM2", "RSA-PSS", NULL};
    static const int ids[] = {EVP_PKEY_DSA, EVP_PKEY_DH, EVP_PKEY_DHX, EVP_PKEY_SM2,
                              EVP_PKEY_RSA_PSS, 0};
    unsigned char seed[57] = {7}, msg[3] = {1, 2, 3};
    EVP_PKEY *ed25519, *ed448, *k;
    EVP_MD_CTX *m;
    EVP_PKEY_CTX *c;
    OSSL_PARAM p[2];

    printf("== key types\n");
    for (int i = 0; names[i] != NULL; i++) {
        printf("CTX_new_from_name(%s)=%s ", names[i],
               EVP_PKEY_CTX_new_from_name(NULL, names[i], NULL) == NULL ? "NULL" : "non-NULL");
        errs("name");
    }
    for (int i = 0; ids[i] != 0; i++) {
        printf("CTX_new_id(%d)=%s ", ids[i], EVP_PKEY_CTX_new_id(ids[i], NULL) == NULL ? "NULL" : "non-NULL");
        errs("id");
    }
    printf("Q_keygen(DSA)=%s ", EVP_PKEY_Q_keygen(NULL, NULL, "DSA") == NULL ? "NULL" : "non-NULL");
    errs("q");

    printf("== eddsa variants\n");
    ed25519 = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    ed448 = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, NULL, seed, 57);
    m = EVP_MD_CTX_new();
    p[1] = OSSL_PARAM_construct_end();
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, "Ed25519ph", 0);
    printf("Ed25519ph=%d ", EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, ed25519, p));
    errs("ph");
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, "Ed25519ctx", 0);
    printf("Ed25519ctx=%d ", EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, ed25519, p));
    errs("ctx");
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, "abc", 3);
    printf("Ed25519 + context=%d ", EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, ed25519, p));
    errs("ctxstr");
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, "Ed448ph", 0);
    printf("Ed448ph=%d ", EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, ed448, p));
    errs("ph448");
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, "Ed25519", 0);
    printf("Ed25519 explicit=%d ", EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, ed25519, p));
    errs("pure");
    {
        unsigned char sig[64];
        size_t len = sizeof(sig);

        printf("sign=%d len=%zu ", EVP_DigestSign(m, sig, &len, msg, sizeof(msg)), len);
        errs("sign");
    }

    printf("== immutable keys\n");
    c = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY_keygen_init(c);
    k = ed448;
    printf("keygen into existing=%d same=%d ", EVP_PKEY_keygen(c, &k), k == ed448);
    errs("existing");
    EVP_PKEY_CTX_free(c);
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(ed25519);
    EVP_PKEY_free(ed448);
    return 0;
}
