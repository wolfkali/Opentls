/*
 * Sub-batch 4b (EC EVP_PKEY): policy refusals, run only
 * with OpenTLS (output compared with policy_lot4b.expected).
 *
 * - removed curves (P-224, P-521, secp256k1, Brainpool) through every
 *   path: EVP_PKEY_Q_keygen, set_group_name, set_ec_paramgen_curve_nid,
 *   fromdata;
 * - ECDSA with SHA-1 or SHA-224.
 */
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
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
    static const char *curves[] = {"P-224", "P-521", "secp521r1", "secp256k1", "brainpoolP256r1",
                                   "brainpoolP384r1", NULL};
    static const int nids[] = {NID_secp224r1, NID_secp521r1, NID_secp256k1, NID_brainpoolP256r1, 0};
    EVP_PKEY *k;
    EVP_PKEY_CTX *c;
    EVP_MD_CTX *m;

    printf("== curves\n");
    for (int i = 0; curves[i] != NULL; i++) {
        OSSL_PARAM p[2];
        EVP_PKEY *f = NULL;

        printf("Q_keygen(%s)=%s ", curves[i],
               EVP_PKEY_Q_keygen(NULL, NULL, "EC", curves[i]) == NULL ? "NULL" : "non-NULL");
        errs("q");
        c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        EVP_PKEY_keygen_init(c);
        printf("set_group_name(%s)=%d ", curves[i], EVP_PKEY_CTX_set_group_name(c, curves[i]));
        errs("group");
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        EVP_PKEY_fromdata_init(c);
        p[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)curves[i], 0);
        p[1] = OSSL_PARAM_construct_end();
        printf("fromdata(%s)=%d ", curves[i], EVP_PKEY_fromdata(c, &f, EVP_PKEY_PUBLIC_KEY, p));
        errs("fromdata");
        EVP_PKEY_CTX_free(c);
    }
    for (int i = 0; nids[i] != 0; i++) {
        c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        EVP_PKEY_keygen_init(c);
        printf("set_ec_paramgen_curve_nid(%d)=%d ", nids[i], EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c, nids[i]));
        errs("nid");
        EVP_PKEY_CTX_free(c);
    }

    printf("== ecdsa digests\n");
    k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    m = EVP_MD_CTX_new();
    printf("SignInit_ex(SHA1)=%d ", EVP_DigestSignInit_ex(m, NULL, "SHA1", NULL, NULL, k, NULL));
    errs("sha1");
    printf("VerifyInit_ex(SHA224)=%d ", EVP_DigestVerifyInit_ex(m, NULL, "SHA224", NULL, NULL, k, NULL));
    errs("sha224");
    printf("SignInit_ex(MD5)=%d ", EVP_DigestSignInit_ex(m, NULL, "MD5", NULL, NULL, k, NULL));
    errs("md5");
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(k);
    return 0;
}
