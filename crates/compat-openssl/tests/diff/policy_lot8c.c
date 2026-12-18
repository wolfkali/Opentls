/*
 * Intended deviations of batch 8c (end of the certificate requests): run with
 * the OpenTLS libcrypto only, output compared with policy_lot8c.expected.
 *
 * - writing request attributes (X509_REQ_add1_attr*, Microsoft extension
 *   request): explicit refusal (decisions.md §1.13);
 *   OpenSSL writes the attribute;
 * - X509_REQ_to_X509 signs with MD5 like OpenSSL: explicit refusal for
 *   RSA (OpenSSL issues an md5WithRSAEncryption certificate);
 * - X509_ALGOR_set_md with a refused digest: refusal (OpenSSL writes
 *   the identifier);
 * - X509_REQ_set_extension_nids: no effect (no modifiable global
 *   state); OpenSSL replaces the list for the whole process.
 *
 * Public test key: Ed25519 from vector 1 of RFC 8032 §7.1; RSA key
 * generated here.
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>

static const unsigned char ED_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba,
    0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70,
    0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};

static void errs(const char *tag)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
}

static X509_REQ *new_req(EVP_PKEY *k)
{
    X509_REQ *r = X509_REQ_new();
    X509_NAME *n = X509_NAME_new();

    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"policy", -1, -1, 0);
    X509_REQ_set_subject_name(r, n);
    X509_REQ_set_pubkey(r, k);
    X509_REQ_set_version(r, X509_REQ_VERSION_1);
    X509_NAME_free(n);
    return r;
}

int main(void)
{
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, ED_SEED, 32);
    EVP_PKEY *rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509_REQ *r = new_req(ed);
    STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
    X509_ALGOR *alg = X509_ALGOR_new();
    X509 *x;
    int custom[] = {NID_commonName, NID_undef};
    int *nids;

    printf("add1_attr_by_NID=%d", X509_REQ_add1_attr_by_NID(r, NID_pkcs9_challengePassword,
                                      MBSTRING_ASC, (const unsigned char *)"dummy", -1));
    errs("");
    printf("add1_attr_by_OBJ=%d", X509_REQ_add1_attr_by_OBJ(r, OBJ_nid2obj(NID_pkcs9_unstructuredName),
                                      MBSTRING_ASC, (const unsigned char *)"dummy", -1));
    errs("");
    printf("add1_attr_by_txt=%d", X509_REQ_add1_attr_by_txt(r, "challengePassword", MBSTRING_ASC,
                                      (const unsigned char *)"dummy", -1));
    errs("");
    printf("add1_attr=%d", X509_REQ_add1_attr(r, NULL));
    errs("");
    sk_X509_EXTENSION_push(exts,
        X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints, "critical,CA:FALSE"));
    printf("add_extensions_nid(ms)=%d", X509_REQ_add_extensions_nid(r, exts, NID_ms_ext_req));
    errs("");
    printf("count=%d\n", X509_REQ_get_attr_count(r));

    X509_REQ_free(r);
    r = new_req(rsa);
    x = X509_REQ_to_X509(r, 30, rsa);
    printf("to_X509(rsa)=%s", x ? "set" : "NULL");
    errs("");
    X509_free(x);

    printf("set_md(md5)=%d", X509_ALGOR_set_md(alg, EVP_md5()));
    errs("");
    printf("set_md(sha256)=%d", X509_ALGOR_set_md(alg, EVP_sha256()));
    errs("");

    X509_REQ_set_extension_nids(custom);
    nids = X509_REQ_get_extension_nids();
    printf("set_extension_nids: cn=%d ext_req=%d first=%d\n", X509_REQ_extension_nid(NID_commonName),
        X509_REQ_extension_nid(NID_ext_req), nids[0]);

    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_ALGOR_free(alg);
    X509_REQ_free(r);
    EVP_PKEY_free(ed);
    EVP_PKEY_free(rsa);
    return 0;
}
