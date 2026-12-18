/*
 * Intended deviations of batch 8a (construction and signing of certificates):
 * run with the OpenTLS libcrypto only, output compared with
 * policy_lot8a.expected.
 *
 * - signing with a proscribed digest (SHA-1, MD5): explicit refusal;
 * - subjectKeyIdentifier = hash: RFC 7093 (SHA-256 truncated to 160 bits,
 *   §1.11), hash:sha1 gives back OpenSSL's value;
 * - ASN1: (asn1gen, removed) and extensions not provided (tlsfeature):
 *   explicit refusals;
 * - RSA-SHA3: parameters absent (RFC 9688), OpenSSL writes NULL;
 * - X509_set_pubkey keeps a public copy (not the caller's key);
 * - failed signing: certificate unchanged (OpenSSL may already have
 *   replaced the algorithm).
 *
 * Public test keys: Ed25519 from vector 1 of RFC 8032 §7.1,
 * "testRSA2048" from RFC 9500 (the modulus alone is enough for the public
 * key; the private key is generated here).
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <string.h>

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

static void hex(const unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
}

static void conf(X509V3_CTX *ctx, const char *name, const char *value)
{
    X509_EXTENSION *e = X509V3_EXT_nconf(NULL, ctx, name, value);
    const ASN1_OCTET_STRING *v;

    printf("%s = %s: ", name, value);
    if (e != NULL) {
        v = X509_EXTENSION_get_data(e);
        hex(ASN1_STRING_get0_data(v), (size_t)ASN1_STRING_length(v));
    }
    errs("");
    X509_EXTENSION_free(e);
}

int main(void)
{
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, ED_SEED, 32);
    EVP_PKEY *rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509 *x = X509_new();
    X509_NAME *n = X509_NAME_new();
    X509V3_CTX ctx;
    unsigned char *der = NULL;
    int len;

    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"policy", -1, -1, 0);
    X509_set_subject_name(x, n);
    X509_set_issuer_name(x, n);
    X509_NAME_free(n);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    ASN1_TIME_set_string(X509_getm_notBefore(x), "20260101000000Z");
    ASN1_TIME_set_string(X509_getm_notAfter(x), "20270101000000Z");
    X509_set_pubkey(x, ed);

    printf("== public copy\n");
    printf("get0_pubkey == pkey: %d\n", X509_get0_pubkey(x) == ed);

    printf("== extensions\n");
    X509V3_set_ctx(&ctx, x, x, NULL, NULL, 0);
    conf(&ctx, "subjectKeyIdentifier", "hash");
    conf(&ctx, "subjectKeyIdentifier", "hash:sha1");
    conf(&ctx, "basicConstraints", "ASN1:BOOLEAN:TRUE");
    conf(&ctx, "tlsfeature", "status_request");
    conf(&ctx, "basicConstraints", "@section");

    printf("== prohibited digests\n");
    printf("sign(ed)=%d\n", X509_sign(x, ed, NULL));
    printf("sign(rsa, sha1)=%d", X509_sign(x, rsa, EVP_sha1()));
    errs("");
    printf("sign(rsa, md5)=%d", X509_sign(x, rsa, EVP_md5()));
    errs("");
    printf("after failure sig_nid=%d\n", X509_get_signature_nid(x));

    printf("== RSA-SHA3 parameters\n");
    printf("sign(rsa, sha3-256)=%d\n", X509_sign(x, rsa, EVP_sha3_256()));
    len = i2d_X509(x, &der);
    /* id-rsassa-pkcs1-v1_5-with-sha3-256: first AlgorithmIdentifier. */
    for (int i = 0; i + 15 < len; i++) {
        if (memcmp(der + i, "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x0e", 11) == 0) {
            printf("algorithm=");
            hex(der + i - 2, 15);
            printf("\n");
            break;
        }
    }
    OPENSSL_free(der);
    printf("nid=%d", X509_get_signature_nid(x));
    printf(" verify=%d\n", X509_verify(x, rsa));
    errs("end");

    X509_free(x);
    EVP_PKEY_free(ed);
    EVP_PKEY_free(rsa);
    return 0;
}
