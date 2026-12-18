/*
 * Intended deviations of batch 8b (certificate requests): run with the
 * OpenTLS libcrypto only, output compared with policy_lot8b.expected.
 *
 * - signing a request with a proscribed digest (SHA-1, MD5):
 *   explicit refusal, request left unsigned (OpenSSL signs with SHA-1 / MD5);
 * - X509_REQ_set_pubkey keeps a public copy (not the caller's
 *   key).
 *
 * Public test key: Ed25519 from vector 1 of RFC 8032 §7.1; RSA key
 * generated here.
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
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

int main(void)
{
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, ED_SEED, 32);
    EVP_PKEY *rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    X509_REQ *r = X509_REQ_new();
    X509_NAME *n = X509_NAME_new();

    X509_REQ_set_version(r, X509_REQ_VERSION_1);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"policy", -1, -1, 0);
    X509_REQ_set_subject_name(r, n);
    X509_NAME_free(n);
    X509_REQ_set_pubkey(r, ed);
    printf("get0_pubkey == pkey: %d\n", X509_REQ_get0_pubkey(r) == ed);
    X509_REQ_set_pubkey(r, rsa);
    printf("sign(rsa, sha1)=%d", X509_REQ_sign(r, rsa, EVP_sha1()));
    errs("");
    printf("sign(rsa, md5)=%d", X509_REQ_sign(r, rsa, EVP_md5()));
    errs("");
    printf("signed=%d", i2d_X509_REQ(r, NULL) > 0);
    errs("");
    printf("sign(rsa, sha256)=%d", X509_REQ_sign(r, rsa, EVP_sha256()));
    errs("");
    printf("verify=%d\n", X509_REQ_verify(r, rsa));
    X509_REQ_free(r);
    EVP_PKEY_free(ed);
    EVP_PKEY_free(rsa);
    return 0;
}
