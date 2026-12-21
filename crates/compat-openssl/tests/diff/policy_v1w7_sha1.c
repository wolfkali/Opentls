/*
 * SHA-1 consumers that stay refused (decisions.md §1.29 and §1.11): since
 * EVP_sha1() is a usable plain digest, every function that would give it a
 * security role refuses it where it is consumed, with the §1.11 policy
 * text: signatures (EVP_DigestSignInit / VerifyInit, X509_sign,
 * X509_REQ_sign, EVP_PKEY_CTX_set_signature_md), RSA OAEP / MGF1 / PSS
 * digests, HMAC (HMAC, HMAC_Init_ex, EVP_MAC, EVP_PKEY_new_mac_key),
 * KDFs (PKCS5_PBKDF2_HMAC, EVP_KDF, EVP_PKEY_CTX_set_hkdf_md), the
 * AlgorithmIdentifier emission X509_ALGOR_set_md, and the legacy one-shot
 * SHA1() (§1.28). TLS signature algorithms: policy_libssl_v1w7_sha1.c.
 *
 * Run only with OpenTLS; output compared with policy_v1w7_sha1.expected.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

static const char GOOD_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBVzCB/qADAgECAgIQADAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAtDUkwgVGVz\n"
    "dCBDQTAeFw0yNjEyMTYwMDEwMjVaFw0zNjEyMTMwMDEwMjVaMBcxFTATBgNVBAMM\n"
    "DGdvb2QuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAdphUSYnaKo\n"
    "4FyAnTLD9zlzPKhbGOaezK1M8etyYCDm6p997XaxRIrek8HPJXnfsSyZls6zD1Pv\n"
    "i84zGlv3SzyjOzA5MAkGA1UdEwQCMAAwCwYDVR0PBAQDAgeAMB8GA1UdIwQYMBaA\n"
    "FN1OZ7jUdcY4NmYAcX7kM0I3dXECMAoGCCqGSM49BAMCA0gAMEUCIBLKcGUGqd+x\n"
    "Ky2Rogw5odi0UeryRhBGH9y8getdedSTAiEAyj08Hz+VKfZ6ts3WmklDVauhLRKO\n"
    "e8zGfKExPkALLJQ=\n"
    "-----END CERTIFICATE-----\n";


static X509 *cert_of(const char *pem)
{
    BIO *b = BIO_new_mem_buf(pem, -1);
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    return x;
}

static void errs(const char *tag, int r)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    printf("%s=%d\n", tag, r);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf("  %s", buf);
        if ((flags & ERR_TXT_STRING) && data != NULL && *data != '\0')
            printf(" (%s)", data);
        printf("\n");
    }
}

static void kdf(const char *name)
{
    unsigned char out[32];
    unsigned char key[16] = {1}, salt[8] = {2};
    unsigned int iter = 1000;
    char tag[64];
    EVP_KDF *k = EVP_KDF_fetch(NULL, name, NULL);

    snprintf(tag, sizeof(tag), "EVP_KDF %s fetch", name);
    if (k == NULL) {
        errs(tag, 0);
        return;
    }
    EVP_KDF_CTX *c = EVP_KDF_CTX_new(k);
    OSSL_PARAM p[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA1", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, key, sizeof(key)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET, key, sizeof(key)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, key, sizeof(key)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof(salt)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED, salt, sizeof(salt)),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iter),
        OSSL_PARAM_construct_end(),
    };
    snprintf(tag, sizeof(tag), "EVP_KDF %s digest=SHA1", name);
    errs(tag, EVP_KDF_derive(c, out, sizeof(out), p));
    EVP_KDF_CTX_free(c);
    EVP_KDF_free(k);
}

int main(void)
{
    unsigned char out[64], key[32] = {7};
    unsigned int len = 0;
    size_t slen = sizeof(out);
    EVP_PKEY *ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    errs("keys", ec != NULL && rsa != NULL);

    /* The digest itself is usable. */
    errs("EVP_Digest(EVP_sha1())", EVP_Digest("abc", 3, out, &len, EVP_sha1(), NULL));

    /* Signatures. */
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    errs("EVP_DigestSignInit(EC, EVP_sha1())", EVP_DigestSignInit(m, NULL, EVP_sha1(), NULL, ec));
    errs("EVP_DigestSignInit(RSA, EVP_sha1())", EVP_DigestSignInit(m, NULL, EVP_sha1(), NULL, rsa));
    errs("EVP_DigestVerifyInit(EC, EVP_sha1())", EVP_DigestVerifyInit(m, NULL, EVP_sha1(), NULL, ec));
    errs("EVP_DigestVerifyInit(RSA, EVP_sha1())", EVP_DigestVerifyInit(m, NULL, EVP_sha1(), NULL, rsa));
    errs("EVP_DigestSignInit_ex(EC, \"SHA1\")", EVP_DigestSignInit_ex(m, NULL, "SHA1", NULL, NULL, ec, NULL));
    EVP_MD *f = EVP_MD_fetch(NULL, "SHA1", NULL);
    errs("EVP_DigestSignInit(EC, fetched SHA1)", EVP_DigestSignInit(m, NULL, f, NULL, ec));
    EVP_MD_CTX_free(m);

    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(ec, NULL);
    errs("EVP_PKEY_sign_init(EC)", EVP_PKEY_sign_init(c));
    errs("EVP_PKEY_CTX_set_signature_md(EC, EVP_sha1())", EVP_PKEY_CTX_set_signature_md(c, EVP_sha1()));
    EVP_PKEY_CTX_free(c);

    c = EVP_PKEY_CTX_new(rsa, NULL);
    errs("EVP_PKEY_sign_init(RSA)", EVP_PKEY_sign_init(c));
    errs("EVP_PKEY_CTX_set_signature_md(RSA, fetched SHA1)", EVP_PKEY_CTX_set_signature_md(c, f));
    errs("EVP_PKEY_CTX_set_rsa_padding(PSS)", EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PSS_PADDING));
    errs("EVP_PKEY_CTX_set_rsa_mgf1_md(EVP_sha1())", EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha1()));
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new(rsa, NULL);
    errs("EVP_PKEY_encrypt_init(RSA)", EVP_PKEY_encrypt_init(c));
    errs("EVP_PKEY_CTX_set_rsa_padding(OAEP)", EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING));
    errs("EVP_PKEY_CTX_set_rsa_oaep_md(EVP_sha1())", EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha1()));
    errs("EVP_PKEY_CTX_set_rsa_mgf1_md(OAEP, EVP_sha1())", EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha1()));
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new_from_name(NULL, "RSA-PSS", NULL);
    errs("EVP_PKEY_keygen_init(RSA-PSS)", EVP_PKEY_keygen_init(c));
    errs("EVP_PKEY_CTX_set_rsa_pss_keygen_md(EVP_sha1())", EVP_PKEY_CTX_set_rsa_pss_keygen_md(c, EVP_sha1()));
    EVP_PKEY_CTX_free(c);

    X509 *x = cert_of(GOOD_PEM);
    errs("X509_sign(EC, EVP_sha1())", X509_sign(x, ec, EVP_sha1()) > 0);
    errs("X509_sign(RSA, EVP_sha1())", X509_sign(x, rsa, EVP_sha1()) > 0);
    X509_free(x);
    X509_REQ *req = X509_REQ_new();
    X509_REQ_set_pubkey(req, ec);
    errs("X509_REQ_sign(EC, EVP_sha1())", X509_REQ_sign(req, ec, EVP_sha1()) > 0);
    X509_REQ_free(req);
    X509_ALGOR *alg = X509_ALGOR_new();
    errs("X509_ALGOR_set_md(EVP_sha1())", X509_ALGOR_set_md(alg, EVP_sha1()));
    X509_ALGOR_free(alg);

    /* MACs. */
    errs("HMAC(EVP_sha1())", HMAC(EVP_sha1(), key, sizeof(key), (const unsigned char *)"abc", 3, out, &len) != NULL);
    HMAC_CTX *h = HMAC_CTX_new();
    errs("HMAC_Init_ex(EVP_sha1())", HMAC_Init_ex(h, key, sizeof(key), EVP_sha1(), NULL));
    HMAC_CTX_free(h);
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *mc = EVP_MAC_CTX_new(mac);
    OSSL_PARAM mp[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA1", 0),
                       OSSL_PARAM_construct_end()};
    errs("EVP_MAC HMAC digest=SHA1", EVP_MAC_init(mc, key, sizeof(key), mp));
    EVP_MAC_CTX_free(mc);
    EVP_MAC_free(mac);
    EVP_PKEY *hk = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, key, sizeof(key));
    m = EVP_MD_CTX_new();
    errs("EVP_PKEY_new_mac_key + EVP_DigestSignInit(EVP_sha1())", EVP_DigestSignInit(m, NULL, EVP_sha1(), NULL, hk));
    errs("EVP_DigestSign", EVP_DigestSign(m, out, &slen, (const unsigned char *)"abc", 3));
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(hk);

    /* KDFs. */
    errs("PKCS5_PBKDF2_HMAC(EVP_sha1())", PKCS5_PBKDF2_HMAC("p", 1, (const unsigned char *)"s", 1, 1000, EVP_sha1(), 16, out));
    errs("PKCS5_PBKDF2_HMAC(fetched SHA1)", PKCS5_PBKDF2_HMAC("p", 1, (const unsigned char *)"s", 1, 1000, f, 16, out));
    errs("PKCS5_PBKDF2_HMAC_SHA1", PKCS5_PBKDF2_HMAC_SHA1("p", 1, (const unsigned char *)"s", 1, 1000, 16, out));
    c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    errs("EVP_PKEY_derive_init(HKDF)", EVP_PKEY_derive_init(c));
    errs("EVP_PKEY_CTX_set_hkdf_md(EVP_sha1())", EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha1()));
    EVP_PKEY_CTX_free(c);
    static const char *const kdfs[] = {"HKDF", "PBKDF2", "TLS1-PRF", "TLS13-KDF", "X963KDF",
                                       "SSKDF", "KBKDF", "SSHKDF", "PKCS12KDF", NULL};
    for (int i = 0; kdfs[i] != NULL; i++)
        kdf(kdfs[i]);

    /* Legacy one-shot (§1.28). */
    errs("SHA1()", SHA1((const unsigned char *)"abc", 3, out) != NULL);

    EVP_MD_free(f);
    EVP_PKEY_free(ec);
    EVP_PKEY_free(rsa);
    return 0;
}
