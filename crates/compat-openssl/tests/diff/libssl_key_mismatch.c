/*
 * libssl differential: certificate / private key setters when the key does
 * not match the certificate (SSL_CTX_use_PrivateKey, SSL_use_PrivateKey,
 * SSL_CTX_use_certificate, SSL_use_certificate, SSL_CTX_use_cert_and_key,
 * SSL_CTX_check_private_key, SSL_check_private_key).
 *
 * Prints return values, the error queue (library, reason, string) and which
 * certificate / key each object holds afterwards. Keys and certificates are
 * generated at run time (no key in the repository).
 */
#include <stdio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static EVP_PKEY *ka, *kb, *kp384, *ked, *krsa;
static X509 *ca, *cb, *cp384, *ced, *crsa;

static X509 *make_cert(EVP_PKEY *key)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 7);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"essai", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    X509_sign(c, key, EVP_PKEY_get_id(key) == EVP_PKEY_ED25519 ? NULL : EVP_sha256());
    return c;
}

static void errors(void)
{
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        const char *r = ERR_reason_error_string(e);
        printf("    error lib %d reason %d %s\n", ERR_GET_LIB(e), ERR_GET_REASON(e), r ? r : "?");
    }
}

/* Identity by pointer (the setters keep a reference to the object given):
 * no comparison that could itself queue errors. */
static const char *key_name(const EVP_PKEY *k)
{
    if (k == NULL) return "none";
    if (k == ka) return "A";
    if (k == kb) return "B";
    if (k == kp384) return "P384";
    if (k == ked) return "Ed25519";
    if (k == krsa) return "RSA";
    return "other";
}

static const char *cert_name(const X509 *c)
{
    if (c == NULL) return "none";
    if (c == ca) return "A";
    if (c == cb) return "B";
    if (c == cp384) return "P384";
    if (c == ced) return "Ed25519";
    if (c == crsa) return "RSA";
    return "other";
}

static void ctx_state(SSL_CTX *c)
{
    printf("    holds cert %s key %s\n", cert_name(SSL_CTX_get0_certificate(c)),
           key_name(SSL_CTX_get0_privatekey(c)));
    printf("    check %d\n", SSL_CTX_check_private_key(c));
    errors();
}

static void ssl_state(SSL *s)
{
    printf("    holds cert %s key %s\n", cert_name(SSL_get_certificate(s)),
           key_name(SSL_get_privatekey(s)));
    printf("    check %d\n", SSL_check_private_key(s));
    errors();
}

/* Context: `first` then `second` (cert when `*_is_cert`). */
static void ctx_case(const char *name, X509 *cert1, EVP_PKEY *key1, X509 *cert2, EVP_PKEY *key2)
{
    printf("ctx %s\n", name);
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    if (cert1) printf("  use_certificate %d\n", SSL_CTX_use_certificate(c, cert1));
    if (key1) printf("  use_PrivateKey %d\n", SSL_CTX_use_PrivateKey(c, key1));
    errors();
    if (cert2) printf("  use_certificate %d\n", SSL_CTX_use_certificate(c, cert2));
    if (key2) printf("  use_PrivateKey %d\n", SSL_CTX_use_PrivateKey(c, key2));
    errors();
    ctx_state(c);
    SSL_CTX_free(c);
}

static void ssl_case(const char *name, X509 *cert1, EVP_PKEY *key1, X509 *cert2, EVP_PKEY *key2)
{
    printf("ssl %s\n", name);
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    SSL *s = SSL_new(c);
    if (cert1) printf("  use_certificate %d\n", SSL_use_certificate(s, cert1));
    if (key1) printf("  use_PrivateKey %d\n", SSL_use_PrivateKey(s, key1));
    errors();
    if (cert2) printf("  use_certificate %d\n", SSL_use_certificate(s, cert2));
    if (key2) printf("  use_PrivateKey %d\n", SSL_use_PrivateKey(s, key2));
    errors();
    ssl_state(s);
    SSL_free(s);
    SSL_CTX_free(c);
}

static void cert_and_key(const char *name, X509 *pre, EVP_PKEY *prek, X509 *cert, EVP_PKEY *key, int override)
{
    printf("cert_and_key %s override %d\n", name, override);
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    if (pre) printf("  use_certificate %d\n", SSL_CTX_use_certificate(c, pre));
    if (prek) printf("  use_PrivateKey %d\n", SSL_CTX_use_PrivateKey(c, prek));
    errors();
    printf("  use_cert_and_key %d\n", SSL_CTX_use_cert_and_key(c, cert, key, NULL, override));
    errors();
    ctx_state(c);
    SSL_CTX_free(c);
}

int main(void)
{
    ka = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    kb = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    kp384 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    ked = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    krsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    ca = make_cert(ka);
    cb = make_cert(kb);
    cp384 = make_cert(kp384);
    ced = make_cert(ked);
    crsa = make_cert(krsa);

    ctx_case("matching", ca, ka, NULL, NULL);
    ctx_case("cert A then key B", ca, NULL, NULL, kb);
    ctx_case("key B then cert A", NULL, kb, ca, NULL);
    ctx_case("cert A key A then key B", ca, ka, NULL, kb);
    ctx_case("cert A key A then cert B", ca, ka, cb, NULL);
    ctx_case("cert P-256 then key P-384", ca, NULL, NULL, kp384);
    ctx_case("key P-384 then cert P-256", NULL, kp384, ca, NULL);
    ctx_case("cert P-256 then key Ed25519", ca, NULL, NULL, ked);
    ctx_case("cert P-256 then key RSA", ca, NULL, NULL, krsa);
    ctx_case("key RSA then cert P-256", NULL, krsa, ca, NULL);
    ctx_case("cert RSA key RSA then cert P-256", crsa, krsa, ca, NULL);
    ctx_case("cert only", ca, NULL, NULL, NULL);
    ctx_case("key only", NULL, ka, NULL, NULL);
    ctx_case("nothing", NULL, NULL, NULL, NULL);

    ssl_case("matching", ca, ka, NULL, NULL);
    ssl_case("cert A then key B", ca, NULL, NULL, kb);
    ssl_case("key B then cert A", NULL, kb, ca, NULL);
    ssl_case("cert A key A then key B", ca, ka, NULL, kb);
    ssl_case("cert A key A then cert B", ca, ka, cb, NULL);
    ssl_case("cert P-256 then key P-384", ca, NULL, NULL, kp384);
    ssl_case("cert P-256 then key RSA", ca, NULL, NULL, krsa);
    ssl_case("cert only", ca, NULL, NULL, NULL);

    cert_and_key("matching", NULL, NULL, ca, ka, 0);
    cert_and_key("mismatch", NULL, NULL, ca, kb, 0);
    cert_and_key("mismatch", NULL, NULL, ca, kb, 1);
    cert_and_key("type mismatch", NULL, NULL, ca, kp384, 0);
    cert_and_key("over existing", ca, ka, cb, kb, 0);
    cert_and_key("over existing", ca, ka, cb, kb, 1);
    cert_and_key("over existing key", NULL, ka, cb, kb, 0);
    cert_and_key("other slot", crsa, krsa, cb, kb, 0);
    cert_and_key("RSA cert EC key", NULL, NULL, crsa, ka, 0);

    /* Two slots: RSA pair, EC pair, then each type comes back. */
    printf("slots\n");
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    int r1 = SSL_CTX_use_certificate(c, crsa);
    int r2 = SSL_CTX_use_PrivateKey(c, krsa);
    int r3 = SSL_CTX_use_certificate(c, ca);
    int r4 = SSL_CTX_use_PrivateKey(c, ka);
    printf("  %d %d %d %d\n", r1, r2, r3, r4);
    ctx_state(c);
    printf("  rsa key again %d\n", SSL_CTX_use_PrivateKey(c, krsa));
    ctx_state(c);
    printf("  ec cert again %d\n", SSL_CTX_use_certificate(c, ca));
    ctx_state(c);
    printf("  wrong ec key %d\n", SSL_CTX_use_PrivateKey(c, kb));
    errors();
    ctx_state(c);
    SSL_CTX_free(c);

    EVP_PKEY *all[] = {ka, kb, kp384, ked, krsa};
    X509 *certs[] = {ca, cb, cp384, ced, crsa};
    for (int i = 0; i < 5; i++) {
        EVP_PKEY_free(all[i]);
        X509_free(certs[i]);
    }
    return 0;
}
