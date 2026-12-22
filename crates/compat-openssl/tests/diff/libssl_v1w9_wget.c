/*
 * v1 target wget2 (worker W9): the two symbols libunbound.so.8 imports
 * beyond the rest of the v1 surface.
 *
 * - SHA384 one-shot: caller buffer, NULL buffer (static output), empty
 *   message, long message;
 * - SSL_get0_peername: certificate name that matched the expected host
 *   (exact, wildcard), NULL before the handshake, without a host, on a
 *   mismatch, on an untrusted chain, for an IP address, on the server side,
 *   and with the host set through SSL_get0_param.
 */
#include "libssl_v1w1_common.h"
#include <openssl/sha.h>

static void hex(const char *label, const unsigned char *p, size_t n)
{
    printf("%s ", label);
    if (!p) {
        printf("(null)\n");
        return;
    }
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static void sha384_cases(void)
{
    unsigned char md[SHA384_DIGEST_LENGTH];
    unsigned char *r = SHA384((const unsigned char *)"abc", 3, md);
    printf("sha384 ret==md %d\n", r == md);
    hex("sha384 abc", md, sizeof md);
    r = SHA384((const unsigned char *)"abc", 3, NULL);
    hex("sha384 abc static", r, sizeof md);
    unsigned char *r2 = SHA384((const unsigned char *)"", 0, NULL);
    printf("sha384 static reused %d\n", r == r2);
    hex("sha384 empty", r2, sizeof md);
    r = SHA384(NULL, 0, md);
    hex("sha384 null/0", r, sizeof md);
    static unsigned char big[100000];
    for (size_t i = 0; i < sizeof big; i++)
        big[i] = (unsigned char)(i * 31 + 7);
    r = SHA384(big, sizeof big, md);
    hex("sha384 100000", r, sizeof md);
}

static X509 *cert_with_san(EVP_PKEY *key, const char *san)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 9);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"w9-server", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, key, EVP_sha256());
    return c;
}

static const char *show(const char *s)
{
    return s ? s : "(null)";
}

enum how { HOST_NONE, HOST_SET1, HOST_PARAM };

/* One connection with the expected host `host`, set as `how`. */
static void peer_case(const char *label, SSL_CTX *cc, SSL_CTX *sc, enum how how, const char *host)
{
    struct pair p;
    pair_new(&p, cc, sc);
    if (how == HOST_SET1)
        printf("  set1_host %d\n", SSL_set1_host(p.c, host));
    else if (how == HOST_PARAM)
        printf("  param host %d\n", X509_VERIFY_PARAM_set1_host(SSL_get0_param(p.c), host, 0));
    printf("%s: before %s\n", label, show(SSL_get0_peername(p.c)));
    int ok = handshake(p.c, p.s);
    printf("%s: handshake %d verify %ld peername %s server %s\n", label, ok,
           SSL_get_verify_result(p.c), show(SSL_get0_peername(p.c)),
           show(SSL_get0_peername(p.s)));
    pair_free(&p);
    ERR_clear_error();
}

int main(void)
{
    sha384_cases();
    printf("get0_peername(NULL) %s\n", show(SSL_get0_peername(NULL)));

    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = cert_with_san(key, "DNS:serveur.example,DNS:*.wild.example,IP:127.0.0.1");
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, cert);
    SSL_CTX_use_PrivateKey(sc, key);

    /* Trusting client, verification required. */
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), cert);
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
    peer_case("exact", cc, sc, HOST_SET1, "serveur.example");
    peer_case("exact-case", cc, sc, HOST_SET1, "SERVEUR.example");
    peer_case("wildcard", cc, sc, HOST_SET1, "www.wild.example");
    peer_case("param", cc, sc, HOST_PARAM, "a.wild.example");
    peer_case("nohost", cc, sc, HOST_NONE, NULL);
    peer_case("ip", cc, sc, HOST_SET1, "127.0.0.1");
    peer_case("mismatch-peer", cc, sc, HOST_SET1, "other.example");

    /* Trusting client, verification not required. */
    SSL_CTX *cn = SSL_CTX_new(TLS_client_method());
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cn), cert);
    SSL_CTX_set_verify(cn, SSL_VERIFY_NONE, NULL);
    peer_case("mismatch-none", cn, sc, HOST_SET1, "other.example");
    peer_case("exact-none", cn, sc, HOST_SET1, "serveur.example");

    /* Client that does not trust the certificate. */
    SSL_CTX *cu = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(cu, SSL_VERIFY_NONE, NULL);
    peer_case("untrusted", cu, sc, HOST_SET1, "serveur.example");

    SSL_CTX_free(cu);
    SSL_CTX_free(cn);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(cert);
    EVP_PKEY_free(key);
    return 0;
}
