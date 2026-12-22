/*
 * Intended libssl deviation, must-staple (RFC 7633): run with OpenTLS
 * only, output compared with policy_libssl_must_staple.expected. The
 * server certificate carries the TLS Feature extension with
 * status_request(5). A client that requested stapling
 * (SSL_set_tlsext_status_type) and receives no stapled response fails the
 * handshake (bad_certificate_status_response), whatever the verify mode
 * and with or without a status callback; OpenSSL 4.0.4 does not enforce
 * must-staple and completes these handshakes (the application's status
 * callback is left to decide). A stapled response is handed to the
 * application's callback as usual (it decides); a client that did not
 * request stapling is unaffected. TLS 1.3 and TLS 1.2.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static X509 *make_cert(EVP_PKEY *k)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 7);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"staple", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, k);
    /* TLSFeature ::= SEQUENCE OF INTEGER { status_request(5) } */
    static const unsigned char feat[5] = {0x30, 0x03, 0x02, 0x01, 0x05};
    ASN1_OCTET_STRING *os = ASN1_OCTET_STRING_new();
    ASN1_OCTET_STRING_set(os, feat, sizeof feat);
    X509_EXTENSION *e = X509_EXTENSION_create_by_NID(NULL, NID_tlsfeature, 0, os);
    printf("extension added %d\n", X509_add_ext(c, e, -1));
    X509_EXTENSION_free(e);
    ASN1_OCTET_STRING_free(os);
    X509_sign(c, k, EVP_sha256());
    return c;
}

static int staple, client_ret = 1, client_calls;

static int status_cb(SSL *s, void *arg)
{
    (void)arg;
    if (SSL_is_server(s)) {
        if (!staple)
            return SSL_TLSEXT_ERR_NOACK;
        /* Minimal OCSPResponse (status unauthorized, no body). */
        static const unsigned char der[5] = {0x30, 0x03, 0x0a, 0x01, 0x06};
        unsigned char *r = OPENSSL_malloc(sizeof der);
        memcpy(r, der, sizeof der);
        SSL_set_tlsext_status_ocsp_resp(s, r, sizeof der);
        return SSL_TLSEXT_ERR_OK;
    }
    client_calls++;
    return client_ret;
}

static int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0;
    for (int i = 0; i < 100 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ) {
                unsigned long e = ERR_get_error();
                printf("  client failure %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
                ERR_clear_error();
                return 0;
            }
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ) {
                unsigned long e = ERR_get_error();
                printf("  server failure %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
                ERR_clear_error();
                return 0;
            }
        }
    }
    return cd && sd;
}

static void run(const char *title, SSL_CTX *cc, SSL_CTX *sc, int request)
{
    printf("%s\n", title);
    client_calls = 0;
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    BIO *a = BIO_new(BIO_s_mem()), *b = BIO_new(BIO_s_mem());
    BIO_up_ref(a);
    BIO_up_ref(b);
    SSL_set_bio(c, a, b);
    SSL_set_bio(s, b, a);
    if (request)
        SSL_set_tlsext_status_type(c, TLSEXT_STATUSTYPE_ocsp);
    int ok = handshake(c, s);
    const unsigned char *p = NULL;
    long n = SSL_get_tlsext_status_ocsp_resp(c, &p);
    printf("  established %d client callbacks %d response %ld\n", ok, client_calls, n);
    SSL_free(c);
    SSL_free(s);
}

static void scenarios(SSL_CTX *cc, SSL_CTX *sc)
{
    run(" no stapling request", cc, sc, 0);
    SSL_CTX_set_tlsext_status_cb(cc, NULL);
    run(" request, no response, no client callback", cc, sc, 1);
    SSL_CTX_set_tlsext_status_cb(cc, status_cb);
    run(" request, no response, client callback", cc, sc, 1);
    staple = 1;
    run(" request, stapled response accepted by the callback", cc, sc, 1);
    client_ret = 0;
    run(" request, stapled response refused by the callback", cc, sc, 1);
    client_ret = 1;
    staple = 0;
}

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x = make_cert(k);
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, x);
    SSL_CTX_use_PrivateKey(sc, k);
    SSL_CTX_set_tlsext_status_cb(sc, status_cb);
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    printf("TLS 1.3\n");
    scenarios(cc, sc);
    SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(cc, TLS1_2_VERSION);
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
    printf("TLS 1.2\n");
    scenarios(cc, sc);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(x);
    EVP_PKEY_free(k);
    return 0;
}
