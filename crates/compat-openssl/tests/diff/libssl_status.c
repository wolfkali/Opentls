/*
 * libssl differential: suite preference order (client by default,
 * server with SSL_OP_CIPHER_SERVER_PREFERENCE), handshake signatures
 * (SSL_get_peer_signature_type_nid, SSL_get_peer_signature_nid,
 * SSL_get_signature_type_nid, SSL_get_signature_nid) and stapled OCSP
 * (SSL_set_tlsext_status_type, SSL_CTX_set_tlsext_status_cb on both
 * sides, SSL_set_tlsext_status_ocsp_resp, SSL_get_tlsext_status_ocsp_resp),
 * in TLS 1.3 and TLS 1.2. The server sets no response here: OpenSSL
 * 4.0 only staples a response that it ties to the certificate (a real
 * signed response); stapling of a set response is checked by
 * policy_libssl_status.c.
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
    ASN1_INTEGER_set(X509_get_serialNumber(c), 5);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"ocsp", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, k);
    X509_sign(c, k, EVP_sha256());
    return c;
}

/* Callback settings. */
static int server_calls, client_calls, server_ret = SSL_TLSEXT_ERR_OK, client_ret = 1;
#ifdef POLICY_STAPLE
static int set_resp = 1;
#else
static int set_resp;
#endif
static int server_had_cert, client_had_peer;
static long client_len;
static char client_seen[32];

static int status_cb(SSL *s, void *arg)
{
    if (SSL_is_server(s)) {
        server_calls++;
        server_had_cert = SSL_get_certificate(s) != NULL;
        if (server_ret == SSL_TLSEXT_ERR_OK && set_resp) {
            /* Minimal OCSPResponse (status unauthorized, no body). */
            static const unsigned char der[5] = {0x30, 0x03, 0x0a, 0x01, 0x06};
            unsigned char *r = OPENSSL_malloc(sizeof der);
            memcpy(r, der, sizeof der);
            SSL_set_tlsext_status_ocsp_resp(s, r, sizeof der);
        }
        return server_ret;
    }
    client_calls++;
    printf("  client callback argument %s", (const char *)arg);
    client_had_peer = SSL_get0_peer_certificate(s) != NULL;
    const unsigned char *p = NULL;
    client_len = SSL_get_tlsext_status_ocsp_resp(s, &p);
    client_seen[0] = 0;
    for (long i = 0; i < client_len && i < 15; i++)
        snprintf(client_seen + 2 * i, 3, "%02x", p[i]);
    printf(" length %ld [%s] peer %d\n", client_len, client_seen, client_had_peer);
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
    server_calls = client_calls = 0;
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    BIO *a = BIO_new(BIO_s_mem()), *b = BIO_new(BIO_s_mem());
    BIO_up_ref(a);
    BIO_up_ref(b);
    SSL_set_bio(c, a, b);
    SSL_set_bio(s, b, a);
    if (request) {
        long set = SSL_set_tlsext_status_type(c, TLSEXT_STATUSTYPE_ocsp);
        printf("  status_type %ld read back %ld\n", set, SSL_get_tlsext_status_type(c));
    }
    int ok = handshake(c, s);
    int pt = -1, ph = -1, lt = -1, lh = -1;
    int r1 = SSL_get_peer_signature_type_nid(c, &pt), r2 = SSL_get_peer_signature_nid(c, &ph);
    int r3 = SSL_get_signature_type_nid(s, &lt), r4 = SSL_get_signature_nid(s, &lh);
    printf("  established %d server callbacks %d (certificate %d) client %d\n", ok, server_calls,
           server_calls ? server_had_cert : -1, client_calls);
    if (ok) {
        printf("  %s %s\n", SSL_get_version(c), SSL_CIPHER_get_name(SSL_get_current_cipher(c)));
        printf("  peer signature %d %d type %d digest %d; local %d %d type %d digest %d\n",
               r1, r2, pt, ph, r3, r4, lt, lh);
    }
    const unsigned char *p = NULL;
    long n = SSL_get_tlsext_status_ocsp_resp(c, &p);
    printf("  response after %ld\n", n);
    SSL_free(c);
    SSL_free(s);
}

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x = make_cert(k);
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, x);
    SSL_CTX_use_PrivateKey(sc, k);
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());

    printf("Suite order\n");
    SSL_CTX_set_ciphersuites(cc, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
    SSL_CTX_set_ciphersuites(sc, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256");
    run("Client preference (default)", cc, sc, 0);
    SSL_CTX_set_options(sc, SSL_OP_CIPHER_SERVER_PREFERENCE);
    run("Server preference", cc, sc, 0);
    SSL_CTX_clear_options(sc, SSL_OP_CIPHER_SERVER_PREFERENCE);

    printf("Callbacks\n");
    static char arg[] = "client";
    SSL_CTX_set_tlsext_status_cb(sc, status_cb);
    SSL_CTX_set_tlsext_status_cb(cc, status_cb);
    SSL_CTX_set_tlsext_status_arg(cc, arg);
    int (*got)(SSL *, void *) = NULL;
    void *garg = NULL;
    SSL_CTX_get_tlsext_status_cb(cc, &got);
    SSL_CTX_get_tlsext_status_arg(cc, &garg);
    printf("  callback read back %d %d context type %ld\n", got == status_cb, garg == arg,
           SSL_CTX_get_tlsext_status_type(cc));

    run("Without a stapling request", cc, sc, 0);
    run("TLS 1.3 stapling", cc, sc, 1);
    server_ret = SSL_TLSEXT_ERR_NOACK;
    run("Server without a response (NOACK)", cc, sc, 1);
    server_ret = SSL_TLSEXT_ERR_OK;
    client_ret = 0;
    run("Client that refuses the response", cc, sc, 1);
    client_ret = -1;
    run("Client callback in error", cc, sc, 1);
    client_ret = 1;

    SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(cc, TLS1_2_VERSION);
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
    run("TLS 1.2 stapling", cc, sc, 1);
    client_ret = 0;
    run("TLS 1.2 refusal", cc, sc, 1);

    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(x);
    EVP_PKEY_free(k);
    return 0;
}
