/*
 * libssl differential: client session cache as curl 8 uses it
 * (SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL, new-session callback
 * called once per NewSessionTicket, session serialized with i2d / d2i and
 * offered again with SSL_set_session), in TLS 1.3 and TLS 1.2; and a client
 * restricted to the hybrid group X25519MLKEM768 with TLS 1.2 enabled, which
 * negotiates TLS 1.3 (curl --curves X25519MLKEM768).
 */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static unsigned char der[8192];
static int derlen, calls;

static int new_cb(SSL *s, SSL_SESSION *sess)
{
    (void)s;
    calls++;
    unsigned char *p = der;
    derlen = i2d_SSL_SESSION(sess, &p);
    printf("  new_cb #%d resumable %d version %x\n", calls, SSL_SESSION_is_resumable(sess),
           SSL_SESSION_get_protocol_version(sess));
    return 0;
}

static X509 *make_cert(EVP_PKEY *k)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 9);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"cache", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, k);
    X509_sign(c, k, EVP_sha256());
    return c;
}

/* One connection; data exchanged so that TLS 1.3 tickets arrive. */
static void run(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *offer)
{
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    BIO *a = BIO_new(BIO_s_mem()), *b = BIO_new(BIO_s_mem());
    BIO_up_ref(a);
    BIO_up_ref(b);
    SSL_set_bio(c, a, b);
    SSL_set_bio(s, b, a);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    if (offer)
        printf("  set_session %d\n", SSL_set_session(c, offer));
    int i, rc = 0, rs = 0;
    for (i = 0; i < 100 && (rc != 1 || rs != 1); i++) {
        if (rc != 1)
            rc = SSL_do_handshake(c);
        if (rs != 1)
            rs = SSL_do_handshake(s);
    }
    printf("  handshake %d %d version %s reused %d\n", rc, rs, SSL_get_version(c),
           SSL_session_reused(c));
    char buf[16];
    SSL_write(s, "x", 1);
    SSL_read(c, buf, sizeof buf);
    SSL_free(c);
    SSL_free(s);
}

static void scenario(const char *title, int max, const char *groups, EVP_PKEY *k, X509 *x)
{
    printf("%s\n", title);
    calls = 0;
    derlen = 0;
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL_CTX_use_certificate(sc, x);
    SSL_CTX_use_PrivateKey(sc, k);
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
    SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
    if (max) {
        SSL_CTX_set_max_proto_version(sc, max);
        SSL_CTX_set_max_proto_version(cc, max);
    }
    if (groups)
        printf("  groups %ld\n", (long)SSL_CTX_set1_groups_list(cc, groups));
    SSL_CTX_set_session_cache_mode(cc, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(cc, new_cb);
    run(cc, sc, NULL);
    const unsigned char *p = der;
    SSL_SESSION *again = derlen > 0 ? d2i_SSL_SESSION(NULL, &p, derlen) : NULL;
    printf("  d2i %s\n", again ? "ok" : "NULL");
    if (again) {
        run(cc, sc, again);
        SSL_SESSION_free(again);
    }
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
}

int main(void)
{
    EVP_PKEY *k = EVP_EC_gen("P-256");
    X509 *x = make_cert(k);
    scenario("TLS 1.3", 0, NULL, k, x);
    scenario("TLS 1.2", TLS1_2_VERSION, NULL, k, x);
    scenario("hybrid group only, TLS 1.2 enabled", 0, "X25519MLKEM768", k, x);
    X509_free(x);
    EVP_PKEY_free(k);
    return 0;
}
