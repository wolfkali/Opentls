/*
 * libssl differential: TLS 1.3 post-handshake client authentication
 * (SSL_CTX_set_post_handshake_auth, SSL_set_post_handshake_auth,
 * SSL_verify_client_post_handshake) over a non-blocking socket pair:
 * error cases in OpenSSL's order, SSL_VERIFY_POST_HANDSHAKE (no request
 * during the handshake), request sent by SSL_do_handshake, answer processed
 * while the server reads, application data before and after, client
 * without certificate (optional / required), untrusted client certificate,
 * SSL_VERIFY_CLIENT_ONCE, client certificate callback, TLS 1.2.
 * Certificates generated at run time.
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static X509 *make_cert(EVP_PKEY *key, const char *cn, int serial)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), serial);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    char san[128];
    snprintf(san, sizeof san, "DNS:%s", cn);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, key, EVP_sha256());
    return c;
}

/* Prints the reason of the oldest queued error, then clears the queue. */
static void reason(const char *what, int r)
{
    unsigned long e = ERR_get_error();
    printf("  %s -> %d reason %d\n", what, r, e ? ERR_GET_REASON(e) : 0);
    ERR_clear_error();
}

static int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0, cf = 0, sf = 0;
    for (int i = 0; i < 200 && !(cd && sd) && !cf && !sf; i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ)
                cf = 1;
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ)
                sf = 1;
        }
    }
    printf("  handshake %s %s\n", cd && sd ? "ok" : "failed", SSL_get_version(s));
    ERR_clear_error();
    return cd && sd;
}

/* Reads at most `n` bytes, retrying on WANT_READ (the peer is driven by
 * `other_step`, a write-free read attempt on the other side). */
static int read_some(SSL *r, SSL *other, char *buf, int n)
{
    for (int i = 0; i < 50; i++) {
        int k = SSL_read(r, buf, n);
        if (k > 0)
            return k;
        int e = SSL_get_error(r, k);
        if (e != SSL_ERROR_WANT_READ)
            return -e;
        char tmp[16];
        int o = SSL_read(other, tmp, sizeof tmp);
        if (o <= 0 && SSL_get_error(other, o) != SSL_ERROR_WANT_READ)
            return -100 - SSL_get_error(other, o);
    }
    return -99;
}

static void show_peer(SSL *s)
{
    X509 *peer = SSL_get0_peer_certificate(s);
    char name[128] = "(none)";
    if (peer)
        X509_NAME_oneline(X509_get_subject_name(peer), name, sizeof name);
    /* Chain printed only with a certificate (OpenSSL keeps an empty stack
     * after an empty answer, OpenTLS returns NULL). */
    STACK_OF(X509) *chain = SSL_get_peer_cert_chain(s);
    printf("  server sees client certificate %s chain %d verify %ld\n", name,
           peer && chain ? sk_X509_num(chain) : -1, SSL_get_verify_result(s));
}

static SSL *cs, *ss;
static int fds[2];

static int connect_pair(SSL_CTX *cc, SSL_CTX *sc)
{
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    cs = SSL_new(cc);
    ss = SSL_new(sc);
    SSL_set_fd(cs, fds[0]);
    SSL_set_fd(ss, fds[1]);
    SSL_set_tlsext_host_name(cs, "serveur.example");
    SSL_set1_dnsname(cs, "serveur.example");
    return handshake(cs, ss);
}

static void disconnect(void)
{
    SSL_free(cs);
    SSL_free(ss);
    close(fds[0]);
    close(fds[1]);
}

/* Full post-handshake authentication with data in both directions. */
static void pha_round(const char *title, int expect_ok)
{
    char buf[64];
    printf("%s\n", title);
    int r = SSL_verify_client_post_handshake(ss);
    reason("verify_client_post_handshake", r);
    if (r != 1)
        return;
    r = SSL_verify_client_post_handshake(ss);
    reason("again before SSL_do_handshake", r);
    r = SSL_do_handshake(ss);
    reason("server SSL_do_handshake", r);
    r = SSL_verify_client_post_handshake(ss);
    reason("again after SSL_do_handshake", r);
    /* The client reads: it answers the request, then sends a request. */
    r = SSL_read(cs, buf, sizeof buf);
    printf("  client read %d error %d\n", r, SSL_get_error(cs, r));
    ERR_clear_error();
    r = SSL_write(cs, "GET /", 5);
    printf("  client write %d\n", r);
    int k = read_some(ss, cs, buf, sizeof buf);
    if (k > 0)
        printf("  server read \"%.*s\"\n", k, buf);
    else
        reason("server read failed", k);
    show_peer(ss);
    if (!expect_ok) {
        k = read_some(cs, ss, buf, sizeof buf);
        printf("  client then reads %s\n", k > 0 ? "data" : "an error");
        ERR_clear_error();
        return;
    }
    r = SSL_write(ss, "200 OK", 6);
    printf("  server write %d\n", r);
    k = read_some(cs, ss, buf, sizeof buf);
    if (k > 0)
        printf("  client read \"%.*s\"\n", k, buf);
    else
        printf("  client read failed %d\n", k);
    ERR_clear_error();
}

static int cb_calls;
static X509 *cb_cert;
static EVP_PKEY *cb_key;

static int client_cert_cb(SSL *ssl, X509 **x509, EVP_PKEY **pkey)
{
    (void)ssl;
    cb_calls++;
    X509_up_ref(cb_cert);
    EVP_PKEY_up_ref(cb_key);
    *x509 = cb_cert;
    *pkey = cb_key;
    return 1;
}

int main(void)
{
    EVP_PKEY *sk = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *ck = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *uk = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *scrt = make_cert(sk, "serveur.example", 1);
    X509 *ccrt = make_cert(ck, "client.example", 2);
    X509 *ucrt = make_cert(uk, "untrusted.example", 3);
    EVP_PKEY *k2 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *c2crt = make_cert(k2, "second.example", 4);

    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, scrt);
    SSL_CTX_use_PrivateKey(sc, sk);
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
    SSL_CTX_set_num_tickets(sc, 0);
    X509_STORE_add_cert(SSL_CTX_get_cert_store(sc), ccrt);
    X509_STORE_add_cert(SSL_CTX_get_cert_store(sc), c2crt);

    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), scrt);
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
    SSL_CTX_use_certificate(cc, ccrt);
    SSL_CTX_use_PrivateKey(cc, ck);

    printf("== error cases\n");
    SSL *fresh = SSL_new(sc);
    reason("server before the handshake", SSL_verify_client_post_handshake(fresh));
    SSL_free(fresh);
    SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE, NULL);
    printf("client without post_handshake_auth\n");
    if (connect_pair(cc, sc)) {
        show_peer(ss);
        reason("on the client", SSL_verify_client_post_handshake(cs));
        reason("on the server", SSL_verify_client_post_handshake(ss));
    }
    disconnect();

    SSL_CTX_set_post_handshake_auth(cc, 1);
    SSL_CTX_set_verify(sc, SSL_VERIFY_NONE, NULL);
    printf("server without SSL_VERIFY_PEER\n");
    if (connect_pair(cc, sc))
        reason("on the server", SSL_verify_client_post_handshake(ss));
    disconnect();

    printf("TLS 1.2\n");
    SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE, NULL);
    SSL_CTX_set_max_proto_version(cc, TLS1_2_VERSION);
    if (connect_pair(cc, sc)) {
        /* No post-handshake request in TLS 1.2: requested in the handshake. */
        show_peer(ss);
        reason("on the server", SSL_verify_client_post_handshake(ss));
    }
    disconnect();
    SSL_CTX_set_max_proto_version(cc, 0);

    printf("== required certificate, SSL_VERIFY_POST_HANDSHAKE\n");
    SSL_CTX_set_verify(sc,
                       SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT |
                           SSL_VERIFY_POST_HANDSHAKE,
                       NULL);
    if (connect_pair(cc, sc)) {
        show_peer(ss);
        pha_round("first request", 1);
        show_peer(ss);
        pha_round("second request", 1);
        SSL_set_verify(ss, SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE, NULL);
        reason("SSL_VERIFY_CLIENT_ONCE after a request",
               SSL_verify_client_post_handshake(ss));
    }
    disconnect();

    printf("== certificate requested during the handshake too\n");
    SSL_CTX_set_verify(sc, SSL_VERIFY_PEER, NULL);
    if (connect_pair(cc, sc)) {
        show_peer(ss);
        SSL_set_verify(ss, SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE, NULL);
        reason("SSL_VERIFY_CLIENT_ONCE", SSL_verify_client_post_handshake(ss));
        SSL_set_verify(ss, SSL_VERIFY_PEER, NULL);
        pha_round("request after an in-handshake certificate", 1);
    }
    disconnect();

    printf("== client without certificate\n");
    SSL_CTX *nc = SSL_CTX_new(TLS_client_method());
    X509_STORE_add_cert(SSL_CTX_get_cert_store(nc), scrt);
    SSL_CTX_set_verify(nc, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE, NULL);
    if (connect_pair(nc, sc)) {
        reason("extension not offered", SSL_verify_client_post_handshake(ss));
    }
    disconnect();
    if (connect_pair(nc, sc)) {
        /* Per-connection switch, set too late for this connection. */
        SSL_set_post_handshake_auth(cs, 1);
        reason("set after the handshake", SSL_verify_client_post_handshake(ss));
    }
    disconnect();
    SSL_CTX_set_post_handshake_auth(nc, 1);
    if (connect_pair(nc, sc)) {
        pha_round("optional", 1);
    }
    disconnect();
    if (connect_pair(nc, sc)) {
        SSL_set_verify(ss, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        pha_round("required", 0);
    }
    disconnect();

    printf("== client certificate callback\n");
    cb_cert = ccrt;
    cb_key = ck;
    SSL_CTX_set_client_cert_cb(nc, client_cert_cb);
    if (connect_pair(nc, sc)) {
        printf("  callback calls after the handshake %d\n", cb_calls);
        pha_round("callback", 1);
        printf("  callback calls %d\n", cb_calls);
        /* Another certificate at the next request: the peer certificate
         * (already read) is replaced. */
        cb_cert = c2crt;
        cb_key = k2;
        pha_round("callback, second certificate", 1);
        show_peer(ss);
        printf("  callback calls %d\n", cb_calls);
    }
    disconnect();
    SSL_CTX_free(nc);

    printf("== untrusted client certificate\n");
    SSL_CTX *uc = SSL_CTX_new(TLS_client_method());
    X509_STORE_add_cert(SSL_CTX_get_cert_store(uc), scrt);
    SSL_CTX_set_verify(uc, SSL_VERIFY_PEER, NULL);
    SSL_CTX_use_certificate(uc, ucrt);
    SSL_CTX_use_PrivateKey(uc, uk);
    SSL *probe = SSL_new(uc);
    SSL_set_post_handshake_auth(probe, 1);
    SSL_free(probe);
    SSL_CTX_set_post_handshake_auth(uc, 1);
    if (connect_pair(uc, sc)) {
        pha_round("verify failure", 0);
    }
    disconnect();
    SSL_CTX_set_verify(sc, SSL_VERIFY_NONE | SSL_VERIFY_POST_HANDSHAKE, NULL);
    if (connect_pair(uc, sc)) {
        SSL_set_verify(ss, SSL_VERIFY_PEER, NULL);
        pha_round("verify failure is fatal in SSL_VERIFY_PEER", 0);
    }
    disconnect();
    SSL_CTX_free(uc);

    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(scrt);
    X509_free(ccrt);
    X509_free(ucrt);
    X509_free(c2crt);
    EVP_PKEY_free(k2);
    EVP_PKEY_free(sk);
    EVP_PKEY_free(ck);
    EVP_PKEY_free(uk);
    return 0;
}
