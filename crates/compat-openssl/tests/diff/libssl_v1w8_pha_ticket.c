/*
 * libssl differential, worker 8 (decisions.md §1.29): after a TLS 1.3
 * post-handshake authentication, the server sends new session tickets as
 * OpenSSL 4.0 does (SSL_CTX_set_num_tickets of them, none with 0), and the
 * session of these tickets carries the client certificate obtained by the
 * post-handshake authentication: resuming with such a ticket gives the
 * server the client certificate without a new request; resuming with a
 * ticket issued before gives none. Counts and timing of the tickets seen
 * by the client (new-session callback) are printed after each step.
 */
#include "libssl_v1w1_common.h"

static int tickets;
static SSL_SESSION *first, *last; /* first and last tickets of a connection */

static int new_session(SSL *ssl, SSL_SESSION *sess)
{
    (void)ssl;
    if (tickets++ == 0) {
        SSL_SESSION_free(first);
        SSL_SESSION_up_ref(sess);
        first = sess;
    }
    SSL_SESSION_free(last);
    last = sess;
    return 1; /* reference kept */
}

static int server_new;

static int server_new_session(SSL *ssl, SSL_SESSION *sess)
{
    (void)ssl;
    (void)sess;
    server_new++;
    return 0;
}

static void peer_name(const char *who, X509 *peer)
{
    char name[128] = "(none)";
    if (peer)
        X509_NAME_oneline(X509_get_subject_name(peer), name, sizeof name);
    printf("  %s %s\n", who, name);
}

/* Reads at most `n` bytes on r, driving `other` meanwhile. */
static int read_some(SSL *r, SSL *other, char *buf, int n)
{
    for (int i = 0; i < 50; i++) {
        int k = SSL_read(r, buf, n);
        if (k > 0)
            return k;
        if (SSL_get_error(r, k) != SSL_ERROR_WANT_READ)
            return -1;
        char tmp[16];
        SSL_read(other, tmp, sizeof tmp);
    }
    return -2;
}

static void pha(SSL_CTX *cc, SSL_CTX *sc, const char *title)
{
    struct pair p;
    char buf[64];
    printf("%s\n", title);
    tickets = 0;
    server_new = 0;
    pair_new(&p, cc, sc);
    if (!handshake(p.c, p.s)) {
        printf("  handshake failed\n");
        return;
    }
    printf("  tickets after the handshake %d\n", tickets);
    peer_name("server peer after the handshake", SSL_get0_peer_certificate(p.s));
    printf("  request=%d", SSL_verify_client_post_handshake(p.s));
    printf(" do_handshake=%d\n", SSL_do_handshake(p.s));
    int r = SSL_read(p.c, buf, sizeof buf);
    printf("  client read %d error %d tickets %d\n", r, SSL_get_error(p.c, r), tickets);
    ERR_clear_error();
    printf("  client write %d\n", SSL_write(p.c, "GET /", 5));
    int k = read_some(p.s, p.c, buf, sizeof buf);
    printf("  server read %d tickets %d\n", k, tickets);
    peer_name("server peer after the answer", SSL_get0_peer_certificate(p.s));
    printf("  server write %d\n", SSL_write(p.s, "200 OK", 6));
    k = read_some(p.c, p.s, buf, sizeof buf);
    printf("  client read %d tickets %d\n", k, tickets);
    for (int i = 0; i < 3; i++)
        SSL_read(p.c, buf, sizeof buf);
    printf("  tickets in the end %d server new-session callbacks %d\n", tickets, server_new);
    ERR_clear_error();
    pair_free(&p);
}

static void resume(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *sess, const char *title)
{
    struct pair p;
    printf("%s\n", title);
    if (sess == NULL) {
        printf("  no session\n");
        return;
    }
    pair_new(&p, cc, sc);
    SSL_set_session(p.c, sess);
    if (handshake(p.c, p.s)) {
        printf("  reused client %d server %d\n", SSL_session_reused(p.c),
               SSL_session_reused(p.s));
        peer_name("server peer", SSL_get0_peer_certificate(p.s));
        printf("  verify result %ld\n", SSL_get_verify_result(p.s));
    } else {
        printf("  handshake failed\n");
    }
    ERR_clear_error();
    pair_free(&p);
}

int main(void)
{
    SSL_CTX *sc = server_ctx();
    EVP_PKEY *ck = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *ccrt = make_cert(ck, "client.example");
    X509_STORE_add_cert(SSL_CTX_get_cert_store(sc), ccrt);
    SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE, NULL);
    SSL_CTX_set_session_id_context(sc, (const unsigned char *)"w8", 2);
    SSL_CTX_sess_set_new_cb(sc, server_new_session);

    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), g_cert);
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
    SSL_CTX_use_certificate(cc, ccrt);
    SSL_CTX_use_PrivateKey(cc, ck);
    SSL_CTX_set_post_handshake_auth(cc, 1);
    SSL_CTX_set_session_cache_mode(cc, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_sess_set_new_cb(cc, new_session);

    printf("== default number of tickets\n");
    pha(cc, sc, "post-handshake authentication");
    SSL_SESSION *before = first, *after = last;
    first = last = NULL;
    resume(cc, sc, after, "resumption with a ticket issued after the answer");
    resume(cc, sc, before, "resumption with a ticket issued before the request");
    SSL_SESSION_free(before);
    SSL_SESSION_free(after);

    printf("== one ticket\n");
    SSL_CTX_set_num_tickets(sc, 1);
    pha(cc, sc, "post-handshake authentication");

    printf("== no ticket\n");
    SSL_CTX_set_num_tickets(sc, 0);
    pha(cc, sc, "post-handshake authentication");

    SSL_SESSION_free(first);
    SSL_SESSION_free(last);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(ccrt);
    EVP_PKEY_free(ck);
    return 0;
}
