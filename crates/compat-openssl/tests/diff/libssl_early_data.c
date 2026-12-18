/*
 * libssl differential: TLS 1.3 early data (0-RTT) through the C ABI.
 * max_early_data / recv_max_early_data settings, SSL_write_early_data
 * (client) and SSL_read_early_data (server), refusal outside the expected
 * state, exceeding the ticket limit, replayed ticket, server that does not
 * call SSL_read_early_data (0-RTT refused), server without 0-RTT.
 * Certificate generated at run time, non-blocking socketpair transport.
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static X509 *make_cert(EVP_PKEY *key, const char *host)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 7);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)host, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    char san[128];
    snprintf(san, sizeof san, "DNS:%s", host);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, key, EVP_sha256());
    return c;
}

static void err(const char *what)
{
    unsigned long e = ERR_get_error();
    printf("  %s: error %d/%d\n", what, ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();
}

struct pair {
    int fds[2];
    SSL *c, *s;
};

static void open_pair(struct pair *p, SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *sess)
{
    socketpair(AF_UNIX, SOCK_STREAM, 0, p->fds);
    fcntl(p->fds[0], F_SETFL, O_NONBLOCK);
    fcntl(p->fds[1], F_SETFL, O_NONBLOCK);
    p->c = SSL_new(cc);
    p->s = SSL_new(sc);
    SSL_set_fd(p->c, p->fds[0]);
    SSL_set_fd(p->s, p->fds[1]);
    SSL_set_tlsext_host_name(p->c, "serveur.example");
    if (sess)
        SSL_set_session(p->c, sess);
}

static void close_pair(struct pair *p)
{
    SSL_shutdown(p->c);
    SSL_shutdown(p->s);
    SSL_free(p->c);
    SSL_free(p->s);
    close(p->fds[0]);
    close(p->fds[1]);
}

/* End of the handshake; `early`: the server first reads the early data
 * (SSL_read_early_data until FINISH). */
static int show_reuse = 1;

static int finish(struct pair *p, int early)
{
    int cd = 0, sd = 0, fin = !early;
    char buf[256];
    for (int i = 0; i < 400 && !(cd && sd); i++) {
        if (!fin) {
            size_t rb = 0;
            int r = SSL_read_early_data(p->s, buf, sizeof buf - 1, &rb);
            if (r == SSL_READ_EARLY_DATA_SUCCESS) {
                buf[rb] = 0;
                printf("  server: early %zu [%s]\n", rb, buf);
            } else if (r == SSL_READ_EARLY_DATA_FINISH) {
                printf("  server: end of early data (%zu)\n", rb);
                fin = 1;
            } else if (SSL_get_error(p->s, r) != SSL_ERROR_WANT_READ) {
                err("server read_early_data");
                return 0;
            }
        } else if (!sd) {
            int r = SSL_accept(p->s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(p->s, r) != SSL_ERROR_WANT_READ) {
                err("server accept");
                return 0;
            }
        }
        if (!cd) {
            int r = SSL_connect(p->c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(p->c, r) != SSL_ERROR_WANT_READ) {
                err("client connect");
                return 0;
            }
        }
    }
    /* Replayed ticket: OpenSSL also refuses the resumption, OpenTLS keeps it
     * (RFC 8446 §4.2.10): not compared. */
    printf("  established %d resumption %d status client %d server %d\n", cd && sd,
           show_reuse ? SSL_session_reused(p->c) : -1, SSL_get_early_data_status(p->c),
           SSL_get_early_data_status(p->s));
    return cd && sd;
}

/* 1-RTT exchange, then reading of the tickets by the client. */
static void exchange(struct pair *p)
{
    char buf[64];
    SSL_write(p->c, "apres", 5);
    int n = -1;
    for (int i = 0; i < 50 && n <= 0; i++)
        n = SSL_read(p->s, buf, sizeof buf);
    printf("  1-RTT %d [%.*s]\n", n, n > 0 ? n : 0, buf);
    SSL_write(p->s, "ok", 2);
    n = -1;
    for (int i = 0; i < 50 && n <= 0; i++)
        n = SSL_read(p->c, buf, sizeof buf);
    printf("  reply %d\n", n);
    ERR_clear_error();
}

/* Full handshake: client session (one reference). */
static SSL_SESSION *first(SSL_CTX *cc, SSL_CTX *sc)
{
    struct pair p;
    open_pair(&p, cc, sc, NULL);
    SSL_SESSION *sess = NULL;
    if (finish(&p, 0)) {
        exchange(&p);
        sess = SSL_get1_session(p.c);
        printf("  ticket max_early_data %u\n", SSL_SESSION_get_max_early_data(sess));
    }
    close_pair(&p);
    return sess;
}

/* SSL_CTX_set_allow_early_data_cb: verdict and number of calls. */
static int allow_verdict, allow_calls;

static int allow_cb(SSL *s, void *arg)
{
    (void)s;
    allow_calls++;
    return *(int *)arg;
}

/* Resumption with `msg` as early data. */
static void resume(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *sess, const char *msg, int server_reads)
{
    struct pair p;
    open_pair(&p, cc, sc, sess);
    size_t w = 99;
    int r = SSL_write_early_data(p.c, msg, strlen(msg), &w);
    printf("  write_early_data %d written %zu\n", r, w);
    if (r != 1)
        err("client write_early_data");
    if (finish(&p, server_reads))
        exchange(&p);
    close_pair(&p);
}

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *crt = make_cert(k, "serveur.example");
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, crt);
    SSL_CTX_use_PrivateKey(sc, k);
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());

    printf("Settings\n");
    printf("  defaults %u %u\n", SSL_CTX_get_max_early_data(sc), SSL_CTX_get_recv_max_early_data(sc));
    printf("  set %d %d\n", SSL_CTX_set_max_early_data(sc, 1024),
           SSL_CTX_set_recv_max_early_data(sc, 4096));
    printf("  read back %u %u\n", SSL_CTX_get_max_early_data(sc), SSL_CTX_get_recv_max_early_data(sc));
    SSL_CTX_set_recv_max_early_data(sc, 16384);
    SSL *t = SSL_new(sc);
    printf("  inherited %u %u\n", SSL_get_max_early_data(t), SSL_get_recv_max_early_data(t));
    printf("  SSL set %d %d -> %u %u\n", SSL_set_max_early_data(t, 10),
           SSL_set_recv_max_early_data(t, 20), SSL_get_max_early_data(t),
           SSL_get_recv_max_early_data(t));
    printf("  context unchanged %u\n", SSL_CTX_get_max_early_data(sc));
    SSL_free(t);

    printf("Calls outside the expected state\n");
    t = SSL_new(cc);
    size_t w = 0;
    printf("  client without a session %d\n", SSL_write_early_data(t, "x", 1, &w));
    err("write_early_data");
    char b[8];
    size_t rb = 7;
    printf("  read_early_data on the client side %d read %zu\n", SSL_read_early_data(t, b, sizeof b, &rb), rb);
    err("read_early_data");
    SSL_free(t);
    t = SSL_new(SSL_CTX_new(TLS_method()));
    printf("  write_early_data without a role %d\n", SSL_write_early_data(t, "x", 1, &w));
    err("write_early_data");
    SSL_CTX_free(SSL_get_SSL_CTX(t));
    SSL_free(t);

    printf("First connection\n");
    SSL_SESSION *s1 = first(cc, sc);
    SSL_SESSION *s2 = first(cc, sc);
    SSL_SESSION *s3 = first(cc, sc);
    if (!s1 || !s2 || !s3)
        return 1;

    printf("0-RTT accepted\n");
    resume(cc, sc, s1, "GET /index", 1);
    printf("Replayed ticket\n");
    show_reuse = 0;
    resume(cc, sc, s1, "GET /encore", 1);
    show_reuse = 1;
    printf("Server that does not call SSL_read_early_data\n");
    resume(cc, sc, s2, "GET /ignore", 0);

    printf("Exceeding the ticket limit\n");
    {
        struct pair p;
        open_pair(&p, cc, sc, s3);
        static char big[2000];
        memset(big, 'a', sizeof big);
        w = 0;
        printf("  write_early_data %d\n", SSL_write_early_data(p.c, big, sizeof big, &w));
        err("client");
        close_pair(&p);
    }

    printf("allow_early_data_cb\n");
    SSL_SESSION *s5 = first(cc, sc);
    SSL_SESSION *s6 = first(cc, sc);
    if (!s5 || !s6)
        return 1;
    SSL_CTX_set_allow_early_data_cb(sc, allow_cb, &allow_verdict);
    allow_verdict = 0;
    allow_calls = 0;
    resume(cc, sc, s5, "GET /vetoed", 1);
    printf("  callback calls %d\n", allow_calls);
    allow_verdict = 1;
    allow_calls = 0;
    resume(cc, sc, s6, "GET /allowed", 1);
    printf("  callback calls %d\n", allow_calls);
    SSL_CTX_set_allow_early_data_cb(sc, NULL, NULL);
    SSL_SESSION_free(s5);
    SSL_SESSION_free(s6);

    printf("Server without 0-RTT\n");
    SSL_CTX_set_max_early_data(sc, 0);
    SSL_SESSION *s4 = first(cc, sc);
    if (s4) {
        struct pair p;
        open_pair(&p, cc, sc, s4);
        printf("  write_early_data %d\n", SSL_write_early_data(p.c, "x", 1, &w));
        err("client");
        close_pair(&p);
        SSL_SESSION_free(s4);
    }

    SSL_SESSION_free(s1);
    SSL_SESSION_free(s2);
    SSL_SESSION_free(s3);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(crt);
    EVP_PKEY_free(k);
    return 0;
}
