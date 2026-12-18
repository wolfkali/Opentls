/*
 * libssl differential (batch 6c): socket and descriptor BIOs, SSL_set_fd
 * (implicit socket BIO), secret log (SSL_CTX_set_keylog_callback)
 * and session serialisation (i2d / d2i / PEM) followed by a resumption,
 * in TLS 1.3 and in TLS 1.2. Certificates generated at run time.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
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

/* ------------------------------------------------------------------ */
/* Socket / descriptor BIO                                             */
/* ------------------------------------------------------------------ */

static int closed(int fd)
{
    return fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

static void bios(void)
{
    int fds[2];
    printf("Descriptor BIO\n");
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    BIO *s = BIO_new_socket(fds[0], BIO_NOCLOSE);
    BIO *f = BIO_new_fd(fds[1], BIO_NOCLOSE);
    printf("  types %04x %04x names %s / %s\n", BIO_method_type(s), BIO_method_type(f),
           BIO_method_name(s), BIO_method_name(f));
    int got = -2;
    printf("  get_fd %ld %d (%d)\n", BIO_get_fd(s, &got), got == fds[0], BIO_get_fd(f, NULL) == fds[1]);
    printf("  close %d %d\n", BIO_get_close(s), BIO_get_close(f));
    printf("  written %d\n", BIO_write(s, "ligne1\nligne2\nfin", 17));
    char buf[64];
    printf("  gets %d", BIO_gets(f, buf, sizeof buf));
    printf(" [%s]", buf);
    printf(" %d", BIO_gets(f, buf, 4));
    printf(" [%s]", buf);
    printf(" %d", BIO_gets(f, buf, sizeof buf));
    printf(" [%s]\n", buf);
    int n = BIO_read(f, buf, sizeof buf);
    buf[n > 0 ? n : 0] = 0;
    printf("  read %d [%s] read %llu written %llu\n", n, buf,
           (unsigned long long)BIO_number_read(f), (unsigned long long)BIO_number_written(s));
    printf("  nbio %d %d\n", BIO_socket_nbio(fds[1], 1), (fcntl(fds[1], F_GETFL) & O_NONBLOCK) != 0);
    ERR_clear_error();
    n = BIO_read(f, buf, sizeof buf);
    printf("  empty %d retry %d read %d eof %d\n", n, BIO_should_retry(f), BIO_should_read(f), BIO_eof(f));
    printf("  should_retry %d %d\n", BIO_sock_should_retry(-1), BIO_fd_should_retry(5));
    printf("  non_fatal %d %d %d\n", BIO_sock_non_fatal_error(EAGAIN), BIO_sock_non_fatal_error(EINTR),
           BIO_fd_non_fatal_error(EPIPE));
    errno = 0;
    printf("  gets socket %d", BIO_gets(s, buf, sizeof buf));
    unsigned long e = ERR_get_error();
    printf(" error %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
    printf("  puts %d\n", BIO_puts(s, "abc"));
    n = BIO_read(f, buf, sizeof buf);
    printf("  read %d\n", n);
    shutdown(fds[0], SHUT_WR);
    n = BIO_read(f, buf, sizeof buf);
    printf("  end %d retry %d eof %d\n", n, BIO_should_retry(f), BIO_eof(f));
    printf("  invalid nbio %d", BIO_socket_nbio(-1, 1));
    e = ERR_get_error();
    printf(" error %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();

    BIO *g = BIO_new(BIO_s_socket());
    printf("  new get_fd %ld\n", BIO_get_fd(g, NULL));
    BIO_set_fd(g, fds[1], BIO_CLOSE);
    printf("  set get_fd %d close %d\n", BIO_get_fd(g, NULL) == fds[1], BIO_get_close(g));
    BIO_free(s);
    BIO_free(f);
    printf("  NOCLOSE: open %d\n", !closed(fds[0]));
    BIO_free(g);
    printf("  CLOSE: closed %d\n", closed(fds[1]));
    close(fds[0]);
}

/* ------------------------------------------------------------------ */
/* Connections                                                         */
/* ------------------------------------------------------------------ */

#define MAXL 32
struct lines {
    char *l[MAXL];
    int n;
};
static struct lines klc, kls;

static void keylog(const SSL *s, const char *line)
{
    struct lines *t = SSL_is_server((SSL *)s) ? &kls : &klc;
    if (t->n < MAXL)
        t->l[t->n++] = strdup(line);
}

static int cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void keylog_report(void)
{
    qsort(klc.l, klc.n, sizeof(char *), cmp);
    qsort(kls.l, kls.n, sizeof(char *), cmp);
    int same = klc.n == kls.n;
    for (int i = 0; same && i < klc.n; i++)
        same = strcmp(klc.l[i], kls.l[i]) == 0;
    printf("  log %d/%d lines, matching %d:", klc.n, kls.n, same);
    for (int i = 0; i < klc.n; i++) {
        char lab[64];
        sscanf(klc.l[i], "%63s", lab);
        printf(" %s", lab);
    }
    printf("\n");
    for (int i = 0; i < klc.n; i++) free(klc.l[i]);
    for (int i = 0; i < kls.n; i++) free(kls.l[i]);
    klc.n = kls.n = 0;
}

static int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0;
    for (int i = 0; i < 200 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1) cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ) {
                printf("  client failure %d %08lX\n", SSL_get_error(c, r), ERR_get_error());
                return 0;
            }
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1) sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ) {
                printf("  server failure %d %08lX\n", SSL_get_error(s, r), ERR_get_error());
                return 0;
            }
        }
    }
    /* TLS 1.3 tickets: processed by a read on the client side. */
    char b[8];
    for (int i = 0; i < 4; i++)
        SSL_read(c, b, sizeof b);
    ERR_clear_error();
    return cd && sd;
}

/* Full connection; returns the client session (one reference). */
static SSL_SESSION *connect_once(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *resume)
{
    int fds[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    SSL_set_fd(c, fds[0]);
    SSL_set_fd(s, fds[1]);
    SSL_set_tlsext_host_name(c, "serveur.example");
    if (resume)
        printf("  set_session %d\n", SSL_set_session(c, resume));
    SSL_SESSION *out = NULL;
    if (handshake(c, s)) {
        printf("  %s %s resumption %d verification %ld\n", SSL_get_version(c),
               SSL_CIPHER_get_name(SSL_get_current_cipher(c)), SSL_session_reused(c),
               SSL_get_verify_result(c));
        out = SSL_get1_session(c);
    }
    SSL_free(c);
    SSL_free(s);
    close(fds[0]);
    close(fds[1]);
    return out;
}

static void transports(SSL_CTX *cc)
{
    int fds[2], other[2];
    printf("SSL_set_fd\n");
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    socketpair(AF_UNIX, SOCK_STREAM, 0, other);
    SSL *c = SSL_new(cc);
    printf("  without a transport %d %d\n", SSL_get_rbio(c) == NULL, SSL_get_fd(c));
    SSL_set_fd(c, fds[0]);
    BIO *r = SSL_get_rbio(c);
    printf("  rbio %d type %04x same %d fd %d %d\n", r != NULL, BIO_method_type(r),
           r == SSL_get_wbio(c), SSL_get_fd(c) == fds[0], SSL_get_wfd(c) == fds[0]);
    printf("  close %d\n", BIO_get_close(r));
    SSL_set_wfd(c, other[0]);
    printf("  wfd %d %d distinct %d\n", SSL_get_rfd(c) == fds[0], SSL_get_wfd(c) == other[0],
           SSL_get_rbio(c) != SSL_get_wbio(c));
    SSL_set_rfd(c, other[0]);
    printf("  rfd reuses %d\n", SSL_get_rbio(c) == SSL_get_wbio(c));
    BIO *m = BIO_new(BIO_s_mem());
    SSL_set_bio(c, m, m);
    printf("  memory fd %d\n", SSL_get_fd(c));
    SSL_free(c);
    printf("  descriptors open %d %d\n", !closed(fds[0]), !closed(other[0]));
    close(fds[0]); close(fds[1]); close(other[0]); close(other[1]);
}

static void session_io(SSL_SESSION *sess, SSL_SESSION **back)
{
    printf("  resumable %d ticket %d version %04x suite %s timeout %ld hint %lu\n",
           SSL_SESSION_is_resumable(sess), SSL_SESSION_has_ticket(sess),
           SSL_SESSION_get_protocol_version(sess),
           SSL_CIPHER_get_name(SSL_SESSION_get0_cipher(sess)), SSL_SESSION_get_timeout(sess),
           SSL_SESSION_get_ticket_lifetime_hint(sess));
    int len = i2d_SSL_SESSION(sess, NULL);
    unsigned char *der = NULL;
    int len2 = i2d_SSL_SESSION(sess, &der);
    printf("  i2d %d %d\n", len > 100, len == len2);
    const unsigned char *p = der;
    SSL_SESSION *d = d2i_SSL_SESSION(NULL, &p, len2);
    printf("  d2i %d consumed %d\n", d != NULL, (int)(p - der) == len2);
    unsigned char *der2 = NULL;
    int len3 = i2d_SSL_SESSION(d, &der2);
    printf("  identical re-encoding %d\n", len3 == len2 && memcmp(der, der2, len2) == 0);
    BIO *mem = BIO_new(BIO_s_mem());
    printf("  PEM written %d", PEM_write_bio_SSL_SESSION(mem, d));
    char *txt;
    long tl = BIO_get_mem_data(mem, &txt);
    printf(" header %d\n", tl > 40 && strncmp(txt, "-----BEGIN SSL SESSION PARAMETERS-----\n", 39) == 0);
    SSL_SESSION *q = PEM_read_bio_SSL_SESSION(mem, NULL, NULL, NULL);
    unsigned char *der3 = NULL;
    int len4 = i2d_SSL_SESSION(q, &der3);
    printf("  PEM re-read %d identical %d\n", q != NULL, len4 == len2 && memcmp(der, der3, len2) == 0);
    FILE *tf = tmpfile();
    printf("  file written %d", PEM_write_SSL_SESSION(tf, q));
    rewind(tf);
    SSL_SESSION *fq = NULL;
    SSL_SESSION *fr = PEM_read_SSL_SESSION(tf, &fq, NULL, NULL);
    printf(" re-read %d same %d\n", fr != NULL, fr == fq);
    fclose(tf);
    p = (const unsigned char *)"\x30\x03\x02\x01\x01";
    ERR_clear_error();
    int bad = d2i_SSL_SESSION(NULL, &p, 5) == NULL;
    printf("  invalid d2i %d error %d\n", bad, ERR_peek_error() != 0);
    ERR_clear_error();
    OPENSSL_free(der);
    OPENSSL_free(der2);
    OPENSSL_free(der3);
    BIO_free(mem);
    SSL_SESSION_free(d);
    SSL_SESSION_free(q);
    *back = fr;
}

static void sessions(const char *title, SSL_CTX *cc, SSL_CTX *sc)
{
    printf("%s\n", title);
    SSL_SESSION *sess = connect_once(cc, sc, NULL);
    keylog_report();
    if (!sess)
        return;
    SSL_SESSION *back = NULL;
    session_io(sess, &back);
    SSL_SESSION_free(sess);
    printf(" resumption from the file\n");
    SSL_SESSION *again = connect_once(cc, sc, back);
    keylog_report();
    SSL_SESSION_free(again);
    SSL_SESSION_free(back);
}

int main(void)
{
    bios();

    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *crt = make_cert(k, "serveur.example");
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, crt);
    SSL_CTX_use_PrivateKey(sc, k);
    SSL_CTX_set_keylog_callback(sc, keylog);
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_keylog_callback(cc, keylog);
    printf("keylog read back %d %d\n", SSL_CTX_get_keylog_callback(cc) == keylog,
           SSL_CTX_get_keylog_callback(SSL_CTX_new(TLS_method())) == NULL);

    transports(cc);
    sessions("TLS 1.3", cc, sc);

    SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(cc, TLS1_2_VERSION);
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
    sessions("TLS 1.2", cc, sc);

    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(crt);
    EVP_PKEY_free(k);
    return 0;
}
