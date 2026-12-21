/*
 * v1 worker 3: libssl over application BIO methods (as libcurl, libldap
 * and Apache mod_ssl install under SSL_set_bio): retry flags set by the
 * callbacks, BIO_CTRL_FLUSH after the flights, BIO_get_data in the
 * callbacks, BIO_f_base64 unrelated. Client and server in one process,
 * key and certificate generated at run time.
 */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>

struct pipe {
    unsigned char buf[65536];
    int len;
};

struct end {
    struct pipe *in, *out;
    int flushes, reads, writes, retries;
    int buffered; /* mod_ssl style: writes kept until BIO_flush */
    unsigned char pend[65536];
    int plen;
};

static int e_create(BIO *b)
{
    BIO_set_init(b, 1);
    BIO_set_data(b, NULL);
    return 1;
}

static int e_destroy(BIO *b)
{
    BIO_set_data(b, NULL);
    return 1;
}

static void push_out(struct end *e, const unsigned char *p, int n)
{
    memcpy(e->out->buf + e->out->len, p, n);
    e->out->len += n;
}

static int e_write(BIO *b, const char *in, int n)
{
    struct end *e = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    e->writes++;
    if (e->buffered) {
        memcpy(e->pend + e->plen, in, n);
        e->plen += n;
    } else {
        push_out(e, (const unsigned char *)in, n);
    }
    return n;
}

static int e_read(BIO *b, char *out, int n)
{
    struct end *e = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    e->reads++;
    if (e->in->len == 0) {
        e->retries++;
        BIO_set_retry_read(b);
        return -1;
    }
    if (n > e->in->len)
        n = e->in->len;
    memcpy(out, e->in->buf, n);
    memmove(e->in->buf, e->in->buf + n, e->in->len - n);
    e->in->len -= n;
    return n;
}

static long e_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    struct end *e = BIO_get_data(b);
    (void)num;
    (void)ptr;
    switch (cmd) {
    case BIO_CTRL_FLUSH:
        e->flushes++;
        push_out(e, e->pend, e->plen);
        e->plen = 0;
        return 1;
    case BIO_CTRL_PENDING:
        return e->in->len;
    case BIO_CTRL_WPENDING:
        return e->plen;
    case BIO_CTRL_EOF:
        return 0;
    case BIO_CTRL_GET_CLOSE:
        return BIO_get_shutdown(b);
    case BIO_CTRL_SET_CLOSE:
        BIO_set_shutdown(b, (int)num);
        return 1;
    case BIO_CTRL_DUP:
        return 1;
    default:
        return 0;
    }
}

static X509 *make_cert(EVP_PKEY *key)
{
    X509 *c = X509_new();
    X509_NAME *n = X509_NAME_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 3);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"custom", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    X509_sign(c, key, EVP_sha256());
    return c;
}

static void run(int buffered)
{
    static struct pipe c2s, s2c;
    struct end ce, se;
    BIO_METHOD *m = BIO_meth_new(0x400 | 201, "app transport");
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = make_cert(key);
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL *s, *c;
    BIO *cb, *sb;
    int i, rc = 0, rs = 0;
    char buf[64];

    printf("== %s transport\n", buffered ? "buffered (flush-driven)" : "direct");
    memset(&ce, 0, sizeof(ce));
    memset(&se, 0, sizeof(se));
    c2s.len = s2c.len = 0;
    ce.in = &s2c;
    ce.out = &c2s;
    se.in = &c2s;
    se.out = &s2c;
    se.buffered = ce.buffered = buffered;
    BIO_meth_set_write(m, e_write);
    BIO_meth_set_read(m, e_read);
    BIO_meth_set_ctrl(m, e_ctrl);
    BIO_meth_set_create(m, e_create);
    BIO_meth_set_destroy(m, e_destroy);
    SSL_CTX_use_certificate(sc, cert);
    SSL_CTX_use_PrivateKey(sc, key);
    SSL_CTX_set_verify(cc, SSL_VERIFY_NONE, NULL);
    s = SSL_new(sc);
    c = SSL_new(cc);
    cb = BIO_new(m);
    sb = BIO_new(m);
    BIO_set_data(cb, &ce);
    BIO_set_data(sb, &se);
    SSL_set_bio(c, cb, cb);
    SSL_set_bio(s, sb, sb);
    printf("rbio is ours %d\n", SSL_get_rbio(c) == cb && BIO_get_data(SSL_get_rbio(c)) == &ce);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    for (i = 0; i < 20 && (rc != 1 || rs != 1); i++) {
        if (rc != 1) {
            rc = SSL_do_handshake(c);
            if (rc != 1 && SSL_get_error(c, rc) != SSL_ERROR_WANT_READ)
                break;
        }
        if (rs != 1) {
            rs = SSL_do_handshake(s);
            if (rs != 1 && SSL_get_error(s, rs) != SSL_ERROR_WANT_READ)
                break;
        }
    }
    printf("handshake client %d server %d version %s\n", rc, rs, SSL_get_version(c));
    printf("flushed client %d server %d retries-seen %d\n", ce.flushes > 0, se.flushes > 0,
           ce.retries > 0 && se.retries > 0);
    printf("write %d\n", SSL_write(c, "ping over app bio", 17));
    memset(buf, 0, sizeof(buf));
    i = SSL_read(s, buf, sizeof(buf));
    printf("server read %d '%s' wpending %ld\n", i, i > 0 ? buf : "", (long)BIO_wpending(cb));
    if (i <= 0) {
        /* Application data is not flushed by libssl: the transport does. */
        printf("flush %d\n", BIO_flush(cb));
        i = SSL_read(s, buf, sizeof(buf));
        printf("server read %d '%s'\n", i, i > 0 ? buf : "");
    }
    printf("server write %d\n", SSL_write(s, "pong", 4));
    if (buffered)
        BIO_flush(sb);
    memset(buf, 0, sizeof(buf));
    i = SSL_read(c, buf, sizeof(buf));
    printf("client read %d '%s'\n", i, i > 0 ? buf : "");
    i = SSL_read(c, buf, sizeof(buf));
    printf("client read again %d error %d\n", i, SSL_get_error(c, i));
    ERR_print_errors_fp(stdout);
    SSL_free(c);
    SSL_free(s);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(cert);
    EVP_PKEY_free(key);
    BIO_meth_free(m);
}

int main(void)
{
    run(0);
    run(1);
    return 0;
}
