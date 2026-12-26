/*
 * libssl differential: DTLS 1.2 (OpenSSL 4.0 has no DTLS 1.3) through the C
 * ABI, in memory (BIO_new_bio_dgram_pair). DTLS methods, version
 * bounds, handshake with certificate verification, data (partial
 * read, peek), timers (DTLSv1_get_timeout, DTLSv1_handle_timeout),
 * datagram lost then retransmitted, ALPN, session resumption,
 * shutdown, max_fragment_length (RFC 6066 §4: negotiated code on both
 * sides, data within the limit). DTLS 1.3 by default and refusal of DTLS 1.0:
 * policy_libssl_dtls.c.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static X509 *make_cert(EVP_PKEY *k)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 3);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"dtls", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, k);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                                            "DNS:objet.example");
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, k, EVP_sha256());
    return c;
}

static const unsigned char COAP[] = {4, 'c', 'o', 'a', 'p'};

static int alpn_cb(SSL *s, const unsigned char **out, unsigned char *outlen,
                   const unsigned char *in, unsigned int inlen, void *arg)
{
    (void)s;
    (void)arg;
    unsigned char *o;
    if (SSL_select_next_proto(&o, outlen, COAP, sizeof COAP, in, inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_NOACK;
    *out = o;
    return SSL_TLSEXT_ERR_OK;
}

struct pair {
    SSL *c, *s;
    BIO *cb, *sb;
};

static void open_pair(struct pair *p, SSL_CTX *cc, SSL_CTX *sc)
{
    p->c = SSL_new(cc);
    p->s = SSL_new(sc);
    BIO_new_bio_dgram_pair(&p->cb, 0, &p->sb, 0);
    SSL_set_bio(p->c, p->cb, p->cb);
    SSL_set_bio(p->s, p->sb, p->sb);
    SSL_set_tlsext_host_name(p->c, "objet.example");
    SSL_set1_dnsname(p->c, "objet.example");
}

static int handshake(struct pair *p)
{
    int cd = 0, sd = 0;
    for (int i = 0; i < 100 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(p->c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(p->c, r) != SSL_ERROR_WANT_READ) {
                unsigned long e = ERR_get_error();
                printf("  client failure %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
                return 0;
            }
        }
        if (!sd) {
            int r = SSL_accept(p->s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(p->s, r) != SSL_ERROR_WANT_READ) {
                unsigned long e = ERR_get_error();
                printf("  server failure %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
                return 0;
            }
        }
    }
    return cd && sd;
}

static void show(struct pair *p)
{
    const unsigned char *a = NULL;
    unsigned int al = 0;
    SSL_get0_alpn_selected(p->c, &a, &al);
    printf("  %s %s %s verification %ld certificate %d ALPN %.*s resumption %d init %d\n",
           SSL_get_version(p->c), SSL_get_version(p->s),
           SSL_CIPHER_get_name(SSL_get_current_cipher(p->c)), SSL_get_verify_result(p->c),
           SSL_get0_peer_certificate(p->c) != NULL, (int)al, a ? (const char *)a : "",
           SSL_session_reused(p->c), SSL_is_init_finished(p->c));
}

/* max_fragment_length code of the session of `s`, -1 without session. */
static int mfl_of(SSL *s)
{
    SSL_SESSION *x = SSL_get_session(s);
    return x ? SSL_SESSION_get_max_fragment_length(x) : -1;
}

static void close_pair(struct pair *p)
{
    SSL_free(p->c);
    SSL_free(p->s);
}

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x = make_cert(k);
    SSL_CTX *sc = SSL_CTX_new(DTLS_server_method());
    SSL_CTX_use_certificate(sc, x);
    SSL_CTX_use_PrivateKey(sc, k);
    SSL_CTX_set_alpn_select_cb(sc, alpn_cb, NULL);
    SSL_CTX *cc = SSL_CTX_new(DTLS_client_method());
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), x);
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_alpn_protos(cc, COAP, sizeof COAP);

    printf("Methods and versions\n");
    SSL_CTX *tls = SSL_CTX_new(TLS_method());
    SSL *t = SSL_new(tls);
    SSL *d = SSL_new(cc);
    printf("  is_dtls TLS %d DTLS %d\n", SSL_is_dtls(t), SSL_is_dtls(d));
    printf("  DTLS 1.2 bound %ld %ld\n", SSL_CTX_set_min_proto_version(cc, DTLS1_2_VERSION),
           SSL_CTX_set_max_proto_version(cc, DTLS1_2_VERSION));
    printf("  server bounds %ld %ld\n", SSL_CTX_set_min_proto_version(sc, DTLS1_2_VERSION),
           SSL_CTX_set_max_proto_version(sc, DTLS1_2_VERSION));
    printf("  read back %lx %lx\n", SSL_CTX_get_min_proto_version(cc), SSL_CTX_get_max_proto_version(cc));
    struct timeval tv;
    printf("  timer before %ld handling %ld\n", DTLSv1_get_timeout(d, &tv),
           DTLSv1_handle_timeout(d));
    printf("  set_mtu too small %ld correct %ld\n", SSL_set_mtu(d, 100), SSL_set_mtu(d, 1400));
    SSL_CTX *gen = SSL_CTX_new(DTLS_method());
    SSL *g = SSL_new(gen);
    printf("  DTLS_method is_dtls %d server %d\n", SSL_is_dtls(g), SSL_is_server(g));
    SSL_free(g);
    SSL_CTX_free(gen);
    SSL_free(t);
    SSL_free(d);
    SSL_CTX_free(tls);

    printf("Handshake\n");
    struct pair p;
    open_pair(&p, cc, sc);
    int r = SSL_connect(p.c);
    printf("  first flight %d waiting %d timer %ld", r, SSL_get_error(p.c, r) == SSL_ERROR_WANT_READ,
           DTLSv1_get_timeout(p.c, &tv));
    printf(" deadline<=1s %d handle %ld\n", tv.tv_sec == 0 || (tv.tv_sec == 1 && tv.tv_usec == 0),
           DTLSv1_handle_timeout(p.c));
    printf("  established %d\n", handshake(&p));
    show(&p);
    size_t mtu = DTLS_get_data_mtu(p.c);
    printf("  data MTU positive %d below 1500 %d\n", mtu > 0, mtu < 1500);

    printf("Data\n");
    char buf[64];
    printf("  written %d", SSL_write(p.c, "bonjour dtls", 12));
    printf(" peek %d", SSL_peek(p.s, buf, 7));
    printf(" pending %d", SSL_pending(p.s));
    int n = SSL_read(p.s, buf, 7);
    printf(" read %d [%.*s]", n, n, buf);
    n = SSL_read(p.s, buf, sizeof buf);
    printf(" remaining %d [%.*s]\n", n, n > 0 ? n : 0, buf);
    printf("  empty %d error %d\n", SSL_read(p.s, buf, sizeof buf),
           SSL_get_error(p.s, -1) == SSL_ERROR_WANT_READ);
    printf("  reply %d", SSL_write(p.s, "ok", 2));
    n = SSL_read(p.c, buf, sizeof buf);
    printf(" read %d\n", n);
    SSL_SESSION *sess = NULL;
    for (int i = 0; i < 4 && !sess; i++) {
        SSL_read(p.c, buf, sizeof buf);
        SSL_SESSION *g = SSL_get1_session(p.c);
        if (g && SSL_SESSION_is_resumable(g))
            sess = g;
        else
            SSL_SESSION_free(g);
    }
    ERR_clear_error();

    printf("Shutdown\n");
    printf("  client %d", SSL_shutdown(p.c));
    n = SSL_read(p.s, buf, sizeof buf);
    printf(" server reads %d error %d", n, SSL_get_error(p.s, n));
    printf(" server closes %d\n", SSL_shutdown(p.s));
    close_pair(&p);

    printf("Loss of the server's first flight\n");
    open_pair(&p, cc, sc);
    SSL_connect(p.c);
    SSL_accept(p.s);
    /* Server reply lost: read and dropped on the pair. */
    int lost = 0;
    while (BIO_read(p.cb, buf, sizeof buf) > 0)
        lost++;
    printf("  datagrams lost %d\n", lost > 0);
    printf("  connect %d waiting %d\n", SSL_connect(p.c), SSL_get_error(p.c, -1) == SSL_ERROR_WANT_READ);
    struct timespec ts = {1, 100 * 1000 * 1000};
    nanosleep(&ts, NULL);
    printf("  deadline %d handled %ld\n", DTLSv1_get_timeout(p.c, &tv) && tv.tv_sec == 0 && tv.tv_usec == 0,
           DTLSv1_handle_timeout(p.c));
    printf("  established %d\n", handshake(&p));
    show(&p);
    close_pair(&p);

    printf("Resumption\n");
    open_pair(&p, cc, sc);
    printf("  set_session %d", sess ? SSL_set_session(p.c, sess) : -1);
    printf(" established %d\n", handshake(&p));
    show(&p);
    SSL_shutdown(p.c);
    close_pair(&p);

    printf("max_fragment_length\n");
    open_pair(&p, cc, sc);
    printf("  request %d", SSL_set_tlsext_max_fragment_length(p.c, TLSEXT_max_fragment_length_512));
    printf(" established %d\n", handshake(&p));
    printf("  negotiated client %d server %d\n", mfl_of(p.c), mfl_of(p.s));
    {
        char big[512], in[600];
        memset(big, 'm', sizeof big);
        printf("  write 512 %d", SSL_write(p.c, big, sizeof big));
        printf(" read %d", SSL_read(p.s, in, sizeof in));
        printf(" reply 512 %d", SSL_write(p.s, big, sizeof big));
        printf(" read %d\n", SSL_read(p.c, in, sizeof in));
    }
    ERR_clear_error();
    close_pair(&p);
    open_pair(&p, cc, sc);
    printf("  not requested: established %d", handshake(&p));
    printf(" negotiated %d\n", mfl_of(p.c));
    close_pair(&p);

    SSL_SESSION_free(sess);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(x);
    EVP_PKEY_free(k);
    return 0;
}
