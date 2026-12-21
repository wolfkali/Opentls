/*
 * Helpers shared by the libssl_v1w1_*.c differential programs (v1 targets,
 * worker W1): run-time certificates, in-process client/server pairs over a
 * non-blocking socketpair.
 */
#ifndef LIBSSL_V1W1_COMMON_H
#define LIBSSL_V1W1_COMMON_H
/* The target programs still call the deprecated forms (set_time, HMAC_CTX). */
#define OPENSSL_SUPPRESS_DEPRECATED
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
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static inline X509 *make_cert(EVP_PKEY *key, const char *host)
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

/* Handshake both sides; then a few client reads (TLS 1.3 tickets). */
static inline int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0;
    for (int i = 0; i < 200 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1) cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ) {
                printf("  client failure %d\n", SSL_get_error(c, r));
                ERR_clear_error();
                return 0;
            }
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1) sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ) {
                printf("  server failure %d\n", SSL_get_error(s, r));
                ERR_clear_error();
                /* Let the client read the alert. */
                SSL_connect(c);
                return 0;
            }
        }
    }
    char b[8];
    for (int i = 0; i < 4; i++)
        SSL_read(c, b, sizeof b);
    ERR_clear_error();
    return cd && sd;
}

/* Connected pair over a non-blocking socketpair. */
struct pair {
    SSL *c, *s;
    int fds[2];
};

static inline void pair_new(struct pair *p, SSL_CTX *cc, SSL_CTX *sc)
{
    socketpair(AF_UNIX, SOCK_STREAM, 0, p->fds);
    fcntl(p->fds[0], F_SETFL, O_NONBLOCK);
    fcntl(p->fds[1], F_SETFL, O_NONBLOCK);
    p->c = SSL_new(cc);
    p->s = SSL_new(sc);
    SSL_set_fd(p->c, p->fds[0]);
    SSL_set_fd(p->s, p->fds[1]);
    SSL_set_tlsext_host_name(p->c, "serveur.example");
}

static inline void pair_free(struct pair *p)
{
    SSL_shutdown(p->c);
    SSL_shutdown(p->s);
    SSL_free(p->c);
    SSL_free(p->s);
    close(p->fds[0]);
    close(p->fds[1]);
}

static EVP_PKEY *g_key;
static X509 *g_cert;

static inline SSL_CTX *server_ctx(void)
{
    if (!g_key) {
        g_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
        g_cert = make_cert(g_key, "serveur.example");
    }
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(c, g_cert);
    SSL_CTX_use_PrivateKey(c, g_key);
    return c;
}

static inline SSL_CTX *client_ctx(void)
{
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_CLIENT);
    return c;
}

/* One connection; returns the client session (one reference) if asked. */
static inline int connect_once(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *resume, SSL_SESSION **out)
{
    struct pair p;
    pair_new(&p, cc, sc);
    if (resume)
        SSL_set_session(p.c, resume);
    int ok = handshake(p.c, p.s);
    int reused = ok ? SSL_session_reused(p.c) : -1;
    printf("  handshake %d reused %d/%d\n", ok, reused, ok ? SSL_session_reused(p.s) : -1);
    if (out)
        *out = ok ? SSL_get1_session(p.c) : NULL;
    pair_free(&p);
    ERR_clear_error();
    return reused;
}
#endif
