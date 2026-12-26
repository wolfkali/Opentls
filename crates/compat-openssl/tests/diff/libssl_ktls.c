/*
 * libssl differential: kernel TLS (SSL_OP_ENABLE_KTLS) over loopback TCP,
 * TLS 1.3 (three suites) and TLS 1.2 (AES-GCM; ChaCha20-Poly1305 in TLS 1.2
 * is left out: the system crypto policy refuses it):
 * BIO_get_ktls_send / BIO_get_ktls_recv after the handshake, 300 000 bytes
 * each way, TLS 1.3 key update both ways, SSL_sendfile of a temporary file,
 * close_notify. Same output with OpenSSL and OpenTLS whether or not the
 * kernel `tls` module is loaded (without it both stay in user space and
 * SSL_sendfile fails with "uninitialized").
 */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static X509 *make_cert(EVP_PKEY *key)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 7);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"ktls.example", -1,
                               -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    X509_sign(c, key, EVP_sha256());
    return c;
}

/* Connected TCP pair on 127.0.0.1, non-blocking. */
static void tcp_pair(int fds[2])
{
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(l, (struct sockaddr *)&a, sizeof a);
    listen(l, 1);
    getsockname(l, (struct sockaddr *)&a, &len);
    fds[0] = socket(AF_INET, SOCK_STREAM, 0);
    connect(fds[0], (struct sockaddr *)&a, sizeof a);
    fds[1] = accept(l, NULL, NULL);
    close(l);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
}

static int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0;
    for (int i = 0; i < 3000000 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ)
                return 0;
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ)
                return 0;
        }
    }
    return cd && sd;
}

/* Sends `len` bytes from `w` to `r`; returns 1 if received intact. */
static int xfer(SSL *w, SSL *r, size_t len, unsigned seed)
{
    unsigned char *out = malloc(len), *in = malloc(len);
    size_t sent = 0, got = 0;
    for (size_t i = 0; i < len; i++)
        out[i] = (unsigned char)(i * 31 + seed);
    for (long spin = 0; got < len && spin < 10000000; spin++) {
        if (sent < len) {
            size_t n = len - sent > 9000 ? 9000 : len - sent;
            int k = SSL_write(w, out + sent, (int)n);
            if (k > 0)
                sent += (size_t)k;
            else if (SSL_get_error(w, k) != SSL_ERROR_WANT_WRITE)
                break;
        }
        int k = SSL_read(r, in + got, (int)(len - got));
        if (k > 0)
            got += (size_t)k;
        else if (SSL_get_error(r, k) != SSL_ERROR_WANT_READ)
            break;
    }
    int ok = got == len && memcmp(in, out, len) == 0;
    free(out);
    free(in);
    return ok;
}

static void run(const char *title, int version, const char *suite, EVP_PKEY *key, X509 *cert)
{
    int fds[2];
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(cc, version);
    SSL_CTX_set_max_proto_version(cc, version);
    SSL_CTX_set_min_proto_version(sc, version);
    SSL_CTX_set_max_proto_version(sc, version);
    if (version == TLS1_3_VERSION) {
        SSL_CTX_set_ciphersuites(cc, suite);
        SSL_CTX_set_ciphersuites(sc, suite);
    } else {
        SSL_CTX_set_cipher_list(cc, suite);
        SSL_CTX_set_cipher_list(sc, suite);
    }
    SSL_CTX_set_options(cc, SSL_OP_ENABLE_KTLS);
    SSL_CTX_set_options(sc, SSL_OP_ENABLE_KTLS);
    SSL_CTX_use_certificate(sc, cert);
    SSL_CTX_use_PrivateKey(sc, key);
    printf("%s\n", title);
    tcp_pair(fds);
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    SSL_set_fd(c, fds[0]);
    SSL_set_fd(s, fds[1]);
    printf("  options ktls %d\n", (SSL_get_options(c) & SSL_OP_ENABLE_KTLS) != 0);
    if (!handshake(c, s)) {
        printf("  handshake failed\n");
        ERR_print_errors_fp(stdout);
    } else {
        int ks = BIO_get_ktls_send(SSL_get_wbio(c)), kr = BIO_get_ktls_recv(SSL_get_rbio(c));
        int ss = BIO_get_ktls_send(SSL_get_wbio(s)), sr = BIO_get_ktls_recv(SSL_get_rbio(s));
        printf("  %s %s\n", SSL_get_version(c), SSL_get_cipher_name(c));
        printf("  ktls client send %d recv %d, server send %d recv %d\n", ks, kr, ss, sr);
        printf("  c->s %d\n", xfer(c, s, 300000, 1));
        printf("  s->c %d\n", xfer(s, c, 300000, 2));
        if (version == TLS1_3_VERSION) {
            printf("  key_update c %d\n", SSL_key_update(c, SSL_KEY_UPDATE_REQUESTED));
            printf("  c->s %d\n", xfer(c, s, 50000, 3));
            printf("  s->c %d\n", xfer(s, c, 50000, 4));
            printf("  key_update s %d\n", SSL_key_update(s, SSL_KEY_UPDATE_NOT_REQUESTED));
            printf("  s->c %d\n", xfer(s, c, 50000, 5));
        }
        char path[] = "/tmp/opentls-ktls-XXXXXX";
        int f = mkstemp(path);
        unsigned char page[20000];
        for (size_t i = 0; i < sizeof page; i++)
            page[i] = (unsigned char)(i * 7);
        if (write(f, page, sizeof page) != (ssize_t)sizeof page)
            printf("  write failed\n");
        ossl_ssize_t n = -2;
        for (int i = 0; i < 1000; i++) {
            n = SSL_sendfile(s, f, 100, 10000, 0);
            if (n >= 0 || SSL_get_error(s, (int)n) != SSL_ERROR_WANT_WRITE)
                break;
        }
        if (n < 0) {
            unsigned long e = ERR_get_error();
            printf("  sendfile -1 %s\n", ERR_reason_error_string(e));
            ERR_clear_error();
        } else {
            unsigned char in[10000];
            size_t got = 0;
            for (long spin = 0; got < (size_t)n && spin < 1000000; spin++) {
                int k = SSL_read(c, in + got, (int)((size_t)n - got));
                if (k > 0)
                    got += (size_t)k;
            }
            printf("  sendfile %d intact %d\n", n == 10000 ? 1 : 0,
                   got == (size_t)n && memcmp(in, page + 100, (size_t)n) == 0);
        }
        close(f);
        unlink(path);
        int r = SSL_shutdown(c);
        printf("  shutdown c %d\n", r);
        char b[4];
        int k = -1;
        for (int i = 0; i < 100000 && k <= 0; i++) {
            k = SSL_read(s, b, sizeof b);
            if (k <= 0 && SSL_get_error(s, k) == SSL_ERROR_ZERO_RETURN)
                break;
        }
        printf("  server sees close_notify %d\n", SSL_get_error(s, k) == SSL_ERROR_ZERO_RETURN);
    }
    ERR_clear_error();
    SSL_free(c);
    SSL_free(s);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    close(fds[0]);
    close(fds[1]);
}

int main(void)
{
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *cert = make_cert(key);
    run("TLS 1.3 AES-128-GCM", TLS1_3_VERSION, "TLS_AES_128_GCM_SHA256", key, cert);
    run("TLS 1.3 AES-256-GCM", TLS1_3_VERSION, "TLS_AES_256_GCM_SHA384", key, cert);
    run("TLS 1.3 ChaCha20-Poly1305", TLS1_3_VERSION, "TLS_CHACHA20_POLY1305_SHA256", key, cert);
    run("TLS 1.2 AES-128-GCM", TLS1_2_VERSION, "ECDHE-ECDSA-AES128-GCM-SHA256", key, cert);
    run("TLS 1.2 AES-256-GCM", TLS1_2_VERSION, "ECDHE-ECDSA-AES256-GCM-SHA384", key, cert);
    X509_free(cert);
    EVP_PKEY_free(key);
    return 0;
}
