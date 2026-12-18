/*
 * Intended libssl deviations (batch 6a): run with OpenTLS only,
 * output compared with policy_libssl_lot6a.expected.
 *
 * - versions older than TLS 1.2 refused with an explicit text
 *   (OpenSSL accepts them as bounds);
 * - TLS 1.2 not negotiated without an explicit request: a server limited to
 *   TLS 1.2 and a default client have no common version;
 * - suites outside the base (CBC, 3DES): no suite selected.
 */
#include <fcntl.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static void errs(const char *tag)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        printf(" %s", buf);
        if ((flags & ERR_TXT_STRING) && data && *data)
            printf(" (%s)", data);
    }
    printf("\n");
}

int main(void)
{
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    printf("min TLSv1.1 %ld\n", SSL_CTX_set_min_proto_version(c, TLS1_1_VERSION));
    errs("min");
    printf("max TLSv1 %ld\n", SSL_CTX_set_max_proto_version(c, TLS1_VERSION));
    errs("max");
    printf("min SSLv3 %ld\n", SSL_CTX_set_min_proto_version(c, SSL3_VERSION));
    errs("ssl3");
    printf("min read back %ld\n", SSL_CTX_get_min_proto_version(c));
    printf("cipher_list 3DES/CBC %d\n", SSL_CTX_set_cipher_list(c, "DES-CBC3-SHA:AES128-SHA"));
    errs("cipher_list");

    /* TLS 1.2-only server, default client (TLS 1.3 only). */
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    X509 *x = X509_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -60);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"essai", -1, -1, 0);
    X509_set_subject_name(x, n);
    X509_set_issuer_name(x, n);
    X509_NAME_free(n);
    X509_set_pubkey(x, key);
    X509_sign(x, key, NULL);
    SSL_CTX *s = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(s, x);
    SSL_CTX_use_PrivateKey(s, key);
    SSL_CTX_set_max_proto_version(s, TLS1_2_VERSION);
    int fds[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    SSL *cl = SSL_new(c), *sv = SSL_new(s);
    SSL_set_fd(cl, fds[0]);
    SSL_set_fd(sv, fds[1]);
    int rc = SSL_connect(cl);
    printf("connect %d err %d\n", rc, SSL_get_error(cl, rc));
    int rs = SSL_accept(sv);
    printf("accept %d err %d\n", rs, SSL_get_error(sv, rs));
    errs("accept");
    rc = SSL_connect(cl);
    printf("connect %d err %d\n", rc, SSL_get_error(cl, rc));
    errs("connect");
    SSL_free(cl);
    SSL_free(sv);
    close(fds[0]);
    close(fds[1]);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    X509_free(x);
    EVP_PKEY_free(key);
    return 0;
}
