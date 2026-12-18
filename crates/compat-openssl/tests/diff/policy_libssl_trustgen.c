/*
 * Session resumption and trust-store changes (decisions.md §1.22): a session
 * whose peer chain was verified under other trust anchors is not resumed.
 * Adding a certificate to the context's X509_STORE (or loading a file or a
 * directory) renews its trust generation, so the next connection makes a
 * full handshake, on the client side and on the server side (mTLS).
 * OpenSSL 4.0 resumes in both cases. Run only with OpenTLS (output compared
 * with policy_libssl_trustgen.expected).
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

static X509 *self_signed(EVP_PKEY *k, const char *cn, long serial)
{
    X509 *crt = X509_new();
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_version(crt, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(crt), serial);
    X509_gmtime_adj(X509_getm_notBefore(crt), -60);
    X509_gmtime_adj(X509_getm_notAfter(crt), 3600);
    X509_set_subject_name(crt, n);
    X509_set_issuer_name(crt, n);
    X509_NAME_free(n);
    X509_set_pubkey(crt, k);
    X509_sign(crt, k, EVP_sha256());
    return crt;
}

/* One connection; `in` is offered for resumption, the new session is
 * returned through `out` (may be NULL). Prints handshake and reuse. */
static void connect_once(SSL_CTX *cc, SSL_CTX *sc, SSL_SESSION *in, SSL_SESSION **out,
                         const char *tag)
{
    int fds[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    SSL_set_fd(c, fds[0]);
    SSL_set_fd(s, fds[1]);
    if (in != NULL)
        SSL_set_session(c, in);
    int cd = 0, sd = 0;
    for (int i = 0; i < 400 && !(cd && sd); i++) {
        if (!cd)
            cd = SSL_connect(c) == 1;
        if (!sd)
            sd = SSL_accept(s) == 1;
    }
    /* Read the tickets (TLS 1.3: sent after the handshake). */
    char b;
    for (int i = 0; i < 20; i++) {
        SSL_write(s, "x", 1);
        if (SSL_read(c, &b, 1) == 1)
            break;
    }
    int reused = SSL_session_reused(c);
    printf("%s: handshake %d, reused %d\n", tag, cd && sd, reused);
    if (out != NULL)
        *out = SSL_get1_session(c);
    /* Clean shutdown: a session of an abruptly closed connection is not
     * resumable. */
    SSL_shutdown(c);
    for (int i = 0; i < 20 && SSL_shutdown(s) != 1; i++)
        SSL_read(s, &b, 1);
    SSL_shutdown(c);
    ERR_clear_error();
    SSL_free(c);
    SSL_free(s);
    close(fds[0]);
    close(fds[1]);
}

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *k2 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *crt = self_signed(k, "t.example", 7);
    X509 *other = self_signed(k2, "other.example", 8);

    for (int v = 0; v < 2; v++) {
        int version = v == 0 ? TLS1_3_VERSION : TLS1_2_VERSION;
        printf("== %s\n", v == 0 ? "TLS 1.3" : "TLS 1.2");

        /* Client side: the client's store changes. */
        SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
        SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
        SSL_CTX_use_certificate(sc, crt);
        SSL_CTX_use_PrivateKey(sc, k);
        SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
        SSL_CTX_set_min_proto_version(cc, version);
        SSL_CTX_set_max_proto_version(cc, version);
        SSL_SESSION *sess = NULL, *sess2 = NULL;
        connect_once(cc, sc, NULL, &sess, "client full");
        connect_once(cc, sc, sess, NULL, "client same store");
        printf("client add_cert %d\n", X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), other));
        connect_once(cc, sc, sess, &sess2, "client store changed");
        connect_once(cc, sc, sess2, NULL, "client new session");
        SSL_SESSION_free(sess);
        SSL_SESSION_free(sess2);
        SSL_CTX_free(cc);
        SSL_CTX_free(sc);

        /* Server side (mTLS): the server's store changes. */
        sc = SSL_CTX_new(TLS_server_method());
        cc = SSL_CTX_new(TLS_client_method());
        SSL_CTX_use_certificate(sc, crt);
        SSL_CTX_use_PrivateKey(sc, k);
        SSL_CTX_use_certificate(cc, crt);
        SSL_CTX_use_PrivateKey(cc, k);
        X509_STORE_add_cert(SSL_CTX_get_cert_store(sc), crt);
        SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
        SSL_CTX_set_min_proto_version(cc, version);
        SSL_CTX_set_max_proto_version(cc, version);
        sess = NULL;
        sess2 = NULL;
        connect_once(cc, sc, NULL, &sess, "server full");
        connect_once(cc, sc, sess, NULL, "server same store");
        printf("server add_cert %d\n", X509_STORE_add_cert(SSL_CTX_get_cert_store(sc), other));
        connect_once(cc, sc, sess, &sess2, "server store changed");
        connect_once(cc, sc, sess2, NULL, "server new session");
        SSL_SESSION_free(sess);
        SSL_SESSION_free(sess2);
        SSL_CTX_free(cc);
        SSL_CTX_free(sc);
    }
    X509_free(crt);
    X509_free(other);
    EVP_PKEY_free(k);
    EVP_PKEY_free(k2);
    return 0;
}
