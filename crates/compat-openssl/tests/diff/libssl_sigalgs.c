/*
 * libssl differential: SSL_CTX_set1_sigalgs_list / SSL_set1_sigalgs_list on
 * the server side restrict the schemes of its own signature
 * (CertificateVerify): a list compatible with the key works, a list without
 * the key's schemes makes the handshake fail. TLS 1.3 and TLS 1.2.
 * SSL_CTX_set1_client_sigalgs_list on the server side sets the schemes of
 * its CertificateRequest: a client whose key has none of them sends no
 * certificate.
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

static X509 *make_cert(EVP_PKEY *key)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 9);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"s.example", -1, -1,
                               0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    X509_sign(c, key, EVP_sha256());
    return c;
}

static void run(const char *title, SSL_CTX *cc, SSL_CTX *sc, const char *ssl_list)
{
    int fds[2], cd = 0, sd = 0, cf = 0, sf = 0;
    printf("%s\n", title);
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    SSL_set_fd(c, fds[0]);
    SSL_set_fd(s, fds[1]);
    if (ssl_list != NULL)
        printf("  SSL_set1_sigalgs_list %d\n", (int)SSL_set1_sigalgs_list(s, ssl_list));
    for (int i = 0; i < 100 && !(cd && sd) && !cf && !sf; i++) {
        if (!cd) {
            int r = SSL_connect(c);
            cd = r == 1;
            cf = r != 1 && SSL_get_error(c, r) != SSL_ERROR_WANT_READ;
        }
        if (!sd) {
            int r = SSL_accept(s);
            sd = r == 1;
            sf = r != 1 && SSL_get_error(s, r) != SSL_ERROR_WANT_READ;
        }
    }
    printf("  client %d server %d", cd, sd);
    if (cd && sd) {
        int nid = 0;
        SSL_get_peer_signature_type_nid(c, &nid);
        printf(" %s peer signature %s", SSL_get_version(c), OBJ_nid2sn(nid));
    }
    printf("\n");
    ERR_clear_error();
    SSL_free(c);
    SSL_free(s);
    close(fds[0]);
    close(fds[1]);
}

static int accept_all(int ok, X509_STORE_CTX *ctx)
{
    (void)ok;
    (void)ctx;
    return 1;
}

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *crt = make_cert(k);
    for (int v = 0; v < 2; v++) {
        int version = v == 0 ? TLS1_3_VERSION : TLS1_2_VERSION;
        printf("== %s\n", v == 0 ? "TLS 1.3" : "TLS 1.2");
        SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(cc, version);
        SSL_CTX_set_max_proto_version(cc, version);
        SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
        SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
        SSL_CTX_use_certificate(sc, crt);
        SSL_CTX_use_PrivateKey(sc, k);
        run("default", cc, sc, NULL);
        printf("set1_sigalgs_list %d\n",
               (int)SSL_CTX_set1_sigalgs_list(sc, "RSA-PSS+SHA256:ECDSA+SHA256"));
        run("compatible list", cc, sc, NULL);
        printf("set1_sigalgs_list %d\n", (int)SSL_CTX_set1_sigalgs_list(sc, "RSA-PSS+SHA256"));
        run("list without the key's scheme", cc, sc, NULL);
        run("per-connection list restores ECDSA", cc, sc, "ECDSA+SHA256");
        SSL_CTX_set1_sigalgs_list(sc, "ECDSA+SHA256:RSA-PSS+SHA256");
        SSL_CTX_use_certificate(cc, crt);
        SSL_CTX_use_PrivateKey(cc, k);
        SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, accept_all);
        run("client certificate, default list", cc, sc, NULL);
        printf("set1_client_sigalgs_list %d\n",
               (int)SSL_CTX_set1_client_sigalgs_list(sc, "ECDSA+SHA256"));
        run("client certificate, compatible list", cc, sc, NULL);
        printf("set1_client_sigalgs_list %d\n",
               (int)SSL_CTX_set1_client_sigalgs_list(sc, "RSA-PSS+SHA256"));
        run("client certificate, list without the key's scheme", cc, sc, NULL);
        SSL_CTX_free(cc);
        SSL_CTX_free(sc);
    }
    X509_free(crt);
    EVP_PKEY_free(k);
    return 0;
}
