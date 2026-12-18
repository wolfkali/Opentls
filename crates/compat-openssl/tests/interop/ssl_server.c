/*
 * libssl server for interoperability (scripts/libssl-interop.sh):
 * accepts a connection from `openssl s_client`, reads a line, replies
 * "pong" and closes; prints deterministic properties.
 * Usage: ssl_server PORTFILE CERT KEY [1.2]
 * mTLS: client certificate required, trust anchors in $MTLS_CA
 * (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT), whose subject names
 * are sent in the CertificateRequest (SSL_CTX_set_client_CA_list).
 * (the chosen port is written to PORTFILE.)
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

int main(int argc, char **argv)
{
    if (argc < 4)
        return 2;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = 0 };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    socklen_t al = sizeof a;
    if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 1) != 0)
        return 3;
    getsockname(l, (struct sockaddr *)&a, &al);
    FILE *pf = fopen(argv[1], "w");
    fprintf(pf, "%d\n", ntohs(a.sin_port));
    fclose(pf);
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    printf("cert %d\n", SSL_CTX_use_certificate_chain_file(c, argv[2]));
    printf("key %d\n", SSL_CTX_use_PrivateKey_file(c, argv[3], SSL_FILETYPE_PEM));
    printf("check %d\n", SSL_CTX_check_private_key(c));
    if (argc > 4)
        SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    const char *mca = getenv("MTLS_CA");
    if (mca != NULL) {
        printf("client CA %d\n", SSL_CTX_load_verify_locations(c, mca, NULL));
        /* CA names sent in the CertificateRequest. */
        STACK_OF(X509_NAME) *names = SSL_load_client_CA_file(mca);
        printf("client CA names %d\n", names != NULL ? sk_X509_NAME_num(names) : -1);
        SSL_CTX_set_client_CA_list(c, names);
        SSL_CTX_set_verify(c, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }
    int fd = accept(l, NULL, NULL);
    SSL *s = SSL_new(c);
    SSL_set_fd(s, fd);
    int r = SSL_accept(s);
    printf("accept %d\n", r);
    if (r != 1) {
        printf("error %08lX\n", ERR_get_error());
        return 1;
    }
    printf("version %s\n", SSL_get_version(s));
    printf("suite %s\n", SSL_CIPHER_get_name(SSL_get_current_cipher(s)));
    if (mca != NULL) {
        X509 *peer = SSL_get1_peer_certificate(s);
        char name[128] = "(none)";
        if (peer != NULL)
            X509_NAME_oneline(X509_get_subject_name(peer), name, sizeof name);
        printf("client certificate %s verification %ld\n", name, SSL_get_verify_result(s));
        X509_free(peer);
    }
    const char *sni = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);
    printf("sni %s\n", sni ? sni : "(none)");
    char buf[256];
    int n = SSL_read(s, buf, sizeof buf - 1);
    buf[n > 0 ? n : 0] = 0;
    printf("read %d %s", n, buf);
    printf("written %d\n", SSL_write(s, "pong\n", 5));
    printf("shutdown %d\n", SSL_shutdown(s));
    SSL_free(s);
    SSL_CTX_free(c);
    close(fd);
    close(l);
    return 0;
}
