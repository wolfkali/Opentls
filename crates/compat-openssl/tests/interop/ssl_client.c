/*
 * libssl client for interoperability (scripts/libssl-interop.sh):
 * connects to `openssl s_server -www`, verifies the server (CA, name),
 * sends a request and prints deterministic properties.
 * Usage: ssl_client PORT CAFILE [1.2]
 * mTLS: client certificate and key files in $MTLS_CERT / $MTLS_KEY.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

int main(int argc, char **argv)
{
    if (argc < 3)
        return 2;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(atoi(argv[1])) };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0)
        return 3;
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    printf("ca %d\n", SSL_CTX_load_verify_locations(c, argv[2], NULL));
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
    const char *mc = getenv("MTLS_CERT"), *mk = getenv("MTLS_KEY");
    if (mc != NULL && mk != NULL) {
        int rc = SSL_CTX_use_certificate_file(c, mc, SSL_FILETYPE_PEM);
        int rk = SSL_CTX_use_PrivateKey_file(c, mk, SSL_FILETYPE_PEM);
        printf("client certificate %d key %d\n", rc, rk);
    }
    if (argc > 3) {
        SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(c, TLS1_2_VERSION);
    }
    SSL *s = SSL_new(c);
    SSL_set_fd(s, fd);
    SSL_set_tlsext_host_name(s, "serveur.example");
    SSL_set1_dnsname(s, "serveur.example");
    int r = SSL_connect(s);
    printf("connect %d\n", r);
    if (r != 1) {
        printf("error %08lX\n", ERR_get_error());
        return 1;
    }
    printf("version %s\n", SSL_get_version(s));
    printf("suite %s\n", SSL_CIPHER_get_name(SSL_get_current_cipher(s)));
    printf("verification %ld\n", SSL_get_verify_result(s));
    const char *req = "GET / HTTP/1.0\r\n\r\n";
    printf("written %d\n", SSL_write(s, req, (int)strlen(req)));
    char buf[4096];
    int total = 0, n;
    while ((n = SSL_read(s, buf + total, (int)sizeof buf - 1 - total)) > 0 && total < (int)sizeof buf - 1)
        total += n;
    buf[total] = 0;
    char *eol = strstr(buf, "\r\n");
    if (eol)
        *eol = 0;
    printf("response %s\n", buf);
    printf("end %d\n", SSL_get_error(s, n));
    SSL_free(s);
    SSL_CTX_free(c);
    close(fd);
    return 0;
}
