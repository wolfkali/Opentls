/*
 * libssl client for interoperability of saved sessions and of the
 * secret log (scripts/libssl-interop.sh): connects to
 * `openssl s_server -www`, resumes the session read from SESSFILE if it
 * exists (PEM, possibly written by `openssl s_client -sess_out`),
 * saves the new session to SESSFILE (PEM_write_SSL_SESSION)
 * and appends its secrets to KEYLOG (SSLKEYLOGFILE format).
 * Usage: ssl_resume PORT CAFILE SESSFILE KEYLOG [1.2]
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

static FILE *keylog_file;

static void keylog(const SSL *s, const char *line)
{
    (void)s;
    fprintf(keylog_file, "%s\n", line);
}

int main(int argc, char **argv)
{
    if (argc < 5)
        return 2;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(atoi(argv[1])) };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0)
        return 3;
    keylog_file = fopen(argv[4], "a");
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    SSL_CTX_load_verify_locations(c, argv[2], NULL);
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_keylog_callback(c, keylog);
    if (argc > 5) {
        SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(c, TLS1_2_VERSION);
    }
    SSL *s = SSL_new(c);
    SSL_set_fd(s, fd);
    SSL_set_tlsext_host_name(s, "serveur.example");
    SSL_set1_dnsname(s, "serveur.example");
    FILE *in = fopen(argv[3], "r");
    if (in) {
        SSL_SESSION *old = PEM_read_SSL_SESSION(in, NULL, NULL, NULL);
        fclose(in);
        printf("session read %d\n", old != NULL);
        SSL_set_session(s, old);
        SSL_SESSION_free(old);
    }
    int r = SSL_connect(s);
    if (r != 1) {
        printf("connect %d error %08lX\n", r, ERR_get_error());
        return 1;
    }
    printf("%s resumption %d verification %ld\n", SSL_get_version(s), SSL_session_reused(s),
           SSL_get_verify_result(s));
    const char *req = "GET / HTTP/1.0\r\n\r\n";
    SSL_write(s, req, (int)strlen(req));
    char buf[4096];
    while (SSL_read(s, buf, sizeof buf) > 0)
        ;
    SSL_shutdown(s);
    SSL_SESSION *sess = SSL_get1_session(s);
    FILE *out = fopen(argv[3], "w");
    int w = PEM_write_SSL_SESSION(out, sess);
    printf("session written %d\n", w);
    if (!w)
        ERR_print_errors_fp(stdout);
    fclose(out);
    SSL_SESSION_free(sess);
    SSL_free(s);
    SSL_CTX_free(c);
    fclose(keylog_file);
    close(fd);
    return 0;
}
