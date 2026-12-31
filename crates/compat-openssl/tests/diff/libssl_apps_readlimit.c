/*
 * Without read-ahead, a handshake never reads the application data that
 * follows the peer's Finished: it stays in the socket, where the event loop
 * of the application (Valkey) waits for it.
 */
#include "libssl_v1w1_common.h"

#include <poll.h>

static int readable(int fd)
{
    struct pollfd p = {fd, POLLIN, 0};
    return poll(&p, 1, 0) == 1 && (p.revents & POLLIN) != 0;
}

int main(void)
{
    SSL_CTX *sc = server_ctx(), *cc = client_ctx();
    struct pair p;
    pair_new(&p, cc, sc);
    int c = 0, s = 0, left = -1;
    for (int i = 0; i < 20 && !(c == 1 && s == 1); i++) {
        /* The request is sent before the server reads the Finished. */
        if (c != 1 && (c = SSL_connect(p.c)) == 1)
            printf("write %d\n", SSL_write(p.c, "PING", 4));
        if (s != 1 && (s = SSL_accept(p.s)) == 1)
            left = readable(p.fds[1]);
    }
    printf("client %d server %d %s\n", c, s, SSL_get_version(p.s));
    printf("data left in the socket %d, pending %d, has_pending %d\n", left, SSL_pending(p.s),
           SSL_has_pending(p.s));
    char buf[16];
    int n = SSL_read(p.s, buf, sizeof buf);
    printf("read %d %.*s\n", n, n > 0 ? n : 0, buf);
    pair_free(&p);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(g_cert);
    EVP_PKEY_free(g_key);
    return 0;
}
