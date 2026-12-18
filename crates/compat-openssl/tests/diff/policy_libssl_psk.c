/*
 * Intended libssl deviations (batches 6e and 6f, 0-RTT and external PSKs):
 * run with OpenTLS only, output compared with
 * policy_libssl_psk.expected.
 *
 * - PSK session: key shorter than 16 bytes or longer than 256, TLS 1.2
 *   suite, TLS 1.2 version and 0-RTT refused with an explicit text;
 * - too short key returned by the legacy callback: connection refused
 *   (never a silent fallback);
 * - SSL_get_psk_identity returns the selected identity in TLS 1.3 (NULL in
 *   OpenSSL);
 * - SSL_write_early_data on the server side (0.5-RTT) refused.
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static const unsigned char KEY[33] = "0123456789abcdef0123456789abcdef";
static unsigned int key_len = 32;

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

static unsigned int client_cb(SSL *s, const char *hint, char *id, unsigned int max_id,
                              unsigned char *psk, unsigned int max_psk)
{
    (void)s;
    (void)hint;
    (void)max_psk;
    snprintf(id, max_id, "objet-1");
    memcpy(psk, KEY, key_len);
    return key_len;
}

static unsigned int server_cb(SSL *s, const char *id, unsigned char *psk, unsigned int max_psk)
{
    (void)s;
    if (strcmp(id, "objet-1") != 0 || max_psk < 32)
        return 0;
    memcpy(psk, KEY, 32);
    return 32;
}

static void run(const char *title, SSL_CTX *cc, SSL_CTX *sc)
{
    printf("%s\n", title);
    int fds[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    SSL_set_fd(c, fds[0]);
    SSL_set_fd(s, fds[1]);
    int cd = 0, sd = 0;
    for (int i = 0; i < 200 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ) {
                printf("  connect %d\n", SSL_get_error(c, r));
                errs("connect");
                break;
            }
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ)
                break;
        }
    }
    if (cd && sd) {
        const char *ic = SSL_get_psk_identity(c), *is = SSL_get_psk_identity(s);
        printf("  established, identity client %s server %s\n", ic ? ic : "(null)", is ? is : "(null)");
        size_t w = 0;
        printf("  server write_early_data %d\n", SSL_write_early_data(s, "x", 1, &w));
        errs("write_early_data");
    }
    ERR_clear_error();
    SSL_free(c);
    SSL_free(s);
    close(fds[0]);
    close(fds[1]);
}

int main(void)
{
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL *any = SSL_new(cc);
    static const unsigned char ecdhe[2] = {0xc0, 0x2b};
    unsigned char big[300] = {0};

    SSL_SESSION *t = SSL_SESSION_new();
    printf("8-byte key %d\n", SSL_SESSION_set1_master_key(t, KEY, 8));
    errs("key");
    printf("300-byte key %d\n", SSL_SESSION_set1_master_key(t, big, sizeof big));
    errs("key");
    printf("suite TLS 1.2 %d\n", SSL_SESSION_set_cipher(t, SSL_CIPHER_find(any, ecdhe)));
    errs("suite");
    printf("version TLS 1.2 %d\n", SSL_SESSION_set_protocol_version(t, TLS1_2_VERSION));
    errs("version");
    printf("max_early_data 1: %d, 0: %d\n", SSL_SESSION_set_max_early_data(t, 1),
           SSL_SESSION_set_max_early_data(t, 0));
    errs("max_early_data");
    SSL_SESSION_free(t);
    SSL_free(any);

    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_psk_client_callback(cc, client_cb);
    SSL_CTX_set_psk_server_callback(sc, server_cb);
    run("32-byte PSK", cc, sc);
    key_len = 8;
    run("8-byte PSK", cc, sc);

    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    return 0;
}
