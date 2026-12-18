/*
 * libssl differential: TLS 1.3 external PSKs through the C ABI. Session
 * callbacks (SSL_CTX_set_psk_use_session_callback / find_session_callback,
 * SSL_SESSION_new + set1_master_key + set_cipher), legacy callbacks
 * (psk_client_callback / psk_server_callback), SHA-256 and SHA-384, server
 * without a certificate, server with a certificate that selects the PSK,
 * unknown identity, wrong key, SSL_CIPHER_find, identity hints.
 * The client first offers the PSK's suite: OpenSSL chooses the suite
 * without looking at the PSK (and discards it if the hash function differs),
 * OpenTLS chooses a compatible one. SSL_get_psk_identity (NULL in TLS 1.3
 * in OpenSSL, selected identity in OpenTLS): policy_libssl_psk.c.
 * Non-blocking socketpair transport.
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
#include <openssl/x509v3.h>

static const unsigned char KEY[33] = "0123456789abcdef0123456789abcdef";
static const unsigned char OTHER[33] = "ffffffffffffffffffffffffffffffff";
static const unsigned char AES128[2] = {0x13, 0x01};
static const unsigned char AES256[2] = {0x13, 0x02};

/* Callback settings for the current connection. */
static const char *client_id = "objet-1";
static const unsigned char *client_key = KEY;
static const unsigned char *client_suite = AES128;
static const unsigned char *server_suite = AES128;
static int use_calls, find_calls, md_null;
/* Server callback calls per handshake: compared. */
static char found[64];

static SSL_SESSION *psk_session(SSL *s, const unsigned char *key, const unsigned char *suite)
{
    SSL_SESSION *sess = SSL_SESSION_new();
    SSL_SESSION_set1_master_key(sess, key, 32);
    SSL_SESSION_set_cipher(sess, SSL_CIPHER_find(s, suite));
    SSL_SESSION_set_protocol_version(sess, TLS1_3_VERSION);
    return sess;
}

static int use_cb(SSL *s, const EVP_MD *md, const unsigned char **id, size_t *idlen,
                  SSL_SESSION **sess)
{
    use_calls++;
    if (md == NULL)
        md_null++;
    *id = (const unsigned char *)client_id;
    *idlen = strlen(client_id);
    *sess = psk_session(s, client_key, client_suite);
    return 1;
}

static int find_cb(SSL *s, const unsigned char *id, size_t len, SSL_SESSION **sess)
{
    find_calls++;
    snprintf(found, sizeof found, "%.*s", (int)len, (const char *)id);
    *sess = NULL;
    if (len == 7 && memcmp(id, "objet-1", 7) == 0)
        *sess = psk_session(s, KEY, server_suite);
    return 1;
}

static unsigned int client_cb(SSL *s, const char *hint, char *id, unsigned int max_id,
                              unsigned char *psk, unsigned int max_psk)
{
    (void)s;
    use_calls++;
    printf("  client callback: hint %s max %u %u\n", hint ? hint : "(null)", max_id, max_psk);
    snprintf(id, max_id, "%s", client_id);
    memcpy(psk, client_key, 32);
    return 32;
}

static unsigned int server_cb(SSL *s, const char *id, unsigned char *psk, unsigned int max_psk)
{
    (void)s;
    find_calls++;
    snprintf(found, sizeof found, "%s", id);
    if (strcmp(id, "objet-1") != 0 || max_psk < 32)
        return 0;
    memcpy(psk, KEY, 32);
    return 32;
}

static X509 *make_cert(EVP_PKEY *key, const char *host)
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
    X509_sign(c, key, EVP_sha256());
    return c;
}

/* Per-connection callbacks (SSL_set_psk_*) instead of the context's:
   0 none, 1 session callbacks, 2 legacy callbacks. */
static int per_ssl;

/* Handshake; prints the result. */
static void run(const char *title, SSL_CTX *cc, SSL_CTX *sc)
{
    printf("%s\n", title);
    use_calls = find_calls = md_null = 0;
    found[0] = 0;
    int fds[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    SSL_set_fd(c, fds[0]);
    SSL_set_fd(s, fds[1]);
    if (per_ssl == 1) {
        SSL_set_psk_use_session_callback(c, use_cb);
        SSL_set_psk_find_session_callback(s, find_cb);
    } else if (per_ssl == 2) {
        SSL_set_psk_client_callback(c, client_cb);
        SSL_set_psk_server_callback(s, server_cb);
        printf("  SSL_use_psk_identity_hint %d\n", SSL_use_psk_identity_hint(s, "per-ssl"));
    }
    int cd = 0, sd = 0, fail = 0;
    for (int i = 0; i < 200 && !(cd && sd) && !fail; i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ)
                fail = 1;
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ)
                fail = 1;
        }
    }
    printf("  client callbacks %d (null md %d) server %d [%s]\n", use_calls, md_null, find_calls,
           found);
    if (cd && sd) {
        printf("  established %s %s server certificate %d hint %d\n", SSL_get_version(c),
               SSL_CIPHER_get_name(SSL_get_current_cipher(c)),
               SSL_get0_peer_certificate(c) != NULL, SSL_get_psk_identity_hint(s) == NULL);
        char b[8];
        SSL_write(c, "ping", 4);
        int n = -1;
        for (int i = 0; i < 50 && n <= 0; i++)
            n = SSL_read(s, b, sizeof b);
        printf("  data %d\n", n);
    } else {
        printf("  failure\n");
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
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());

    printf("SSL_CIPHER_find\n");
    SSL *any = SSL_new(cc);
    const SSL_CIPHER *a = SSL_CIPHER_find(any, AES128), *b = SSL_CIPHER_find(any, AES256);
    const unsigned char none[2] = {0x00, 0x00};
    printf("  %s %s %d\n", SSL_CIPHER_get_name(a), SSL_CIPHER_get_name(b),
           SSL_CIPHER_find(any, none) == NULL);
    SSL_free(any);

    printf("Session PSK\n");
    SSL_SESSION *t = SSL_SESSION_new();
    printf("  new resumable %d suite %d version %04x\n", SSL_SESSION_is_resumable(t),
           SSL_SESSION_get0_cipher(t) != NULL, SSL_SESSION_get_protocol_version(t));
    printf("  set1_master_key %d set_cipher %d set_protocol_version %d\n",
           SSL_SESSION_set1_master_key(t, KEY, 32), SSL_SESSION_set_cipher(t, b),
           SSL_SESSION_set_protocol_version(t, TLS1_3_VERSION));
    printf("  suite %s version %04x resumable %d max_early_data %u\n",
           SSL_CIPHER_get_name(SSL_SESSION_get0_cipher(t)), SSL_SESSION_get_protocol_version(t),
           SSL_SESSION_is_resumable(t), SSL_SESSION_get_max_early_data(t));
    SSL_SESSION_free(t);

    printf("Identity hints\n");
    char longhint[200];
    memset(longhint, 'h', sizeof longhint - 1);
    longhint[sizeof longhint - 1] = 0;
    printf("  short %d null %d", SSL_CTX_use_psk_identity_hint(sc, "hint"),
           SSL_CTX_use_psk_identity_hint(sc, NULL));
    printf(" long %d", SSL_CTX_use_psk_identity_hint(sc, longhint));
    unsigned long e = ERR_get_error();
    printf(" error %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();

    SSL_CTX_set_psk_use_session_callback(cc, use_cb);
    SSL_CTX_set_psk_find_session_callback(sc, find_cb);
    SSL_CTX_set_ciphersuites(cc, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
    run("Server without a certificate, SHA-256", cc, sc);
    client_suite = server_suite = AES256;
    SSL_CTX_set_ciphersuites(cc, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256");
    run("Server without a certificate, SHA-384", cc, sc);
    SSL_CTX_set_ciphersuites(cc, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
    client_suite = server_suite = AES128;
    client_id = "unknown";
    run("Unknown identity", cc, sc);
    client_id = "objet-1";
    client_key = OTHER;
    run("Wrong key", cc, sc);
    client_key = KEY;

    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *crt = make_cert(k, "serveur.example");
    SSL_CTX *sc2 = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc2, crt);
    SSL_CTX_use_PrivateKey(sc2, k);
    SSL_CTX_set_psk_find_session_callback(sc2, find_cb);
    run("Server with a certificate, PSK selected", cc, sc2);
    client_id = "unknown";
    run("Server with a certificate, unknown identity", cc, sc2);
    client_id = "objet-1";

    SSL_CTX *cc3 = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sc3 = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_psk_client_callback(cc3, client_cb);
    SSL_CTX_set_psk_server_callback(sc3, server_cb);
    run("Legacy callbacks", cc3, sc3);
    client_key = OTHER;
    run("Legacy callbacks, wrong key", cc3, sc3);
    client_key = KEY;

    SSL_CTX *cc4 = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sc4 = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_ciphersuites(cc4, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
    per_ssl = 1;
    run("Per-connection session callbacks", cc4, sc4);
    per_ssl = 2;
    run("Per-connection legacy callbacks", cc4, sc4);
    per_ssl = 0;
    SSL_CTX_free(cc4);
    SSL_CTX_free(sc4);

    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    SSL_CTX_free(sc2);
    SSL_CTX_free(cc3);
    SSL_CTX_free(sc3);
    X509_free(crt);
    EVP_PKEY_free(k);
    return 0;
}
