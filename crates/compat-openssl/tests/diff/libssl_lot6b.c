/*
 * libssl differential (batch 6b): server name callback with
 * SSL_set_SSL_CTX (virtual hosting), application data (ex_data),
 * info callback (handshake start and end), verification callback.
 * Certificates generated at run time.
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

static X509 *make_cert(EVP_PKEY *key, const char *cn, const char *host)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 3);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    char san[128];
    snprintf(san, sizeof san, "DNS:%s", host);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, key, EVP_sha256());
    return c;
}

static int idx_ssl, idx_ctx;
static SSL_CTX *other_ctx;
static int frees;

static void free_cb(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long argl, void *argp)
{
    (void)parent; (void)ad; (void)idx; (void)argp;
    if (ptr)
        frees += (int)argl;
}

static int sni_cb(SSL *s, int *al, void *arg)
{
    (void)al;
    const char *n = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);
    printf("  sni callback %s arg %s data %s\n", n ? n : "(none)", (const char *)arg,
           (const char *)SSL_get_ex_data(s, idx_ssl));
    if (n && strcmp(n, "autre.example") == 0) {
        printf("  switch %d\n", SSL_set_SSL_CTX(s, other_ctx) == other_ctx);
        return SSL_TLSEXT_ERR_OK;
    }
    if (n && strcmp(n, "refus.example") == 0)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    return SSL_TLSEXT_ERR_OK;
}

static void info_cb(const SSL *s, int where, int ret)
{
    if (where & SSL_CB_HANDSHAKE_START)
        printf("  info start %s\n", SSL_is_server((SSL *)s) ? "server" : "client");
    if (where & SSL_CB_HANDSHAKE_DONE)
        printf("  info end %s %d\n", SSL_is_server((SSL *)s) ? "server" : "client", ret);
}

static int verify_cb(int ok, X509_STORE_CTX *x)
{
    printf("  verification callback %d depth %d error %d\n", ok,
           X509_STORE_CTX_get_error_depth(x), X509_STORE_CTX_get_error(x));
    return 1; /* accepte tout */
}

static int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0;
    for (int i = 0; i < 200 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1) cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ) {
                printf("  client failure %d %08lX\n", SSL_get_error(c, r), ERR_get_error());
                return 0;
            }
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1) sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ) {
                printf("  server failure %d %08lX\n", SSL_get_error(s, r), ERR_get_error());
                SSL_connect(c);
                printf("  client %08lX\n", ERR_get_error());
                return 0;
            }
        }
    }
    return cd && sd;
}

static void run(const char *title, SSL_CTX *cc, SSL_CTX *sc, const char *sni)
{
    int fds[2];
    printf("%s\n", title);
    ERR_clear_error();
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    SSL_set_fd(c, fds[0]);
    SSL_set_fd(s, fds[1]);
    printf("  set_ex_data %d\n", SSL_set_ex_data(s, idx_ssl, "connection"));
    if (sni)
        SSL_set_tlsext_host_name(c, sni);
    if (handshake(c, s)) {
        X509 *p = SSL_get0_peer_certificate(c);
        char buf[128] = "";
        X509_NAME_oneline(X509_get_subject_name(p), buf, sizeof buf);
        printf("  peer %s verification %ld\n", buf, SSL_get_verify_result(c));
        printf("  server context %s\n", SSL_get_SSL_CTX(s) == other_ctx ? "other" : "main");
    }
    printf("  get_ex_data %s\n", (const char *)SSL_get_ex_data(s, idx_ssl));
    SSL_free(c);
    SSL_free(s);
    close(fds[0]);
    close(fds[1]);
}

int main(void)
{
    idx_ssl = SSL_get_ex_new_index(1, NULL, NULL, NULL, free_cb);
    idx_ctx = SSL_CTX_get_ex_new_index(10, NULL, NULL, NULL, free_cb);
    printf("index %d %d\n", idx_ssl, idx_ctx);
    EVP_PKEY *k1 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *k2 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *c1 = make_cert(k1, "principal", "serveur.example");
    X509 *c2 = make_cert(k2, "autre", "autre.example");
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, c1);
    SSL_CTX_use_PrivateKey(sc, k1);
    other_ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(other_ctx, c2);
    SSL_CTX_use_PrivateKey(other_ctx, k2);
    SSL_CTX_set_tlsext_servername_callback(sc, sni_cb);
    SSL_CTX_set_tlsext_servername_arg(sc, "argument");
    SSL_CTX_set_info_callback(sc, info_cb);
    int set = SSL_CTX_set_ex_data(sc, idx_ctx, "ctx");
    printf("ctx ex_data %d %s\n", set, (const char *)SSL_CTX_get_ex_data(sc, idx_ctx));

    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, verify_cb);
    SSL_CTX_set_info_callback(cc, info_cb);

    run("main", cc, sc, "serveur.example");
    run("virtual host", cc, sc, "autre.example");
    run("without sni", cc, sc, NULL);
    run("refusal", cc, sc, "refus.example");

    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    SSL_CTX_free(other_ctx);
    printf("frees %d\n", frees);
    X509_free(c1); X509_free(c2); EVP_PKEY_free(k1); EVP_PKEY_free(k2);
    return 0;
}
