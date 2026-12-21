/*
 * libssl differential (v1 targets, W1): server hooks and connection
 * details used by nginx, Apache mod_ssl, lighttpd, Python and curl:
 * ClientHello callback (extensions, virtual host switch, session context,
 * refusal), certificate callback (SSL_use_certificate / _PrivateKey /
 * SSL_use_cert_and_key), message callback, Finished messages, cipher lists,
 * verification parameters (SSL_get0_param, SSL_CTX_get0_param), verified
 * chain, per-connection client CA list, quiet shutdown, SSL_set0_rbio /
 * SSL_set0_wbio.
 */
#include "libssl_v1w1_common.h"

static EVP_PKEY *key_b;
static X509 *cert_b;
static SSL_CTX *vhost_b;

static void peer_cn(SSL *c)
{
    X509 *p = SSL_get1_peer_certificate(c);
    char buf[64] = "";
    if (p)
        X509_NAME_get_text_by_NID(X509_get_subject_name(p), NID_commonName, buf, sizeof buf);
    printf("  peer CN %s\n", p ? buf : "(none)");
    X509_free(p);
}

/* ---------------- ClientHello callback ---------------- */

static int hello_mode;

static int hello_cb(SSL *s, int *al, void *arg)
{
    const unsigned char *d;
    size_t len;
    printf("  hello cb arg %s sni %d", (char *)arg, SSL_client_hello_get0_ext(s, 0, &d, &len));
    printf(" versions %d", SSL_client_hello_get0_ext(s, 43, &d, &len));
    printf(" absent %d\n", SSL_client_hello_get0_ext(s, 0xfe0d - 1, &d, &len));
    STACK_OF(SSL_CIPHER) *cl = SSL_get_client_ciphers(s);
    int found = 0;
    for (int i = 0; i < sk_SSL_CIPHER_num(cl); i++)
        found |= strcmp(SSL_CIPHER_get_name(sk_SSL_CIPHER_value(cl, i)), "TLS_AES_128_GCM_SHA256") == 0;
    printf("  client ciphers has AES128 %d\n", found);
    if (hello_mode == 1) {
        SSL_set_SSL_CTX(s, vhost_b);
        printf("  sid_ctx %d\n", SSL_set_session_id_context(s, (const unsigned char *)"vhost-b", 7));
    }
    if (hello_mode == 2) {
        *al = SSL_AD_ACCESS_DENIED;
        return SSL_CLIENT_HELLO_ERROR;
    }
    return SSL_CLIENT_HELLO_SUCCESS;
}

static void hello(SSL_CTX *cc)
{
    printf("ClientHello callback\n");
    SSL_CTX *sc = server_ctx();
    SSL_CTX_set_client_hello_cb(sc, hello_cb, "arg");
    for (hello_mode = 0; hello_mode < 3; hello_mode++) {
        struct pair p;
        pair_new(&p, cc, sc);
        int ok = handshake(p.c, p.s);
        printf("  mode %d handshake %d\n", hello_mode, ok);
        if (ok)
            peer_cn(p.c);
        pair_free(&p);
    }
    SSL_CTX_free(sc);
}

/* ---------------- certificate callback ---------------- */

static int cert_mode;

static int cert_cb(SSL *s, void *arg)
{
    (void)arg;
    printf("  cert cb server %d\n", SSL_is_server(s));
    if (cert_mode == 0) {
        printf("  use %d %d\n", SSL_use_certificate(s, cert_b), SSL_use_PrivateKey(s, key_b));
        return 1;
    }
    if (cert_mode == 1) {
        printf("  use_cert_and_key %d\n", SSL_use_cert_and_key(s, cert_b, key_b, NULL, 1));
        return 1;
    }
    return 0;
}

static void certcb(SSL_CTX *cc)
{
    printf("Certificate callback\n");
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_cert_cb(sc, cert_cb, NULL);
    for (cert_mode = 0; cert_mode < 3; cert_mode++) {
        struct pair p;
        pair_new(&p, cc, sc);
        int ok = handshake(p.c, p.s);
        printf("  mode %d handshake %d\n", cert_mode, ok);
        if (ok)
            peer_cn(p.c);
        pair_free(&p);
    }
    SSL_CTX_free(sc);

    printf("SSL_use_cert_and_key outside callbacks\n");
    SSL *s = SSL_new(vhost_b);
    ERR_clear_error();
    printf("  no override %d", SSL_use_cert_and_key(s, cert_b, key_b, NULL, 0));
    unsigned long e = ERR_get_error();
    printf(" error %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
    STACK_OF(X509) *chain = sk_X509_new_null();
    sk_X509_push(chain, g_cert);
    printf("  override %d\n", SSL_use_cert_and_key(s, cert_b, key_b, chain, 1));
    ERR_clear_error();
    printf("  mismatch %d", SSL_use_cert_and_key(s, cert_b, g_key, NULL, 1));
    e = ERR_get_error();
    printf(" error %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();
    sk_X509_free(chain);
    SSL_free(s);
}

/* ---------------- message callback, Finished ---------------- */

static char trace[2][256];

static void msg_cb(int write_p, int version, int content_type, const void *buf, size_t len, SSL *s,
                   void *arg)
{
    (void)version;
    (void)arg;
    if (content_type != SSL3_RT_HANDSHAKE || len < 1)
        return;
    char *t = trace[SSL_is_server(s)];
    size_t n = strlen(t);
    if (n + 8 < sizeof trace[0])
        snprintf(t + n, sizeof trace[0] - n, " %c%d", write_p ? '>' : '<',
                 ((const unsigned char *)buf)[0]);
}

static void messages(SSL_CTX *cc)
{
    printf("Message callback and Finished\n");
    SSL_CTX *sc = server_ctx();
    SSL_CTX_set_msg_callback(sc, msg_cb);
    SSL_CTX_set_msg_callback_arg(sc, "x");
    struct pair p;
    pair_new(&p, cc, sc);
    SSL_set_msg_callback(p.c, msg_cb);
    unsigned char a[64], b[64];
    printf("  before %zu %zu\n", SSL_get_finished(p.c, a, sizeof a), SSL_get_peer_finished(p.c, b, sizeof b));
    int ok = handshake(p.c, p.s);
    printf("  handshake %d\n", ok);
    printf("  client:%s\n  server:%s\n", trace[0], trace[1]);
    size_t cf = SSL_get_finished(p.c, a, sizeof a), sp = SSL_get_peer_finished(p.s, b, sizeof b);
    printf("  client finished %zu = server peer finished %zu same %d\n", cf, sp,
           cf == sp && memcmp(a, b, cf) == 0);
    cf = SSL_get_peer_finished(p.c, a, sizeof a);
    sp = SSL_get_finished(p.s, b, 4);
    printf("  truncated copy %zu %zu prefix %d\n", cf, sp, memcmp(a, b, 4) == 0);
    pair_free(&p);
    SSL_CTX_free(sc);
}

/* ---------------- ciphers ---------------- */

static void ciphers(SSL_CTX *cc)
{
    printf("Cipher lists\n");
    SSL *c = SSL_new(cc);
    STACK_OF(SSL_CIPHER) *l = SSL_get_ciphers(c);
    printf("  first:");
    for (int i = 0; i < 3 && i < sk_SSL_CIPHER_num(l); i++)
        printf(" %s", SSL_CIPHER_get_name(sk_SSL_CIPHER_value(l, i)));
    printf("\n  client side client ciphers %d\n", SSL_get_client_ciphers(c) == NULL);
    SSL_free(c);
}

/* ---------------- verification ---------------- */

static void verification(void)
{
    printf("Verification parameters and chain\n");
    SSL_CTX *sc = server_ctx();
    SSL_CTX *cc = client_ctx();
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), g_cert);
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
    printf("  ctx param %d depth %d cb %d\n", SSL_CTX_get0_param(cc) != NULL,
           SSL_CTX_get_verify_depth(cc), SSL_CTX_get_verify_callback(cc) == NULL);
    SSL_CTX_set_verify_depth(cc, 3);
    for (int bad = 0; bad < 3; bad++) {
        struct pair p;
        pair_new(&p, cc, sc);
        printf("  ssl param %d depth %d\n", SSL_get0_param(p.c) != NULL, SSL_get_verify_depth(p.c));
        printf("  chain before %d\n", SSL_get0_verified_chain(p.c) == NULL);
        if (bad == 1)
            X509_VERIFY_PARAM_set1_host(SSL_get0_param(p.c), "autre.example", 0);
        if (bad == 2)
            X509_VERIFY_PARAM_set1_host(SSL_get0_param(p.c), "serveur.example", 0);
        int ok = handshake(p.c, p.s);
        STACK_OF(X509) *ch = SSL_get0_verified_chain(p.c);
        printf("  host %d handshake %d verify %ld chain %d\n", bad, ok, SSL_get_verify_result(p.c),
               ch ? sk_X509_num(ch) : -1);
        pair_free(&p);
    }
    /* Context parameters copied into new connections. */
    X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(cc), "autre.example", 0);
    struct pair p;
    pair_new(&p, cc, sc);
    int ok = handshake(p.c, p.s);
    printf("  ctx host: handshake %d verify %ld\n", ok, SSL_get_verify_result(p.c));
    pair_free(&p);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
}

/* ---------------- client CA list, shutdown, BIOs ---------------- */

static void misc(SSL_CTX *cc)
{
    printf("Per-connection client CA list\n");
    SSL_CTX *sc = server_ctx();
    SSL_CTX_set_verify(sc, SSL_VERIFY_PEER, NULL);
    struct pair p;
    pair_new(&p, cc, sc);
    STACK_OF(X509_NAME) *names = sk_X509_NAME_new_null();
    sk_X509_NAME_push(names, X509_NAME_dup(X509_get_subject_name(cert_b)));
    SSL_set_client_CA_list(p.s, names);
    printf("  server list %d\n", sk_X509_NAME_num(SSL_get_client_CA_list(p.s)));
    int ok = handshake(p.c, p.s);
    STACK_OF(X509_NAME) *got = SSL_get_client_CA_list(p.c);
    char buf[64] = "";
    if (got && sk_X509_NAME_num(got) > 0)
        X509_NAME_get_text_by_NID(sk_X509_NAME_value(got, 0), NID_commonName, buf, sizeof buf);
    printf("  handshake %d client sees %d [%s]\n", ok, got ? sk_X509_NAME_num(got) : -1, buf);

    printf("Quiet shutdown\n");
    SSL_set_quiet_shutdown(p.c, 1);
    printf("  shutdown %d state %d\n", SSL_shutdown(p.c), SSL_get_shutdown(p.c));
    pair_free(&p);
    SSL_CTX_free(sc);

    printf("SSL_set0_rbio / SSL_set0_wbio\n");
    sc = server_ctx();
    pair_new(&p, cc, sc);
    BIO *r = BIO_new_socket(p.fds[0], BIO_NOCLOSE), *w = BIO_new_socket(p.fds[0], BIO_NOCLOSE);
    SSL_set0_rbio(p.c, r);
    SSL_set0_wbio(p.c, w);
    printf("  rbio %d wbio %d\n", SSL_get_rbio(p.c) == r, SSL_get_wbio(p.c) == w);
    SSL_set_read_ahead(p.c, 1);
    printf("  handshake %d\n", handshake(p.c, p.s));
    pair_free(&p);
    SSL_CTX_free(sc);
}

int main(void)
{
    SSL_CTX *cc = client_ctx();
    server_ctx(); /* key and certificate A */
    SSL_CTX_free(server_ctx());
    key_b = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    cert_b = make_cert(key_b, "vhost-b.example");
    vhost_b = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(vhost_b, cert_b);
    SSL_CTX_use_PrivateKey(vhost_b, key_b);
    hello(cc);
    certcb(cc);
    messages(cc);
    ciphers(cc);
    verification();
    misc(cc);
    SSL_CTX_free(vhost_b);
    SSL_CTX_free(cc);
    return 0;
}
