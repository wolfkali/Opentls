/*
 * libssl differential: connection settings changed from the ClientHello and
 * server name callbacks (HAProxy crt-list lines, nginx virtual servers),
 * context switching, and the other libssl functions HAProxy 3.4 imports.
 */
#include "libssl_v1w1_common.h"

static SSL_CTX *g_other;
static int g_verify, g_min, g_max, g_switch, g_reads, g_alpn;

static int accept_any(int ok, X509_STORE_CTX *c)
{
    (void)ok;
    X509_STORE_CTX_set_error(c, X509_V_OK);
    return 1;
}

static int alpn_cb(SSL *s, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                   unsigned int inlen, void *arg)
{
    const char *want = arg;
    if (g_alpn)
        SSL_set_verify(s, g_verify, accept_any);
    return SSL_select_next_proto((unsigned char **)out, outlen, (const unsigned char *)want,
                                 (unsigned int)strlen(want), in, inlen) == OPENSSL_NPN_NEGOTIATED
               ? SSL_TLSEXT_ERR_OK
               : SSL_TLSEXT_ERR_NOACK;
}

static void change(SSL *s, const char *who)
{
    if (g_reads) {
        STACK_OF(SSL_CIPHER) *l = SSL_get_ciphers(s);
        printf("  %s: own certificate %d ciphers %d verify %d min %x\n", who,
               SSL_get_certificate(s) == g_cert, l != NULL && sk_SSL_CIPHER_num(l) > 0,
               SSL_get_verify_mode(s), (unsigned)SSL_get_min_proto_version(s));
    }
    if (g_switch) {
        SSL_set_SSL_CTX(s, g_other);
        if (g_reads)
            printf("  %s: other certificate %d key %d\n", who,
                   SSL_get_certificate(s) == SSL_CTX_get0_certificate(g_other),
                   SSL_get_privatekey(s) == SSL_CTX_get0_privatekey(g_other));
    }
    if (g_verify >= 0) {
        SSL_set_verify(s, g_verify, accept_any);
        if (g_reads)
            printf("  %s: verify now %d\n", who, SSL_get_verify_mode(s));
    }
    if (g_min)
        printf("  %s: min %d\n", who, (int)SSL_set_min_proto_version(s, g_min));
    if (g_max)
        printf("  %s: max %d\n", who, (int)SSL_set_max_proto_version(s, g_max));
}

static int hello_cb(SSL *s, int *al, void *arg)
{
    (void)al;
    (void)arg;
    const unsigned char *c = NULL;
    size_t n = SSL_client_hello_get0_ciphers(s, &c);
    int known = 0;
    STACK_OF(SSL_CIPHER) *own = SSL_get_ciphers(s);
    for (size_t i = 0; i + 1 < n; i += 2) {
        const SSL_CIPHER *x = SSL_CIPHER_find(s, c + i);
        known += x != NULL && sk_SSL_CIPHER_find(own, x) >= 0 &&
                 SSL_CIPHER_get_auth_nid(x) != NID_undef;
    }
    if (g_reads)
        printf("  hello: ciphers %d usable %d\n", n > 0 && n % 2 == 0, known > 0);
    change(s, "hello");
    return SSL_CLIENT_HELLO_SUCCESS;
}

static int name_cb(SSL *s, int *al, void *arg)
{
    (void)al;
    (void)arg;
    change(s, "name");
    return SSL_TLSEXT_ERR_OK;
}

/* One connection to a fresh server context whose callback is `stage`. */
static void run(const char *title, int stage, int version, int base_verify, int client_cert)
{
    printf("%s (%s callback, TLS 1.%d%s)\n", title, stage == 2 ? "alpn" : stage ? "name" : "hello", version - 0x0301,
           client_cert ? ", client certificate" : "");
    SSL_CTX *sc = server_ctx(), *cc = client_ctx();
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
    SSL_CTX_set_verify(sc, base_verify, accept_any);
    SSL_CTX_set_alpn_select_cb(sc, alpn_cb, "\2h2");
    g_alpn = stage == 2;
    if (stage == 1)
        SSL_CTX_set_tlsext_servername_callback(sc, name_cb);
    else if (stage == 0)
        SSL_CTX_set_client_hello_cb(sc, hello_cb, NULL);
    SSL_CTX_set_min_proto_version(cc, version);
    SSL_CTX_set_max_proto_version(cc, version);
    SSL_CTX_set_alpn_protos(cc, (const unsigned char *)"\2h2\10http/1.1", 12);
    if (client_cert) {
        SSL_CTX_use_certificate(cc, g_cert);
        SSL_CTX_use_PrivateKey(cc, g_key);
    }
    struct pair p;
    pair_new(&p, cc, sc);
    int ok = handshake(p.c, p.s);
    /* TLS 1.3: the refusal of the server reaches the client later. */
    printf("  handshake %d server done %d\n", ok, SSL_is_init_finished(p.s));
    if (ok) {
        const unsigned char *a;
        unsigned int al;
        SSL_get0_alpn_selected(p.c, &a, &al);
        X509 *peer = SSL_get1_peer_certificate(p.s), *srv = SSL_get1_peer_certificate(p.c);
        printf("  version %s alpn %.*s client certificate %d served other %d\n", SSL_get_version(p.c),
               (int)al, a, peer != NULL, srv && X509_cmp(srv, g_cert) != 0);
        printf("  server: verify %d certificate as served %d context %d\n", SSL_get_verify_mode(p.s),
               srv && X509_cmp(srv, SSL_get_certificate(p.s)) == 0,
               SSL_get_SSL_CTX(p.s) == (g_switch ? g_other : sc));
        X509_free(peer);
        X509_free(srv);
    }
    ERR_clear_error();
    pair_free(&p);
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
}

static void callbacks(void)
{
    const int required = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x = make_cert(k, "serveur.example");
    g_other = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(g_other, x);
    SSL_CTX_use_PrivateKey(g_other, k);
    SSL_CTX_set_alpn_select_cb(g_other, alpn_cb, "\10http/1.1");

    for (int stage = 0; stage < 2; stage++)
        for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; v++) {
            g_verify = -1;
            g_switch = g_reads = 1;
            run("context switched", stage, v, SSL_VERIFY_NONE, 0);
            g_switch = 0;
            g_verify = required;
            run("client certificate required", stage, v, SSL_VERIFY_NONE, 0);
            g_reads = 0;
            run("client certificate required", stage, v, SSL_VERIFY_NONE, 1);
            g_verify = SSL_VERIFY_PEER;
            run("client certificate requested", stage, v, SSL_VERIFY_NONE, 0);
            g_verify = SSL_VERIFY_NONE;
            run("client certificate no longer required", stage, v, required, 0);
            g_verify = required;
            g_switch = 1;
            run("context switched and certificate required", stage, v, SSL_VERIFY_NONE, 0);
            run("context switched and certificate required", stage, v, SSL_VERIFY_NONE, 1);
        }
    g_switch = 0;
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; v++) {
        g_verify = required;
        run("client certificate required", 2, v, SSL_VERIFY_NONE, 0);
        run("client certificate required", 2, v, SSL_VERIFY_NONE, 1);
        g_verify = SSL_VERIFY_PEER;
        run("client certificate requested", 2, v, SSL_VERIFY_NONE, 0);
        g_verify = SSL_VERIFY_NONE;
        run("client certificate no longer required", 2, v, required, 0);
    }
    g_verify = -1;
    g_min = TLS1_3_VERSION;
    run("TLS 1.3 only", 0, TLS1_2_VERSION, SSL_VERIFY_NONE, 0);
    run("TLS 1.3 only", 0, TLS1_3_VERSION, SSL_VERIFY_NONE, 0);
    g_min = 0;
    g_max = TLS1_2_VERSION;
    run("TLS 1.2 only", 0, TLS1_3_VERSION, SSL_VERIFY_NONE, 0);
    g_max = 0;
    SSL_CTX_free(g_other);
    X509_free(x);
    EVP_PKEY_free(k);
}

static int same(const unsigned char *a, const unsigned char *b, size_t n)
{
    unsigned char z[64] = {0};
    return memcmp(a, b, n) == 0 && memcmp(a, z, n) != 0;
}

static void secrets(int version)
{
    printf("== randoms and master key, TLS 1.%d\n", version - 0x0301);
    SSL_CTX *sc = server_ctx(), *cc = client_ctx();
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
    SSL_CTX_set_min_proto_version(cc, version);
    SSL_CTX_set_max_proto_version(cc, version);
    struct pair p;
    pair_new(&p, cc, sc);
    printf("state before %d %d\n", SSL_get_state(p.c) == TLS_ST_BEFORE,
           SSL_get_state(p.s) == TLS_ST_BEFORE);
    handshake(p.c, p.s);
    printf("state after %d %d\n", SSL_get_state(p.c) == TLS_ST_OK, SSL_get_state(p.s) == TLS_ST_OK);
    unsigned char a[64], b[64];
    printf("client random %zu %zu", SSL_get_client_random(p.c, NULL, 0),
           SSL_get_client_random(p.c, a, sizeof a));
    printf(" %zu same %d\n", SSL_get_client_random(p.s, b, 32), same(a, b, 32));
    printf("server random %zu %zu", SSL_get_server_random(p.c, NULL, 0),
           SSL_get_server_random(p.c, a, sizeof a));
    printf(" %zu same %d\n", SSL_get_server_random(p.s, b, 32), same(a, b, 32));
    printf("short %zu\n", SSL_get_server_random(p.s, b, 5));
    if (version == TLS1_2_VERSION) {
        SSL_SESSION *x = SSL_get_session(p.c), *y = SSL_get_session(p.s);
        printf("master %zu %zu", SSL_SESSION_get_master_key(x, NULL, 0),
               SSL_SESSION_get_master_key(x, a, sizeof a));
        printf(" %zu same %d", SSL_SESSION_get_master_key(y, b, sizeof b), same(a, b, 48));
        printf(" short %zu\n", SSL_SESSION_get_master_key(y, b, 7));
    } else {
        SSL_SESSION *y = SSL_get_session(p.s);
        printf("resumption secret %zu %zu\n", SSL_SESSION_get_master_key(y, NULL, 0),
               SSL_SESSION_get_master_key(y, a, sizeof a));
    }
    OPENSSL_cleanse(a, sizeof a);
    OPENSSL_cleanse(b, sizeof b);

    size_t n = 7, m = 7;
    printf("async %d all %d", SSL_waiting_for_async(p.s), SSL_get_all_async_fds(p.s, NULL, &n));
    printf(" %zu changed %d", n, SSL_get_changed_async_fds(p.s, NULL, &n, NULL, &m));
    printf(" %zu %zu renegotiation %d\n", n, m, SSL_renegotiate_pending(p.s));
    const unsigned char *d = a;
    unsigned int l = 5;
    SSL_get0_next_proto_negotiated(p.s, &d, &l);
    printf("npn %d %u\n", d == NULL, l);
    pair_free(&p);
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
}

static void session(void)
{
    printf("== session\n");
    SSL_SESSION *s = SSL_SESSION_new();
    unsigned char id[33];
    unsigned int n = 9;
    memset(id, 0x5a, sizeof id);
    printf("set1_id %d", SSL_SESSION_set1_id(s, id, 32));
    const unsigned char *g = SSL_SESSION_get_id(s, &n);
    printf(" len %u same %d\n", n, memcmp(g, id, 32) == 0);
    printf("too long %d", SSL_SESSION_set1_id(s, id, 33));
    printf(" error %d\n", ERR_GET_REASON(ERR_get_error()));
    SSL_SESSION_get_id(s, &n);
    printf("kept %u empty %d", n, SSL_SESSION_set1_id(s, id, 0));
    SSL_SESSION_get_id(s, &n);
    printf(" len %u\n", n);
    printf("time %lld", (long long)SSL_SESSION_set_time_ex(s, 0x100000001LL));
    printf(" %lld\n", (long long)SSL_SESSION_get_time_ex(s));
    printf("master %zu\n", SSL_SESSION_get_master_key(s, NULL, 0));
    SSL_SESSION_free(s);
}

/* A structurally valid SCT list (no real signature). */
static unsigned char g_scts[2 + 2 + 1 + 32 + 8 + 2 + 2 + 2 + 8];
static int g_adds, g_frees, g_parses;

static int sct_add(SSL *s, unsigned int type, unsigned int ctx, const unsigned char **out,
                   size_t *outlen, X509 *x, size_t chainidx, int *al, void *arg)
{
    (void)s;
    (void)x;
    (void)al;
    printf("  add %u %s chain %zu\n", type, ctx & SSL_EXT_TLS1_3_CERTIFICATE ? "1.3" : "1.2",
           chainidx);
    g_adds++;
    if (arg == NULL)
        return 0;
    *out = g_scts;
    *outlen = sizeof g_scts;
    return 1;
}

static void sct_free(SSL *s, unsigned int type, unsigned int ctx, const unsigned char *out, void *arg)
{
    (void)s;
    (void)type;
    (void)ctx;
    (void)arg;
    g_frees += out == g_scts;
}

static int sct_parse(SSL *s, unsigned int type, unsigned int ctx, const unsigned char *in,
                     size_t inlen, X509 *x, size_t chainidx, int *al, void *arg)
{
    (void)s;
    (void)type;
    (void)in;
    (void)x;
    (void)chainidx;
    (void)al;
    (void)arg;
    g_parses += ctx == SSL_EXT_CLIENT_HELLO && inlen == 0;
    return 1;
}

static int any_ct(const CT_POLICY_EVAL_CTX *c, const STACK_OF(SCT) *l, void *arg)
{
    (void)c;
    (void)l;
    (void)arg;
    return 1;
}

static void scts(int version, int ask, void *arg)
{
    printf("SCT list, TLS 1.%d asked %d provided %d\n", version - 0x0301, ask, arg != NULL);
    SSL_CTX *sc = server_ctx(), *cc = client_ctx();
    unsigned int ctx = SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_2_SERVER_HELLO | SSL_EXT_TLS1_3_CERTIFICATE;
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
    printf("  registered %d", SSL_CTX_add_custom_ext(sc, 18, ctx, sct_add, sct_free, arg, sct_parse, NULL));
    printf(" twice %d\n", SSL_CTX_add_custom_ext(sc, 18, ctx, sct_add, sct_free, arg, sct_parse, NULL));
    ERR_clear_error();
    SSL_CTX_set_min_proto_version(cc, version);
    SSL_CTX_set_max_proto_version(cc, version);
    if (ask)
        SSL_CTX_set_ct_validation_callback(cc, any_ct, NULL);
    struct pair p;
    pair_new(&p, cc, sc);
    g_adds = g_frees = g_parses = 0;
    int ok = handshake(p.c, p.s);
    const STACK_OF(SCT) *l = SSL_get0_peer_scts(p.c);
    printf("  handshake %d received %d adds %d frees %d parses %d\n", ok, l ? sk_SCT_num(l) : 0, g_adds,
           g_frees, g_parses);
    pair_free(&p);
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
}

int main(void)
{
    callbacks();
    secrets(TLS1_2_VERSION);
    secrets(TLS1_3_VERSION);
    session();
    size_t body = sizeof g_scts - 4;
    g_scts[1] = (unsigned char)(body + 2);
    g_scts[3] = (unsigned char)body;
    memset(g_scts + 5, 0x11, 32);
    g_scts[47] = 4; /* SHA-256 */
    g_scts[48] = 3; /* ECDSA */
    g_scts[50] = 8;
    printf("== SCT list by custom extension\n");
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; v++) {
        scts(v, 1, g_scts);
        scts(v, 1, NULL);
        scts(v, 0, g_scts);
    }
    SSL_CTX *c = server_ctx();
    printf("free without add %d\n",
           SSL_CTX_add_custom_ext(c, 18, SSL_EXT_TLS1_3_CERTIFICATE, NULL, sct_free, NULL, NULL, NULL));
    SSL_CTX_free(c);
    X509_free(g_cert);
    EVP_PKEY_free(g_key);
    return 0;
}
