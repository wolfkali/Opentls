/*
 * Raw public keys (RFC 7250) through libssl, compared with OpenSSL 4.0:
 * certificate type lists (SSL_CTX_set1_* / SSL_set1_* and get0 readers,
 * OpenSSL's validation), negotiation in TLS 1.3 and TLS 1.2 in both
 * directions (server
 * and client certificate types, preferences, fallback to X.509 when the
 * peer does not send the extension, no common type), identities with
 * SSL_use_PrivateKey alone, verification without DANE
 * (X509_V_ERR_RPK_UNTRUSTED through the verify callback,
 * X509_STORE_CTX_get0_rpk), SSL_get0_peer_rpk / SSL_SESSION_get0_peer_rpk
 * (SHA-256 of the received SubjectPublicKeyInfo) and SSL_add_expected_rpk
 * without DANE. Both endpoints run in-process over memory BIOs; keys are
 * fixed so the output is deterministic.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

static EVP_PKEY *skey, *ckey;
static X509 *scert, *ccert;

static X509 *make_cert(EVP_PKEY *key, const char *cn)
{
    X509 *c = X509_new();
    X509_NAME *n = X509_NAME_new();

    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 1);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    X509_sign(c, key, NULL);
    return c;
}

static EVP_PKEY *fixed_key(unsigned char seed)
{
    unsigned char sk[32];

    memset(sk, seed, sizeof sk);
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, sizeof sk);
}

/* First 8 bytes of SHA-256(SubjectPublicKeyInfo), "-" for NULL. */
static void fingerprint(const char *what, EVP_PKEY *k)
{
    unsigned char *der = NULL, md[32];
    unsigned int mdl = 0;
    int l;

    printf(" %s=", what);
    if (k == NULL) {
        printf("-");
        return;
    }
    l = i2d_PUBKEY(k, &der);
    if (l <= 0 || !EVP_Digest(der, (size_t)l, md, &mdl, EVP_sha256(), NULL)) {
        printf("?");
    } else {
        for (int i = 0; i < 8; i++)
            printf("%02x", md[i]);
    }
    OPENSSL_free(der);
}

static int cb_ret = 1;
/* Negotiated version (minimum and maximum of both ends). */
static int version = TLS1_3_VERSION;

static int verify_cb(int ok, X509_STORE_CTX *x)
{
    printf("  callback ok=%d err=%d rpk=%d cert=%d depth=%d\n", ok, X509_STORE_CTX_get_error(x),
           X509_STORE_CTX_get0_rpk(x) != NULL, X509_STORE_CTX_get_current_cert(x) != NULL,
           X509_STORE_CTX_get_error_depth(x));
    return ok ? 1 : cb_ret;
}

static int step(SSL *s, int (*f)(SSL *), int *done, int *failed)
{
    int r;

    if (*done || *failed)
        return 0;
    r = f(s);
    if (r == 1) {
        *done = 1;
    } else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ) {
        unsigned long e = ERR_peek_last_error();

        *failed = 1;
        printf("  %s error: %s\n", SSL_is_server(s) ? "server" : "client",
               e != 0 ? ERR_reason_error_string(e) : "(none)");
        ERR_clear_error();
    }
    return 1;
}

static int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0, cf = 0, sf = 0;

    for (int i = 0; i < 20; i++) {
        int moved = step(c, SSL_connect, &cd, &cf);

        moved |= step(s, SSL_accept, &sd, &sf);
        if (!moved || (cf && sf))
            break;
    }
    if (cd && !sf) {
        char b[8];
        int r = SSL_read(c, b, sizeof b);

        if (r <= 0 && SSL_get_error(c, r) != SSL_ERROR_WANT_READ)
            cd = 0;
    }
    printf("  client %s, server %s\n", cd ? "connected" : "failed", sd ? "connected" : "failed");
    ERR_clear_error();
    return cd && sd;
}

static const unsigned char RPK[] = {TLSEXT_cert_type_rpk};
static const unsigned char RPK_X[] = {TLSEXT_cert_type_rpk, TLSEXT_cert_type_x509};
static const unsigned char X_RPK[] = {TLSEXT_cert_type_x509, TLSEXT_cert_type_rpk};
static const unsigned char X[] = {TLSEXT_cert_type_x509};

struct list {
    const unsigned char *v;
    size_t n;
};
#define L(a) {a, sizeof a}
#define NONE {NULL, 0}

struct test {
    const char *title;
    struct list c_server, s_server; /* server_cert_type lists */
    int s_cert;                     /* server has a certificate */
    int c_verify, use_cb, cb_ret;
    struct list c_client, s_client; /* client_cert_type lists */
    int c_identity;                 /* 0 none, 1 key only, 2 key + certificate */
    int s_verify;
    int expected;                   /* SSL_add_expected_rpk */
};

static void set_list(const char *who, int (*f)(SSL *, const unsigned char *, size_t), SSL *s,
                     struct list l)
{
    if (l.v != NULL)
        printf("  %s %d\n", who, f(s, l.v, l.n));
}

static void run(const struct test *t)
{
    SSL_CTX *cx = SSL_CTX_new(TLS_client_method()), *sx = SSL_CTX_new(TLS_server_method());
    SSL *c, *s;
    BIO *a = BIO_new(BIO_s_mem()), *b = BIO_new(BIO_s_mem());
    SSL_SESSION *sess;
    int ok;

    printf("%s\n", t->title);
    /* Both ends bounded: OpenTLS enables TLS 1.2 on explicit request. */
    SSL_CTX_set_min_proto_version(cx, version);
    SSL_CTX_set_max_proto_version(cx, version);
    SSL_CTX_set_min_proto_version(sx, version);
    SSL_CTX_set_max_proto_version(sx, version);
    c = SSL_new(cx);
    s = SSL_new(sx);
    BIO_up_ref(a);
    BIO_up_ref(b);
    SSL_set_bio(c, a, b);
    SSL_set_bio(s, b, a);
    set_list("client server_cert_type", SSL_set1_server_cert_type, c, t->c_server);
    set_list("server server_cert_type", SSL_set1_server_cert_type, s, t->s_server);
    set_list("client client_cert_type", SSL_set1_client_cert_type, c, t->c_client);
    set_list("server client_cert_type", SSL_set1_client_cert_type, s, t->s_client);
    if (t->s_cert)
        SSL_use_certificate(s, scert);
    SSL_use_PrivateKey(s, skey);
    if (t->c_identity == 2)
        SSL_use_certificate(c, ccert);
    if (t->c_identity)
        SSL_use_PrivateKey(c, ckey);
    cb_ret = t->cb_ret;
    SSL_set_verify(c, t->c_verify, t->use_cb ? verify_cb : NULL);
    SSL_set_verify(s, t->s_verify, t->use_cb ? verify_cb : NULL);
    if (t->expected) {
        printf("  SSL_add_expected_rpk %d", SSL_add_expected_rpk(c, skey));
        printf(" queued=%d\n", ERR_peek_error() != 0);
        ERR_clear_error();
    }
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    ok = handshake(c, s);
    if (ok) {
        printf("  negotiated client: client=%d server=%d; server: client=%d server=%d\n",
               SSL_get_negotiated_client_cert_type(c), SSL_get_negotiated_server_cert_type(c),
               SSL_get_negotiated_client_cert_type(s), SSL_get_negotiated_server_cert_type(s));
        printf("  client: peer cert=%d verify=%ld;", SSL_get0_peer_certificate(c) != NULL,
               SSL_get_verify_result(c));
        fingerprint("peer rpk", SSL_get0_peer_rpk(c));
        sess = SSL_get_session(c);
        fingerprint("session rpk", sess ? SSL_SESSION_get0_peer_rpk(sess) : NULL);
        printf("\n  server: peer cert=%d verify=%ld;", SSL_get0_peer_certificate(s) != NULL,
               SSL_get_verify_result(s));
        fingerprint("peer rpk", SSL_get0_peer_rpk(s));
        sess = SSL_get_session(s);
        fingerprint("session rpk", sess ? SSL_SESSION_get0_peer_rpk(sess) : NULL);
        printf("\n");
        if (SSL_get0_peer_rpk(c) != NULL)
            printf("  client peer rpk is the server key: %d\n",
                   EVP_PKEY_eq(SSL_get0_peer_rpk(c), skey));
        if (SSL_get0_peer_rpk(s) != NULL)
            printf("  server peer rpk is the client key: %d\n",
                   EVP_PKEY_eq(SSL_get0_peer_rpk(s), ckey));
    } else {
        printf("  client verify=%ld\n", SSL_get_verify_result(c));
    }
    SSL_free(c);
    SSL_free(s);
    SSL_CTX_free(cx);
    SSL_CTX_free(sx);
}

static void show(const char *what, int r, const unsigned char *v, size_t l)
{
    printf("%s: %d len=%zu", what, r, l);
    if (v != NULL)
        for (size_t i = 0; i < l; i++)
            printf(" %d", v[i]);
    else
        printf(" (null)");
    printf("\n");
}

/* The call is made before its outputs are read (argument order). */
#define SHOW(what, call)                                                                           \
    do {                                                                                           \
        int r_ = (call);                                                                           \
        show(what, r_, v, l);                                                                      \
    } while (0)

static void lists(void)
{
    SSL_CTX *t = SSL_CTX_new(TLS_client_method());
    SSL *s;
    unsigned char *v = (unsigned char *)"";
    size_t l = 99;

    SHOW("ctx get0 default", SSL_CTX_get0_server_cert_type(t, &v, &l));
    printf("set {1}: %d", SSL_CTX_set1_server_cert_type(t, (const unsigned char *)"\x01", 1));
    printf(" queued=%d\n", ERR_peek_error() != 0);
    printf("set {2,2}: %d\n", SSL_CTX_set1_server_cert_type(t, (const unsigned char *)"\x02\x02", 2));
    printf("set {0,2,0}: %d\n",
           SSL_CTX_set1_server_cert_type(t, (const unsigned char *)"\x00\x02\x00", 3));
    printf("set NULL,1: %d\n", SSL_CTX_set1_server_cert_type(t, NULL, 1));
    printf("set ptr,0: %d\n", SSL_CTX_set1_server_cert_type(t, RPK, 0));
    printf("set {2,0}: %d\n", SSL_CTX_set1_server_cert_type(t, RPK_X, 2));
    printf("set {3} keeps the list: %d\n",
           SSL_CTX_set1_server_cert_type(t, (const unsigned char *)"\x03", 1));
    SHOW("ctx get0", SSL_CTX_get0_server_cert_type(t, &v, &l));
    printf("ctx get0 NULL out: %d\n", SSL_CTX_get0_server_cert_type(t, NULL, &l));
    printf("client list {0}: %d\n", SSL_CTX_set1_client_cert_type(t, X, 1));
    SHOW("ctx get0 client", SSL_CTX_get0_client_cert_type(t, &v, &l));
    s = SSL_new(t);
    SHOW("ssl get0 inherited", SSL_get0_server_cert_type(s, &v, &l));
    SHOW("ssl get0 client inherited", SSL_get0_client_cert_type(s, &v, &l));
    printf("ssl set {0,2}: %d\n", SSL_set1_server_cert_type(s, X_RPK, 2));
    SHOW("ssl get0", SSL_get0_server_cert_type(s, &v, &l));
    SHOW("ctx get0 unchanged", SSL_CTX_get0_server_cert_type(t, &v, &l));
    printf("ssl clear: %d\n", SSL_set1_server_cert_type(s, NULL, 0));
    v = (unsigned char *)"";
    SHOW("ssl get0 cleared", SSL_get0_server_cert_type(s, &v, &l));
    printf("NULL ssl set: %d\n", SSL_set1_server_cert_type(NULL, RPK, 1));
    printf("negotiated before handshake: %d %d\n", SSL_get_negotiated_client_cert_type(s),
           SSL_get_negotiated_server_cert_type(s));
    printf("peer rpk before handshake: %d\n", SSL_get0_peer_rpk(s) != NULL);
    printf("SSL_add_expected_rpk without DANE: %d", SSL_add_expected_rpk(s, skey));
    printf(" queued=%d\n", ERR_peek_error() != 0);
    printf("SSL_add_expected_rpk NULL key: %d\n", SSL_add_expected_rpk(s, NULL));
    ERR_clear_error();
    SSL_free(s);
    printf("ctx clear: %d\n", SSL_CTX_set1_server_cert_type(t, NULL, 0));
    SHOW("ctx get0 cleared", SSL_CTX_get0_server_cert_type(t, &v, &l));
    SSL_CTX_free(t);
}

int main(void)
{
    static const struct test tests[] = {
        {"server rpk, client verify none", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 0, 1, NONE, NONE, 0, 0, 0},
        {"server rpk, client verify peer without callback", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_PEER, 0, 1, NONE, NONE, 0, 0, 0},
        {"server rpk, callback accepts", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_PEER, 1, 1, NONE, NONE, 0, 0, 0},
        {"server rpk, callback refuses", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_PEER, 1, 0, NONE, NONE, 0, 0, 0},
        {"server rpk, verify none, callback refuses", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 0, NONE, NONE, 0, 0, 0},
        {"server rpk, SSL_add_expected_rpk without DANE", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_PEER, 0, 1, NONE, NONE, 0, 0, 1},
        {"server rpk, server also has a certificate", L(RPK_X), L(RPK_X), 1, SSL_VERIFY_NONE, 0, 1, NONE, NONE, 0, 0, 0},
        {"client offers rpk only, server without the extension", L(RPK), NONE, 1, SSL_VERIFY_NONE, 0, 1, NONE, NONE, 0, 0, 0},
        {"client offers rpk+x509, server without the extension", L(RPK_X), NONE, 1, SSL_VERIFY_NONE, 0, 1, NONE, NONE, 0, 0, 0},
        {"client without the extension, server rpk only, no certificate", NONE, L(RPK), 0, SSL_VERIFY_NONE, 0, 1, NONE, NONE, 0, 0, 0},
        {"client without the extension, server rpk+x509 with certificate", NONE, L(RPK_X), 1, SSL_VERIFY_NONE, 0, 1, NONE, NONE, 0, 0, 0},
        {"no common server type", L(X), L(RPK), 1, SSL_VERIFY_NONE, 0, 1, NONE, NONE, 0, 0, 0},
        {"server preference rpk wins", L(X_RPK), L(RPK_X), 1, SSL_VERIFY_NONE, 0, 1, NONE, NONE, 0, 0, 0},
        {"server preference x509 wins", L(RPK_X), L(X_RPK), 1, SSL_VERIFY_NONE, 0, 1, NONE, NONE, 0, 0, 0},
        {"mutual rpk", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, L(RPK_X), L(RPK_X), 1, SSL_VERIFY_PEER, 0},
        {"mutual rpk, server callback refuses", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 0, L(RPK_X), L(RPK_X), 1, SSL_VERIFY_PEER, 0},
        {"mutual rpk, client certificate required", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, L(RPK_X), L(RPK_X), 1, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, 0},
        {"client type: client x509, server rpk only", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, L(X), L(RPK), 2, SSL_VERIFY_PEER, 0},
        {"client type: client rpk, server x509 only", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, L(RPK), L(X), 2, SSL_VERIFY_PEER, 0},
        {"client type: no request, no common type", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 0, 1, L(RPK), L(X), 1, SSL_VERIFY_NONE, 0},
        {"client type: client rpk+x509, server x509+rpk", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, L(RPK_X), L(X_RPK), 2, SSL_VERIFY_PEER, 0},
        {"client type: client x509+rpk, server rpk+x509", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, L(X_RPK), L(RPK_X), 2, SSL_VERIFY_PEER, 0},
        {"client type: client x509+rpk, key only", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, L(X_RPK), L(X_RPK), 1, SSL_VERIFY_PEER, 0},
        {"client rpk, server without the client extension", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, L(RPK), NONE, 2, SSL_VERIFY_PEER, 0},
        {"server asks rpk, client without the extension", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, NONE, L(RPK), 2, SSL_VERIFY_PEER, 0},
        {"mutual rpk lists, client without identity", L(RPK_X), L(RPK_X), 0, SSL_VERIFY_NONE, 1, 1, L(RPK_X), L(RPK_X), 0, SSL_VERIFY_PEER, 0},
    };

    setvbuf(stdout, NULL, _IONBF, 0);
    skey = fixed_key(0x11);
    ckey = fixed_key(0x22);
    scert = make_cert(skey, "server");
    ccert = make_cert(ckey, "client");
    printf("constants x509=%d rpk=%d\n", TLSEXT_cert_type_x509, TLSEXT_cert_type_rpk);
    fingerprint("server key", skey);
    fingerprint("client key", ckey);
    printf("\n");
    lists();
    for (int v = 0; v < 2; v++) {
        version = v == 0 ? TLS1_3_VERSION : TLS1_2_VERSION;
        printf("== %s\n", v == 0 ? "TLS 1.3" : "TLS 1.2");
        for (size_t i = 0; i < sizeof tests / sizeof tests[0]; i++)
            run(&tests[i]);
    }
    X509_free(scert);
    X509_free(ccert);
    EVP_PKEY_free(skey);
    EVP_PKEY_free(ckey);
    return 0;
}
