/*
 * DANE TLSA (RFC 6698, RFC 7671) through libssl, compared with OpenSSL 4.0:
 * SSL_CTX_dane_enable / SSL_CTX_dane_mtype_set / flags, SSL_dane_enable
 * (SNI and reference identifier), SSL_dane_tlsa_add checks and error
 * reasons, SSL_add1_host, then handshakes over memory BIOs with records of
 * every usage, selector and matching type (matching and not), printing
 * the verification result, SSL_get0_dane_authority (depth, matched
 * certificate, bare key) and SSL_get0_dane_tlsa, the name check flag
 * DANE_FLAG_NO_DANE_EE_NAMECHECKS, trust anchors outside the chain, and
 * SSL_add_expected_rpk with a raw public key server. Record data is
 * computed at run time, so the random keys do not reach the output.
 */
/* SSL_add1_host is deprecated in OpenSSL 4.0, still exported. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static EVP_PKEY *rk, *lk, *ok_;
static X509 *root, *leaf, *other, *leaf2;

static X509 *make_cert(EVP_PKEY *k, EVP_PKEY *signer, const char *cn, const char *issuer, int ca,
                       const char *san)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), ca ? 7 : 8);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_NAME_free(n);
    n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)issuer, -1, -1, 0);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, k);
    X509V3_CTX v;
    X509V3_set_ctx_nodb(&v);
    X509V3_set_ctx(&v, c, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, NID_basic_constraints,
                                            ca ? "critical,CA:TRUE" : "CA:FALSE");
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    if (san != NULL) {
        e = X509V3_EXT_conf_nid(NULL, &v, NID_subject_alt_name, san);
        X509_add_ext(c, e, -1);
        X509_EXTENSION_free(e);
    }
    X509_sign(c, signer, EVP_sha256());
    return c;
}

/* Record data for `c`: selector 0 certificate / 1 SPKI, mtype 0/1/2. */
static size_t tlsa_data(X509 *c, int selector, int mtype, unsigned char *out)
{
    unsigned char *der = NULL;
    unsigned int l = 0;
    int n = selector ? i2d_PUBKEY(X509_get0_pubkey(c), &der) : i2d_X509(c, &der);

    if (n <= 0)
        return 0;
    if (mtype == 0) {
        memcpy(out, der, (size_t)n);
        l = (unsigned int)n;
    } else {
        EVP_Digest(der, (size_t)n, out, &l, mtype == 1 ? EVP_sha256() : EVP_sha512(), NULL);
    }
    OPENSSL_free(der);
    return l;
}

static void errors(void)
{
    unsigned long e;

    printf(" errors:");
    while ((e = ERR_get_error()) != 0)
        printf(" %d", ERR_GET_REASON(e));
    printf("\n");
}

static void last(void)
{
    printf(" last error: %d\n", ERR_GET_REASON(ERR_peek_last_error()));
    ERR_clear_error();
}

static int verify_cb(int ok, X509_STORE_CTX *x)
{
    printf("  callback ok=%d err=%d depth=%d\n", ok, X509_STORE_CTX_get_error(x),
           X509_STORE_CTX_get_error_depth(x));
    return ok;
}

static int pump(SSL *cl, SSL *sv)
{
    int i, c = 0, s = 0;
    for (i = 0; i < 200 && (c != 1 || s != 1); i++) {
        if (c != 1) {
            c = SSL_do_handshake(cl);
            if (c <= 0 && SSL_get_error(cl, c) != SSL_ERROR_WANT_READ)
                break;
        }
        if (s != 1) {
            s = SSL_do_handshake(sv);
            if (s <= 0 && SSL_get_error(sv, s) != SSL_ERROR_WANT_READ)
                break;
        }
    }
    ERR_clear_error();
    return c == 1 && s == 1;
}

static void report(SSL *c)
{
    X509 *mcert = NULL;
    EVP_PKEY *mspki = NULL;
    uint8_t u = 9, s = 9, m = 9;
    const unsigned char *d = NULL;
    size_t dl = 0;
    int a = SSL_get0_dane_authority(c, &mcert, &mspki);
    int t = SSL_get0_dane_tlsa(c, &u, &s, &m, &d, &dl);

    printf("  verify=%ld authority=%d", SSL_get_verify_result(c), a);
    if (a >= 0) {
        char buf[64] = "-";
        if (mcert != NULL)
            X509_NAME_oneline(X509_get_subject_name(mcert), buf, sizeof buf);
        printf(" mcert=%s mspki=%d", buf, mspki != NULL);
    }
    printf(" tlsa=%d", t);
    if (t >= 0)
        printf(" %u %u %u data=%d", u, s, m, d != NULL);
    /* A full certificate's length varies with its ECDSA signature. */
    if (t >= 0 && (s != 0 || m != 0))
        printf(" len=%zu", dl);
    printf("\n");
}

struct rec {
    int usage, selector, mtype;
    X509 *cert;
};

struct test {
    const char *title;
    const char *base;     /* SSL_dane_enable */
    const char *add_host; /* SSL_add1_host */
    unsigned long flags;  /* SSL_dane_set_flags */
    int trust_root;       /* root in the client store */
    int send_root;        /* server sends the root after the leaf */
    int peer;             /* SSL_VERIFY_PEER + callback */
    X509 *server;         /* server certificate (default: leaf) */
    struct rec r[3];
    int n;
};

static void run(const struct test *t)
{
    SSL_CTX *cx = SSL_CTX_new(TLS_client_method()), *sx = SSL_CTX_new(TLS_server_method());
    X509 *sc = t->server ? t->server : leaf;
    SSL *c, *s;
    BIO *a = BIO_new(BIO_s_mem()), *b = BIO_new(BIO_s_mem());

    printf("%s\n", t->title);
    SSL_CTX_use_certificate(sx, sc);
    SSL_CTX_use_PrivateKey(sx, sc == leaf2 ? ok_ : lk);
    if (t->send_root)
        SSL_CTX_add1_chain_cert(sx, root);
    if (t->trust_root)
        X509_STORE_add_cert(SSL_CTX_get_cert_store(cx), root);
    SSL_CTX_dane_enable(cx);
    c = SSL_new(cx);
    s = SSL_new(sx);
    printf("  dane_enable %d", SSL_dane_enable(c, t->base));
    if (t->add_host)
        printf(" add1_host %d", SSL_add1_host(c, t->add_host));
    if (t->flags)
        printf(" flags %lu", SSL_dane_set_flags(c, t->flags));
    for (int i = 0; i < t->n; i++) {
        unsigned char d[2048];
        const struct rec *r = &t->r[i];
        size_t l = tlsa_data(r->cert, r->selector, r->mtype, d);
        printf(" add(%d %d %d) %d", r->usage, r->selector, r->mtype,
               SSL_dane_tlsa_add(c, (uint8_t)r->usage, (uint8_t)r->selector, (uint8_t)r->mtype, d,
                                 l));
    }
    printf("\n");
    ERR_clear_error();
    SSL_set_verify(c, t->peer ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, t->peer ? verify_cb : NULL);
    BIO_up_ref(a);
    BIO_up_ref(b);
    SSL_set_bio(c, a, b);
    SSL_set_bio(s, b, a);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    printf("  handshake %d\n", pump(c, s));
    report(c);
    SSL_free(c);
    SSL_free(s);
    SSL_CTX_free(cx);
    SSL_CTX_free(sx);
}

static void api(void)
{
    SSL_CTX *cx = SSL_CTX_new(TLS_client_method());
    SSL *c = SSL_new(cx);
    unsigned char d[64];
    size_t l;

    printf("api\n");
    printf("  tlsa_add before enable %d", SSL_dane_tlsa_add(c, 3, 1, 1, d, 32));
    errors();
    printf("  dane_enable without ctx %d", SSL_dane_enable(c, "dane.example"));
    errors();
    printf("  get0_dane non-null %d\n", SSL_get0_dane(c) != NULL);
    printf("  authority before %d tlsa before %d\n", SSL_get0_dane_authority(c, NULL, NULL),
           SSL_get0_dane_tlsa(c, NULL, NULL, NULL, NULL, NULL));
    SSL_free(c);
    printf("  ctx flags set %lu", SSL_CTX_dane_set_flags(cx, DANE_FLAG_NO_DANE_EE_NAMECHECKS));
    printf(" set %lu", SSL_CTX_dane_set_flags(cx, 4));
    printf(" clear %lu", SSL_CTX_dane_clear_flags(cx, 4));
    printf(" now %lu\n", SSL_CTX_dane_clear_flags(cx, 0));
    printf("  ctx enable %d again %d\n", SSL_CTX_dane_enable(cx), SSL_CTX_dane_enable(cx));
    printf("  mtype_set(0, sha256) %d", SSL_CTX_dane_mtype_set(cx, EVP_sha256(), 0, 0));
    errors();
    printf("  mtype_set(3, sha256, 3) %d\n", SSL_CTX_dane_mtype_set(cx, EVP_sha256(), 3, 3));
    printf("  mtype_set(2, NULL) %d\n", SSL_CTX_dane_mtype_set(cx, NULL, 2, 0));
    c = SSL_new(cx);
    printf("  inherited flags %lu", SSL_dane_set_flags(c, 2));
    printf(" clear %lu", SSL_dane_clear_flags(c, 3));
    printf(" now %lu\n", SSL_dane_clear_flags(c, 0));
    printf("  dane_enable(\"\") %d", SSL_dane_enable(c, ""));
    errors();
    printf("  dane_enable %d", SSL_dane_enable(c, "dane.example"));
    printf(" servername %s", SSL_get_servername(c, TLSEXT_NAMETYPE_host_name));
    printf(" again %d", SSL_dane_enable(c, "x.example"));
    errors();
    l = tlsa_data(leaf, 1, 1, d);
    printf("  add(4 1 1) %d", SSL_dane_tlsa_add(c, 4, 1, 1, d, l));
    errors();
    printf("  add(3 2 1) %d", SSL_dane_tlsa_add(c, 3, 2, 1, d, l));
    errors();
    printf("  add(3 1 5) %d", SSL_dane_tlsa_add(c, 3, 1, 5, d, l));
    errors();
    printf("  add(3 1 2) disabled %d", SSL_dane_tlsa_add(c, 3, 1, 2, d, 64));
    errors();
    printf("  add(3 1 1) short %d", SSL_dane_tlsa_add(c, 3, 1, 1, d, l - 1));
    errors();
    printf("  add(3 1 1) NULL %d", SSL_dane_tlsa_add(c, 3, 1, 1, NULL, l));
    errors();
    /* Only the last reason: the decoder's own errors differ. */
    printf("  add(3 0 0) garbage %d", SSL_dane_tlsa_add(c, 3, 0, 0, d, l));
    last();
    printf("  add(3 1 0) garbage %d", SSL_dane_tlsa_add(c, 3, 1, 0, d, l));
    last();
    printf("  add(3 1 3) %d", SSL_dane_tlsa_add(c, 3, 1, 3, d, l));
    errors();
    printf("  add(3 1 1) %d", SSL_dane_tlsa_add(c, 3, 1, 1, d, l));
    errors();
    printf("  add1_host ip %d", SSL_add1_host(c, "192.0.2.1"));
    printf(" second ip %d", SSL_add1_host(c, "192.0.2.2"));
    errors();
    printf("  add1_host NULL %d empty %d\n", SSL_add1_host(c, NULL), SSL_add1_host(c, ""));
    SSL_free(c);
    SSL_CTX_free(cx);
}

static EVP_PKEY *fixed_key(unsigned char seed)
{
    unsigned char sk[32];

    memset(sk, seed, sizeof sk);
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, sizeof sk);
}

static void rpk(int same, int peer)
{
    static const unsigned char RPK[] = {TLSEXT_cert_type_rpk};
    SSL_CTX *cx = SSL_CTX_new(TLS_client_method()), *sx = SSL_CTX_new(TLS_server_method());
    EVP_PKEY *sk = fixed_key(0x11), *xk = fixed_key(0x33);
    SSL *c, *s;
    BIO *a = BIO_new(BIO_s_mem()), *b = BIO_new(BIO_s_mem());

    printf("rpk %s key, %s\n", same ? "expected" : "other", peer ? "verify peer" : "verify none");
    SSL_CTX_dane_enable(cx);
    c = SSL_new(cx);
    s = SSL_new(sx);
    SSL_set1_server_cert_type(c, RPK, 1);
    SSL_set1_server_cert_type(s, RPK, 1);
    SSL_use_PrivateKey(s, sk);
    printf("  dane_enable %d", SSL_dane_enable(c, NULL));
    printf(" add_expected_rpk %d\n", SSL_add_expected_rpk(c, same ? sk : xk));
    SSL_set_verify(c, peer ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, peer ? verify_cb : NULL);
    BIO_up_ref(a);
    BIO_up_ref(b);
    SSL_set_bio(c, a, b);
    SSL_set_bio(s, b, a);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    printf("  handshake %d\n", pump(c, s));
    report(c);
    SSL_free(c);
    SSL_free(s);
    SSL_CTX_free(cx);
    SSL_CTX_free(sx);
    EVP_PKEY_free(sk);
    EVP_PKEY_free(xk);
}

int main(void)
{
    char title[128];

    setvbuf(stdout, NULL, _IONBF, 0);
    rk = EVP_EC_gen("P-256");
    lk = EVP_EC_gen("P-256");
    ok_ = EVP_EC_gen("P-256");
    root = make_cert(rk, rk, "dane-root", "dane-root", 1, NULL);
    leaf = make_cert(lk, rk, "dane-leaf", "dane-root", 0, "DNS:dane.example");
    other = make_cert(ok_, ok_, "dane-other", "dane-other", 1, NULL);
    leaf2 = make_cert(ok_, rk, "dane-leaf2", "dane-root", 0, "DNS:second.example");
    api();

    /* Every usage x selector x matching type, matching. */
    for (int u = 0; u < 4; u++)
        for (int sel = 0; sel < 2; sel++)
            for (int m = 0; m < 3; m++) {
                struct test t = {title, "dane.example", NULL, 0, u < 2, 1, 0, NULL,
                                 {{u, sel, m, (u == 0 || u == 2) ? root : leaf}}, 1};
                snprintf(title, sizeof title, "match %d %d %d", u, sel, m);
                run(&t);
                t.r[0].cert = other;
                snprintf(title, sizeof title, "no match %d %d %d", u, sel, m);
                run(&t);
            }

    static const struct test tests[] = {
        {"PKIX-EE without a trusted root", "dane.example", NULL, 0, 0, 1, 0, NULL, {{1, 1, 1, NULL}}, 1},
        {"PKIX-TA without a trusted root", "dane.example", NULL, 0, 0, 1, 0, NULL, {{0, 1, 1, NULL}}, 1},
        {"DANE-TA certificate not sent by the server", "dane.example", NULL, 0, 0, 0, 0, NULL, {{2, 0, 0, NULL}}, 1},
        {"DANE-TA bare key not sent by the server", "dane.example", NULL, 0, 0, 0, 0, NULL, {{2, 1, 0, NULL}}, 1},
        {"DANE-TA digest not sent by the server", "dane.example", NULL, 0, 0, 0, 0, NULL, {{2, 1, 1, NULL}}, 1},
        {"DANE-EE wrong name", "wrong.example", NULL, 0, 0, 1, 0, NULL, {{3, 1, 1, NULL}}, 1},
        {"DANE-EE wrong name, NO_DANE_EE_NAMECHECKS", "wrong.example", NULL, DANE_FLAG_NO_DANE_EE_NAMECHECKS, 0, 1, 0, NULL, {{3, 1, 1, NULL}}, 1},
        {"DANE-TA wrong name, NO_DANE_EE_NAMECHECKS", "wrong.example", NULL, DANE_FLAG_NO_DANE_EE_NAMECHECKS, 0, 1, 0, NULL, {{2, 0, 1, NULL}}, 1},
        {"DANE-TA name from SSL_add1_host", "dane.example", "second.example", 0, 0, 1, 0, NULL, {{2, 1, 1, NULL}}, 1},
        {"DANE-TA no base domain", NULL, NULL, 0, 0, 1, 0, NULL, {{2, 1, 1, NULL}}, 1},
        {"two records, second matches", "dane.example", NULL, 0, 0, 1, 0, NULL, {{3, 1, 1, NULL}, {2, 1, 2, NULL}}, 2},
        {"DANE-EE and DANE-TA both match", "dane.example", NULL, 0, 0, 1, 0, NULL, {{2, 1, 1, NULL}, {3, 0, 1, NULL}}, 2},
        {"verify peer, match", "dane.example", NULL, 0, 0, 1, 1, NULL, {{3, 1, 1, NULL}}, 1},
        {"verify peer, DANE-TA match", "dane.example", NULL, 0, 0, 1, 1, NULL, {{2, 1, 1, NULL}}, 1},
        {"verify peer, no match", "dane.example", NULL, 0, 0, 1, 1, NULL, {{3, 1, 2, NULL}}, 1},
        {"no usable record", "dane.example", NULL, 0, 1, 1, 0, NULL, {{4, 1, 1, NULL}}, 1},
    };
    for (size_t i = 0; i < sizeof tests / sizeof tests[0]; i++) {
        struct test t = tests[i];
        for (int j = 0; j < t.n; j++)
            if (t.r[j].cert == NULL)
                t.r[j].cert = (t.r[j].usage == 0 || t.r[j].usage == 2) ? root : leaf;
        if (i == 14)
            t.r[0].cert = other;
        if (i == 8)
            t.server = leaf2;
        run(&t);
    }
    rpk(1, 0);
    rpk(0, 0);
    rpk(1, 1);
    rpk(0, 1);
    X509_free(root);
    X509_free(leaf);
    X509_free(other);
    X509_free(leaf2);
    EVP_PKEY_free(rk);
    EVP_PKEY_free(lk);
    EVP_PKEY_free(ok_);
    return 0;
}
