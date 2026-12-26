/*
 * Training and measurement workload of the optional PGO / BOLT build
 * (scripts/build-pgo.sh, docs/packaging.md §9). Runs on libcrypto.so.4 /
 * libssl.so.4 (OpenTLS or the system OpenSSL, chosen by LD_LIBRARY_PATH),
 * in one process, without sockets:
 *
 *   handshake  full TLS 1.3 handshakes over memory BIOs, client verifying the
 *              chain and the host name, for each key exchange group
 *              (X25519MLKEM768, X25519, P-256) with an ECDSA P-256 chain,
 *              then X25519MLKEM768 with an ML-DSA-65 chain;
 *   resume     ticket resumption (psk_dhe_ke);
 *   bulk       16 KiB records through SSL_write / SSL_read for
 *              TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 and
 *              TLS_CHACHA20_POLY1305_SHA256;
 *   evp        AES-128-GCM, ChaCha20-Poly1305, SHA-256, SHA3-256 (16 KiB);
 *   sign       ECDSA P-256, Ed25519, ML-DSA-65 sign and verify;
 *   kem        ML-KEM-768 encapsulate and decapsulate;
 *   x509       X509_verify_cert of the two-certificate chain.
 *
 * Usage: workload <pki-dir> [train | bench] [seconds per measure]
 *   train  fixed number of iterations of every section (default);
 *   bench  every measure runs for the given time (default 1 s) and prints
 *          "name<TAB>rate<TAB>unit" lines (ops/s or MB/s).
 * <pki-dir> holds ca.pem, ee.pem, ee.key (P-256) and mldsa-ca.pem,
 * mldsa-ee.pem, mldsa-ee.key (ML-DSA-65), made by scripts/build-pgo.sh with
 * the `opentls` CLI. Exit status 1 on any failure.
 */
#define _POSIX_C_SOURCE 199309L
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *pki;
static int bench;
static double seconds = 1.0;

static void die(const char *what)
{
    fprintf(stderr, "workload: %s failed\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static char *path(const char *name)
{
    static char buf[4096];
    snprintf(buf, sizeof buf, "%s/%s", pki, name);
    return buf;
}

/* Runs `fn` `train_iters` times (train) or for `seconds` (bench) and
 * reports the rate; `units` is the amount produced by one call. */
static void measure(const char *name, int train_iters, double units, const char *unit,
                    void (*fn)(void *), void *arg)
{
    if (!bench) {
        for (int i = 0; i < train_iters; i++)
            fn(arg);
        return;
    }
    fn(arg); /* warm-up */
    long n = 0;
    double start = now(), t;
    do {
        fn(arg);
        n++;
        t = now() - start;
    } while (t < seconds);
    printf("%s\t%.1f\t%s\n", name, (double)n * units / t, unit);
    fflush(stdout);
}

/* ---------------------------------------------------------------- TLS */

typedef struct {
    SSL_CTX *server;
    SSL_CTX *client;
    SSL_SESSION *session; /* resumption */
} tls_pair;

static SSL_CTX *server_ctx(const char *cert, const char *key, const char *groups,
                           const char *suites)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        die("SSL_CTX_new (server)");
    if (SSL_CTX_use_certificate_chain_file(ctx, path(cert)) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, path(key), SSL_FILETYPE_PEM) != 1)
        die("server certificate");
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ctx, groups) != 1 ||
        SSL_CTX_set_ciphersuites(ctx, suites) != 1)
        die("server configuration");
    return ctx;
}

static SSL_CTX *client_ctx(const char *ca, const char *groups, const char *suites)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL)
        die("SSL_CTX_new (client)");
    if (SSL_CTX_load_verify_locations(ctx, path(ca), NULL) != 1)
        die("client trust anchor");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(ctx, groups) != 1 ||
        SSL_CTX_set_ciphersuites(ctx, suites) != 1)
        die("client configuration");
    return ctx;
}

/* Moves every pending byte of `from` into `to`; returns the count. */
static size_t shuttle(BIO *from, BIO *to)
{
    static unsigned char buf[65536];
    size_t total = 0;
    int n;
    while ((n = BIO_read(from, buf, sizeof buf)) > 0) {
        if (BIO_write(to, buf, n) != n)
            die("BIO_write");
        total += (size_t)n;
    }
    return total;
}

typedef struct {
    SSL *c, *s;
    BIO *c_in, *c_out, *s_in, *s_out;
} conn;

static void connect_pair(tls_pair *p, conn *k, int resume)
{
    k->c = SSL_new(p->client);
    k->s = SSL_new(p->server);
    if (k->c == NULL || k->s == NULL)
        die("SSL_new");
    k->c_in = BIO_new(BIO_s_mem());
    k->c_out = BIO_new(BIO_s_mem());
    k->s_in = BIO_new(BIO_s_mem());
    k->s_out = BIO_new(BIO_s_mem());
    if (k->c_in == NULL || k->c_out == NULL || k->s_in == NULL || k->s_out == NULL)
        die("BIO_new");
    SSL_set_bio(k->c, k->c_in, k->c_out);
    SSL_set_bio(k->s, k->s_in, k->s_out);
    SSL_set_connect_state(k->c);
    SSL_set_accept_state(k->s);
    if (SSL_set_tlsext_host_name(k->c, "server.example") != 1 ||
        SSL_set1_dnsname(k->c, "server.example") != 1)
        die("host name");
    if (resume && p->session != NULL && SSL_set_session(k->c, p->session) != 1)
        die("SSL_set_session");
    int c_done = 0, s_done = 0;
    for (int round = 0; round < 16 && !(c_done && s_done); round++) {
        if (!c_done) {
            int r = SSL_do_handshake(k->c);
            if (r == 1)
                c_done = 1;
            else if (SSL_get_error(k->c, r) != SSL_ERROR_WANT_READ)
                die("client handshake");
        }
        shuttle(k->c_out, k->s_in);
        if (!s_done) {
            int r = SSL_do_handshake(k->s);
            if (r == 1)
                s_done = 1;
            else if (SSL_get_error(k->s, r) != SSL_ERROR_WANT_READ)
                die("server handshake");
        }
        shuttle(k->s_out, k->c_in);
    }
    if (!(c_done && s_done))
        die("handshake (no progress)");
    if (resume && p->session != NULL && !SSL_session_reused(k->c))
        die("resumption");
    /* Let the client read the tickets sent after the server Finished. */
    unsigned char b;
    size_t got;
    if (SSL_read_ex(k->c, &b, 1, &got) == 1)
        die("unexpected application data");
}

static void close_pair(conn *k)
{
    /* A connection freed without close_notify makes its session
     * non-resumable (OpenSSL behaviour, mirrored by OpenTLS). */
    SSL_shutdown(k->c);
    SSL_shutdown(k->s);
    SSL_free(k->c);
    SSL_free(k->s);
}

static void do_handshake(void *arg)
{
    tls_pair *p = arg;
    conn k;
    connect_pair(p, &k, 0);
    if (p->session == NULL) {
        p->session = SSL_get1_session(k.c);
    }
    close_pair(&k);
}

static void do_resume(void *arg)
{
    conn k;
    connect_pair(arg, &k, 1);
    close_pair(&k);
}

#define CHUNK 16384
#define BULK_RECORDS 64

typedef struct {
    conn k;
    unsigned char data[CHUNK];
    unsigned char back[CHUNK];
} bulk_state;

static void do_bulk(void *arg)
{
    bulk_state *b = arg;
    for (int i = 0; i < BULK_RECORDS; i++) {
        size_t n;
        if (SSL_write_ex(b->k.c, b->data, CHUNK, &n) != 1 || n != CHUNK)
            die("SSL_write");
        shuttle(b->k.c_out, b->k.s_in);
        size_t got = 0;
        while (got < CHUNK) {
            if (SSL_read_ex(b->k.s, b->back + got, CHUNK - got, &n) != 1)
                die("SSL_read");
            got += n;
        }
    }
}

static void tls_sections(void)
{
    static const char *groups[] = {"X25519MLKEM768", "X25519", "P-256"};
    const char *suites = "TLS_AES_128_GCM_SHA256";
    char name[128];
    for (size_t g = 0; g < sizeof groups / sizeof *groups; g++) {
        tls_pair p = {server_ctx("ee.pem", "ee.key", groups[g], suites),
                      client_ctx("ca.pem", groups[g], suites), NULL};
        snprintf(name, sizeof name, "handshake ecdsa-p256 %s", groups[g]);
        measure(name, 40, 1, "hs/s", do_handshake, &p);
        if (g == 0) {
            measure("resume X25519MLKEM768", 40, 1, "hs/s", do_resume, &p);
        }
        SSL_SESSION_free(p.session);
        SSL_CTX_free(p.server);
        SSL_CTX_free(p.client);
    }
    {
        tls_pair p = {server_ctx("mldsa-ee.pem", "mldsa-ee.key", "X25519MLKEM768", suites),
                      client_ctx("mldsa-ca.pem", "X25519MLKEM768", suites), NULL};
        measure("handshake ml-dsa-65 X25519MLKEM768", 20, 1, "hs/s", do_handshake, &p);
        SSL_SESSION_free(p.session);
        SSL_CTX_free(p.server);
        SSL_CTX_free(p.client);
    }
    static const char *bulk_suites[] = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
                                        "TLS_CHACHA20_POLY1305_SHA256"};
    for (size_t s = 0; s < sizeof bulk_suites / sizeof *bulk_suites; s++) {
        tls_pair p = {server_ctx("ee.pem", "ee.key", "X25519", bulk_suites[s]),
                      client_ctx("ca.pem", "X25519", bulk_suites[s]), NULL};
        bulk_state *b = calloc(1, sizeof *b);
        if (b == NULL)
            die("calloc");
        connect_pair(&p, &b->k, 0);
        snprintf(name, sizeof name, "bulk %s", bulk_suites[s]);
        measure(name, 16, (double)BULK_RECORDS * CHUNK / 1e6, "MB/s", do_bulk, b);
        close_pair(&b->k);
        free(b);
        SSL_SESSION_free(p.session);
        SSL_CTX_free(p.server);
        SSL_CTX_free(p.client);
    }
}

/* ---------------------------------------------------------------- EVP */

typedef struct {
    const EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *ctx;
    unsigned char key[32], iv[12], in[CHUNK], out[CHUNK + 16], tag[16];
} aead_state;

static void do_aead(void *arg)
{
    aead_state *a = arg;
    int n, m;
    if (EVP_EncryptInit_ex(a->ctx, a->cipher, NULL, a->key, a->iv) != 1 ||
        EVP_EncryptUpdate(a->ctx, a->out, &n, a->in, CHUNK) != 1 ||
        EVP_EncryptFinal_ex(a->ctx, a->out + n, &m) != 1 ||
        EVP_CIPHER_CTX_ctrl(a->ctx, EVP_CTRL_AEAD_GET_TAG, 16, a->tag) != 1)
        die("AEAD encryption");
}

typedef struct {
    const EVP_MD *md;
    unsigned char in[CHUNK];
} digest_state;

static void do_digest(void *arg)
{
    digest_state *d = arg;
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int len;
    if (EVP_Digest(d->in, CHUNK, out, &len, d->md, NULL) != 1)
        die("EVP_Digest");
}

static void evp_sections(void)
{
    aead_state *a = calloc(1, sizeof *a);
    digest_state *d = calloc(1, sizeof *d);
    if (a == NULL || d == NULL || (a->ctx = EVP_CIPHER_CTX_new()) == NULL)
        die("allocation");
    a->cipher = EVP_aes_128_gcm();
    measure("evp aes-128-gcm", 2000, CHUNK / 1e6, "MB/s", do_aead, a);
    a->cipher = EVP_chacha20_poly1305();
    measure("evp chacha20-poly1305", 2000, CHUNK / 1e6, "MB/s", do_aead, a);
    d->md = EVP_sha256();
    measure("evp sha256", 2000, CHUNK / 1e6, "MB/s", do_digest, d);
    d->md = EVP_sha3_256();
    measure("evp sha3-256", 1000, CHUNK / 1e6, "MB/s", do_digest, d);
    EVP_CIPHER_CTX_free(a->ctx);
    free(a);
    free(d);
}

typedef struct {
    EVP_PKEY *key;
    const char *md; /* NULL for Ed25519 / ML-DSA */
    unsigned char sig[8192];
    size_t sig_len;
} sign_state;

static void do_sign(void *arg)
{
    sign_state *s = arg;
    static const unsigned char msg[64] = "OpenTLS PGO training message";
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    s->sig_len = sizeof s->sig;
    if (ctx == NULL || EVP_DigestSignInit_ex(ctx, NULL, s->md, NULL, NULL, s->key, NULL) != 1 ||
        EVP_DigestSign(ctx, s->sig, &s->sig_len, msg, sizeof msg) != 1)
        die("sign");
    EVP_MD_CTX_free(ctx);
}

static void do_verify(void *arg)
{
    sign_state *s = arg;
    static const unsigned char msg[64] = "OpenTLS PGO training message";
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL ||
        EVP_DigestVerifyInit_ex(ctx, NULL, s->md, NULL, NULL, s->key, NULL) != 1 ||
        EVP_DigestVerify(ctx, s->sig, s->sig_len, msg, sizeof msg) != 1)
        die("verify");
    EVP_MD_CTX_free(ctx);
}

typedef struct {
    EVP_PKEY *key;
    unsigned char ct[2048], ss[64];
    size_t ct_len, ss_len;
} kem_state;

static void do_encap(void *arg)
{
    kem_state *k = arg;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, k->key, NULL);
    k->ct_len = sizeof k->ct;
    k->ss_len = sizeof k->ss;
    if (ctx == NULL || EVP_PKEY_encapsulate_init(ctx, NULL) != 1 ||
        EVP_PKEY_encapsulate(ctx, k->ct, &k->ct_len, k->ss, &k->ss_len) != 1)
        die("ML-KEM encapsulation");
    EVP_PKEY_CTX_free(ctx);
}

static void do_decap(void *arg)
{
    kem_state *k = arg;
    unsigned char ss[64];
    size_t ss_len = sizeof ss;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, k->key, NULL);
    if (ctx == NULL || EVP_PKEY_decapsulate_init(ctx, NULL) != 1 ||
        EVP_PKEY_decapsulate(ctx, ss, &ss_len, k->ct, k->ct_len) != 1)
        die("ML-KEM decapsulation");
    EVP_PKEY_CTX_free(ctx);
}

static void pkey_sections(void)
{
    struct {
        const char *label;
        EVP_PKEY *key;
        const char *md;
    } algs[] = {
        {"ecdsa-p256", EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"), "SHA256"},
        {"ed25519", EVP_PKEY_Q_keygen(NULL, NULL, "ED25519"), NULL},
        {"ml-dsa-65", EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65"), NULL},
    };
    char name[64];
    sign_state *s = calloc(1, sizeof *s);
    if (s == NULL)
        die("calloc");
    for (size_t i = 0; i < sizeof algs / sizeof *algs; i++) {
        if (algs[i].key == NULL)
            die(algs[i].label);
        s->key = algs[i].key;
        s->md = algs[i].md;
        snprintf(name, sizeof name, "sign %s", algs[i].label);
        measure(name, 100, 1, "op/s", do_sign, s);
        snprintf(name, sizeof name, "verify %s", algs[i].label);
        measure(name, 100, 1, "op/s", do_verify, s);
        EVP_PKEY_free(algs[i].key);
    }
    free(s);

    kem_state *k = calloc(1, sizeof *k);
    if (k == NULL || (k->key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768")) == NULL)
        die("ML-KEM-768 key generation");
    measure("kem ml-kem-768 encapsulate", 200, 1, "op/s", do_encap, k);
    measure("kem ml-kem-768 decapsulate", 200, 1, "op/s", do_decap, k);
    EVP_PKEY_free(k->key);
    free(k);
}

/* ---------------------------------------------------------------- X.509 */

typedef struct {
    X509_STORE *store;
    X509 *leaf;
} x509_state;

static X509 *read_cert(const char *name)
{
    BIO *f = BIO_new_file(path(name), "r");
    if (f == NULL)
        die(name);
    X509 *x = PEM_read_bio_X509(f, NULL, NULL, NULL);
    BIO_free(f);
    if (x == NULL)
        die(name);
    return x;
}

static void do_x509(void *arg)
{
    x509_state *x = arg;
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    if (ctx == NULL || X509_STORE_CTX_init(ctx, x->store, x->leaf, NULL) != 1 ||
        X509_verify_cert(ctx) != 1)
        die("X509_verify_cert");
    X509_STORE_CTX_free(ctx);
}

static void x509_section(void)
{
    x509_state x = {X509_STORE_new(), read_cert("ee.pem")};
    X509 *ca = read_cert("ca.pem");
    if (x.store == NULL || X509_STORE_add_cert(x.store, ca) != 1)
        die("X509_STORE");
    measure("x509 verify ecdsa-p256 chain", 200, 1, "op/s", do_x509, &x);
    X509_free(ca);
    X509_free(x.leaf);
    X509_STORE_free(x.store);
}

int main(int argc, char **argv)
{
    if (argc < 2 || argc > 4) {
        fprintf(stderr, "usage: %s <pki-dir> [train | bench] [seconds]\n", argv[0]);
        return 2;
    }
    pki = argv[1];
    if (argc >= 3) {
        if (strcmp(argv[2], "bench") == 0)
            bench = 1;
        else if (strcmp(argv[2], "train") != 0) {
            fprintf(stderr, "unknown mode %s\n", argv[2]);
            return 2;
        }
    }
    if (argc == 4 && (seconds = atof(argv[3])) <= 0) {
        fprintf(stderr, "bad duration %s\n", argv[3]);
        return 2;
    }
    tls_sections();
    evp_sections();
    pkey_sections();
    x509_section();
    return 0;
}
