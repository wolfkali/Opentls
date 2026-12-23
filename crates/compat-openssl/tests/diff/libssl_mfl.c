/*
 * libssl differential: max_fragment_length (RFC 6066 §4).
 *
 * Client and server in the same process over memory BIOs; the bytes in
 * flight are inspected so that the TLS record lengths can be printed.
 * Only deterministic properties are printed: setter results and errors,
 * negotiated code (SSL_SESSION_get_max_fragment_length) on both sides,
 * lengths of the application data records in both directions, alerts
 * caused by a tampered extension. Certificates generated at run time (no
 * key in the repository).
 */
#include <stdio.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static EVP_PKEY *g_key;
static X509 *g_cert;

static X509 *make_cert(EVP_PKEY *key)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 7);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"essai", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, "DNS:serveur.example");
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, key, EVP_sha256());
    return c;
}

static void errors(const char *who)
{
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        const char *r = ERR_reason_error_string(e);
        printf("  %s error lib %d reason %d %s\n", who, ERR_GET_LIB(e), ERR_GET_REASON(e), r ? r : "?");
    }
}

/* Tampering of the bytes in flight. */
enum tamper { NONE, CH_CODE_5, SH_CODE_OTHER };

struct pair {
    SSL *c, *s;
    BIO *c_in, *c_out, *s_in, *s_out;
    enum tamper tamper;
};

/* Finds extension `type` in a ClientHello / ServerHello handshake message
 * starting at `m` (record payload), returns a pointer to its data. */
static unsigned char *find_ext(unsigned char *m, size_t len, int server_hello, unsigned type)
{
    size_t p = 4 + 2 + 32; /* header, version, random */
    if (p >= len) return NULL;
    p += 1 + m[p]; /* session id */
    if (server_hello) {
        p += 2 + 1; /* suite, compression */
    } else {
        if (p + 2 > len) return NULL;
        p += 2 + ((size_t)m[p] << 8 | m[p + 1]); /* suites */
        if (p >= len) return NULL;
        p += 1 + m[p]; /* compressions */
    }
    if (p + 2 > len) return NULL;
    size_t end = p + 2 + ((size_t)m[p] << 8 | m[p + 1]);
    p += 2;
    while (p + 4 <= end && end <= len) {
        unsigned t = (unsigned)m[p] << 8 | m[p + 1];
        size_t l = (size_t)m[p + 2] << 8 | m[p + 3];
        if (t == type) return m + p + 4;
        p += 4 + l;
    }
    return NULL;
}

/* Moves the bytes written by one side to the other; prints the lengths of
 * the records of type `show` (0: none). */
static void move(BIO *from, BIO *to, int show, enum tamper *tamper, int client_to_server)
{
    unsigned char buf[65536];
    int n = BIO_read(from, buf, sizeof buf);
    if (n <= 0) return;
    size_t off = 0;
    int first = 1;
    while (off + 5 <= (size_t)n) {
        size_t l = (size_t)buf[off + 3] << 8 | buf[off + 4];
        if (buf[off] == 22 && off + 5 + l <= (size_t)n) {
            unsigned char *m = buf + off + 5;
            if (*tamper == CH_CODE_5 && client_to_server && m[0] == 1) {
                unsigned char *d = find_ext(m, l, 0, 1);
                if (d) d[0] = 5;
                *tamper = NONE;
            } else if (*tamper == SH_CODE_OTHER && !client_to_server && m[0] == 2) {
                unsigned char *d = find_ext(m, l, 1, 1);
                if (d) d[0] = d[0] == 1 ? 2 : 1;
                *tamper = NONE;
            }
        }
        if (show && buf[off] == show) {
            printf("%s%zu", first ? "  records:" : " ", l);
            first = 0;
        }
        off += 5 + l;
    }
    if (!first) printf("\n");
    BIO_write(to, buf, n);
}

static void pump(struct pair *p, int show)
{
    move(p->c_out, p->s_in, show, &p->tamper, 1);
    move(p->s_out, p->c_in, show, &p->tamper, 0);
}

static void pair_new(struct pair *p, SSL_CTX *cc, SSL_CTX *sc)
{
    p->c = SSL_new(cc);
    p->s = SSL_new(sc);
    p->c_in = BIO_new(BIO_s_mem());
    p->c_out = BIO_new(BIO_s_mem());
    p->s_in = BIO_new(BIO_s_mem());
    p->s_out = BIO_new(BIO_s_mem());
    SSL_set_bio(p->c, p->c_in, p->c_out);
    SSL_set_bio(p->s, p->s_in, p->s_out);
    SSL_set_tlsext_host_name(p->c, "serveur.example");
    p->tamper = NONE;
}

static void pair_free(struct pair *p)
{
    SSL_free(p->c);
    SSL_free(p->s);
}

static int handshake(struct pair *p)
{
    int cd = 0, sd = 0;
    for (int i = 0; i < 50 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(p->c);
            if (r == 1) cd = 1;
            else if (SSL_get_error(p->c, r) != SSL_ERROR_WANT_READ) {
                printf("  client failure %d\n", SSL_get_error(p->c, r));
                errors("client");
                pump(p, 0);
                r = SSL_accept(p->s);
                printf("  server then %d err %d\n", r, SSL_get_error(p->s, r));
                errors("server");
                return 0;
            }
        }
        pump(p, 0);
        if (!sd) {
            int r = SSL_accept(p->s);
            if (r == 1) sd = 1;
            else if (SSL_get_error(p->s, r) != SSL_ERROR_WANT_READ) {
                printf("  server failure %d\n", SSL_get_error(p->s, r));
                errors("server");
                pump(p, 0);
                r = SSL_connect(p->c);
                printf("  client then %d err %d\n", r, SSL_get_error(p->c, r));
                errors("client");
                return 0;
            }
        }
        pump(p, 0);
    }
    return cd && sd;
}

/* `len` bytes from `w` to `r`: record lengths, then what `r` reads. */
static void transfer(struct pair *p, SSL *w, SSL *r, int len)
{
    static unsigned char data[20000], got[20000];
    memset(data, 'x', sizeof data);
    int n = SSL_write(w, data, len);
    printf("  write %d\n", n);
    pump(p, 23);
    int total = 0;
    for (int i = 0; i < 100 && total < len; i++) {
        int k = SSL_read(r, got + total, (int)sizeof got - total);
        if (k <= 0) break;
        total += k;
    }
    printf("  read %d\n", total);
    errors("transfer");
}

static SSL_CTX *server_ctx(int version)
{
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(c, g_cert);
    SSL_CTX_use_PrivateKey(c, g_key);
    SSL_CTX_set_min_proto_version(c, version);
    SSL_CTX_set_max_proto_version(c, version);
    SSL_CTX_set_num_tickets(c, 0);
    return c;
}

static SSL_CTX *client_ctx(int version)
{
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(c, version);
    SSL_CTX_set_max_proto_version(c, version);
    return c;
}

static void run(int version, int code, int per_ssl, enum tamper tamper)
{
    printf("version %04x code %d per_ssl %d tamper %d\n", version, code, per_ssl, tamper);
    SSL_CTX *sc = server_ctx(version), *cc = client_ctx(version);
    if (!per_ssl)
        printf("  ctx set %d\n", SSL_CTX_set_tlsext_max_fragment_length(cc, (uint8_t)code));
    struct pair p;
    pair_new(&p, cc, sc);
    p.tamper = tamper;
    if (per_ssl)
        printf("  ssl set %d\n", SSL_set_tlsext_max_fragment_length(p.c, (uint8_t)code));
    int ok = handshake(&p);
    printf("  handshake %d\n", ok);
    if (ok) {
        printf("  client session %u server session %u\n",
               SSL_SESSION_get_max_fragment_length(SSL_get_session(p.c)),
               SSL_SESSION_get_max_fragment_length(SSL_get_session(p.s)));
        transfer(&p, p.c, p.s, 5000);
        transfer(&p, p.s, p.c, 5000);
    }
    pair_free(&p);
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
    ERR_clear_error();
}

int main(void)
{
    g_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    g_cert = make_cert(g_key);

    /* Setters: valid and invalid codes. */
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    const int codes[] = {0, 1, 2, 3, 4, 5, 255};
    for (size_t i = 0; i < sizeof codes / sizeof codes[0]; i++) {
        printf("ctx set %d -> %d\n", codes[i], SSL_CTX_set_tlsext_max_fragment_length(cc, (uint8_t)codes[i]));
        errors("ctx set");
    }
    SSL *s = SSL_new(cc);
    printf("ssl set 9 -> %d\n", SSL_set_tlsext_max_fragment_length(s, 9));
    errors("ssl set");
    printf("ssl set 2 -> %d\n", SSL_set_tlsext_max_fragment_length(s, 2));
    SSL_free(s);
    SSL_CTX_free(cc);
    SSL_SESSION *fresh = SSL_SESSION_new();
    printf("fresh session %u\n", SSL_SESSION_get_max_fragment_length(fresh));
    SSL_SESSION_free(fresh);

    const int versions[] = {TLS1_3_VERSION, TLS1_2_VERSION};
    for (int v = 0; v < 2; v++) {
        for (int code = 0; code <= 4; code++)
            run(versions[v], code, code % 2, NONE);
        /* Server receives an invalid code. */
        run(versions[v], 1, 0, CH_CODE_5);
    }
    /* TLS 1.2: server echoes another code (ServerHello in clear). */
    run(TLS1_2_VERSION, 1, 0, SH_CODE_OTHER);

    EVP_PKEY_free(g_key);
    X509_free(g_cert);
    return 0;
}
