/*
 * libssl differential: Certificate Transparency (RFC 6962).
 *
 * Test logs (P-256 keys generated at run time, no key in the repository),
 * CA and server certificate generated here; SCTs signed here: one embedded
 * in the certificate (precertificate SCT), others sent by the in-process
 * server through serverinfo (TLS extension 18). Printed: CTLOG_STORE
 * loading results, log lookups, setter results and errors, handshake
 * outcomes under the permissive / strict / custom callbacks with
 * SSL_VERIFY_PEER, SSL_get_verify_result, and for each peer SCT its source,
 * entry type, version, log, timestamp and validation status. Only
 * deterministic properties (no key or signature bytes).
 *
 * Not covered: a refusal under SSL_VERIFY_NONE (OpenSSL sends a
 * handshake_failure alert yet completes the handshake on its side;
 * OpenTLS completes without the alert, documented deviation).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/bio.h>
#include <openssl/ct.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#define TS_BASE 1700000000000ULL

static EVP_PKEY *g_ca_key, *g_leaf_key, *g_log[3];
static X509 *g_ca, *g_leaf, *g_leaf_plain;
static unsigned char g_log_id[3][32];
static char g_conf[64];

static void errors(const char *who)
{
    unsigned long e;
    while ((e = ERR_get_error()) != 0) {
        printf("  %s error lib %d reason %d\n", who, ERR_GET_LIB(e), ERR_GET_REASON(e));
    }
}

/* Base64 (no line breaks) of `n` bytes into `out`. */
static void b64(const unsigned char *in, int n, unsigned char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (int i = 0; i < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < n) v |= (unsigned)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = (unsigned char)t[(v >> 18) & 63];
        out[o++] = (unsigned char)t[(v >> 12) & 63];
        out[o++] = i + 1 < n ? (unsigned char)t[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? (unsigned char)t[v & 63] : '=';
    }
    out[o] = 0;
}

static int spki(EVP_PKEY *k, unsigned char **out)
{
    *out = NULL;
    return i2d_PUBKEY(k, out);
}

static void sha256(const unsigned char *d, size_t n, unsigned char *out)
{
    unsigned int l = 32;
    EVP_Digest(d, n, out, &l, EVP_sha256(), NULL);
}

static X509_NAME *name(const char *cn)
{
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    return n;
}

static void add_conf_ext(X509 *c, X509 *issuer, int nid, const char *value)
{
    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, issuer, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
}

static X509 *make_ca(void)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 1);
    X509_gmtime_adj(X509_getm_notBefore(c), -3600);
    X509_gmtime_adj(X509_getm_notAfter(c), 86400);
    X509_NAME *n = name("CT test CA");
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, g_ca_key);
    add_conf_ext(c, c, NID_basic_constraints, "critical,CA:TRUE");
    add_conf_ext(c, c, NID_key_usage, "critical,keyCertSign,cRLSign");
    X509_sign(c, g_ca_key, EVP_sha256());
    return c;
}

static X509 *make_leaf(void)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 2);
    X509_gmtime_adj(X509_getm_notBefore(c), -3600);
    X509_gmtime_adj(X509_getm_notAfter(c), 86400);
    X509_NAME *n = name("serveur");
    X509_set_subject_name(c, n);
    X509_NAME_free(n);
    X509_set_issuer_name(c, X509_get_subject_name(g_ca));
    X509_set_pubkey(c, g_leaf_key);
    add_conf_ext(c, g_ca, NID_basic_constraints, "CA:FALSE");
    add_conf_ext(c, g_ca, NID_subject_alt_name, "DNS:serveur.example");
    X509_sign(c, g_ca_key, EVP_sha256());
    return c;
}

/* Serialized v1 SCT of log `log` over `entry` (x509: certificate DER;
 * precert: TBS, with the issuer key hash), into `out`; returns its length. */
static size_t make_sct(int log, int precert, const unsigned char *entry, size_t elen,
                       uint64_t ts, unsigned char *out)
{
    unsigned char *tbs = malloc(elen + 64), *p = tbs;
    *p++ = 0; /* v1 */
    *p++ = 0; /* certificate_timestamp */
    for (int i = 7; i >= 0; i--) *p++ = (unsigned char)(ts >> (8 * i));
    *p++ = 0;
    *p++ = (unsigned char)precert;
    if (precert) {
        unsigned char *k;
        int kl = spki(g_ca_key, &k);
        sha256(k, (size_t)kl, p);
        OPENSSL_free(k);
        p += 32;
    }
    *p++ = (unsigned char)(elen >> 16);
    *p++ = (unsigned char)(elen >> 8);
    *p++ = (unsigned char)elen;
    memcpy(p, entry, elen);
    p += elen;
    *p++ = 0;
    *p++ = 0; /* no extensions */
    unsigned char sig[128];
    size_t sl = sizeof sig;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, g_log[log]);
    EVP_DigestSign(md, sig, &sl, tbs, (size_t)(p - tbs));
    EVP_MD_CTX_free(md);
    free(tbs);
    unsigned char *o = out;
    *o++ = 0;
    memcpy(o, g_log_id[log], 32);
    o += 32;
    for (int i = 7; i >= 0; i--) *o++ = (unsigned char)(ts >> (8 * i));
    *o++ = 0;
    *o++ = 0;
    *o++ = 4; /* sha256 */
    *o++ = 3; /* ecdsa */
    *o++ = (unsigned char)(sl >> 8);
    *o++ = (unsigned char)sl;
    memcpy(o, sig, sl);
    o += sl;
    return (size_t)(o - out);
}

/* Appends `sct` (length-prefixed) to the list body `list` of length *n. */
static void list_add(unsigned char *list, size_t *n, const unsigned char *sct, size_t sl)
{
    list[2 + *n] = (unsigned char)(sl >> 8);
    list[3 + *n] = (unsigned char)sl;
    memcpy(list + 4 + *n, sct, sl);
    *n += 2 + sl;
    list[0] = (unsigned char)(*n >> 8);
    list[1] = (unsigned char)*n;
}

/* TBSCertificate of a DER certificate. */
static size_t tbs_of(const unsigned char *der, const unsigned char **tbs)
{
    size_t p = 1;
    p += (der[p] & 0x80) ? 1 + (der[p] & 0x7f) : 1; /* outer header */
    const unsigned char *t = der + p;
    size_t h = 1, len;
    if (t[1] & 0x80) {
        int nb = t[1] & 0x7f;
        len = 0;
        for (int i = 0; i < nb; i++) len = len << 8 | t[2 + i];
        h = 2 + (size_t)nb;
    } else {
        len = t[1];
        h = 2;
    }
    *tbs = t;
    return h + len;
}

/* Leaf with an embedded precertificate SCT from log 1. */
static X509 *embed_sct(void)
{
    X509 *c = make_leaf();
    unsigned char *der = NULL;
    i2d_X509(c, &der);
    const unsigned char *tbs;
    size_t tl = tbs_of(der, &tbs);
    unsigned char sct[256], list[600];
    size_t n = 0;
    size_t sl = make_sct(1, 1, tbs, tl, TS_BASE + 1, sct);
    list_add(list, &n, sct, sl);
    OPENSSL_free(der);
    unsigned char wrapped[700];
    wrapped[0] = 4;
    wrapped[1] = (unsigned char)(n + 2);
    memcpy(wrapped + 2, list, n + 2);
    ASN1_OCTET_STRING *os = ASN1_OCTET_STRING_new();
    ASN1_OCTET_STRING_set(os, wrapped, (int)(n + 4));
    X509_EXTENSION *e = X509_EXTENSION_create_by_NID(NULL, NID_ct_precert_scts, 0, os);
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    ASN1_OCTET_STRING_free(os);
    X509_sign(c, g_ca_key, EVP_sha256());
    return c;
}

/* serverinfo (version `v`) carrying TLS SCTs over `leaf` from `logs`. */
static size_t serverinfo(X509 *leaf, int v, const int *logs, int nlogs, unsigned char *out)
{
    unsigned char *der = NULL;
    int dl = i2d_X509(leaf, &der);
    unsigned char list[1200];
    size_t n = 0;
    for (int i = 0; i < nlogs; i++) {
        unsigned char sct[256];
        size_t sl = make_sct(logs[i], 0, der, (size_t)dl, TS_BASE + 10 + (uint64_t)i, sct);
        list_add(list, &n, sct, sl);
    }
    OPENSSL_free(der);
    size_t o = 0;
    if (v == SSL_SERVERINFOV2) {
        unsigned ctx = SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_2_SERVER_HELLO | SSL_EXT_TLS1_3_CERTIFICATE;
        out[o++] = (unsigned char)(ctx >> 24);
        out[o++] = (unsigned char)(ctx >> 16);
        out[o++] = (unsigned char)(ctx >> 8);
        out[o++] = (unsigned char)ctx;
    }
    out[o++] = 0;
    out[o++] = 18;
    out[o++] = (unsigned char)((n + 2) >> 8);
    out[o++] = (unsigned char)(n + 2);
    memcpy(out + o, list, n + 2);
    return o + n + 2;
}

/* Writes a log list file with the logs `logs` plus, if `bad`, a broken one. */
static void write_conf(const int *logs, int nlogs, int bad)
{
    FILE *f = fopen(g_conf, "w");
    fprintf(f, "enabled_logs = ");
    for (int i = 0; i < nlogs; i++) fprintf(f, "%slog%d", i ? "," : "", logs[i]);
    if (bad) fprintf(f, ",broken");
    fprintf(f, "\n");
    for (int i = 0; i < nlogs; i++) {
        unsigned char *k, b64s[256];
        int kl = spki(g_log[logs[i]], &k);
        b64(k, kl, b64s);
        OPENSSL_free(k);
        fprintf(f, "\n[log%d]\ndescription = Test log %d\nkey = %s\n", logs[i], logs[i], b64s);
    }
    if (bad) fprintf(f, "\n[broken]\ndescription = no key\n");
    fclose(f);
}

static int which_log(const unsigned char *id, size_t n)
{
    for (int i = 0; i < 3; i++)
        if (n == 32 && memcmp(id, g_log_id[i], 32) == 0) return i;
    return -1;
}

static void print_scts(const STACK_OF(SCT) *scts, const char *who)
{
    if (scts == NULL) {
        printf("  %s: no SCT stack\n", who);
        return;
    }
    printf("  %s: %d SCT(s)\n", who, sk_SCT_num(scts));
    for (int i = 0; i < sk_SCT_num(scts); i++) {
        const SCT *s = sk_SCT_value(scts, i);
        unsigned char *id, *sig;
        size_t n = SCT_get0_log_id(s, &id);
        size_t sl = SCT_get0_signature(s, &sig);
        printf("    #%d source %d entry %d version %d log %d ts +%llu sig %s nid %d status %d (%s)\n", i,
               (int)SCT_get_source(s), (int)SCT_get_log_entry_type(s), (int)SCT_get_version(s),
               which_log(id, n), (unsigned long long)(SCT_get_timestamp(s) - TS_BASE),
               sl > 0 ? "yes" : "no", SCT_get_signature_nid(s), (int)SCT_get_validation_status(s),
               SCT_validation_status_string(s));
    }
}

static int g_cb_ret;
static int custom_cb(const CT_POLICY_EVAL_CTX *ctx, const STACK_OF(SCT) *scts, void *arg)
{
    SSL *ssl = arg;
    X509 *peer = SSL_get0_peer_certificate(ssl);
    printf("  callback: cert %s issuer %s store %s time %s\n",
           CT_POLICY_EVAL_CTX_get0_cert(ctx) != NULL && peer != NULL
                   && X509_cmp(CT_POLICY_EVAL_CTX_get0_cert(ctx), peer) == 0 ? "peer" : "other",
           CT_POLICY_EVAL_CTX_get0_issuer(ctx) != NULL
                   && X509_cmp(CT_POLICY_EVAL_CTX_get0_issuer(ctx), g_ca) == 0 ? "ca" : "other",
           CT_POLICY_EVAL_CTX_get0_log_store(ctx) != NULL ? "set" : "null",
           CT_POLICY_EVAL_CTX_get_time(ctx) > TS_BASE ? "now" : "old");
    print_scts(scts, "callback");
    return g_cb_ret;
}

struct pair {
    SSL *c, *s;
    BIO *c_in, *c_out, *s_in, *s_out;
};

static void move(BIO *from, BIO *to)
{
    unsigned char buf[65536];
    int n = BIO_read(from, buf, sizeof buf);
    if (n > 0) BIO_write(to, buf, n);
}

static void pump(struct pair *p)
{
    move(p->c_out, p->s_in);
    move(p->s_out, p->c_in);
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
                pump(p);
                r = SSL_accept(p->s);
                printf("  server then %d\n", r);
                errors("server");
                return 0;
            }
        }
        pump(p);
        if (!sd) {
            int r = SSL_accept(p->s);
            if (r == 1) sd = 1;
            else if (SSL_get_error(p->s, r) != SSL_ERROR_WANT_READ) {
                printf("  server failure %d\n", SSL_get_error(p->s, r));
                errors("server");
                return 0;
            }
        }
        pump(p);
    }
    return cd && sd;
}

enum mode { PERMISSIVE, STRICT, CUSTOM, NONE };

/* One handshake: server with `leaf` and serverinfo `si`; client with the
 * logs `logs` (file) and the CT mode `mode`. */
static void run(const char *title, int version, X509 *leaf, const unsigned char *si, size_t sil,
                int si_version, const int *logs, int nlogs, enum mode mode, int verify)
{
    printf("%s (TLS %s, %s)\n", title, version == TLS1_3_VERSION ? "1.3" : "1.2",
           verify == SSL_VERIFY_PEER ? "verify peer" : "verify none");
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(sc, version);
    SSL_CTX_set_max_proto_version(sc, version);
    SSL_CTX_use_certificate(sc, leaf);
    SSL_CTX_use_PrivateKey(sc, g_leaf_key);
    if (si != NULL) printf("  serverinfo %d\n", SSL_CTX_use_serverinfo_ex(sc, (unsigned)si_version, si, sil));
    errors("serverinfo");
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(cc, version);
    SSL_CTX_set_max_proto_version(cc, version);
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), g_ca);
    SSL_CTX_set_verify(cc, verify, NULL);
    if (logs != NULL) {
        write_conf(logs, nlogs, 0);
        printf("  log file %d\n", SSL_CTX_set_ctlog_list_file(cc, g_conf));
    }
    struct pair p;
    p.c = SSL_new(cc);
    p.s = SSL_new(sc);
    if (mode == PERMISSIVE) printf("  enable %d\n", SSL_enable_ct(p.c, SSL_CT_VALIDATION_PERMISSIVE));
    if (mode == STRICT) printf("  enable %d\n", SSL_enable_ct(p.c, SSL_CT_VALIDATION_STRICT));
    if (mode == CUSTOM) printf("  callback set %d\n", SSL_set_ct_validation_callback(p.c, custom_cb, p.c));
    printf("  enabled %d\n", SSL_ct_is_enabled(p.c));
    p.c_in = BIO_new(BIO_s_mem());
    p.c_out = BIO_new(BIO_s_mem());
    p.s_in = BIO_new(BIO_s_mem());
    p.s_out = BIO_new(BIO_s_mem());
    SSL_set_bio(p.c, p.c_in, p.c_out);
    SSL_set_bio(p.s, p.s_in, p.s_out);
    SSL_set_tlsext_host_name(p.c, "serveur.example");
    SSL_set1_dnsname(p.c, "serveur.example");
    int ok = handshake(&p);
    printf("  handshake %s verify %ld\n", ok ? "ok" : "failed", SSL_get_verify_result(p.c));
    if (mode != NONE) print_scts(SSL_get0_peer_scts(p.c), "peer");
    errors("end");
    SSL_free(p.c);
    SSL_free(p.s);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
}

static void store_api(void)
{
    printf("CTLOG_STORE\n");
    CTLOG_STORE *st = CTLOG_STORE_new();
    int l01[] = {0, 1};
    write_conf(l01, 2, 1);
    printf("  load with broken entry %d\n", CTLOG_STORE_load_file(st, g_conf));
    errors("load");
    for (int i = 0; i < 3; i++) {
        const CTLOG *l = CTLOG_STORE_get0_log_by_id(st, g_log_id[i], 32);
        printf("  log %d: %s\n", i, l ? CTLOG_get0_name(l) : "absent");
        if (l) {
            const uint8_t *id;
            size_t n;
            CTLOG_get0_log_id(l, &id, &n);
            printf("    id len %zu match %d key %s\n", n, which_log(id, n), CTLOG_get0_public_key(l) ? "set" : "null");
        }
    }
    printf("  short id %s\n", CTLOG_STORE_get0_log_by_id(st, g_log_id[0], 31) ? "found" : "absent");
    CTLOG_STORE_free(st);
    st = CTLOG_STORE_new();
    int l2[] = {2};
    write_conf(l2, 1, 0);
    printf("  load %d\n", CTLOG_STORE_load_file(st, g_conf));
    printf("  log 2: %s\n", CTLOG_STORE_get0_log_by_id(st, g_log_id[2], 32) ? "found" : "absent");
    printf("  missing file %d\n", CTLOG_STORE_load_file(st, "/nonexistent/ct_log_list.cnf"));
    errors("missing");
    FILE *f = fopen(g_conf, "w");
    fprintf(f, "[x]\nkey = y\n");
    fclose(f);
    printf("  no enabled_logs %d\n", CTLOG_STORE_load_file(st, g_conf));
    errors("no enabled_logs");
    CTLOG_STORE_free(st);

    unsigned char *k, b64s[256];
    int kl = spki(g_log[0], &k);
    b64(k, kl, b64s);
    OPENSSL_free(k);
    CTLOG *log = NULL;
    printf("  from base64 %d\n", CTLOG_new_from_base64(&log, (char *)b64s, "b64 log"));
    if (log) {
        const uint8_t *id;
        size_t n;
        CTLOG_get0_log_id(log, &id, &n);
        printf("    name %s match %d\n", CTLOG_get0_name(log), which_log(id, n));
        CTLOG_free(log);
    }
    log = NULL;
    printf("  bad base64 %d\n", CTLOG_new_from_base64(&log, "!!!!", "bad"));
    errors("bad base64");

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    printf("  ctx store %s enabled %d\n", SSL_CTX_get0_ctlog_store(ctx) ? "set" : "null", SSL_CTX_ct_is_enabled(ctx));
    printf("  invalid mode %d\n", SSL_CTX_enable_ct(ctx, 7));
    errors("invalid mode");
    printf("  ctx enable %d enabled %d\n", SSL_CTX_enable_ct(ctx, SSL_CT_VALIDATION_STRICT), SSL_CTX_ct_is_enabled(ctx));
    printf("  ctx disable %d enabled %d\n", SSL_CTX_set_ct_validation_callback(ctx, NULL, NULL), SSL_CTX_ct_is_enabled(ctx));
    SSL_CTX_set0_ctlog_store(ctx, CTLOG_STORE_new());
    printf("  ctx store %s\n", SSL_CTX_get0_ctlog_store(ctx) ? "set" : "null");
    SSL *ssl = SSL_new(ctx);
    printf("  scts before handshake %s\n", SSL_get0_peer_scts(ssl) ? "stack" : "null");
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    CT_POLICY_EVAL_CTX *pc = CT_POLICY_EVAL_CTX_new();
    printf("  policy ctx cert %s issuer %s store %s\n", CT_POLICY_EVAL_CTX_get0_cert(pc) ? "set" : "null",
           CT_POLICY_EVAL_CTX_get0_issuer(pc) ? "set" : "null",
           CT_POLICY_EVAL_CTX_get0_log_store(pc) ? "set" : "null");
    printf("  set1 cert %d issuer %d\n", CT_POLICY_EVAL_CTX_set1_cert(pc, g_leaf_plain),
           CT_POLICY_EVAL_CTX_set1_issuer(pc, g_ca));
    printf("  same cert %d\n", CT_POLICY_EVAL_CTX_get0_cert(pc) == g_leaf_plain);
    CT_POLICY_EVAL_CTX_set_time(pc, 1234);
    printf("  time %llu\n", (unsigned long long)CT_POLICY_EVAL_CTX_get_time(pc));
    CT_POLICY_EVAL_CTX_free(pc);
    errors("store api");
}

int main(void)
{
    g_ca_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    g_leaf_key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    for (int i = 0; i < 3; i++) {
        g_log[i] = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
        unsigned char *k;
        int kl = spki(g_log[i], &k);
        sha256(k, (size_t)kl, g_log_id[i]);
        OPENSSL_free(k);
    }
    snprintf(g_conf, sizeof g_conf, "/tmp/opentls_ct_%ld.cnf", (long)getpid());
    g_ca = make_ca();
    g_leaf_plain = make_leaf();
    g_leaf = embed_sct();

    store_api();

    unsigned char si[2000];
    int from02[] = {0, 2};
    int from0[] = {0};
    int logs01[] = {0, 1};
    int logs2[] = {2};
    int versions[] = {TLS1_3_VERSION, TLS1_2_VERSION};
    for (int v = 0; v < 2; v++) {
        int ver = versions[v];
        size_t n = serverinfo(g_leaf, SSL_SERVERINFOV2, from02, 2, si);
        run("permissive, TLS + embedded SCTs", ver, g_leaf, si, n, SSL_SERVERINFOV2, logs01, 2, PERMISSIVE, SSL_VERIFY_PEER);
        run("strict, valid SCTs", ver, g_leaf, si, n, SSL_SERVERINFOV2, logs01, 2, STRICT, SSL_VERIFY_PEER);
        run("strict, unknown logs", ver, g_leaf_plain, NULL, 0, 0, logs2, 1, STRICT, SSL_VERIFY_PEER);
        run("strict, no log store", ver, g_leaf, si, n, SSL_SERVERINFOV2, NULL, 0, STRICT, SSL_VERIFY_PEER);
        g_cb_ret = 1;
        run("custom callback accepting", ver, g_leaf, si, n, SSL_SERVERINFOV2, logs01, 2, CUSTOM, SSL_VERIFY_PEER);
        g_cb_ret = 0;
        run("custom callback refusing", ver, g_leaf, si, n, SSL_SERVERINFOV2, logs01, 2, CUSTOM, SSL_VERIFY_PEER);
        run("no CT on the client", ver, g_leaf, si, n, SSL_SERVERINFOV2, NULL, 0, NONE, SSL_VERIFY_PEER);
        n = serverinfo(g_leaf_plain, SSL_SERVERINFOV1, from0, 1, si);
        run("serverinfo v1", ver, g_leaf_plain, si, n, SSL_SERVERINFOV1, logs01, 2, PERMISSIVE, SSL_VERIFY_PEER);
    }
    printf("bad serverinfo\n");
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, g_leaf_plain);
    SSL_CTX_use_PrivateKey(sc, g_leaf_key);
    unsigned char bad[] = {0, 18, 0, 9, 1};
    printf("  truncated %d\n", SSL_CTX_use_serverinfo_ex(sc, SSL_SERVERINFOV1, bad, sizeof bad));
    errors("truncated");
    printf("  null %d\n", SSL_CTX_use_serverinfo_ex(sc, SSL_SERVERINFOV2, NULL, 0));
    errors("null");
    SSL_CTX_free(sc);
    unlink(g_conf);
    return 0;
}
