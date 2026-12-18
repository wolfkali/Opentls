/*
 * libssl differential: TLS interface for an external QUIC stack
 * (SSL_set_quic_tls_cbs, SSL_set_quic_tls_transport_params,
 * SSL_set_quic_tls_early_data_enabled; decisions.md §1.21).
 *
 * An in-memory "QUIC stack" links a client and a server: CRYPTO data
 * travels at the sender's current send level and is only delivered once
 * the receive key of that level is installed. Compared: the order of the
 * send secrets and that of the receive secrets (their interleaving is
 * specific to each library and varies in OpenSSL depending on 0-RTT),
 * the peer parameters received before the 1-RTT secrets, the level of
 * the data received, the alerts, the agreement of the secrets on both
 * sides, the outcome of the handshake, resumption and 0-RTT.
 * Certificates generated at run time.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static X509 *make_cert(EVP_PKEY *key, const char *host)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 9);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)host, -1, -1, 0);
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

/* ------------------------------------------------------------------ */
/* In-memory QUIC stack                                                */
/* ------------------------------------------------------------------ */

#define MAXCHUNK 64
#define MAXEV 64

struct chunk {
    int level;
    size_t len;
    unsigned char *data;
};

struct side {
    const char *name;
    SSL *ssl;
    struct side *peer;
    int write_level, read_level;
    /* CRYPTO data received from the peer, in order. */
    struct chunk in[MAXCHUNK];
    int n_in;
    int lent; /* a lent record (recv_rcd without release) */
    /* Received secrets: [level][direction]. */
    unsigned char secret[4][2][64];
    size_t secret_len[4][2];
    /* Callback log (parameters, alerts, anomalies). */
    char ev[MAXEV][96];
    int n_ev;
    /* Secret levels, in order: send, receive. */
    char wl[16], rl[16];
    int params_seen, params_late;
    /* Parameters to set in got_transport_params (server). */
    const unsigned char *reply_params;
    size_t reply_len;
    int alert;
    int partial; /* crypto_send only consumes part at a time */
};

static void ev(struct side *s, const char *fmt, int a, int b)
{
    if (s->n_ev < MAXEV)
        snprintf(s->ev[s->n_ev++], sizeof s->ev[0], fmt, a, b);
}

static int cb_send(SSL *ssl, const unsigned char *buf, size_t len, size_t *consumed, void *arg)
{
    struct side *s = arg;
    struct side *p = s->peer;
    (void)ssl;
    size_t n = s->partial && len > 100 ? 100 : len;
    /* Concatenates with the previous chunk of the same level (if it is
     * not lent). */
    struct chunk *last = p->n_in > 0 && !(p->lent && p->n_in == 1) ? &p->in[p->n_in - 1] : NULL;
    if (last != NULL && last->level == s->write_level) {
        last->data = realloc(last->data, last->len + n);
        memcpy(last->data + last->len, buf, n);
        last->len += n;
    } else {
        if (p->n_in == MAXCHUNK)
            return 0;
        struct chunk *c = &p->in[p->n_in++];
        c->level = s->write_level;
        c->len = n;
        c->data = malloc(n);
        memcpy(c->data, buf, n);
    }
    *consumed = n;
    return 1;
}

static int cb_recv(SSL *ssl, const unsigned char **buf, size_t *bytes, void *arg)
{
    struct side *s = arg;
    (void)ssl;
    if (s->lent) {
        ev(s, "recv_rcd without release", 0, 0);
        return 0;
    }
    *buf = NULL;
    *bytes = 0;
    if (s->n_in > 0 && s->in[0].level <= s->read_level) {
        if (s->in[0].level != s->read_level)
            ev(s, "data of level %d read at level %d", s->in[0].level, s->read_level);
        *buf = s->in[0].data;
        *bytes = s->in[0].len;
        s->lent = 1;
    }
    return 1;
}

static int cb_release(SSL *ssl, size_t bytes, void *arg)
{
    struct side *s = arg;
    (void)ssl;
    if (!s->lent || s->n_in == 0 || bytes != s->in[0].len) {
        ev(s, "inconsistent release", 0, 0);
        return 0;
    }
    free(s->in[0].data);
    memmove(&s->in[0], &s->in[1], (size_t)(s->n_in - 1) * sizeof s->in[0]);
    s->n_in--;
    s->lent = 0;
    return 1;
}

static int cb_secret(SSL *ssl, uint32_t level, int dir, const unsigned char *secret,
                     size_t len, void *arg)
{
    struct side *s = arg;
    (void)ssl;
    if (level > 3 || dir < 0 || dir > 1 || len > 64)
        return 0;
    char *l = dir ? s->wl : s->rl;
    size_t n = strlen(l);
    if (n + 1 < sizeof s->wl) {
        l[n] = (char)('0' + level);
        l[n + 1] = 0;
    }
    if (level == 3 && !s->params_seen)
        s->params_late = 1;
    memcpy(s->secret[level][dir], secret, len);
    s->secret_len[level][dir] = len;
    if (dir == 1 && level != 1)
        s->write_level = (int)level;
    if (dir == 0 && level != 1)
        s->read_level = (int)level;
    return 1;
}

static int cb_params(SSL *ssl, const unsigned char *p, size_t len, void *arg)
{
    struct side *s = arg;
    char hex[64] = {0};
    for (size_t i = 0; i < len && i < 20; i++)
        snprintf(hex + 2 * i, 3, "%02x", p[i]);
    if (s->n_ev < MAXEV)
        snprintf(s->ev[s->n_ev++], sizeof s->ev[0], "peer parameters %s", hex);
    s->params_seen = 1;
    if (s->reply_params != NULL)
        return SSL_set_quic_tls_transport_params(ssl, s->reply_params, s->reply_len);
    return 1;
}

static int cb_alert(SSL *ssl, unsigned char code, void *arg)
{
    struct side *s = arg;
    (void)ssl;
    ev(s, "alert %d", code, 0);
    s->alert = code;
    return 1;
}

static const OSSL_DISPATCH qtdis[] = {
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))cb_send},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD, (void (*)(void))cb_recv},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD, (void (*)(void))cb_release},
    {OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))cb_secret},
    {OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))cb_params},
    {OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))cb_alert},
    {0, NULL},
};

static const unsigned char CTP[] = {0x01, 0x04, 0x80, 0x00, 0x75, 0x30};
static const unsigned char STP[] = {0x03, 0x02, 0x45, 0xc0};

static void side_init(struct side *s, const char *name, SSL *ssl, struct side *peer)
{
    memset(s, 0, sizeof *s);
    s->name = name;
    s->ssl = ssl;
    s->peer = peer;
}

/* SSL_free first: it gives back the lent record, if any. The QUIC
 * stack closes the connection itself (CONNECTION_CLOSE): signalled by
 * SSL_set_shutdown, so that the session stays resumable. */
static void side_free(struct side *s)
{
    if (SSL_is_init_finished(s->ssl))
        SSL_set_shutdown(s->ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
    SSL_free(s->ssl);
    for (int i = 0; i < s->n_in; i++)
        free(s->in[i].data);
}

/* Waiting on the QUIC stack (read, or partial send). */
static int waiting(SSL *ssl, int r)
{
    int e = SSL_get_error(ssl, r);
    return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE;
}

static void report(struct side *s)
{
    printf("  %s secrets send [%s] receive [%s]%s\n", s->name, s->wl, s->rl,
           s->params_late ? "; parameters AFTER 1-RTT" : "");
    for (int i = 0; i < s->n_ev; i++)
        printf("  %s %s\n", s->name, s->ev[i]);
    s->n_ev = 0;
}

/* Send secrets of `a` = receive secrets of `b`. */
static void compare(struct side *a, struct side *b)
{
    for (int l = 1; l <= 3; l++) {
        if (a->secret_len[l][1] == 0)
            continue;
        if (b->secret_len[l][0] == 0) {
            printf("  secret %s→%s level %d: not installed at %s\n", a->name, b->name, l,
                   b->name);
            continue;
        }
        int same = a->secret_len[l][1] == b->secret_len[l][0]
                   && memcmp(a->secret[l][1], b->secret[l][0], a->secret_len[l][1]) == 0;
        printf("  secret %s→%s level %d: %s (%zu bytes)\n", a->name, b->name, l,
               same ? "matching" : "DIFFERENT", a->secret_len[l][1]);
    }
}

/* Advances both sides until stable; returns 1 if both have finished. */
static int pump(struct side *c, struct side *s, int *rc, int *rs)
{
    int cd = 0, sd = 0;
    *rc = *rs = -1;
    for (int i = 0; i < 100 && !(cd && sd); i++) {
        if (!cd) {
            *rc = SSL_do_handshake(c->ssl);
            if (*rc == 1)
                cd = 1;
            else if (!waiting(c->ssl, *rc))
                break;
        }
        if (!sd) {
            *rs = SSL_do_handshake(s->ssl);
            if (*rs == 1)
                sd = 1;
            else if (!waiting(s->ssl, *rs))
                break;
        }
    }
    return cd && sd;
}

static SSL_CTX *server_ctx(EVP_PKEY *key, X509 *cert)
{
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, cert);
    SSL_CTX_use_PrivateKey(sc, key);
    return sc;
}

static int alpn_h3(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                   const unsigned char *in, unsigned int inlen, void *arg)
{
    (void)ssl;
    (void)arg;
    for (unsigned int i = 0; i < inlen; i += 1u + in[i]) {
        if (in[i] == 2 && i + 3 <= inlen && memcmp(in + i + 1, "h3", 2) == 0) {
            *out = in + i + 1;
            *outlen = 2;
            return SSL_TLSEXT_ERR_OK;
        }
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

struct conn {
    struct side c, s;
};

static void setup(struct conn *k, SSL_CTX *cc, SSL_CTX *sc, const char *alpn, int server_reply)
{
    SSL *c = SSL_new(cc);
    SSL *s = SSL_new(sc);
    side_init(&k->c, "C", c, &k->s);
    side_init(&k->s, "S", s, &k->c);
    printf("  cbs %d %d", SSL_set_quic_tls_cbs(c, qtdis, &k->c),
           SSL_set_quic_tls_cbs(s, qtdis, &k->s));
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    SSL_set_tlsext_host_name(c, "quic.example");
    SSL_set1_dnsname(c, "quic.example");
    SSL_set_alpn_protos(c, (const unsigned char *)alpn, (unsigned int)strlen(alpn));
    printf(" params C %d", SSL_set_quic_tls_transport_params(c, CTP, sizeof CTP));
    if (server_reply) {
        k->s.reply_params = STP;
        k->s.reply_len = sizeof STP;
        printf("\n");
    } else {
        printf(" S %d\n", SSL_set_quic_tls_transport_params(s, STP, sizeof STP));
    }
}

static void post_handshake(struct conn *k);

static void outcome(struct conn *k, int ok, int rc, int rs)
{
    int ec = SSL_get_error(k->c.ssl, rc), es = SSL_get_error(k->s.ssl, rs);
    if (ok)
        post_handshake(k);
    report(&k->c);
    report(&k->s);
    printf("  end %d: C %d err %d, S %d err %d\n", ok, rc, ec, rs, es);
    if (ok) {
        printf("  remaining C %d S %d\n", k->c.n_in, k->s.n_in);
        compare(&k->c, &k->s);
        compare(&k->s, &k->c);
        const unsigned char *a;
        unsigned int al;
        SSL_get0_alpn_selected(k->c.ssl, &a, &al);
        printf("  version %s ALPN %.*s resumption %d\n", SSL_get_version(k->c.ssl), (int)al, a,
               SSL_session_reused(k->c.ssl));
    }
    unsigned long e;
    while ((e = ERR_get_error()) != 0)
        printf("  error lib %d\n", ERR_GET_LIB(e));
}

/* CRYPTO data after the handshake (tickets; client Finished for an
 * OpenSSL server that accepts 0-RTT, whose SSL_do_handshake returns 1 as
 * soon as its own flight is sent): read on both sides. */
static void post_handshake(struct conn *k)
{
    size_t n = 0;
    unsigned char b[1];
    int r = 0, q = 0;
    for (int i = 0; i < 4; i++) {
        r = SSL_read_ex(k->c.ssl, b, 0, &n);
        q = SSL_read_ex(k->s.ssl, b, 0, &n);
    }
    printf("  read after handshake C %d err %d S %d err %d\n", r,
           SSL_get_error(k->c.ssl, r), q, SSL_get_error(k->s.ssl, q));
    ERR_clear_error();
}

int main(void)
{
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = make_cert(key, "quic.example");
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), cert);
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
    SSL_CTX *sc = server_ctx(key, cert);
    SSL_CTX_set_alpn_select_cb(sc, alpn_h3, NULL);
    struct conn k;
    int rc, rs, ok;

    printf("handshake, server parameters set in advance\n");
    setup(&k, cc, sc, "\x02h3", 0);
    ok = pump(&k.c, &k.s, &rc, &rs);
    outcome(&k, ok, rc, rs);
    printf("  write %d\n", SSL_write(k.c.ssl, "x", 1));
    ERR_clear_error();
    side_free(&k.c);
    side_free(&k.s);

    printf("server parameters set in got_transport_params, sending in chunks\n");
    setup(&k, cc, sc, "\x02h3", 1);
    k.c.partial = k.s.partial = 1;
    ok = pump(&k.c, &k.s, &rc, &rs);
    outcome(&k, ok, rc, rs);
    side_free(&k.c);
    side_free(&k.s);

    printf("ALPN refused\n");
    setup(&k, cc, sc, "\x02h2", 0);
    ok = pump(&k.c, &k.s, &rc, &rs);
    outcome(&k, ok, rc, rs);
    side_free(&k.c);
    side_free(&k.s);

    printf("certificate refused by the client\n");
    SSL_CTX *cc2 = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(cc2, SSL_VERIFY_PEER, NULL);
    setup(&k, cc2, sc, "\x02h3", 0);
    ok = pump(&k.c, &k.s, &rc, &rs);
    outcome(&k, ok, rc, rs);
    side_free(&k.c);
    side_free(&k.s);
    SSL_CTX_free(cc2);

    printf("resumption and 0-RTT\n");
    SSL_SESSION *sess = NULL;
    /* The refusal of 0-RTT (reused ticket, server without 0-RTT) is not
     * compared: OpenSSL then also refuses the resumption, OpenTLS resumes
     * without 0-RTT (RFC 8446 §4.2.10); covered by tests/early_data.rs. */
    for (int round = 0; round < 2; round++) {
        setup(&k, cc, sc, "\x02h3", 0);
        if (sess != NULL)
            printf("  session set %d\n", SSL_set_session(k.c.ssl, sess));
        /* Client: only with a session that allows it. */
        printf("  0-RTT %d %d\n", SSL_set_quic_tls_early_data_enabled(k.c.ssl, 1),
               SSL_set_quic_tls_early_data_enabled(k.s.ssl, 1));
        ok = pump(&k.c, &k.s, &rc, &rs);
        outcome(&k, ok, rc, rs);
        printf("  early data C %d S %d\n", SSL_get_early_data_status(k.c.ssl),
               SSL_get_early_data_status(k.s.ssl));
        if (round == 0) {
            sess = SSL_get1_session(k.c.ssl);
            printf("  session %d max_early_data %u\n", sess != NULL,
                   sess ? SSL_SESSION_get_max_early_data(sess) : 0);
        }
        side_free(&k.c);
        side_free(&k.s);
    }
    SSL_SESSION_free(sess);

    printf("refused calls\n");
    SSL *t = SSL_new(cc);
    printf("  params too long %d\n", SSL_set_quic_tls_transport_params(t, CTP, 70000));
    ERR_clear_error();
    SSL_free(t);

    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(cert);
    EVP_PKEY_free(key);
    return 0;
}
