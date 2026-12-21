/*
 * libssl differential (v1 targets, W1): server session cache as nginx,
 * Apache mod_ssl and lighttpd use it: new / get / remove callbacks,
 * internal cache (TLS 1.3 stateful tickets with SSL_OP_NO_TICKET, TLS 1.2
 * session identifiers), external cache (SSL_SESS_CACHE_NO_INTERNAL),
 * timeouts and expiry, SSL_CTX_remove_session, flush in SSL_CTX_free,
 * SSL_SESSION_* id / time / timeout / id_context / ticket_appdata.
 */
#include "libssl_v1w1_common.h"

static int n_new, n_get, n_remove;
static SSL_SESSION *kept[16];
static int n_kept;

static int new_cb(SSL *s, SSL_SESSION *sess)
{
    (void)s;
    unsigned int len;
    SSL_SESSION_get_id(sess, &len);
    n_new++;
    if (n_kept < 16) {
        kept[n_kept++] = sess; /* reference kept: return 1 */
        return 1;
    }
    return 0;
}

static SSL_SESSION *get_cb(SSL *s, const unsigned char *id, int len, int *copy)
{
    (void)s;
    n_get++;
    for (int i = 0; i < n_kept; i++) {
        unsigned int l;
        const unsigned char *k = SSL_SESSION_get_id(kept[i], &l);
        if ((int)l == len && memcmp(k, id, l) == 0) {
            *copy = 1;
            return kept[i];
        }
    }
    return NULL;
}

static void remove_cb(SSL_CTX *c, SSL_SESSION *sess)
{
    (void)c;
    (void)sess;
    n_remove++;
}

static void reset(void)
{
    for (int i = 0; i < n_kept; i++)
        SSL_SESSION_free(kept[i]);
    n_kept = n_new = n_get = n_remove = 0;
}

static SSL_CTX *cache_ctx(long mode, long opts)
{
    SSL_CTX *c = server_ctx();
    SSL_CTX_set_session_cache_mode(c, mode);
    SSL_CTX_set_options(c, opts);
    SSL_CTX_set_session_id_context(c, (const unsigned char *)"v1w1", 4);
    SSL_CTX_sess_set_new_cb(c, new_cb);
    SSL_CTX_sess_set_get_cb(c, get_cb);
    SSL_CTX_sess_set_remove_cb(c, remove_cb);
    return c;
}

static void report(const char *tag, SSL_CTX *sc)
{
    printf("  [%s] new %d get %d remove %d cached %ld\n", tag, n_new, n_get, n_remove,
           SSL_CTX_sess_number(sc));
}

static void defaults(void)
{
    printf("Defaults\n");
    SSL_CTX *c = server_ctx();
    printf("  timeout %ld set %ld now %ld\n", SSL_CTX_get_timeout(c), SSL_CTX_set_timeout(c, 300),
           SSL_CTX_get_timeout(c));
    printf("  cache size %ld set %ld now %ld number %ld\n", SSL_CTX_sess_get_cache_size(c),
           SSL_CTX_sess_set_cache_size(c, 10), SSL_CTX_sess_get_cache_size(c),
           SSL_CTX_sess_number(c));
    unsigned char long_ctx[40] = {0};
    printf("  sid_ctx 32 %d 33 %d\n", SSL_CTX_set_session_id_context(c, long_ctx, 32),
           SSL_CTX_set_session_id_context(c, long_ctx, 33));
    unsigned long e = ERR_get_error();
    printf("  error %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
    SSL_CTX_free(c);
}

static void session_fields(SSL_SESSION *sess)
{
    unsigned int len;
    SSL_SESSION_get_id(sess, &len);
    printf("  id %u timeout %ld time>0 %d time_ex==time %d\n", len, SSL_SESSION_get_timeout(sess),
           SSL_SESSION_get_time(sess) > 0,
           (long)SSL_SESSION_get_time_ex(sess) == SSL_SESSION_get_time(sess));
    unsigned char sid[40] = {1, 2, 3};
    printf("  set1_id_context 3 %d 33 %d\n", SSL_SESSION_set1_id_context(sess, sid, 3),
           SSL_SESSION_set1_id_context(sess, sid, 33));
    unsigned long e = ERR_get_error();
    printf("  error %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));
    printf("  set1_id_context back %d\n",
           SSL_SESSION_set1_id_context(sess, (const unsigned char *)"v1w1", 4));
    void *data = NULL;
    size_t dl = 9;
    printf("  appdata empty %d len %zu\n", SSL_SESSION_get0_ticket_appdata(sess, &data, &dl), dl);
    printf("  appdata set %d", SSL_SESSION_set1_ticket_appdata(sess, "vhost-a", 7));
    printf(" get %d", SSL_SESSION_get0_ticket_appdata(sess, &data, &dl));
    printf(" [%.*s]\n", (int)dl, (char *)data);
    printf("  compress_id %u\n", SSL_SESSION_get_compress_id(sess));
}

static void tls13_stateless(void)
{
    printf("TLS 1.3, stateless tickets, cache SERVER\n");
    SSL_CTX *cc = client_ctx(), *sc = cache_ctx(SSL_SESS_CACHE_SERVER, 0);
    SSL_SESSION *sess = NULL;
    connect_once(cc, sc, NULL, &sess);
    report("first", sc);
    if (n_kept > 0)
        session_fields(kept[0]);
    connect_once(cc, sc, sess, NULL);
    report("resumed", sc);
    SSL_SESSION_free(sess);
    SSL_CTX_free(sc);
    report("ctx freed", sc);
    SSL_CTX_free(cc);
    reset();
}

static void tls13_stateful(void)
{
    printf("TLS 1.3, stateful tickets (SSL_OP_NO_TICKET)\n");
    SSL_CTX *cc = client_ctx(), *sc = cache_ctx(SSL_SESS_CACHE_SERVER, SSL_OP_NO_TICKET);
    SSL_SESSION *sess = NULL;
    connect_once(cc, sc, NULL, &sess);
    report("first", sc);
    connect_once(cc, sc, sess, NULL);
    report("resumed", sc);
    SSL_SESSION_free(sess);

    /* Removed from the cache: no longer resumable. */
    connect_once(cc, sc, NULL, &sess);
    report("third", sc);
    if (n_kept > 0) {
        printf("  remove %d again %d\n", SSL_CTX_remove_session(sc, kept[n_kept - 1]),
               SSL_CTX_remove_session(sc, kept[n_kept - 1]));
    }
    report("removed", sc);
    SSL_SESSION_free(sess);

    /* Expired: timeout shortened, time moved back. */
    connect_once(cc, sc, NULL, &sess);
    if (n_kept > 0) {
        SSL_SESSION *k = kept[n_kept - 1];
        long t = SSL_SESSION_get_time(k);
        printf("  set_timeout %ld set_time %d\n", SSL_SESSION_set_timeout(k, 10),
               SSL_SESSION_set_time(k, t - 100) == t - 100);
    }
    printf("  expired:\n");
    connect_once(cc, sc, sess, NULL);
    report("after expiry", sc);
    SSL_SESSION_free(sess);
    SSL_CTX_free(sc);
    report("ctx freed", sc);
    SSL_CTX_free(cc);
    reset();
}

static void external_cache(void)
{
    printf("TLS 1.3 stateful, external cache only (NO_INTERNAL)\n");
    SSL_CTX *cc = client_ctx();
    SSL_CTX *sc = cache_ctx(SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL, SSL_OP_NO_TICKET);
    SSL_SESSION *sess = NULL;
    connect_once(cc, sc, NULL, &sess);
    report("first", sc);
    connect_once(cc, sc, sess, NULL);
    report("resumed", sc);
    SSL_SESSION_free(sess);
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
    reset();
}

static void tls12_session_id(void)
{
    printf("TLS 1.2, session identifiers (SSL_OP_NO_TICKET)\n");
    SSL_CTX *cc = client_ctx();
    SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
    SSL_CTX *sc = cache_ctx(SSL_SESS_CACHE_SERVER, SSL_OP_NO_TICKET);
    SSL_CTX_set_max_proto_version(sc, TLS1_2_VERSION);
    SSL_SESSION *sess = NULL;
    connect_once(cc, sc, NULL, &sess);
    report("first", sc);
    if (sess) {
        unsigned int len;
        SSL_SESSION_get_id(sess, &len);
        printf("  client id %u ticket %d\n", len, SSL_SESSION_has_ticket(sess));
    }
    connect_once(cc, sc, sess, NULL);
    report("resumed", sc);
    SSL_SESSION_free(sess);

    printf("TLS 1.2, tickets (no callback: empty identifier)\n");
    SSL_CTX_clear_options(sc, SSL_OP_NO_TICKET);
    connect_once(cc, sc, NULL, &sess);
    report("first", sc);
    connect_once(cc, sc, sess, NULL);
    report("resumed", sc);
    SSL_SESSION_free(sess);
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
    reset();
}

int main(void)
{
    defaults();
    tls13_stateless();
    tls13_stateful();
    external_cache();
    tls12_session_id();
    return 0;
}
