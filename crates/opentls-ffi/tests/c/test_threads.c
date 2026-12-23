/*
 * Thread safety of the C ABI (docs/specs/opentls-ffi.md section 12): N
 * threads run, at the same time, I/O-free handshakes on shared immutable
 * configurations (with an audit hook called concurrently), signatures and
 * sealing with their own keys, while one thread replaces a shared trust
 * store used by every client configuration. Each thread also checks that
 * its last error is its own (per-thread isolation). Run under ASan and
 * TSan by scripts/opentls-ffi-tests.sh --sanitize.
 */
#include "common.h"

#include <pthread.h>
#include <stdatomic.h>

#define THREADS 8
#define ROUNDS 2

static atomic_int thread_failures;
static atomic_int audit_calls;

/* Thread-safe CHECK variants (common.h's counter is not atomic). */
#define T_CHECK(cond)                                                     \
    do {                                                                  \
        if (!(cond)) {                                                    \
            fprintf(stderr, "%s:%d: CHECK failed: %s (last error: %s)\n", \
                    __FILE__, __LINE__, #cond, otls_last_error_message()); \
            atomic_fetch_add(&thread_failures, 1);                        \
        }                                                                 \
    } while (0)
#define T_OK(st) T_CHECK((st) == OTLS_OK)

static void on_handshake(void *user, const otls_connection_info *info) {
    (void)user;
    uint16_t v = 0;
    T_OK(otls_connection_info_protocol_version(info, &v));
    T_CHECK(v == 0x0304);
    atomic_fetch_add(&audit_calls, 1);
}

struct shared {
    otls_client_config *client;
    otls_server_config *server;
    otls_shared_trust_store *anchors;
    otls_trust_store *ca;
    pthread_barrier_t barrier;
};

static otls_status feed(otls_connection *to, const otls_buffer *buf) {
    const uint8_t *p = otls_buffer_data(buf);
    size_t left = otls_buffer_len(buf);
    while (left > 0) {
        size_t used = 0;
        otls_status st = otls_connection_read_tls(to, p, left, &used);
        if (st != OTLS_OK)
            return st;
        st = otls_connection_process(to);
        if (st != OTLS_OK)
            return st;
        if (used == 0)
            break;
        p += used;
        left -= used;
    }
    return OTLS_OK;
}

static int handshake(const struct shared *sh) {
    otls_connection *cl = NULL, *sv = NULL;
    T_OK(otls_client_connection_new(sh->client, "server.example", &cl));
    T_OK(otls_server_connection_new(sh->server, &sv));
    int ok = 1;
    for (int i = 0; i < 64 && ok; i++) {
        otls_buffer *ab = NULL, *ba = NULL;
        T_OK(otls_connection_take_tls(cl, &ab));
        size_t moved = otls_buffer_len(ab);
        if (moved && feed(sv, ab) != OTLS_OK)
            ok = 0;
        otls_buffer_free(ab);
        T_OK(otls_connection_take_tls(sv, &ba));
        moved += otls_buffer_len(ba);
        if (otls_buffer_len(ba) && feed(cl, ba) != OTLS_OK)
            ok = 0;
        otls_buffer_free(ba);
        if (moved == 0)
            break;
    }
    int hs = 1;
    T_OK(otls_connection_is_handshaking(cl, &hs));
    ok = ok && hs == 0;
    if (ok) {
        uint8_t buf[16];
        size_t got = 0;
        T_OK(otls_connection_send(cl, (const uint8_t *)"ping", 4));
        otls_buffer *b = NULL;
        T_OK(otls_connection_take_tls(cl, &b));
        T_OK(feed(sv, b));
        otls_buffer_free(b);
        T_OK(otls_connection_recv(sv, buf, sizeof buf, &got));
        T_CHECK(got == 4 && memcmp(buf, "ping", 4) == 0);
    }
    otls_connection_free(cl);
    otls_connection_free(sv);
    return ok;
}

static void sign_and_seal(int id) {
    otls_key_pair *k = NULL;
    T_OK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &k));
    uint8_t msg[32];
    memset(msg, id, sizeof msg);
    otls_buffer *sig = NULL;
    T_OK(otls_key_pair_sign(k, msg, sizeof msg, &sig));
    otls_public_key *pub = NULL;
    T_OK(otls_key_pair_public_key(k, &pub));
    T_OK(otls_public_key_verify(pub, msg, sizeof msg, otls_buffer_data(sig),
                                otls_buffer_len(sig)));
    msg[0] ^= 1;
    T_CHECK(otls_public_key_verify(pub, msg, sizeof msg, otls_buffer_data(sig),
                                   otls_buffer_len(sig)) ==
            OTLS_ERR_BAD_SIGNATURE);
    otls_buffer_free(sig);
    otls_public_key_free(pub);
    otls_key_pair_free(k);

    otls_sealing_key *sk = NULL;
    T_OK(otls_sealing_key_generate(&sk));
    otls_buffer *env = NULL, *pt = NULL;
    T_OK(otls_sealing_key_seal(sk, msg, sizeof msg, (const uint8_t *)"t", 1,
                               &env));
    T_OK(otls_sealing_key_open(sk, otls_buffer_data(env), otls_buffer_len(env),
                               (const uint8_t *)"t", 1, &pt));
    T_CHECK(otls_buffer_len(pt) == sizeof msg &&
            memcmp(otls_buffer_data(pt), msg, sizeof msg) == 0);
    otls_buffer_free(pt);
    otls_buffer_free(env);
    otls_sealing_key_free(sk);
}

/*
 * Each thread leaves a different error, waits until every thread has done
 * so, then checks that it still reads its own: status-specific message,
 * alert and certificate reason.
 */
static void last_error_isolation(struct shared *sh, int id) {
    const char *want;
    if (id % 3 == 0) {
        T_CHECK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, NULL) ==
                OTLS_ERR_NULL_POINTER);
        want = "NULL pointer";
    } else if (id % 3 == 1) {
        otls_certificate *c = NULL;
        T_CHECK(otls_certificate_from_pem((const uint8_t *)"junk", 4, &c) !=
                OTLS_OK);
        want = NULL; /* any non-empty message */
    } else {
        T_CHECK(otls_key_pair_generate(77, &(otls_key_pair *){NULL}) ==
                OTLS_ERR_INVALID_INPUT);
        want = NULL;
    }
    char mine[512];
    snprintf(mine, sizeof mine, "%s", otls_last_error_message());
    T_CHECK(mine[0] != 0);
    if (want)
        T_CHECK(strstr(mine, want) != NULL);
    pthread_barrier_wait(&sh->barrier);
    /* Other threads failed and succeeded meanwhile: no effect here. */
    T_CHECK(strcmp(otls_last_error_message(), mine) == 0);
    T_CHECK(otls_last_error_alert() == -1);
    T_CHECK(otls_last_error_certificate() == OTLS_CERT_NONE);
    pthread_barrier_wait(&sh->barrier);
    /* A success clears this thread's error only. */
    size_t n = 0;
    T_OK(otls_trust_store_len(sh->ca, &n));
    T_CHECK(otls_last_error_message()[0] == 0);
}

struct worker {
    struct shared *sh;
    int id;
};

static void *run(void *arg) {
    struct worker *w = arg;
    last_error_isolation(w->sh, w->id);
    for (int r = 0; r < ROUNDS; r++) {
        T_CHECK(handshake(w->sh));
        sign_and_seal(w->id);
    }
    if (w->id == 0) {
        /* Hot replacement of the anchors while the others handshake. */
        for (int r = 0; r < 4; r++)
            T_OK(otls_shared_trust_store_replace(w->sh->anchors, w->sh->ca));
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s PKI_DIR\n", argv[0]);
        return 2;
    }
    const char *dir = argv[1];
    struct shared sh;
    sh.ca = load_store(dir, "ca.pem");
    CHECK_OK(otls_shared_trust_store_new(sh.ca, &sh.anchors));

    otls_client_config_builder *cb = NULL;
    CHECK_OK(otls_client_config_builder_new(&cb));
    CHECK_OK(otls_client_config_builder_set_shared_trust_store(cb, sh.anchors));
    CHECK_OK(otls_client_config_builder_set_audit_hook(cb, on_handshake, NULL,
                                                       NULL));
    CHECK_OK(otls_client_config_builder_build(cb, &sh.client));
    otls_client_config_builder_free(cb);

    otls_identity *id = load_identity(dir, "server.pem", "server.key");
    otls_server_config_builder *sb = NULL;
    CHECK_OK(otls_server_config_builder_new(id, &sb));
    otls_identity_free(id);
    CHECK_OK(otls_server_config_builder_build(sb, &sh.server));
    otls_server_config_builder_free(sb);

    pthread_barrier_init(&sh.barrier, NULL, THREADS);
    pthread_t t[THREADS];
    struct worker w[THREADS];
    for (int i = 0; i < THREADS; i++) {
        w[i].sh = &sh;
        w[i].id = i;
        CHECK(pthread_create(&t[i], NULL, run, &w[i]) == 0);
    }
    for (int i = 0; i < THREADS; i++)
        pthread_join(t[i], NULL);
    pthread_barrier_destroy(&sh.barrier);

    CHECK(atomic_load(&audit_calls) == THREADS * ROUNDS);
    failures += atomic_load(&thread_failures);

    otls_client_config_free(sh.client);
    otls_server_config_free(sh.server);
    otls_shared_trust_store_free(sh.anchors);
    otls_trust_store_free(sh.ca);
    return finish("test_threads");
}
