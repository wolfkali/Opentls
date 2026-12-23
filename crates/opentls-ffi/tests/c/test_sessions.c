/*
 * Sessions and resumption (TLS, blocking stream, DTLS, QUIC-TLS), keying
 * material exporters, key updates, DTLS settings and the server bound to a
 * peer address, QUIC 0-RTT and the transport parameters responder, end
 * entity and anchor of a verified chain; with their failure paths.
 */
#include "common.h"

#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

static const uint8_t LABEL[] = "EXPORTER-test";
#define LABEL_LEN (sizeof LABEL - 1)

static int same(const otls_buffer *a, const otls_buffer *b) {
    return a && b && otls_buffer_len(a) == otls_buffer_len(b) &&
           memcmp(otls_buffer_data(a), otls_buffer_data(b),
                  otls_buffer_len(a)) == 0;
}

static otls_client_config *client_cfg(const char *dir, const char *alpn,
                                      int early) {
    otls_client_config_builder *b = NULL;
    CHECK_OK(otls_client_config_builder_new(&b));
    otls_trust_store *s = load_store(dir, "ca.pem");
    CHECK_OK(otls_client_config_builder_set_trust_store(b, s));
    otls_trust_store_free(s);
    CHECK_OK(otls_client_config_builder_add_alpn(b, (const uint8_t *)alpn,
                                                 strlen(alpn)));
    if (early)
        CHECK_OK(otls_client_config_builder_enable_early_data(b));
    otls_client_config *c = NULL;
    CHECK_OK(otls_client_config_builder_build(b, &c));
    otls_client_config_builder_free(b);
    return c;
}

static otls_server_config *server_cfg(const char *dir, const char *alpn,
                                      uint32_t early) {
    otls_identity *id = load_identity(dir, "server.pem", "server.key");
    otls_server_config_builder *b = NULL;
    CHECK_OK(otls_server_config_builder_new(id, &b));
    otls_identity_free(id);
    CHECK_OK(otls_server_config_builder_add_alpn(b, (const uint8_t *)alpn,
                                                 strlen(alpn)));
    if (early)
        CHECK_OK(otls_server_config_builder_set_early_data(b, early));
    otls_server_config *c = NULL;
    CHECK_OK(otls_server_config_builder_build(b, &c));
    otls_server_config_builder_free(b);
    return c;
}

static int resumed(otls_connection_info *info) {
    int r = -1;
    CHECK_OK(otls_connection_info_is_resumed(info, &r));
    otls_connection_info_free(info);
    return r;
}

/* ------------------------------------------------------------ TLS */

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

static void pump(otls_connection *a, otls_connection *b) {
    otls_status sa = OTLS_OK, sb = OTLS_OK;
    for (int i = 0; i < 64; i++) {
        otls_buffer *ab = NULL, *ba = NULL;
        CHECK_OK(otls_connection_take_tls(a, &ab));
        size_t moved = otls_buffer_len(ab);
        if (moved && sb == OTLS_OK)
            sb = feed(b, ab);
        otls_buffer_free(ab);
        CHECK_OK(otls_connection_take_tls(b, &ba));
        moved += otls_buffer_len(ba);
        if (otls_buffer_len(ba) && sa == OTLS_OK)
            sa = feed(a, ba);
        otls_buffer_free(ba);
        if (moved == 0)
            break;
    }
    CHECK_OK(sa);
    CHECK_OK(sb);
}

static void tls(const char *dir) {
    otls_client_config *cc = client_cfg(dir, "h2", 0);
    otls_server_config *sc = server_cfg(dir, "h2", 0);
    otls_connection *c = NULL, *s = NULL;
    CHECK_OK(otls_client_connection_new(cc, "server.example", &c));
    CHECK_OK(otls_server_connection_new(sc, &s));

    /* Exporter and key update refused before the end of the handshake. */
    otls_buffer *km = NULL;
    CHECK_ST(otls_connection_export_keying_material(c, LABEL, LABEL_LEN, NULL,
                                                    0, 32, &km),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_connection_key_update(c, 1), OTLS_ERR_INVALID_INPUT);
    pump(c, s);

    otls_buffer *kc = NULL, *ks = NULL, *kx = NULL;
    CHECK_OK(otls_connection_export_keying_material(
        c, LABEL, LABEL_LEN, (const uint8_t *)"ctx", 3, 32, &kc));
    CHECK_OK(otls_connection_export_keying_material(
        s, LABEL, LABEL_LEN, (const uint8_t *)"ctx", 3, 32, &ks));
    CHECK_OK(otls_connection_export_keying_material(c, LABEL, LABEL_LEN, NULL,
                                                    0, 32, &kx));
    CHECK(otls_buffer_len(kc) == 32 && same(kc, ks) && !same(kc, kx));
    otls_buffer_free(kc);
    otls_buffer_free(ks);
    otls_buffer_free(kx);
    km = NULL;
    CHECK_ST(otls_connection_export_keying_material(c, LABEL, LABEL_LEN, NULL,
                                                    0, 0, &km),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_connection_export_keying_material(c, LABEL, LABEL_LEN, NULL,
                                                    3, 16, &km),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_connection_export_keying_material(c, LABEL, LABEL_LEN, NULL,
                                                    0, 16385, &km),
             OTLS_ERR_INVALID_INPUT);
    CHECK(km == NULL);

    /* Key update both ways, then data under the new keys. */
    CHECK_OK(otls_connection_key_update(c, 1));
    pump(c, s);
    CHECK_OK(otls_connection_send(c, (const uint8_t *)"after", 5));
    pump(c, s);
    uint8_t buf[16];
    size_t got = 0;
    CHECK_OK(otls_connection_recv(s, buf, sizeof buf, &got));
    CHECK(got == 5 && memcmp(buf, "after", 5) == 0);

    /* Sessions: client side only; the server never has any. */
    otls_session *none = (otls_session *)&got;
    CHECK_OK(otls_connection_take_session(s, &none));
    CHECK(none == NULL);
    otls_session *sess = NULL;
    CHECK_OK(otls_connection_take_session(c, &sess));
    CHECK(sess != NULL);
    otls_buffer *name = NULL;
    CHECK_OK(otls_session_server_name(sess, &name));
    CHECK(strcmp((const char *)otls_buffer_data(name), "server.example") == 0);
    otls_buffer_free(name);
    int valid = 0;
    CHECK_OK(otls_session_is_valid(sess, &valid));
    CHECK(valid == 1);
    otls_buffer *tp = (otls_buffer *)&got;
    CHECK_OK(otls_session_quic_transport_parameters(sess, &tp));
    CHECK(tp == NULL);
    CHECK_ST(otls_connection_take_session(c, NULL), OTLS_ERR_NULL_POINTER);
    otls_connection_free(c);
    otls_connection_free(s);

    /* Resumption; the session is spent afterwards. */
    CHECK_ST(otls_client_connection_resume(cc, "server.example", NULL, &c),
             OTLS_ERR_NULL_POINTER);
    c = NULL;
    CHECK_ST(otls_client_connection_resume(cc, NULL, sess, &c),
             OTLS_ERR_NULL_POINTER); /* checked before spending */
    CHECK_OK(otls_client_connection_resume(cc, "server.example", sess, &c));
    CHECK_OK(otls_server_connection_new(sc, &s));
    pump(c, s);
    otls_connection_info *info = NULL;
    CHECK_OK(otls_connection_get_info(c, &info));
    CHECK(resumed(info) == 1);
    CHECK_OK(otls_connection_get_info(s, &info));
    CHECK(resumed(info) == 1);
    otls_connection *again = NULL;
    CHECK_ST(otls_client_connection_resume(cc, "server.example", sess, &again),
             OTLS_ERR_INVALID_INPUT);
    CHECK(again == NULL);
    CHECK_ST(otls_session_is_valid(sess, &valid), OTLS_ERR_INVALID_INPUT);
    otls_session_free(sess);
    otls_session_free(NULL);
    otls_connection_free(c);
    otls_connection_free(s);
    otls_client_config_free(cc);
    otls_server_config_free(sc);
}

/* ------------------------------------------------------------ stream */

struct server_args {
    otls_server_config *sc; /* shared: one ticket key */
    int fd;
    otls_status status;
};

static void *server_main(void *p) {
    struct server_args *a = p;
    otls_stream *s = NULL;
    a->status = otls_stream_accept_fd(a->sc, a->fd, &s);
    if (a->status != OTLS_OK)
        return NULL;
    uint8_t buf[64];
    size_t got = 0;
    a->status = otls_stream_read(s, buf, sizeof buf, &got);
    if (a->status == OTLS_OK)
        a->status = otls_stream_write(s, buf, got);
    otls_buffer *km = NULL;
    if (a->status == OTLS_OK)
        a->status = otls_stream_export_keying_material(s, LABEL, LABEL_LEN,
                                                       NULL, 0, 16, &km);
    /* Send the server's exported value to the client to compare. */
    if (a->status == OTLS_OK)
        a->status = otls_stream_write(s, otls_buffer_data(km), 16);
    otls_buffer_free(km);
    if (a->status == OTLS_OK)
        a->status = otls_stream_read(s, buf, sizeof buf, &got);
    otls_stream_free(s);
    return NULL;
}

/* One stream connection (fresh or resumed); returns whether resumed. */
static int stream_once(otls_server_config *sc, otls_client_config *cc,
                       otls_session **session) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        perror("socketpair");
        exit(2);
    }
    struct server_args args = {sc, sv[1], OTLS_OK};
    pthread_t t;
    pthread_create(&t, NULL, server_main, &args);
    otls_stream *s = NULL;
    if (*session) {
        CHECK_OK(otls_stream_connect_fd_resume(cc, "server.example", sv[0],
                                               *session, &s));
        otls_session_free(*session);
        *session = NULL;
    } else {
        CHECK_OK(otls_stream_connect_fd(cc, "server.example", sv[0], &s));
    }
    CHECK_OK(otls_stream_write(s, (const uint8_t *)"hi", 2));
    uint8_t buf[64];
    size_t got = 0, total = 0;
    while (total < 18) {
        CHECK_OK(otls_stream_read(s, buf + total, sizeof buf - total, &got));
        if (got == 0)
            break;
        total += got;
    }
    CHECK(total == 18 && memcmp(buf, "hi", 2) == 0);
    otls_buffer *km = NULL;
    CHECK_OK(otls_stream_export_keying_material(s, LABEL, LABEL_LEN, NULL, 0,
                                                16, &km));
    CHECK(km && memcmp(otls_buffer_data(km), buf + 2, 16) == 0);
    otls_buffer_free(km);
    otls_connection_info *info = NULL;
    CHECK_OK(otls_stream_get_info(s, &info));
    int r = resumed(info);
    CHECK_OK(otls_stream_take_session(s, session));
    CHECK_OK(otls_stream_shutdown(s));
    otls_stream_free(s);
    pthread_join(t, NULL);
    CHECK_OK(args.status);
    close(sv[0]);
    close(sv[1]);
    return r;
}

static void stream(const char *dir) {
    otls_client_config *cc = client_cfg(dir, "h2", 0);
    otls_server_config *sc = server_cfg(dir, "h2", 0);
    otls_session *session = NULL;
    CHECK(stream_once(sc, cc, &session) == 0);
    CHECK(session != NULL);
    CHECK(stream_once(sc, cc, &session) == 1);
    otls_server_config_free(sc);
    otls_session_free(session);
    otls_stream *s = NULL;
    CHECK_ST(otls_stream_connect_fd_resume(cc, "server.example", 0, NULL, &s),
             OTLS_ERR_NULL_POINTER);
    otls_client_config_free(cc);
}

/* ------------------------------------------------------------ DTLS */

static int move(otls_dtls_connection *from, otls_dtls_connection *to,
                uint64_t now, size_t max, otls_status *err) {
    int moved = 0;
    for (;;) {
        otls_buffer *d = NULL;
        CHECK_OK(otls_dtls_connection_take_datagram(from, now, &d));
        if (!d)
            break;
        moved++;
        CHECK(otls_buffer_len(d) <= max);
        otls_status st = otls_dtls_connection_read_datagram(
            to, now, otls_buffer_data(d), otls_buffer_len(d));
        if (st != OTLS_OK && *err == OTLS_OK)
            *err = st;
        otls_buffer_free(d);
    }
    return moved;
}

/* Earliest deadline of the two connections, if any. The connections are
 * created at about the same time, so their origins are taken as equal. */
static int deadline(otls_dtls_connection *c, otls_dtls_connection *s,
                    uint64_t *at) {
    uint64_t tc = 0, ts = 0;
    int pc = 0, ps = 0;
    CHECK_OK(otls_dtls_connection_next_timeout(c, &tc, &pc));
    CHECK_OK(otls_dtls_connection_next_timeout(s, &ts, &ps));
    if (!pc && !ps)
        return 0;
    *at = !pc ? ts : !ps ? tc : (tc < ts ? tc : ts);
    return 1;
}

/* Moves datagrams until both sides are established, firing the
 * retransmission timers (fragmented flights may need them). */
static void dtls_run(otls_dtls_connection *c, otls_dtls_connection *s,
                     size_t max) {
    static uint64_t now = 0;
    otls_status ec = OTLS_OK, es = OTLS_OK;
    for (int i = 0; i < 64; i++) {
        int m = move(c, s, now, max, &es);
        m += move(s, c, now, max, &ec);
        if (m)
            continue;
        int vc = 0, vs = 0;
        CHECK_OK(otls_dtls_connection_is_established(c, &vc));
        CHECK_OK(otls_dtls_connection_is_established(s, &vs));
        uint64_t at = 0;
        if ((vc && vs) || ec != OTLS_OK || es != OTLS_OK || !deadline(c, s, &at))
            break;
        if (at > now)
            now = at;
        CHECK_OK(otls_dtls_connection_handle_timeout(c, now));
        CHECK_OK(otls_dtls_connection_handle_timeout(s, now));
    }
    CHECK_OK(ec);
    CHECK_OK(es);
}

static void dtls(const char *dir) {
    /* Settings out of bounds are refused by the build. */
    otls_client_config_builder *cb = NULL;
    CHECK_OK(otls_client_config_builder_new(&cb));
    otls_trust_store *ts = load_store(dir, "ca.pem");
    CHECK_OK(otls_client_config_builder_set_trust_store(cb, ts));
    otls_trust_store_free(ts);
    CHECK_OK(otls_client_config_builder_add_alpn(cb, (const uint8_t *)"coap",
                                                 4));
    otls_client_config *cc = NULL;
    CHECK_OK(otls_client_config_builder_set_dtls_max_datagram_size(cb, 100));
    CHECK_ST(otls_client_config_builder_build(cb, &cc), OTLS_ERR_CONFIG);
    CHECK_OK(otls_client_config_builder_set_dtls_max_datagram_size(cb, 600));
    CHECK_OK(
        otls_client_config_builder_set_dtls_retransmission_timeout(cb, 50, 1000));
    CHECK_ST(otls_client_config_builder_build(cb, &cc), OTLS_ERR_CONFIG);
    CHECK_OK(otls_client_config_builder_set_dtls_retransmission_timeout(
        cb, 2000, 1000));
    CHECK_ST(otls_client_config_builder_build(cb, &cc), OTLS_ERR_CONFIG);
    CHECK_OK(otls_client_config_builder_set_dtls_retransmission_timeout(
        cb, 250, 4000));
    CHECK_OK(otls_client_config_builder_build(cb, &cc));
    otls_client_config_builder_free(cb);
    CHECK_ST(otls_client_config_builder_set_dtls_max_datagram_size(NULL, 600),
             OTLS_ERR_NULL_POINTER);

    otls_identity *id = load_identity(dir, "server.pem", "server.key");
    otls_server_config_builder *sb = NULL;
    CHECK_OK(otls_server_config_builder_new(id, &sb));
    otls_identity_free(id);
    CHECK_OK(otls_server_config_builder_add_alpn(sb, (const uint8_t *)"coap",
                                                 4));
    otls_server_config *sc = NULL;
    CHECK_OK(otls_server_config_builder_set_dtls_max_datagram_size(sb, 20000));
    CHECK_ST(otls_server_config_builder_build(sb, &sc), OTLS_ERR_CONFIG);
    CHECK_OK(otls_server_config_builder_set_dtls_max_datagram_size(sb, 600));
    CHECK_OK(otls_server_config_builder_set_dtls_retransmission_timeout(
        sb, 100, 200000));
    CHECK_ST(otls_server_config_builder_build(sb, &sc), OTLS_ERR_CONFIG);
    CHECK_OK(otls_server_config_builder_set_dtls_retransmission_timeout(
        sb, 100, 120000));
    CHECK_OK(otls_server_config_builder_build(sb, &sc));
    otls_server_config_builder_free(sb);

    /* The first retransmission is due after 250 ms. */
    otls_dtls_connection *c = NULL, *s = NULL;
    CHECK_OK(otls_dtls_client_connection_new(cc, "server.example", &c));
    uint64_t deadline = 0;
    int present = 0;
    CHECK_OK(otls_dtls_connection_next_timeout(c, &deadline, &present));
    CHECK(present == 1 && deadline == 250);

    /* Server bound to the peer address; bad addresses refused. */
    otls_dtls_connection *bad = NULL;
    CHECK_ST(otls_dtls_server_connection_new_for_peer(sc, "192.0.2.1", &bad),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_dtls_server_connection_new_for_peer(sc, "nowhere:1", &bad),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_dtls_server_connection_new_for_peer(sc, NULL, &bad),
             OTLS_ERR_NULL_POINTER);
    CHECK(bad == NULL);
    CHECK_OK(otls_dtls_server_connection_new_for_peer(sc, "[2001:db8::1]:5684",
                                                      &s));
    /* Garbage before the ClientHello is ignored. */
    CHECK_OK(otls_dtls_connection_read_datagram(s, 0,
                                                (const uint8_t *)"garbage", 7));
    dtls_run(c, s, 600);

    otls_buffer *kc = NULL, *ks = NULL;
    CHECK_OK(otls_dtls_connection_export_keying_material(c, LABEL, LABEL_LEN,
                                                         NULL, 0, 24, &kc));
    CHECK_OK(otls_dtls_connection_export_keying_material(s, LABEL, LABEL_LEN,
                                                         NULL, 0, 24, &ks));
    CHECK(same(kc, ks));
    otls_buffer_free(kc);
    otls_buffer_free(ks);

    /* Key update, acknowledged; a second one waits for the first ack. */
    CHECK_OK(otls_dtls_connection_key_update(c, 1));
    CHECK_ST(otls_dtls_connection_key_update(c, 0), OTLS_ERR_INVALID_INPUT);
    dtls_run(c, s, 600);
    CHECK_OK(otls_dtls_connection_send(c, (const uint8_t *)"after", 5));
    dtls_run(c, s, 600);
    otls_buffer *got = NULL;
    CHECK_OK(otls_dtls_connection_recv(s, &got));
    CHECK(got && otls_buffer_len(got) == 5);
    otls_buffer_free(got);
    CHECK_ST(otls_dtls_connection_key_update(NULL, 0), OTLS_ERR_NULL_POINTER);

    otls_session *sess = NULL, *none = NULL;
    CHECK_OK(otls_dtls_connection_take_session(s, &none));
    CHECK(none == NULL);
    CHECK_OK(otls_dtls_connection_take_session(c, &sess));
    CHECK(sess != NULL);
    otls_dtls_connection_free(c);
    otls_dtls_connection_free(s);

    CHECK_OK(otls_dtls_client_connection_resume(cc, "server.example", sess, &c));
    CHECK_OK(otls_dtls_server_connection_new(sc, &s));
    dtls_run(c, s, 600);
    otls_connection_info *info = NULL;
    CHECK_OK(otls_dtls_connection_get_info(c, &info));
    CHECK(resumed(info) == 1);
    otls_dtls_connection *again = NULL;
    CHECK_ST(otls_dtls_client_connection_resume(cc, "server.example", sess,
                                                &again),
             OTLS_ERR_INVALID_INPUT);
    otls_session_free(sess);
    otls_dtls_connection_free(c);
    otls_dtls_connection_free(s);
    otls_client_config_free(cc);
    otls_server_config_free(sc);
}

/* ------------------------------------------------------------ QUIC */

static const uint8_t CTP[] = {0x01, 0x02, 0x03};
static const uint8_t STP[] = {0x0A, 0x0B};

/* Runs the handshake; returns the first failure of the server. */
static otls_status quic_pump(otls_quic_tls *c, otls_quic_tls *s) {
    otls_status rc = OTLS_OK, rs = OTLS_OK;
    for (int i = 0; i < 32; i++) {
        int moved = 0, level = -1;
        otls_buffer *d = NULL;
        for (;;) {
            CHECK_OK(otls_quic_tls_write_handshake(c, &level, &d));
            if (!d)
                break;
            moved = 1;
            if (rs == OTLS_OK)
                rs = otls_quic_tls_read_handshake(s, level, otls_buffer_data(d),
                                                  otls_buffer_len(d));
            otls_buffer_free(d);
        }
        for (;;) {
            CHECK_OK(otls_quic_tls_write_handshake(s, &level, &d));
            if (!d)
                break;
            moved = 1;
            if (rc == OTLS_OK)
                rc = otls_quic_tls_read_handshake(c, level, otls_buffer_data(d),
                                                  otls_buffer_len(d));
            otls_buffer_free(d);
        }
        if (!moved)
            break;
    }
    CHECK_OK(rc);
    return rs;
}

static otls_buffer *zero_rtt(otls_quic_tls *q, int write) {
    otls_quic_keys *k = NULL;
    CHECK_OK(otls_quic_tls_keys(q, OTLS_LEVEL_ZERO_RTT, &k));
    if (!k)
        return NULL;
    int level = -1;
    CHECK_OK(otls_quic_keys_level(k, &level));
    CHECK(level == OTLS_LEVEL_ZERO_RTT);
    otls_buffer *b = NULL, *other = NULL;
    CHECK_OK(otls_quic_keys_write_secret(k, write ? &b : &other));
    CHECK_OK(otls_quic_keys_read_secret(k, write ? &other : &b));
    CHECK(other == NULL);
    otls_quic_keys_free(k);
    return b;
}

struct responder {
    int calls;
    int refuse;
};

static int respond(void *user, const uint8_t *client, size_t client_len,
                   uint8_t *out, size_t out_cap, size_t *out_len) {
    struct responder *r = user;
    r->calls++;
    if (r->refuse || out_cap < sizeof STP + client_len)
        return 1;
    memcpy(out, STP, sizeof STP);
    memcpy(out + sizeof STP, client, client_len);
    *out_len = sizeof STP + client_len;
    return 0;
}

static void quic(const char *dir) {
    otls_client_config *cc = client_cfg(dir, "h3", 1);
    otls_server_config *sc = server_cfg(dir, "h3", 16384);
    otls_quic_tls *c = NULL, *s = NULL;
    CHECK_OK(otls_quic_tls_client_new(cc, "server.example", CTP, sizeof CTP,
                                      &c));
    CHECK_OK(otls_quic_tls_server_new(sc, STP, sizeof STP, &s));
    CHECK(zero_rtt(c, 1) == NULL);
    CHECK_ST(otls_quic_tls_read_handshake(s, OTLS_LEVEL_ZERO_RTT,
                                          (const uint8_t *)"x", 1),
             OTLS_ERR_INVALID_INPUT);
    otls_quic_tls_free(s);
    CHECK_OK(otls_quic_tls_server_new(sc, STP, sizeof STP, &s));
    CHECK_OK(quic_pump(c, s));
    otls_buffer *kc = NULL, *ks = NULL;
    CHECK_OK(otls_quic_tls_export_keying_material(c, LABEL, LABEL_LEN, NULL, 0,
                                                  32, &kc));
    CHECK_OK(otls_quic_tls_export_keying_material(s, LABEL, LABEL_LEN, NULL, 0,
                                                  32, &ks));
    CHECK(same(kc, ks));
    otls_buffer_free(kc);
    otls_buffer_free(ks);

    otls_session *s1 = NULL, *s2 = NULL, *none = NULL;
    CHECK_OK(otls_quic_tls_take_session(c, &s1));
    CHECK_OK(otls_quic_tls_take_session(c, &s2));
    CHECK_OK(otls_quic_tls_take_session(s, &none));
    CHECK(s1 && s2 && !none);
    otls_buffer *tp = NULL;
    CHECK_OK(otls_session_quic_transport_parameters(s1, &tp));
    CHECK(tp && otls_buffer_len(tp) == sizeof STP &&
          memcmp(otls_buffer_data(tp), STP, sizeof STP) == 0);
    otls_buffer_free(tp);
    otls_quic_tls_free(c);
    otls_quic_tls_free(s);

    /* 0-RTT accepted with the same transport parameters: equal secrets. */
    CHECK_OK(otls_quic_tls_client_resume(cc, "server.example", CTP, sizeof CTP,
                                         s1, &c));
    otls_buffer *cw = zero_rtt(c, 1);
    CHECK(cw != NULL);
    CHECK_OK(otls_quic_tls_server_new(sc, STP, sizeof STP, &s));
    CHECK_OK(quic_pump(c, s));
    otls_buffer *sr = zero_rtt(s, 0);
    CHECK(same(cw, sr));
    otls_connection_info *info = NULL;
    int early = -1;
    CHECK_OK(otls_quic_tls_get_info(c, &info));
    CHECK_OK(otls_connection_info_early_data_status(info, &early));
    CHECK(early == OTLS_EARLY_DATA_ACCEPTED);
    otls_connection_info_free(info);
    otls_buffer_free(cw);
    otls_buffer_free(sr);
    otls_quic_tls_free(c);
    otls_quic_tls_free(s);

    /* Other parameters: 0-RTT rejected, handshake still completes. */
    static const uint8_t STP2[] = {0x0A, 0x0C};
    CHECK_OK(otls_quic_tls_client_resume(cc, "server.example", CTP, sizeof CTP,
                                         s2, &c));
    CHECK_OK(otls_quic_tls_server_new(sc, STP2, sizeof STP2, &s));
    CHECK_OK(quic_pump(c, s));
    CHECK(zero_rtt(s, 0) == NULL);
    CHECK_OK(otls_quic_tls_get_info(c, &info));
    CHECK_OK(otls_connection_info_early_data_status(info, &early));
    CHECK(early == OTLS_EARLY_DATA_REJECTED);
    otls_connection_info_free(info);
    otls_quic_tls *again = NULL;
    CHECK_ST(otls_quic_tls_client_resume(cc, "server.example", CTP, sizeof CTP,
                                         s2, &again),
             OTLS_ERR_INVALID_INPUT);
    otls_session_free(s1);
    otls_session_free(s2);
    otls_quic_tls_free(c);
    otls_quic_tls_free(s);

    /* Responder: parameters chosen from the client's. */
    struct responder r = {0, 0};
    CHECK_ST(otls_quic_tls_server_new_with_responder(sc, NULL, 0, NULL, &r, &s),
             OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_quic_tls_server_new_with_responder(
        sc, (const uint8_t *)"v1", 2, respond, &r, &s));
    CHECK_OK(otls_quic_tls_client_new(cc, "server.example", CTP, sizeof CTP,
                                      &c));
    CHECK_OK(quic_pump(c, s));
    CHECK(r.calls == 1);
    CHECK_OK(otls_quic_tls_peer_transport_parameters(c, &tp));
    CHECK(tp && otls_buffer_len(tp) == sizeof STP + sizeof CTP &&
          memcmp(otls_buffer_data(tp) + sizeof STP, CTP, sizeof CTP) == 0);
    otls_buffer_free(tp);
    otls_quic_tls_free(c);
    otls_quic_tls_free(s);

    /* Refusal: illegal_parameter, CRYPTO_ERROR 0x012f. */
    r.refuse = 1;
    CHECK_OK(otls_quic_tls_server_new_with_responder(sc, NULL, 0, respond, &r,
                                                     &s));
    CHECK_OK(otls_quic_tls_client_new(cc, "server.example", CTP, sizeof CTP,
                                      &c));
    CHECK(quic_pump(c, s) != OTLS_OK);
    uint64_t code = 0;
    int present = 0;
    CHECK_OK(otls_quic_tls_crypto_error_code(s, &code, &present));
    CHECK(present == 1 && code == 0x12f);
    otls_quic_tls_free(c);
    otls_quic_tls_free(s);
    uint8_t big[4097] = {0};
    s = NULL;
    CHECK_ST(otls_quic_tls_server_new_with_responder(sc, big, sizeof big,
                                                     respond, &r, &s),
             OTLS_ERR_INVALID_INPUT);
    CHECK(s == NULL);

    /* Early data of zero bytes is refused by the server build. */
    otls_identity *id = load_identity(dir, "server.pem", "server.key");
    otls_server_config_builder *b = NULL;
    CHECK_OK(otls_server_config_builder_new(id, &b));
    otls_identity_free(id);
    CHECK_OK(otls_server_config_builder_set_early_data(b, 0));
    otls_server_config *bad = NULL;
    CHECK_ST(otls_server_config_builder_build(b, &bad), OTLS_ERR_CONFIG);
    otls_server_config_builder_free(b);

    otls_client_config_free(cc);
    otls_server_config_free(sc);
}

/* ------------------------------------------------ verified chain ends */

static void chain_ends(const char *dir) {
    size_t n;
    uint8_t *pem = read_file(dir, "server.pem", &n);
    otls_certificate_chain *chain = NULL;
    CHECK_OK(otls_certificate_chain_from_pem(pem, n, &chain));
    free(pem);
    otls_trust_store *store = load_store(dir, "ca.pem");
    otls_verified_chain *v = NULL;
    CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_SERVER,
                                           "server.example", NULL, &v));
    otls_certificate *ee = NULL, *anchor = NULL;
    CHECK_OK(otls_verified_chain_end_entity(v, &ee));
    CHECK_OK(otls_verified_chain_anchor(v, &anchor));
    otls_buffer *subj = NULL;
    CHECK_OK(otls_certificate_subject(anchor, &subj));
    CHECK(strstr((const char *)otls_buffer_data(subj), "OpenTLS FFI Test CA"));
    otls_buffer_free(subj);
    otls_buffer *a = NULL, *b = NULL;
    otls_certificate *first = NULL;
    CHECK_OK(otls_certificate_chain_get(chain, 0, &first));
    CHECK_OK(otls_certificate_to_der(ee, &a));
    CHECK_OK(otls_certificate_to_der(first, &b));
    CHECK(same(a, b));
    otls_buffer_free(a);
    otls_buffer_free(b);
    CHECK_ST(otls_verified_chain_anchor(NULL, &anchor), OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_verified_chain_end_entity(v, NULL), OTLS_ERR_NULL_POINTER);
    otls_certificate_free(first);
    otls_certificate_free(ee);
    otls_certificate_free(anchor);
    otls_verified_chain_free(v);
    otls_trust_store_free(store);
    otls_certificate_chain_free(chain);
}

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    tls(argv[1]);
    stream(argv[1]);
    dtls(argv[1]);
    quic(argv[1]);
    chain_ends(argv[1]);
    return finish("test_sessions");
}
