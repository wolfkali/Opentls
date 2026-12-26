/*
 * Block 3 of the C ABI: I/O-free DTLS (with the retransmission timer in
 * milliseconds since each connection's origin), TLS for a QUIC stack
 * (levels, secrets, transport parameters, Exported Authenticators), the
 * audit hook callback and hot-reloadable shared trust stores.
 */
#include "common.h"

struct audit {
    int calls;
    uint16_t version;
    int freed;
};

static void on_handshake(void *user, const otls_connection_info *info) {
    struct audit *a = user;
    a->calls++;
    CHECK_OK(otls_connection_info_protocol_version(info, &a->version));
}

/* user_free of the stack-allocated hooks: counts the releases. */
static void on_release(void *user) {
    struct audit *a = user;
    a->freed++;
}

/* Heap-allocated hook state: freed by the library through user_free. */
static int heap_hooks_released;
static void on_heap_release(void *user) {
    heap_hooks_released++;
    free(user);
}

static otls_client_config *client_cfg(const char *dir,
                                      otls_shared_trust_store *shared,
                                      struct audit *audit, const char *alpn) {
    otls_client_config_builder *b = NULL;
    CHECK_OK(otls_client_config_builder_new(&b));
    if (shared) {
        CHECK_OK(otls_client_config_builder_set_shared_trust_store(b, shared));
    } else {
        otls_trust_store *s = load_store(dir, "ca.pem");
        CHECK_OK(otls_client_config_builder_set_trust_store(b, s));
        otls_trust_store_free(s);
    }
    CHECK_OK(otls_client_config_builder_add_alpn(b, (const uint8_t *)alpn,
                                                 strlen(alpn)));
    if (audit) {
        CHECK_OK(otls_client_config_builder_set_audit_hook(b, on_handshake,
                                                           audit, on_release));
    }
    /* Refused: user_free is not called for a hook that was not set. */
    struct audit unused = {0, 0, 0};
    CHECK_ST(otls_client_config_builder_set_audit_hook(b, NULL, &unused,
                                                       on_release),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_client_config_builder_set_audit_hook(NULL, on_handshake,
                                                       &unused, on_release),
             OTLS_ERR_NULL_POINTER);
    CHECK(unused.freed == 0);
    otls_client_config *c = NULL;
    CHECK_OK(otls_client_config_builder_build(b, &c));
    otls_client_config_builder_free(b);
    return c;
}

static otls_server_config *server_cfg(const char *dir, struct audit *audit,
                                      const char *alpn) {
    otls_identity *id = load_identity(dir, "server.pem", "server.key");
    otls_server_config_builder *b = NULL;
    CHECK_OK(otls_server_config_builder_new(id, &b));
    otls_identity_free(id);
    CHECK_OK(otls_server_config_builder_add_alpn(b, (const uint8_t *)alpn,
                                                 strlen(alpn)));
    if (audit) {
        CHECK_OK(otls_server_config_builder_set_audit_hook(b, on_handshake,
                                                           audit, on_release));
    }
    otls_server_config *c = NULL;
    CHECK_OK(otls_server_config_builder_build(b, &c));
    otls_server_config_builder_free(b);
    return c;
}

/* Moves every pending datagram from `from` to `to`; count moved. */
static int move(otls_dtls_connection *from, otls_dtls_connection *to,
                uint64_t now, otls_status *err) {
    int moved = 0;
    for (;;) {
        otls_buffer *d = NULL;
        CHECK_OK(otls_dtls_connection_take_datagram(from, now, &d));
        if (!d)
            break;
        moved++;
        CHECK(otls_buffer_len(d) <= 1200);
        otls_status st = otls_dtls_connection_read_datagram(
            to, now, otls_buffer_data(d), otls_buffer_len(d));
        if (st != OTLS_OK && *err == OTLS_OK)
            *err = st;
        otls_buffer_free(d);
    }
    return moved;
}

static void dtls_run(otls_dtls_connection *c, otls_dtls_connection *s,
                     otls_status *ec, otls_status *es) {
    *ec = *es = OTLS_OK;
    for (int i = 0; i < 64; i++) {
        int m = move(c, s, 0, es);
        m += move(s, c, 0, ec);
        if (!m)
            break;
    }
}

static void dtls(const char *dir) {
    struct audit ca = {0, 0, 0}, sa = {0, 0, 0};
    otls_client_config *cc = client_cfg(dir, NULL, &ca, "coap");
    otls_server_config *sc = server_cfg(dir, &sa, "coap");
    otls_dtls_connection *c = NULL, *s = NULL;
    CHECK_OK(otls_dtls_client_connection_new(cc, "server.example", &c));
    CHECK_OK(otls_dtls_server_connection_new(sc, &s));

    /* A timer runs as soon as the ClientHello is sent. */
    otls_buffer *first = NULL;
    CHECK_OK(otls_dtls_connection_take_datagram(c, 0, &first));
    CHECK(first != NULL);
    uint64_t deadline = 0;
    int present = 0;
    CHECK_OK(otls_dtls_connection_next_timeout(c, &deadline, &present));
    CHECK(present == 1 && deadline > 0);
    /* The first flight is "lost": the timer retransmits it. */
    otls_buffer_free(first);
    CHECK_OK(otls_dtls_connection_handle_timeout(c, deadline));
    otls_buffer *again = NULL;
    CHECK_OK(otls_dtls_connection_take_datagram(c, deadline, &again));
    CHECK(again != NULL);
    CHECK_OK(otls_dtls_connection_read_datagram(s, 0, otls_buffer_data(again),
                                                otls_buffer_len(again)));
    otls_buffer_free(again);

    int v = 0;
    CHECK_ST(otls_dtls_connection_send(c, (const uint8_t *)"x", 1),
             OTLS_ERR_INVALID_INPUT);
    otls_status ec, es;
    dtls_run(c, s, &ec, &es);
    CHECK_OK(ec);
    CHECK_OK(es);
    CHECK_OK(otls_dtls_connection_is_established(c, &v));
    CHECK(v == 1);
    CHECK_OK(otls_dtls_connection_is_established(s, &v));
    CHECK(v == 1);
    CHECK_OK(otls_dtls_connection_is_handshaking(c, &v));
    CHECK(v == 0);

    otls_connection_info *info = NULL;
    uint16_t code = 0;
    CHECK_OK(otls_dtls_connection_get_info(c, &info));
    CHECK_OK(otls_connection_info_protocol_version(info, &code));
    otls_buffer *name = NULL;
    CHECK_OK(otls_protocol_version_name(code, &name));
    CHECK(strcmp((const char *)otls_buffer_data(name), "DTLSv1.3") == 0);
    otls_buffer_free(name);
    otls_connection_info_free(info);
    CHECK_OK(otls_dtls_connection_server_name(s, &name));
    CHECK(strcmp((const char *)otls_buffer_data(name), "server.example") == 0);
    otls_buffer_free(name);
    name = NULL;
    CHECK_ST(otls_dtls_connection_server_name(c, &name),
             OTLS_ERR_INVALID_INPUT);

    /* Audit hooks ran once per side, with the negotiated version. */
    CHECK(ca.calls == 1 && ca.version == 0xFEFC);
    CHECK(sa.calls == 1 && sa.version == 0xFEFC);

    /* Application datagrams both ways. */
    CHECK_OK(otls_dtls_connection_send(c, (const uint8_t *)"ping", 4));
    dtls_run(c, s, &ec, &es);
    otls_buffer *got = NULL;
    CHECK_OK(otls_dtls_connection_recv(s, &got));
    CHECK(got && otls_buffer_len(got) == 4 &&
          memcmp(otls_buffer_data(got), "ping", 4) == 0);
    otls_buffer_free(got);
    CHECK_OK(otls_dtls_connection_recv(s, &got));
    CHECK(got == NULL);

    CHECK_OK(otls_dtls_connection_close(c));
    dtls_run(c, s, &ec, &es);
    CHECK_OK(otls_dtls_connection_peer_has_closed(s, &v));
    CHECK(v == 1);
    CHECK_OK(otls_dtls_connection_is_closed(c, &v));
    CHECK(v == 1);

    otls_dtls_connection_free(c);
    otls_dtls_connection_free(s);

    /* Hardened DTLS 1.2 needs a configuration that allows TLS 1.2. */
    CHECK_ST(otls_dtls_client_connection_new_hardened_dtls12(
                 cc, "server.example", &c),
             OTLS_ERR_CONFIG);
    /* The hooks are released with their last user, exactly once. */
    CHECK(ca.freed == 0 && sa.freed == 0);
    otls_client_config_free(cc);
    otls_server_config_free(sc);
    CHECK(ca.freed == 1 && sa.freed == 1);
}

/*
 * Regression (use after free): connections keep the audit hook alive after
 * their configuration is freed, so the application state must live until
 * user_free. The state is on the heap and freed by user_free: a call after
 * the release is a use after free that ASan / valgrind report.
 */
static void audit_hook_outlives_config(const char *dir) {
    struct audit *ca = calloc(1, sizeof *ca);
    struct audit *sa = calloc(1, sizeof *sa);
    CHECK(ca && sa);
    otls_client_config_builder *cb = NULL;
    CHECK_OK(otls_client_config_builder_new(&cb));
    otls_trust_store *st = load_store(dir, "ca.pem");
    CHECK_OK(otls_client_config_builder_set_trust_store(cb, st));
    otls_trust_store_free(st);
    CHECK_OK(otls_client_config_builder_add_alpn(cb, (const uint8_t *)"coap",
                                                 4));
    /* Replacing a hook releases the previous one once nothing uses it. */
    struct audit first = {0, 0, 0};
    CHECK_OK(otls_client_config_builder_set_audit_hook(cb, on_handshake,
                                                       &first, on_release));
    CHECK_OK(otls_client_config_builder_set_audit_hook(cb, on_handshake, ca,
                                                       on_heap_release));
    CHECK(first.freed == 1);
    otls_client_config *cc = NULL;
    CHECK_OK(otls_client_config_builder_build(cb, &cc));
    otls_client_config_builder_free(cb);
    otls_server_config *sc = NULL;
    otls_server_config_builder *sb = NULL;
    otls_identity *id = load_identity(dir, "server.pem", "server.key");
    CHECK_OK(otls_server_config_builder_new(id, &sb));
    otls_identity_free(id);
    CHECK_OK(otls_server_config_builder_add_alpn(sb, (const uint8_t *)"coap",
                                                 4));
    CHECK_OK(otls_server_config_builder_set_audit_hook(sb, on_handshake, sa,
                                                       on_heap_release));
    CHECK_OK(otls_server_config_builder_build(sb, &sc));
    otls_server_config_builder_free(sb);

    otls_dtls_connection *c = NULL, *s = NULL;
    CHECK_OK(otls_dtls_client_connection_new(cc, "server.example", &c));
    CHECK_OK(otls_dtls_server_connection_new(sc, &s));
    otls_client_config_free(cc);
    otls_server_config_free(sc);
    CHECK(heap_hooks_released == 0);

    otls_status ec, es;
    dtls_run(c, s, &ec, &es);
    CHECK_OK(ec);
    CHECK_OK(es);
    CHECK(ca->calls == 1 && ca->version == 0xFEFC);
    CHECK(sa->calls == 1 && sa->version == 0xFEFC);
    otls_dtls_connection_free(c);
    CHECK(heap_hooks_released == 1);
    otls_dtls_connection_free(s);
    CHECK(heap_hooks_released == 2);
}

static void shared_store(const char *dir) {
    otls_trust_store *wrong = load_store(dir, "other-ca.pem");
    otls_trust_store *right = load_store(dir, "ca.pem");
    otls_shared_trust_store *shared = NULL;
    CHECK_OK(otls_shared_trust_store_new(wrong, &shared));
    otls_client_config *cc = client_cfg(dir, shared, NULL, "coap");
    otls_server_config *sc = server_cfg(dir, NULL, "coap");

    otls_dtls_connection *c = NULL, *s = NULL;
    otls_status ec, es;
    CHECK_OK(otls_dtls_client_connection_new(cc, "server.example", &c));
    CHECK_OK(otls_dtls_server_connection_new(sc, &s));
    dtls_run(c, s, &ec, &es);
    CHECK_ST(ec, OTLS_ERR_CERTIFICATE);
    otls_dtls_connection_free(c);
    otls_dtls_connection_free(s);

    /* New handshakes see the replaced anchors. */
    CHECK_OK(otls_shared_trust_store_replace(shared, right));
    CHECK_OK(otls_dtls_client_connection_new(cc, "server.example", &c));
    CHECK_OK(otls_dtls_server_connection_new(sc, &s));
    dtls_run(c, s, &ec, &es);
    CHECK_OK(ec);
    CHECK_OK(es);
    otls_dtls_connection_free(c);
    otls_dtls_connection_free(s);

    /* Shared client authentication on the server side. */
    otls_server_config_builder *b = NULL;
    otls_identity *id = load_identity(dir, "server.pem", "server.key");
    CHECK_OK(otls_server_config_builder_new(id, &b));
    otls_identity_free(id);
    CHECK_OK(otls_server_config_builder_set_client_auth_shared(
        b, OTLS_CLIENT_AUTH_REQUIRED, shared));
    CHECK_ST(otls_server_config_builder_set_client_auth_shared(b, 7, shared),
             OTLS_ERR_INVALID_INPUT);
    otls_server_config *sc2 = NULL;
    CHECK_OK(otls_server_config_builder_build(b, &sc2));
    otls_server_config_builder_free(b);
    otls_server_config_free(sc2);

    otls_client_config_free(cc);
    otls_server_config_free(sc);
    otls_shared_trust_store_free(shared);
    otls_trust_store_free(wrong);
    otls_trust_store_free(right);
}

struct keys {
    otls_quic_keys *k[8];
    int n;
};

static void grab(otls_quic_tls *q, struct keys *ks) {
    for (int l = OTLS_LEVEL_INITIAL; l <= OTLS_LEVEL_ONE_RTT; l++) {
        otls_quic_keys *k = NULL;
        CHECK_OK(otls_quic_tls_keys(q, l, &k));
        if (k && ks->n < 8)
            ks->k[ks->n++] = k;
        else
            otls_quic_keys_free(k);
    }
}

/* Secret of `level` in direction `write` (exactly one expected). */
static otls_buffer *secret(const struct keys *ks, int level, int write) {
    otls_buffer *found = NULL;
    for (int i = 0; i < ks->n; i++) {
        int l = -1;
        CHECK_OK(otls_quic_keys_level(ks->k[i], &l));
        if (l != level)
            continue;
        otls_buffer *b = NULL;
        CHECK_OK(write ? otls_quic_keys_write_secret(ks->k[i], &b)
                       : otls_quic_keys_read_secret(ks->k[i], &b));
        if (b) {
            CHECK(found == NULL);
            otls_buffer_free(found);
            found = b;
        }
    }
    CHECK(found != NULL);
    return found;
}

static int same(const otls_buffer *a, const otls_buffer *b) {
    return a && b && otls_buffer_len(a) == otls_buffer_len(b) &&
           memcmp(otls_buffer_data(a), otls_buffer_data(b),
                  otls_buffer_len(a)) == 0;
}

static void quic(const char *dir) {
    static const uint8_t CTP[] = {0x01, 0x02, 0x03};
    static const uint8_t STP[] = {0x0A, 0x0B};
    otls_client_config *cc = client_cfg(dir, NULL, NULL, "h3");
    otls_server_config *sc = server_cfg(dir, NULL, "h3");
    otls_quic_tls *c = NULL, *s = NULL;
    CHECK_OK(otls_quic_tls_client_new(cc, "server.example", CTP, sizeof CTP,
                                      &c));
    CHECK_OK(otls_quic_tls_server_new(sc, STP, sizeof STP, &s));
    otls_buffer *tp = NULL;
    CHECK_OK(otls_quic_tls_peer_transport_parameters(c, &tp));
    CHECK(tp == NULL);

    struct keys ck = {{0}, 0}, sk = {{0}, 0};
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
        CHECK(level == -1);
        grab(s, &sk);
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
        grab(c, &ck);
        if (!moved)
            break;
    }
    CHECK_OK(rc);
    CHECK_OK(rs);
    int v = 1;
    CHECK_OK(otls_quic_tls_is_handshaking(c, &v));
    CHECK(v == 0);

    /* Secrets match per level and direction. */
    for (int l = OTLS_LEVEL_HANDSHAKE; l <= OTLS_LEVEL_ONE_RTT; l++) {
        otls_buffer *cw = secret(&ck, l, 1), *sr = secret(&sk, l, 0);
        otls_buffer *sw = secret(&sk, l, 1), *cr = secret(&ck, l, 0);
        CHECK(same(cw, sr));
        CHECK(same(sw, cr));
        CHECK(!same(cw, cr));
        otls_buffer_free(cw);
        otls_buffer_free(sr);
        otls_buffer_free(sw);
        otls_buffer_free(cr);
    }
    uint16_t suite = 0;
    CHECK(ck.n > 0);
    CHECK_OK(otls_quic_keys_cipher_suite(ck.k[0], &suite));
    CHECK(suite >= 0x1301 && suite <= 0x1303);

    CHECK_OK(otls_quic_tls_peer_transport_parameters(c, &tp));
    CHECK(tp && otls_buffer_len(tp) == sizeof STP &&
          memcmp(otls_buffer_data(tp), STP, sizeof STP) == 0);
    otls_buffer_free(tp);
    CHECK_OK(otls_quic_tls_local_transport_parameters(c, &tp));
    CHECK(otls_buffer_len(tp) == sizeof CTP);
    otls_buffer_free(tp);
    otls_buffer *name = NULL;
    CHECK_OK(otls_quic_tls_server_name(s, &name));
    CHECK(strcmp((const char *)otls_buffer_data(name), "server.example") == 0);
    otls_buffer_free(name);
    otls_connection_info *info = NULL;
    CHECK_OK(otls_quic_tls_get_info(c, &info));
    otls_buffer *alpn = NULL;
    CHECK_OK(otls_connection_info_alpn_protocol(info, &alpn));
    CHECK(alpn && otls_buffer_len(alpn) == 2);
    otls_buffer_free(alpn);
    otls_connection_info_free(info);
    uint64_t err = 0;
    int present = 1;
    CHECK_OK(otls_quic_tls_crypto_error_code(c, &err, &present));
    CHECK(present == 0);

    /* Exported Authenticators (RFC 9261) on the QUIC-TLS endpoints. */
    otls_identity *other = load_identity(dir, "other.pem", "other.key");
    otls_identity *client_id = load_identity(dir, "client.pem", "client.key");
    otls_trust_store *store = load_store(dir, "ca.pem");
    otls_buffer *req = NULL, *auth = NULL;
    CHECK_ST(otls_quic_tls_exported_authenticator_request(c, NULL, store, &req),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_quic_tls_exported_authenticator_request(c, "other.example",
                                                          NULL, &req));
    CHECK_OK(otls_quic_tls_exported_authenticator(
        s, otls_buffer_data(req), otls_buffer_len(req), other, &auth));
    otls_certificate_chain *chain = NULL;
    CHECK_OK(otls_quic_tls_validate_exported_authenticator(
        c, otls_buffer_data(req), otls_buffer_len(req), otls_buffer_data(auth),
        otls_buffer_len(auth), &chain));
    CHECK(chain != NULL);
    otls_verified_chain *path = NULL;
    CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_SERVER,
                                           "other.example", NULL, &path));
    otls_verified_chain_free(path);
    otls_certificate_chain_free(chain);
    otls_buffer_free(auth);
    otls_buffer_free(req);
    CHECK_OK(otls_quic_tls_exported_authenticator_request(s, NULL, store, &req));
    CHECK_OK(otls_quic_tls_exported_authenticator(
        c, otls_buffer_data(req), otls_buffer_len(req), client_id, &auth));
    size_t alen = otls_buffer_len(auth);
    uint8_t *bad = malloc(alen);
    CHECK(bad != NULL);
    memcpy(bad, otls_buffer_data(auth), alen);
    bad[alen - 1] ^= 1;
    chain = NULL;
    CHECK_ST(otls_quic_tls_validate_exported_authenticator(
                 s, otls_buffer_data(req), otls_buffer_len(req), bad, alen,
                 &chain),
             OTLS_ERR_PROTOCOL);
    free(bad);
    CHECK_OK(otls_quic_tls_validate_exported_authenticator(
        s, otls_buffer_data(req), otls_buffer_len(req), otls_buffer_data(auth),
        alen, &chain));
    CHECK(chain != NULL);
    otls_certificate_chain_free(chain);
    otls_buffer_free(auth);
    otls_buffer_free(req);
    CHECK_ST(otls_quic_tls_exported_authenticator(NULL, NULL, 0, NULL, &auth),
             OTLS_ERR_NULL_POINTER);
    otls_trust_store_free(store);
    otls_identity_free(client_id);
    otls_identity_free(other);

    for (int i = 0; i < ck.n; i++)
        otls_quic_keys_free(ck.k[i]);
    for (int i = 0; i < sk.n; i++)
        otls_quic_keys_free(sk.k[i]);
    otls_quic_tls_free(c);
    otls_quic_tls_free(s);

    /* Unknown level, data at the wrong level, missing ALPN. */
    CHECK_OK(otls_quic_tls_server_new(sc, STP, sizeof STP, &s));
    CHECK_ST(otls_quic_tls_read_handshake(s, 9, (const uint8_t *)"x", 1),
             OTLS_ERR_INVALID_INPUT);
    CHECK(otls_quic_tls_read_handshake(s, OTLS_LEVEL_ONE_RTT,
                                       (const uint8_t *)"\x01\x00\x00\x00", 4) !=
          OTLS_OK);
    CHECK_OK(otls_quic_tls_crypto_error_code(s, &err, &present));
    CHECK(present == 1 && err >= 0x100 && err <= 0x1FF);
    otls_quic_tls_free(s);
    otls_client_config_builder *b = NULL;
    CHECK_OK(otls_client_config_builder_new(&b));
    otls_trust_store *ts = load_store(dir, "ca.pem");
    CHECK_OK(otls_client_config_builder_set_trust_store(b, ts));
    otls_trust_store_free(ts);
    otls_client_config *no_alpn = NULL;
    CHECK_OK(otls_client_config_builder_build(b, &no_alpn));
    otls_client_config_builder_free(b);
    c = NULL;
    CHECK_ST(otls_quic_tls_client_new(no_alpn, "server.example", CTP,
                                      sizeof CTP, &c),
             OTLS_ERR_INVALID_INPUT);
    CHECK(c == NULL);
    otls_client_config_free(no_alpn);
    otls_client_config_free(cc);
    otls_server_config_free(sc);
}

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    dtls(argv[1]);
    audit_hook_outlives_config(argv[1]);
    shared_store(argv[1]);
    quic(argv[1]);
    return finish("test_dtls_quic");
}
