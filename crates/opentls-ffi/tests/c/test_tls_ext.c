/*
 * TLS extensions with their own API (decisions.md section 1.35, wave D)
 * through the C ABI: Exported Authenticators both ways (declined, tampered,
 * replayed, wrong side), the external PSK importer (selected, other
 * context, bad arguments), Delegated Credentials (server and client,
 * refusals), the experimental composite ML-DSA schemes (opt-in), DTLS
 * connection IDs (routing, new and spare IDs, request, bad settings),
 * Exported Authenticators on DTLS 1.3 and hardened DTLS 1.2 connections.
 */
#include "common.h"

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

static void pump(otls_connection *a, otls_connection *b, otls_status *sa,
                 otls_status *sb) {
    *sa = *sb = OTLS_OK;
    for (int i = 0; i < 64; i++) {
        otls_buffer *ab = NULL, *ba = NULL;
        CHECK_OK(otls_connection_take_tls(a, &ab));
        size_t moved = otls_buffer_len(ab);
        if (moved && *sb == OTLS_OK)
            *sb = feed(b, ab);
        otls_buffer_free(ab);
        CHECK_OK(otls_connection_take_tls(b, &ba));
        moved += otls_buffer_len(ba);
        if (otls_buffer_len(ba) && *sa == OTLS_OK)
            *sa = feed(a, ba);
        otls_buffer_free(ba);
        if (moved == 0)
            break;
    }
}

/* Client builder trusting ca.pem. */
static otls_client_config_builder *client_builder(const char *dir) {
    otls_client_config_builder *b = NULL;
    CHECK_OK(otls_client_config_builder_new(&b));
    otls_trust_store *s = load_store(dir, "ca.pem");
    CHECK_OK(otls_client_config_builder_set_trust_store(b, s));
    otls_trust_store_free(s);
    return b;
}

static otls_server_config_builder *server_builder(const otls_identity *id) {
    otls_server_config_builder *b = NULL;
    CHECK_OK(otls_server_config_builder_new(id, &b));
    return b;
}

static otls_client_config *build_client(otls_client_config_builder *b) {
    otls_client_config *c = NULL;
    CHECK_OK(otls_client_config_builder_build(b, &c));
    otls_client_config_builder_free(b);
    return c;
}

static otls_server_config *build_server(otls_server_config_builder *b) {
    otls_server_config *c = NULL;
    CHECK_OK(otls_server_config_builder_build(b, &c));
    otls_server_config_builder_free(b);
    return c;
}

/* Handshake; frees the configurations; statuses in *sc / *ss. */
static void connect_pair(otls_client_config *cc, otls_server_config *sc,
                         otls_connection **cl, otls_connection **sv,
                         otls_status *st_c, otls_status *st_s) {
    CHECK_OK(otls_client_connection_new(cc, "server.example", cl));
    CHECK_OK(otls_server_connection_new(sc, sv));
    otls_client_config_free(cc);
    otls_server_config_free(sc);
    pump(*cl, *sv, st_c, st_s);
}

static int buffer_is(const otls_buffer *b, const char *text) {
    return b && otls_buffer_len(b) == strlen(text) &&
           memcmp(otls_buffer_data(b), text, strlen(text)) == 0;
}

/* ------------------------------------------- exported authenticators */

static void exported_authenticators(const char *dir) {
    otls_identity *server = load_identity(dir, "server.pem", "server.key");
    otls_identity *other = load_identity(dir, "other.pem", "other.key");
    otls_identity *client = load_identity(dir, "client.pem", "client.key");
    otls_trust_store *store = load_store(dir, "ca.pem");
    otls_connection *cl = NULL, *sv = NULL;
    otls_status a, b;

    /* Refused before the handshake. */
    otls_client_config *cc = build_client(client_builder(dir));
    otls_buffer *req = NULL;
    CHECK_OK(otls_client_connection_new(cc, "server.example", &cl));
    CHECK_ST(otls_connection_exported_authenticator_request(cl, NULL, NULL, &req),
             OTLS_ERR_INVALID_INPUT);
    otls_connection_free(cl);

    connect_pair(cc, build_server(server_builder(server)), &cl, &sv, &a, &b);
    CHECK_OK(a);
    CHECK_OK(b);

    /* Client asks the server to prove other.example. */
    CHECK_ST(otls_connection_exported_authenticator_request(cl, "x", store, &req),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_connection_exported_authenticator_request(NULL, NULL, NULL, &req),
             OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_connection_exported_authenticator_request(cl, "other.example",
                                                            NULL, &req));
    otls_buffer *name = NULL;
    CHECK_OK(otls_exported_authenticator_request_server_name(
        otls_buffer_data(req), otls_buffer_len(req), &name));
    CHECK(buffer_is(name, "other.example"));
    otls_buffer_free(name);
    otls_buffer *auth = NULL;
    CHECK_OK(otls_connection_exported_authenticator(
        sv, otls_buffer_data(req), otls_buffer_len(req), other, &auth));
    otls_buffer *ctx = NULL;
    CHECK_OK(otls_exported_authenticator_context(otls_buffer_data(auth),
                                                 otls_buffer_len(auth), &ctx));
    CHECK(ctx && otls_buffer_len(ctx) == 32);
    otls_buffer_free(ctx);

    /* Tampered: refused, the request stays usable. */
    size_t alen = otls_buffer_len(auth);
    uint8_t *bad = malloc(alen);
    memcpy(bad, otls_buffer_data(auth), alen);
    bad[alen - 1] ^= 1;
    otls_certificate_chain *chain = NULL;
    CHECK_ST(otls_connection_validate_exported_authenticator(
                 cl, otls_buffer_data(req), otls_buffer_len(req), bad, alen,
                 &chain),
             OTLS_ERR_PROTOCOL);
    free(bad);
    CHECK_OK(otls_connection_validate_exported_authenticator(
        cl, otls_buffer_data(req), otls_buffer_len(req), otls_buffer_data(auth),
        alen, &chain));
    CHECK(chain != NULL);
    otls_verified_chain *path = NULL;
    CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_SERVER,
                                           "other.example", NULL, &path));
    otls_verified_chain_free(path);
    path = NULL;
    CHECK_ST(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_SERVER,
                                           "server.example", NULL, &path),
             OTLS_ERR_CERTIFICATE);
    otls_certificate_chain_free(chain);
    chain = NULL;
    /* Replay: refused. */
    CHECK_ST(otls_connection_validate_exported_authenticator(
                 cl, otls_buffer_data(req), otls_buffer_len(req),
                 otls_buffer_data(auth), alen, &chain),
             OTLS_ERR_PROTOCOL);
    otls_buffer_free(auth);
    otls_buffer_free(req);

    /* Spontaneous server authenticator; one without identity refused. */
    CHECK_ST(otls_connection_exported_authenticator(sv, NULL, 0, NULL, &auth),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_connection_exported_authenticator(sv, NULL, 0, other, &auth));
    CHECK_OK(otls_connection_validate_exported_authenticator(
        cl, NULL, 0, otls_buffer_data(auth), otls_buffer_len(auth), &chain));
    CHECK(chain != NULL);
    otls_certificate_chain_free(chain);
    otls_buffer_free(auth);

    /* Server asks the client; the client answers, then declines. */
    CHECK_OK(otls_connection_exported_authenticator_request(sv, NULL, store, &req));
    CHECK_OK(otls_exported_authenticator_request_server_name(
        otls_buffer_data(req), otls_buffer_len(req), &name));
    CHECK(name == NULL);
    /* A client must answer a request. */
    CHECK_ST(otls_connection_exported_authenticator(cl, NULL, 0, client, &auth),
             OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_connection_exported_authenticator(
        cl, otls_buffer_data(req), otls_buffer_len(req), client, &auth));
    chain = NULL;
    CHECK_OK(otls_connection_validate_exported_authenticator(
        sv, otls_buffer_data(req), otls_buffer_len(req), otls_buffer_data(auth),
        otls_buffer_len(auth), &chain));
    CHECK(chain != NULL);
    CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_CLIENT, NULL,
                                           NULL, &path));
    otls_verified_chain_free(path);
    otls_certificate_chain_free(chain);
    otls_buffer_free(auth);
    otls_buffer_free(req);

    CHECK_OK(otls_connection_exported_authenticator_request(sv, NULL, NULL, &req));
    CHECK_OK(otls_connection_exported_authenticator(
        cl, otls_buffer_data(req), otls_buffer_len(req), NULL, &auth));
    CHECK_OK(otls_exported_authenticator_context(otls_buffer_data(auth),
                                                 otls_buffer_len(auth), &ctx));
    CHECK(ctx == NULL);
    chain = (otls_certificate_chain *)1;
    CHECK_OK(otls_connection_validate_exported_authenticator(
        sv, otls_buffer_data(req), otls_buffer_len(req), otls_buffer_data(auth),
        otls_buffer_len(auth), &chain));
    CHECK(chain == NULL);
    otls_buffer_free(auth);
    otls_buffer_free(req);
    CHECK_ST(otls_exported_authenticator_context((const uint8_t *)"\xff", 1, &ctx),
             OTLS_ERR_PROTOCOL);

    otls_connection_free(cl);
    otls_connection_free(sv);
    otls_trust_store_free(store);
    otls_identity_free(client);
    otls_identity_free(other);
    otls_identity_free(server);
}

/* ---------------------------------------------------- PSK importer */

static const uint8_t KEY[32] = {0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
                                0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
                                0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
                                0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42};

static void psk_importer(const char *dir) {
    const uint8_t *id = (const uint8_t *)"device-17";
    otls_identity *server = load_identity(dir, "server.pem", "server.key");

    /* Bad arguments. */
    otls_client_config_builder *cb = client_builder(dir);
    CHECK_ST(otls_client_config_builder_set_imported_psk(cb, id, 9, KEY, 8,
                                                         OTLS_PSK_HASH_SHA256,
                                                         NULL, 0),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_client_config_builder_set_imported_psk(cb, id, 9, KEY, 32, 7,
                                                         NULL, 0),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_client_config_builder_set_imported_psk(cb, NULL, 9, KEY, 32,
                                                         OTLS_PSK_HASH_SHA256,
                                                         NULL, 0),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_client_config_builder_set_imported_psk(NULL, id, 9, KEY, 32,
                                                         OTLS_PSK_HASH_SHA256,
                                                         NULL, 0),
             OTLS_ERR_NULL_POINTER);

    /* Same identity, key and context: the PSK authenticates. */
    CHECK_OK(otls_client_config_builder_set_imported_psk(
        cb, id, 9, KEY, 32, OTLS_PSK_HASH_SHA256, (const uint8_t *)"v1", 2));
    otls_server_config_builder *sb = server_builder(server);
    CHECK_OK(otls_server_config_builder_add_imported_psk(
        sb, (const uint8_t *)"other", 5, KEY, 32, OTLS_PSK_HASH_SHA384, NULL, 0));
    CHECK_OK(otls_server_config_builder_add_imported_psk(
        sb, id, 9, KEY, 32, OTLS_PSK_HASH_SHA256, (const uint8_t *)"v1", 2));
    otls_connection *cl = NULL, *sv = NULL;
    otls_status a, b;
    connect_pair(build_client(cb), build_server(sb), &cl, &sv, &a, &b);
    CHECK_OK(a);
    CHECK_OK(b);
    otls_buffer *seen = NULL;
    CHECK_OK(otls_connection_external_psk_identity(cl, &seen));
    CHECK(buffer_is(seen, "device-17"));
    otls_buffer_free(seen);
    CHECK_OK(otls_connection_external_psk_identity(sv, &seen));
    CHECK(buffer_is(seen, "device-17"));
    otls_buffer_free(seen);
    otls_connection_free(cl);
    otls_connection_free(sv);

    /* Another context: certificate fallback, no PSK. */
    cb = client_builder(dir);
    CHECK_OK(otls_client_config_builder_set_imported_psk(
        cb, id, 9, KEY, 32, OTLS_PSK_HASH_SHA256, (const uint8_t *)"v2", 2));
    sb = server_builder(server);
    CHECK_OK(otls_server_config_builder_add_imported_psk(
        sb, id, 9, KEY, 32, OTLS_PSK_HASH_SHA256, (const uint8_t *)"v1", 2));
    connect_pair(build_client(cb), build_server(sb), &cl, &sv, &a, &b);
    CHECK_OK(a);
    CHECK_OK(b);
    seen = (otls_buffer *)1;
    CHECK_OK(otls_connection_external_psk_identity(cl, &seen));
    CHECK(seen == NULL);
    otls_connection_free(cl);
    otls_connection_free(sv);
    otls_identity_free(server);
}

/* --------------------------------------------- delegated credentials */

static void delegated_credentials(const char *dir) {
    otls_identity *base = load_identity(dir, "server-dc.pem", "server-dc.key");
    otls_identity *plain = load_identity(dir, "server.pem", "server.key");
    otls_key_pair *dc_key = NULL;
    CHECK_OK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &dc_key));
    otls_public_key *dc_pub = NULL;
    CHECK_OK(otls_key_pair_public_key(dc_key, &dc_pub));

    otls_buffer *dc = NULL;
    CHECK_ST(otls_delegated_credential_issue(plain, dc_pub, OTLS_DELEGATION_SERVER,
                                             3600, &dc),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_delegated_credential_issue(base, dc_pub, OTLS_DELEGATION_SERVER,
                                             8 * 86400, &dc),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_delegated_credential_issue(base, dc_pub, 9, 3600, &dc),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_delegated_credential_issue(base, dc_pub, OTLS_DELEGATION_SERVER,
                                             3600, &dc));
    otls_identity *served = NULL;
    /* Wrong private key, malformed credential. */
    otls_key_pair *other = NULL;
    CHECK_OK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &other));
    CHECK_ST(otls_identity_with_delegated_credential(
                 base, otls_buffer_data(dc), otls_buffer_len(dc), other, &served),
             OTLS_ERR_INVALID_INPUT);
    CHECK(otls_identity_with_delegated_credential(base, (const uint8_t *)"x", 1,
                                                  dc_key, &served) != OTLS_OK);
    CHECK_OK(otls_identity_with_delegated_credential(
        base, otls_buffer_data(dc), otls_buffer_len(dc), dc_key, &served));

    /* Client accepting credentials. */
    otls_client_config_builder *cb = client_builder(dir);
    CHECK_OK(otls_client_config_builder_accept_delegated_credentials(cb));
    otls_connection *cl = NULL, *sv = NULL;
    otls_status a, b;
    connect_pair(build_client(cb), build_server(server_builder(served)), &cl, &sv,
                 &a, &b);
    CHECK_OK(a);
    CHECK_OK(b);
    otls_buffer *peer = NULL;
    CHECK_OK(otls_connection_peer_delegated_credential(cl, &peer));
    CHECK(peer && otls_buffer_len(peer) == otls_buffer_len(dc) &&
          memcmp(otls_buffer_data(peer), otls_buffer_data(dc),
                 otls_buffer_len(dc)) == 0);
    otls_buffer_free(peer);
    int used = 0;
    CHECK_OK(otls_connection_used_delegated_credential(sv, &used));
    CHECK(used == 1);
    otls_connection_free(cl);
    otls_connection_free(sv);

    /* Client not accepting them: certificate key, no credential. */
    connect_pair(build_client(client_builder(dir)),
                 build_server(server_builder(served)), &cl, &sv, &a, &b);
    CHECK_OK(a);
    CHECK_OK(b);
    peer = (otls_buffer *)1;
    CHECK_OK(otls_connection_peer_delegated_credential(cl, &peer));
    CHECK(peer == NULL);
    CHECK_OK(otls_connection_used_delegated_credential(sv, &used));
    CHECK(used == 0);
    otls_connection_free(cl);
    otls_connection_free(sv);
    otls_buffer_free(dc);
    otls_identity_free(served);

    /* Client credential, server requesting client authentication. */
    otls_identity *cbase = load_identity(dir, "client-dc.pem", "client-dc.key");
    CHECK_OK(otls_delegated_credential_issue(cbase, dc_pub, OTLS_DELEGATION_CLIENT,
                                             600, &dc));
    otls_identity *cid = NULL;
    CHECK_OK(otls_identity_with_delegated_credential(
        cbase, otls_buffer_data(dc), otls_buffer_len(dc), dc_key, &cid));
    cb = client_builder(dir);
    CHECK_OK(otls_client_config_builder_set_identity(cb, cid));
    otls_server_config_builder *sb = server_builder(plain);
    otls_trust_store *store = load_store(dir, "ca.pem");
    CHECK_OK(otls_server_config_builder_set_client_auth(
        sb, OTLS_CLIENT_AUTH_REQUIRED, store));
    otls_trust_store_free(store);
    CHECK_OK(otls_server_config_builder_accept_client_delegated_credentials(sb));
    connect_pair(build_client(cb), build_server(sb), &cl, &sv, &a, &b);
    CHECK_OK(a);
    CHECK_OK(b);
    CHECK_OK(otls_connection_used_delegated_credential(cl, &used));
    CHECK(used == 1);
    CHECK_OK(otls_connection_peer_delegated_credential(sv, &peer));
    CHECK(peer != NULL);
    otls_buffer_free(peer);
    otls_connection_free(cl);
    otls_connection_free(sv);

    otls_buffer_free(dc);
    otls_identity_free(cid);
    otls_identity_free(cbase);
    otls_key_pair_free(other);
    otls_public_key_free(dc_pub);
    otls_key_pair_free(dc_key);
    otls_identity_free(plain);
    otls_identity_free(base);
}

/* ------------------------------------------------ composite schemes */

static void composite(const char *dir) {
    otls_identity *id =
        load_identity(dir, "server-composite.pem", "server-composite.key");
    otls_client_config_builder *cb = client_builder(dir);
    CHECK_OK(otls_client_config_builder_enable_experimental_composite_signatures(cb));
    otls_connection *cl = NULL, *sv = NULL;
    otls_status a, b;
    connect_pair(build_client(cb), build_server(server_builder(id)), &cl, &sv, &a,
                 &b);
    CHECK_OK(a);
    CHECK_OK(b);
    otls_connection_info *info = NULL;
    CHECK_OK(otls_connection_get_info(cl, &info));
    int pq = 0;
    CHECK_OK(otls_connection_info_peer_signature_is_post_quantum(info, &pq));
    CHECK(pq == 1);
    otls_connection_info_free(info);
    otls_connection_free(cl);
    otls_connection_free(sv);

    /* Without the opt-in: no common signature scheme. */
    connect_pair(build_client(client_builder(dir)),
                 build_server(server_builder(id)), &cl, &sv, &a, &b);
    CHECK(a != OTLS_OK && b != OTLS_OK);
    otls_connection_free(cl);
    otls_connection_free(sv);

    otls_server_config_builder *sb = server_builder(id);
    CHECK_OK(otls_server_config_builder_enable_experimental_composite_signatures(sb));
    otls_server_config_free(build_server(sb));
    CHECK_ST(otls_client_config_builder_enable_experimental_composite_signatures(NULL),
             OTLS_ERR_NULL_POINTER);
    otls_identity_free(id);
}

/* ---------------------------------------------- DTLS connection IDs */

static int move(otls_dtls_connection *from, otls_dtls_connection *to,
                uint64_t now, otls_buffer **last) {
    int moved = 0;
    for (;;) {
        otls_buffer *d = NULL;
        CHECK_OK(otls_dtls_connection_take_datagram(from, now, &d));
        if (!d)
            break;
        moved++;
        CHECK_OK(otls_dtls_connection_read_datagram(to, now, otls_buffer_data(d),
                                                   otls_buffer_len(d)));
        if (last) {
            otls_buffer_free(*last);
            *last = d;
        } else {
            otls_buffer_free(d);
        }
    }
    return moved;
}

/* Exchanges datagrams, firing timers, until both sides are established. */
static uint64_t dtls_run(otls_dtls_connection *c, otls_dtls_connection *s,
                         uint64_t now) {
    for (int i = 0; i < 64; i++) {
        int m = move(c, s, now, NULL);
        m += move(s, c, now, NULL);
        if (m)
            continue;
        int ec = 0, es = 0;
        CHECK_OK(otls_dtls_connection_is_established(c, &ec));
        CHECK_OK(otls_dtls_connection_is_established(s, &es));
        if (ec && es)
            break;
        uint64_t tc = 0, ts = 0;
        int pc = 0, ps = 0;
        CHECK_OK(otls_dtls_connection_next_timeout(c, &tc, &pc));
        CHECK_OK(otls_dtls_connection_next_timeout(s, &ts, &ps));
        if (!pc && !ps)
            break;
        uint64_t t = pc && (!ps || tc < ts) ? tc : ts;
        if (t > now)
            now = t;
        CHECK_OK(otls_dtls_connection_handle_timeout(c, now));
        CHECK_OK(otls_dtls_connection_handle_timeout(s, now));
    }
    return now;
}

static void dtls_cid(const char *dir) {
    otls_identity *server = load_identity(dir, "server.pem", "server.key");

    /* Bad settings. */
    otls_client_config_builder *cb = client_builder(dir);
    CHECK_OK(otls_client_config_builder_set_dtls_connection_ids(cb, 256));
    otls_client_config *cc = NULL;
    CHECK_ST(otls_client_config_builder_build(cb, &cc), OTLS_ERR_CONFIG);
    CHECK_OK(otls_client_config_builder_set_dtls_connection_ids(cb, 4));
    cc = build_client(cb);
    otls_server_config_builder *sb = server_builder(server);
    CHECK_OK(otls_server_config_builder_set_dtls_connection_ids(sb, 8));
    otls_server_config *sc = build_server(sb);

    otls_dtls_connection *c = NULL, *s = NULL;
    CHECK_OK(otls_dtls_client_connection_new(cc, "server.example", &c));
    CHECK_OK(otls_dtls_server_connection_new(sc, &s));
    uint64_t now = dtls_run(c, s, 0);
    int flag = 0;
    CHECK_OK(otls_dtls_connection_connection_id_negotiated(c, &flag));
    CHECK(flag == 1);
    size_t n = 0;
    CHECK_OK(otls_dtls_connection_local_connection_id_count(s, &n));
    CHECK(n == 1);
    otls_buffer *sid = NULL, *peer = NULL;
    CHECK_OK(otls_dtls_connection_local_connection_id(s, 0, &sid));
    CHECK(sid && otls_buffer_len(sid) == 8);
    CHECK_ST(otls_dtls_connection_local_connection_id(s, 1, &peer),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_dtls_connection_peer_connection_id(c, &peer));
    CHECK(peer && otls_buffer_len(peer) == 8 &&
          memcmp(otls_buffer_data(peer), otls_buffer_data(sid), 8) == 0);
    otls_buffer_free(peer);

    /* Routing by connection ID. */
    CHECK_OK(otls_dtls_connection_send(c, (const uint8_t *)"ping", 4));
    otls_buffer *d = NULL;
    CHECK_OK(otls_dtls_connection_take_datagram(c, now, &d));
    otls_buffer *routed = NULL;
    CHECK_OK(otls_dtls_datagram_connection_id(otls_buffer_data(d),
                                              otls_buffer_len(d), 8, &routed));
    CHECK(routed && memcmp(otls_buffer_data(routed), otls_buffer_data(sid), 8) == 0);
    otls_buffer_free(routed);
    CHECK_OK(otls_dtls_connection_read_datagram(s, now, otls_buffer_data(d),
                                               otls_buffer_len(d)));
    CHECK_OK(otls_dtls_connection_last_datagram_is_newest(s, &flag));
    CHECK(flag == 1);
    CHECK_OK(otls_dtls_connection_read_datagram(s, now, otls_buffer_data(d),
                                               otls_buffer_len(d)));
    CHECK_OK(otls_dtls_connection_last_datagram_is_newest(s, &flag));
    CHECK(flag == 0);
    otls_buffer_free(d);
    otls_buffer *msg = NULL;
    CHECK_OK(otls_dtls_connection_recv(s, &msg));
    CHECK(buffer_is(msg, "ping"));
    otls_buffer_free(msg);
    CHECK_OK(otls_dtls_datagram_connection_id((const uint8_t *)"\x16", 1, 8,
                                              &routed));
    CHECK(routed == NULL);

    /* New spare IDs from the server, used by the client. */
    CHECK_ST(otls_dtls_connection_send_new_connection_ids(s, 2, 9),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_dtls_connection_send_new_connection_ids(s, 9,
                                                          OTLS_CONNECTION_ID_SPARE),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_dtls_connection_send_new_connection_ids(s, 2,
                                                          OTLS_CONNECTION_ID_SPARE));
    CHECK_OK(otls_dtls_connection_local_connection_id_count(s, &n));
    CHECK(n == 3);
    otls_buffer *fresh = NULL;
    CHECK_OK(otls_dtls_connection_local_connection_id(s, 1, &fresh));
    now = dtls_run(c, s, now);
    CHECK_OK(otls_dtls_connection_spare_peer_connection_ids(c, &n));
    CHECK(n == 2);
    CHECK_OK(otls_dtls_connection_use_spare_connection_id(c, &flag));
    CHECK(flag == 1);
    CHECK_OK(otls_dtls_connection_send(c, (const uint8_t *)"moved", 5));
    CHECK_OK(otls_dtls_connection_take_datagram(c, now, &d));
    CHECK_OK(otls_dtls_datagram_connection_id(otls_buffer_data(d),
                                              otls_buffer_len(d), 8, &routed));
    CHECK(routed && fresh &&
          memcmp(otls_buffer_data(routed), otls_buffer_data(fresh), 8) == 0);
    otls_buffer_free(routed);
    otls_buffer_free(fresh);
    CHECK_OK(otls_dtls_connection_read_datagram(s, now, otls_buffer_data(d),
                                               otls_buffer_len(d)));
    otls_buffer_free(d);
    CHECK_OK(otls_dtls_connection_recv(s, &msg));
    CHECK(buffer_is(msg, "moved"));
    otls_buffer_free(msg);

    /* The client asks for more. */
    CHECK_ST(otls_dtls_connection_request_connection_ids(c, 256),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_dtls_connection_request_connection_ids(c, 3));
    dtls_run(c, s, now);
    CHECK_OK(otls_dtls_connection_take_connection_id_request(s, &n));
    CHECK(n == 3);
    CHECK_OK(otls_dtls_connection_take_connection_id_request(s, &n));
    CHECK(n == 0);
    otls_buffer_free(sid);
    otls_dtls_connection_free(c);
    otls_dtls_connection_free(s);

    /* Only the client enables them: not negotiated. */
    CHECK_OK(otls_dtls_client_connection_new(cc, "server.example", &c));
    otls_server_config_free(sc);
    sc = build_server(server_builder(server));
    CHECK_OK(otls_dtls_server_connection_new(sc, &s));
    dtls_run(c, s, 0);
    CHECK_OK(otls_dtls_connection_connection_id_negotiated(c, &flag));
    CHECK(flag == 0);
    peer = (otls_buffer *)1;
    CHECK_OK(otls_dtls_connection_peer_connection_id(c, &peer));
    CHECK(peer == NULL);
    CHECK_ST(otls_dtls_connection_send_new_connection_ids(
                 c, 1, OTLS_CONNECTION_ID_IMMEDIATE),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_dtls_connection_local_connection_id_count(c, &n));
    CHECK(n == 0);
    otls_dtls_connection_free(c);
    otls_dtls_connection_free(s);
    otls_client_config_free(cc);
    otls_server_config_free(sc);
    otls_identity_free(server);
}

/* ------------------------- exported authenticators on DTLS (1.3, 1.2) */

static void dtls_exported_authenticators(const char *dir, int v12) {
    otls_identity *server = load_identity(dir, "server.pem", "server.key");
    otls_identity *other = load_identity(dir, "other.pem", "other.key");
    otls_identity *client = load_identity(dir, "client.pem", "client.key");
    otls_trust_store *store = load_store(dir, "ca.pem");
    otls_client_config_builder *cb = client_builder(dir);
    otls_server_config_builder *sb = server_builder(server);
    if (v12) {
        CHECK_OK(otls_client_config_builder_set_versions(
            cb, OTLS_VERSIONS_TLS13_AND_HARDENED_TLS12));
        CHECK_OK(otls_server_config_builder_set_versions(
            sb, OTLS_VERSIONS_TLS13_AND_HARDENED_TLS12));
    }
    otls_client_config *cc = build_client(cb);
    otls_server_config *sc = build_server(sb);
    otls_dtls_connection *c = NULL, *s = NULL;
    if (v12)
        CHECK_OK(otls_dtls_client_connection_new_hardened_dtls12(
            cc, "server.example", &c));
    else
        CHECK_OK(otls_dtls_client_connection_new(cc, "server.example", &c));
    CHECK_OK(otls_dtls_server_connection_new(sc, &s));

    /* Refused before the handshake. */
    otls_buffer *req = NULL, *auth = NULL;
    CHECK_ST(otls_dtls_connection_exported_authenticator_request(c, NULL, NULL,
                                                                 &req),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_dtls_connection_exported_authenticator_request(NULL, NULL,
                                                                 NULL, &req),
             OTLS_ERR_NULL_POINTER);
    uint64_t now = dtls_run(c, s, 0);
    int established = 0;
    CHECK_OK(otls_dtls_connection_is_established(c, &established));
    CHECK(established == 1);

    /* Client asks the server to prove other.example. */
    CHECK_ST(otls_dtls_connection_exported_authenticator_request(c, NULL, store,
                                                                 &req),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_dtls_connection_exported_authenticator_request(
        c, "other.example", NULL, &req));
    CHECK_OK(otls_dtls_connection_exported_authenticator(
        s, otls_buffer_data(req), otls_buffer_len(req), other, &auth));
    otls_certificate_chain *chain = NULL;
    CHECK_OK(otls_dtls_connection_validate_exported_authenticator(
        c, otls_buffer_data(req), otls_buffer_len(req), otls_buffer_data(auth),
        otls_buffer_len(auth), &chain));
    CHECK(chain != NULL);
    otls_verified_chain *path = NULL;
    CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_SERVER,
                                           "other.example", NULL, &path));
    otls_verified_chain_free(path);
    otls_certificate_chain_free(chain);
    chain = NULL;
    /* Replay: refused. */
    CHECK_ST(otls_dtls_connection_validate_exported_authenticator(
                 c, otls_buffer_data(req), otls_buffer_len(req),
                 otls_buffer_data(auth), otls_buffer_len(auth), &chain),
             OTLS_ERR_PROTOCOL);
    otls_buffer_free(auth);
    otls_buffer_free(req);

    /* Server asks the client; a client must answer a request. */
    CHECK_ST(otls_dtls_connection_exported_authenticator_request(
                 s, "x.example", NULL, &req),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_dtls_connection_exported_authenticator_request(s, NULL, store,
                                                                 &req));
    CHECK_ST(otls_dtls_connection_exported_authenticator(c, NULL, 0, client,
                                                         &auth),
             OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_dtls_connection_exported_authenticator(
        c, otls_buffer_data(req), otls_buffer_len(req), client, &auth));
    CHECK_ST(otls_dtls_connection_validate_exported_authenticator(
                 s, NULL, 0, otls_buffer_data(auth), otls_buffer_len(auth),
                 &chain),
             OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_dtls_connection_validate_exported_authenticator(
        s, otls_buffer_data(req), otls_buffer_len(req), otls_buffer_data(auth),
        otls_buffer_len(auth), &chain));
    CHECK(chain != NULL);
    CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_CLIENT, NULL,
                                           NULL, &path));
    otls_verified_chain_free(path);
    otls_certificate_chain_free(chain);
    otls_buffer_free(auth);
    otls_buffer_free(req);

    /* Spontaneous server authenticator, then a declined request. */
    CHECK_OK(otls_dtls_connection_exported_authenticator(s, NULL, 0, other,
                                                         &auth));
    chain = NULL;
    CHECK_OK(otls_dtls_connection_validate_exported_authenticator(
        c, NULL, 0, otls_buffer_data(auth), otls_buffer_len(auth), &chain));
    CHECK(chain != NULL);
    otls_certificate_chain_free(chain);
    otls_buffer_free(auth);
    CHECK_OK(otls_dtls_connection_exported_authenticator_request(s, NULL, NULL,
                                                                 &req));
    CHECK_OK(otls_dtls_connection_exported_authenticator(
        c, otls_buffer_data(req), otls_buffer_len(req), NULL, &auth));
    chain = (otls_certificate_chain *)1;
    CHECK_OK(otls_dtls_connection_validate_exported_authenticator(
        s, otls_buffer_data(req), otls_buffer_len(req), otls_buffer_data(auth),
        otls_buffer_len(auth), &chain));
    CHECK(chain == NULL);
    otls_buffer_free(auth);
    otls_buffer_free(req);

    /* Data still flows. */
    CHECK_OK(otls_dtls_connection_send(c, (const uint8_t *)"ea", 2));
    move(c, s, now, NULL);
    otls_buffer *msg = NULL;
    CHECK_OK(otls_dtls_connection_recv(s, &msg));
    CHECK(buffer_is(msg, "ea"));
    otls_buffer_free(msg);

    otls_dtls_connection_free(c);
    otls_dtls_connection_free(s);
    otls_client_config_free(cc);
    otls_server_config_free(sc);
    otls_trust_store_free(store);
    otls_identity_free(client);
    otls_identity_free(other);
    otls_identity_free(server);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s PKI_DIR\n", argv[0]);
        return 2;
    }
    exported_authenticators(argv[1]);
    psk_importer(argv[1]);
    delegated_credentials(argv[1]);
    composite(argv[1]);
    dtls_cid(argv[1]);
    dtls_exported_authenticators(argv[1], 0);
    dtls_exported_authenticators(argv[1], 1);
    return finish("test_tls_ext");
}
