/*
 * Client and server through the I/O-free API, in one process: the test
 * moves the bytes. Covers ALPN, client authentication, security profiles,
 * diagnostics (otls_connection_info), application data both ways,
 * close_notify, and the refusal paths (unknown issuer, wrong name).
 */
#include "common.h"

/* Feeds `buf` to `to` (read_tls / process until consumed). */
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

/* Shuttles bytes until nothing moves; first failure of each side. */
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

static otls_client_config *client_config(const char *dir, const char *ca,
                                         int profile, int with_identity) {
    otls_client_config_builder *b = NULL;
    CHECK_OK(otls_client_config_builder_new(&b));
    otls_trust_store *s = load_store(dir, ca);
    CHECK_OK(otls_client_config_builder_set_trust_store(b, s));
    otls_trust_store_free(s);
    CHECK_OK(otls_client_config_builder_add_alpn(b, (const uint8_t *)"h2", 2));
    CHECK_OK(otls_client_config_builder_add_alpn(
        b, (const uint8_t *)"http/1.1", 8));
    CHECK_OK(otls_client_config_builder_set_security_profile(b, profile));
    if (with_identity) {
        otls_identity *id = load_identity(dir, "client.pem", "client.key");
        CHECK_OK(otls_client_config_builder_set_identity(b, id));
        otls_identity_free(id);
    }
    otls_client_config *c = NULL;
    CHECK_OK(otls_client_config_builder_build(b, &c));
    otls_client_config_builder_free(b);
    return c;
}

static otls_server_config *server_config(const char *dir, int client_auth) {
    otls_identity *id = load_identity(dir, "server.pem", "server.key");
    otls_server_config_builder *b = NULL;
    CHECK_OK(otls_server_config_builder_new(id, &b));
    otls_identity_free(id);
    CHECK_OK(otls_server_config_builder_add_alpn(
        b, (const uint8_t *)"http/1.1", 8));
    if (client_auth) {
        otls_trust_store *s = load_store(dir, "ca.pem");
        CHECK_OK(otls_server_config_builder_set_client_auth(
            b, OTLS_CLIENT_AUTH_REQUIRED, s));
        otls_trust_store_free(s);
    }
    otls_server_config *c = NULL;
    CHECK_OK(otls_server_config_builder_build(b, &c));
    otls_server_config_builder_free(b);
    return c;
}

static void handshake_and_data(const char *dir) {
    otls_client_config *cc =
        client_config(dir, "ca.pem", OTLS_PROFILE_POST_QUANTUM_HYBRID, 1);
    otls_server_config *sc = server_config(dir, 1);
    otls_connection *cl = NULL, *sv = NULL;
    CHECK_OK(otls_client_connection_new(cc, "server.example", &cl));
    CHECK_OK(otls_server_connection_new(sc, &sv));
    /* Configurations may be freed once the connections exist. */
    otls_client_config_free(cc);
    otls_server_config_free(sc);

    int hs = 0;
    CHECK_OK(otls_connection_is_handshaking(cl, &hs));
    CHECK(hs == 1);
    /* Sending before the end of the handshake is refused. */
    CHECK_ST(otls_connection_send(cl, (const uint8_t *)"x", 1),
             OTLS_ERR_INVALID_INPUT);

    otls_status sa, sb;
    pump(cl, sv, &sa, &sb);
    CHECK_OK(sa);
    CHECK_OK(sb);
    CHECK_OK(otls_connection_is_handshaking(cl, &hs));
    CHECK(hs == 0);
    CHECK_OK(otls_connection_is_handshaking(sv, &hs));
    CHECK(hs == 0);

    /* Diagnostics, client side. */
    otls_connection_info *info = NULL;
    CHECK_OK(otls_connection_get_info(cl, &info));
    int v = 0;
    uint16_t code = 0;
    CHECK_OK(otls_connection_info_is_handshake_complete(info, &v));
    CHECK(v == 1);
    CHECK_OK(otls_connection_info_protocol_version(info, &code));
    CHECK(code == 0x0304);
    CHECK_OK(otls_connection_info_cipher_suite(info, &code));
    CHECK(code >= 0x1301 && code <= 0x1303);
    CHECK_OK(otls_connection_info_key_exchange_group(info, &code));
    CHECK(code != 0);
    CHECK_OK(otls_connection_info_is_post_quantum(info, &v));
    CHECK(v == 1);
    CHECK_OK(otls_connection_info_peer_signature_is_post_quantum(info, &v));
    CHECK(v == 0); /* P-256 test certificates */
    CHECK_OK(otls_connection_info_is_resumed(info, &v));
    CHECK(v == 0);
    CHECK_OK(otls_connection_info_early_data_status(info, &v));
    CHECK(v == OTLS_EARLY_DATA_NOT_OFFERED);
    CHECK_OK(otls_connection_info_ech_status(info, &v));
    CHECK(v == OTLS_ECH_NOT_OFFERED || v == OTLS_ECH_GREASE);
    CHECK_OK(otls_connection_info_security_profile(info, &v));
    CHECK(v == OTLS_PROFILE_POST_QUANTUM_HYBRID);
    CHECK_OK(otls_connection_info_peer_identity(info, &v));
    CHECK(v == OTLS_PEER_CERTIFICATES);
    size_t n = 0;
    CHECK_OK(otls_connection_info_peer_certificate_count(info, &n));
    CHECK(n >= 1);
    otls_certificate *peer = NULL;
    CHECK_OK(otls_connection_info_peer_certificate(info, 0, &peer));
    otls_buffer *b = NULL;
    CHECK_OK(otls_certificate_subject(peer, &b));
    CHECK(strstr((const char *)otls_buffer_data(b), "server.example") != NULL);
    otls_buffer_free(b);
    otls_certificate_free(peer);
    CHECK_ST(otls_connection_info_peer_certificate(info, 99, &peer),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_connection_info_peer_raw_public_key(info, &b),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_connection_info_alpn_protocol(info, &b));
    CHECK(otls_buffer_len(b) == 8 &&
          memcmp(otls_buffer_data(b), "http/1.1", 8) == 0);
    otls_buffer_free(b);
    CHECK_ST(otls_connection_info_cipher_suite(NULL, &code),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_connection_info_cipher_suite(info, NULL),
             OTLS_ERR_NULL_POINTER);
    otls_connection_info_free(info);
    otls_connection_info_free(NULL);

    /* Server side: client certificate and SNI. */
    CHECK_OK(otls_connection_get_info(sv, &info));
    CHECK_OK(otls_connection_info_peer_identity(info, &v));
    CHECK(v == OTLS_PEER_CERTIFICATES);
    otls_connection_info_free(info);
    CHECK_OK(otls_connection_server_name(sv, &b));
    CHECK(strcmp((const char *)otls_buffer_data(b), "server.example") == 0);
    otls_buffer_free(b);
    CHECK_ST(otls_connection_server_name(cl, &b), OTLS_ERR_INVALID_INPUT);

    /* Application data both ways. */
    CHECK_OK(otls_connection_send(cl, (const uint8_t *)"ping", 4));
    pump(cl, sv, &sa, &sb);
    uint8_t buf[64];
    size_t got = 0;
    CHECK_OK(otls_connection_pending_plaintext(sv, &n));
    CHECK(n == 4);
    CHECK_OK(otls_connection_recv(sv, buf, sizeof buf, &got));
    CHECK(got == 4 && memcmp(buf, "ping", 4) == 0);
    CHECK_OK(otls_connection_recv(sv, buf, sizeof buf, &got));
    CHECK(got == 0);
    CHECK_OK(otls_connection_send(sv, (const uint8_t *)"pong", 4));
    CHECK_OK(otls_connection_wants_write(sv, &v));
    CHECK(v == 1);
    pump(cl, sv, &sa, &sb);
    CHECK_OK(otls_connection_recv(cl, buf, sizeof buf, &got));
    CHECK(got == 4 && memcmp(buf, "pong", 4) == 0);
    CHECK_ST(otls_connection_recv(cl, NULL, 4, &got), OTLS_ERR_NULL_POINTER);

    /* Zero copy: receive into the input buffer, then lend the plaintext. */
    {
        static const char msg[] = "zero copy, in place";
        const size_t mlen = sizeof msg - 1;
        CHECK_OK(otls_connection_send(cl, (const uint8_t *)msg, mlen));
        otls_buffer *wire = NULL;
        CHECK_OK(otls_connection_take_tls(cl, &wire));
        uint8_t *space = NULL;
        size_t room = 0;
        CHECK_OK(otls_connection_read_buffer(sv, &space, &room));
        CHECK(space != NULL && room >= otls_buffer_len(wire));
        memcpy(space, otls_buffer_data(wire), otls_buffer_len(wire));
        CHECK_OK(otls_connection_commit_read(sv, otls_buffer_len(wire)));
        otls_buffer_free(wire);
        CHECK_OK(otls_connection_process(sv));
        const uint8_t *p = NULL;
        size_t plen = 0;
        CHECK_OK(otls_connection_peek_plaintext(sv, &p, &plen));
        CHECK(plen == mlen && memcmp(p, msg, mlen) == 0);
        CHECK_OK(otls_connection_consume_plaintext(sv, 5));
        CHECK_OK(otls_connection_peek_plaintext(sv, &p, &plen));
        CHECK(plen == mlen - 5 && memcmp(p, msg + 5, plen) == 0);
        CHECK_OK(otls_connection_consume_plaintext(sv, plen));
        CHECK_OK(otls_connection_peek_plaintext(sv, &p, &plen));
        CHECK(p == NULL && plen == 0);
        CHECK_ST(otls_connection_peek_plaintext(sv, NULL, &plen),
                 OTLS_ERR_NULL_POINTER);
        CHECK_ST(otls_connection_read_buffer(sv, &space, NULL),
                 OTLS_ERR_NULL_POINTER);
        CHECK_ST(otls_connection_consume_plaintext(NULL, 1),
                 OTLS_ERR_NULL_POINTER);
    }
    CHECK_ST(otls_connection_read_tls(cl, buf, 1, NULL),
             OTLS_ERR_NULL_POINTER);

    /* close_notify. */
    CHECK_OK(otls_connection_close(cl));
    pump(cl, sv, &sa, &sb);
    CHECK_OK(otls_connection_peer_has_closed(sv, &v));
    CHECK(v == 1);

    otls_connection_free(cl);
    otls_connection_free(sv);
    otls_connection_free(NULL);
}

/* A server under an unrelated CA is refused with OTLS_CERT_UNKNOWN_ISSUER. */
static void unknown_issuer(const char *dir) {
    otls_client_config *cc = client_config(dir, "other-ca.pem",
                                           OTLS_PROFILE_STANDARD, 0);
    otls_server_config *sc = server_config(dir, 0);
    otls_connection *cl = NULL, *sv = NULL;
    CHECK_OK(otls_client_connection_new(cc, "server.example", &cl));
    CHECK_OK(otls_server_connection_new(sc, &sv));
    otls_status sa, sb;
    pump(cl, sv, &sa, &sb);
    CHECK_ST(sa, OTLS_ERR_CERTIFICATE);
    /* The last error belongs to the last failing call, on the client. */
    otls_connection_free(cl);
    otls_connection_free(sv);
    otls_client_config_free(cc);
    otls_server_config_free(sc);

    /* Same, observed directly on the failing call. */
    cc = client_config(dir, "other-ca.pem", OTLS_PROFILE_STANDARD, 0);
    sc = server_config(dir, 0);
    CHECK_OK(otls_client_connection_new(cc, "server.example", &cl));
    CHECK_OK(otls_server_connection_new(sc, &sv));
    otls_buffer *b = NULL;
    CHECK_OK(otls_connection_take_tls(cl, &b));
    CHECK_OK(feed(sv, b));
    otls_buffer_free(b);
    CHECK_OK(otls_connection_take_tls(sv, &b));
    CHECK_ST(feed(cl, b), OTLS_ERR_CERTIFICATE);
    CHECK(otls_last_error_certificate() == OTLS_CERT_UNKNOWN_ISSUER);
    CHECK(otls_last_error_alert() >= 0);
    CHECK(strlen(otls_last_error_message()) > 0);
    otls_buffer_free(b);
    /* The connection stays failed. */
    CHECK(otls_connection_process(cl) != OTLS_OK);
    otls_connection_free(cl);
    otls_connection_free(sv);
    otls_client_config_free(cc);
    otls_server_config_free(sc);
}

/* A host name absent from the certificate is refused (RFC 9525). */
static void name_mismatch(const char *dir) {
    otls_client_config *cc = client_config(dir, "ca.pem",
                                           OTLS_PROFILE_STANDARD, 0);
    otls_server_config *sc = server_config(dir, 0);
    otls_connection *cl = NULL, *sv = NULL;
    CHECK_OK(otls_client_connection_new(cc, "other.example", &cl));
    CHECK_OK(otls_server_connection_new(sc, &sv));
    otls_buffer *b = NULL;
    CHECK_OK(otls_connection_take_tls(cl, &b));
    CHECK_OK(feed(sv, b));
    otls_buffer_free(b);
    CHECK_OK(otls_connection_take_tls(sv, &b));
    CHECK_ST(feed(cl, b), OTLS_ERR_CERTIFICATE);
    CHECK(otls_last_error_certificate() == OTLS_CERT_NAME_MISMATCH);
    otls_buffer_free(b);
    otls_connection_free(cl);
    otls_connection_free(sv);
    otls_client_config_free(cc);
    otls_server_config_free(sc);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s PKI_DIR\n", argv[0]);
        return 2;
    }
    handshake_and_data(argv[1]);
    unknown_issuer(argv[1]);
    name_mismatch(argv[1]);
    return finish("test_loopback");
}
