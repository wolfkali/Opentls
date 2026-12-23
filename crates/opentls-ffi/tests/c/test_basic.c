/*
 * Certificates, trust stores, identities, buffers, configurations and every
 * error path that needs no connection: NULL pointers, bad PEM, wrong
 * password, unknown enumeration values, the last-error contract.
 */
#include "common.h"

static void version_and_last_error(void) {
    const char *v = otls_version();
    CHECK(v != NULL && strncmp(v, "OpenTLS ", 8) == 0);
    /* A successful call clears the last error. */
    otls_trust_store *s = NULL;
    CHECK_ST(otls_trust_store_new(NULL), OTLS_ERR_NULL_POINTER);
    CHECK(strlen(otls_last_error_message()) > 0);
    CHECK_OK(otls_trust_store_new(&s));
    CHECK(strcmp(otls_last_error_message(), "") == 0);
    CHECK(otls_last_error_alert() == -1);
    CHECK(otls_last_error_certificate() == OTLS_CERT_NONE);
    otls_trust_store_free(s);
}

static void certificates(const char *dir) {
    size_t n;
    uint8_t *pem = read_file(dir, "server.pem", &n);
    otls_certificate *c = NULL;
    CHECK_OK(otls_certificate_from_pem(pem, n, &c));

    otls_buffer *b = NULL;
    CHECK_OK(otls_certificate_subject(c, &b));
    CHECK(strstr((const char *)otls_buffer_data(b), "server.example") != NULL);
    otls_buffer_free(b);
    CHECK_OK(otls_certificate_issuer(c, &b));
    CHECK(strstr((const char *)otls_buffer_data(b), "OpenTLS FFI Test CA") !=
          NULL);
    otls_buffer_free(b);
    CHECK_OK(otls_certificate_serial_hex(c, &b));
    CHECK(strcmp((const char *)otls_buffer_data(b), "02") == 0);
    otls_buffer_free(b);

    int64_t nb = 0, na = 0;
    CHECK_OK(otls_certificate_not_before(c, &nb));
    CHECK_OK(otls_certificate_not_after(c, &na));
    CHECK(nb > 1600000000 && na > nb);

    /* PEM round trip and DER re-parse. */
    otls_buffer *p = NULL, *d = NULL;
    CHECK_OK(otls_certificate_to_pem(c, &p));
    CHECK(otls_buffer_len(p) == n && memcmp(otls_buffer_data(p), pem, n) == 0);
    CHECK_OK(otls_certificate_to_der(c, &d));
    otls_certificate *c2 = NULL;
    CHECK_OK(otls_certificate_from_der(otls_buffer_data(d), otls_buffer_len(d),
                                       &c2));
    otls_certificate_free(c2);
    /* Trailing garbage after the DER is refused. */
    uint8_t *der2 = malloc(otls_buffer_len(d) + 1);
    memcpy(der2, otls_buffer_data(d), otls_buffer_len(d));
    der2[otls_buffer_len(d)] = 0;
    c2 = NULL;
    CHECK(otls_certificate_from_der(der2, otls_buffer_len(d) + 1, &c2) !=
          OTLS_OK);
    CHECK(c2 == NULL);
    free(der2);
    otls_buffer_free(p);
    otls_buffer_free(d);

    /* Error paths. */
    otls_certificate *bad = NULL;
    CHECK(otls_certificate_from_pem((const uint8_t *)"junk", 4, &bad) !=
          OTLS_OK);
    CHECK(bad == NULL);
    CHECK(strlen(otls_last_error_message()) > 0);
    CHECK_ST(otls_certificate_from_pem(NULL, 10, &bad), OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_certificate_from_pem(pem, n, NULL), OTLS_ERR_NULL_POINTER);
    CHECK(otls_certificate_from_pem(NULL, 0, &bad) != OTLS_OK);
    CHECK_ST(otls_certificate_from_der(pem, OTLS_MAX_INPUT + 1, &bad),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_certificate_subject(NULL, &b), OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_certificate_subject(c, NULL), OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_certificate_not_after(NULL, &na), OTLS_ERR_NULL_POINTER);

    /* NULL is accepted by every free function and accessor. */
    otls_certificate_free(NULL);
    otls_buffer_free(NULL);
    CHECK(otls_buffer_data(NULL) == NULL);
    CHECK(otls_buffer_len(NULL) == 0);

    otls_certificate_free(c);
    free(pem);
}

static void trust_stores(const char *dir) {
    char path[4096];
    snprintf(path, sizeof path, "%s/ca.pem", dir);
    otls_trust_store *s = NULL;
    CHECK_OK(otls_trust_store_from_pem_file(path, &s));
    size_t len = 0;
    CHECK_OK(otls_trust_store_len(s, &len));
    CHECK(len == 1);

    size_t n;
    uint8_t *pem = read_file(dir, "other-ca.pem", &n);
    CHECK_OK(otls_trust_store_add_pem(s, pem, n, NULL));
    otls_certificate *c = NULL;
    CHECK_OK(otls_certificate_from_pem(pem, n, &c));
    CHECK_OK(otls_trust_store_add_certificate(s, c)); /* duplicate ignored */
    CHECK_OK(otls_trust_store_len(s, &len));
    CHECK(len == 2);
    otls_certificate_free(c);
    free(pem);

    CHECK(otls_trust_store_add_pem(s, (const uint8_t *)"junk", 4, NULL) !=
          OTLS_OK);
    CHECK_ST(otls_trust_store_add_pem(NULL, (const uint8_t *)"x", 1, NULL),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_trust_store_add_certificate(s, NULL), OTLS_ERR_NULL_POINTER);
    otls_trust_store *t = NULL;
    CHECK(otls_trust_store_from_pem_file("/nonexistent/bundle.pem", &t) !=
          OTLS_OK);
    CHECK(t == NULL);
    CHECK_ST(otls_trust_store_from_pem_file(NULL, &t), OTLS_ERR_NULL_POINTER);
    /* A C string longer than OTLS_MAX_CSTRING is refused unread. */
    char *long_path = malloc(OTLS_MAX_CSTRING + 16);
    memset(long_path, 'a', OTLS_MAX_CSTRING + 15);
    long_path[OTLS_MAX_CSTRING + 15] = 0;
    CHECK_ST(otls_trust_store_from_pem_file(long_path, &t),
             OTLS_ERR_INVALID_INPUT);
    free(long_path);
    otls_trust_store_free(s);
    otls_trust_store_free(NULL);
}

static void identities(const char *dir) {
    size_t cl, kl, el, pl, ol;
    uint8_t *chain = read_file(dir, "server.pem", &cl);
    uint8_t *key = read_file(dir, "server.key", &kl);
    uint8_t *enc = read_file(dir, "server-enc.key", &el);
    uint8_t *pw = read_file(dir, "password.txt", &pl);
    uint8_t *other = read_file(dir, "client.key", &ol);

    otls_identity *id = NULL;
    CHECK_OK(otls_identity_from_pem_with_password(chain, cl, enc, el, pw, pl,
                                                  &id));
    otls_identity_free(id);
    id = NULL;
    CHECK_ST(otls_identity_from_pem_with_password(
                 chain, cl, enc, el, (const uint8_t *)"wrong", 5, &id),
             OTLS_ERR_DECRYPTION);
    CHECK(id == NULL);
    CHECK_ST(otls_identity_from_pem_with_password(chain, cl, enc, el, NULL, 3,
                                                  &id),
             OTLS_ERR_NULL_POINTER);
    /* A key that does not match the certificate is refused. */
    CHECK(otls_identity_from_pem(chain, cl, other, ol, &id) != OTLS_OK);
    CHECK(id == NULL);
    CHECK(otls_identity_from_pem(chain, cl, (const uint8_t *)"junk", 4, &id) !=
          OTLS_OK);
    CHECK_ST(otls_identity_from_pem(NULL, 1, key, kl, &id),
             OTLS_ERR_NULL_POINTER);
    otls_identity_free(NULL);
    free(chain);
    free(key);
    free(enc);
    free(pw);
    free(other);
}

static void configurations(const char *dir) {
    otls_client_config_builder *cb = NULL;
    CHECK_OK(otls_client_config_builder_new(&cb));
    otls_client_config *cc = NULL;
    /* No trust anchors: refused at build time (fail-closed). */
    CHECK_ST(otls_client_config_builder_build(cb, &cc), OTLS_ERR_CONFIG);
    CHECK(cc == NULL);
    otls_trust_store *s = load_store(dir, "ca.pem");
    CHECK_OK(otls_client_config_builder_set_trust_store(cb, s));
    otls_trust_store_free(s); /* copied */
    CHECK_ST(otls_client_config_builder_set_versions(cb, 42),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_client_config_builder_set_security_profile(cb, 42),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_client_config_builder_add_alpn(cb, (const uint8_t *)"", 0),
             OTLS_ERR_INVALID_INPUT);
    uint8_t long_alpn[256];
    memset(long_alpn, 'a', sizeof long_alpn);
    CHECK_ST(otls_client_config_builder_add_alpn(cb, long_alpn, 256),
             OTLS_ERR_INVALID_INPUT);
    CHECK_OK(otls_client_config_builder_add_alpn(cb, (const uint8_t *)"h2", 2));
    CHECK_OK(otls_client_config_builder_set_versions(
        cb, OTLS_VERSIONS_TLS13_AND_HARDENED_TLS12));
    CHECK_OK(otls_client_config_builder_set_security_profile(
        cb, OTLS_PROFILE_SOVEREIGN_PQC));
    CHECK_OK(otls_client_config_builder_request_ocsp_stapling(cb));
    /* A post-quantum profile with TLS 1.2 allowed cannot be met. */
    CHECK_ST(otls_client_config_builder_build(cb, &cc), OTLS_ERR_CONFIG);
    CHECK_OK(otls_client_config_builder_set_versions(cb, OTLS_VERSIONS_TLS13));
    CHECK_OK(otls_client_config_builder_build(cb, &cc));
    /* The builder stays usable. */
    otls_client_config *cc2 = NULL;
    CHECK_OK(otls_client_config_builder_build(cb, &cc2));
    CHECK_ST(otls_client_config_builder_set_trust_store(cb, NULL),
             OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_client_config_builder_build(NULL, &cc2),
             OTLS_ERR_NULL_POINTER);
    otls_client_config_free(cc);
    otls_client_config_free(cc2);
    otls_client_config_builder_free(cb);

    otls_connection *conn = NULL;
    CHECK_ST(otls_client_connection_new(NULL, "server.example", &conn),
             OTLS_ERR_NULL_POINTER);

    otls_identity *id = load_identity(dir, "server.pem", "server.key");
    otls_server_config_builder *sb = NULL;
    CHECK_ST(otls_server_config_builder_new(NULL, &sb), OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_server_config_builder_new(id, &sb));
    otls_identity_free(id); /* copied */
    otls_trust_store *cs = load_store(dir, "ca.pem");
    CHECK_ST(otls_server_config_builder_set_client_auth(sb, 9, cs),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_server_config_builder_set_client_auth(
                 sb, OTLS_CLIENT_AUTH_REQUIRED, NULL),
             OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_server_config_builder_set_client_auth(
        sb, OTLS_CLIENT_AUTH_OPTIONAL, cs));
    CHECK_OK(otls_server_config_builder_set_session_tickets(sb, 0));
    otls_server_config *sc = NULL;
    CHECK_OK(otls_server_config_builder_build(sb, &sc));
    otls_server_config_free(sc);
    otls_server_config_builder_free(sb);
    otls_server_config_builder_free(NULL);
    otls_trust_store_free(cs);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s PKI_DIR\n", argv[0]);
        return 2;
    }
    version_and_last_error();
    certificates(argv[1]);
    trust_stores(argv[1]);
    identities(argv[1]);
    configurations(argv[1]);
    return finish("test_basic");
}
