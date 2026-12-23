/*
 * Block 4 of the C ABI: chain verification for a purpose, alternative
 * names, certificate requests, CRL / OCSP and the revocation check.
 */
#include "common.h"

#include <time.h>

static otls_certificate_chain *chain_of(const char *dir, const char *name) {
    size_t n;
    uint8_t *pem = read_file(dir, name, &n);
    otls_certificate_chain *c = NULL;
    CHECK_OK(otls_certificate_chain_from_pem(pem, n, &c));
    free(pem);
    return c;
}

static otls_certificate *cert_of(const char *dir, const char *name) {
    size_t n;
    uint8_t *pem = read_file(dir, name, &n);
    otls_certificate *c = NULL;
    CHECK_OK(otls_certificate_from_pem(pem, n, &c));
    free(pem);
    return c;
}

static void chains(const char *dir) {
    otls_certificate_chain *chain = chain_of(dir, "server.pem");
    otls_trust_store *store = load_store(dir, "ca.pem");
    otls_trust_store *other = load_store(dir, "other-ca.pem");
    size_t n = 0;
    CHECK_OK(otls_certificate_chain_len(chain, &n));
    CHECK(n == 1);

    otls_verified_chain *v = NULL;
    CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_SERVER,
                                           "server.example", NULL, &v));
    CHECK_OK(otls_verified_chain_len(v, &n));
    CHECK(n == 2);
    otls_certificate *anchor = NULL;
    CHECK_OK(otls_verified_chain_get(v, 1, &anchor));
    otls_buffer *subj = NULL;
    CHECK_OK(otls_certificate_subject(anchor, &subj));
    CHECK(strstr((const char *)otls_buffer_data(subj), "OpenTLS FFI Test CA"));
    otls_buffer_free(subj);
    otls_certificate_free(anchor);
    otls_certificate *none = NULL;
    CHECK_ST(otls_verified_chain_get(v, 2, &none), OTLS_ERR_INVALID_INPUT);
    otls_verified_chain_free(v);
    v = NULL;

    CHECK_OK(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_ANY,
                                           NULL, NULL, &v));
    otls_verified_chain_free(v);
    v = NULL;
    /* Refusals: wrong name, wrong usage, unknown issuer, future time. */
    CHECK_ST(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_SERVER,
                                           "other.example", NULL, &v),
             OTLS_ERR_CERTIFICATE);
    CHECK(otls_last_error_certificate() == OTLS_CERT_NAME_MISMATCH);
    CHECK_ST(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_CLIENT,
                                           NULL, NULL, &v),
             OTLS_ERR_CERTIFICATE);
    CHECK(otls_last_error_certificate() == OTLS_CERT_BAD_USAGE);
    CHECK_ST(otls_certificate_chain_verify(chain, other, OTLS_PURPOSE_ANY,
                                           NULL, NULL, &v),
             OTLS_ERR_CERTIFICATE);
    CHECK(otls_last_error_certificate() == OTLS_CERT_UNKNOWN_ISSUER);
    int64_t later = (int64_t)time(NULL) + 10 * 86400;
    CHECK_ST(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_ANY,
                                           NULL, &later, &v),
             OTLS_ERR_CERTIFICATE);
    CHECK(otls_last_error_certificate() == OTLS_CERT_EXPIRED);
    CHECK_ST(otls_certificate_chain_verify(chain, store, 99, NULL, NULL, &v),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_certificate_chain_verify(chain, store, OTLS_PURPOSE_CLIENT,
                                           "x", NULL, &v),
             OTLS_ERR_INVALID_INPUT);
    CHECK(v == NULL);

    /* Alternative names of the end entity. */
    otls_certificate *leaf = NULL;
    CHECK_OK(otls_certificate_chain_get(chain, 0, &leaf));
    CHECK_OK(otls_certificate_subject_alt_name_count(leaf, &n));
    CHECK(n == 1);
    int type = 0;
    otls_buffer *val = NULL;
    CHECK_OK(otls_certificate_subject_alt_name(leaf, 0, &type, &val));
    CHECK(type == OTLS_SAN_DNS);
    CHECK(strcmp((const char *)otls_buffer_data(val), "server.example") == 0);
    otls_buffer_free(val);
    otls_certificate_free(leaf);

    otls_buffer *pem = NULL;
    CHECK_OK(otls_certificate_chain_to_pem(chain, &pem));
    CHECK(strstr((const char *)otls_buffer_data(pem), "BEGIN CERTIFICATE"));
    otls_buffer_free(pem);
    otls_trust_store_free(other);
    otls_trust_store_free(store);
    otls_certificate_chain_free(chain);
}

static void requests(void) {
    otls_key_pair *key = NULL;
    CHECK_OK(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &key));
    otls_csr_builder *b = NULL;
    CHECK_OK(otls_csr_builder_new(&b));
    CHECK_OK(otls_csr_builder_set_common_name(b, "api.example"));
    CHECK_OK(otls_csr_builder_set_organization(b, "Example"));
    CHECK_OK(otls_csr_builder_set_country(b, "FR"));
    CHECK_OK(otls_csr_builder_add_dns_name(b, "api.example"));
    CHECK_OK(otls_csr_builder_add_ip_address(b, "2001:db8::1"));
    CHECK_OK(otls_csr_builder_add_email(b, "ops@api.example"));
    CHECK_ST(otls_csr_builder_add_ip_address(b, "not-an-ip"),
             OTLS_ERR_INVALID_INPUT);
    otls_certificate_request *req = NULL;
    CHECK_OK(otls_csr_builder_build(b, key, &req));
    CHECK_OK(otls_certificate_request_verify_signature(req));
    otls_buffer *subject = NULL;
    CHECK_OK(otls_certificate_request_subject(req, &subject));
    CHECK(strstr((const char *)otls_buffer_data(subject), "api.example"));
    otls_buffer_free(subject);
    size_t n = 0;
    CHECK_OK(otls_certificate_request_subject_alt_name_count(req, &n));
    CHECK(n == 3);
    int type = 0;
    otls_buffer *val = NULL;
    CHECK_OK(otls_certificate_request_subject_alt_name(req, 1, &type, &val));
    CHECK(type == OTLS_SAN_IP);
    CHECK(strcmp((const char *)otls_buffer_data(val), "2001:db8::1") == 0);
    otls_buffer_free(val);

    otls_buffer *pem = NULL, *der = NULL;
    CHECK_OK(otls_certificate_request_to_pem(req, &pem));
    CHECK_OK(otls_certificate_request_to_der(req, &der));
    otls_certificate_request *r2 = NULL, *r3 = NULL;
    CHECK_OK(otls_certificate_request_from_pem(otls_buffer_data(pem),
                                               otls_buffer_len(pem), &r2));
    CHECK_OK(otls_certificate_request_verify_signature(r2));
    /* An altered signature does not verify. */
    size_t len = otls_buffer_len(der);
    uint8_t *t = malloc(len);
    memcpy(t, otls_buffer_data(der), len);
    t[len - 3] ^= 0x01;
    if (otls_certificate_request_from_der(t, len, &r3) == OTLS_OK) {
        CHECK_ST(otls_certificate_request_verify_signature(r3),
                 OTLS_ERR_BAD_SIGNATURE);
    }
    free(t);

    otls_certificate_request_free(r3);
    otls_certificate_request_free(r2);
    otls_buffer_free(pem);
    otls_buffer_free(der);
    otls_certificate_request_free(req);
    otls_csr_builder_free(b);
    otls_key_pair_free(key);
}

static void revocation(const char *dir) {
    otls_certificate *ca = cert_of(dir, "ca.pem");
    otls_certificate *server = cert_of(dir, "server.pem");
    otls_certificate *client = cert_of(dir, "client.pem");
    size_t n;
    uint8_t *der = read_file(dir, "crl.der", &n);
    otls_crl *crl = NULL;
    CHECK_OK(otls_crl_from_der(der, n, &crl));
    free(der);
    otls_buffer *issuer = NULL;
    CHECK_OK(otls_crl_issuer(crl, &issuer));
    CHECK(strstr((const char *)otls_buffer_data(issuer), "OpenTLS FFI Test CA"));
    otls_buffer_free(issuer);
    int64_t this_update = 0, next_update = 0;
    int present = 0;
    CHECK_OK(otls_crl_this_update(crl, &this_update));
    CHECK_OK(otls_crl_next_update(crl, &next_update, &present));
    CHECK(present == 1 && next_update > this_update);

    int status = -1, reason = -2;
    int64_t when = 0;
    CHECK_OK(otls_revocation_check(server, ca, crl, NULL, NULL, &status,
                                   &reason, &when));
    CHECK(status == OTLS_REVOCATION_GOOD);
    CHECK_OK(otls_revocation_check(client, ca, crl, NULL, NULL, &status,
                                   &reason, &when));
    CHECK(status == OTLS_REVOCATION_REVOKED);
    CHECK(reason == 1); /* keyCompromise */
    CHECK(when > 0 && when <= (int64_t)time(NULL));
    /* Optional outputs may be NULL. */
    CHECK_OK(otls_revocation_check(client, ca, crl, NULL, NULL, &status, NULL,
                                   NULL));
    /* Wrong issuer given: refused (OTLS_ERR_INVALID_INPUT), never GOOD. */
    status = -1;
    CHECK_ST(otls_revocation_check(server, client, crl, NULL, NULL, &status,
                                   NULL, NULL),
             OTLS_ERR_INVALID_INPUT);
    CHECK(status == -1);
    /* Stale CRL. */
    int64_t later = (int64_t)time(NULL) + 3 * 86400;
    CHECK_ST(otls_revocation_check(server, ca, crl, NULL, &later, &status,
                                   NULL, NULL),
             OTLS_ERR_CERTIFICATE);
    CHECK(otls_last_error_certificate() == OTLS_CERT_BAD_STATUS_RESPONSE);

    der = read_file(dir, "ocsp-server.der", &n);
    otls_ocsp_response *ocsp = NULL;
    CHECK_OK(otls_ocsp_response_from_der(der, n, &ocsp));
    free(der);
    CHECK_OK(otls_revocation_check(server, ca, NULL, ocsp, NULL, &status, NULL,
                                   NULL));
    CHECK(status == OTLS_REVOCATION_GOOD);
    /* OCSP response about another certificate. */
    CHECK_ST(otls_revocation_check(client, ca, NULL, ocsp, NULL, &status, NULL,
                                   NULL),
             OTLS_ERR_CERTIFICATE);
    /* Exactly one source. */
    CHECK_ST(otls_revocation_check(server, ca, crl, ocsp, NULL, &status, NULL,
                                   NULL),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_revocation_check(server, ca, NULL, NULL, NULL, &status, NULL,
                                   NULL),
             OTLS_ERR_INVALID_INPUT);
    otls_crl *bad = NULL;
    CHECK(otls_crl_from_der((const uint8_t *)"\x30\x00", 2, &bad) != OTLS_OK);

    otls_ocsp_response_free(ocsp);
    otls_crl_free(crl);
    otls_certificate_free(client);
    otls_certificate_free(server);
    otls_certificate_free(ca);
}

int main(int argc, char **argv) {
    if (argc < 2)
        return 2;
    chains(argv[1]);
    requests();
    revocation(argv[1]);
    return finish("test_pki");
}
