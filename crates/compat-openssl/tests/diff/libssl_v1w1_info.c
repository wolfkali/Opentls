/*
 * libssl differential (v1 targets, W1): SSL_CIPHER details (NIDs, AEAD,
 * description), alert texts, group names, negotiated group NID, context
 * getters (security level, verify callback / depth, certificate), client
 * CA lists (SSL_CTX_add_client_CA, SSL_dup_CA_list,
 * SSL_add_file/dir_cert_subjects_to_stack), state string, read buffer and
 * read ahead settings.
 */
#include "libssl_v1w1_common.h"
#include <openssl/pem.h>
#include <sys/stat.h>

static const unsigned char SUITES[][2] = {
    {0x13, 0x01}, {0x13, 0x02}, {0x13, 0x03}, {0xc0, 0x2b}, {0xc0, 0x2c},
    {0xc0, 0x2f}, {0xc0, 0x30}, {0xcc, 0xa8}, {0xcc, 0xa9},
};

static int vcb(int ok, X509_STORE_CTX *c)
{
    (void)c;
    return ok;
}

int main(void)
{
    SSL_CTX *cc = client_ctx();
    SSL *s = SSL_new(cc);
    printf("Ciphers\n");
    for (size_t i = 0; i < sizeof SUITES / sizeof SUITES[0]; i++) {
        const SSL_CIPHER *c = SSL_CIPHER_find(s, SUITES[i]);
        char buf[128];
        printf("  %d %d %d %d %d %s", SSL_CIPHER_get_cipher_nid(c), SSL_CIPHER_get_digest_nid(c),
               SSL_CIPHER_get_kx_nid(c), SSL_CIPHER_get_auth_nid(c), SSL_CIPHER_is_aead(c),
               SSL_CIPHER_description(c, buf, sizeof buf));
    }
    const SSL_CIPHER *c = SSL_CIPHER_find(s, SUITES[0]);
    char small[64];
    char *m = SSL_CIPHER_description(c, NULL, 0);
    printf("  malloc %s", m);
    OPENSSL_free(m);
    printf("  small buffer %d\n", SSL_CIPHER_description(c, small, sizeof small) == NULL);

    printf("Alerts\n");
    for (int i = 0; i <= 120; i++) {
        const char *a = SSL_alert_desc_string_long(i);
        if (strcmp(a, "unknown"))
            printf("  %d %s\n", i, a);
    }
    printf("  with level %s / %s %s %s %s\n", SSL_alert_desc_string_long(0x228),
           SSL_alert_type_string_long(0x228), SSL_alert_type_string_long(0x100),
           SSL_alert_type_string_long(0), SSL_alert_desc_string_long(116));

    printf("Groups\n");
    int ids[] = {1034, 415, 715, 1035, 29, 23, 4588, TLSEXT_nid_unknown | 4588,
                 TLSEXT_nid_unknown | 29, 0, -1};
    for (size_t i = 0; i < sizeof ids / sizeof ids[0]; i++) {
        const char *n = SSL_group_to_name(s, ids[i]);
        printf("  %d -> %s\n", ids[i], n ? n : "NULL");
    }

    printf("Context getters\n");
    printf("  security %d", SSL_CTX_get_security_level(cc));
    SSL_CTX_set_security_level(cc, 3);
    printf(" -> %d\n", SSL_CTX_get_security_level(cc));
    printf("  verify cb %d depth %d", SSL_CTX_get_verify_callback(cc) == NULL,
           SSL_CTX_get_verify_depth(cc));
    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, vcb);
    SSL_CTX_set_verify_depth(cc, 4);
    printf(" -> %d %d\n", SSL_CTX_get_verify_callback(cc) == vcb, SSL_CTX_get_verify_depth(cc));
    printf("  old ssl %d %d\n", SSL_get_verify_callback(s) == NULL, SSL_get_verify_depth(s));
    SSL *s2 = SSL_new(cc);
    printf("  new ssl %d %d\n", SSL_get_verify_callback(s2) == vcb, SSL_get_verify_depth(s2));
    printf("  state %s\n", SSL_state_string_long(s2));
    SSL_set_read_ahead(s2, 1);
    printf("  read ahead %d\n", SSL_get_read_ahead(s2));
    SSL_CTX_set_default_read_buffer_len(cc, 32768);
    SSL_free(s2);

    SSL_CTX *sc = server_ctx();
    printf("  certificate %d\n", SSL_CTX_get0_certificate(sc) == g_cert);
    SSL_CTX *empty = SSL_CTX_new(TLS_server_method());
    printf("  no certificate %d\n", SSL_CTX_get0_certificate(empty) == NULL);

    printf("Negotiated group\n");
    struct pair p;
    pair_new(&p, cc, sc);
    SSL_set_verify(p.c, SSL_VERIFY_NONE, NULL);
    SSL_set1_groups_list(p.c, "x25519");
    int ok = handshake(p.c, p.s);
    printf("  handshake %d group %ld name %s\n", ok, SSL_get_negotiated_group(p.c),
           SSL_group_to_name(p.c, (int)SSL_get_negotiated_group(p.c)));
    pair_free(&p);

    printf("Client CA lists\n");
    printf("  add %d %d", SSL_CTX_add_client_CA(empty, g_cert), SSL_CTX_add_client_CA(empty, g_cert));
    STACK_OF(X509_NAME) *l = SSL_CTX_get_client_CA_list(empty);
    printf(" count %d\n", sk_X509_NAME_num(l));
    STACK_OF(X509_NAME) *d = SSL_dup_CA_list(l);
    printf("  dup %d distinct %d same %d\n", sk_X509_NAME_num(d), d != l,
           X509_NAME_cmp(sk_X509_NAME_value(d, 0), sk_X509_NAME_value(l, 0)) == 0);

    char dir[] = "/tmp/v1w1caXXXXXX";
    if (!mkdtemp(dir))
        return 1;
    char f1[64], f2[64];
    snprintf(f1, sizeof f1, "%s/a.pem", dir);
    snprintf(f2, sizeof f2, "%s/b.pem", dir);
    EVP_PKEY *k2 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x2 = make_cert(k2, "autre.example");
    BIO *fp = BIO_new_file(f1, "w");
    PEM_write_bio_X509(fp, g_cert);
    PEM_write_bio_X509(fp, x2);
    BIO_free(fp);
    fp = BIO_new_file(f2, "w");
    PEM_write_bio_X509(fp, x2);
    BIO_free(fp);
    STACK_OF(X509_NAME) *st = sk_X509_NAME_new_null();
    printf("  file %d count %d\n", SSL_add_file_cert_subjects_to_stack(st, f1), sk_X509_NAME_num(st));
    printf("  again %d count %d\n", SSL_add_file_cert_subjects_to_stack(st, f2), sk_X509_NAME_num(st));
    printf("  missing %d\n", SSL_add_file_cert_subjects_to_stack(st, "/nonexistent/x.pem"));
    ERR_clear_error();
    STACK_OF(X509_NAME) *st2 = sk_X509_NAME_new_null();
    printf("  dir %d count %d\n", SSL_add_dir_cert_subjects_to_stack(st2, dir), sk_X509_NAME_num(st2));
    ERR_clear_error();
    unlink(f1);
    unlink(f2);
    rmdir(dir);
    sk_X509_NAME_pop_free(st, X509_NAME_free);
    sk_X509_NAME_pop_free(st2, X509_NAME_free);
    sk_X509_NAME_pop_free(d, X509_NAME_free);
    X509_free(x2);
    EVP_PKEY_free(k2);
    SSL_CTX_free(empty);
    SSL_CTX_free(sc);
    SSL_free(s);
    SSL_CTX_free(cc);
    return 0;
}
