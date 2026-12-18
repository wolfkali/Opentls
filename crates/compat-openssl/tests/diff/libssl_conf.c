/*
 * libssl differential: SSL_CONF (file and command-line commands, prefix,
 * roles, value types, argv, finish), applied to a context and to a
 * connection. Effects read through the accessors (version bounds,
 * options, verification mode, tickets, certificate and key).
 * Deviations (MinProtocol TLSv1, DHParameters, SSL_config):
 * policy_libssl_conf.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static SSL_CONF_CTX *cc;
static char cert_path[] = "/tmp/opentls-conf-cert-XXXXXX", key_path[] = "/tmp/opentls-conf-key-XXXXXX";

static void t(const char *k, const char *v)
{
    int r = SSL_CONF_cmd(cc, k, v);
    unsigned long e = ERR_get_error();
    /* Temporary files: generic name when printed. */
    const char *shown = v == cert_path ? "<cert.pem>" : v == key_path ? "<key.pem>" : v;
    printf("  %-26s %-34s -> %2d type %d err %d/%d\n", k, shown ? shown : "(null)", r,
           SSL_CONF_cmd_value_type(cc, k), ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();
}

/* Options touched by the test (the other default bits differ depending on
 * the system policy). */
#define MASK                                                                    \
    (SSL_OP_NO_TICKET | SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_PRIORITIZE_CHACHA | \
     SSL_OP_NO_TLSv1_3 | SSL_OP_NO_TLSv1_2 | SSL_OP_NO_COMPRESSION |           \
     SSL_OP_ENABLE_MIDDLEBOX_COMPAT | SSL_OP_NO_ANTI_REPLAY | SSL_OP_NO_RENEGOTIATION)

static void state(SSL_CTX *ctx)
{
    printf("  state min %lx max %lx options %llx verification %d tickets %zu key %d\n",
           SSL_CTX_get_min_proto_version(ctx), SSL_CTX_get_max_proto_version(ctx),
           (unsigned long long)(SSL_CTX_get_options(ctx) & MASK), SSL_CTX_get_verify_mode(ctx),
           SSL_CTX_get_num_tickets(ctx), SSL_CTX_check_private_key(ctx));
    ERR_clear_error();
}

static X509 *make_cert(EVP_PKEY *k)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 9);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"conf", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, k);
    X509_sign(c, k, EVP_sha256());
    return c;
}

int main(void)
{
    char both_path[] = "/tmp/opentls-conf-both-XXXXXX";
    close(mkstemp(cert_path));
    close(mkstemp(key_path));
    close(mkstemp(both_path));
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x = make_cert(k);
    BIO *b = BIO_new_file(cert_path, "w");
    PEM_write_bio_X509(b, x);
    BIO_free(b);
    b = BIO_new_file(key_path, "w");
    PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL);
    BIO_free(b);
    b = BIO_new_file(both_path, "w");
    PEM_write_bio_X509(b, x);
    PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL);
    BIO_free(b);

    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    cc = SSL_CONF_CTX_new();
    printf("File, client and server, without a certificate\n");
    printf("  flags %u\n", SSL_CONF_CTX_set_flags(cc, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_CLIENT |
                                                          SSL_CONF_FLAG_SERVER));
    SSL_CONF_CTX_set_ssl_ctx(cc, ctx);
    t("MinProtocol", "TLSv1.2");
    t("MaxProtocol", "TLSv1.3");
    t("minprotocol", "TLSv1.3");
    t("MinProtocol", "bogus");
    t("MinProtocol", "None");
    t("MinProtocol", NULL);
    t("Protocol", "-ALL,TLSv1.3,TLSv1.2");
    t("Protocol", "-TLSv1.2");
    t("Protocol", "Bogus");
    t("CipherString", "ECDHE+AESGCM");
    t("CipherString", "NOPE");
    t("Ciphersuites", "TLS_AES_128_GCM_SHA256");
    t("Ciphersuites", "bad");
    t("Groups", "X25519:P-256");
    t("Curves", "prime256v1");
    t("Groups", "nope");
    t("SignatureAlgorithms", "ECDSA+SHA256:rsa_pss_rsae_sha256");
    t("SignatureAlgorithms", "nope");
    t("ClientSignatureAlgorithms", "ed25519");
    t("Options", "ServerPreference,-SessionTicket");
    t("Options", "Bogus");
    t("Options", "PrioritizeChaCha,-MiddleboxCompat,NoRenegotiation");
    t("Options", "-AntiReplay");
    t("VerifyMode", "Peer,Request");
    t("VerifyMode", "Bad");
    t("NumTickets", "3");
    t("RecordPadding", "64");
    t("Certificate", cert_path);
    t("UnknownCmd", "x");
    t("-no_ticket", NULL);
    state(ctx);

    printf("File with a certificate\n");
    SSL_CONF_CTX_set_flags(cc, SSL_CONF_FLAG_CERTIFICATE);
    t("Certificate", "/nonexistent");
    t("Certificate", cert_path);
    t("PrivateKey", key_path);
    t("ChainCAFile", cert_path);
    t("VerifyCAFile", cert_path);
    t("VerifyCAPath", "/nonexistent");
    t("RequestCAFile", cert_path);
    t("ClientCAFile", cert_path);
    state(ctx);

    printf("Command line\n");
    SSL_CONF_CTX_clear_flags(cc, SSL_CONF_FLAG_FILE);
    printf("  flags %u\n", SSL_CONF_CTX_set_flags(cc, SSL_CONF_FLAG_CMDLINE));
    t("-min_protocol", "TLSv1.3");
    t("-max_protocol", "TLSv1.3");
    t("-no_ticket", NULL);
    t("-serverpref", NULL);
    t("-comp", NULL);
    t("-no_middlebox", NULL);
    t("-anti_replay", NULL);
    t("-cipher", "AESGCM");
    t("-ciphersuites", "TLS_AES_256_GCM_SHA384");
    t("-groups", "X25519");
    t("-sigalgs", "ECDSA+SHA256");
    t("-num_tickets", "1");
    t("-cert", cert_path);
    t("-key", key_path);
    t("-bogus", NULL);
    t("min_protocol", "TLSv1.2");
    t("MinProtocol", "TLSv1.2");
    t("-no_tls1_2", NULL);
    t("-prioritize_chacha", NULL);
    t("-legacy_server_connect", NULL);
    state(ctx);

    printf("Roles\n");
    SSL_CONF_CTX_clear_flags(cc, SSL_CONF_FLAG_SERVER);
    t("-serverpref", NULL);
    t("-num_tickets", "2");
    t("-legacy_server_connect", NULL);
    SSL_CONF_CTX_clear_flags(cc, SSL_CONF_FLAG_CLIENT | SSL_CONF_FLAG_CERTIFICATE);
    SSL_CONF_CTX_set_flags(cc, SSL_CONF_FLAG_SERVER);
    t("-legacy_server_connect", NULL);
    t("-cert", cert_path);
    t("-prioritize_chacha", NULL);

    printf("Prefix and argv\n");
    printf("  prefix %d\n", SSL_CONF_CTX_set1_prefix(cc, "--tls-"));
    t("--tls-min_protocol", "TLSv1.2");
    t("-min_protocol", "TLSv1.2");
    char *av[] = {"--tls-max_protocol", "TLSv1.3", "--tls-no_ticket", "--tls-bogus", "x", NULL};
    char **p = av;
    int ac = 5;
    int r = SSL_CONF_cmd_argv(cc, &ac, &p);
    printf("  argv %d", r);
    printf(" remaining %d [%s]", ac, p[0]);
    r = SSL_CONF_cmd_argv(cc, &ac, &p);
    printf(" ; %d", r);
    printf(" remaining %d [%s]", ac, p[0]);
    r = SSL_CONF_cmd_argv(cc, &ac, &p);
    printf("; %d remaining %d\n", r, ac);
    SSL_CONF_CTX_set1_prefix(cc, NULL);

    printf("Connection\n");
    SSL_CTX *c2 = SSL_CTX_new(TLS_client_method());
    SSL *s = SSL_new(c2);
    SSL_CONF_CTX_set_ssl(cc, s);
    SSL_CONF_CTX_set_flags(cc, SSL_CONF_FLAG_CLIENT);
    t("-max_protocol", "TLSv1.2");
    t("-no_ticket", NULL);
    printf("  connection max %lx tickets off %d; context unchanged %d\n",
           SSL_get_max_proto_version(s), (SSL_get_options(s) & SSL_OP_NO_TICKET) != 0,
           (SSL_CTX_get_options(c2) & SSL_OP_NO_TICKET) == 0);

    printf("Finish\n");
    SSL_CONF_CTX *f = SSL_CONF_CTX_new();
    SSL_CTX *c3 = SSL_CTX_new(TLS_server_method());
    SSL_CONF_CTX_set_ssl_ctx(f, c3);
    SSL_CONF_CTX_set_flags(f, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER |
                                  SSL_CONF_FLAG_CERTIFICATE | SSL_CONF_FLAG_REQUIRE_PRIVATE);
    printf("  Certificate %d", SSL_CONF_cmd(f, "Certificate", both_path));
    printf(" key before %d", SSL_CTX_check_private_key(c3));
    ERR_clear_error();
    printf(" finish %d", SSL_CONF_CTX_finish(f));
    printf(" key after %d\n", SSL_CTX_check_private_key(c3));
    ERR_clear_error();

    printf("Printed errors\n");
    SSL_CONF_CTX_set_flags(cc, SSL_CONF_FLAG_SHOW_ERRORS);
    t("-bogus", NULL);
    t("-min_protocol", "bogus");
    printf("  null command %d", SSL_CONF_cmd(cc, NULL, "x"));
    unsigned long e = ERR_get_error();
    printf(" err %d/%d\n", ERR_GET_LIB(e), ERR_GET_REASON(e));

    SSL_CONF_CTX_free(f);
    SSL_CONF_CTX_free(cc);
    SSL_free(s);
    SSL_CTX_free(c2);
    SSL_CTX_free(c3);
    SSL_CTX_free(ctx);
    X509_free(x);
    EVP_PKEY_free(k);
    unlink(cert_path);
    unlink(key_path);
    unlink(both_path);
    return 0;
}
