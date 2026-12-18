/*
 * libssl differential: per-connection API over a socket pair.
 * - SSL_export_keying_material (both sides equal, with / without context,
 *   oversized output refused);
 * - SSL_key_update (both types, invalid type refused);
 * - SSL_write_ex / SSL_read_ex / SSL_peek_ex;
 * - SSL_set_verify, SSL_set1_host, SSL_set1_ipaddr, trust anchors from
 *   SSL_CTX_load_verify_file / _dir, SSL_CTX_set_default_verify_paths;
 * - SSL_set_ciphersuites, SSL_set_cipher_list (TLS 1.2);
 * - SSL_use_certificate / SSL_use_PrivateKey;
 * - SSL_get_peer_cert_chain, SSL_CIPHER_get_* accessors.
 * Certificates generated at run time.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static X509 *make_cert(EVP_PKEY *key, const char *host)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 11);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)host, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    char san[128];
    snprintf(san, sizeof san, "DNS:%s, IP:127.0.0.1", host);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    e = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints, "critical,CA:TRUE");
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, key, EVP_sha256());
    return c;
}

static void errs(const char *tag)
{
    unsigned long e;
    char buf[256];

    printf("  [%s]", tag);
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s}", buf);
    }
    printf("\n");
}

static int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0;
    for (int i = 0; i < 200 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ) {
                printf("  client failure %d verify %ld\n", SSL_get_error(c, r),
                       SSL_get_verify_result(c));
                ERR_clear_error();
                return 0;
            }
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ) {
                printf("  server failure %d\n", SSL_get_error(s, r));
                ERR_clear_error();
                return 0;
            }
        }
    }
    ERR_clear_error();
    return cd && sd;
}

struct pair {
    SSL *c, *s;
    int fds[2];
};

static void pair_new(struct pair *p, SSL_CTX *cc, SSL_CTX *sc)
{
    socketpair(AF_UNIX, SOCK_STREAM, 0, p->fds);
    fcntl(p->fds[0], F_SETFL, O_NONBLOCK);
    fcntl(p->fds[1], F_SETFL, O_NONBLOCK);
    p->c = SSL_new(cc);
    p->s = SSL_new(sc);
    SSL_set_fd(p->c, p->fds[0]);
    SSL_set_fd(p->s, p->fds[1]);
    SSL_set_tlsext_host_name(p->c, "serveur.example");
}

static void pair_free(struct pair *p)
{
    SSL_free(p->c);
    SSL_free(p->s);
    close(p->fds[0]);
    close(p->fds[1]);
}

/* Sends `msg` from `a` and reads it on `b` (with a peek first). */
static void exchange(SSL *a, SSL *b, const char *msg)
{
    size_t w = 0, pk = 0, rd = 0;
    char buf[64] = {0}, peek[64] = {0};
    int rw = SSL_write_ex(a, msg, strlen(msg), &w);
    int rp = 0, rr = 0;
    for (int i = 0; i < 20 && !rp; i++) {
        rp = SSL_peek_ex(b, peek, sizeof(peek) - 1, &pk);
        /* Lets the writer process any KeyUpdate request. */
        char z;
        SSL_read(a, &z, 0);
    }
    rr = SSL_read_ex(b, buf, sizeof(buf) - 1, &rd);
    printf("  write_ex %d %zu peek_ex %d %zu \"%s\" read_ex %d %zu \"%s\"\n", rw, w, rp, pk, peek,
           rr, rd, buf);
    ERR_clear_error();
}

static void exporter(struct pair *p, size_t large)
{
    unsigned char a[64], b[64];
    static const unsigned char ctx[] = "context";
    int r1 = SSL_export_keying_material(p->c, a, sizeof a, "EXPERIMENTAL-test", 17, NULL, 0, 0);
    int r2 = SSL_export_keying_material(p->s, b, sizeof b, "EXPERIMENTAL-test", 17, NULL, 0, 0);
    printf("  export no context %d %d equal %d\n", r1, r2, memcmp(a, b, sizeof a) == 0);
    r1 = SSL_export_keying_material(p->c, a, 32, "EXPERIMENTAL-test", 17, ctx, 7, 1);
    r2 = SSL_export_keying_material(p->s, b, 32, "EXPERIMENTAL-test", 17, ctx, 7, 1);
    printf("  export context %d %d equal %d\n", r1, r2, memcmp(a, b, 32) == 0);
    r1 = SSL_export_keying_material(p->c, b, 32, "EXPERIMENTAL-test", 17, ctx, 0, 1);
    printf("  empty context differs from none %d %d\n", r1, memcmp(a, b, 32) != 0);
    /*
     * Large output: TLS 1.3 refuses beyond the HKDF bound (1 MiB here);
     * OpenTLS caps TLS 1.2 too (policy_libssl_export.c), so only 4 KiB is
     * compared there.
     */
    unsigned char *huge = malloc(large);
    r1 = SSL_export_keying_material(p->c, huge, large, "EXPERIMENTAL-test", 17, NULL, 0, 0);
    printf("  export %zu bytes %d\n", large, r1);
    ERR_clear_error();
    free(huge);
}

static void cipher_info(const SSL_CIPHER *ci)
{
    int alg = 0;
    printf("  cipher %s / %s id %08x proto %04x bits %d/%d version %s\n", SSL_CIPHER_get_name(ci),
           SSL_CIPHER_standard_name(ci), SSL_CIPHER_get_id(ci), SSL_CIPHER_get_protocol_id(ci),
           SSL_CIPHER_get_bits(ci, &alg), alg, SSL_CIPHER_get_version(ci));
}

static void tls13(SSL_CTX *cc, SSL_CTX *sc)
{
    struct pair p;
    printf("TLS 1.3\n");
    pair_new(&p, cc, sc);
    SSL_set_verify(p.c, SSL_VERIFY_PEER, NULL);
    printf("  set1_host %d\n", SSL_set1_host(p.c, "serveur.example"));
    printf("  set_ciphersuites %d\n", SSL_set_ciphersuites(p.c, "TLS_CHACHA20_POLY1305_SHA256"));
    if (handshake(p.c, p.s)) {
        printf("  %s verify %ld\n", SSL_get_version(p.c), SSL_get_verify_result(p.c));
        cipher_info(SSL_get_current_cipher(p.c));
        STACK_OF(X509) *ch = SSL_get_peer_cert_chain(p.c);
        printf("  peer chain %d server side %d\n", sk_X509_num(ch),
               SSL_get_peer_cert_chain(p.s) == NULL);
        exporter(&p, (size_t)1 << 20);
        exchange(p.c, p.s, "before update");
        printf("  key_update(0) %d\n", SSL_key_update(p.c, SSL_KEY_UPDATE_NOT_REQUESTED));
        exchange(p.c, p.s, "after update");
        printf("  key_update(1) %d\n", SSL_key_update(p.s, SSL_KEY_UPDATE_REQUESTED));
        exchange(p.s, p.c, "update requested");
        exchange(p.c, p.s, "answer");
        printf("  key_update(2) %d\n", SSL_key_update(p.c, 2));
        errs("invalid type");
        printf("  key_update(-1) %d\n", SSL_key_update(p.c, -1));
        errs("invalid type");
        exchange(p.c, p.s, "still alive");
    }
    pair_free(&p);

    printf("TLS 1.3 wrong host\n");
    pair_new(&p, cc, sc);
    SSL_set_verify(p.c, SSL_VERIFY_PEER, NULL);
    SSL_set1_host(p.c, "autre.example");
    printf("  handshake %d\n", handshake(p.c, p.s));
    pair_free(&p);

    printf("TLS 1.3 IP address\n");
    pair_new(&p, cc, sc);
    SSL_set_verify(p.c, SSL_VERIFY_PEER, NULL);
    printf("  set1_ipaddr %d\n", SSL_set1_ipaddr(p.c, "127.0.0.1"));
    printf("  handshake %d verify %ld\n", handshake(p.c, p.s), SSL_get_verify_result(p.c));
    pair_free(&p);

    printf("TLS 1.3 wrong IP address\n");
    pair_new(&p, cc, sc);
    SSL_set_verify(p.c, SSL_VERIFY_PEER, NULL);
    SSL_set1_ipaddr(p.c, "127.0.0.2");
    printf("  handshake %d\n", handshake(p.c, p.s));
    pair_free(&p);
}

static void tls12(SSL_CTX *cc, SSL_CTX *sc, X509 *crt, EVP_PKEY *k)
{
    struct pair p;
    printf("TLS 1.2 (certificate on the SSL object)\n");
    pair_new(&p, cc, sc);
    int uc = SSL_use_certificate(p.s, crt);
    int uk = SSL_use_PrivateKey(p.s, k);
    printf("  use_certificate %d use_PrivateKey %d check %d\n", uc, uk, SSL_check_private_key(p.s));
    SSL_set_min_proto_version(p.c, TLS1_2_VERSION);
    SSL_set_max_proto_version(p.c, TLS1_2_VERSION);
    /* TLS 1.2 is opt-in on the OpenTLS server (decisions.md §1.18). */
    SSL_set_min_proto_version(p.s, TLS1_2_VERSION);
    printf("  set_cipher_list %d\n", SSL_set_cipher_list(p.c, "ECDHE-ECDSA-AES256-GCM-SHA384"));
    SSL_set_verify(p.c, SSL_VERIFY_PEER, NULL);
    if (handshake(p.c, p.s)) {
        printf("  %s verify %ld\n", SSL_get_version(p.c), SSL_get_verify_result(p.c));
        cipher_info(SSL_get_current_cipher(p.c));
        exporter(&p, 4096);
        exchange(p.s, p.c, "tls 1.2 data");
        printf("  key_update %d\n", SSL_key_update(p.c, SSL_KEY_UPDATE_NOT_REQUESTED));
        ERR_clear_error();
    }
    pair_free(&p);
}

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *crt = make_cert(k, "serveur.example");
    char dir[] = "/tmp/opentls-conn-api-XXXXXX", file[128], hashed[160];
    if (mkdtemp(dir) == NULL)
        return 1;
    snprintf(file, sizeof file, "%s/ca.pem", dir);
    /* Subject hash of "CN=serveur.example" (c_rehash name). */
    snprintf(hashed, sizeof hashed, "%s/29a16bdc.0", dir);
    BIO *f = BIO_new_file(file, "w");
    PEM_write_bio_X509(f, crt);
    BIO_free(f);
    f = BIO_new_file(hashed, "w");
    PEM_write_bio_X509(f, crt);
    BIO_free(f);

    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX *sc_bare = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, crt);
    SSL_CTX_use_PrivateKey(sc, k);

    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    printf("default_verify_paths %d\n", SSL_CTX_set_default_verify_paths(cc));
    printf("load_verify_file %d missing %d\n", SSL_CTX_load_verify_file(cc, file),
           SSL_CTX_load_verify_file(cc, "/nonexistent/ca.pem"));
    ERR_clear_error();
    tls13(cc, sc);
    SSL_CTX_free(cc);

    cc = SSL_CTX_new(TLS_client_method());
    printf("load_verify_dir %d\n", SSL_CTX_load_verify_dir(cc, dir));
    tls12(cc, sc_bare, crt, k);
    SSL_CTX_free(cc);

    unlink(file);
    unlink(hashed);
    rmdir(dir);
    SSL_CTX_free(sc);
    SSL_CTX_free(sc_bare);
    X509_free(crt);
    EVP_PKEY_free(k);
    return 0;
}
