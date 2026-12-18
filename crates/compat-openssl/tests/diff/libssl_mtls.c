/*
 * libssl differential: client authentication (mTLS) over a socket pair.
 * Server: SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, trust anchor
 * and acceptable names from SSL_load_client_CA_file /
 * SSL_CTX_set_client_CA_list. Client certificate from files (encrypted PEM
 * key through SSL_CTX_set_default_passwd_cb(_userdata)), from
 * SSL_CTX_set_client_cert_cb, or missing (handshake refused).
 * Certificates generated at run time.
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static X509 *make_cert(EVP_PKEY *key, const char *cn, int serial)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), serial);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    char san[128];
    snprintf(san, sizeof san, "DNS:%s", cn);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, key, EVP_sha256());
    return c;
}

static int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0, cf = 0, sf = 0;
    for (int i = 0; i < 200 && !(cd && sd) && !(cf && sf); i++) {
        if (!cd && !cf) {
            int r = SSL_connect(c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ)
                cf = 1;
        }
        if (!sd && !sf) {
            int r = SSL_accept(s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ)
                sf = 1;
        }
        if (cd && sf)
            break;
    }
    /* TLS 1.3: the client learns the refusal on its first read. */
    if (cd) {
        char b[8];
        int r = SSL_read(c, b, sizeof b);
        if (r <= 0 && SSL_get_error(c, r) != SSL_ERROR_WANT_READ)
            cd = 0;
    }
    printf("  client %s, server %s\n", cd ? "connected" : "failed", sd ? "connected" : "failed");
    ERR_clear_error();
    return cd && sd;
}

static X509 *cb_cert;
static EVP_PKEY *cb_key;
static int cb_calls;
static int cb_names;

static int client_cert_cb(SSL *ssl, X509 **x509, EVP_PKEY **pkey)
{
    cb_calls++;
    /* Called on the CertificateRequest: the names received are readable. */
    cb_names = sk_X509_NAME_num(SSL_get_client_CA_list(ssl));
    X509_up_ref(cb_cert);
    EVP_PKEY_up_ref(cb_key);
    *x509 = cb_cert;
    *pkey = cb_key;
    return 1;
}

static int pw_calls;

static int passwd_cb(char *buf, int size, int rwflag, void *u)
{
    (void)rwflag;
    pw_calls++;
    snprintf(buf, (size_t)size, "%s", (const char *)u);
    return (int)strlen(buf);
}

static void run(const char *title, SSL_CTX *cc, SSL_CTX *sc)
{
    int fds[2];
    printf("%s\n", title);
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    SSL_set_fd(c, fds[0]);
    SSL_set_fd(s, fds[1]);
    SSL_set_tlsext_host_name(c, "serveur.example");
    SSL_set1_dnsname(c, "serveur.example");
    if (handshake(c, s)) {
        X509 *peer = SSL_get1_peer_certificate(s);
        char name[128] = "";
        if (peer)
            X509_NAME_oneline(X509_get_subject_name(peer), name, sizeof name);
        printf("  %s client certificate \"%s\" verify %ld\n", SSL_get_version(s), name,
               SSL_get_verify_result(s));
        STACK_OF(X509_NAME) *cas = SSL_get_client_CA_list(s);
        printf("  server CA list %d\n", sk_X509_NAME_num(cas));
        /* Client side: names received in the CertificateRequest. */
        STACK_OF(X509_NAME) *got = SSL_get_client_CA_list(c);
        printf("  client received CA names %d", sk_X509_NAME_num(got));
        for (int i = 0; i < sk_X509_NAME_num(got); i++) {
            X509_NAME_oneline(sk_X509_NAME_value(got, i), name, sizeof name);
            printf(" \"%s\"", name);
        }
        printf("\n");
        X509_free(peer);
    }
    SSL_free(c);
    SSL_free(s);
    close(fds[0]);
    close(fds[1]);
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    EVP_PKEY *sk = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *ck = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *scrt = make_cert(sk, "serveur.example", 1);
    X509 *ccrt = make_cert(ck, "client.example", 2);
    char dir[] = "/tmp/opentls-mtls-XXXXXX", ca[128], cert[128], key[128];
    if (mkdtemp(dir) == NULL)
        return 1;
    snprintf(ca, sizeof ca, "%s/ca.pem", dir);
    snprintf(cert, sizeof cert, "%s/client.pem", dir);
    snprintf(key, sizeof key, "%s/client.key", dir);
    BIO *b = BIO_new_file(ca, "w");
    PEM_write_bio_X509(b, ccrt);
    PEM_write_bio_X509(b, scrt);
    PEM_write_bio_X509(b, ccrt); /* duplicate: listed once */
    BIO_free(b);
    b = BIO_new_file(cert, "w");
    PEM_write_bio_X509(b, ccrt);
    BIO_free(b);
    b = BIO_new_file(key, "w");
    PEM_write_bio_PrivateKey(b, ck, EVP_aes_256_cbc(), NULL, 0, NULL, (void *)"secret");
    BIO_free(b);

    STACK_OF(X509_NAME) *names = SSL_load_client_CA_file(ca);
    printf("load_client_CA_file %d missing %d\n", sk_X509_NAME_num(names),
           SSL_load_client_CA_file("/nonexistent.pem") == NULL);
    ERR_clear_error();

    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, scrt);
    SSL_CTX_use_PrivateKey(sc, sk);
    SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    printf("load_verify_locations %d\n", SSL_CTX_load_verify_locations(sc, ca, NULL));
    printf("CA list before %d\n", SSL_CTX_get_client_CA_list(sc) == NULL);
    SSL_CTX_set_client_CA_list(sc, names);
    printf("CA list after %d\n", sk_X509_NAME_num(SSL_CTX_get_client_CA_list(sc)));
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);

    for (int v = 0; v < 2; v++) {
        int version = v == 0 ? TLS1_3_VERSION : TLS1_2_VERSION;
        printf("== %s\n", v == 0 ? "TLS 1.3" : "TLS 1.2");

        SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(cc, version);
        SSL_CTX_set_max_proto_version(cc, version);
        SSL_CTX_load_verify_locations(cc, ca, NULL);
        SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
        run("no client certificate", cc, sc);

        SSL_CTX_set_default_passwd_cb(cc, passwd_cb);
        SSL_CTX_set_default_passwd_cb_userdata(cc, (void *)"wrong");
        printf("get passwd cb %d userdata %s\n", SSL_CTX_get_default_passwd_cb(cc) == passwd_cb,
               (const char *)SSL_CTX_get_default_passwd_cb_userdata(cc));
        pw_calls = 0;
        printf("certificate file %d\n", SSL_CTX_use_certificate_file(cc, cert, SSL_FILETYPE_PEM));
        int r = SSL_CTX_use_PrivateKey_file(cc, key, SSL_FILETYPE_PEM);
        printf("wrong password %d calls %d\n", r, pw_calls > 0);
        ERR_clear_error();
        SSL_CTX_set_default_passwd_cb_userdata(cc, (void *)"secret");
        r = SSL_CTX_use_PrivateKey_file(cc, key, SSL_FILETYPE_PEM);
        printf("right password %d check %d\n", r, SSL_CTX_check_private_key(cc));
        run("certificate from files", cc, sc);
        SSL_CTX_free(cc);

        cc = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(cc, version);
        SSL_CTX_set_max_proto_version(cc, version);
        SSL_CTX_load_verify_locations(cc, ca, NULL);
        SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
        cb_cert = ccrt;
        cb_key = ck;
        cb_calls = 0;
        SSL_CTX_set_client_cert_cb(cc, client_cert_cb);
        printf("get client_cert_cb %d\n", SSL_CTX_get_client_cert_cb(cc) == client_cert_cb);
        run("certificate from the callback", cc, sc);
        printf("  callback called %d, names seen %d\n", cb_calls, cb_names);
        /* Server not requesting a certificate: the callback is not called. */
        cb_calls = 0;
        SSL_CTX_set_verify(sc, SSL_VERIFY_NONE, NULL);
        run("no certificate requested", cc, sc);
        printf("  callback called %d\n", cb_calls);
        SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        SSL_CTX_free(cc);
    }

    unlink(ca);
    unlink(cert);
    unlink(key);
    rmdir(dir);
    SSL_CTX_free(sc);
    X509_free(scrt);
    X509_free(ccrt);
    EVP_PKEY_free(sk);
    EVP_PKEY_free(ck);
    return 0;
}
