/*
 * Target applications (libpq): SSL_use_PrivateKey_file next to
 * SSL_CTX_use_PrivateKey_file (PEM, DER, encrypted with the password
 * callback of the context, failures), a handshake with a key and chain given
 * to the client connection, the same from the certificate callback, and
 * when a client calls its certificate callback.
 */
#include "libssl_v1w1_common.h"
#include <openssl/pem.h>

static void errs(void)
{
    unsigned long e;
    const char *data;
    int flags;
    char buf[256];

    /* First error only: the documented contract (docs/compat-openssl-abi.md). */
    if ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        printf("    %s|%s\n", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    ERR_clear_error();
}

static int calls;

static int pw_cb(char *b, int n, int rw, void *u)
{
    (void)n;
    (void)rw;
    calls++;
    strcpy(b, u);
    return (int)strlen(u);
}

static X509 *g_client;

/* Also called when the connection already has a certificate (libpq learns
 * from it that the server asked for one). */
static int count_cb(SSL *s, void *arg)
{
    printf("  certificate callback, own certificate %d, CA names %d\n", SSL_get_certificate(s) != NULL,
        sk_X509_NAME_num(SSL_get_client_CA_list(s)) > 0);
    return *(int *)arg;
}

static int cert_cb(SSL *s, void *arg)
{
    printf("  certificate callback: certificate %d", SSL_use_certificate(s, g_client));
    printf(" key file %d", SSL_use_PrivateKey_file(s, arg, SSL_FILETYPE_PEM));
    printf(" get %d\n", SSL_get_certificate(s) == g_client);
    return 1;
}

static int accept_any(int ok, X509_STORE_CTX *c)
{
    (void)ok;
    (void)c;
    return 1;
}

int main(void)
{
    char dir[] = "/tmp/opentls-apps-keyfile-XXXXXX";
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"), *other = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    const char *names[] = {"k.pem", "k.der", "enc.pem", "other.pem", "cert.pem", "missing.pem"};
    SSL_CTX *cc, *sc;
    SSL *s;
    BIO *b;
    size_t i;
    int f;

    if (mkdtemp(dir) == NULL || chdir(dir) != 0)
        return 1;
    g_client = make_cert(k, "client.example");
    b = BIO_new_file("k.pem", "w");
    PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL);
    BIO_free(b);
    b = BIO_new_file("k.der", "wb");
    i2d_PrivateKey_bio(b, k);
    BIO_free(b);
    b = BIO_new_file("enc.pem", "w");
    PEM_write_bio_PrivateKey(b, k, EVP_aes_256_cbc(), (const unsigned char *)"secret", 6, NULL, NULL);
    BIO_free(b);
    b = BIO_new_file("other.pem", "w");
    PEM_write_bio_PrivateKey(b, other, NULL, NULL, 0, NULL, NULL);
    BIO_free(b);
    b = BIO_new_file("cert.pem", "w");
    PEM_write_bio_X509(b, g_client);
    BIO_free(b);

    cc = client_ctx();
    SSL_CTX_set_default_passwd_cb(cc, pw_cb);
    SSL_CTX_set_default_passwd_cb_userdata(cc, "secret");
    for (i = 0; i < sizeof names / sizeof *names; i++)
        for (f = SSL_FILETYPE_PEM; f <= SSL_FILETYPE_ASN1 + 1; f++) {
            int r;

            s = SSL_new(cc);
            SSL_use_certificate(s, g_client);
            calls = 0;
            r = SSL_use_PrivateKey_file(s, names[i], f);
            printf("%s type %d: %d calls %d", names[i], f, r, calls);
            printf(" key %d", SSL_get_privatekey(s) != NULL);
            printf(" match %d\n", SSL_check_private_key(s));
            /* DER reading of a file that is not DER: the first error differs
             * (strict DER reader). */
            if (f == SSL_FILETYPE_ASN1 && r == 0 && i != 5)
                ERR_clear_error();
            errs();
            SSL_free(s);
        }
    SSL_CTX_set_default_passwd_cb_userdata(cc, "wrong");
    s = SSL_new(cc);
    printf("wrong password: %d\n", SSL_use_PrivateKey_file(s, "enc.pem", SSL_FILETYPE_PEM));
    errs();
    SSL_free(s);
    SSL_CTX_set_default_passwd_cb_userdata(cc, "secret");

    sc = server_ctx();
    SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, accept_any);
    for (i = 0; i < 3; i++) {
        struct pair p;
        X509 *peer;

        SSL_CTX_set_cert_cb(cc, i == 1 ? cert_cb : NULL, i == 1 ? "enc.pem" : NULL);
        pair_new(&p, cc, sc);
        if (i == 0) {
            SSL_use_certificate(p.c, g_client);
            printf("key file %d\n", SSL_use_PrivateKey_file(p.c, "enc.pem", SSL_FILETYPE_PEM));
        }
        printf("handshake %d", handshake(p.c, p.s));
        peer = SSL_get1_peer_certificate(p.s);
        printf(" client certificate %d\n", peer != NULL && X509_cmp(peer, g_client) == 0);
        X509_free(peer);
        ERR_clear_error();
        pair_free(&p);
    }
    /* Certificate callback of the client: with and without certificate,
     * refusing, not asked by the server; TLS 1.3 and 1.2. */
    for (i = 0; i < 12; i++) {
        struct pair p;
        int ret = (i % 4) != 2, own = (i % 4) != 1;
        X509 *peer;

        if (i == 0)
            SSL_CTX_add_client_CA(sc, g_cert);
        SSL_CTX_set_verify(sc, i < 8 ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, accept_any);
        SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
        SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(cc, (i % 8) < 4 ? TLS1_3_VERSION : TLS1_2_VERSION);
        SSL_CTX_set_cert_cb(cc, (i % 4) == 3 ? NULL : count_cb, &ret);
        pair_new(&p, cc, sc);
        if (own) {
            SSL_use_certificate(p.c, g_client);
            SSL_use_PrivateKey_file(p.c, "k.pem", SSL_FILETYPE_PEM);
        }
        printf("callback %d own %d server asks %d", ret, own, i < 8);
        printf(" -> %d\n", handshake(p.c, p.s));
        peer = SSL_get1_peer_certificate(p.s);
        printf("  %s client certificate %d\n", SSL_get_version(p.c), peer != NULL);
        X509_free(peer);
        ERR_clear_error();
        pair_free(&p);
    }
    for (i = 0; i < 5; i++)
        unlink(names[i]);
    if (chdir("/") == 0)
        rmdir(dir);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(g_client);
    X509_free(g_cert);
    EVP_PKEY_free(g_key);
    EVP_PKEY_free(k);
    EVP_PKEY_free(other);
    return 0;
}
