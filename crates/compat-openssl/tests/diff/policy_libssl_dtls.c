/*
 * Intended libssl deviations for DTLS: run with OpenTLS only,
 * output compared with policy_libssl_dtls.expected.
 *
 * - DTLS 1.3 by default (OpenSSL 4.0 only has DTLS 1.2); DTLS 1.2
 *   only on explicit request; DTLS 1.0 and TLS versions refused
 *   as bounds of a DTLS context;
 * - server that accepts DTLS 1.2 and 1.3: version of the received ClientHello.
 */
#include <stdio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static void errs(const char *tag)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        printf(" %s", buf);
        if ((flags & ERR_TXT_STRING) && data && *data)
            printf(" (%s)", data);
    }
    printf("\n");
}

static void run(const char *title, SSL_CTX *cc, SSL_CTX *sc)
{
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    BIO *a, *b;
    BIO_new_bio_dgram_pair(&a, 0, &b, 0);
    SSL_set_bio(c, a, a);
    SSL_set_bio(s, b, b);
    int cd = 0, sd = 0;
    for (int i = 0; i < 100 && !(cd && sd); i++) {
        if (!cd && SSL_connect(c) == 1)
            cd = 1;
        if (!sd && SSL_accept(s) == 1)
            sd = 1;
    }
    char buf[16];
    SSL_write(c, "x", 1);
    printf("%s: established %d %s %s data %d\n", title, cd && sd, SSL_get_version(c),
           SSL_CIPHER_get_name(SSL_get_current_cipher(c)), SSL_read(s, buf, sizeof buf));
    ERR_clear_error();
    SSL_free(c);
    SSL_free(s);
}

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    X509 *x = X509_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), -60);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"dtls", -1, -1, 0);
    X509_set_subject_name(x, n);
    X509_set_issuer_name(x, n);
    X509_set_pubkey(x, k);
    X509_sign(x, k, NULL);

    SSL_CTX *sc = SSL_CTX_new(DTLS_server_method());
    SSL_CTX_use_certificate(sc, x);
    SSL_CTX_use_PrivateKey(sc, k);
    SSL_CTX *cc = SSL_CTX_new(DTLS_client_method());

    printf("DTLS 1.0 %ld\n", SSL_CTX_set_min_proto_version(cc, DTLS1_VERSION));
    errs("min");
    printf("TLS 1.3 on DTLS %ld\n", SSL_CTX_set_max_proto_version(cc, TLS1_3_VERSION));
    errs("max");
    printf("DTLS 1.2 on TLS %ld\n",
           SSL_CTX_set_max_proto_version(SSL_CTX_new(TLS_method()), DTLS1_2_VERSION));
    errs("max");

    run("Default", cc, sc);
    SSL_CTX_set_min_proto_version(sc, DTLS1_2_VERSION);
    run("Server 1.2 and 1.3, default client", cc, sc);
    SSL_CTX_set_max_proto_version(cc, DTLS1_2_VERSION);
    run("Server 1.2 and 1.3, client 1.2", cc, sc);
    SSL_CTX_set_min_proto_version(sc, 0);
    run("Server 1.3 only, client 1.2", cc, sc);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    return 0;
}
