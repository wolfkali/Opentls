/*
 * SSL_export_keying_material: anti-DoS cap of 12,240 bytes (255 × 48, the
 * TLS 1.3 HKDF bound) applied to hardened TLS 1.2 too, where OpenSSL 4.0
 * accepts any length. Run only with OpenTLS (output compared with
 * policy_libssl_export.expected).
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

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

int main(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *crt = X509_new();
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"e.example", -1, -1,
                               0);
    X509_set_version(crt, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(crt), 5);
    X509_gmtime_adj(X509_getm_notBefore(crt), -60);
    X509_gmtime_adj(X509_getm_notAfter(crt), 3600);
    X509_set_subject_name(crt, n);
    X509_set_issuer_name(crt, n);
    X509_NAME_free(n);
    X509_set_pubkey(crt, k);
    X509_sign(crt, k, EVP_sha256());

    for (int v = 0; v < 2; v++) {
        int version = v == 0 ? TLS1_3_VERSION : TLS1_2_VERSION;
        SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
        SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
        printf("use %d %d\n", SSL_CTX_use_certificate(sc, crt), SSL_CTX_use_PrivateKey(sc, k));
        SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
        SSL_CTX_set_min_proto_version(cc, version);
        SSL_CTX_set_max_proto_version(cc, version);
        int fds[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
        fcntl(fds[0], F_SETFL, O_NONBLOCK);
        fcntl(fds[1], F_SETFL, O_NONBLOCK);
        SSL *c = SSL_new(cc), *s = SSL_new(sc);
        SSL_set_fd(c, fds[0]);
        SSL_set_fd(s, fds[1]);
        int cd = 0, sd = 0;
        for (int i = 0; i < 200 && !(cd && sd); i++) {
            if (!cd)
                cd = SSL_connect(c) == 1;
            if (!sd)
                sd = SSL_accept(s) == 1;
        }
        printf("%s handshake %d", SSL_get_version(c), cd && sd);
        errs("");
        static const size_t lens[] = {32, 12240, 12241, (size_t)1 << 30};
        unsigned char *buf = malloc(12241);
        for (int i = 0; i < 4; i++) {
            /* The cap is checked before `out` is touched: a short buffer is
             * enough for the refused lengths. */
            int r = SSL_export_keying_material(c, buf, lens[i], "EXPERIMENTAL-cap", 16, NULL, 0, 0);
            printf("  export %zu: %d", lens[i], r);
            errs("");
        }
        free(buf);
        SSL_free(c);
        SSL_free(s);
        close(fds[0]);
        close(fds[1]);
        SSL_CTX_free(cc);
        SSL_CTX_free(sc);
    }
    X509_free(crt);
    EVP_PKEY_free(k);
    return 0;
}
