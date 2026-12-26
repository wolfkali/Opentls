/*
 * Intended libssl deviations (v1 targets, W1, decisions.md §1.28): run with
 * OpenTLS only, output compared with policy_libssl_v1w1_refused.expected.
 *
 * - SRP (libssl SSL_*srp* and libcrypto SRP_VBASE_*): exported, refused;
 * - SSL_renegotiate refused (no renegotiation);
 * - no compression: SSL_get_current_compression NULL, empty method list,
 *   COMP_get_type 0, SSL_CTX_compress_certs 0, SSL_SESSION_get_compress_id 0;
 * - SSL_CTX_set0_tmp_dh_pkey refused (finite-field DH removed);
 * - SSL_sendfile without kernel TLS: -1, uninitialized (as OpenSSL);
 * - SSL_get1_builtin_sigalgs: active-core schemes only.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <openssl/comp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/srp.h>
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

static int srp_cb(SSL *s, int *ad, void *arg)
{
    (void)s;
    (void)ad;
    (void)arg;
    return 0;
}

int main(void)
{
    SSL_CTX *c = SSL_CTX_new(TLS_method());
    SSL *s = SSL_new(c);

    printf("srp username %d password %d arg %d callback %d\n",
           SSL_CTX_set_srp_username(c, "u"), SSL_CTX_set_srp_password(c, "p"),
           SSL_CTX_set_srp_cb_arg(c, NULL), SSL_CTX_set_srp_username_callback(c, srp_cb));
    errs("srp ctx");
    printf("srp get %d %d server_param %d\n", SSL_get_srp_username(s) == NULL,
           SSL_get_srp_userinfo(s) == NULL, SSL_set_srp_server_param(s, NULL, NULL, NULL, NULL, NULL));
    errs("srp ssl");
    SRP_VBASE *vb = SRP_VBASE_new(NULL);
    printf("vbase %d init %d user %d\n", vb == NULL, SRP_VBASE_init(vb, "/nonexistent"),
           SRP_VBASE_get1_by_user(vb, "u") == NULL);
    SRP_user_pwd_free(NULL);
    SRP_VBASE_free(vb);
    errs("srp vbase");

    printf("renegotiate %d\n", SSL_renegotiate(s));
    errs("renegotiate");

    printf("compression %d methods %d count %d type %d\n", SSL_get_current_compression(s) == NULL,
           SSL_COMP_get_compression_methods() != NULL,
           sk_SSL_COMP_num(SSL_COMP_get_compression_methods()), COMP_get_type(NULL));
    printf("compress_certs %d\n", SSL_CTX_compress_certs(c, 0));
    errs("compress_certs");

    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    printf("set0_tmp_dh_pkey %d\n", SSL_CTX_set0_tmp_dh_pkey(c, k));
    errs("dh");
    EVP_PKEY_free(k);

    printf("sendfile %zd\n", SSL_sendfile(s, 0, 0, 16, 0));
    errs("sendfile");

    char *sig = SSL_get1_builtin_sigalgs(NULL);
    printf("builtin sigalgs %s\n", sig);
    OPENSSL_free(sig);

    SSL_free(s);
    SSL_CTX_free(c);
    return 0;
}
