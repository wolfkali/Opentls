/*
 * Intended libssl deviations (functions imported by HAProxy 3.4): run with
 * OpenTLS only, output compared with policy_libssl_haproxy.expected.
 *
 * - SSL_CTX_add_custom_ext: signed_certificate_timestamp from a server only;
 *   other types and contexts, and client connections, refused;
 * - a malformed SCT list returned by the callback fails the handshake;
 * - NPN callbacks: reported as refused, nothing negotiated;
 * - settings changed in a callback that leave no version: handshake refused.
 */
#include "libssl_v1w1_common.h"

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

static int bad_add(SSL *s, unsigned int type, unsigned int ctx, const unsigned char **out,
                   size_t *outlen, X509 *x, size_t chainidx, int *al, void *arg)
{
    (void)s, (void)type, (void)ctx, (void)x, (void)chainidx, (void)al, (void)arg;
    static const unsigned char junk[] = {0x00, 0x09, 0x01};
    *out = junk;
    *outlen = sizeof junk;
    return 1;
}

static int npn_adv(SSL *s, const unsigned char **out, unsigned int *len, void *arg)
{
    (void)s, (void)out, (void)len, (void)arg;
    return SSL_TLSEXT_ERR_OK;
}

static int npn_sel(SSL *s, unsigned char **out, unsigned char *outlen, const unsigned char *in,
                   unsigned int inlen, void *arg)
{
    (void)s, (void)out, (void)outlen, (void)in, (void)inlen, (void)arg;
    return SSL_TLSEXT_ERR_OK;
}

static int no_version(SSL *s, int *al, void *arg)
{
    (void)al, (void)arg;
    SSL_set_options(s, SSL_OP_NO_TLSv1_3 | SSL_OP_NO_TLSv1_2);
    return SSL_CLIENT_HELLO_SUCCESS;
}

static int old_version(SSL *s, int *al, void *arg)
{
    (void)al, (void)arg;
    printf("TLS 1.1 in the callback %d\n", (int)SSL_set_min_proto_version(s, TLS1_1_VERSION));
    errs("version");
    return SSL_CLIENT_HELLO_SUCCESS;
}

int main(void)
{
    SSL_CTX *sc = server_ctx(), *cc = client_ctx();
    printf("other type %d\n", SSL_CTX_add_custom_ext(sc, 1000, SSL_EXT_CLIENT_HELLO, bad_add, NULL,
                                                     NULL, NULL, NULL));
    errs("type");
    printf("other context %d\n",
           SSL_CTX_add_custom_ext(sc, 18, SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS, bad_add, NULL, NULL,
                                  NULL, NULL));
    errs("context");
    printf("malformed list registered %d\n",
           SSL_CTX_add_custom_ext(sc, 18, SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE, bad_add,
                                  NULL, NULL, NULL, NULL));
    SSL_CTX_enable_ct(cc, SSL_CT_VALIDATION_PERMISSIVE);
    connect_once(cc, sc, NULL, NULL);

    SSL_CTX *c2 = client_ctx();
    printf("client context %d\n",
           SSL_CTX_add_custom_ext(c2, 18, SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_3_CERTIFICATE, NULL,
                                  NULL, NULL, NULL, NULL));
    SSL *s = SSL_new(c2);
    BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
    SSL_set_bio(s, in, out);
    printf("connect %d", SSL_connect(s));
    printf(" bytes sent %d\n", (int)BIO_ctrl_pending(out));
    errs("client");
    SSL_free(s);

    SSL_CTX_set_next_protos_advertised_cb(sc, npn_adv, NULL);
    errs("npn advertised");
    SSL_CTX_set_next_proto_select_cb(cc, npn_sel, NULL);
    errs("npn select");
    SSL_CTX_set_next_protos_advertised_cb(sc, NULL, NULL);
    errs("npn removed");

    SSL_CTX *s2 = server_ctx();
    SSL_CTX_set_client_hello_cb(s2, no_version, NULL);
    printf("no version left\n");
    connect_once(cc, s2, NULL, NULL);
    SSL_CTX_set_client_hello_cb(s2, old_version, NULL);
    connect_once(cc, s2, NULL, NULL);

    SSL_CTX_free(sc);
    SSL_CTX_free(s2);
    SSL_CTX_free(cc);
    SSL_CTX_free(c2);
    X509_free(g_cert);
    EVP_PKEY_free(g_key);
    return 0;
}
