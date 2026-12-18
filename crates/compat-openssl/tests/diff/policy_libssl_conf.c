/*
 * Intended libssl deviations for SSL_CONF: run with OpenTLS only,
 * output compared with policy_libssl_conf.expected.
 *
 * - version bounds and schemes outside the policy refused as by the
 *   dedicated functions;
 * - DHParameters (finite-field DH removed), ServerInfoFile, stores by
 *   URI, SSL_config / SSL_CTX_config (conf module removed) refused with an
 *   explicit text.
 */
#include <stdio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static SSL_CONF_CTX *cc;

static void errs(void)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        printf("    %s", buf);
        if ((flags & ERR_TXT_STRING) && data && *data)
            printf(" (%s)", data);
        printf("\n");
    }
}

static void t(const char *k, const char *v)
{
    printf("%s %s -> %d\n", k, v, SSL_CONF_cmd(cc, k, v));
    errs();
}

int main(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    cc = SSL_CONF_CTX_new();
    SSL_CONF_CTX_set_flags(cc, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER |
                                   SSL_CONF_FLAG_CLIENT | SSL_CONF_FLAG_CERTIFICATE);
    SSL_CONF_CTX_set_ssl_ctx(cc, ctx);
    t("MinProtocol", "TLSv1");
    t("MaxProtocol", "SSLv3");
    t("SignatureAlgorithms", "RSA+SHA256:rsa_pkcs1_sha1");
    t("DHParameters", "/etc/hosts");
    t("ServerInfoFile", "/etc/hosts");
    t("VerifyCAStore", "file:/etc/hosts");
    printf("SSL_CTX_config %d\n", SSL_CTX_config(ctx, "system_default"));
    errs();
    SSL *s = SSL_new(ctx);
    printf("SSL_config %d\n", SSL_config(s, "system_default"));
    errs();
    SSL_CONF_CTX_set_ssl(cc, s);
    t("VerifyCAFile", "/etc/hosts");
    SSL_free(s);
    SSL_CONF_CTX_free(cc);
    SSL_CTX_free(ctx);
    return 0;
}
