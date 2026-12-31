/*
 * Intended libcrypto deviations (functions imported by HAProxy 3.4): run
 * with OpenTLS only, output compared with policy_haproxy.expected.
 *
 * - NCONF_new with a CONF_METHOD: refused (no configuration parser,
 *   decisions.md §1.12);
 * - EVP_set_default_properties with a query no algorithm satisfies
 *   (fips=yes): refused at once (OpenSSL accepts it, then every fetch
 *   fails);
 * - a CertID whose serial is not a strict DER INTEGER: refused.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <openssl/conf.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/provider.h>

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

int main(void)
{
    /* Never dereferenced: refused. */
    static int method;
    printf("NCONF_new(method) %d\n", NCONF_new((CONF_METHOD *)&method) != NULL);
    errs("conf");

    static const char *const q[] = {"fips=yes", "provider=legacy", "fips=no,,"};
    for (size_t i = 0; i < sizeof q / sizeof *q; i++) {
        printf("%s: %d\n", q[i], EVP_set_default_properties(NULL, q[i]));
        errs("properties");
        EVP_MD *md = EVP_MD_fetch(NULL, "SHA256", NULL);
        printf("still usable %d\n", md != NULL);
        EVP_MD_free(md);
    }

    printf("search path %d\n", OSSL_PROVIDER_set_default_search_path(NULL, "/nonexistent"));
    printf("module %d\n", OSSL_PROVIDER_load(NULL, "fips") != NULL);
    errs("module");

    /* SHA-256 of nothing in particular; serial 00 01 (not minimal). */
    unsigned char id[] = {0x30, 0x17, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
                          0x02, 0x01, 0x04, 0x01, 0xaa, 0x04, 0x01, 0xbb, 0x02, 0x02, 0x00, 0x01};
    const unsigned char *p = id;
    printf("non-minimal serial %d\n", d2i_OCSP_CERTID(NULL, &p, sizeof id) != NULL);
    ERR_clear_error();
    return 0;
}
