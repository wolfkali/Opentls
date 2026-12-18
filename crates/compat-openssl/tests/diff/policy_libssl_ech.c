/*
 * Intended libssl deviations for ECH: run with OpenTLS only,
 * output compared with policy_libssl_ech.expected.
 *
 * - HPKE KEMs outside the base (P-384, P-521, X448) refused with an
 *   explicit text (HPKE bounded to X25519 and P-256, decisions.md §1.20);
 * - imposed or absent outer name, distinct outer ALPN: refused (the
 *   ClientHelloOuter carries the public name of the configuration).
 */
#include <stdio.h>
#include <openssl/ech.h>
#include <openssl/err.h>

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
    OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
    const unsigned short kems[3] = {OSSL_HPKE_KEM_ID_P384, OSSL_HPKE_KEM_ID_P521,
                                    OSSL_HPKE_KEM_ID_X448};
    for (int i = 0; i < 3; i++) {
        OSSL_HPKE_SUITE s = {kems[i], OSSL_HPKE_KDF_ID_HKDF_SHA256, OSSL_HPKE_AEAD_ID_AES_GCM_128};
        printf("KEM %04x: %d\n", kems[i],
               OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0, "public.example", s));
        errs("new_config");
    }
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL *c = SSL_new(cc);
    printf("imposed outer name %d\n", SSL_ech_set1_outer_server_name(c, "autre.example", 0));
    errs("outer");
    printf("absent outer name %d\n", SSL_ech_set1_outer_server_name(c, NULL, 1));
    errs("outer");
    printf("inner and outer names %d\n",
           SSL_ech_set1_server_names(c, "secret.example", "autre.example", 0));
    errs("names");
    static const unsigned char alpn[] = {2, 'h', '2'};
    printf("outer ALPN %d empty %d\n", SSL_ech_set1_outer_alpn_protos(c, alpn, sizeof alpn),
           SSL_CTX_ech_set1_outer_alpn_protos(cc, NULL, 0));
    errs("alpn");
    SSL_free(c);
    SSL_CTX_free(cc);
    OSSL_ECHSTORE_free(es);
    return 0;
}
