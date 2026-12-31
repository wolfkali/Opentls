/*
 * Refused finite-field DH and other prohibited types through the functions
 * PostgreSQL, Valkey and HAProxy call to load DH parameters: run with
 * OpenTLS only, output compared with policy_apps_dh.expected.
 *
 * An OSSL_DECODER context for a prohibited type has no decoder, as in an
 * OpenSSL without a provider for it; decoding fails with the policy text and
 * leaves the input unread (HAProxy tests the number of decoders, Valkey the
 * result). The DH block is a placeholder refused on its label.
 */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <openssl/bio.h>
#include <openssl/decoder.h>
#include <openssl/dh.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static const char DH_PEM[] = "-----BEGIN DH PARAMETERS-----\nMAYCAQUCAQI=\n-----END DH PARAMETERS-----\n";
static const char DSA_PEM[] = "-----BEGIN DSA PRIVATE KEY-----\nMAYCAQUCAQI=\n-----END DSA PRIVATE KEY-----\n";
static const char LEGACY[] = "-----BEGIN EC PRIVATE KEY-----\n"
                             "Proc-Type: 4,ENCRYPTED\n"
                             "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n"
                             "\n"
                             "AAAA\n"
                             "-----END EC PRIVATE KEY-----\n";

static void errs(void)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        printf("    %s (%s)\n", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
}

static void t(const char *what, const char *pem, const char *type, int sel)
{
    EVP_PKEY *k = NULL;
    OSSL_DECODER_CTX *c = OSSL_DECODER_CTX_new_for_pkey(&k, "PEM", NULL, type, sel, NULL, NULL);
    BIO *b = BIO_new_mem_buf(pem, -1);
    int r;

    printf("%s, type %s: context %d decoders %d", what, type ? type : "any", c != NULL,
        OSSL_DECODER_CTX_get_num_decoders(c));
    r = OSSL_DECODER_from_bio(c, b);
    printf(" from_bio %d key %d unread %d\n", r, k != NULL, (int)BIO_pending(b) == (int)strlen(pem));
    errs();
    BIO_free(b);
    OSSL_DECODER_CTX_free(c);
}

int main(void)
{
    const int PAR = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS;
    OSSL_DECODER_CTX *c;
    EVP_PKEY *k = NULL;
    int codes = 0;
    FILE *f;

    t("DH parameters", DH_PEM, "DH", PAR);
    t("DH parameters", DH_PEM, "dhKeyAgreement", PAR);
    t("DH parameters", DH_PEM, "DHX", PAR);
    t("DH parameters", DH_PEM, NULL, PAR);
    t("DH parameters", DH_PEM, NULL, 0);
    t("DH parameters", DH_PEM, "EC", PAR);
    t("DSA key", DSA_PEM, "DSA", EVP_PKEY_KEYPAIR);
    t("DSA key", DSA_PEM, NULL, EVP_PKEY_KEYPAIR);
    t("DSA key", DSA_PEM, "SM2", EVP_PKEY_KEYPAIR);
    t("legacy encrypted key", LEGACY, "EC", EVP_PKEY_KEYPAIR);

    f = tmpfile();
    fputs(DH_PEM, f);
    rewind(f);
    c = OSSL_DECODER_CTX_new_for_pkey(&k, "PEM", NULL, "DH", PAR, NULL, NULL);
    printf("from_fp %d position %ld\n", OSSL_DECODER_from_fp(c, f), ftell(f));
    errs();
    fclose(f);
    OSSL_DECODER_CTX_free(c);

    /* OpenSSL dereferences these; OpenTLS refuses them. */
    c = OSSL_DECODER_CTX_new_for_pkey(NULL, "PEM", NULL, "EC", PAR, NULL, NULL);
    {
        BIO *b = BIO_new_mem_buf("-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n", -1);

        printf("no key variable: %d\n", OSSL_DECODER_from_bio(c, b));
        errs();
        BIO_free(b);
    }
    printf("null stream: %d\n", OSSL_DECODER_from_fp(c, NULL));
    errs();
    printf("null passphrase context: %d\n", OSSL_DECODER_CTX_set_passphrase(NULL, (const unsigned char *)"x", 1));
    errs();
    OSSL_DECODER_CTX_free(c);

    printf("DH_check -> %d", DH_check(NULL, &codes));
    printf(" codes %d\n", codes);
    errs();
    printf("DH_check without codes -> %d\n", DH_check(NULL, NULL));
    errs();
    return 0;
}
