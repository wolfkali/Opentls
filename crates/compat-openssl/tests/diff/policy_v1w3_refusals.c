/*
 * Intended libcrypto deviations of v1 worker 3: run with OpenTLS only,
 * output compared with policy_v1w3_refusals.expected.
 *
 * - providers other than "default" / "base" (legacy, fips, ...) are
 *   absent: OSSL_PROVIDER_load fails as for a missing module;
 * - finite-field DH parameters (PEM_read_bio_DHparams,
 *   PEM_read_bio_Parameters, OSSL_STORE) refused (decisions.md §1.28);
 * - EC parameters outside the base (secp256k1) refused;
 * - legacy PEM encryption (Proc-Type: 4,ENCRYPTED) refused in
 *   PEM_bytes_read_bio_secmem and PEM_X509_INFO_read_bio.
 * The DH block below is a syntactically plausible placeholder, never
 * parsed (refused on its label).
 */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <stdio.h>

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

static const char DH_PEM[] = "-----BEGIN DH PARAMETERS-----\nMAYCAQUCAQI=\n-----END DH PARAMETERS-----\n";
static const char K1[] = "-----BEGIN EC PARAMETERS-----\nBgUrgQQACg==\n-----END EC PARAMETERS-----\n";
static const char LEGACY[] = "-----BEGIN EC PRIVATE KEY-----\n"
                             "Proc-Type: 4,ENCRYPTED\n"
                             "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n"
                             "\n"
                             "AAAA\n"
                             "-----END EC PRIVATE KEY-----\n";

int main(void)
{
    const char *names[] = {"legacy", "fips"};
    BIO *in;
    unsigned char *data = NULL;
    long len = 0;
    int i;

    for (i = 0; i < 2; i++) {
        OSSL_PROVIDER *p = OSSL_PROVIDER_load(NULL, names[i]);
        printf("load %s -> %d available %d\n", names[i], p != NULL, OSSL_PROVIDER_available(NULL, names[i]));
        errs();
    }

    in = BIO_new_mem_buf(DH_PEM, -1);
    printf("PEM_read_bio_DHparams -> %d\n", PEM_read_bio_DHparams(in, NULL, NULL, NULL) != NULL);
    errs();
    BIO_free(in);
    in = BIO_new_mem_buf(DH_PEM, -1);
    printf("PEM_read_bio_Parameters DH -> %d\n", PEM_read_bio_Parameters(in, NULL) != NULL);
    errs();
    BIO_free(in);
    in = BIO_new_mem_buf(K1, -1);
    printf("PEM_read_bio_Parameters secp256k1 -> %d\n", PEM_read_bio_Parameters(in, NULL) != NULL);
    errs();
    BIO_free(in);

    in = BIO_new_mem_buf(LEGACY, -1);
    printf("PEM_bytes_read_bio_secmem legacy -> %d\n",
           PEM_bytes_read_bio_secmem(&data, &len, NULL, "ANY PRIVATE KEY", in, NULL, NULL));
    errs();
    BIO_free(in);
    in = BIO_new_mem_buf(LEGACY, -1);
    printf("PEM_X509_INFO_read_bio legacy -> %d\n", PEM_X509_INFO_read_bio(in, NULL, NULL, NULL) != NULL);
    errs();
    BIO_free(in);
    return 0;
}
