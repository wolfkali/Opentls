/*
 * Enumeration of provided digests and the FIPS-mode query, as used by
 * Python's `_hashlib` module at import time (scripts/system-integration.sh):
 * EVP_MD_do_all_provided, EVP_default_properties_is_fips_enabled.
 *
 * OpenSSL provides digests that OpenTLS refuses (MD5, SHA-1, SHA-224,
 * BLAKE2, SM3…): only the names of the active set are printed, sorted, so
 * both libraries must list exactly the same ones; every listed object must
 * be usable by EVP_Digest.
 */
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const ACTIVE[] = {"SHA2-256", "SHA2-384", "SHA2-512", "SHA3-256", "SHA3-384",
    "SHA3-512", "SHAKE-128", "SHAKE-256"};
#define NACTIVE (sizeof(ACTIVE) / sizeof(ACTIVE[0]))

struct seen {
    int count[NACTIVE];
    int total;
};

static void cb(EVP_MD *md, void *arg)
{
    struct seen *s = arg;
    size_t i;

    s->total++;
    for (i = 0; i < NACTIVE; i++) {
        if (EVP_MD_is_a(md, ACTIVE[i])) {
            unsigned char out[64];
            unsigned int len = 0;
            int ok = EVP_MD_xof(md)
                || (EVP_MD_get_size(md) > 0
                    && EVP_Digest("abc", 3, out, &len, md, NULL) == 1 && len > 0);
            s->count[i] += ok ? 1 : 100;
        }
    }
}

int main(void)
{
    struct seen s;
    size_t i;

    memset(&s, 0, sizeof(s));
    printf("fips_enabled(NULL)=%d\n", EVP_default_properties_is_fips_enabled(NULL));
    EVP_MD_do_all_provided(NULL, cb, &s);
    for (i = 0; i < NACTIVE; i++)
        printf("%s: listed %d time(s)\n", ACTIVE[i], s.count[i]);
    printf("at least the active set: %s\n", s.total >= (int)NACTIVE ? "yes" : "no");
    return 0;
}
