/*
 * EVP_PBE_scrypt is exported so that programs referencing it load (Python's
 * `_hashlib`), but scrypt is removed from OpenTLS (decisions.md §1.12): both
 * the parameter check (null key) and the derivation are refused with the
 * policy text. OpenSSL returns 1 and derives the key. Run with the OpenTLS
 * libcrypto only, output compared with policy_scrypt.expected.
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>

static void errs(const char *tag, int r)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    printf("%s=%d", tag, r);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
}

int main(void)
{
    unsigned char key[64] = {0};
    size_t i;
    int zero = 1;

    errs("check", EVP_PBE_scrypt(NULL, 0, NULL, 0, 1024, 8, 16, 0, NULL, 0));
    errs("derive", EVP_PBE_scrypt("password", 8, (const unsigned char *)"NaCl", 4, 1024, 8, 16, 0,
                       key, sizeof(key)));
    for (i = 0; i < sizeof(key); i++)
        zero &= key[i] == 0;
    printf("output untouched: %s\n", zero ? "yes" : "no");
    return 0;
}
