/*
 * OpenTLS security policy refusals (CLAUDE.md §0.2,
 * decisions.md §1.9, §1.11, §1.12) through the libcrypto ABI: each
 * proscribed algorithm gives NULL / 0, the error code OpenSSL uses
 * for an unavailable algorithm (0308010C) and an explicit text.
 * Exception: EVP_sha1() and EVP_MD_fetch("sha1") are usable for plain
 * hashing (decisions.md §1.29); their consumers refuse them
 * (policy_v1w7_sha1.c).
 *
 * Run only with OpenTLS; output compared with policy_lot1.expected
 * (scripts/compat-openssl-diff.sh).
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <openssl/err.h>
#include <openssl/evp.h>

static void errs(const char *tag)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    printf("%s\n", tag);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf("  %s\n  -> %s\n", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
}

int main(void)
{
    const EVP_MD *(*ctors[])(void) = { EVP_md4, EVP_md5, EVP_md5_sha1, EVP_sha1, EVP_sha224,
        EVP_sha512_224, EVP_sha512_256, EVP_sha3_224, EVP_ripemd160, EVP_blake2b512,
        EVP_blake2s256, EVP_whirlpool, EVP_md_null };
    const char *names[] = { "MD5", "sha1", "SHA-224", "SHA512-256", "SHA3-224", "BLAKE2B-512",
        "SM3", "KECCAK-256", "RIPEMD160", "MD4", "WHIRLPOOL", "NULL", "1.2.840.113549.2.5", NULL };
    unsigned char out[64];
    size_t sl;

    for (size_t i = 0; i < sizeof(ctors) / sizeof(ctors[0]); i++) {
        char tag[32];

        snprintf(tag, sizeof(tag), "ctor[%zu] null=%d", i, ctors[i]() == NULL);
        errs(tag);
    }
    for (int i = 0; names[i] != NULL; i++) {
        char tag[96];

        snprintf(tag, sizeof(tag), "fetch(%s) null=%d", names[i], EVP_MD_fetch(NULL, names[i], NULL) == NULL);
        errs(tag);
    }
    printf("byname(md5) null=%d\n", EVP_get_digestbyname("md5") == NULL);
    errs("byname");
    printf("q(md5)=%d\n", EVP_Q_digest(NULL, "md5", NULL, "a", 1, out, &sl));
    errs("q");
    printf("pbkdf2(digest=NULL)=%d\n", PKCS5_PBKDF2_HMAC("p", 1, (const unsigned char *)"s", 1, 1, NULL, 16, out));
    errs("pbkdf2");
    printf("pbkdf2_sha1=%d\n", PKCS5_PBKDF2_HMAC_SHA1("p", 1, (const unsigned char *)"s", 1, 1, 16, out));
    errs("pbkdf2_sha1");
    printf("digestinit(md5)=%d\n", EVP_DigestInit_ex(EVP_MD_CTX_new(), EVP_md5(), NULL));
    errs("digestinit");
    return 0;
}
