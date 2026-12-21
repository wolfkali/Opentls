/*
 * TLS signature algorithms with SHA-1 stay refused although EVP_sha1() is a
 * usable plain digest (decisions.md §1.29, §1.11; CLAUDE.md §0.2): SHA-1
 * schemes are filtered out of sigalgs lists and never offered (as other
 * schemes outside the active core, ssl::parse_sigalgs): a list of SHA-1
 * schemes only is rejected (0), a mixed list keeps the other schemes.
 * Run only with OpenTLS; output compared with
 * policy_libssl_v1w7_sha1.expected.
 */
#include <stdio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

static void errs(const char *tag, long r)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    printf("%s=%ld\n", tag, r);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf("  %s", buf);
        if ((flags & ERR_TXT_STRING) && data != NULL && *data != '\0')
            printf(" (%s)", data);
        printf("\n");
    }
}

int main(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    static const char *const lists[] = {"RSA+SHA1", "ECDSA+SHA1", "ecdsa_sha1", "rsa_pkcs1_sha1",
                                        "ECDSA+SHA256:ECDSA+SHA1", NULL};

    errs("SSL_CTX_new", ctx != NULL);
    for (int i = 0; lists[i] != NULL; i++) {
        char tag[96];
        snprintf(tag, sizeof(tag), "SSL_CTX_set1_sigalgs_list(%s)", lists[i]);
        errs(tag, SSL_CTX_set1_sigalgs_list(ctx, lists[i]));
        snprintf(tag, sizeof(tag), "SSL_CTX_set1_client_sigalgs_list(%s)", lists[i]);
        errs(tag, SSL_CTX_set1_client_sigalgs_list(ctx, lists[i]));
    }
    errs("SSL_CTX_set1_sigalgs_list(ECDSA+SHA256)", SSL_CTX_set1_sigalgs_list(ctx, "ECDSA+SHA256"));
    SSL_CTX_free(ctx);
    return 0;
}
