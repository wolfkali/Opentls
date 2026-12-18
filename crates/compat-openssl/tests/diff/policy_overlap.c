/*
 * Partially overlapping input / output buffers in EVP_*Update: refused by
 * OpenTLS with EVP_R_PARTIALLY_OVERLAPPING (CLAUDE.md §0.3.2), while
 * OpenSSL 4.0 providers process them silently with unspecified output.
 * Exact in-place operation (`out == in`) and adjacent buffers are accepted
 * (see libcrypto_inplace.c).
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static void errs(const char *tag)
{
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s}", buf);
    }
    printf("\n");
}

static void one(const char *name, int enc, int off)
{
    unsigned char key[32] = {1}, iv[12] = {2}, tag[16] = {0}, buf[128];
    int outl = -1, r;
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();

    memset(buf, 7, sizeof(buf));
    EVP_CipherInit_ex2(x, c, key, strstr(name, "WRAP") ? NULL : iv, enc, NULL);
    if (!enc && !strstr(name, "WRAP"))
        EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
    r = EVP_CipherUpdate(x, buf + 32 + off, &outl, buf + 32, 32);
    printf("%s enc=%d off=%d r=%d outl=%d ", name, enc, off, r, outl);
    errs("update");
    EVP_CIPHER_CTX_free(x);
    EVP_CIPHER_free(c);
}

int main(void)
{
    static const char *names[] = {"AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV",
                                  "AES-256-WRAP"};
    static const int offs[] = {4, -4, 31, -31};

    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++)
            one(names[i], 1, offs[j]);
    one("AES-256-GCM", 0, 8);
    one("AES-256-WRAP", 0, -8);
    /* Adjacent buffers: accepted. */
    one("AES-256-GCM", 1, 32);
    one("AES-256-GCM", 1, -32);
    return 0;
}
