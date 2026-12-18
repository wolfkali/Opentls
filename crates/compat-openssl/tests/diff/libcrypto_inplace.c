/*
 * In-place EVP cipher updates (`out == in`), compared byte for byte with
 * OpenSSL 4.0: AEAD encryption then decryption (tag set before the
 * ciphertext), AES key wrapping, through the EVP_Encrypt*, EVP_Decrypt*
 * and EVP_Cipher* entry points (and their `_ex` / `_ex2` variants).
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static void hex(const char *label, const unsigned char *b, int n)
{
    printf("%s=", label);
    for (int i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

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

static unsigned char KEY[32], IV[12], AAD[13];

/* AEAD round trip in place; `variant` selects the init/update entry points. */
static void aead(const char *name, int variant)
{
    unsigned char buf[48], tag[16];
    int outl = -1, fl = -1, r1, r2, r3, r4;
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();

    for (int i = 0; i < (int)sizeof(buf); i++)
        buf[i] = (unsigned char)(i * 7 + 1);
    switch (variant) {
    case 0:
        r1 = EVP_EncryptInit_ex(x, c, NULL, KEY, IV);
        break;
    case 1:
        r1 = EVP_EncryptInit_ex2(x, c, KEY, IV, NULL);
        break;
    case 2:
        r1 = EVP_CipherInit_ex(x, c, NULL, KEY, IV, 1);
        break;
    case 3:
        r1 = EVP_CipherInit(x, c, KEY, IV, 1);
        break;
    default:
        r1 = EVP_EncryptInit(x, c, KEY, IV);
        break;
    }
    r2 = variant >= 2 && variant <= 3 ? EVP_CipherUpdate(x, NULL, &outl, AAD, sizeof(AAD))
                                       : EVP_EncryptUpdate(x, NULL, &outl, AAD, sizeof(AAD));
    r3 = variant >= 2 && variant <= 3 ? EVP_CipherUpdate(x, buf, &outl, buf, sizeof(buf))
                                       : EVP_EncryptUpdate(x, buf, &outl, buf, sizeof(buf));
    r4 = variant == 2 ? EVP_CipherFinal_ex(x, buf + outl, &fl)
         : variant == 3 ? EVP_CipherFinal(x, buf + outl, &fl)
         : variant == 4 ? EVP_EncryptFinal(x, buf + outl, &fl)
                        : EVP_EncryptFinal_ex(x, buf + outl, &fl);
    EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    printf("%s v%d enc %d %d %d %d outl=%d fl=%d\n", name, variant, r1, r2, r3, r4, outl, fl);
    hex("  ct", buf, (int)sizeof(buf));
    hex("  tag", tag, 16);

    EVP_CIPHER_CTX_reset(x);
    switch (variant) {
    case 0:
        r1 = EVP_DecryptInit_ex(x, c, NULL, KEY, IV);
        break;
    case 1:
        r1 = EVP_DecryptInit_ex2(x, c, KEY, IV, NULL);
        break;
    case 2:
        r1 = EVP_CipherInit_ex(x, c, NULL, KEY, IV, 0);
        break;
    case 3:
        r1 = EVP_CipherInit(x, c, KEY, IV, 0);
        break;
    default:
        r1 = EVP_DecryptInit(x, c, KEY, IV);
        break;
    }
    EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
    r2 = EVP_DecryptUpdate(x, NULL, &outl, AAD, sizeof(AAD));
    r3 = EVP_DecryptUpdate(x, buf, &outl, buf, sizeof(buf));
    r4 = variant == 4 ? EVP_DecryptFinal(x, buf + outl, &fl) : EVP_DecryptFinal_ex(x, buf + outl, &fl);
    printf("%s v%d dec %d %d %d %d outl=%d fl=%d\n", name, variant, r1, r2, r3, r4, outl, fl);
    hex("  pt", buf, (int)sizeof(buf));
    errs("errors");
    EVP_CIPHER_CTX_free(x);
    EVP_CIPHER_free(c);
}

/* Key unwrapping in place (output shorter than the input). */
static void wrap(const char *name)
{
    unsigned char buf[64], in[32];
    int outl = -1, n, r1, r2;
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();

    for (int i = 0; i < (int)sizeof(in); i++)
        in[i] = (unsigned char)(i + 3);
    r1 = EVP_EncryptInit_ex2(x, c, KEY, NULL, NULL);
    r2 = EVP_EncryptUpdate(x, buf, &outl, in, sizeof(in));
    printf("%s wrap %d %d outl=%d\n", name, r1, r2, outl);
    hex("  wrapped", buf, outl);
    n = outl;
    EVP_CIPHER_CTX_reset(x);
    r1 = EVP_DecryptInit_ex2(x, c, KEY, NULL, NULL);
    r2 = EVP_DecryptUpdate(x, buf, &outl, buf, n);
    printf("%s unwrap in place %d %d outl=%d\n", name, r1, r2, outl);
    hex("  key", buf, outl);
    errs("errors");
    EVP_CIPHER_CTX_free(x);
    EVP_CIPHER_free(c);
}

int main(void)
{
    for (int i = 0; i < 32; i++)
        KEY[i] = (unsigned char)(0x40 + i);
    for (int i = 0; i < 12; i++)
        IV[i] = (unsigned char)(0x90 + i);
    for (int i = 0; i < 13; i++)
        AAD[i] = (unsigned char)(0xa0 + i);
    for (int v = 0; v < 5; v++) {
        aead("AES-256-GCM", v);
        aead("ChaCha20-Poly1305", v);
    }
    aead("AES-128-GCM", 1);
    wrap("AES-256-WRAP");
    wrap("AES-128-WRAP-PAD");
    return 0;
}
