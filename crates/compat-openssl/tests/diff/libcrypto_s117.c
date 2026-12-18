/*
 * decisions.md §1.17 additions to the C ABI: AES-192-GCM, AES-192-WRAP
 * (-PAD), inverse wraps (*-WRAP-INV, *-WRAP-PAD-INV), AES-SIV (128 / 192 /
 * 256), compared byte for byte with OpenSSL 4.0 (objects, round trips,
 * RFC 5297 vector, errors).
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static void errs(const char *tag)
{
    unsigned long e;
    char buf[256];

    printf("  [%s]", tag);
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s}", buf);
    }
    printf("\n");
}

static void hex(const char *label, const unsigned char *b, int n)
{
    printf("  %s=", label);
    for (int i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

static void pn(const char *n, void *a)
{
    (void)a;
    printf(" %s", n);
}

static void show(const char *tag, const EVP_CIPHER *c)
{
    if (c == NULL) {
        printf("%s NULL\n", tag);
        ERR_clear_error();
        return;
    }
    printf("%s name=%s desc=%s nid=%d type=%d block=%d iv=%d key=%d flags=%#lx mode=%#x names:",
           tag, EVP_CIPHER_get0_name(c), EVP_CIPHER_get0_description(c), EVP_CIPHER_get_nid(c),
           EVP_CIPHER_get_type(c), EVP_CIPHER_get_block_size(c), EVP_CIPHER_get_iv_length(c),
           EVP_CIPHER_get_key_length(c), EVP_CIPHER_get_flags(c), EVP_CIPHER_get_mode(c));
    EVP_CIPHER_names_do_all(c, pn, NULL);
    printf("\n");
}

static unsigned char KEY[64], IV[12], MSG[40], AAD1[24], AAD2[10];

static void aead(const char *name, int n)
{
    unsigned char buf[64], tag[16];
    int outl = -1, fl = -1, r[6];
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int siv = strstr(name, "-SIV") != NULL && strstr(name, "GCM") == NULL;

    printf("%s %d bytes\n", name, n);
    r[0] = EVP_EncryptInit_ex2(x, c, KEY, siv ? NULL : IV, NULL);
    printf("  ivlen %d keylen %d taglen %d\n", EVP_CIPHER_CTX_get_iv_length(x),
           EVP_CIPHER_CTX_get_key_length(x), EVP_CIPHER_CTX_get_tag_length(x));
    r[1] = EVP_EncryptUpdate(x, NULL, &outl, AAD1, sizeof(AAD1));
    r[2] = EVP_EncryptUpdate(x, NULL, &outl, AAD2, sizeof(AAD2));
    r[3] = EVP_EncryptUpdate(x, buf, &outl, MSG, n);
    r[4] = EVP_EncryptFinal_ex(x, buf + outl, &fl);
    r[5] = EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    printf("  enc %d %d %d %d %d %d outl=%d fl=%d\n", r[0], r[1], r[2], r[3], r[4], r[5], outl, fl);
    hex("ct", buf, n);
    hex("tag", tag, 16);
    errs("enc");

    /*
     * Wrong tag: only AES-SIV is compared (refused by the data Update in
     * both libraries; OpenTLS adds an explicit error, cleared here). GCM
     * releases plaintext in OpenSSL (decisions.md §1.16, policy_lot2.c).
     */
    for (int bad = 0; bad < 1 + siv; bad++) {
        unsigned char pt[64];
        memset(pt, 0xee, sizeof(pt));
        EVP_CIPHER_CTX_reset(x);
        r[0] = EVP_DecryptInit_ex2(x, c, KEY, siv ? NULL : IV, NULL);
        tag[0] ^= (unsigned char)bad;
        r[1] = EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
        tag[0] ^= (unsigned char)bad;
        r[2] = EVP_DecryptUpdate(x, NULL, &outl, AAD1, sizeof(AAD1));
        r[3] = EVP_DecryptUpdate(x, NULL, &outl, AAD2, sizeof(AAD2));
        r[4] = EVP_DecryptUpdate(x, pt, &outl, buf, n);
        if (r[4]) {
            r[5] = EVP_DecryptFinal_ex(x, pt + outl, &fl);
            printf("  dec bad=%d %d %d %d %d %d %d outl=%d\n", bad, r[0], r[1], r[2], r[3], r[4],
                   r[5], outl);
            hex("pt", pt, n);
        } else {
            printf("  dec bad=%d %d %d %d %d %d (refused)\n", bad, r[0], r[1], r[2], r[3], r[4]);
        }
        if (bad)
            ERR_clear_error();
        else
            errs("dec");
    }
    EVP_CIPHER_CTX_free(x);
    EVP_CIPHER_free(c);
}

static void wrap(const char *name, int n)
{
    unsigned char w[64], u[64];
    int wl = -1, ul = -1, r1, r2, r3, r4;
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();

    r1 = EVP_EncryptInit_ex2(x, c, KEY, NULL, NULL);
    r2 = EVP_EncryptUpdate(x, w, &wl, MSG, n);
    EVP_CIPHER_CTX_reset(x);
    r3 = EVP_DecryptInit_ex2(x, c, KEY, NULL, NULL);
    r4 = EVP_DecryptUpdate(x, u, &ul, w, wl > 0 ? wl : 0);
    printf("%s %d bytes: %d %d %d %d wl=%d ul=%d same=%d\n", name, n, r1, r2, r3, r4, wl, ul,
           ul == n && memcmp(u, MSG, n) == 0);
    if (wl > 0)
        hex("wrapped", w, wl);
    errs(name);
    EVP_CIPHER_CTX_free(x);
    EVP_CIPHER_free(c);
}

/* RFC 5297 appendix A.1 (deterministic AES-SIV, one AAD component). */
static void rfc5297(void)
{
    static const unsigned char k[32] = {
        0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0,
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};
    static const unsigned char ad[24] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                         0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
                                         0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27};
    static const unsigned char pt[14] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                         0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
    unsigned char ct[14], tag[16];
    int l, fl;
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "AES-128-SIV", NULL);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex2(x, c, k, NULL, NULL);
    EVP_EncryptUpdate(x, NULL, &l, ad, sizeof(ad));
    EVP_EncryptUpdate(x, ct, &l, pt, sizeof(pt));
    EVP_EncryptFinal_ex(x, ct + l, &fl);
    EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    printf("RFC 5297 A.1\n");
    hex("V", tag, 16);
    hex("C", ct, 14);
    EVP_CIPHER_CTX_free(x);
    EVP_CIPHER_free(c);
}

int main(void)
{
    static const char *names[] = {"AES-192-GCM", "AES-192-WRAP", "AES-192-WRAP-PAD",
                                  "AES-128-WRAP-INV", "AES-192-WRAP-INV", "AES-256-WRAP-INV",
                                  "AES-128-WRAP-PAD-INV", "AES-192-WRAP-PAD-INV",
                                  "AES-256-WRAP-PAD-INV", "AES-128-SIV", "AES-192-SIV",
                                  "AES-256-SIV", "id-aes192-GCM", "2.16.840.1.101.3.4.1.25",
                                  "AES192-WRAP-INV"};

    for (int i = 0; i < 64; i++)
        KEY[i] = (unsigned char)(0x20 + i);
    for (int i = 0; i < 12; i++)
        IV[i] = (unsigned char)(0xc0 + i);
    for (int i = 0; i < 40; i++)
        MSG[i] = (unsigned char)(i * 5 + 3);
    for (int i = 0; i < 24; i++)
        AAD1[i] = (unsigned char)(0x70 + i);
    for (int i = 0; i < 10; i++)
        AAD2[i] = (unsigned char)(0x30 + i);

    for (int i = 0; i < (int)(sizeof(names) / sizeof(names[0])); i++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, names[i], NULL);
        show(names[i], c);
        EVP_CIPHER_free(c);
        show("  byname", EVP_get_cipherbyname(names[i]));
    }
    show("EVP_aes_192_gcm", EVP_aes_192_gcm());
    show("EVP_aes_192_wrap", EVP_aes_192_wrap());
    show("EVP_aes_192_wrap_pad", EVP_aes_192_wrap_pad());

    aead("AES-192-GCM", 40);
    aead("AES-192-GCM", 0);
    aead("AES-128-SIV", 40);
    aead("AES-192-SIV", 17);
    aead("AES-256-SIV", 0);
    aead("AES-256-SIV", 32);
    rfc5297();

    wrap("AES-192-WRAP", 32);
    wrap("AES-192-WRAP-PAD", 13);
    wrap("AES-128-WRAP-INV", 24);
    wrap("AES-192-WRAP-INV", 16);
    wrap("AES-256-WRAP-INV", 40);
    wrap("AES-128-WRAP-PAD-INV", 9);
    wrap("AES-192-WRAP-PAD-INV", 3);
    wrap("AES-256-WRAP-PAD-INV", 33);
    wrap("AES-256-WRAP-INV", 12);
    return 0;
}
