/*
 * Differential test of the v1 ABI extension, worker 5 (decisions.md §1.28):
 * SHA256_Init/Update/Final and SHA256 (coreutils sha256sum, libfido2),
 * HKDF through EVP_PKEY_derive (nginx QUIC, libfido2), HMAC keys through
 * EVP_DigestSign (libssh), EVP_Cipher and EVP_CIPHER_CTX_get_updated_iv
 * (libfido2, libk5crypto), EVP_PKEY_paramgen, EVP_PKEY_copy_parameters,
 * EVP_PKEY_get_group_name, EVP_PKEY_todata, EVP_KEM_fetch,
 * EVP_default_properties_enable_fips(0). Same binary run with the OpenSSL
 * 4.0 libcrypto and with OpenTLS's, outputs compared byte for byte.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>

static void hex(const char *label, const unsigned char *b, size_t n)
{
    printf("%s=", label);
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

static void reason(const char *tag)
{
    unsigned long e = ERR_peek_last_error();
    printf("[%s] lib=%d reason=%d\n", tag, ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();
}

static void sha256_tests(void)
{
    printf("== sha256\n");
    unsigned char msg[1000], md[32];
    for (size_t i = 0; i < sizeof(msg); i++)
        msg[i] = (unsigned char)(i * 7 + 1);
    static const size_t splits[] = {0, 1, 55, 56, 63, 64, 65, 127, 128, 999, 1000};
    for (size_t s = 0; s < sizeof(splits) / sizeof(splits[0]); s++) {
        SHA256_CTX c, copy;
        printf("init=%d ", SHA256_Init(&c));
        printf("upd=%d ", SHA256_Update(&c, msg, splits[s]));
        copy = c; /* The state is plain data: copies resume identically. */
        SHA256_Update(&copy, msg + splits[s], sizeof(msg) - splits[s]);
        printf("final=%d num=%u ", SHA256_Final(md, &copy), copy.num);
        hex("md", md, 32);
    }
    SHA256_CTX c;
    SHA256_Init(&c);
    SHA256_Update(&c, "abc", 3);
    printf("ctx: h0=%08x Nl=%u Nh=%u num=%u md_len=%u\n", c.h[0], c.Nl, c.Nh, c.num, c.md_len);
    SHA256_Final(md, &c);
    hex("abc", md, 32);
    printf("oneshot same=%d\n", SHA256((const unsigned char *)"abc", 3, md) == md);
    hex("oneshot", md, 32);
    unsigned char *st = SHA256((const unsigned char *)"", 0, NULL);
    hex("static", st, 32);
}

static void hkdf_case(int mode, size_t outlen)
{
    static const unsigned char ikm[22] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
    static const unsigned char salt[13] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    static const unsigned char info[10] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
    EVP_PKEY_CTX *p = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    printf("mode %d: init=%d", mode, EVP_PKEY_derive_init(p));
    printf(" md=%d", EVP_PKEY_CTX_set_hkdf_md(p, EVP_sha256()));
    printf(" mode=%d", EVP_PKEY_CTX_set_hkdf_mode(p, mode));
    printf(" salt=%d", EVP_PKEY_CTX_set1_hkdf_salt(p, salt, sizeof(salt)));
    printf(" key=%d", EVP_PKEY_CTX_set1_hkdf_key(p, ikm, sizeof(ikm)));
    printf(" info=%d", EVP_PKEY_CTX_add1_hkdf_info(p, info, 4));
    printf(",%d", EVP_PKEY_CTX_add1_hkdf_info(p, info + 4, 6));
    size_t need = 0;
    printf(" size=%d", EVP_PKEY_derive(p, NULL, &need));
    printf(" need_is_max=%d", need == (size_t)-1);
    if (need != (size_t)-1)
        printf(" need=%zu", need);
    unsigned char out[100];
    size_t n = outlen;
    int r = EVP_PKEY_derive(p, out, &n);
    printf(" derive=%d n=%zu\n", r, n);
    if (r == 1)
        hex(" okm", out, n);
    else
        reason("derive");
    EVP_PKEY_CTX_free(p);
}

static void hkdf_tests(void)
{
    printf("== hkdf\n");
    hkdf_case(0, 42);
    hkdf_case(1, 32);
    hkdf_case(1, 64);
    hkdf_case(1, 16);
    hkdf_case(2, 42);
    /* Setters on a context that is not an HKDF derivation. */
    EVP_PKEY_CTX *p = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    printf("md before init=%d\n", EVP_PKEY_CTX_set_hkdf_md(p, EVP_sha256()));
    ERR_clear_error();
    EVP_PKEY_CTX_free(p);
    /* Expand only with SHA-384 (TLS 1.3-like). */
    p = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    unsigned char prk[48], out[48];
    memset(prk, 0x11, sizeof(prk));
    EVP_PKEY_derive_init(p);
    EVP_PKEY_CTX_set_hkdf_mode(p, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY);
    EVP_PKEY_CTX_set_hkdf_md(p, EVP_sha384());
    EVP_PKEY_CTX_set1_hkdf_key(p, prk, sizeof(prk));
    EVP_PKEY_CTX_add1_hkdf_info(p, (const unsigned char *)"tls13 quic key", 14);
    size_t n = 16;
    printf("expand384=%d ", EVP_PKEY_derive(p, out, &n));
    hex("out", out, n);
    EVP_PKEY_CTX_free(p);
}

static void hmac_tests(void)
{
    printf("== hmac\n");
    static const unsigned char key[20] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b};
    EVP_PKEY *k = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, key, sizeof(key));
    printf("key id=%d\n", EVP_PKEY_get_id(k));
    const EVP_MD *mds[] = {EVP_sha256(), EVP_sha384(), EVP_sha512()};
    for (int i = 0; i < 3; i++) {
        EVP_MD_CTX *m = EVP_MD_CTX_new();
        printf("init=%d", EVP_DigestSignInit(m, NULL, mds[i], NULL, k));
        printf(" upd=%d", EVP_DigestSignUpdate(m, "Hi ", 3));
        printf(",%d", EVP_DigestSignUpdate(m, "There", 5));
        size_t n = 0;
        printf(" size=%d %zu", EVP_DigestSignFinal(m, NULL, &n), n);
        unsigned char tag[64];
        n = sizeof(tag);
        printf(" final=%d ", EVP_DigestSignFinal(m, tag, &n));
        hex("tag", tag, n);
        EVP_MD_CTX_free(m);
        m = EVP_MD_CTX_new();
        EVP_DigestSignInit(m, NULL, mds[i], NULL, k);
        n = sizeof(tag);
        printf("oneshot=%d ", EVP_DigestSign(m, tag, &n, (const unsigned char *)"Hi There", 8));
        hex("tag", tag, n);
        EVP_MD_CTX_free(m);
    }
    printf("empty key=%s\n", EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, NULL, 0) ? "set" : "NULL");
    ERR_clear_error();
    EVP_PKEY_free(k);
}

static void cipher_tests(void)
{
    printf("== EVP_Cipher\n");
    const EVP_CIPHER *ciphers[] = {EVP_aes_128_gcm(), EVP_aes_256_gcm(), EVP_chacha20_poly1305()};
    unsigned char key[32], iv[12], pt[50], ct[50], back[50], tag[16];
    for (int i = 0; i < 32; i++)
        key[i] = (unsigned char)i;
    for (int i = 0; i < 12; i++)
        iv[i] = (unsigned char)(0xA0 + i);
    for (int i = 0; i < 50; i++)
        pt[i] = (unsigned char)(3 * i);
    for (int c = 0; c < 3; c++) {
        EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
        printf("enc init=%d", EVP_EncryptInit_ex(x, ciphers[c], NULL, key, iv));
        unsigned char ivout[16];
        printf(" updated_iv=%d ", EVP_CIPHER_CTX_get_updated_iv(x, ivout, sizeof(ivout)));
        hex("iv", ivout, 12);
        printf(" aad=%d", EVP_Cipher(x, NULL, (const unsigned char *)"header", 6));
        printf(" data=%d", EVP_Cipher(x, ct, pt, sizeof(pt)));
        printf(" final=%d", EVP_Cipher(x, NULL, NULL, 0));
        printf(" tag=%d ", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag));
        hex("ct", ct, sizeof(ct));
        hex(" tag", tag, 16);
        EVP_CIPHER_CTX_free(x);

        for (int bad = 0; bad < 2; bad++) {
            x = EVP_CIPHER_CTX_new();
            EVP_DecryptInit_ex(x, ciphers[c], NULL, key, iv);
            tag[0] ^= (unsigned char)bad;
            EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
            tag[0] ^= (unsigned char)bad;
            /* A wrong tag fails at the data step in OpenTLS (single-update
             * AEAD decryption, decisions.md §1.16), at the final step in
             * OpenSSL: only the combined outcome is compared. */
            printf("dec%d aad=%d", bad, EVP_Cipher(x, NULL, (const unsigned char *)"header", 6));
            int d = EVP_Cipher(x, back, ct, sizeof(ct));
            int f = d < 0 ? -1 : EVP_Cipher(x, NULL, NULL, 0);
            printf(" ok=%d", d == (int)sizeof(ct) && f == 0);
            if (f == 0)
                printf(" same=%d", memcmp(back, pt, sizeof(pt)) == 0);
            printf("\n");
            ERR_clear_error();
            EVP_CIPHER_CTX_free(x);
        }
    }
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    unsigned char ivout[16];
    printf("updated_iv(no cipher)=%d\n", EVP_CIPHER_CTX_get_updated_iv(x, ivout, sizeof(ivout)));
    EVP_CIPHER_CTX_free(x);
}

static void print_params(const char *tag, OSSL_PARAM *ps, const EVP_PKEY *k)
{
    unsigned char pub[200];
    size_t publen = 0;
    EVP_PKEY_get_octet_string_param(k, "pub", pub, sizeof(pub), &publen);
    static const char *want[] = {"group", "pub", "priv", "n", "e", "d", "rsa-factor1", NULL};
    for (const char **w = want; *w; w++) {
        for (OSSL_PARAM *p = ps; p->key; p++) {
            if (strcmp(p->key, *w) != 0)
                continue;
            printf("%s %s type=%u ", tag, p->key, p->data_type);
            if (p->data_type == OSSL_PARAM_UTF8_STRING)
                printf("value=%.*s\n", (int)p->data_size, (const char *)p->data);
            else if (strcmp(p->key, "pub") == 0)
                printf("size=%zu same=%d\n", p->data_size, p->data_size == publen && memcmp(p->data, pub, publen) == 0);
            else if (strcmp(p->key, "priv") == 0 || strcmp(p->key, "d") == 0 || strcmp(p->key, "rsa-factor1") == 0)
                printf("size=%zu\n", p->data_size);
            else
                hex("value", p->data, p->data_size);
        }
    }
}

static void pkey_tests(void)
{
    printf("== paramgen\n");
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    printf("init=%d", EVP_PKEY_paramgen_init(c));
    printf(" curve=%d", EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c, NID_X9_62_prime256v1));
    EVP_PKEY *params = NULL;
    printf(" paramgen=%d", EVP_PKEY_paramgen(c, &params));
    printf(" id=%d bits=%d\n", EVP_PKEY_get_id(params), EVP_PKEY_get_bits(params));
    char name[64];
    size_t len = 0;
    printf("group_name=%d", EVP_PKEY_get_group_name(params, name, sizeof(name), &len));
    printf(" %s %zu\n", name, len);
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new(params, NULL);
    EVP_PKEY *key = NULL;
    printf("keygen init=%d", EVP_PKEY_keygen_init(c));
    printf(" keygen=%d", EVP_PKEY_keygen(c, &key));
    printf(" id=%d bits=%d\n", EVP_PKEY_get_id(key), EVP_PKEY_get_bits(key));
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    printf("paramgen not init=%d\n", EVP_PKEY_paramgen(c, &params));
    ERR_clear_error();
    EVP_PKEY_CTX_free(c);

    printf("== copy_parameters\n");
    EVP_PKEY *to = EVP_PKEY_new();
    printf("copy=%d", EVP_PKEY_copy_parameters(to, key));
    printf(" id=%d bits=%d", EVP_PKEY_get_id(to), EVP_PKEY_get_bits(to));
    len = 0;
    printf(" group=%d", EVP_PKEY_get_group_name(to, name, sizeof(name), &len));
    printf(" %s\n", name);
    printf("copy again=%d\n", EVP_PKEY_copy_parameters(to, params));
    EVP_PKEY *p384 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    printf("copy mismatch=%d\n", EVP_PKEY_copy_parameters(to, p384));
    reason("mismatch");
    EVP_PKEY_free(to);

    printf("== todata\n");
    OSSL_PARAM *ps = NULL;
    printf("ec pub=%d\n", EVP_PKEY_todata(p384, EVP_PKEY_PUBLIC_KEY, &ps));
    print_params("ec", ps, p384);
    OSSL_PARAM_free(ps);
    ps = NULL;
    printf("ec keypair=%d\n", EVP_PKEY_todata(p384, EVP_PKEY_KEYPAIR, &ps));
    print_params("ec", ps, p384);
    OSSL_PARAM_free(ps);
    EVP_PKEY *x = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    ps = NULL;
    printf("x25519 keypair=%d\n", EVP_PKEY_todata(x, EVP_PKEY_KEYPAIR, &ps));
    for (OSSL_PARAM *p = ps; p && p->key; p++)
        if (strcmp(p->key, "pub") == 0 || strcmp(p->key, "priv") == 0)
            printf("x25519 %s type=%u size=%zu\n", p->key, p->data_type, p->data_size);
    OSSL_PARAM_free(ps);
    EVP_PKEY *r = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    ps = NULL;
    printf("rsa pub=%d\n", EVP_PKEY_todata(r, EVP_PKEY_PUBLIC_KEY, &ps));
    for (OSSL_PARAM *p = ps; p && p->key; p++)
        if (strcmp(p->key, "e") == 0)
            hex("rsa e", p->data, p->data_size);
        else if (strcmp(p->key, "n") == 0)
            printf("rsa n size=%zu\n", p->data_size);
    OSSL_PARAM_free(ps);
    EVP_PKEY_free(x);
    EVP_PKEY_free(r);
    EVP_PKEY_free(p384);
    EVP_PKEY_free(key);
    EVP_PKEY_free(params);

    printf("== kem\n");
    static const char *kems[] = {"ML-KEM-512", "ML-KEM-768", "MLKEM1024", "X25519MLKEM768",
                                 "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X448MLKEM1024", NULL};
    for (const char **k = kems; *k; k++) {
        EVP_KEM *kem = EVP_KEM_fetch(NULL, *k, NULL);
        printf("%s=%s\n", *k, kem ? "ok" : "NULL");
        EVP_KEM_free(kem);
    }
    EVP_KEM_free(NULL);
    printf("fips(0)=%d\n", EVP_default_properties_enable_fips(NULL, 0));
}

int main(void)
{
    sha256_tests();
    hkdf_tests();
    hmac_tests();
    cipher_tests();
    pkey_tests();
    return 0;
}
