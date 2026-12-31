/*
 * Functions imported by OpenSSH, exported and refused by OpenTLS, and
 * intended deviations (CLAUDE.md §0.2, decisions.md §1.28). Run only with
 * OpenTLS (output compared with policy_ssh.expected).
 *
 * - AES_set_encrypt_key / AES_encrypt: refused; the output block is random,
 *   never the plaintext nor a constant (OpenSSH's UMAC ignores the failure);
 * - DH_*: refused, outputs NULL;
 * - explicit EC parameters, compressed and hybrid point formats;
 * - low-level RSA below 2048 bits and legacy PEM encryption;
 * - an EC_KEY whose group no longer matches its point;
 * - generated GCM IVs: never the same nonce twice;
 * - SSHKDF, ChaCha20, AES-CTR: not provided.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/aes.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <string.h>

static void errs(const char *tag)
{
    const char *file, *func, *data;
    int line, flags;
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(&file, &line, &func, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
}

static void aes(void)
{
    printf("== raw AES blocks\n");
    unsigned char key[16] = {0}, in[16] = "plaintext block", a[16], b[16], z[16] = {0};
    AES_KEY ks;
    memset(&ks, 0xAA, sizeof(ks));
    printf("AES_set_encrypt_key=%d ", AES_set_encrypt_key(key, 128, &ks));
    int zeroed = 1;
    for (size_t i = 0; i < sizeof(ks); i++)
        zeroed &= ((unsigned char *)&ks)[i] == 0;
    printf("schedule_zeroed=%d ", zeroed);
    errs("aes");
    memcpy(a, in, 16);
    AES_encrypt(a, a, &ks);
    errs("aes");
    AES_encrypt(in, b, &ks);
    ERR_clear_error();
    printf("plaintext=%d zero=%d repeated=%d\n", !memcmp(a, in, 16) || !memcmp(b, in, 16),
           !memcmp(a, z, 16) || !memcmp(b, z, 16), !memcmp(a, b, 16));
}

static void dh(void)
{
    printf("== finite-field DH\n");
    const BIGNUM *p = BN_value_one(), *q = p, *g = p;
    printf("DH_new=%s ", DH_new() ? "set" : "NULL");
    errs("dh");
    printf("DH_set0_pqg=%d ", DH_set0_pqg(NULL, NULL, NULL, NULL));
    errs("dh");
    printf("DH_set0_key=%d ", DH_set0_key(NULL, NULL, NULL));
    errs("dh");
    DH_get0_pqg(NULL, &p, &q, &g);
    printf("DH_get0_pqg null=%d ", !p && !q && !g);
    errs("dh");
    p = q = BN_value_one();
    DH_get0_key(NULL, &p, &q);
    printf("DH_get0_key null=%d ", !p && !q);
    errs("dh");
}

static void ec(void)
{
    printf("== EC forms\n");
    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_GROUP *h = EC_GROUP_new_by_curve_name(NID_secp384r1);
    EC_GROUP_set_asn1_flag(g, OPENSSL_EC_EXPLICIT_CURVE);
    errs("asn1_flag");
    BIGNUM *d = NULL;
    BN_hex2bn(&d, "5");
    EC_POINT *q = EC_POINT_new(g);
    EC_POINT_mul(g, q, d, NULL, NULL, NULL);
    EC_KEY *k = EC_KEY_new();
    EC_KEY_set_group(k, g);
    EC_KEY_set_private_key(k, d);
    EC_KEY_set_public_key(k, q);
    EVP_PKEY *pk = EVP_PKEY_new();
    printf("set1=%d\n", EVP_PKEY_set1_EC_KEY(pk, k));
    static const char *const forms[][2] = {
        {OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "compressed"},
        {OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "hybrid"},
        {OSSL_PKEY_PARAM_EC_ENCODING, "explicit"},
    };
    for (int i = 0; i < 3; i++) {
        OSSL_PARAM par[2] = {
            OSSL_PARAM_construct_utf8_string(forms[i][0], (char *)forms[i][1], 0),
            OSSL_PARAM_construct_end()};
        printf("set_params(%s)=%d ", forms[i][1], EVP_PKEY_set_params(pk, par));
        errs("form");
    }
    unsigned char oct[65];
    EC_POINT_point2oct(g, q, POINT_CONVERSION_UNCOMPRESSED, oct, sizeof(oct), NULL);
    OSSL_PARAM par[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, oct, sizeof(oct)),
        OSSL_PARAM_construct_end()};
    printf("set_params(public of a private key)=%d ", EVP_PKEY_set_params(pk, par));
    errs("encoded");

    BIO *mem = BIO_new(BIO_s_mem());
    printf("encrypted EC PEM=%d ",
           PEM_write_bio_ECPrivateKey(mem, k, EVP_aes_128_cbc(), (unsigned char *)"pw", 2, NULL, NULL));
    printf("written=%zu ", BIO_ctrl_pending(mem));
    errs("pem");
    printf("group replaced=%d ", EC_KEY_set_group(k, h));
    printf("set1=%d ", EVP_PKEY_set1_EC_KEY(pk, k));
    errs("mismatch");
    printf("PEM=%d ", PEM_write_bio_ECPrivateKey(mem, k, NULL, NULL, 0, NULL, NULL));
    printf("written=%zu ", BIO_ctrl_pending(mem));
    errs("pem");
    BIO_free(mem);
    EVP_PKEY_free(pk);
    EC_KEY_free(k);
    EC_POINT_free(q);
    EC_GROUP_free(g);
    EC_GROUP_free(h);
    BN_free(d);
}

static void rsa(void)
{
    printf("== RSA-1024\n");
    char hex[257];
    memset(hex, '0', 256);
    hex[0] = '8';
    hex[255] = '1';
    hex[256] = 0;
    BIGNUM *n = NULL, *e = NULL;
    BN_hex2bn(&n, hex);
    BN_hex2bn(&e, "10001");
    RSA *r = RSA_new();
    RSA_set0_key(r, n, e, NULL);
    EVP_PKEY *pk = EVP_PKEY_new();
    printf("set1=%d ", EVP_PKEY_set1_RSA(pk, r));
    errs("set1");
    FILE *f = tmpfile();
    printf("PEM_write_RSAPublicKey=%d ", PEM_write_RSAPublicKey(f, r));
    errs("pem");
    printf("PEM_write_RSA_PUBKEY=%d size=%ld ", PEM_write_RSA_PUBKEY(f, r), ftell(f));
    errs("pem");
    fclose(f);
    printf("PEM_write_RSAPublicKey(NULL file)=%d ", PEM_write_RSAPublicKey(NULL, r));
    errs("file");
    EVP_PKEY_free(pk);
    RSA_free(r);
}

static void algorithms(void)
{
    printf("== transport algorithms\n");
    printf("SSHKDF=%s ", EVP_KDF_fetch(NULL, "SSHKDF", NULL) ? "set" : "NULL");
    errs("sshkdf");
    static const char *const names[] = {"ChaCha20", "AES-128-CTR", "AES-256-CTR"};
    for (int i = 0; i < 3; i++) {
        printf("%s=%s ", names[i], EVP_CIPHER_fetch(NULL, names[i], NULL) ? "set" : "NULL");
        errs("cipher");
    }
}

static void gcm(void)
{
    printf("== generated GCM IVs never repeat\n");
    unsigned char key[16] = {1}, iv[12] = {2}, buf[16] = {0}, last;
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new(), *y = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(x, EVP_aes_128_gcm(), NULL, key, iv);
    printf("fixed=%d ", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_SET_IV_FIXED, -1, iv));
    printf("data before IV_GEN=%d ", EVP_Cipher(x, buf, buf, 16));
    errs("gcm");
    printf("copy=%d ", EVP_CIPHER_CTX_copy(y, x));
    printf("IV_GEN of the copy=%d ", EVP_CIPHER_CTX_ctrl(y, EVP_CTRL_GCM_IV_GEN, 1, &last));
    errs("gcm");
    printf("IV_GEN=%d ", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_IV_GEN, 1, &last));
    printf("data=%d ", EVP_Cipher(x, buf, buf, 16));
    errs("gcm");
    EVP_EncryptInit_ex(x, NULL, NULL, NULL, NULL);
    printf("data after a new Init=%d ", EVP_Cipher(x, buf, buf, 16));
    errs("gcm");
    EVP_EncryptInit_ex(x, NULL, NULL, NULL, iv);
    printf("IV_GEN after an explicit IV=%d ", EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_GCM_IV_GEN, 1, &last));
    errs("gcm");
    EVP_CIPHER_CTX_free(x);
    EVP_CIPHER_CTX_free(y);
}

int main(void)
{
    gcm();
    aes();
    dh();
    ec();
    rsa();
    algorithms();
    return 0;
}
