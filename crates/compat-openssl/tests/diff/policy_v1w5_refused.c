/*
 * v1 ABI extension, worker 5 (decisions.md §1.28): symbols exported and
 * refused, and intended deviations from OpenSSL. Run only with OpenTLS
 * (output compared with policy_v1w5_refused.expected).
 *
 * - MD5_*, DES_*, one-shot SHA1: refused, outputs zeroed, error queued;
 * - DH_free: no-op; EVP_default_properties_enable_fips(1): fails;
 * - removed curves (P-521, secp256k1, P-224) and explicit EC parameters;
 * - EC_KEY_set_private_key outside [1, n-1]; EC_POINT_set_affine with
 *   unreduced coordinates;
 * - EVP_PKEY_assign of RSA < 2048 bits; DHKEM and RSA KEMs; CMAC keys;
 * - EVP_Cipher AEAD decryption with a wrong tag (fails at the data step).
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/des.h>
#include <openssl/dh.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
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

static int all(const unsigned char *b, size_t n, unsigned char v)
{
    for (size_t i = 0; i < n; i++)
        if (b[i] != v)
            return 0;
    return 1;
}

static void legacy(void)
{
    printf("== legacy digests and ciphers\n");
    MD5_CTX m;
    unsigned char md[20];
    memset(&m, 0xAA, sizeof(m));
    printf("MD5_Init=%d ", MD5_Init(&m));
    printf("ctx_zeroed=%d ", all((unsigned char *)&m, sizeof(m), 0));
    errs("md5");
    printf("MD5_Update=%d ", MD5_Update(&m, "abc", 3));
    errs("md5");
    memset(md, 0xAA, sizeof(md));
    printf("MD5_Final=%d ", MD5_Final(md, &m));
    printf("out_zeroed=%d ", all(md, 16, 0));
    errs("md5");
    memset(md, 0xAA, sizeof(md));
    unsigned char *r = SHA1((const unsigned char *)"abc", 3, md);
    printf("SHA1=%s ", r ? "set" : "NULL");
    printf("out_zeroed=%d ", all(md, 20, 0));
    errs("sha1");

    DES_cblock key = {1, 2, 3, 4, 5, 6, 7, 8}, in = {0}, out;
    DES_key_schedule ks;
    memset(&ks, 0xAA, sizeof(ks));
    DES_set_odd_parity(&key);
    printf("DES_set_odd_parity key_unchanged=%d ", key[0] == 1 && key[7] == 8);
    errs("des");
    DES_set_key_unchecked(&key, &ks);
    printf("DES_set_key_unchecked schedule_zeroed=%d ", all((unsigned char *)&ks, sizeof(ks), 0));
    errs("des");
    memset(out, 0xAA, sizeof(out));
    DES_ecb_encrypt(&in, &out, &ks, DES_ENCRYPT);
    printf("DES_ecb_encrypt out_zeroed=%d ", all(out, 8, 0));
    errs("des");

    DH_free(NULL);
    printf("DH_free(NULL) ");
    errs("dh");
    printf("fips(1)=%d ", EVP_default_properties_enable_fips(NULL, 1));
    errs("fips");
}

static void curves(void)
{
    printf("== curves\n");
    static const int nids[] = {716, 714, 713, 1};
    for (int i = 0; i < 4; i++) {
        EC_GROUP *g = EC_GROUP_new_by_curve_name(nids[i]);
        printf("EC_GROUP_new_by_curve_name(%d)=%s ", nids[i], g ? "set" : "NULL");
        errs("group");
        EC_KEY *k = EC_KEY_new_by_curve_name(nids[i]);
        printf("EC_KEY_new_by_curve_name(%d)=%s ", nids[i], k ? "set" : "NULL");
        errs("key");
        const char *n = OSSL_EC_curve_nid2name(nids[i]);
        printf("OSSL_EC_curve_nid2name(%d)=%s\n", nids[i], n ? n : "NULL");
    }
    /* secp521r1 named curve OID, then explicit prime-field parameters
     * (a SEQUENCE: refused before its fields are read). */
    static const unsigned char p521[] = {0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23};
    static const unsigned char expl[] = {0x30, 0x03, 0x02, 0x01, 0x01};
    const unsigned char *p = p521;
    printf("d2i_ECPKParameters(P-521)=%s ", d2i_ECPKParameters(NULL, &p, sizeof(p521)) ? "set" : "NULL");
    errs("d2i");
    p = expl;
    printf("d2i_ECPKParameters(explicit)=%s ", d2i_ECPKParameters(NULL, &p, sizeof(expl)) ? "set" : "NULL");
    errs("d2i");
}

static void keys(void)
{
    printf("== keys\n");
    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *zero = BN_new(), *n = NULL;
    BN_zero(zero);
    BN_hex2bn(&n, "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    printf("set_private_key(0)=%d ", EC_KEY_set_private_key(k, zero));
    errs("priv");
    printf("set_private_key(n)=%d ", EC_KEY_set_private_key(k, n));
    errs("priv");
    BIGNUM *pp = NULL, *y = BN_new();
    BN_hex2bn(&pp, "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
    EC_POINT *pt = EC_POINT_new(g);
    BN_one(y);
    printf("set_affine(x=p)=%d ", EC_POINT_set_affine_coordinates_GFp(g, pt, pp, y, NULL));
    errs("affine");
    EC_POINT_free(pt);
    EC_KEY_free(k);
    EC_GROUP_free(g);
    BN_free(zero);
    BN_free(n);
    BN_free(pp);
    BN_free(y);

    /* RSA-1024 public key through RSA_set0_key + EVP_PKEY_assign. */
    RSA *r = RSA_new();
    BIGNUM *mod = NULL, *e = NULL;
    char hexmod[257];
    memset(hexmod, '0', 256);
    hexmod[0] = '8';
    hexmod[255] = '1';
    hexmod[256] = 0;
    BN_hex2bn(&mod, hexmod);
    BN_hex2bn(&e, "10001");
    RSA_set0_key(r, mod, e, NULL);
    printf("RSA_bits=%d ", RSA_bits(r));
    EVP_PKEY *pk = EVP_PKEY_new();
    printf("assign(RSA-1024)=%d ", EVP_PKEY_assign(pk, EVP_PKEY_RSA, r));
    errs("assign");
    RSA_free(r);
    printf("assign(DH)=%d ", EVP_PKEY_assign(pk, EVP_PKEY_DH, pk));
    errs("assign");
    EVP_PKEY_free(pk);

    static const unsigned char key16[16] = {0};
    printf("new_mac_key(CMAC)=%s ", EVP_PKEY_new_mac_key(EVP_PKEY_CMAC, NULL, key16, 16) ? "set" : "NULL");
    errs("mac");
    EVP_PKEY *h = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, key16, 16);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    printf("HMAC DigestVerifyInit=%d ", EVP_DigestVerifyInit(m, NULL, EVP_sha256(), NULL, h));
    errs("hmac");
    EVP_MD_CTX_free(m);
    m = EVP_MD_CTX_new();
    printf("HMAC-SHA1=%d ", EVP_DigestSignInit(m, NULL, EVP_sha1(), NULL, h));
    errs("hmac");
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(h);

    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    printf("paramgen_init(RSA)=%d ", EVP_PKEY_paramgen_init(c));
    errs("paramgen");
    EVP_PKEY_CTX_free(c);
    printf("EVP_PKEY_CTX_new_id(DH)=%s ", EVP_PKEY_CTX_new_id(EVP_PKEY_DH, NULL) ? "set" : "NULL");
    errs("dh");
}

static void kems(void)
{
    printf("== kem\n");
    static const char *names[] = {"RSA", "EC", "X25519", "X448", "foo", NULL};
    for (const char **n = names; *n; n++) {
        EVP_KEM *k = EVP_KEM_fetch(NULL, *n, NULL);
        printf("EVP_KEM_fetch(%s)=%s ", *n, k ? "set" : "NULL");
        errs("kem");
    }
}

static void aead(void)
{
    printf("== EVP_Cipher bad tag\n");
    unsigned char key[16] = {0}, iv[12] = {0}, ct[16] = {0}, out[16], tag[16] = {0};
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(x, EVP_aes_128_gcm(), NULL, key, iv);
    EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag);
    memset(out, 0xAA, sizeof(out));
    printf("data=%d ", EVP_Cipher(x, out, ct, sizeof(ct)));
    errs("dec");
    EVP_CIPHER_CTX_free(x);
}

int main(void)
{
    legacy();
    curves();
    keys();
    kems();
    aead();
    return 0;
}
