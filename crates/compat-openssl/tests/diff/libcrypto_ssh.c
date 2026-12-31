/*
 * Differential test of the functions OpenSSH imports (ssh, ssh-keygen,
 * ssh-agent, sshd): BIGNUM shifts, words, random values and primality,
 * EC_GROUP / EC_POINT / EC_KEY accessors, RSA factors and CRT parameters,
 * EVP_PKEY set1 / get1 / cmp / public_check / set_params, PEM of low-level
 * keys, AES-GCM with generated IVs. Same binary run with the OpenSSL 4.0 libcrypto and with OpenTLS's,
 * outputs compared byte for byte.
 * Refusals and intended deviations: policy_ssh.c.
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <string.h>

static void reason(const char *tag)
{
    unsigned long e = ERR_peek_last_error();
    printf("[%s] lib=%d reason=%d\n", tag, ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();
}

static void bn(const char *label, const BIGNUM *a)
{
    char *s = a ? BN_bn2hex(a) : NULL;
    printf("%s=%s\n", label, s ? s : "(null)");
    OPENSSL_free(s);
}

static BIGNUM *H(const char *h)
{
    BIGNUM *b = NULL;
    BN_hex2bn(&b, h);
    return b;
}

static void bn_tests(void)
{
    static const char *vals[] = {
        "0", "1", "-1", "7", "-7", "80", "FF", "100", "-10001", "FFFFFFFFFFFFFFFF",
        "-FFFFFFFFFFFFFFFF", "10000000000000000", "123456789ABCDEF0123456789ABCDEF",
        "-FEDCBA98765432100011",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
    };
    static const int shifts[] = {0, 1, 7, 8, 9, 63, 64, 65, 200, 300};
    static const BN_ULONG words[] = {0, 1, 2, 3, 0xFFFF, 0x100000001UL, ~0UL};
    size_t n = sizeof(vals) / sizeof(vals[0]);
    BIGNUM *r = BN_new();
    for (size_t i = 0; i < n; i++) {
        BIGNUM *a = H(vals[i]);
        printf("a=%s neg=%d\n", vals[i], BN_is_negative(a));
        for (size_t j = 0; j < n; j++) {
            BIGNUM *b = H(vals[j]);
            printf("add=%d ", BN_add(r, a, b));
            bn("", r);
            BN_free(b);
        }
        for (size_t j = 0; j < sizeof(shifts) / sizeof(shifts[0]); j++) {
            printf("lshift %d=%d ", shifts[j], BN_lshift(r, a, shifts[j]));
            bn("", r);
            printf("rshift %d=%d neg=%d ", shifts[j], BN_rshift(r, a, shifts[j]), BN_is_negative(r));
            bn("", r);
            BN_copy(r, a);
            printf("set_bit %d=%d ", shifts[j], BN_set_bit(r, shifts[j]));
            bn("", r);
        }
        for (size_t j = 0; j < sizeof(words) / sizeof(words[0]); j++) {
            printf("mod_word=%lx ", BN_mod_word(a, words[j]));
            ERR_clear_error();
            BN_copy(r, a);
            printf("add_word=%d ", BN_add_word(r, words[j]));
            bn("", r);
        }
        /* Aliased operands. */
        BN_copy(r, a);
        BN_add(r, r, r);
        bn("alias add", r);
        BN_lshift(r, r, 5);
        BN_rshift(r, r, 3);
        bn("alias shifts", r);
        printf("print_fp ");
        fflush(stdout);
        printf(" %d\n", BN_print_fp(stdout, a));
        BN_free(a);
    }
    printf("lshift(-1)=%d ", BN_lshift(r, r, -1));
    reason("lshift");
    printf("rshift(-1)=%d ", BN_rshift(r, r, -1));
    reason("rshift");
    printf("set_bit(-1)=%d\n", BN_set_bit(r, -1));
    ERR_clear_error();

    static const int bits[] = {-1, 0, 1, 2, 8, 65, 521};
    for (size_t i = 0; i < sizeof(bits) / sizeof(bits[0]); i++)
        for (int top = -1; top <= 1; top++)
            for (int bottom = 0; bottom <= 1; bottom++) {
                int ok = BN_rand(r, bits[i], top, bottom);
                printf("rand(%d,%d,%d)=%d ", bits[i], top, bottom, ok);
                if (ok)
                    printf("fits=%d exact=%d second=%d odd=%d ", BN_num_bits(r) <= bits[i],
                           top < 0 || BN_num_bits(r) == bits[i],
                           top < 1 || BN_is_bit_set(r, bits[i] - 2), !bottom || BN_is_bit_set(r, 0));
                reason("rand");
            }

    static const char *cand[] = {
        "0", "1", "2", "3", "4", "-3", "231", "FFFFFFFB", "FFFFFFFD",
        "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
    };
    for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++) {
        BIGNUM *a = H(cand[i]);
        printf("prime(%s)=%d\n", cand[i], BN_is_prime_ex(a, 20, NULL, NULL));
        BN_free(a);
    }
    BN_free(r);
}

/* 0 if both points have the same encoding. */
static int pcmp(const EC_GROUP *g, const EC_POINT *a, const EC_POINT *b)
{
    unsigned char x[200], y[200];
    size_t n = EC_POINT_point2oct(g, a, POINT_CONVERSION_UNCOMPRESSED, x, sizeof(x), NULL);
    size_t m = EC_POINT_point2oct(g, b, POINT_CONVERSION_UNCOMPRESSED, y, sizeof(y), NULL);
    return n == 0 || n != m || memcmp(x, y, n) != 0;
}

static void ec_tests(int nid)
{
    printf("== EC %d\n", nid);
    EC_GROUP *g = EC_GROUP_new_by_curve_name(nid);
    EC_GROUP *g2 = EC_GROUP_new_by_curve_name(nid);
    EC_GROUP *other = EC_GROUP_new_by_curve_name(
        nid == NID_X9_62_prime256v1 ? NID_secp384r1 : NID_X9_62_prime256v1);
    BIGNUM *x = BN_new(), *y = BN_new();
    EC_GROUP_set_asn1_flag(g, OPENSSL_EC_NAMED_CURVE);
    printf("cmp=%d %d %d\n", EC_GROUP_cmp(g, g2, NULL), EC_GROUP_cmp(g, other, NULL),
           EC_GROUP_cmp(g, g, NULL));
    printf("order=%d ", EC_GROUP_get_order(g, x, NULL));
    bn("", x);
    printf("cofactor=%d ", EC_GROUP_get_cofactor(g, y, NULL));
    bn("", y);
    EC_POINT *p = EC_POINT_new(g);
    printf("fresh infinity=%d\n", EC_POINT_is_at_infinity(g, p));
    EC_POINT_mul(g, p, y, NULL, NULL, NULL);
    printf("G infinity=%d\n", EC_POINT_is_at_infinity(g, p));
    EC_POINT_get_affine_coordinates_GFp(g, p, x, y, NULL);
    EC_POINT *q = EC_POINT_new(g);
    printf("set_affine=%d cmp=%d\n", EC_POINT_set_affine_coordinates(g, q, x, y, NULL),
           pcmp(g, p, q));
    BN_add_word(y, 1);
    printf("set_affine(off curve)=%d ", EC_POINT_set_affine_coordinates(g, q, x, y, NULL));
    reason("affine");

    /* EC_KEY without group, then with one. */
    unsigned char oct[200];
    size_t n = EC_POINT_point2oct(g, p, POINT_CONVERSION_UNCOMPRESSED, oct, sizeof(oct), NULL);
    BIGNUM *d = H("1");
    EC_KEY *k = EC_KEY_new();
    printf("new: group=%d pub=%d priv=%d\n", EC_KEY_get0_group(k) != NULL,
           EC_KEY_get0_public_key(k) != NULL, EC_KEY_get0_private_key(k) != NULL);
    const unsigned char *in = oct;
    printf("o2i(no group)=%d ", o2i_ECPublicKey(&k, &in, (long)n) != NULL);
    reason("o2i");
    printf("set_private(no group)=%d\n", EC_KEY_set_private_key(k, d));
    ERR_clear_error();
    printf("set_group=%d\n", EC_KEY_set_group(k, g));
    in = oct;
    printf("o2i=%d used=%zu\n", o2i_ECPublicKey(&k, &in, (long)n) == k, (size_t)(in - oct));
    printf("same point=%d\n", pcmp(g, p, EC_KEY_get0_public_key(k)));
    in = oct;
    printf("o2i(short)=%d moved=%d ", o2i_ECPublicKey(&k, &in, (long)n - 1) != NULL, in != oct);
    reason("o2i");
    oct[n - 1] ^= 1;
    in = oct;
    printf("o2i(off curve)=%d ", o2i_ECPublicKey(&k, &in, (long)n) != NULL);
    reason("o2i");
    oct[n - 1] ^= 1;
    /* OpenSSL keeps the invalid point after the failure: set it again. */
    in = oct;
    o2i_ECPublicKey(&k, &in, (long)n);
    printf("set_private=%d\n", EC_KEY_set_private_key(k, d));

    EC_KEY *dup = EC_KEY_dup(k);
    EC_KEY_free(k);
    printf("dup group=%d point=%d ", EC_GROUP_cmp(g, EC_KEY_get0_group(dup), NULL),
           pcmp(g, p, EC_KEY_get0_public_key(dup)));
    bn("d", EC_KEY_get0_private_key(dup));
    fflush(stdout);
    printf("write private=%d\n", PEM_write_ECPrivateKey(stdout, dup, NULL, NULL, 0, NULL, NULL));
    printf("write pubkey=%d\n", PEM_write_EC_PUBKEY(stdout, dup));
    BIO *mem = BIO_new(BIO_s_mem());
    printf("bio private=%d", PEM_write_bio_ECPrivateKey(mem, dup, NULL, NULL, 0, NULL, NULL));
    EVP_PKEY *r = PEM_read_bio_PrivateKey(mem, NULL, NULL, NULL);
    BIO_free(mem);

    EVP_PKEY *pk = EVP_PKEY_new();
    printf(" set1=%d", EVP_PKEY_set1_EC_KEY(pk, dup));
    printf(" cmp=%d", EVP_PKEY_cmp(pk, r));
    EC_KEY *got = EVP_PKEY_get1_EC_KEY(pk);
    EC_KEY_free(dup);
    printf(" get1=%d", pcmp(g, p, EC_KEY_get0_public_key(got)));
    EC_KEY_free(got);
    printf(" get1_RSA=%d ", EVP_PKEY_get1_RSA(pk) != NULL);
    reason("get1");
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL);
    printf("public_check=%d\n", EVP_PKEY_public_check(c));
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    printf("public_check(no key)=%d ", EVP_PKEY_public_check(c));
    reason("check");
    EVP_PKEY_CTX_free(c);

    /* On the key read from PEM (OpenSSL refuses keys set by set1). */
    OSSL_PARAM par[2] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                         (char *)"uncompressed", 0),
        OSSL_PARAM_construct_end()};
    printf("set_params(uncompressed)=%d\n", EVP_PKEY_set_params(r, par));
    par[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                              (char *)"bogus", 0);
    printf("set_params(bogus)=%d\n", EVP_PKEY_set_params(r, par));
    ERR_clear_error();
    printf("set_params(NULL key)=%d ", EVP_PKEY_set_params(NULL, par));
    reason("params");
    EVP_PKEY_free(pk);
    EVP_PKEY_free(r);
    EC_POINT_free(p);
    EC_POINT_free(q);
    EC_GROUP_free(g);
    EC_GROUP_free(g2);
    EC_GROUP_free(other);
    BN_free(x);
    BN_free(y);
    BN_free(d);
}

/* 2048-bit test key made of two published primes would be fixed text; a
 * generated key is used instead and only relations are printed. */
static void rsa_tests(void)
{
    printf("== RSA\n");
    EVP_PKEY *gen = EVP_RSA_gen(2048);
    RSA *src = EVP_PKEY_get1_RSA(gen);
    const BIGNUM *n, *e, *d, *p, *q, *dp, *dq, *qi;
    RSA_get0_key(src, &n, &e, &d);
    RSA_get0_factors(src, &p, &q);
    RSA_get0_crt_params(src, &dp, &dq, &qi);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *t = BN_new(), *rem = BN_new();
    BN_div(t, rem, n, p, ctx);
    printf("factors: n mod p=0:%d n/p=q:%d\n", BN_is_zero(rem), BN_cmp(t, q) == 0);
    BN_copy(t, p);
    BN_sub(t, t, BN_value_one());
    BN_div(NULL, rem, d, t, ctx);
    printf("crt: dp=%d all=%d\n", BN_cmp(rem, dp) == 0, dq && qi);

    RSA *r = RSA_new();
    const BIGNUM *a = BN_value_one(), *b = BN_value_one();
    RSA_get0_factors(r, &a, &b);
    printf("empty factors=%d %d\n", a != NULL, b != NULL);
    RSA_get0_crt_params(r, NULL, &a, NULL);
    printf("blinding(empty)=%d ", RSA_blinding_on(r, NULL));
    reason("blinding");
    printf("set0_factors(NULL)=%d\n", RSA_set0_factors(r, NULL, NULL));
    printf("set0_crt(NULL)=%d\n", RSA_set0_crt_params(r, NULL, NULL, NULL));
    printf("set0_key=%d\n", RSA_set0_key(r, BN_dup(n), BN_dup(e), BN_dup(d)));
    printf("set0_factors=%d\n", RSA_set0_factors(r, BN_dup(p), BN_dup(q)));
    printf("set0_factors(keep)=%d\n", RSA_set0_factors(r, NULL, BN_dup(q)));
    printf("set0_crt=%d\n", RSA_set0_crt_params(r, BN_dup(dp), BN_dup(dq), BN_dup(qi)));
    RSA_get0_factors(r, &a, &b);
    printf("factors kept=%d %d\n", BN_cmp(a, p), BN_cmp(b, q));
    printf("blinding=%d\n", RSA_blinding_on(r, NULL));
    ERR_clear_error();

    EVP_PKEY *pk = EVP_PKEY_new();
    printf("set1=%d", EVP_PKEY_set1_RSA(pk, r));
    printf(" cmp=%d\n", EVP_PKEY_cmp(pk, gen));
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pk, NULL);
    printf("public_check=%d\n", EVP_PKEY_public_check(c));
    EVP_PKEY_CTX_free(c);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    unsigned char sig[256];
    size_t sl = sizeof(sig);
    int s = EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, pk);
    s += EVP_DigestSign(m, sig, &sl, (const unsigned char *)"abc", 3);
    EVP_MD_CTX_reset(m);
    s += EVP_DigestVerifyInit(m, NULL, EVP_sha256(), NULL, gen);
    s += EVP_DigestVerify(m, sig, sl, (const unsigned char *)"abc", 3);
    printf("sign / verify=%d\n", s);
    EVP_MD_CTX_free(m);

    RSA *pub = RSAPublicKey_dup(r);
    const BIGNUM *n2, *e2, *d2;
    RSA_get0_key(pub, &n2, &e2, &d2);
    RSA_get0_factors(pub, &a, &b);
    printf("public dup: n=%d e=%d d=%d p=%d\n", BN_cmp(n, n2), BN_cmp(e, e2), d2 != NULL, a != NULL);

    /* PEM files, read back. */
    FILE *f = tmpfile();
    printf("write private=%d", PEM_write_RSAPrivateKey(f, r, NULL, NULL, 0, NULL, NULL));
    rewind(f);
    BIO *fb = BIO_new_fp(f, BIO_NOCLOSE);
    EVP_PKEY *back = PEM_read_bio_PrivateKey(fb, NULL, NULL, NULL);
    BIO_free(fb);
    printf(" same=%d\n", EVP_PKEY_cmp(back, gen));
    EVP_PKEY_free(back);
    fclose(f);
    f = tmpfile();
    printf("write RSAPublicKey=%d", PEM_write_RSAPublicKey(f, pub));
    rewind(f);
    char line[64] = "";
    if (fgets(line, sizeof(line), f))
        printf(" %s", line);
    rewind(f);
    RSA *rb = PEM_read_RSAPublicKey(f, NULL, NULL, NULL);
    RSA_get0_key(rb, &n2, NULL, NULL);
    printf("read=%d\n", BN_cmp(n, n2));
    printf("read again=%d ", PEM_read_RSAPublicKey(f, NULL, NULL, NULL) != NULL);
    reason("eof");
    RSA_free(rb);
    fclose(f);
    f = tmpfile();
    printf("write RSA_PUBKEY=%d", PEM_write_RSA_PUBKEY(f, pub));
    rewind(f);
    back = PEM_read_PUBKEY(f, NULL, NULL, NULL);
    printf(" same=%d\n", EVP_PKEY_cmp(back, gen));
    printf("read again=%d ", PEM_read_PUBKEY(f, NULL, NULL, NULL) != NULL);
    reason("eof");
    EVP_PKEY_free(back);
    fclose(f);
    BIO *mem = BIO_new(BIO_s_mem());
    printf("bio private=%d", PEM_write_bio_RSAPrivateKey(mem, r, NULL, NULL, 0, NULL, NULL));
    back = PEM_read_bio_PrivateKey(mem, NULL, NULL, NULL);
    printf(" same=%d\n", EVP_PKEY_cmp(back, gen));
    EVP_PKEY_free(back);
    BIO_free(mem);

    RSA_free(pub);
    RSA_free(r);
    RSA_free(src);
    EVP_PKEY_free(pk);
    EVP_PKEY_free(gen);
    BN_free(t);
    BN_free(rem);
    BN_CTX_free(ctx);
}

static void misc_tests(void)
{
    printf("== misc\n");
    static const struct {
        const char *name;
        unsigned char der[8];
        long len;
    } os[] = {
        {"empty", {0x04, 0x00}, 2},
        {"abc", {0x04, 0x03, 'a', 'b', 'c'}, 5},
        {"trailing", {0x04, 0x01, 'a', 0x05, 0x00}, 5},
        {"truncated", {0x04, 0x03, 'a'}, 3},
        {"other tag", {0x02, 0x01, 0x01}, 3},
        {"no data", {0}, 0},
    };
    for (size_t i = 0; i < sizeof(os) / sizeof(os[0]); i++) {
        const unsigned char *in = os[i].der;
        ASN1_OCTET_STRING *s = d2i_ASN1_OCTET_STRING(NULL, &in, os[i].len);
        printf("octets %s: %d used=%zu", os[i].name, s ? ASN1_STRING_length(s) : -1,
               (size_t)(in - os[i].der));
        if (s)
            printf(" type=%d %.*s", ASN1_STRING_type(s), ASN1_STRING_length(s),
                   (const char *)ASN1_STRING_get0_data(s));
        printf(" error=%d\n", ERR_peek_error() != 0);
        ERR_clear_error();
        ASN1_OCTET_STRING_free(s);
    }

    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    printf("push_int=%d", OSSL_PARAM_BLD_push_int(b, "i", -5));
    OSSL_PARAM *p = OSSL_PARAM_BLD_to_param(b);
    int v = 0;
    if (p->data_size == sizeof(v))
        memcpy(&v, p->data, sizeof(v));
    printf(" %s v=%d type=%u size=%zu\n", p->key, v, p->data_type, p->data_size);
    OSSL_PARAM_free(p);
    OSSL_PARAM_BLD_free(b);

    /* X25519 public key replaced by EVP_PKEY_set_params. */
    unsigned char raw[32], got[32];
    size_t gl = sizeof(got);
    memset(raw, 9, sizeof(raw));
    EVP_PKEY *k = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, raw, sizeof(raw));
    raw[0] = 7;
    OSSL_PARAM par[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, raw, sizeof(raw)),
        OSSL_PARAM_construct_end()};
    printf("x25519 set_params=%d", EVP_PKEY_set_params(k, par));
    EVP_PKEY_get_raw_public_key(k, got, &gl);
    printf(" replaced=%d", memcmp(got, raw, 32) == 0);
    par[0].data_size = 31;
    printf(" short=%d\n", EVP_PKEY_set_params(k, par));
    ERR_clear_error();
    EVP_PKEY_free(k);
}

/* AES-GCM as OpenSSH drives it: IV set whole (-1), one IV_GEN per packet,
 * EVP_Cipher for the associated data, the data and the end. */
static void gcm_tests(void)
{
    printf("== GCM\n");
    unsigned char key[32], iv[12], last[2], full[12], pkt[2][4 + 48 + 16], out[52];
    for (int i = 0; i < 32; i++)
        key[i] = (unsigned char)i;
    /* Counter crossing several bytes. */
    memcpy(iv, "\x01\x02\x03\x04\x00\x00\x00\x00\x00\x00\xff\xff", 12);
    const EVP_CIPHER *ciphers[] = {EVP_aes_128_gcm(), EVP_aes_256_gcm()};
    for (int k = 0; k < 2; k++) {
        EVP_CIPHER_CTX *e = EVP_CIPHER_CTX_new(), *d = EVP_CIPHER_CTX_new();
        printf("init=%d", EVP_CipherInit(e, ciphers[k], NULL, iv, 1));
        printf(" gen(no key)=%d", EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_IV_GEN, 1, last));
        ERR_clear_error();
        printf(" fixed=%d", EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_SET_IV_FIXED, -1, iv));
        printf(" key=%d\n", EVP_CipherInit(e, NULL, key, NULL, -1));
        EVP_CipherInit(d, ciphers[k], NULL, iv, 0);
        EVP_CIPHER_CTX_ctrl(d, EVP_CTRL_GCM_SET_IV_FIXED, -1, iv);
        EVP_CipherInit(d, NULL, key, NULL, -1);
        for (int p = 0; p < 2; p++) {
            memset(pkt[p], 0x20 + p, sizeof(pkt[p]));
            printf("gen=%d", EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_IV_GEN, 1, last));
            printf(" last=%02x", last[0]);
            printf(" aad=%d", EVP_Cipher(e, NULL, pkt[p], 4));
            printf(" data=%d", EVP_Cipher(e, pkt[p] + 4, pkt[p] + 4, 48));
            printf(" final=%d", EVP_Cipher(e, NULL, NULL, 0));
            printf(" tag=%d ", EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_GET_TAG, 16, pkt[p] + 52));
            for (size_t i = 0; i < sizeof(pkt[p]); i++)
                printf("%02x", pkt[p][i]);
            printf("\n");
        }
        for (int p = 0; p < 2; p++) {
            printf("open gen=%d", EVP_CIPHER_CTX_ctrl(d, EVP_CTRL_GCM_IV_GEN, 1, last));
            printf(" tag=%d", EVP_CIPHER_CTX_ctrl(d, EVP_CTRL_GCM_SET_TAG, 16, pkt[p] + 52));
            printf(" aad=%d", EVP_Cipher(d, NULL, pkt[p], 4));
            printf(" data=%d", EVP_Cipher(d, out, pkt[p] + 4, 48));
            printf(" final=%d %02x%02x\n", EVP_Cipher(d, NULL, NULL, 0), out[0], out[47]);
        }
        /* Whole IV read back (state handed over between sshd processes). */
        printf("gen(12)=%d ", EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_IV_GEN, 12, full));
        for (int i = 0; i < 12; i++)
            printf("%02x", full[i]);
        printf(" gen(0)=%d ", EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_IV_GEN, 0, full));
        for (int i = 0; i < 12; i++)
            printf("%02x", full[i]);
        /* Fixed field: 4 to IV length - 8 bytes; the rest is random. */
        for (int n = 3; n <= 5; n++)
            printf(" fixed(%d)=%d", n, EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_SET_IV_FIXED, n, iv));
        EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_GCM_IV_GEN, 12, full);
        printf(" kept=%d\n", memcmp(full, iv, 4) == 0);
        ERR_clear_error();
        EVP_CIPHER_CTX_free(e);
        EVP_CIPHER_CTX_free(d);
    }
}

int main(void)
{
    gcm_tests();
    bn_tests();
    ec_tests(NID_X9_62_prime256v1);
    ec_tests(NID_secp384r1);
    rsa_tests();
    misc_tests();
    return 0;
}
