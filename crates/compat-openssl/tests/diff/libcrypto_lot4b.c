/*
 * Differential test of compat-openssl sub-batch 4b (EC EVP_PKEY: P-256, P-384;
 * minimal BIGNUM): same binary run with the OpenSSL 4.0 libcrypto
 * and with OpenTLS's, outputs compared byte for byte.
 *
 * The compared ECDSA signatures use the deterministic nonce
 * (RFC 6979, parameter nonce-type = 1); the others are verified.
 * Intended deviations excluded (policy_lot4b.c): removed curves, SHA-1.
 */
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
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
        printf(" {%s|data=%s|text=%d}", buf, data, (flags & ERR_TXT_STRING) != 0);
    }
    printf("\n");
}

static void hex(const char *label, const unsigned char *b, size_t n)
{
    printf("%s=", label);
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

static void info(const char *tag, EVP_PKEY *k)
{
    char g[64] = "";
    size_t gl = 0;
    int r;

    printf("%s: id=%d", tag, EVP_PKEY_get_id(k));
    printf(" bits=%d", EVP_PKEY_get_bits(k));
    printf(" sec=%d", EVP_PKEY_get_security_bits(k));
    printf(" size=%d", EVP_PKEY_get_size(k));
    printf(" name=%s desc=%s", EVP_PKEY_get0_type_name(k), EVP_PKEY_get0_description(k));
    r = EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_GROUP_NAME, g, sizeof(g), &gl);
    printf(" group=%d %s %zu", r, g, gl);
    printf(" is_a: %d %d %d\n", EVP_PKEY_is_a(k, "EC"), EVP_PKEY_is_a(k, "id-ecPublicKey"),
           EVP_PKEY_is_a(k, "X25519"));
    errs(tag);
}

/* Fixed keys: test scalars (not real secrets). */
static const char *D256 = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
static const char *D384 = "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5";

/* EC key from a hexadecimal scalar (fromdata, priv only). */
static EVP_PKEY *from_priv(const char *group, const char *dhex)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    BIGNUM *d = NULL;
    unsigned char buf[64];
    int n;
    OSSL_PARAM p[3];
    EVP_PKEY *k = NULL;

    BN_hex2bn(&d, dhex);
    n = BN_num_bytes(d);
    BN_bn2nativepad(d, buf, n);
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)group, 0);
    p[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, buf, (size_t)n);
    p[2] = OSSL_PARAM_construct_end();
    EVP_PKEY_fromdata_init(c);
    printf("fromdata(%s)=%d\n", group, EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p));
    errs("fromdata");
    EVP_PKEY_CTX_free(c);
    BN_free(d);
    return k;
}

static void section_bn(void)
{
    BIGNUM *a = BN_new(), *b = NULL, *c;
    unsigned char buf[40];
    char *s;

    printf("== bn\n");
    printf("zero bits=%d is_zero=%d", BN_num_bits(a), BN_is_zero(a));
    s = BN_bn2hex(a);
    printf(" hex=%s", s);
    OPENSSL_free(s);
    s = BN_bn2dec(a);
    printf(" dec=%s\n", s);
    OPENSSL_free(s);
    printf("hex2bn=%d", BN_hex2bn(&b, "00ff01xyz"));
    s = BN_bn2hex(b);
    printf(" hex=%s bits=%d bytes=%d", s, BN_num_bits(b), BN_num_bytes(b));
    OPENSSL_free(s);
    s = BN_bn2dec(b);
    printf(" dec=%s\n", s);
    OPENSSL_free(s);
    printf("bn2bin=%d ", BN_bn2bin(b, buf));
    hex("v", buf, 2);
    printf("binpad=%d ", BN_bn2binpad(b, buf, 4));
    hex("v", buf, 4);
    printf("lebinpad=%d ", BN_bn2lebinpad(b, buf, 4));
    hex("v", buf, 4);
    printf("binpad short=%d\n", BN_bn2binpad(b, buf, 1));
    c = BN_bin2bn((const unsigned char *)"\x00\x00\x12\x34", 4, NULL);
    s = BN_bn2hex(c);
    printf("bin2bn=%s cmp=%d %d %d ucmp=%d\n", s, BN_cmp(b, c), BN_cmp(c, b), BN_cmp(c, c), BN_ucmp(b, c));
    OPENSSL_free(s);
    BN_lebin2bn((const unsigned char *)"\x34\x12", 2, c);
    s = BN_bn2hex(c);
    printf("lebin2bn=%s word=%lu\n", s, BN_get_word(c));
    OPENSSL_free(s);
    BN_set_word(c, 1);
    printf("is_one=%d\n", BN_is_one(c));
    BN_hex2bn(&c, "-1A");
    s = BN_bn2hex(c);
    printf("neg=%s cmp=%d\n", s, BN_cmp(c, a));
    OPENSSL_free(s);
    s = BN_bn2dec(c);
    printf("neg dec=%s\n", s);
    OPENSSL_free(s);
    BN_hex2bn(&c, "0123456789ABCDEF0123456789ABCDEF");
    s = BN_bn2dec(c);
    printf("big dec=%s word=%lu\n", s, BN_get_word(c));
    OPENSSL_free(s);
    {
        BIGNUM *d = BN_dup(c), *e = BN_new();

        BN_copy(e, d);
        printf("dup/copy cmp=%d %d\n", BN_cmp(c, d), BN_cmp(d, e));
        BN_clear(e);
        printf("clear is_zero=%d\n", BN_is_zero(e));
        BN_free(d);
        BN_clear_free(e);
    }
    BN_free(a);
    BN_free(b);
    BN_free(c);
    BN_free(NULL);
}

static void section_keys(void)
{
    static const char *groups[] = {"P-256", "prime256v1", "P-384", "secp384r1", NULL};
    EVP_PKEY *k256, *k384;
    unsigned char pub[100];
    size_t len;
    BIGNUM *bn = NULL;
    char *s;

    printf("== keys\n");
    k256 = from_priv("P-256", D256);
    k384 = from_priv("secp384r1", D384);
    info("p256", k256);
    info("p384", k384);
    len = sizeof(pub);
    printf("pub=%d", EVP_PKEY_get_octet_string_param(k256, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub), &len));
    printf(" len=%zu ", len);
    hex("v", pub, len);
    printf("encpub=%d", EVP_PKEY_get_octet_string_param(k384, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pub, sizeof(pub), &len));
    printf(" len=%zu ", len);
    hex("v", pub, len);
    printf("bn priv=%d", EVP_PKEY_get_bn_param(k256, OSSL_PKEY_PARAM_PRIV_KEY, &bn));
    s = BN_bn2hex(bn);
    printf(" %s\n", s);
    OPENSSL_free(s);
    printf("bn qx=%d", EVP_PKEY_get_bn_param(k256, OSSL_PKEY_PARAM_EC_PUB_X, &bn));
    s = BN_bn2hex(bn);
    printf(" %s\n", s);
    OPENSSL_free(s);
    printf("bn qy=%d", EVP_PKEY_get_bn_param(k384, OSSL_PKEY_PARAM_EC_PUB_Y, &bn));
    s = BN_bn2hex(bn);
    printf(" %s\n", s);
    OPENSSL_free(s);
    BN_free(bn);
    len = 0;
    printf("raw pub on EC=%d\n", EVP_PKEY_get_raw_public_key(k256, NULL, &len));
    errs("raw");
    printf("eq=%d %d\n", EVP_PKEY_eq(k256, k256), EVP_PKEY_eq(k256, k384));
    ERR_clear_error();

    /* Public-only key, invalid point. */
    {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        EVP_PKEY *p = NULL, *bad = NULL;
        OSSL_PARAM prm[3];

        len = sizeof(pub);
        EVP_PKEY_get_octet_string_param(k256, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub), &len);
        prm[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
        prm[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub, len);
        prm[2] = OSSL_PARAM_construct_end();
        EVP_PKEY_fromdata_init(c);
        printf("fromdata pub=%d", EVP_PKEY_fromdata(c, &p, EVP_PKEY_PUBLIC_KEY, prm));
        printf(" eq=%d\n", EVP_PKEY_eq(p, k256));
        info("pubonly", p);
        pub[20] ^= 1;
        printf("fromdata bad point=%d\n", EVP_PKEY_fromdata(c, &bad, EVP_PKEY_PUBLIC_KEY, prm));
        errs("badpoint");
        EVP_PKEY_free(p);
        EVP_PKEY_CTX_free(c);
    }

    /* Generation. */
    for (int i = 0; groups[i] != NULL; i++) {
        EVP_PKEY *q = EVP_PKEY_Q_keygen(NULL, NULL, "EC", groups[i]);

        info(groups[i], q);
        EVP_PKEY_free(q);
    }
    {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
        EVP_PKEY *g = NULL, *g2 = NULL;
        OSSL_PARAM prm[2];

        printf("kg init=%d", EVP_PKEY_keygen_init(c));
        printf(" no curve=%d\n", EVP_PKEY_keygen(c, &g));
        errs("nocurve");
        printf("set nid=%d", EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c, NID_X9_62_prime256v1));
        printf(" keygen=%d\n", EVP_PKEY_keygen(c, &g));
        info("gen", g);
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        EVP_PKEY_keygen_init(c);
        printf("set group=%d", EVP_PKEY_CTX_set_group_name(c, "P-384"));
        printf(" generate=%d\n", EVP_PKEY_generate(c, &g2));
        info("gen2", g2);
        EVP_PKEY_free(g2);
        EVP_PKEY_CTX_free(c);
        /* (OpenSSL ignores "group" through set_params after set_group_name:
         * fresh context.) */
        g2 = NULL;
        c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        EVP_PKEY_keygen_init(c);
        prm[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0);
        prm[1] = OSSL_PARAM_construct_end();
        printf("set_params=%d", EVP_PKEY_CTX_set_params(c, prm));
        printf(" generate=%d\n", EVP_PKEY_generate(c, &g2));
        info("gen3", g2);
        EVP_PKEY_free(g);
        EVP_PKEY_free(g2);
        EVP_PKEY_CTX_free(c);
    }
    EVP_PKEY_free(k256);
    EVP_PKEY_free(k384);
}

static void section_sign(void)
{
    static const char *mds[] = {"SHA256", "SHA384", "SHA2-512", "SHA3-256", "SHA3-512", NULL};
    EVP_PKEY *keys[2];
    unsigned char sig[200], sig2[200];
    size_t len, len2;
    unsigned int det = 1;
    OSSL_PARAM p[2];

    printf("== sign\n");
    keys[0] = from_priv("P-256", D256);
    keys[1] = from_priv("P-384", D384);
    p[0] = OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &det);
    p[1] = OSSL_PARAM_construct_end();
    for (int k = 0; k < 2; k++) {
        for (int i = 0; mds[i] != NULL; i++) {
            EVP_MD_CTX *m = EVP_MD_CTX_new();

            printf("k%d %s init=%d", k, mds[i], EVP_DigestSignInit_ex(m, NULL, mds[i], NULL, NULL, keys[k], p));
            len = sizeof(sig);
            printf(" sign=%d", EVP_DigestSign(m, sig, &len, (const unsigned char *)"sample", 6));
            printf(" len=%zu ", len);
            hex("sig", sig, len);
            len2 = sizeof(sig2);
            printf("  again=%d", EVP_DigestSign(m, sig2, &len2, (const unsigned char *)"sample", 6));
            printf(" same=%d\n", len2 == len && memcmp(sig, sig2, len) == 0);
            EVP_MD_CTX_reset(m);
            EVP_DigestSignInit_ex(m, NULL, mds[i], NULL, NULL, keys[k], p);
            EVP_DigestSignUpdate(m, "sam", 3);
            EVP_DigestSignUpdate(m, "ple", 3);
            len2 = 0;
            printf("  stream size=%d", EVP_DigestSignFinal(m, NULL, &len2));
            printf(" len=%zu", len2);
            len2 = sizeof(sig2);
            printf(" final=%d", EVP_DigestSignFinal(m, sig2, &len2));
            printf(" same=%d", len2 == len && memcmp(sig, sig2, len) == 0);
            len2 = sizeof(sig2);
            printf(" final again=%d\n", EVP_DigestSignFinal(m, sig2, &len2));
            EVP_MD_CTX_reset(m);
            EVP_DigestVerifyInit_ex(m, NULL, mds[i], NULL, NULL, keys[k], NULL);
            printf("  verify=%d", EVP_DigestVerify(m, sig, len, (const unsigned char *)"sample", 6));
            printf(" again=%d", EVP_DigestVerify(m, sig, len, (const unsigned char *)"sample", 6));
            EVP_DigestVerifyUpdate(m, "sample", 6);
            printf(" stream=%d\n", EVP_DigestVerifyFinal(m, sig, len));
            sig[len - 1] ^= 1;
            printf("  bad=%d\n", EVP_DigestVerify(m, sig, len, (const unsigned char *)"sample", 6));
            errs("bad");
            sig[len - 1] ^= 1;
            printf("  truncated=%d\n", EVP_DigestVerify(m, sig, len - 1, (const unsigned char *)"sample", 6));
            errs("trunc");
            EVP_MD_CTX_free(m);
        }
    }
    /* Random nonce: two different signatures, both valid. */
    {
        EVP_MD_CTX *m = EVP_MD_CTX_new();

        printf("random init=%d", EVP_DigestSignInit(m, NULL, NULL, NULL, keys[0]));
        len = sizeof(sig);
        len2 = sizeof(sig2);
        EVP_DigestSign(m, sig, &len, (const unsigned char *)"abc", 3);
        EVP_DigestSign(m, sig2, &len2, (const unsigned char *)"abc", 3);
        printf(" differ=%d\n", len != len2 || memcmp(sig, sig2, len) != 0);
        EVP_MD_CTX_reset(m);
        EVP_DigestVerifyInit(m, NULL, EVP_sha256(), NULL, keys[0]);
        printf("verify default sha256=%d", EVP_DigestVerify(m, sig, len, (const unsigned char *)"abc", 3));
        printf(" %d\n", EVP_DigestVerify(m, sig2, len2, (const unsigned char *)"abc", 3));
        EVP_MD_CTX_reset(m);
        EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, keys[0]);
        len = 10;
        printf("small=%d", EVP_DigestSign(m, sig, &len, (const unsigned char *)"abc", 3));
        printf(" len=%zu\n", len);
        errs("small");
        EVP_MD_CTX_reset(m);
        printf("uninit sign=%d\n", EVP_DigestSign(m, sig, &len, (const unsigned char *)"abc", 3));
        errs("uninit");
        printf("shake init=%d\n", EVP_DigestSignInit_ex(m, NULL, "SHAKE256", NULL, NULL, keys[0], NULL));
        errs("shake");
        EVP_MD_CTX_free(m);
    }
    /* EVP_PKEY_sign / verify over a digest. */
    {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(keys[0], NULL);
        unsigned char dg[32];

        for (int i = 0; i < 32; i++)
            dg[i] = (unsigned char)(i * 9);
        printf("sign init=%d", EVP_PKEY_sign_init(c));
        len = 0;
        printf(" size=%d", EVP_PKEY_sign(c, NULL, &len, dg, 32));
        printf(" len=%zu", len);
        len = sizeof(sig);
        printf(" sign=%d\n", EVP_PKEY_sign(c, sig, &len, dg, 32));
        len2 = sizeof(sig2);
        printf("sign 20=%d\n", EVP_PKEY_sign(c, sig2, &len2, dg, 20));
        printf("set md=%d", EVP_PKEY_CTX_set_signature_md(c, EVP_sha256()));
        len2 = sizeof(sig2);
        printf(" sign 20 with md=%d\n", EVP_PKEY_sign(c, sig2, &len2, dg, 20));
        errs("md20");
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new(keys[0], NULL);
        printf("verify init=%d", EVP_PKEY_verify_init(c));
        printf(" verify=%d\n", EVP_PKEY_verify(c, sig, len, dg, 32));
        dg[0] ^= 1;
        printf("verify bad=%d\n", EVP_PKEY_verify(c, sig, len, dg, 32));
        errs("pvbad");
        printf("sign not init=%d\n", EVP_PKEY_sign(c, sig, &len, dg, 32));
        errs("pnoinit");
        EVP_PKEY_CTX_free(c);
    }
    EVP_PKEY_free(keys[0]);
    EVP_PKEY_free(keys[1]);
}

static void section_derive(void)
{
    EVP_PKEY *a = from_priv("P-256", D256);
    EVP_PKEY *b = from_priv("P-256", "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20");
    EVP_PKEY *c384 = from_priv("P-384", D384);
    EVP_PKEY_CTX *c;
    unsigned char k1[64], k2[64];
    size_t l1, l2;

    printf("== derive\n");
    c = EVP_PKEY_CTX_new(a, NULL);
    printf("init=%d", EVP_PKEY_derive_init(c));
    printf(" peer=%d", EVP_PKEY_derive_set_peer(c, b));
    l1 = 0;
    printf(" size=%d", EVP_PKEY_derive(c, NULL, &l1));
    printf(" len=%zu", l1);
    l1 = sizeof(k1);
    printf(" derive=%d ", EVP_PKEY_derive(c, k1, &l1));
    hex("k", k1, l1);
    l1 = 5;
    printf("small=%d\n", EVP_PKEY_derive(c, k1, &l1));
    errs("small");
    printf("other curve peer=%d\n", EVP_PKEY_derive_set_peer(c, c384));
    errs("curve");
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new(b, NULL);
    EVP_PKEY_derive_init(c);
    EVP_PKEY_derive_set_peer(c, a);
    l2 = sizeof(k2);
    printf("reverse=%d", EVP_PKEY_derive(c, k2, &l2));
    l1 = sizeof(k1);
    {
        EVP_PKEY_CTX *c2 = EVP_PKEY_CTX_new(a, NULL);

        EVP_PKEY_derive_init(c2);
        EVP_PKEY_derive_set_peer(c2, b);
        EVP_PKEY_derive(c2, k1, &l1);
        EVP_PKEY_CTX_free(c2);
    }
    printf(" same=%d\n", l1 == l2 && memcmp(k1, k2, l1) == 0);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    EVP_PKEY_free(c384);
}

int main(void)
{
    section_bn();
    section_keys();
    section_sign();
    section_derive();
    return 0;
}
