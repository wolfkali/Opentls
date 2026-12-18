/*
 * Differential test of compat-openssl sub-batch 4a (EVP_PKEY: X25519, X448,
 * Ed25519, Ed448): same binary run with the OpenSSL 4.0 libcrypto and
 * with OpenTLS's, outputs compared byte for byte.
 *
 * Intended deviations excluded (policy_lot4a.c): Ed25519ph / Ed25519ctx /
 * Ed448ph, proscribed key types, non-null *ppkey.
 */
#include <openssl/core_names.h>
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

static int unhex(const char *s, unsigned char *out)
{
    int n = 0;

    while (s[0] && s[1]) {
        unsigned int v;

        sscanf(s, "%2x", &v);
        out[n++] = (unsigned char)v;
        s += 2;
    }
    return n;
}

static void info(const char *tag, EVP_PKEY *k)
{
    printf("%s: id=%d base=%d", tag, EVP_PKEY_get_id(k), EVP_PKEY_get_base_id(k));
    printf(" bits=%d", EVP_PKEY_get_bits(k));
    printf(" sec=%d", EVP_PKEY_get_security_bits(k));
    printf(" size=%d", EVP_PKEY_get_size(k));
    printf(" name=%s", EVP_PKEY_get0_type_name(k) ? EVP_PKEY_get0_type_name(k) : "(null)");
    printf(" desc=%s", EVP_PKEY_get0_description(k) ? EVP_PKEY_get0_description(k) : "(null)");
    /* Empty key: OpenSSL returns 1 for an unresolved OID (not compared). */
    printf(" is_a: %d %d %d %d\n", EVP_PKEY_is_a(k, "X25519"), EVP_PKEY_is_a(k, "x448"),
           EVP_PKEY_is_a(k, "ED25519"), k != NULL && EVP_PKEY_get_id(k) != 0 ? EVP_PKEY_is_a(k, "1.3.101.113") : -9);
    errs(tag);
}

static const int IDS[] = {EVP_PKEY_X25519, EVP_PKEY_X448, EVP_PKEY_ED25519, EVP_PKEY_ED448};
static const char *NAMES[] = {"X25519", "X448", "ED25519", "ED448"};
static const size_t LENS[] = {32, 56, 32, 57};

static void section_objects(void)
{
    unsigned char priv[64], pub[64], buf[128];
    size_t len;

    printf("== objects\n");
    for (int i = 0; i < 64; i++)
        priv[i] = (unsigned char)(i * 3 + 1);
    for (int t = 0; t < 4; t++) {
        EVP_PKEY *k = EVP_PKEY_new_raw_private_key(IDS[t], NULL, priv, LENS[t]);
        EVP_PKEY *p, *k2;
        unsigned char o[80];
        size_t ol = 0;
        int bits = 0;

        info(NAMES[t], k);
        len = sizeof(pub);
        printf("pub=%d ", EVP_PKEY_get_raw_public_key(k, pub, &len));
        hex("v", pub, len);
        len = 0;
        printf("pub NULL=%d", EVP_PKEY_get_raw_public_key(k, NULL, &len));
        printf(" len=%zu\n", len);
        len = 5;
        printf("pub small=%d", EVP_PKEY_get_raw_public_key(k, buf, &len));
        printf(" len=%zu\n", len);
        errs("small");
        len = sizeof(buf);
        printf("priv=%d len=%zu same=%d\n", EVP_PKEY_get_raw_private_key(k, buf, &len), len,
               memcmp(buf, priv, LENS[t]) == 0);
        p = EVP_PKEY_new_raw_public_key(IDS[t], NULL, pub, LENS[t]);
        info("pubonly", p);
        len = sizeof(buf);
        printf("pubonly priv=%d\n", EVP_PKEY_get_raw_private_key(p, buf, &len));
        errs("pubonly");
        printf("eq=%d self=%d\n", EVP_PKEY_eq(k, p), EVP_PKEY_eq(k, k));
        k2 = EVP_PKEY_new_raw_private_key_ex(NULL, NAMES[t], NULL, priv + 1, LENS[t]);
        printf("eq other=%d\n", EVP_PKEY_eq(k, k2));
        printf("badlen=%p\n", (void *)EVP_PKEY_new_raw_private_key(IDS[t], NULL, priv, LENS[t] - 1));
        errs("badlen");
        printf("badlen pub=%p\n", (void *)EVP_PKEY_new_raw_public_key(IDS[t], NULL, pub, LENS[t] + 1));
        errs("badlen");
        printf("param pub=%d", EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, o, sizeof(o), &ol));
        printf(" ol=%zu\n", ol);
        printf("param priv=%d", EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PRIV_KEY, o, sizeof(o), &ol));
        printf(" ol=%zu\n", ol);
        printf("param bits=%d", EVP_PKEY_get_int_param(k, OSSL_PKEY_PARAM_BITS, &bits));
        printf(" %d\n", bits);
        printf("param sec=%d", EVP_PKEY_get_int_param(k, OSSL_PKEY_PARAM_SECURITY_BITS, &bits));
        printf(" %d\n", bits);
        printf("param max=%d", EVP_PKEY_get_int_param(k, OSSL_PKEY_PARAM_MAX_SIZE, &bits));
        printf(" %d\n", bits);
        errs("params");
        printf("up_ref=%d\n", EVP_PKEY_up_ref(k));
        EVP_PKEY_free(k);
        EVP_PKEY_free(k);
        EVP_PKEY_free(p);
        EVP_PKEY_free(k2);
    }
    {
        EVP_PKEY *e = EVP_PKEY_new();

        info("empty", e);
        EVP_PKEY_free(e);
        EVP_PKEY_free(NULL);
    }
    {
        EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
        EVP_PKEY *d = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, priv, 32);

        printf("eq types=%d\n", EVP_PKEY_eq(k, d));
        errs("eqtypes");
        EVP_PKEY_free(k);
        EVP_PKEY_free(d);
    }
}

static void section_keygen(void)
{
    printf("== keygen\n");
    for (int t = 0; t < 4; t++) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(IDS[t], NULL);
        EVP_PKEY *k = NULL, *k2 = NULL, *q;
        unsigned char pub[64];
        size_t len = sizeof(pub);

        printf("%s gen before init=%d\n", NAMES[t], EVP_PKEY_keygen(c, &k));
        errs("noinit");
        printf("init=%d", EVP_PKEY_keygen_init(c));
        printf(" keygen=%d\n", EVP_PKEY_keygen(c, &k));
        info("gen", k);
        printf("pub=%d len=%zu\n", EVP_PKEY_get_raw_public_key(k, pub, &len), len);
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new_from_name(NULL, NAMES[t], NULL);
        printf("from_name init=%d", EVP_PKEY_keygen_init(c));
        printf(" generate=%d\n", EVP_PKEY_generate(c, &k2));
        printf("two keys differ=%d\n", EVP_PKEY_eq(k, k2));
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new(k, NULL);
        printf("ctx get0_pkey same=%d\n", EVP_PKEY_CTX_get0_pkey(c) == k);
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
        printf("ctx from_pkey same=%d\n", EVP_PKEY_CTX_get0_pkey(c) == k);
        EVP_PKEY_CTX_free(c);
        q = EVP_PKEY_Q_keygen(NULL, NULL, NAMES[t]);
        info("Q_keygen", q);
        EVP_PKEY_free(q);
        EVP_PKEY_free(k);
        EVP_PKEY_free(k2);
    }
    printf("ctx FOO=%p\n", (void *)EVP_PKEY_CTX_new_from_name(NULL, "FOO", NULL));
    errs("foo");
    printf("ctx id 9999=%p\n", (void *)EVP_PKEY_CTX_new_id(9999, NULL));
    errs("9999");
    printf("ctx NULL=%p\n", (void *)EVP_PKEY_CTX_new(NULL, NULL));
    errs("null");
    EVP_PKEY_CTX_free(NULL);
}

/* RFC 7748 §6.1 and §6.2. */
static const char *X25519_A = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
static const char *X25519_B = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
static const char *X448_A = "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b";
static const char *X448_B = "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d";

static void derive(int id, const char *a_hex, const char *b_hex)
{
    unsigned char a[64], b[64], out[64];
    int n = unhex(a_hex, a);
    EVP_PKEY *ka, *kb, *pb;
    EVP_PKEY_CTX *c;
    unsigned char pub[64];
    size_t len, plen = sizeof(pub);

    unhex(b_hex, b);
    ka = EVP_PKEY_new_raw_private_key(id, NULL, a, (size_t)n);
    kb = EVP_PKEY_new_raw_private_key(id, NULL, b, (size_t)n);
    EVP_PKEY_get_raw_public_key(kb, pub, &plen);
    pb = EVP_PKEY_new_raw_public_key(id, NULL, pub, plen);
    c = EVP_PKEY_CTX_new(ka, NULL);
    printf("derive before init=%d", EVP_PKEY_derive(c, out, &len));
    printf("\n");
    errs("noinit");
    printf("init=%d", EVP_PKEY_derive_init(c));
    printf(" set_peer=%d", EVP_PKEY_derive_set_peer(c, pb));
    printf(" peer same=%d\n", EVP_PKEY_CTX_get0_peerkey(c) == pb);
    len = 0;
    printf("size=%d", EVP_PKEY_derive(c, NULL, &len));
    printf(" len=%zu\n", len);
    len = sizeof(out);
    printf("derive=%d", EVP_PKEY_derive(c, out, &len));
    printf(" len=%zu ", len);
    hex("k", out, len);
    len = 10;
    printf("small=%d", EVP_PKEY_derive(c, out, &len));
    printf(" len=%zu\n", len);
    errs("small");
    /* Low-order point peer: zero secret refused. */
    memset(pub, 0, sizeof(pub));
    EVP_PKEY_free(pb);
    pb = EVP_PKEY_new_raw_public_key(id, NULL, pub, plen);
    printf("zero peer set=%d", EVP_PKEY_derive_set_peer(c, pb));
    len = sizeof(out);
    /* (separate call: evaluation order) */
    printf(" derive=%d\n", EVP_PKEY_derive(c, out, &len));
    errs("zero");
    EVP_PKEY_CTX_free(c);
    /* Peer of another type. */
    c = EVP_PKEY_CTX_new(ka, NULL);
    EVP_PKEY_derive_init(c);
    {
        EVP_PKEY *other = EVP_PKEY_new_raw_private_key(id == EVP_PKEY_X25519 ? EVP_PKEY_X448 : EVP_PKEY_X25519,
                                                       NULL, a, id == EVP_PKEY_X25519 ? 56 : 32);

        printf("mismatch peer=%d\n", EVP_PKEY_derive_set_peer(c, other));
        errs("mismatch");
        EVP_PKEY_free(other);
    }
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(ka);
    EVP_PKEY_free(kb);
    EVP_PKEY_free(pb);
}

static void section_derive(void)
{
    printf("== derive\n");
    derive(EVP_PKEY_X25519, X25519_A, X25519_B);
    derive(EVP_PKEY_X448, X448_A, X448_B);
    {
        unsigned char seed[32] = {1};
        EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(ed, NULL);

        printf("derive_init on ed25519=%d\n", EVP_PKEY_derive_init(c));
        ERR_clear_error();
        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(ed);
    }
}

/* RFC 8032 §7.1 (test 3) and §7.4 (Ed448, 1 byte, with context). */
static const char *ED25519_SK = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
static const char *ED448_SK = "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e";

static void sign_verify(int id, const char *sk_hex, const unsigned char *msg, size_t mlen,
                        const char *context)
{
    unsigned char sk[64], sig[128];
    int n = unhex(sk_hex, sk);
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(id, NULL, sk, (size_t)n);
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    OSSL_PARAM p[2];
    size_t len;
    int r;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)context,
                                             context ? strlen(context) : 0);
    p[1] = OSSL_PARAM_construct_end();
    if (context)
        r = EVP_DigestSignInit_ex(m, &pctx, NULL, NULL, NULL, k, p);
    else
        r = EVP_DigestSignInit(m, &pctx, NULL, NULL, k);
    printf("sign init=%d pctx=%d pkey same=%d\n", r, pctx != NULL, EVP_PKEY_CTX_get0_pkey(pctx) == k);
    len = 0;
    printf("size=%d", EVP_DigestSign(m, NULL, &len, msg, mlen));
    printf(" len=%zu\n", len);
    len = sizeof(sig);
    printf("sign=%d", EVP_DigestSign(m, sig, &len, msg, mlen));
    printf(" len=%zu ", len);
    hex("sig", sig, len);
    printf("sign again=%d\n", EVP_DigestSign(m, sig + 64, &len, msg, mlen));
    errs("again");
    printf("update=%d\n", EVP_DigestSignUpdate(m, msg, mlen));
    errs("update");
    EVP_MD_CTX_reset(m);
    if (context)
        r = EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, k, p);
    else
        r = EVP_DigestVerifyInit(m, NULL, NULL, NULL, k);
    printf("verify init=%d", r);
    printf(" verify=%d", EVP_DigestVerify(m, sig, len, msg, mlen));
    printf(" again=%d\n", EVP_DigestVerify(m, sig, len, msg, mlen));
    errs("vagain");
    /* One-shot verification: a fresh context per attempt. */
    sig[3] ^= 1;
    EVP_MD_CTX_reset(m);
    EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, k, context ? p : NULL);
    printf("verify bad=%d\n", EVP_DigestVerify(m, sig, len, msg, mlen));
    errs("bad");
    sig[3] ^= 1;
    EVP_MD_CTX_reset(m);
    EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, k, context ? p : NULL);
    printf("verify short=%d\n", EVP_DigestVerify(m, sig, len - 1, msg, mlen));
    errs("short");
    EVP_MD_CTX_reset(m);
    EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, k, context ? p : NULL);
    printf("verify other msg=%d\n", EVP_DigestVerify(m, sig, len, (const unsigned char *)"x", 1));
    errs("other");
    printf("verify update=%d\n", EVP_DigestVerifyUpdate(m, msg, mlen));
    errs("vupdate");
    EVP_MD_CTX_reset(m);
    printf("with md=%d\n", EVP_DigestSignInit(m, NULL, EVP_sha512(), NULL, k));
    errs("md");
    /* EVP_DigestSign after an initialisation failure crashes in OpenSSL. */
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(k);
}

static void section_sign(void)
{
    static const unsigned char m3[] = {0xaf, 0x82};
    static const unsigned char m448[] = {0x03};
    unsigned char seed[32] = {9};

    printf("== sign\n");
    sign_verify(EVP_PKEY_ED25519, ED25519_SK, m3, sizeof(m3), NULL);
    sign_verify(EVP_PKEY_ED25519, ED25519_SK, (const unsigned char *)"", 0, NULL);
    sign_verify(EVP_PKEY_ED448, ED448_SK, m448, sizeof(m448), NULL);
    sign_verify(EVP_PKEY_ED448, ED448_SK, m448, sizeof(m448), "foo");
    {
        EVP_PKEY *x = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, seed, 32);
        EVP_MD_CTX *m = EVP_MD_CTX_new();

        printf("sign with x25519=%d\n", EVP_DigestSignInit(m, NULL, NULL, NULL, x));
        errs("x25519");
        printf("verify with x25519=%d\n", EVP_DigestVerifyInit(m, NULL, NULL, NULL, x));
        errs("x25519");
        EVP_MD_CTX_free(m);
        EVP_PKEY_free(x);
    }
}

static void section_fromdata(void)
{
    unsigned char priv[64], pub[64];
    size_t plen;

    printf("== fromdata\n");
    for (int i = 0; i < 64; i++)
        priv[i] = (unsigned char)(0x55 ^ i);
    for (int t = 0; t < 4; t++) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, NAMES[t], NULL);
        EVP_PKEY *k = NULL, *p = NULL;
        OSSL_PARAM prm[3];

        printf("%s fromdata before init=%d\n", NAMES[t], EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, prm));
        errs("noinit");
        prm[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, priv, LENS[t]);
        prm[1] = OSSL_PARAM_construct_end();
        printf("init=%d", EVP_PKEY_fromdata_init(c));
        printf(" priv=%d\n", EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, prm));
        info("fd", k);
        plen = sizeof(pub);
        EVP_PKEY_get_raw_public_key(k, pub, &plen);
        hex("pub", pub, plen);
        prm[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub, plen);
        printf("pub only=%d", EVP_PKEY_fromdata(c, &p, EVP_PKEY_PUBLIC_KEY, prm));
        printf(" eq=%d\n", EVP_PKEY_eq(k, p));
        EVP_PKEY_free(k);
        EVP_PKEY_free(p);
        EVP_PKEY_CTX_free(c);
    }
}

int main(void)
{
    section_objects();
    section_keygen();
    section_derive();
    section_sign();
    section_fromdata();
    return 0;
}
