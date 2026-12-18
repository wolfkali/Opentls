/*
 * Differential test of compat-openssl sub-batch 4d (post-quantum EVP_PKEY:
 * ML-KEM, ML-DSA, SLH-DSA, hybrid KEMs): same binary run with the
 * OpenSSL 4.0 libcrypto and with OpenTLS's, outputs compared.
 *
 * Keys derived from fixed seeds (seed parameter / raw private key);
 * deterministic signatures (parameter deterministic = 1) compared byte
 * for byte; encapsulations (randomised) verified by round trip and
 * public keys compared by their SHA-256 hash.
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

/* SHA-256 hash (truncated) of a buffer. */
static void digest(const char *label, const unsigned char *b, size_t n)
{
    unsigned char d[32];
    unsigned int dl = 0;

    EVP_Digest(b, n, d, &dl, EVP_sha256(), NULL);
    printf("%s(%zu)=", label, n);
    for (int i = 0; i < 12; i++)
        printf("%02x", d[i]);
    printf("\n");
}

static unsigned char SEED[128];

static void info(const char *tag, EVP_PKEY *k)
{
    unsigned char buf[8000];
    size_t l;

    printf("%s: id=%d base=%d", tag, EVP_PKEY_get_id(k), EVP_PKEY_get_base_id(k));
    printf(" bits=%d", EVP_PKEY_get_bits(k));
    printf(" sec=%d", EVP_PKEY_get_security_bits(k));
    printf(" size=%d", EVP_PKEY_get_size(k));
    printf(" name=%s desc=%s\n", EVP_PKEY_get0_type_name(k), EVP_PKEY_get0_description(k));
    l = 0;
    printf("  raw pub=%d", EVP_PKEY_get_raw_public_key(k, NULL, &l));
    printf(" %zu", l);
    l = 0;
    printf(" raw priv=%d", EVP_PKEY_get_raw_private_key(k, NULL, &l));
    printf(" %zu", l);
    l = 0;
    printf(" pub=%d", EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, buf, sizeof(buf), &l));
    printf(" encpub=%d", EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, buf, sizeof(buf), &l));
    printf(" seed=%d\n", EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ML_DSA_SEED, buf, sizeof(buf), &l));
    ERR_clear_error();
}

static EVP_PKEY *from_seed(const char *name, size_t n)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, SEED, n);
    p[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_fromdata_init(c);
    printf("%s fromdata seed=%d\n", name, EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p));
    errs("seed");
    EVP_PKEY_CTX_free(c);
    return k;
}

/* Deterministic generation from the seed (compared with the import). */
static void keygen_seed(const char *name, size_t n, EVP_PKEY *ref)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, SEED, n);
    p[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_keygen_init(c);
    printf("  keygen seed set=%d", EVP_PKEY_CTX_set_params(c, p));
    printf(" generate=%d", EVP_PKEY_generate(c, &k));
    printf(" eq import=%d\n", EVP_PKEY_eq(k, ref));
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
}

static void public_digest(EVP_PKEY *k)
{
    unsigned char buf[8000];
    size_t l = sizeof(buf);

    if (EVP_PKEY_get_raw_public_key(k, buf, &l))
        digest("  pub", buf, l);
    l = sizeof(buf);
    if (EVP_PKEY_get_raw_private_key(k, buf, &l))
        digest("  priv", buf, l);
}

static void section_mlkem(void)
{
    static const char *names[] = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", NULL};

    printf("== ml-kem\n");
    for (int i = 0; names[i] != NULL; i++) {
        EVP_PKEY *k = from_seed(names[i], 64), *pub;
        EVP_PKEY_CTX *c;
        unsigned char ct[2000], ss[64], ss2[64], raw[2000];
        size_t cl, sl, sl2, rl = sizeof(raw);

        info(names[i], k);
        public_digest(k);
        keygen_seed(names[i], 64, k);
        EVP_PKEY_get_raw_public_key(k, raw, &rl);
        pub = EVP_PKEY_new_raw_public_key_ex(NULL, names[i], NULL, raw, rl);
        printf("  raw import eq=%d\n", EVP_PKEY_eq(pub, k));
        c = EVP_PKEY_CTX_new(pub, NULL);
        printf("  encaps init=%d", EVP_PKEY_encapsulate_init(c, NULL));
        cl = sl = 0;
        printf(" size=%d", EVP_PKEY_encapsulate(c, NULL, &cl, NULL, &sl));
        printf(" %zu %zu", cl, sl);
        cl = sizeof(ct);
        sl = sizeof(ss);
        printf(" encaps=%d %zu %zu\n", EVP_PKEY_encapsulate(c, ct, &cl, ss, &sl), cl, sl);
        cl = 10;
        sl = sizeof(ss);
        printf("  small ct=%d\n", EVP_PKEY_encapsulate(c, ct, &cl, ss, &sl));
        errs("smallct");
        EVP_PKEY_CTX_free(c);
        cl = sizeof(ct);
        c = EVP_PKEY_CTX_new(pub, NULL);
        EVP_PKEY_encapsulate_init(c, NULL);
        sl = sizeof(ss);
        EVP_PKEY_encapsulate(c, ct, &cl, ss, &sl);
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new(k, NULL);
        printf("  decaps init=%d", EVP_PKEY_decapsulate_init(c, NULL));
        sl2 = 0;
        printf(" size=%d", EVP_PKEY_decapsulate(c, NULL, &sl2, ct, cl));
        printf(" %zu", sl2);
        sl2 = sizeof(ss2);
        printf(" decaps=%d same=%d\n", EVP_PKEY_decapsulate(c, ss2, &sl2, ct, cl), memcmp(ss, ss2, 32) == 0);
        ct[5] ^= 1;
        sl2 = sizeof(ss2);
        printf("  tampered=%d same=%d\n", EVP_PKEY_decapsulate(c, ss2, &sl2, ct, cl), memcmp(ss, ss2, 32) == 0);
        sl2 = sizeof(ss2);
        printf("  short ct=%d\n", EVP_PKEY_decapsulate(c, ss2, &sl2, ct, cl - 1));
        errs("shortct");
        sl2 = 10;
        printf("  small ss=%d\n", EVP_PKEY_decapsulate(c, ss2, &sl2, ct, cl));
        errs("smallss");
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new(k, NULL);
        printf("  derive_init=%d\n", EVP_PKEY_derive_init(c));
        errs("derive");
        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(pub);
        EVP_PKEY_free(k);
    }
}

static void sign_det(EVP_PKEY *k, EVP_PKEY *pub, const char *ctxstr)
{
    unsigned char sig[60000];
    size_t len;
    int det = 1;
    OSSL_PARAM p[3];
    EVP_MD_CTX *m = EVP_MD_CTX_new();

    p[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
    if (ctxstr != NULL) {
        p[1] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctxstr,
                                                 strlen(ctxstr));
        p[2] = OSSL_PARAM_construct_end();
    } else {
        p[1] = OSSL_PARAM_construct_end();
    }
    printf("  init=%d", EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, k, p));
    len = 0;
    printf(" size=%d", EVP_DigestSign(m, NULL, &len, (const unsigned char *)"message", 7));
    printf(" %zu", len);
    len = sizeof(sig);
    printf(" sign=%d\n", EVP_DigestSign(m, sig, &len, (const unsigned char *)"message", 7));
    digest("  sig", sig, len);
    printf("  again=%d\n", EVP_DigestSign(m, sig, &len, (const unsigned char *)"message", 7));
    errs("again");
    printf("  update=%d\n", EVP_DigestSignUpdate(m, "x", 1));
    errs("update");
    EVP_MD_CTX_reset(m);
    if (ctxstr != NULL) {
        p[0] = p[1];
        p[1] = p[2];
    } else {
        p[0] = p[1];
    }
    printf("  verify init=%d", EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, pub, p));
    printf(" verify=%d", EVP_DigestVerify(m, sig, len, (const unsigned char *)"message", 7));
    printf(" again=%d\n", EVP_DigestVerify(m, sig, len, (const unsigned char *)"message", 7));
    errs("vagain");
    EVP_MD_CTX_reset(m);
    EVP_DigestVerifyInit_ex(m, NULL, NULL, NULL, NULL, pub, p);
    sig[len / 2] ^= 1;
    printf("  bad=%d\n", EVP_DigestVerify(m, sig, len, (const unsigned char *)"message", 7));
    errs("bad");
    EVP_MD_CTX_reset(m);
    printf("  with md=%d\n", EVP_DigestSignInit_ex(m, NULL, "SHA256", NULL, NULL, k, NULL));
    errs("md");
    EVP_MD_CTX_free(m);
}

static void section_mldsa(void)
{
    static const char *names[] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", NULL};

    printf("== ml-dsa\n");
    for (int i = 0; names[i] != NULL; i++) {
        EVP_PKEY *k = from_seed(names[i], 32), *pub, *bad;
        unsigned char raw[5000];
        size_t rl = sizeof(raw);

        info(names[i], k);
        public_digest(k);
        keygen_seed(names[i], 32, k);
        EVP_PKEY_get_raw_public_key(k, raw, &rl);
        pub = EVP_PKEY_new_raw_public_key_ex(NULL, names[i], NULL, raw, rl);
        printf("  raw import eq=%d\n", EVP_PKEY_eq(pub, k));
        sign_det(k, pub, NULL);
        sign_det(k, pub, "context");
        bad = EVP_PKEY_new_raw_private_key_ex(NULL, names[i], NULL, SEED, 32);
        printf("  raw priv seed-sized=%p\n", (void *)bad);
        errs("rawpriv");
        EVP_PKEY_free(pub);
        EVP_PKEY_free(k);
    }
}

static void section_slhdsa(void)
{
    static const char *names[] = {"SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHA2-192f",
                                  "SLH-DSA-SHAKE-256f", NULL};
    static const size_t n[] = {16, 16, 24, 32};

    printf("== slh-dsa\n");
    for (int i = 0; names[i] != NULL; i++) {
        /* Deterministic generation: seed SK.seed ‖ SK.prf ‖ PK.seed
         * (3n bytes) passed to the generation context. */
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, names[i], NULL);
        EVP_PKEY *k = NULL, *pub;
        OSSL_PARAM p[2];
        unsigned char raw[200];
        size_t rl = sizeof(raw);

        p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, SEED, 3 * n[i]);
        p[1] = OSSL_PARAM_construct_end();
        EVP_PKEY_keygen_init(c);
        printf("%s set seed=%d", names[i], EVP_PKEY_CTX_set_params(c, p));
        printf(" generate=%d\n", EVP_PKEY_generate(c, &k));
        errs("seed");
        EVP_PKEY_CTX_free(c);
        info(names[i], k);
        public_digest(k);
        EVP_PKEY_get_raw_public_key(k, raw, &rl);
        pub = EVP_PKEY_new_raw_public_key_ex(NULL, names[i], NULL, raw, rl);
        sign_det(k, pub, NULL);
        EVP_PKEY_free(pub);
        EVP_PKEY_free(k);
    }
}

static void section_hybrid(void)
{
    static const char *names[] = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
                                  "X448MLKEM1024", NULL};

    printf("== hybrid\n");
    for (int i = 0; names[i] != NULL; i++) {
        EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, names[i]);
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
        unsigned char ct[2000], ss[128], ss2[128];
        size_t cl = 0, sl = 0, sl2;

        info(names[i], k);
        printf("  encaps init=%d", EVP_PKEY_encapsulate_init(c, NULL));
        printf(" size=%d", EVP_PKEY_encapsulate(c, NULL, &cl, NULL, &sl));
        printf(" %zu %zu", cl, sl);
        cl = sizeof(ct);
        sl = sizeof(ss);
        printf(" encaps=%d %zu %zu\n", EVP_PKEY_encapsulate(c, ct, &cl, ss, &sl), cl, sl);
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new(k, NULL);
        EVP_PKEY_decapsulate_init(c, NULL);
        sl2 = sizeof(ss2);
        printf("  decaps=%d same=%d\n", EVP_PKEY_decapsulate(c, ss2, &sl2, ct, cl),
               sl2 == sl && memcmp(ss, ss2, sl) == 0);
        EVP_PKEY_CTX_free(c);
        EVP_PKEY_free(k);
    }
}

int main(void)
{
    for (int i = 0; i < 128; i++)
        SEED[i] = (unsigned char)(i * 29 + 11);
    section_mlkem();
    section_mldsa();
    section_slhdsa();
    section_hybrid();
    return 0;
}
