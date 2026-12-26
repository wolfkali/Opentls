/*
 * decisions.md §1.36: algorithms OpenSSL 4.0 has no provider for, reached
 * only through OpenSSL's generic by-name EVP_PKEY functions (no new
 * symbol). OpenTLS only (`policy_` program, output compared with the
 * `.expected` file): the system OpenSSL 4.0 has none of these types (its
 * LMS is disabled at compile time), so there is no differential oracle.
 *
 * - HQC-1/3/5 and Classic McEliece: EVP_PKEY_generate, raw keys,
 *   EVP_PKEY_encapsulate / decapsulate round trips;
 * - FN-DSA-512/1024 and composite ML-DSA: EVP_DigestSign / EVP_DigestVerify
 *   with a null digest, context string (composite only);
 * - LMS (HSS public key, RFC 9858 Appendix A vectors read from the source
 *   tree), as OpenSSL's verification-only LMS type: EVP_PKEY_fromdata with
 *   "encoded-pub-key", EVP_DigestVerify; signing and key generation refused;
 * - aliases (HQC-128, falcon512, oqs-provider composite names, HSS...).
 *
 * Randomised values (keys, ciphertexts, signatures) are never printed: only
 * sizes, names and results.
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void errs(const char *tag)
{
    printf("[%s] errors=%s\n", tag, ERR_peek_error() != 0 ? "yes" : "no");
    ERR_clear_error();
}

static EVP_PKEY *gen(const char *name)
{
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);

    if (c == NULL || EVP_PKEY_keygen_init(c) != 1 || EVP_PKEY_generate(c, &k) != 1) {
        EVP_PKEY_CTX_free(c);
        return NULL;
    }
    EVP_PKEY_CTX_free(c);
    return k;
}

static void info(const char *tag, const EVP_PKEY *k)
{
    size_t pl = 0, sl = 0;
    int pr = EVP_PKEY_get_raw_public_key(k, NULL, &pl);
    int sr = EVP_PKEY_get_raw_private_key(k, NULL, &sl);

    printf("%s: name=%s id=%d bits=%d sec=%d size=%d pub=%d/%zu priv=%d/%zu\n", tag,
           EVP_PKEY_get0_type_name(k), EVP_PKEY_get_id(k), EVP_PKEY_get_bits(k),
           EVP_PKEY_get_security_bits(k), EVP_PKEY_get_size(k), pr, pl, sr, sl);
}

static void kem(const char *name)
{
    EVP_PKEY *k = gen(name), *pub = NULL;
    unsigned char *raw = NULL, *ct = NULL, ss[64], ss2[64];
    size_t rl = 0, cl = 0, sl = sizeof(ss), sl2 = sizeof(ss2);
    EVP_PKEY_CTX *c;

    if (k == NULL) {
        printf("%s: generate failed\n", name);
        errs(name);
        return;
    }
    info(name, k);
    EVP_PKEY_get_raw_public_key(k, NULL, &rl);
    raw = malloc(rl);
    EVP_PKEY_get_raw_public_key(k, raw, &rl);
    pub = EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, raw, rl);
    printf("  raw public import=%s eq=%d\n", pub ? "ok" : "NULL", EVP_PKEY_eq(pub, k));
    c = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL);
    printf("  encapsulate_init=%d", EVP_PKEY_encapsulate_init(c, NULL));
    printf(" sizes=%d", EVP_PKEY_encapsulate(c, NULL, &cl, NULL, &sl));
    printf(" ct=%zu ss=%zu", cl, sl);
    ct = malloc(cl);
    printf(" encapsulate=%d\n", EVP_PKEY_encapsulate(c, ct, &cl, ss, &sl));
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    printf("  decapsulate_init=%d", EVP_PKEY_decapsulate_init(c, NULL));
    printf(" decapsulate=%d", EVP_PKEY_decapsulate(c, ss2, &sl2, ct, cl));
    printf(" same=%d", sl2 == sl && memcmp(ss, ss2, sl) == 0);
    printf(" short ct=%d\n", EVP_PKEY_decapsulate(c, ss2, &sl2, ct, cl - 1));
    EVP_PKEY_CTX_free(c);
    errs(name);
    free(ct);
    free(raw);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(k);
}

static int sign(EVP_PKEY *k, const unsigned char *m, size_t ml, const char *ctx,
                unsigned char **sig, size_t *sl)
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    OSSL_PARAM p[2] = {OSSL_PARAM_END, OSSL_PARAM_END};
    int r;

    if (ctx != NULL)
        p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                 (void *)ctx, strlen(ctx));
    r = EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, k, ctx ? p : NULL);
    if (r == 1)
        r = EVP_DigestSign(md, NULL, sl, m, ml);
    if (r == 1) {
        *sig = malloc(*sl);
        r = EVP_DigestSign(md, *sig, sl, m, ml);
    }
    EVP_MD_CTX_free(md);
    return r;
}

static int verify(EVP_PKEY *k, const unsigned char *m, size_t ml, const char *ctx,
                  const unsigned char *sig, size_t sl)
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    OSSL_PARAM p[2] = {OSSL_PARAM_END, OSSL_PARAM_END};
    int r;

    if (ctx != NULL)
        p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                 (void *)ctx, strlen(ctx));
    r = EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, k, ctx ? p : NULL);
    if (r == 1)
        r = EVP_DigestVerify(md, sig, sl, m, ml);
    else
        r = -9;
    EVP_MD_CTX_free(md);
    return r;
}

static void sig(const char *name, int with_ctx)
{
    static const unsigned char m[] = "to be signed";
    EVP_PKEY *k = gen(name);
    unsigned char *s = NULL, *s2 = NULL;
    size_t sl = 0, sl2 = 0;

    if (k == NULL) {
        printf("%s: generate failed\n", name);
        errs(name);
        return;
    }
    info(name, k);
    printf("  sign=%d", sign(k, m, sizeof(m) - 1, NULL, &s, &sl));
    printf(" within size=%d", sl <= (size_t)EVP_PKEY_get_size(k));
    printf(" verify=%d", verify(k, m, sizeof(m) - 1, NULL, s, sl));
    printf(" other msg=%d", verify(k, m, sizeof(m) - 2, NULL, s, sl));
    printf(" sign ctx=%d", sign(k, m, sizeof(m) - 1, "ctx", &s2, &sl2));
    if (with_ctx)
        printf(" verify ctx=%d", verify(k, m, sizeof(m) - 1, "ctx", s2, sl2));
    printf("\n");
    errs(name);
    free(s);
    free(s2);
    EVP_PKEY_free(k);
}

static unsigned char *unhex(const char *h, size_t *n)
{
    size_t l = strspn(h, "0123456789abcdefABCDEF") / 2;
    unsigned char *b = malloc(l ? l : 1);

    for (size_t i = 0; i < l; i++)
        sscanf(h + 2 * i, "%2hhx", &b[i]);
    *n = l;
    return b;
}

static void lms(void)
{
    FILE *f = fopen("crates/crypto-core/tests/data/hbs/rfc9858-appendix-a.txt", "r");
    static char line[65536];
    unsigned char *pk = NULL, *msg = NULL, *sg = NULL;
    size_t pl = 0, ml = 0, sl = 0;
    int n = 0;

    if (f == NULL) {
        printf("LMS: vectors not found (run from the source root)\n");
        return;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        if (strncmp(line, "pk = ", 5) == 0)
            pk = unhex(line + 5, &pl);
        else if (strncmp(line, "msg = ", 6) == 0)
            msg = unhex(line + 6, &ml);
        else if (strncmp(line, "sig = ", 6) == 0) {
            EVP_PKEY *k = NULL;
            EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "LMS", NULL);
            OSSL_PARAM p[2] = {OSSL_PARAM_END, OSSL_PARAM_END};
            unsigned char *s2 = NULL;
            size_t s2l = 0;

            sg = unhex(line + 6, &sl);
            p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pk, pl);
            printf("LMS A.%d: fromdata_init=%d", ++n, EVP_PKEY_fromdata_init(c));
            printf(" fromdata=%d", EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, p));
            printf(" name=%s", k ? EVP_PKEY_get0_type_name(k) : "-");
            printf(" verify=%d", verify(k, msg, ml, NULL, sg, sl));
            sg[sl - 1] ^= 1;
            printf(" tampered=%d", verify(k, msg, ml, NULL, sg, sl));
            printf(" sign=%d\n", sign(k, msg, ml, NULL, &s2, &s2l));
            errs("LMS");
            free(s2);
            EVP_PKEY_free(k);
            EVP_PKEY_CTX_free(c);
            free(pk);
            free(msg);
            free(sg);
            pk = msg = sg = NULL;
        }
    }
    fclose(f);
    /* Same key through EVP_PKEY_new_raw_public_key_ex (the "pub" parameter). */
    {
        EVP_PKEY *k = gen("LMS");
        unsigned char z[48] = {0};

        printf("LMS generate=%s\n", k ? "key" : "NULL");
        errs("LMS generate");
        k = EVP_PKEY_new_raw_private_key_ex(NULL, "LMS", NULL, z, sizeof(z));
        printf("LMS raw private import=%s\n", k ? "key" : "NULL");
        errs("LMS private");
    }
}

static void names(void)
{
    static const char *const list[] = {
        "HQC-128", "hqc192", "Classic-McEliece-460896f", "falcon512", "Falcon-1024",
        "id-MLDSA65-Ed25519-SHA512", "1.3.6.1.5.5.7.6.40", "mldsa44_p256", "HSS",
        "id-alg-hss-lms-hashsig", "XMSS", "XMSS-MT", "MLDSA87-ECDSA-P521-SHA512",
        "MLDSA65-ECDSA-brainpoolP256r1-SHA512", "HQC-7",
    };

    for (size_t i = 0; i < sizeof(list) / sizeof(list[0]); i++) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, list[i], NULL);

        printf("name %s: ctx=%s\n", list[i], c ? "ok" : "NULL");
        errs(list[i]);
        EVP_PKEY_CTX_free(c);
    }
}

int main(void)
{
    printf("== KEM\n");
    kem("HQC-1");
    kem("HQC-3");
    kem("HQC-5");
    kem("mceliece348864f");
    printf("== signatures\n");
    sig("FN-DSA-512", 0);
    sig("FN-DSA-1024", 0);
    sig("MLDSA44-Ed25519-SHA512", 1);
    sig("MLDSA65-ECDSA-P256-SHA512", 1);
    sig("MLDSA87-Ed448-SHAKE256", 1);
    printf("== LMS\n");
    lms();
    printf("== names\n");
    names();
    return 0;
}
