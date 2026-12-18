/*
 * Differential test of compat-openssl batch 8b (X509_REQ certificate
 * requests): same binary run with the OpenSSL 4.0 libcrypto and with
 * OpenTLS's, outputs compared.
 *
 * Covers: X509_REQ_new, version, subject, public key, requested
 * extensions (X509_REQ_add_extensions / get_extensions, X509V3 context
 * on a request), signing (X509_REQ_sign, X509_REQ_sign_ctx),
 * verification, DER / PEM reading and writing, printing,
 * X509_to_X509_REQ.
 *
 * Public test keys: Ed25519 from vector 1 of RFC 8032 §7.1 and
 * "testRSA2048" from RFC 9500 (deterministic signatures: requests
 * compared byte for byte).
 */
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <string.h>

static void errs(const char *tag)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
}

/* First error only (failed decodings). */
static void first(const char *tag)
{
    const char *data;
    int flags;
    unsigned long e = ERR_peek_error_data(&data, &flags);
    char buf[256];

    printf("[%s]", tag);
    if (e != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
    ERR_clear_error();
}

static void hex(const unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
}

static void print_bio(BIO *b)
{
    char *p;
    long n = BIO_get_mem_data(b, &p);

    printf("%.*s", (int)n, p);
    (void)BIO_reset(b);
}

static const unsigned char ED_SEED[32] = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba,
    0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70,
    0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};

static const char *RSA_N =
    "B0F9E81943A7AE9892AADE17CA7C40F8744FED2F8148E6C8EAA27B7D001548FB"
    "5192AB28B56C5060B118CCD131E594874C6CA989B56C27296F09FB93A034DF32"
    "E97C6FF0998CFD8E6F42DDA58ACD1FA97986F144F3D154D67650175E6854B3A9"
    "52003BC06887B8455AC2B19F7B2F76504EBC98EC945571B07892150DDC6A74CA"
    "0FBCD35497CE81534DAF9418844B13AEA31F9D5A6B9557BBDF619EFD4E887F2D"
    "42B8DD8BC987EAE1BF89CAB85EE21E356305DF6C07A8838E3EF41C595DCCE43D"
    "AFC49123EF4D8ABBA93D3905E4028D7BA91484A27596E07B4B6ED992F077B524"
    "D3DCFE7DDD5549BE7CCE8DA035CFA0B3FB8F9E46F732B2A86B460165C08F5313";
static const char *RSA_D =
    "41188B20CFDBDBC2CF1FFE752DCBAA723906352E2615D49DCE80597FCF0A0540"
    "3BEF00FA065182F72DECFB596F4B0CE8FF5970BAF07A89A519ECC816B2F4FFAC"
    "5069AF1B06BFEF7BF6BCD79E4E81C8C5A3A7D9130DC3CFBADAE5F6D288F9AEE3"
    "F6FF92FAE0F81AF597BEC96AE9FAB9402CD5FE41F705BEBDB47BB736D3FE6C5A"
    "51E0E20732A97B5E46C1CBDB26D74854C6B6604AED463735FF9076046557CAF9"
    "49BF448895C20432C1E09C014EA75660434F1A0F3BE294BABC5D530E6A10213F"
    "53B60375FC84A7573F2AF1215584F5B4BDA6D4E8F9E17A78D97E77B86DA4A184"
    "6475318A7A10A561014EFFA23A81EC56E9E4109DEF8CB3F797223F7D8D0D4351";
static const char *RSA_P =
    "DD105702382F232B3681F53791E22617C7BF4E9ACB81ED48DAF6D6995DA3EAB6"
    "42839AFF012D2EA628B90AF279FD3E6F7C93CD80F072F01FF2443B3EE8F24ED4"
    "69A79613A41BD24020F92FD11059BD1D0F301B5BA7A9D3637CA8D65C1A981541"
    "7D8EAB734B0B4F3A2C661D9A1A82F3AC734C40530669AB8E473045A58E65539D";
static const char *RSA_Q =
    "CCF1E5BB90C8E9781EA75BEBF10BC252E11EB023A0260F1887552A56863F4A64"
    "21E8C600BF523D6CB1B0ADBDD65BFEE4A88A037E3D1A415E5BB95648DA5A0CA2"
    "6B54F4A63948522C3D5F89B94A72EFFF95134D5940CE45758F30898090895658"
    "8EEF575B3E4BC4C368CFE813EE9C252C2B02E0DF91F1AA01938D38685D60BA6F";
static const char *RSA_DP =
    "9ED54EAED98F84C557B4A86BF4F578493DCBC6BE91DA189370404A9087276F4C"
    "E51D8A100ED857DC2B0649474F3F15CD24C54DB287110E56E5CB008682F9168A"
    "A81F31458B7431ECC1C44906FDA87CA894710C371E9076C1D49FBAE51276934F"
    "2AD787789F42D0FA0B4C939855D4212096F70280A4EAE7C8A27D9C8D0772E65";
static const char *RSA_DQ =
    "8CB6857A7BD5465F80047E9B87BC002731840581E0626139012A5B505F0A3384"
    "7EB7B8C3289949AD486F3B4B3D539AB5DA763021CBC82C1BA234A5668DED0801"
    "B859F343F1CE9304E6FAA2B002CAD9B78CDE5CDC2C1FB4171C42421670A6AB0F"
    "50CC4A194EB36D1C91E935BA01B959D8728B9E64426B3FC3A7506DEB5239A8A7";
static const char *RSA_QINV =
    "A81D8A618314A803AF61C06711F2C39B266FF414D53476D1DA52A4318AAFE4B9"
    "6F0DA07155F8A5134DAB88EE29E8168076FCD78CA791AC63442A81CD0693927D"
    "808E335E8D8CBF2121907509A57759B4F9A18FA3A7B333779EDDE7A459384F84"
    "44ADAECFFEC95FD552B0CFCB6C7F692626DDE1EF268A40D2F67B5C8AA387FF7";

static OSSL_PARAM bn_param(const char *key, const char *h, unsigned char *buf)
{
    BIGNUM *b = NULL;
    int n;

    BN_hex2bn(&b, h);
    n = BN_num_bytes(b);
    BN_bn2nativepad(b, buf, n);
    BN_free(b);
    return OSSL_PARAM_construct_BN(key, buf, (size_t)n);
}

static EVP_PKEY *rsa_key(void)
{
    static unsigned char bufs[8][300];
    OSSL_PARAM p[9];
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY *k = NULL;
    int n = 0;

    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_N, RSA_N, bufs[0]);
    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_E, "10001", bufs[1]);
    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_D, RSA_D, bufs[2]);
    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_FACTOR1, RSA_P, bufs[3]);
    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_FACTOR2, RSA_Q, bufs[4]);
    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT1, RSA_DP, bufs[5]);
    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT2, RSA_DQ, bufs[6]);
    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, RSA_QINV, bufs[7]);
    p[n] = OSSL_PARAM_construct_end();
    EVP_PKEY_fromdata_init(c);
    if (EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p) != 1)
        printf("fromdata failed\n");
    EVP_PKEY_CTX_free(c);
    return k;
}

static EVP_PKEY *public_of(EVP_PKEY *k)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    int n = i2d_PUBKEY(k, &der);
    EVP_PKEY *pub;

    p = der;
    pub = d2i_PUBKEY(NULL, &p, n);
    OPENSSL_free(der);
    return pub;
}

static void show_req(const char *tag, X509_REQ *r, BIO *b, int full)
{
    unsigned char *der = NULL;
    int n;

    printf("-- %s\n", tag);
    n = i2d_X509_REQ(r, &der);
    printf("i2d=%d\n", n);
    if (n > 0 && full) {
        hex(der, (size_t)n);
        printf("\n");
    }
    OPENSSL_free(der);
    errs("i2d");
    printf("version=%ld sig_nid=%d subject_count=%d\n", X509_REQ_get_version(r),
        X509_REQ_get_signature_nid(r), X509_NAME_entry_count(X509_REQ_get_subject_name(r)));
    if (full) {
        printf("print=%d\n", X509_REQ_print_ex(b, r, XN_FLAG_ONELINE, 0));
        print_bio(b);
        printf("print(compat)=%d\n", X509_REQ_print(b, r));
        print_bio(b);
    }
    errs("show");
}

static void show_exts(X509_REQ *r)
{
    STACK_OF(X509_EXTENSION) *exts = X509_REQ_get_extensions(r);
    int n = sk_X509_EXTENSION_num(exts);

    printf("extensions=%d:", n);
    for (int i = 0; i < n; i++) {
        X509_EXTENSION *e = sk_X509_EXTENSION_value(exts, i);
        const ASN1_OCTET_STRING *v = X509_EXTENSION_get_data(e);

        printf(" %s/%d/", OBJ_nid2sn(OBJ_obj2nid(X509_EXTENSION_get_object(e))),
            X509_EXTENSION_get_critical(e));
        hex(ASN1_STRING_get0_data(v), (size_t)ASN1_STRING_length(v));
    }
    printf("\n");
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    errs("exts");
}

static X509_EXTENSION *conf(X509V3_CTX *ctx, int nid, const char *v)
{
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, ctx, nid, v);

    printf("conf(%s,%s)=%s", OBJ_nid2sn(nid), v, e != NULL ? "ok" : "NULL");
    errs("");
    return e;
}

int main(void)
{
    BIO *b = BIO_new(BIO_s_mem());
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, ED_SEED, 32);
    EVP_PKEY *rsa = rsa_key(), *pub, *k;
    X509_REQ *r = X509_REQ_new(), *r2;
    X509_NAME *n = X509_NAME_new();
    X509V3_CTX ctx;
    STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
    EVP_MD_CTX *mctx;
    unsigned char *der = NULL;
    const unsigned char *p;
    int len;
    X509 *x;

    printf("== X509_REQ_new\n");
    printf("version=%ld count=%d\n", X509_REQ_get_version(r),
        X509_NAME_entry_count(X509_REQ_get_subject_name(r)));
    printf("get0_pubkey=%p\n", (void *)X509_REQ_get0_pubkey(r));
    errs("pubkey");
    show_req("empty", r, b, 0);
    show_exts(r);

    printf("== build\n");
    printf("set_version(0)=%d", X509_REQ_set_version(r, X509_REQ_VERSION_1));
    errs("");
    printf("set_version(2)=%d", X509_REQ_set_version(r, 2));
    errs("");
    X509_NAME_add_entry_by_txt(n, "C", MBSTRING_ASC, (const unsigned char *)"FR", -1, -1, 0);
    X509_NAME_add_entry_by_txt(n, "O", MBSTRING_ASC, (const unsigned char *)"OpenTLS Test", -1, -1, 0);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"req.example", -1, -1, 0);
    X509_NAME_add_entry_by_txt(n, "emailAddress", MBSTRING_ASC,
        (const unsigned char *)"admin@req.example", -1, -1, 0);
    printf("set_subject=%d\n", X509_REQ_set_subject_name(r, n));
    X509_NAME_free(n);
    printf("set_pubkey=%d\n", X509_REQ_set_pubkey(r, ed));
    X509V3_set_ctx(&ctx, NULL, NULL, r, NULL, 0);
    sk_X509_EXTENSION_push(exts, conf(&ctx, NID_subject_alt_name, "DNS:req.example,email:copy"));
    sk_X509_EXTENSION_push(exts, conf(&ctx, NID_key_usage, "critical,digitalSignature"));
    sk_X509_EXTENSION_push(exts, conf(&ctx, NID_basic_constraints, "CA:FALSE"));
    printf("add_extensions=%d\n", X509_REQ_add_extensions(r, exts));
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    show_exts(r);
    /* Replacement of a requested extension, addition of another. */
    exts = sk_X509_EXTENSION_new_null();
    sk_X509_EXTENSION_push(exts, conf(&ctx, NID_key_usage, "critical,digitalSignature,keyAgreement"));
    sk_X509_EXTENSION_push(exts, conf(&ctx, NID_ext_key_usage, "clientAuth"));
    printf("add_extensions=%d\n", X509_REQ_add_extensions(r, exts));
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    exts = sk_X509_EXTENSION_new_null();
    printf("add_extensions(empty)=%d\n", X509_REQ_add_extensions(r, exts));
    sk_X509_EXTENSION_free(exts);
    show_exts(r);
    show_req("unsigned", r, b, 0);

    printf("sign=%d\n", X509_REQ_sign(r, ed, NULL));
    errs("sign");
    show_req("ed25519", r, b, 1);
    printf("verify(ed)=%d\n", X509_REQ_verify(r, ed));
    errs("verify");
    printf("verify(rsa)=%d\n", X509_REQ_verify(r, rsa));
    first("verify");
    printf("check_private_key(ed)=%d\n", X509_REQ_check_private_key(r, ed));
    errs("check");
    printf("check_private_key(rsa)=%d\n", X509_REQ_check_private_key(r, rsa));
    errs("check");
    k = X509_REQ_get_pubkey(r);
    printf("get_pubkey eq=%d\n", EVP_PKEY_eq(k, ed));
    EVP_PKEY_free(k);
    printf("get0_pubkey eq=%d\n", EVP_PKEY_eq(X509_REQ_get0_pubkey(r), ed));

    printf("== DER / PEM\n");
    len = i2d_X509_REQ(r, &der);
    p = der;
    r2 = d2i_X509_REQ(NULL, &p, len);
    printf("d2i consumed=%d\n", (int)(p - der));
    show_req("d2i", r2, b, 0);
    show_exts(r2);
    printf("verify=%d\n", X509_REQ_verify(r2, ed));
    X509_REQ_free(r2);
    printf("PEM_write=%d\n", PEM_write_bio_X509_REQ(b, r));
    r2 = PEM_read_bio_X509_REQ(b, NULL, NULL, NULL);
    printf("PEM_read=%d\n", r2 != NULL);
    X509_REQ_free(r2);
    (void)BIO_reset(b);
    printf("PEM_write_NEW=%d\n", PEM_write_bio_X509_REQ_NEW(b, r));
    print_bio(b);
    printf("i2d_bio=%d\n", i2d_X509_REQ_bio(b, r));
    r2 = d2i_X509_REQ_bio(b, NULL);
    printf("d2i_bio=%d\n", r2 != NULL);
    r2 = X509_REQ_dup(r2 != NULL ? r2 : r);
    printf("dup verify=%d\n", X509_REQ_verify(r2, ed));
    X509_REQ_free(r2);
    p = der + 1;
    printf("d2i(garbage)=%p\n", (void *)d2i_X509_REQ(NULL, &p, len - 1));
    first("d2i");
    OPENSSL_free(der);
    (void)BIO_reset(b);
    BIO_puts(b, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    printf("PEM_read(cert)=%p\n", (void *)PEM_read_bio_X509_REQ(b, NULL, NULL, NULL));
    first("pem");
    (void)BIO_reset(b);

    printf("== RSA\n");
    printf("set_pubkey=%d\n", X509_REQ_set_pubkey(r, rsa));
    printf("sign(sha256)=%d\n", X509_REQ_sign(r, rsa, EVP_sha256()));
    show_req("rsa-sha256", r, b, 1);
    printf("verify(rsa)=%d\n", X509_REQ_verify(r, rsa));
    mctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(mctx, NULL, EVP_sha512(), NULL, rsa);
    printf("sign_ctx(sha512)=%d\n", X509_REQ_sign_ctx(r, mctx));
    EVP_MD_CTX_free(mctx);
    show_req("rsa-sha512", r, b, 0);
    printf("verify(rsa)=%d\n", X509_REQ_verify(r, rsa));
    printf("sign(ed,sha256)=%d\n", X509_REQ_sign(r, ed, EVP_sha256()));
    errs("sign");
    pub = public_of(rsa);
    printf("sign(pub)=%d\n", X509_REQ_sign(r, pub, NULL));
    errs("sign");
    EVP_PKEY_free(pub);

    printf("== X509_to_X509_REQ\n");
    x = X509_new();
    n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"from.cert", -1, -1, 0);
    X509_set_subject_name(x, n);
    X509_set_issuer_name(x, n);
    X509_NAME_free(n);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 5);
    ASN1_TIME_set_string(X509_getm_notBefore(x), "20260101000000Z");
    ASN1_TIME_set_string(X509_getm_notAfter(x), "20270101000000Z");
    X509_set_pubkey(x, ed);
    X509_sign(x, ed, NULL);
    r2 = X509_to_X509_REQ(x, ed, NULL);
    show_req("to_req", r2, b, 1);
    X509_REQ_free(r2);
    r2 = X509_to_X509_REQ(x, NULL, NULL);
    show_req("to_req(unsigned)", r2, b, 0);
    X509_REQ_free(r2);
    X509_free(x);

    X509_REQ_free(r);
    X509_REQ_free(NULL);
    EVP_PKEY_free(ed);
    EVP_PKEY_free(rsa);
    BIO_free(b);
    return 0;
}
