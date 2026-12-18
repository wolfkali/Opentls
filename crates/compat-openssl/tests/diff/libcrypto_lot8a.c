/*
 * Differential test of compat-openssl batch 8a (construction and signing of
 * certificates): same binary run with the OpenSSL 4.0 libcrypto and
 * with OpenTLS's, outputs compared.
 *
 * Covers: modifiable ASN1_INTEGER / ASN1_STRING / ASN1_TIME, distinguished
 * names built attribute by attribute, X509_new + X509_set_*,
 * extensions described by text (X509V3_EXT_conf_nid / nconf), X509_sign
 * and X509_sign_ctx.
 *
 * Public test keys: Ed25519 from vector 1 of RFC 8032 §7.1,
 * "testRSA2048" and "testECCP256" from RFC 9500. Ed25519 and RSA PKCS#1
 * v1.5 are deterministic: the signed certificates are compared byte for
 * byte; ECDSA and PSS are randomised: only their verifications and
 * headers are compared.
 *
 * Intended deviation not tested here (see policy_lot8a.c):
 * `subjectKeyIdentifier = hash` (truncated SHA-256, RFC 7093, instead of
 * SHA-1).
 */
#include <openssl/asn1.h>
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
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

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

static void string(const char *tag, const ASN1_STRING *s)
{
    if (s == NULL) {
        printf("%s=NULL\n", tag);
        return;
    }
    printf("%s type=%d len=%d data=", tag, ASN1_STRING_type(s), ASN1_STRING_length(s));
    hex(ASN1_STRING_get0_data(s), (size_t)ASN1_STRING_length(s));
    printf("\n");
}

/* --- ASN1_INTEGER -------------------------------------------------------- */

static void integer(const char *tag, const ASN1_INTEGER *a)
{
    unsigned char *der = NULL;
    int n;
    int64_t v = 0;
    uint64_t u = 0;
    int r1, r2;

    string(tag, a);
    n = i2d_ASN1_INTEGER(a, &der);
    printf("  i2d=%d ", n);
    if (n > 0)
        hex(der, (size_t)n);
    OPENSSL_free(der);
    printf(" get=%ld", ASN1_INTEGER_get(a));
    r1 = ASN1_INTEGER_get_int64(&v, a);
    printf(" int64=%d:%lld", r1, (long long)v);
    errs("");
    r2 = ASN1_INTEGER_get_uint64(&u, a);
    printf("  uint64=%d:%llu", r2, (unsigned long long)u);
    errs("");
}

static void test_integer(void)
{
    static const long vals[] = {0, 1, 127, 128, 255, 256, -1, -128, -129, 0x7fffffffffffffffL,
        -0x7fffffffffffffffL - 1};
    ASN1_INTEGER *a = ASN1_INTEGER_new(), *b, *c;
    BIGNUM *bn = NULL, *back;
    char tag[64], *h;

    printf("== ASN1_INTEGER\n");
    string("new", a);
    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
        snprintf(tag, sizeof(tag), "set(%ld)=%d", vals[i], ASN1_INTEGER_set(a, vals[i]));
        integer(tag, a);
    }
    printf("set_int64(min)=%d\n", ASN1_INTEGER_set_int64(a, INT64_MIN));
    integer("int64min", a);
    printf("set_uint64(max)=%d\n", ASN1_INTEGER_set_uint64(a, UINT64_MAX));
    integer("uint64max", a);
    b = ASN1_INTEGER_dup(a);
    integer("dup", b);
    printf("cmp(a,b)=%d\n", ASN1_INTEGER_cmp(a, b));
    ASN1_INTEGER_set(b, -5);
    c = ASN1_INTEGER_new();
    ASN1_INTEGER_set(c, 3);
    printf("cmp(-5,3)=%d cmp(3,-5)=%d cmp(max,3)=%d\n", ASN1_INTEGER_cmp(b, c),
        ASN1_INTEGER_cmp(c, b), ASN1_INTEGER_cmp(a, c) > 0);
    ASN1_INTEGER_set(c, -7);
    printf("cmp(-5,-7)=%d\n", ASN1_INTEGER_cmp(b, c) > 0);

    BN_hex2bn(&bn, "0123456789ABCDEF0123456789ABCDEF");
    ASN1_INTEGER_free(c);
    c = BN_to_ASN1_INTEGER(bn, NULL);
    integer("from_bn", c);
    back = ASN1_INTEGER_to_BN(c, NULL);
    h = BN_bn2hex(back);
    printf("to_bn=%s\n", h);
    OPENSSL_free(h);
    BN_free(back);
    BN_zero(bn);
    printf("BN_to_ASN1_INTEGER(0, c)=%d\n", BN_to_ASN1_INTEGER(bn, c) == c);
    integer("zero", c);
    BN_free(bn);
    ASN1_INTEGER_free(a);
    ASN1_INTEGER_free(b);
    ASN1_INTEGER_free(c);
    ASN1_INTEGER_free(NULL);
}

/* --- ASN1_STRING --------------------------------------------------------- */

static void test_string(void)
{
    ASN1_STRING *s = ASN1_STRING_new(), *t, *u;
    ASN1_OCTET_STRING *o = ASN1_OCTET_STRING_new();

    printf("== ASN1_STRING\n");
    string("new", s);
    printf("set=%d\n", ASN1_STRING_set(s, "abc", -1));
    string("abc", s);
    printf("set=%d\n", ASN1_STRING_set(s, "xy\0z", 4));
    string("xy0z", s);
    t = ASN1_STRING_type_new(V_ASN1_UTF8STRING);
    ASN1_STRING_set(t, "\xc3\xa9t\xc3\xa9", -1);
    string("utf8", t);
    u = ASN1_STRING_dup(t);
    string("dup", u);
    printf("cmp(t,u)=%d cmp(s,t)=%d\n", ASN1_STRING_cmp(t, u), ASN1_STRING_cmp(s, t) != 0);
    printf("copy=%d\n", ASN1_STRING_copy(u, s));
    string("copied", u);
    printf("oset=%d\n", ASN1_OCTET_STRING_set(o, (const unsigned char *)"\x01\x02\x03", 3));
    string("octet", o);
    printf("ocmp=%d\n", ASN1_OCTET_STRING_cmp(o, o));
    ASN1_STRING_free(s);
    ASN1_STRING_free(t);
    ASN1_STRING_free(u);
    ASN1_OCTET_STRING_free(o);
}

/* --- ASN1_TIME ----------------------------------------------------------- */

static void show_time(const char *tag, const ASN1_TIME *t, BIO *b)
{
    string(tag, t);
    if (t == NULL)
        return;
    printf("  check=%d print=%d:", ASN1_TIME_check(t), ASN1_TIME_print(b, t));
    print_bio(b);
    printf("\n");
}

static void test_time(BIO *b)
{
    static const time_t ts[] = {0, 1767225600, 2524608000LL, -1, 253402300799LL, -631152000LL,
        -631152001LL};
    static const char *strs[] = {"260101000000Z", "20260101000000Z", "20500101000000Z",
        "19491231235959Z", "490101000000Z", "2026010100Z", "20260230000000Z", "bogus",
        "20260101000000+0100", "260101000000"};
    ASN1_TIME *t = ASN1_TIME_new(), *u;
    time_t base = 1767225600; /* 2026-01-01 00:00:00 */
    char tag[64];
    int day, sec;

    printf("== ASN1_TIME\n");
    string("new", t);
    for (size_t i = 0; i < sizeof(ts) / sizeof(ts[0]); i++) {
        u = ASN1_TIME_set(NULL, ts[i]);
        snprintf(tag, sizeof(tag), "set(%lld)", (long long)ts[i]);
        show_time(tag, u, b);
        errs("");
        ASN1_TIME_free(u);
    }
    u = ASN1_TIME_set(t, base);
    printf("set(t) same=%d\n", u == t);
    u = ASN1_TIME_adj(t, base, 1, 3600);
    show_time("adj(+1d+1h)", u, b);
    u = ASN1_TIME_adj(t, base, -400, -1);
    show_time("adj(-400d-1s)", u, b);
    u = ASN1_TIME_adj(t, base, 9000, 0);
    show_time("adj(+9000d)", u, b);
    for (size_t i = 0; i < sizeof(strs) / sizeof(strs[0]); i++) {
        snprintf(tag, sizeof(tag), "set_string(%s)=%d", strs[i], ASN1_TIME_set_string(t, strs[i]));
        show_time(tag, t, b);
        errs("");
        snprintf(tag, sizeof(tag), "set_string_X509(%s)=%d", strs[i],
            ASN1_TIME_set_string_X509(t, strs[i]));
        show_time(tag, t, b);
        errs("");
    }
    printf("set_string(NULL,ok)=%d\n", ASN1_TIME_set_string(NULL, "20260101000000Z"));
    printf("set_string(NULL,bad)=%d\n", ASN1_TIME_set_string(NULL, "x"));
    errs("");

    u = ASN1_TIME_new();
    ASN1_TIME_set_string(t, "20260101000000Z");
    ASN1_TIME_set_string(u, "260102000000Z");
    printf("compare=%d %d %d\n", ASN1_TIME_compare(t, u), ASN1_TIME_compare(u, t),
        ASN1_TIME_compare(t, t));
    printf("cmp_time_t=%d %d %d\n", ASN1_TIME_cmp_time_t(t, base), ASN1_TIME_cmp_time_t(t, base + 1),
        ASN1_TIME_cmp_time_t(t, base - 1));
    printf("diff=%d", ASN1_TIME_diff(&day, &sec, t, u));
    printf(" %d %d\n", day, sec);
    ASN1_TIME_free(u);

    u = X509_time_adj_ex(t, 365, 10, &base);
    show_time("time_adj_ex", u, b);
    u = X509_time_adj_ex(NULL, -1, 0, &base);
    show_time("time_adj_ex(NULL)", u, b);
    ASN1_TIME_free(u);
    u = X509_time_adj(t, 86400 * 30, &base);
    show_time("time_adj", u, b);
    u = X509_gmtime_adj(t, 0);
    {
        ASN1_TIME *now = ASN1_TIME_set(NULL, time(NULL));
        ASN1_TIME_diff(&day, &sec, t, now);
        printf("gmtime_adj same=%d type=%d near=%d\n", u == t, ASN1_STRING_type(t),
            day == 0 && sec >= 0 && sec <= 2);
        ASN1_TIME_free(now);
    }
    ASN1_TIME_free(t);
    ASN1_TIME_free(NULL);
}

/* --- X509_NAME ----------------------------------------------------------- */

static void show_name(const char *tag, const X509_NAME *n, BIO *b)
{
    unsigned char *der = NULL;
    char buf[256];
    int len, cnt = X509_NAME_entry_count(n);

    printf("%s count=%d sets=", tag, cnt);
    for (int i = 0; i < cnt; i++)
        printf("%d,", X509_NAME_ENTRY_set(X509_NAME_get_entry(n, i)));
    printf(" oneline=%s\n", X509_NAME_oneline(n, buf, sizeof(buf)));
    X509_NAME_print_ex(b, n, 0, XN_FLAG_RFC2253);
    printf("  rfc2253=");
    print_bio(b);
    len = i2d_X509_NAME(n, &der);
    printf("\n  der=");
    if (len > 0)
        hex(der, (size_t)len);
    printf("\n");
    OPENSSL_free(der);
}

static X509_NAME *test_name(BIO *b)
{
    X509_NAME *n = X509_NAME_new(), *m;
    X509_NAME_ENTRY *e;
    ASN1_OBJECT *o;
    static const unsigned char bmp[] = {0x00, 'B', 0x00, 'm', 0x01, 0x00};

    printf("== X509_NAME\n");
    show_name("empty", n, b);
#define ADD(f, t, v, l, loc, set)                                                                \
    do {                                                                                         \
        int r_ = X509_NAME_add_entry_by_txt(n, f, t, (const unsigned char *)(v), l, loc, set);   \
        printf("add(%s,%d,%d,%d)=%d", f, t, loc, set, r_);                                       \
        errs("");                                                                                \
    } while (0)
    ADD("C", MBSTRING_ASC, "FR", -1, -1, 0);
    ADD("O", MBSTRING_UTF8, "Soci\xc3\xa9t\xc3\xa9 Exemple", -1, -1, 0);
    ADD("OU", MBSTRING_ASC, "Op\xe9rations", -1, -1, 0);
    ADD("OU", MBSTRING_ASC, "Web", -1, -1, -1);
    ADD("CN", MBSTRING_ASC, "www.example.com", -1, -1, 0);
    ADD("emailAddress", MBSTRING_ASC, "admin@example.com", -1, -1, 0);
    ADD("2.5.4.5", MBSTRING_ASC, "12345", -1, -1, 0);
    ADD("ST", MBSTRING_BMP, bmp, 6, -1, 0);
    ADD("L", V_ASN1_IA5STRING, "Paris", -1, -1, 0);
    ADD("dnQualifier", MBSTRING_ASC, "q", -1, 1, 0);
    ADD("title", MBSTRING_ASC, "t", 1, 2, 1);
    show_name("built", n, b);
    /* Refusals. */
    ADD("C", MBSTRING_ASC, "FRA", -1, -1, 0);
    ADD("C", MBSTRING_ASC, "F!", -1, -1, 0);
    ADD("CN", MBSTRING_ASC, "0123456789012345678901234567890123456789012345678901234567890123456789",
        -1, -1, 0);
    ADD("CN", MBSTRING_ASC, "", -1, -1, 0);
    ADD("XYZ", MBSTRING_ASC, "v", -1, -1, 0);
    ADD("emailAddress", MBSTRING_UTF8, "\xc3\xa9@example.com", -1, -1, 0);
    ADD("CN", MBSTRING_UTF8, "\xff\xfe", -1, -1, 0);
    ADD("CN", MBSTRING_BMP, "abc", 3, -1, 0);
    printf("by_NID=%d", X509_NAME_add_entry_by_NID(n, NID_pseudonym, MBSTRING_ASC,
                            (const unsigned char *)"nick", -1, -1, 0));
    errs("");
    printf("by_NID(bad)=%d", X509_NAME_add_entry_by_NID(n, 99999, MBSTRING_ASC,
                                 (const unsigned char *)"nick", -1, -1, 0));
    errs("");
    o = OBJ_txt2obj("1.2.3.4", 1);
    printf("by_OBJ=%d", X509_NAME_add_entry_by_OBJ(n, o, V_ASN1_UTF8STRING,
                            (const unsigned char *)"custom", -1, -1, 0));
    errs("");
    ASN1_OBJECT_free(o);
    show_name("more", n, b);

    e = X509_NAME_delete_entry(n, 3);
    printf("deleted=%s\n", e != NULL ? OBJ_nid2sn(OBJ_obj2nid(X509_NAME_ENTRY_get_object(e))) : "NULL");
    X509_NAME_ENTRY_free(e);
    e = X509_NAME_delete_entry(n, 0);
    X509_NAME_ENTRY_free(e);
    printf("delete(99)=%p\n", (void *)X509_NAME_delete_entry(n, 99));
    show_name("after_delete", n, b);

    e = X509_NAME_ENTRY_create_by_txt(NULL, "CN", MBSTRING_ASC, (const unsigned char *)"entry", -1);
    printf("entry set=%d", X509_NAME_ENTRY_set(e));
    string(" data", X509_NAME_ENTRY_get_data(e));
    printf("add_entry=%d\n", X509_NAME_add_entry(n, e, 0, 0));
    printf("set_data=%d\n", X509_NAME_ENTRY_set_data(e, MBSTRING_ASC, (const unsigned char *)"x", -1));
    string("entry2", X509_NAME_ENTRY_get_data(e));
    X509_NAME_ENTRY_free(e);
    e = X509_NAME_ENTRY_create_by_NID(NULL, NID_countryName, MBSTRING_ASC,
        (const unsigned char *)"USA", -1);
    printf("create(C=USA)=%p", (void *)e);
    errs("");
    show_name("final", n, b);

    m = X509_NAME_new();
    X509_NAME_add_entry_by_txt(m, "C", MBSTRING_ASC, (const unsigned char *)"FR", -1, -1, 0);
    X509_NAME_add_entry_by_txt(m, "O", MBSTRING_ASC, (const unsigned char *)"OpenTLS Test", -1, -1, 0);
    X509_NAME_add_entry_by_txt(m, "CN", MBSTRING_ASC, (const unsigned char *)"Test CA", -1, -1, 0);
    printf("cmp(n,m)=%d\n", X509_NAME_cmp(n, m) != 0);
    X509_NAME_free(n);
    return m;
}

/* --- keys ---------------------------------------------------------------- */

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
static const char *EC_D = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";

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

static EVP_PKEY *fromdata(const char *type, OSSL_PARAM *p, int sel)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    EVP_PKEY *k = NULL;

    EVP_PKEY_fromdata_init(c);
    if (EVP_PKEY_fromdata(c, &k, sel, p) != 1)
        printf("fromdata(%s) failed\n", type);
    EVP_PKEY_CTX_free(c);
    return k;
}

static EVP_PKEY *rsa_key(void)
{
    static unsigned char bufs[8][300];
    OSSL_PARAM p[9];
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
    return fromdata("RSA", p, EVP_PKEY_KEYPAIR);
}

static EVP_PKEY *ec_key(void)
{
    unsigned char buf[64];
    OSSL_PARAM p[3];

    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"P-256", 0);
    p[1] = bn_param(OSSL_PKEY_PARAM_PRIV_KEY, EC_D, buf);
    p[2] = OSSL_PARAM_construct_end();
    return fromdata("EC", p, EVP_PKEY_KEYPAIR);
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

/* --- X509 ---------------------------------------------------------------- */

static void show_cert(const char *tag, X509 *x, BIO *b, int full)
{
    unsigned char *der = NULL;
    int n;

    printf("-- %s\n", tag);
    n = i2d_X509(x, &der);
    printf("i2d=%d\n", n);
    if (n > 0 && full) {
        hex(der, (size_t)n);
        printf("\n");
    }
    OPENSSL_free(der);
    errs("i2d");
    printf("version=%ld sig_nid=%d ext_count=%d flags=%x ku=%x xku=%x ca=%d\n", X509_get_version(x),
        X509_get_signature_nid(x), X509_get_ext_count(x),
        X509_get_extension_flags(x) & ~0x100u, X509_get_key_usage(x),
        X509_get_extended_key_usage(x), X509_check_ca(x));
    if (full) {
        printf("print=%d\n", X509_print_ex(b, x, 0, 0));
        print_bio(b);
    }
    errs("show");
}

static X509_EXTENSION *conf(X509V3_CTX *ctx, int nid, const char *v)
{
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, ctx, nid, v);

    printf("conf(%s,%s)=%s", OBJ_nid2sn(nid), v, e != NULL ? "ok" : "NULL");
    if (e != NULL) {
        printf(" crit=%d ", X509_EXTENSION_get_critical(e));
        string("value", X509_EXTENSION_get_data(e));
    }
    errs("");
    return e;
}

static void add(X509 *x, X509_EXTENSION *e)
{
    if (e == NULL)
        return;
    printf("add_ext=%d\n", X509_add_ext(x, e, -1));
    X509_EXTENSION_free(e);
}

static void set_validity(X509 *x, const char *nb, const char *na)
{
    printf("validity=%d,%d\n", ASN1_TIME_set_string(X509_getm_notBefore(x), nb),
        ASN1_TIME_set_string(X509_getm_notAfter(x), na));
}

static X509 *test_new(BIO *b)
{
    X509 *x = X509_new();

    printf("== X509_new\n");
    printf("version=%ld serial=%ld ext_count=%d\n", X509_get_version(x),
        ASN1_INTEGER_get(X509_get0_serialNumber(x)), X509_get_ext_count(x));
    string("serial", X509_get0_serialNumber(x));
    string("notBefore", X509_get0_notBefore(x));
    printf("subject count=%d pubkey=%p\n", X509_NAME_entry_count(X509_get_subject_name(x)),
        (void *)X509_get0_pubkey(x));
    errs("new");
    (void)b;
    return x;
}

static X509 *make_ca(EVP_PKEY *ed, X509_NAME *name, BIO *b)
{
    X509 *x = X509_new();
    ASN1_INTEGER *serial = ASN1_INTEGER_new();
    X509V3_CTX ctx;

    printf("== CA Ed25519\n");
    printf("set_version(3)=%d", X509_set_version(x, 3));
    printf(" (-1)=%d", X509_set_version(x, -1));
    printf(" (2)=%d\n", X509_set_version(x, 2));
    printf("version=%ld\n", X509_get_version(x));
    ASN1_INTEGER_set(serial, 0x1001);
    printf("set_serial=%d\n", X509_set_serialNumber(x, serial));
    ASN1_INTEGER_free(serial);
    printf("serial=%ld\n", ASN1_INTEGER_get(X509_get0_serialNumber(x)));
    printf("names=%d,%d\n", X509_set_subject_name(x, name), X509_set_issuer_name(x, name));
    set_validity(x, "20260101000000Z", "20460101000000Z");
    printf("pubkey=%d\n", X509_set_pubkey(x, ed));
    X509V3_set_ctx(&ctx, x, x, NULL, NULL, 0);
    add(x, conf(&ctx, NID_basic_constraints, "critical,CA:TRUE,pathlen:1"));
    add(x, conf(&ctx, NID_key_usage, "critical,keyCertSign,cRLSign"));
    add(x, conf(&ctx, NID_subject_key_identifier, "01:02:03:04:05:06:07:08"));
    add(x, conf(&ctx, NID_authority_key_identifier, "keyid:always"));
    show_cert("before sign", x, b, 0);
    printf("sign=%d\n", X509_sign(x, ed, NULL));
    errs("sign");
    show_cert("signed", x, b, 1);
    printf("verify=%d self_signed=%d\n", X509_verify(x, ed), X509_self_signed(x, 1));
    errs("verify");
    return x;
}

static void make_leaf(X509 *ca, EVP_PKEY *ed, EVP_PKEY *rsa, EVP_PKEY *ec, BIO *b)
{
    X509 *x = X509_new();
    X509_NAME *n;
    X509V3_CTX ctx;
    X509_EXTENSION *e;
    ASN1_OCTET_STRING *os;
    ASN1_OBJECT *obj;
    EVP_MD_CTX *mctx;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *pub;
    int i;

    printf("== leaf RSA\n");
    X509_set_version(x, X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 0x7f);
    X509_set_issuer_name(x, X509_get_subject_name(ca));
    n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "C", MBSTRING_ASC, (const unsigned char *)"FR", -1, -1, 0);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"leaf.example", -1, -1, 0);
    X509_set_subject_name(x, n);
    X509_NAME_free(n);
    set_validity(x, "20260601000000Z", "20270601000000Z");
    printf("set1=%d\n", X509_set1_notBefore(x, X509_get0_notBefore(ca)));
    X509_set_pubkey(x, rsa);
    X509V3_set_ctx(&ctx, ca, x, NULL, NULL, 0);
    add(x, conf(&ctx, NID_basic_constraints, "CA:FALSE"));
    add(x, conf(&ctx, NID_key_usage, "critical,digitalSignature,keyEncipherment"));
    add(x, conf(&ctx, NID_ext_key_usage, "serverAuth,clientAuth"));
    add(x, conf(&ctx, NID_subject_alt_name, "DNS:leaf.example,DNS:*.leaf.example,IP:192.0.2.1,email:a@leaf.example"));
    add(x, conf(&ctx, NID_authority_key_identifier, "keyid,issuer"));
    add(x, conf(&ctx, NID_crl_distribution_points, "URI:http://crl.example/ca.crl"));
    add(x, conf(&ctx, NID_info_access, "OCSP;URI:http://ocsp.example"));
    add(x, conf(&ctx, NID_certificate_policies, "2.23.140.1.2.1"));
    e = X509V3_EXT_nconf(NULL, &ctx, "nsComment", "OpenTLS test");
    printf("nconf=%s", e != NULL ? "ok" : "NULL");
    errs("");
    add(x, e);
    e = X509V3_EXT_nconf_nid(NULL, &ctx, NID_netscape_cert_type, "server");
    add(x, e);
    /* Refusals and errors. */
    conf(&ctx, NID_basic_constraints, "CA:MAYBE");
    conf(&ctx, NID_key_usage, "fly");
    conf(&ctx, NID_subject_alt_name, "FOO:bar");
    conf(&ctx, NID_commonName, "x");
    e = X509V3_EXT_nconf(NULL, &ctx, "noSuchExt", "x");
    printf("nconf(unknown)=%p", (void *)e);
    errs("");
    e = X509V3_EXT_conf(NULL, &ctx, "subjectAltName", "DNS:conf.example");
    printf("conf(name)=%s\n", e != NULL ? "ok" : "NULL");
    X509_EXTENSION_free(e);

    /* Extensions brutes. */
    os = ASN1_OCTET_STRING_new();
    ASN1_OCTET_STRING_set(os, (const unsigned char *)"\x05\x00", 2);
    e = X509_EXTENSION_create_by_NID(NULL, NID_id_pkix_OCSP_noCheck, 0, os);
    printf("create_by_NID=%d crit=%d\n", e != NULL, X509_EXTENSION_get_critical(e));
    printf("set_critical=%d crit=%d\n", X509_EXTENSION_set_critical(e, 1), X509_EXTENSION_get_critical(e));
    printf("set_critical=%d crit=%d\n", X509_EXTENSION_set_critical(e, 0), X509_EXTENSION_get_critical(e));
    add(x, e);
    obj = OBJ_txt2obj("1.3.6.1.4.1.99999.1", 1);
    e = X509_EXTENSION_create_by_OBJ(NULL, obj, 1, os);
    printf("create_by_OBJ crit=%d\n", X509_EXTENSION_get_critical(e));
    printf("get_ext_by_OBJ=%d\n", X509_get_ext_by_OBJ(x, obj, -1));
    add(x, e);
    printf("get_ext_by_OBJ=%d by_NID=%d by_critical=%d,%d\n", X509_get_ext_by_OBJ(x, obj, -1),
        X509_get_ext_by_NID(x, NID_ext_key_usage, -1), X509_get_ext_by_critical(x, 1, -1),
        X509_get_ext_by_critical(x, 1, 1));
    ASN1_OBJECT_free(obj);
    ASN1_OCTET_STRING_free(os);
    i = X509_get_ext_by_NID(x, NID_netscape_comment, -1);
    e = X509_delete_ext(x, i);
    printf("delete_ext(%d)=%s count=%d\n", i, e != NULL ? "ok" : "NULL", X509_get_ext_count(x));
    X509_EXTENSION_free(e);
    printf("delete_ext(99)=%p\n", (void *)X509_delete_ext(x, 99));

    printf("sign(sha256)=%d\n", X509_sign(x, rsa, EVP_sha256()));
    errs("sign");
    show_cert("rsa-sha256 self", x, b, 1);
    printf("sign(ca)=%d\n", X509_sign(x, ed, NULL));
    errs("sign");
    show_cert("leaf", x, b, 1);
    printf("verify(ca)=%d issued=%d\n", X509_verify(x, ed), X509_check_issued(ca, x));
    errs("verify");
    printf("sign(sha384)=%d\n", X509_sign(x, rsa, EVP_sha384()));
    show_cert("rsa-sha384", x, b, 1);
    /* RSA-SHA3: parameters absent in OpenTLS (RFC 9688), NULL in
     * OpenSSL: only the algorithm and the verification are compared. */
    printf("sign(sha3-256)=%d", X509_sign(x, rsa, EVP_sha3_256()));
    printf(" sig_nid=%d", X509_get_signature_nid(x));
    printf(" verify=%d\n", X509_verify(x, rsa));

    /* PSS through X509_sign_ctx. */
    mctx = EVP_MD_CTX_new();
    printf("init=%d", EVP_DigestSignInit(mctx, &pctx, EVP_sha256(), NULL, rsa));
    printf(" pad=%d", EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING));
    printf(" salt=%d\n", EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST));
    printf("sign_ctx=%d\n", X509_sign_ctx(x, mctx));
    errs("sign_ctx");
    EVP_MD_CTX_free(mctx);
    show_cert("pss", x, b, 0);
    printf("verify(rsa)=%d\n", X509_verify(x, rsa));
    /* PSS, default salt. */
    mctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(mctx, &pctx, EVP_sha384(), NULL, rsa);
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);
    printf("sign_ctx(default salt)=%d\n", X509_sign_ctx(x, mctx));
    EVP_MD_CTX_free(mctx);
    show_cert("pss-default", x, b, 0);
    printf("verify(rsa)=%d\n", X509_verify(x, rsa));
    {
        BIO *o = BIO_new(BIO_s_mem());
        char *p, *q;
        long len;
        X509_print(o, x);
        len = BIO_get_mem_data(o, &p);
        p[len - 1] = 0;
        q = strstr(p, "Signature Algorithm: rsassaPss");
        if (q != NULL) {
            char *end = strstr(q, "Signature Value");
            if (end != NULL)
                *end = 0;
            printf("%s", q);
        }
        BIO_free(o);
    }
    errs("pss");

    /* ECDSA (randomised): verification only. */
    printf("sign(ec)=%d\n", X509_sign(x, ec, EVP_sha384()) > 0);
    printf("ecdsa sig_nid=%d\n", X509_get_signature_nid(x));
    printf("verify(ec)=%d verify(ed)=%d\n", X509_verify(x, ec), X509_verify(x, ed));
    errs("verify");

    /* Signing errors. */
    printf("sign(ed,sha256)=%d\n", X509_sign(x, ed, EVP_sha256()));
    errs("sign");
    pub = public_of(ed);
    printf("sign(pub)=%d\n", X509_sign(x, pub, NULL));
    errs("sign");
    EVP_PKEY_free(pub);
    printf("sign(NULL)=%d\n", X509_sign(x, NULL, NULL));
    errs("sign");
    printf("sign(x NULL)=%d\n", X509_sign(NULL, ed, NULL));
    errs("sign");

    /* Version 1 without extensions. */
    while (X509_get_ext_count(x) > 0)
        X509_EXTENSION_free(X509_delete_ext(x, 0));
    printf("set_version(1)=%d\n", X509_set_version(x, X509_VERSION_1));
    printf("sign(v1)=%d\n", X509_sign(x, ed, NULL));
    show_cert("v1", x, b, 1);
    X509_free(x);
}

/* Certificate read, then modified and re-signed. */
static void resign(X509 *ca, EVP_PKEY *ed, BIO *b)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    int n = i2d_X509(ca, &der);
    X509 *x;
    X509_NAME *subj;

    printf("== resign\n");
    p = der;
    x = d2i_X509(NULL, &p, n);
    OPENSSL_free(der);
    subj = X509_NAME_dup(X509_get_subject_name(x));
    printf("add=%d\n", X509_NAME_add_entry_by_txt(subj, "OU", MBSTRING_ASC,
                           (const unsigned char *)"Resigned", -1, -1, 0));
    printf("set=%d\n", X509_set_subject_name(x, subj));
    X509_NAME_free(subj);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 2);
    printf("sign=%d\n", X509_sign(x, ed, NULL));
    show_cert("resigned", x, b, 1);
    printf("verify=%d cmp=%d\n", X509_verify(x, ed), X509_cmp(x, ca) != 0);
    X509_free(x);
}

int main(void)
{
    BIO *b = BIO_new(BIO_s_mem());
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, ED_SEED, 32);
    EVP_PKEY *rsa = rsa_key(), *ec = ec_key();
    X509_NAME *name;
    X509 *x, *ca;

    test_integer();
    test_string();
    test_time(b);
    name = test_name(b);
    x = test_new(b);
    X509_free(x);
    ca = make_ca(ed, name, b);
    make_leaf(ca, ed, rsa, ec, b);
    resign(ca, ed, b);
    X509_free(ca);
    X509_NAME_free(name);
    EVP_PKEY_free(ed);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ec);
    BIO_free(b);
    return 0;
}
