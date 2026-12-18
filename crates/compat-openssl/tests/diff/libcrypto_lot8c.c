/*
 * Differential test of compat-openssl batch 8c (end of the certificate
 * requests): same binary run with the OpenSSL 4.0 libcrypto and with
 * OpenTLS's, outputs compared.
 *
 * Covers: attributes of a request (X509_REQ_get_attr*, delete_attr,
 * X509_ATTRIBUTE_* for reading), ASN1_TYPE, X509_ALGOR, raw signature
 * (X509_REQ_get0_signature, set0_signature, set1_signature_algo,
 * X509_get0_signature, X509_get0_tbs_sigalg), X509_REQ_digest,
 * X509_REQ_add_extensions_nid, X509_REQ_extension_nid,
 * X509_REQ_get_extension_nids, X509_REQ_new_ex, X509_REQ_verify_ex,
 * X509_REQ_to_X509.
 *
 * Public test keys: Ed25519 from vector 1 of RFC 8032 §7.1 and
 * "testRSA2048" from RFC 9500. The ATTR_CSR request (public, signed by
 * the RFC 8032 Ed25519 key) carries unstructuredName, challengePassword
 * (dummy value) and an extension request.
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

static const char ATTR_CSR[] =
    "-----BEGIN CERTIFICATE REQUEST-----\n"
    "MIIBDDCBvwIBADAmMRIwEAYDVQQDDAlhdHRyIHRlc3QxEDAOBgNVBAoMB09wZW5U\n"
    "TFMwKjAFBgMrZXADIQDXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGqBm\n"
    "MBUGCSqGSIb3DQEJAjEIDAZVbml0IDcwGAYJKoZIhvcNAQkHMQsMCXNlY3JldDEy\n"
    "MzAzBgkqhkiG9w0BCQ4xJjAkMBQGA1UdEQQNMAuCCWEuZXhhbXBsZTAMBgNVHRMB\n"
    "Af8EAjAAMAUGAytlcANBAIoRvaAHm19xT5po6T2sR8CD7pGqrA7JU5UlxBhgaNC/\n"
    "18+TFT99NhddCzR8luH96Bt4QGTG6FiM7akoD3zXzQA=\n"
    "-----END CERTIFICATE REQUEST-----\n";

static X509_REQ *load_attr_csr(void)
{
    BIO *b = BIO_new_mem_buf(ATTR_CSR, -1);
    X509_REQ *r = PEM_read_bio_X509_REQ(b, NULL, NULL, NULL);

    BIO_free(b);
    return r;
}

static void show_der(const char *tag, X509_REQ *r)
{
    unsigned char *der = NULL;
    int n = i2d_X509_REQ(r, &der);

    printf("%s: i2d=%d ", tag, n);
    if (n > 0)
        hex(der, (size_t)n);
    printf("\n");
    OPENSSL_free(der);
}

static void show_type(const char *tag, const ASN1_TYPE *t)
{
    int type;

    if (t == NULL) {
        printf("%s: NULL\n", tag);
        return;
    }
    type = ASN1_TYPE_get(t);
    printf("%s: type=%d", tag, type);
    if (type == V_ASN1_BOOLEAN)
        printf(" bool=%d", t->value.boolean);
    else if (type == V_ASN1_OBJECT)
        printf(" obj=%d", OBJ_obj2nid(t->value.object));
    else if (type != V_ASN1_NULL && type > 0 && t->value.asn1_string != NULL) {
        printf(" stype=%d len=%d ", ASN1_STRING_type(t->value.asn1_string),
            ASN1_STRING_length(t->value.asn1_string));
        hex(ASN1_STRING_get0_data(t->value.asn1_string),
            (size_t)ASN1_STRING_length(t->value.asn1_string));
    }
    printf("\n");
}

static void show_attr(const char *tag, X509_ATTRIBUTE *a)
{
    unsigned char *der = NULL;
    int n, cnt;

    if (a == NULL) {
        printf("%s: NULL\n", tag);
        return;
    }
    cnt = X509_ATTRIBUTE_count(a);
    printf("%s: nid=%d count=%d\n", tag, OBJ_obj2nid(X509_ATTRIBUTE_get0_object(a)), cnt);
    for (int j = 0; j < cnt; j++) {
        char t[64];

        snprintf(t, sizeof(t), "  %s[%d]", tag, j);
        show_type(t, X509_ATTRIBUTE_get0_type(a, j));
    }
    n = i2d_X509_ATTRIBUTE(a, &der);
    printf("  i2d=%d ", n);
    if (n > 0)
        hex(der, (size_t)n);
    printf("\n");
    OPENSSL_free(der);
}

static void show_algor(const char *tag, const X509_ALGOR *alg)
{
    const ASN1_OBJECT *o = NULL;
    const void *pv = NULL;
    int ptype = 12345;
    unsigned char *der = NULL;
    int n;

    if (alg == NULL) {
        printf("%s: NULL\n", tag);
        return;
    }
    X509_ALGOR_get0(&o, &ptype, &pv, alg);
    printf("%s: nid=%d ptype=%d pval=%s", tag, OBJ_obj2nid(o), ptype, pv ? "set" : "null");
    if (pv != NULL && ptype != V_ASN1_OBJECT && ptype != V_ASN1_BOOLEAN && ptype != V_ASN1_NULL) {
        printf(" len=%d ", ASN1_STRING_length(pv));
        hex(ASN1_STRING_get0_data(pv), (size_t)ASN1_STRING_length(pv));
    }
    n = i2d_X509_ALGOR(alg, &der);
    printf(" i2d=%d ", n);
    if (n > 0)
        hex(der, (size_t)n);
    printf("\n");
    OPENSSL_free(der);
}

static void show_sig(const char *tag, const ASN1_BIT_STRING *s)
{
    if (s == NULL) {
        printf("%s: NULL\n", tag);
        return;
    }
    printf("%s: type=%d len=%d ", tag, ASN1_STRING_type(s), ASN1_STRING_length(s));
    hex(ASN1_STRING_get0_data(s), (size_t)ASN1_STRING_length(s));
    printf("\n");
}

/* Attributes: reading, lookup, deletion. */
static void attributes(EVP_PKEY *ed)
{
    X509_REQ *r = load_attr_csr();
    X509_ATTRIBUTE *a;
    STACK_OF(X509_EXTENSION) *exts;
    int n, pos;

    printf("== attributes ==\n");
    if (r == NULL) {
        errs("load");
        return;
    }
    n = X509_REQ_get_attr_count(r);
    printf("count=%d\n", n);
    for (int i = 0; i < n; i++) {
        char t[32];

        snprintf(t, sizeof(t), "attr%d", i);
        show_attr(t, X509_REQ_get_attr(r, i));
    }
    a = X509_REQ_get_attr(r, n);
    printf("get_attr(n)=%s\n", a ? "set" : "NULL");
    errs("get_attr(n)");
    a = X509_REQ_get_attr(r, -1);
    printf("get_attr(-1)=%s\n", a ? "set" : "NULL");
    errs("get_attr(-1)");

    pos = X509_REQ_get_attr_by_NID(r, NID_pkcs9_challengePassword, -1);
    printf("by_NID(challenge,-1)=%d\n", pos);
    printf("by_NID(challenge,%d)=%d\n", pos, X509_REQ_get_attr_by_NID(r, NID_pkcs9_challengePassword, pos));
    printf("by_NID(ext_req,-5)=%d\n", X509_REQ_get_attr_by_NID(r, NID_ext_req, -5));
    printf("by_NID(ext_req,10)=%d\n", X509_REQ_get_attr_by_NID(r, NID_ext_req, 10));
    printf("by_NID(CN,-1)=%d\n", X509_REQ_get_attr_by_NID(r, NID_commonName, -1));
    printf("by_NID(99999,-1)=%d\n", X509_REQ_get_attr_by_NID(r, 99999, -1));
    errs("by_NID");
    printf("by_OBJ(unstructuredName)=%d\n",
        X509_REQ_get_attr_by_OBJ(r, OBJ_nid2obj(NID_pkcs9_unstructuredName), -1));
    {
        ASN1_OBJECT *o = OBJ_txt2obj("1.2.840.113549.1.9.7", 1);

        printf("by_OBJ(txt challenge)=%d\n", X509_REQ_get_attr_by_OBJ(r, o, -1));
        ASN1_OBJECT_free(o);
    }
    errs("by_OBJ");

    a = X509_REQ_get_attr(r, pos);
    printf("get0_data(utf8)=%s\n", X509_ATTRIBUTE_get0_data(a, 0, V_ASN1_UTF8STRING, NULL) ? "set" : "NULL");
    errs("get0_data(utf8)");
    printf("get0_data(printable)=%s\n",
        X509_ATTRIBUTE_get0_data(a, 0, V_ASN1_PRINTABLESTRING, NULL) ? "set" : "NULL");
    errs("get0_data(printable)");
    printf("get0_data(idx 3)=%s\n", X509_ATTRIBUTE_get0_data(a, 3, V_ASN1_UTF8STRING, NULL) ? "set" : "NULL");
    errs("get0_data(idx 3)");
    show_type("get0_type(idx 3)", X509_ATTRIBUTE_get0_type(a, 3));
    errs("get0_type(idx 3)");
    printf("count(NULL attr)=%d\n", X509_ATTRIBUTE_count(NULL));
    errs("count(NULL attr)");
    {
        X509_ATTRIBUTE *d = X509_ATTRIBUTE_dup(a);

        show_attr("dup", d);
        X509_ATTRIBUTE_free(d);
    }

    exts = X509_REQ_get_extensions(r);
    printf("extensions=%d\n", sk_X509_EXTENSION_num(exts));
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    printf("verify=%d\n", X509_REQ_verify(r, ed));
    errs("verify");
    {
        unsigned char md[EVP_MAX_MD_SIZE];
        unsigned int mdlen = 0;

        printf("digest=%d ", X509_REQ_digest(r, EVP_sha256(), md, &mdlen));
        hex(md, mdlen);
        printf(" len=%u\n", mdlen);
        errs("digest");
    }

    /* Deletion of challengePassword. */
    a = X509_REQ_delete_attr(r, pos);
    show_attr("deleted", a);
    X509_ATTRIBUTE_free(a);
    printf("count=%d\n", X509_REQ_get_attr_count(r));
    printf("verify=%d\n", X509_REQ_verify(r, ed));
    errs("verify after delete");
    show_der("after delete", r);
    a = X509_REQ_delete_attr(r, 7);
    printf("delete(7)=%s\n", a ? "set" : "NULL");
    errs("delete(7)");
    a = X509_REQ_delete_attr(r, -1);
    printf("delete(-1)=%s\n", a ? "set" : "NULL");
    errs("delete(-1)");

    /* Deletion of the extension request. */
    pos = X509_REQ_get_attr_by_NID(r, NID_ext_req, -1);
    a = X509_REQ_delete_attr(r, pos);
    printf("delete ext_req: %s\n", a ? "set" : "NULL");
    X509_ATTRIBUTE_free(a);
    exts = X509_REQ_get_extensions(r);
    printf("extensions=%d\n", sk_X509_EXTENSION_num(exts));
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    errs("extensions");
    show_der("after delete ext_req", r);
    X509_REQ_free(r);
}

static void extension_nids(EVP_PKEY *ed)
{
    int *nids = X509_REQ_get_extension_nids();
    X509_REQ *r = X509_REQ_new_ex(NULL, NULL);
    X509_NAME *n = X509_NAME_new();
    STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
    STACK_OF(X509_EXTENSION) *got;
    X509V3_CTX ctx;

    printf("== extension nids ==\n");
    printf("extension_nid: ext_req=%d ms=%d cn=%d undef=%d\n", X509_REQ_extension_nid(NID_ext_req),
        X509_REQ_extension_nid(NID_ms_ext_req), X509_REQ_extension_nid(NID_commonName),
        X509_REQ_extension_nid(NID_undef));
    printf("nids:");
    for (int i = 0; nids != NULL && nids[i] != NID_undef; i++)
        printf(" %d", nids[i]);
    printf("\n");

    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"nid test", -1, -1, 0);
    X509_REQ_set_subject_name(r, n);
    X509_REQ_set_pubkey(r, ed);
    X509V3_set_ctx(&ctx, NULL, NULL, r, NULL, 0);
    sk_X509_EXTENSION_push(exts, X509V3_EXT_conf_nid(NULL, &ctx, NID_subject_alt_name, "DNS:n.example"));
    printf("add_extensions_nid(ext_req)=%d\n", X509_REQ_add_extensions_nid(r, exts, NID_ext_req));
    errs("add_extensions_nid");
    printf("add_extensions_nid(NULL)=%d\n", X509_REQ_add_extensions_nid(r, NULL, NID_ext_req));
    errs("add_extensions_nid(NULL)");
    printf("count=%d\n", X509_REQ_get_attr_count(r));
    got = X509_REQ_get_extensions(r);
    printf("extensions=%d\n", sk_X509_EXTENSION_num(got));
    sk_X509_EXTENSION_pop_free(got, X509_EXTENSION_free);
    printf("sign=%d\n", X509_REQ_sign(r, ed, NULL));
    errs("sign");
    printf("verify_ex=%d\n", X509_REQ_verify_ex(r, ed, NULL, NULL));
    errs("verify_ex");
    show_der("nid req", r);
    sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    X509_NAME_free(n);
    X509_REQ_free(r);
}

static void signature(EVP_PKEY *ed, EVP_PKEY *rsa)
{
    X509_REQ *r = load_attr_csr();
    X509_REQ *q;
    const ASN1_BIT_STRING *sig = NULL;
    const X509_ALGOR *alg = NULL;
    ASN1_BIT_STRING *bs;
    X509_ALGOR *na;

    printf("== signature ==\n");
    X509_REQ_get0_signature(r, &sig, &alg);
    show_sig("req sig", sig);
    show_algor("req alg", alg);
    X509_REQ_get0_signature(r, NULL, &alg);
    X509_REQ_get0_signature(r, &sig, NULL);
    printf("same=%d\n", sig != NULL && alg != NULL);

    /* RSA PKCS#1: NULL parameter. */
    q = X509_REQ_dup(r);
    printf("sign rsa=%d\n", X509_REQ_sign(q, rsa, EVP_sha256()));
    errs("sign rsa");
    X509_REQ_get0_signature(q, &sig, &alg);
    show_algor("rsa alg", alg);
    printf("rsa sig len=%d\n", ASN1_STRING_length(sig));
    printf("verify rsa=%d\n", X509_REQ_verify(q, rsa));
    errs("verify rsa");
    X509_ATTRIBUTE_free(X509_REQ_delete_attr(q, 0));
    printf("verify rsa altered=%d\n", X509_REQ_verify(q, rsa));
    errs("verify rsa altered");

    /* Signature and algorithm replaced by hand. */
    bs = ASN1_STRING_type_new(V_ASN1_BIT_STRING);
    ASN1_STRING_set(bs, "\x01\x02\x03", 3);
    X509_REQ_set0_signature(q, bs);
    na = X509_ALGOR_new();
    X509_ALGOR_set0(na, OBJ_nid2obj(NID_ED25519), V_ASN1_UNDEF, NULL);
    printf("set1_signature_algo=%d\n", X509_REQ_set1_signature_algo(q, na));
    errs("set1_signature_algo");
    X509_ALGOR_free(na);
    X509_REQ_get0_signature(q, &sig, &alg);
    show_sig("manual sig", sig);
    show_algor("manual alg", alg);
    show_der("manual", q);
    printf("verify manual=%d\n", X509_REQ_verify(q, ed));
    errs("verify manual");
    printf("set1_signature_algo(NULL)=%d\n", X509_REQ_set1_signature_algo(q, NULL));
    errs("set1_signature_algo(NULL)");
    X509_REQ_free(q);
    X509_REQ_free(r);
}

static void algor(void)
{
    X509_ALGOR *a = X509_ALGOR_new();
    X509_ALGOR *b;
    ASN1_STRING *os;
    unsigned char *der = NULL;
    const unsigned char *p;
    int n;
    static const unsigned char pss[] = {0x30, 0x41, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20};
    static const unsigned char bad[] = {0x30, 0x03, 0x06, 0x01};

    printf("== X509_ALGOR ==\n");
    show_algor("new", a);
    errs("new");
    printf("set0=%d\n", X509_ALGOR_set0(a, OBJ_nid2obj(NID_sha256), V_ASN1_UNDEF, NULL));
    show_algor("sha256 undef", a);
    printf("set0 null=%d\n", X509_ALGOR_set0(a, OBJ_nid2obj(NID_sha384), V_ASN1_NULL, NULL));
    show_algor("sha384 null", a);
    printf("set0 keep=%d\n", X509_ALGOR_set0(a, OBJ_nid2obj(NID_sha512), 0, NULL));
    show_algor("sha512 keep", a);
    printf("set_md=%d\n", X509_ALGOR_set_md(a, EVP_sha256()));
    show_algor("set_md sha256", a);
    printf("set_md=%d\n", X509_ALGOR_set_md(a, EVP_sha3_256()));
    show_algor("set_md sha3-256", a);
    os = ASN1_OCTET_STRING_new();
    ASN1_OCTET_STRING_set(os, (const unsigned char *)"\xAA\xBB", 2);
    printf("set0 octet=%d\n", X509_ALGOR_set0(a, OBJ_txt2obj("1.2.3.4", 1), V_ASN1_OCTET_STRING, os));
    show_algor("octet", a);
    b = X509_ALGOR_dup(a);
    show_algor("dup", b);
    printf("cmp(a,b)=%d\n", X509_ALGOR_cmp(a, b));
    X509_ALGOR_set0(b, OBJ_nid2obj(NID_sha256), V_ASN1_UNDEF, NULL);
    printf("cmp(a,b')=%d\n", X509_ALGOR_cmp(a, b) != 0);
    printf("copy=%d\n", X509_ALGOR_copy(b, a));
    printf("cmp after copy=%d\n", X509_ALGOR_cmp(a, b));
    X509_ALGOR_free(b);

    p = pss;
    b = d2i_X509_ALGOR(NULL, &p, (long)sizeof(pss));
    printf("d2i pss: %s consumed=%d\n", b ? "ok" : "NULL", (int)(p - pss));
    show_algor("pss", b);
    n = i2d_X509_ALGOR(b, &der);
    printf("roundtrip=%d\n", n == (int)sizeof(pss) && memcmp(der, pss, sizeof(pss)) == 0);
    OPENSSL_free(der);
    X509_ALGOR_free(b);
    p = bad;
    b = d2i_X509_ALGOR(NULL, &p, (long)sizeof(bad));
    printf("d2i bad: %s\n", b ? "ok" : "NULL");
    first("d2i bad");
    X509_ALGOR_free(a);
    X509_ALGOR_free(NULL);
}

static void asn1_type(void)
{
    ASN1_TYPE *t = ASN1_TYPE_new();
    ASN1_TYPE *u = ASN1_TYPE_new();
    ASN1_STRING *s = ASN1_OCTET_STRING_new();

    printf("== ASN1_TYPE ==\n");
    show_type("new", t);
    ASN1_TYPE_set(t, V_ASN1_BOOLEAN, (void *)1);
    show_type("bool", t);
    ASN1_TYPE_set(t, V_ASN1_BOOLEAN, NULL);
    show_type("bool false", t);
    ASN1_TYPE_set(t, V_ASN1_NULL, NULL);
    show_type("null", t);
    ASN1_OCTET_STRING_set(s, (const unsigned char *)"xyz", 3);
    printf("set1=%d\n", ASN1_TYPE_set1(t, V_ASN1_OCTET_STRING, s));
    show_type("octet", t);
    printf("set1 u=%d\n", ASN1_TYPE_set1(u, V_ASN1_OCTET_STRING, s));
    printf("cmp=%d\n", ASN1_TYPE_cmp(t, u));
    ASN1_TYPE_set(u, V_ASN1_OBJECT, OBJ_txt2obj("1.2.3", 1));
    show_type("object", u);
    printf("cmp types=%d\n", ASN1_TYPE_cmp(t, u));
    printf("set1 obj=%d\n", ASN1_TYPE_set1(t, V_ASN1_OBJECT, OBJ_nid2obj(NID_sha256)));
    show_type("object2", t);
    printf("cmp objs=%d\n", ASN1_TYPE_cmp(t, u) != 0);
    ASN1_TYPE_set(t, V_ASN1_BOOLEAN, (void *)1);
    ASN1_TYPE_set(u, V_ASN1_BOOLEAN, NULL);
    printf("cmp bools=%d\n", ASN1_TYPE_cmp(t, u) != 0);
    ASN1_STRING_free(s);
    ASN1_TYPE_free(t);
    ASN1_TYPE_free(u);
    ASN1_TYPE_free(NULL);
}

static void to_x509(EVP_PKEY *ed)
{
    X509_REQ *r = load_attr_csr();
    X509_REQ *plain;
    X509 *x;
    const ASN1_BIT_STRING *sig = NULL;
    const X509_ALGOR *alg = NULL;
    int day = -1, sec = -1;
    char buf[256];

    printf("== X509_REQ_to_X509 ==\n");
    x = X509_REQ_to_X509(r, 30, ed);
    errs("to_X509");
    if (x != NULL) {
        printf("version=%ld\n", X509_get_version(x));
        printf("serial=%ld\n", ASN1_INTEGER_get(X509_get0_serialNumber(x)));
        X509_NAME_oneline(X509_get_subject_name(x), buf, sizeof(buf));
        printf("subject=%s\n", buf);
        X509_NAME_oneline(X509_get_issuer_name(x), buf, sizeof(buf));
        printf("issuer=%s\n", buf);
        ASN1_TIME_diff(&day, &sec, X509_get0_notBefore(x), X509_get0_notAfter(x));
        printf("validity=%d days %d s\n", day, sec);
        printf("exts=%d\n", X509_get_ext_count(x));
        printf("verify=%d\n", X509_verify(x, ed));
        printf("sig nid=%d\n", X509_get_signature_nid(x));
        X509_get0_signature(&sig, &alg, x);
        printf("sig len=%d type=%d\n", ASN1_STRING_length(sig), ASN1_STRING_type(sig));
        show_algor("x509 alg", alg);
        show_algor("x509 tbs alg", X509_get0_tbs_sigalg(x));
        printf("cmp algs=%d\n", X509_ALGOR_cmp(alg, X509_get0_tbs_sigalg(x)));
        errs("x509");
    }
    X509_free(x);

    /* Without an attribute: version 1. */
    plain = X509_REQ_dup(r);
    while (X509_REQ_get_attr_count(plain) > 0)
        X509_ATTRIBUTE_free(X509_REQ_delete_attr(plain, 0));
    x = X509_REQ_to_X509(plain, 1, ed);
    errs("to_X509 plain");
    if (x != NULL) {
        printf("plain version=%ld\n", X509_get_version(x));
        ASN1_TIME_diff(&day, &sec, X509_get0_notBefore(x), X509_get0_notAfter(x));
        printf("plain validity=%d days %d s\n", day, sec);
    }
    X509_free(x);
    x = X509_REQ_to_X509(r, 1, NULL);
    printf("to_X509(NULL key)=%s\n", x ? "set" : "NULL");
    errs("to_X509(NULL key)");
    X509_free(x);
    X509_REQ_free(plain);
    X509_REQ_free(r);
}

int main(void)
{
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, ED_SEED, 32);
    EVP_PKEY *rsa = rsa_key();

    attributes(ed);
    extension_nids(ed);
    signature(ed, rsa);
    algor();
    asn1_type();
    to_x509(ed);
    errs("end");
    EVP_PKEY_free(ed);
    EVP_PKEY_free(rsa);
    return 0;
}
