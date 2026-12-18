/*
 * Differential test of compat-openssl batch 6a (RSA-PSS keys, restricted or
 * not, RFC 4055): same binary run with the OpenSSL 4.0 libcrypto and with
 * OpenTLS's, outputs compared.
 *
 * Key: "testRSA2048" from RFC 9500 (public test key), imported as RSA-PSS
 * with or without restrictions. PSS signatures are randomised: only the
 * verifications are compared. Restrictions with MGF1 always explicit
 * (without MGF1, OpenSSL imposes MGF1-SHA-1, refused by OpenTLS: see
 * policy_lot6a.c).
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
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

/* RSA-PSS (or RSA) key; null md / mgf1 and salt < 0: unrestricted. */
static EVP_PKEY *load(const char *type, const char *md, const char *mgf, int salt, int priv)
{
    static unsigned char bufs[8][300];
    static int s;
    OSSL_PARAM p[12];
    EVP_PKEY_CTX *c;
    EVP_PKEY *k = NULL;
    int n = 0;

    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_N, RSA_N, bufs[0]);
    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_E, "10001", bufs[1]);
    if (priv) {
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_D, RSA_D, bufs[2]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_FACTOR1, RSA_P, bufs[3]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_FACTOR2, RSA_Q, bufs[4]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT1, RSA_DP, bufs[5]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT2, RSA_DQ, bufs[6]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, RSA_QINV, bufs[7]);
    }
    s = salt;
    if (md != NULL)
        p[n++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_RSA_DIGEST, (char *)md, 0);
    if (mgf != NULL)
        p[n++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_RSA_MGF1_DIGEST, (char *)mgf, 0);
    if (salt >= 0)
        p[n++] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_RSA_PSS_SALTLEN, &s);
    p[n] = OSSL_PARAM_construct_end();
    c = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    EVP_PKEY_fromdata_init(c);
    printf("fromdata(%s md=%s mgf1=%s salt=%d priv=%d)=", type, md ? md : "-", mgf ? mgf : "-",
           salt, priv);
    printf("%d\n", EVP_PKEY_fromdata(c, &k, priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, p));
    errs("fromdata");
    EVP_PKEY_CTX_free(c);
    return k;
}

static void info(EVP_PKEY *k)
{
    char name[80];
    size_t l = 0;
    int v = -99, nid = -99;

    printf("  id=%d base=%d", EVP_PKEY_get_id(k), EVP_PKEY_get_base_id(k));
    printf(" type=%s", EVP_PKEY_get0_type_name(k));
    printf(" desc=%s", EVP_PKEY_get0_description(k));
    printf(" bits=%d", EVP_PKEY_get_bits(k));
    printf(" sec=%d", EVP_PKEY_get_security_bits(k));
    printf(" size=%d\n", EVP_PKEY_get_size(k));
    name[0] = '\0';
    printf("  digest=%d", EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_RSA_DIGEST, name,
                                                        sizeof(name), &l));
    printf("(%s)", name);
    name[0] = '\0';
    printf(" mgf1=%d", EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_RSA_MGF1_DIGEST, name,
                                                     sizeof(name), &l));
    printf("(%s)", name);
    printf(" saltlen=%d", EVP_PKEY_get_int_param(k, OSSL_PKEY_PARAM_RSA_PSS_SALTLEN, &v));
    printf("(%d)", v);
    name[0] = '\0';
    printf(" default=%d", EVP_PKEY_get_default_digest_name(k, name, sizeof(name)));
    printf("(%s)", name);
    printf(" nid=%d", EVP_PKEY_get_default_digest_nid(k, &nid));
    printf("(%d)\n", nid);
    printf("  is_a(RSA)=%d", EVP_PKEY_is_a(k, "RSA"));
    printf(" is_a(RSA-PSS)=%d\n", EVP_PKEY_is_a(k, "RSA-PSS"));
    ERR_clear_error();
}

static void pem(EVP_PKEY *k, int priv)
{
    BIO *b = BIO_new(BIO_s_mem());
    char *p;
    long n;
    EVP_PKEY *r;
    unsigned char *der = NULL;
    const unsigned char *pp;
    int len;

    printf("  PUBKEY=%d\n", PEM_write_bio_PUBKEY(b, k));
    n = BIO_get_mem_data(b, &p);
    printf("%.*s", (int)n, p);
    r = PEM_read_bio_PUBKEY(b, NULL, NULL, NULL);
    printf("  read PUBKEY=%d", r != NULL);
    printf(" eq=%d", r != NULL && EVP_PKEY_eq(r, k) == 1);
    printf(" id=%d\n", r != NULL ? EVP_PKEY_get_id(r) : 0);
    errs("read PUBKEY");
    EVP_PKEY_free(r);
    if (!priv) {
        BIO_free(b);
        return;
    }
    printf("  PrivateKey=%d\n", PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL));
    n = BIO_get_mem_data(b, &p);
    digest("  pem", (const unsigned char *)p, (size_t)n);
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("  read PrivateKey=%d", r != NULL);
    printf(" eq=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
    errs("read PrivateKey");
    if (r != NULL)
        info(r);
    EVP_PKEY_free(r);
    printf("  traditional=%d ", PEM_write_bio_PrivateKey_traditional(b, k, NULL, NULL, 0, NULL, NULL));
    errs("traditional");
    len = i2d_PrivateKey(k, &der);
    printf("  i2d_PrivateKey=%d\n", len);
    pp = der;
    r = d2i_PrivateKey(EVP_PKEY_RSA_PSS, NULL, &pp, len);
    printf("  d2i_PrivateKey(RSA-PSS)=%d", r != NULL);
    printf(" eq=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
    errs("d2i");
    EVP_PKEY_free(r);
    pp = der;
    r = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &pp, len);
    printf("  d2i_PrivateKey(RSA)=%d ", r != NULL);
    ERR_clear_error();
    printf("\n");
    EVP_PKEY_free(r);
    pp = der;
    r = d2i_AutoPrivateKey(NULL, &pp, len);
    printf("  d2i_AutoPrivateKey=%d", r != NULL);
    printf(" id=%d\n", r != NULL ? EVP_PKEY_get_id(r) : 0);
    EVP_PKEY_free(r);
    OPENSSL_free(der);
    BIO_free(b);
}

/* Signature (md: name or NULL), optional settings, then verification. */
static void sign(EVP_PKEY *k, const char *md, int salt, int pad, const EVP_MD *mgf1)
{
    EVP_MD_CTX *m = EVP_MD_CTX_new(), *v = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc = NULL, *vp = NULL;
    unsigned char sig[512];
    size_t sl = sizeof(sig);
    int r;

    r = EVP_DigestSignInit_ex(m, &pc, md, NULL, NULL, k, NULL);
    printf("  sign md=%s salt=%d pad=%d mgf1=%s: init=%d ", md ? md : "NULL", salt, pad,
           mgf1 ? EVP_MD_get0_name(mgf1) : "-", r);
    errs("init");
    if (r != 1)
        goto done;
    if (pad != 0) {
        printf("    padding=%d ", EVP_PKEY_CTX_set_rsa_padding(pc, pad));
        errs("padding");
    }
    if (mgf1 != NULL) {
        printf("    mgf1=%d ", EVP_PKEY_CTX_set_rsa_mgf1_md(pc, mgf1));
        errs("mgf1");
    }
    if (salt != -99) {
        printf("    saltlen=%d ", EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, salt));
        errs("saltlen");
    }
    r = EVP_DigestSign(m, sig, &sl, (const unsigned char *)"abc", 3);
    printf("    sign=%d len=%zu ", r, sl);
    errs("sign");
    if (r != 1)
        goto done;
    r = EVP_DigestVerifyInit_ex(v, &vp, md, NULL, NULL, k, NULL);
    if (salt != -99 && salt != -2)
        EVP_PKEY_CTX_set_rsa_pss_saltlen(vp, salt);
    if (mgf1 != NULL)
        EVP_PKEY_CTX_set_rsa_mgf1_md(vp, mgf1);
    ERR_clear_error();
    printf("    verify=%d", EVP_DigestVerify(v, sig, sl, (const unsigned char *)"abc", 3));
    printf(" tampered=%d ", EVP_DigestVerify(v, sig, sl, (const unsigned char *)"abd", 3));
    errs("verify");
done:
    EVP_MD_CTX_free(m);
    EVP_MD_CTX_free(v);
}

static void verify_saltlen(EVP_PKEY *k)
{
    EVP_MD_CTX *v = EVP_MD_CTX_new();
    EVP_PKEY_CTX *vp = NULL;

    EVP_DigestVerifyInit_ex(v, &vp, NULL, NULL, NULL, k, NULL);
    printf("  verify ctx: auto=%d ", EVP_PKEY_CTX_set_rsa_pss_saltlen(vp, -2));
    errs("auto");
    printf("  verify ctx: 10=%d ", EVP_PKEY_CTX_set_rsa_pss_saltlen(vp, 10));
    errs("10");
    printf("  verify ctx: -5=%d ", EVP_PKEY_CTX_set_rsa_pss_saltlen(vp, -5));
    errs("-5");
    EVP_MD_CTX_free(v);
}

static void raw(EVP_PKEY *k)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    unsigned char h[32], sig[512];
    size_t sl = sizeof(sig);
    unsigned int hl;

    EVP_Digest("abc", 3, h, &hl, EVP_sha256(), NULL);
    printf("  sign_init=%d ", EVP_PKEY_sign_init(c));
    errs("sign_init");
    printf("  set_signature_md(SHA384)=%d ", EVP_PKEY_CTX_set_signature_md(c, EVP_sha384()));
    errs("md");
    printf("  set_signature_md(SHA256)=%d ", EVP_PKEY_CTX_set_signature_md(c, EVP_sha256()));
    errs("md");
    printf("  sign=%d len=%zu ", EVP_PKEY_sign(c, sig, &sl, h, 32), sl);
    errs("sign");
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new(k, NULL);
    printf("  verify_init=%d ", EVP_PKEY_verify_init(c));
    errs("verify_init");
    EVP_PKEY_CTX_set_signature_md(c, EVP_sha256());
    printf("  verify=%d ", EVP_PKEY_verify(c, sig, sl, h, 32));
    errs("verify");
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new(k, NULL);
    printf("  encrypt_init=%d ", EVP_PKEY_encrypt_init(c));
    errs("encrypt_init");
    printf("  decrypt_init=%d ", EVP_PKEY_decrypt_init(c));
    errs("decrypt_init");
    printf("  derive_init=%d ", EVP_PKEY_derive_init(c));
    errs("derive_init");
    EVP_PKEY_CTX_free(c);
}

static void keygen(const EVP_MD *md, const EVP_MD *mgf1, int salt, const char *mdname)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "RSA-PSS", NULL);
    EVP_PKEY *k = NULL;

    printf("== keygen md=%s mgf1=%s salt=%d name=%s\n", md ? EVP_MD_get0_name(md) : "-",
           mgf1 ? EVP_MD_get0_name(mgf1) : "-", salt, mdname ? mdname : "-");
    printf("  before init: md=%d ", EVP_PKEY_CTX_set_rsa_pss_keygen_md(c, EVP_sha256()));
    errs("before init");
    printf("  keygen_init=%d ", EVP_PKEY_keygen_init(c));
    errs("keygen_init");
    printf("  bits=%d ", EVP_PKEY_CTX_set_rsa_keygen_bits(c, 2048));
    errs("bits");
    if (md != NULL) {
        printf("  md=%d ", EVP_PKEY_CTX_set_rsa_pss_keygen_md(c, md));
        errs("md");
    }
    if (mdname != NULL) {
        printf("  md_name=%d ", EVP_PKEY_CTX_set_rsa_pss_keygen_md_name(c, mdname, NULL));
        errs("md_name");
    }
    if (mgf1 != NULL) {
        printf("  mgf1=%d ", EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md(c, mgf1));
        errs("mgf1");
    }
    if (salt >= 0) {
        printf("  salt=%d ", EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen(c, salt));
        errs("salt");
    }
    printf("  generate=%d ", EVP_PKEY_generate(c, &k));
    errs("generate");
    if (k != NULL) {
        info(k);
        sign(k, NULL, -99, 0, NULL);
    }
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
}

static void section_misc(void)
{
    EVP_PKEY_CTX *c;
    EVP_PKEY *rsa;

    printf("== misc\n");
    c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA_PSS, NULL);
    printf("new_id(RSA-PSS)=%d ", c != NULL);
    errs("new_id");
    EVP_PKEY_CTX_free(c);
    c = EVP_PKEY_CTX_new_from_name(NULL, "RSASSA-PSS", NULL);
    printf("from_name(RSASSA-PSS)=%d ", c != NULL);
    errs("from_name");
    EVP_PKEY_CTX_free(c);
    rsa = load("RSA", NULL, NULL, -1, 1);
    c = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY_keygen_init(c);
    printf("RSA ctx: pss keygen md=%d ", EVP_PKEY_CTX_set_rsa_pss_keygen_md(c, EVP_sha256()));
    errs("rsa ctx");
    EVP_PKEY_CTX_free(c);
    info(rsa);
    EVP_PKEY_free(rsa);
}

int main(void)
{
    EVP_PKEY *u, *r, *r2, *pub, *rsa;

    printf("== unrestricted\n");
    u = load("RSA-PSS", NULL, NULL, -1, 1);
    info(u);
    pem(u, 1);
    sign(u, "SHA256", -99, 0, NULL);
    sign(u, "SHA512", -99, 0, NULL);
    sign(u, NULL, -99, 0, NULL);
    sign(u, "SHA256", 10, 0, NULL);
    sign(u, "SHA256", -1, 0, NULL);
    sign(u, "SHA256", -3, 0, NULL);
    sign(u, "SHA384", -99, 0, EVP_sha256());
    sign(u, "SHA256", -99, RSA_PKCS1_PADDING, NULL);
    sign(u, "SHA256", -99, RSA_NO_PADDING, NULL);
    sign(u, "SHA256", -99, RSA_X931_PADDING, NULL);
    sign(u, "SHA256", -99, RSA_PKCS1_OAEP_PADDING, NULL);
    sign(u, "SHA256", -99, RSA_PKCS1_PSS_PADDING, NULL);
    raw(u);

    printf("== restricted SHA256/SHA256/32\n");
    r = load("RSA-PSS", "SHA256", "SHA256", 32, 1);
    info(r);
    pem(r, 1);
    sign(r, "SHA256", -99, 0, NULL);
    sign(r, NULL, -99, 0, NULL);
    sign(r, "SHA384", -99, 0, NULL);
    sign(r, "SHA256", 16, 0, NULL);
    sign(r, "SHA256", 40, 0, NULL);
    sign(r, "SHA256", -1, 0, NULL);
    sign(r, "SHA256", -2, 0, NULL);
    sign(r, "SHA256", -3, 0, NULL);
    sign(r, "SHA256", -4, 0, NULL);
    sign(r, "SHA256", -99, 0, EVP_sha256());
    sign(r, "SHA256", -99, 0, EVP_sha384());
    sign(r, "SHA256", -99, RSA_PKCS1_PADDING, NULL);
    verify_saltlen(r);
    raw(r);

    printf("== restricted SHA512/SHA384/64\n");
    r2 = load("RSA-PSS", "SHA2-512", "SHA384", 64, 1);
    info(r2);
    pem(r2, 1);
    sign(r2, NULL, -99, 0, NULL);
    sign(r2, "SHA512", -1, 0, NULL);
    sign(r2, "SHA512", 63, 0, NULL);

    printf("== public only\n");
    pub = load("RSA-PSS", "SHA256", "SHA256", 32, 0);
    info(pub);
    pem(pub, 0);
    printf("eq(pub, r)=%d\n", EVP_PKEY_eq(pub, r));
    printf("eq(u, r)=%d\n", EVP_PKEY_eq(u, r));
    rsa = load("RSA", NULL, NULL, -1, 1);
    printf("eq(rsa, u)=%d ", EVP_PKEY_eq(rsa, u));
    errs("eq");

    keygen(NULL, NULL, -1, NULL);
    keygen(EVP_sha256(), EVP_sha256(), 32, NULL);
    keygen(NULL, EVP_sha384(), -1, "SHA2-384");
    section_misc();

    EVP_PKEY_free(u);
    EVP_PKEY_free(r);
    EVP_PKEY_free(r2);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(rsa);
    return 0;
}
