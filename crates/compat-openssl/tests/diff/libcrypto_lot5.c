/*
 * Differential test of compat-openssl batch 5 (memory and file BIOs, keys in
 * PEM and DER): same binary run with the OpenSSL 4.0 libcrypto
 * and with OpenTLS's, outputs compared.
 *
 * Public test keys, derived from fixed values (seeds 00 01 02…, test
 * P-256 scalar, "testRSA2048" from RFC 9500): not secrets. The PBES2
 * encryptions produced here are randomised (salt, IV): only their round
 * trips are compared; the fixed encrypted keys come from
 * `openssl pkcs8 -topk8 -v2 …` (password "pw").
 *
 * Errors: only the first error of the stack is printed (OpenTLS does not
 * reproduce the internal ASN.1 errors of OpenSSL's decoder).
 */
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <string.h>

/* First error of the stack (code, text), then stack cleared. */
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

/* Content of a memory BIO: printed or hashed, then emptied. */
static void drain(BIO *b, int show)
{
    char *p = NULL;
    long n = BIO_get_mem_data(b, &p);

    if (show)
        printf("%.*s", (int)n, p);
    else
        digest("pem", (const unsigned char *)p, (size_t)n);
    (void)BIO_reset(b);
}

#define R(x)                                                                                    \
    do {                                                                                        \
        long r_ = (long)(x);                                                                    \
        printf("%s = %ld", #x, r_);                                                             \
        printf(" retry=%d", BIO_should_retry(b) != 0);                                          \
        printf(" flags=%x\n", BIO_test_flags(b, ~0));                                           \
        first(#x);                                                                              \
    } while (0)

static void section_bio_mem(void)
{
    char buf[64];
    size_t n = 0;
    char *p;
    BIO *b = BIO_new(BIO_s_mem());

    printf("== bio mem\n");
    printf("type=%x name=%s\n", BIO_method_type(b), BIO_method_name(b));
    R(BIO_read(b, buf, 10));
    R(BIO_read(b, buf, 0));
    R(BIO_read(b, buf, -1));
    R(BIO_gets(b, buf, 10));
    R(BIO_gets(b, buf, -1));
    R(BIO_read_ex(b, buf, 10, &n));
    printf("n=%zu\n", n);
    R(BIO_write(b, "", 0));
    R(BIO_write(b, "abc", -1));
    R(BIO_write_ex(b, "", 0, &n));
    printf("n=%zu\n", n);
    R(BIO_write_ex(b, "xyz", 3, &n));
    printf("n=%zu\n", n);
    R(BIO_puts(b, "line1\nline2\nend"));
    R(BIO_ctrl_pending(b));
    R(BIO_ctrl_wpending(b));
    R(BIO_gets(b, buf, 1));
    R(BIO_gets(b, buf, 0));
    R(BIO_gets(b, buf, 3));
    printf("buf=%s\n", buf);
    for (int i = 0; i < 4; i++) {
        R(BIO_gets(b, buf, 64));
        printf("buf=%s|\n", buf);
    }
    R(BIO_eof(b));
    R(BIO_write(b, "hello", 5));
    R(BIO_read(b, buf, 2));
    R(BIO_get_mem_data(b, &p));
    printf("p=%.3s\n", p);
    R(BIO_write(b, "!!", 2));
    R(BIO_get_mem_data(b, &p));
    printf("p=%.5s\n", p);
    R(BIO_tell(b));
    R(BIO_seek(b, 2));
    R(BIO_read(b, buf, 2));
    printf("buf=%.2s\n", buf);
    R(BIO_seek(b, 99));
    R(BIO_set_mem_eof_return(b, 7));
    R(BIO_read(b, buf, 64));
    R(BIO_read(b, buf, 64));
    R(BIO_set_mem_eof_return(b, 0));
    R(BIO_read(b, buf, 64));
    R(BIO_eof(b));
    R(BIO_ctrl(b, 999, 0, NULL));
    R(BIO_flush(b));
    R(BIO_get_close(b));
    R(BIO_set_close(b, BIO_NOCLOSE));
    R(BIO_get_close(b));
    R(BIO_set_close(b, BIO_CLOSE));
    R(BIO_reset(b));
    R(BIO_read(b, NULL, 3));
    R(BIO_printf(b, "%d-%s-%5.2f|%x", 42, "s", 3.14159, 255));
    R(BIO_read(b, buf, 64));
    printf("buf=%.13s\n", buf);
    R(BIO_number_read(b));
    R(BIO_number_written(b));
    {
        BUF_MEM *bm = NULL;

        BIO_puts(b, "0123456789");
        BIO_read(b, buf, 3);
        R(BIO_get_mem_ptr(b, &bm));
        printf("bm len=%zu data=%.7s\n", bm->length, bm->data);
    }
    R(BIO_up_ref(b));
    R(BIO_free(b));
    R(BIO_free(b));
    R(BIO_free(NULL));

    printf("== bio mem_buf\n");
    b = BIO_new_mem_buf("const\ndata", -1);
    R(BIO_ctrl_pending(b));
    R(BIO_gets(b, buf, 64));
    R(BIO_reset(b));
    R(BIO_ctrl_pending(b));
    R(BIO_read(b, buf, 64));
    R(BIO_read(b, buf, 64));
    R(BIO_eof(b));
    R(BIO_puts(b, "x"));
    R(BIO_write(b, "x", 1));
    R(BIO_get_mem_data(b, &p));
    R(BIO_seek(b, 6));
    R(BIO_read(b, buf, 64));
    printf("buf=%.4s\n", buf);
    BIO_free(b);
    b = BIO_new_mem_buf("abcdef", 3);
    R(BIO_read(b, buf, 64));
    printf("buf=%.3s\n", buf);
    BIO_free(b);
    b = BIO_new_mem_buf(NULL, 0);
    printf("mem_buf(NULL)=%d\n", b != NULL);
    first("mem_buf null");
    b = BIO_new_mem_buf("", 0);
    R(BIO_read(b, buf, 4));
    BIO_free(b);

    printf("== bio secmem\n");
    b = BIO_new(BIO_s_secmem());
    printf("type=%x name=%s\n", BIO_method_type(b), BIO_method_name(b));
    R(BIO_puts(b, "sec"));
    R(BIO_read(b, buf, 64));
    BIO_free_all(b);
}

#define FILE_TMP "target/opentls/diff/lot5_bio.tmp"

static void section_bio_file(void)
{
    char buf[64];
    BIO *b;

    printf("== bio file\n");
    b = BIO_new_file(FILE_TMP, "w");
    printf("type=%x name=%s\n", BIO_method_type(b), BIO_method_name(b));
    R(BIO_puts(b, "file1\nfile2\n"));
    R(BIO_write(b, "end", 3));
    R(BIO_printf(b, "|%d", 7));
    R(BIO_ctrl_pending(b));
    R(BIO_flush(b));
    R(BIO_eof(b));
    R(BIO_tell(b));
    BIO_free(b);
    b = BIO_new_file(FILE_TMP, "rb");
    R(BIO_ctrl_pending(b));
    R(BIO_gets(b, buf, 64));
    printf("buf=%s", buf);
    R(BIO_tell(b));
    R(BIO_write(b, "z", 1));
    R(BIO_read(b, buf, 64));
    R(BIO_read(b, buf, 64));
    R(BIO_eof(b));
    R(BIO_reset(b));
    R(BIO_tell(b));
    R(BIO_seek(b, 2));
    R(BIO_read(b, buf, 3));
    printf("buf=%.3s\n", buf);
    BIO_free(b);
    b = BIO_new(BIO_s_file());
    R(BIO_read(b, buf, 4));
    R(BIO_puts(b, "x"));
    R(BIO_read_filename(b, FILE_TMP));
    R(BIO_gets(b, buf, 64));
    printf("buf=%s", buf);
    R(BIO_write_filename(b, "/nonexistent/opentls-lot5"));
    BIO_free(b);
    b = BIO_new_file(FILE_TMP, "a");
    R(BIO_puts(b, "\nappended"));
    BIO_free(b);
    b = BIO_new_file(FILE_TMP, "r");
    R(BIO_read(b, buf, 64));
    BIO_free(b);
    b = BIO_new_file("/nonexistent/opentls-lot5", "r");
    printf("missing=%d\n", b != NULL);
    first("missing");
    b = BIO_new_file(FILE_TMP, "zz");
    printf("bad mode=%d\n", b != NULL);
    first("bad mode");
    b = BIO_new_file(NULL, "r");
    printf("null name=%d\n", b != NULL);
    first("null name");
    b = BIO_new_file("target", "r");
    R(BIO_read(b, buf, 4));
    BIO_free(b);
    b = BIO_new_fp(stdout, BIO_NOCLOSE);
    R(BIO_puts(b, "via stdout\n"));
    R(BIO_flush(b));
    BIO_free(b);
    remove(FILE_TMP);
}

static void section_printf(void)
{
    char small[8], big[1500];
    BIO *b = BIO_new(BIO_s_mem());

    printf("== printf\n");
    printf("snprintf=%d", BIO_snprintf(small, sizeof(small), "%s", "abc"));
    printf(" [%s]\n", small);
    printf("snprintf trunc=%d\n", BIO_snprintf(small, sizeof(small), "%s", "abcdefgh"));
    memset(big, 'q', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    printf("printf long=%d\n", BIO_printf(b, "<%s>", big));
    printf("pending=%ld\n", (long)BIO_ctrl_pending(b));
    drain(b, 0);
    printf("printf empty=%d\n", BIO_printf(b, "%s", ""));
    BIO_free(b);
}

/* --- keys ---------------------------------------------------------------- */

static unsigned char SEED[64];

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

static EVP_PKEY *rsa_key(int priv)
{
    static unsigned char bufs[8][300];
    OSSL_PARAM p[9];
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
    p[n] = OSSL_PARAM_construct_end();
    return fromdata("RSA", p, priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY);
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

static EVP_PKEY *seed_key(const char *name, size_t n)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, SEED, n);
    p[1] = OSSL_PARAM_construct_end();
    EVP_PKEY_keygen_init(c);
    EVP_PKEY_CTX_set_params(c, p);
    if (EVP_PKEY_generate(c, &k) != 1)
        printf("generate(%s) failed\n", name);
    EVP_PKEY_CTX_free(c);
    return k;
}

/* Public-only key, through SPKI. */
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

/* Writes and re-reads of a key. */
static void key_io(const char *name, EVP_PKEY *k, int nid, int show)
{
    BIO *b = BIO_new(BIO_s_mem());
    unsigned char *der = NULL, *pub = NULL, tmp[8000], *t;
    const unsigned char *p;
    EVP_PKEY *r, *a;
    int n, m;

    printf("== key %s\n", name);
    printf("PrivateKey=%d\n", PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL));
    first("PrivateKey");
    drain(b, show);
    printf("PKCS8PrivateKey=%d\n", PEM_write_bio_PKCS8PrivateKey(b, k, NULL, NULL, 0, NULL, NULL));
    drain(b, 0);
    printf("PUBKEY=%d\n", PEM_write_bio_PUBKEY(b, k));
    drain(b, show);
    printf("traditional=%d\n", PEM_write_bio_PrivateKey_traditional(b, k, NULL, NULL, 0, NULL, NULL));
    first("traditional");
    drain(b, show);
    printf("i2d_PKCS8PrivateKey_bio=%d\n", i2d_PKCS8PrivateKey_bio(b, k, NULL, NULL, 0, NULL, NULL));
    drain(b, 0);

    n = i2d_PrivateKey(k, NULL);
    printf("i2d_PrivateKey len=%d\n", n);
    m = i2d_PrivateKey(k, &der);
    printf("i2d_PrivateKey alloc=%d\n", m);
    digest("priv der", der, (size_t)m);
    t = tmp;
    printf("i2d_PrivateKey buf=%d", i2d_PrivateKey(k, &t));
    printf(" adv=%ld same=%d\n", (long)(t - tmp), memcmp(tmp, der, (size_t)m) == 0);
    n = i2d_PUBKEY(k, &pub);
    printf("i2d_PUBKEY=%d\n", n);
    digest("pub der", pub, (size_t)n);

    p = der;
    r = d2i_AutoPrivateKey(NULL, &p, m);
    printf("d2i_AutoPrivateKey=%d", r != NULL);
    printf(" adv=%ld", (long)(p - der));
    printf(" eq=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
    first("d2i_AutoPrivateKey");
    EVP_PKEY_free(r);
    if (nid > 0) {
        p = der;
        a = EVP_PKEY_new();
        r = d2i_PrivateKey(nid, &a, &p, m);
        printf("d2i_PrivateKey(%d)=%d", nid, r != NULL);
        printf(" a==r=%d", a == r);
        printf(" eq=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
        first("d2i_PrivateKey");
        EVP_PKEY_free(r);
    }
    p = pub;
    r = d2i_PUBKEY(NULL, &p, n);
    printf("d2i_PUBKEY=%d", r != NULL);
    printf(" adv=%ld", (long)(p - pub));
    printf(" eq=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
    first("d2i_PUBKEY");
    EVP_PKEY_free(r);

    PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL);
    a = NULL;
    r = PEM_read_bio_PrivateKey(b, &a, NULL, NULL);
    printf("PEM_read PrivateKey=%d", r != NULL);
    printf(" a==r=%d", a == r);
    printf(" eq=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
    first("PEM_read PrivateKey");
    EVP_PKEY_free(r);
    PEM_write_bio_PUBKEY(b, k);
    r = PEM_read_bio_PUBKEY(b, NULL, NULL, NULL);
    printf("PEM_read PUBKEY=%d", r != NULL);
    printf(" eq=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
    first("PEM_read PUBKEY");
    EVP_PKEY_free(r);
    PEM_write_bio_PrivateKey_traditional(b, k, NULL, NULL, 0, NULL, NULL);
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("PEM_read traditional=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
    ERR_clear_error();
    EVP_PKEY_free(r);
    (void)BIO_reset(b);

    i2d_PrivateKey_bio(b, k);
    BIO_puts(b, "tail");
    r = d2i_PrivateKey_bio(b, NULL);
    printf("d2i_PrivateKey_bio=%d", r != NULL);
    printf(" pending=%ld", (long)BIO_ctrl_pending(b));
    printf(" eq=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
    first("d2i_PrivateKey_bio");
    EVP_PKEY_free(r);
    (void)BIO_reset(b);
    i2d_PUBKEY_bio(b, k);
    r = d2i_PUBKEY_bio(b, NULL);
    printf("d2i_PUBKEY_bio=%d", r != NULL);
    printf(" eq=%d\n", r != NULL && EVP_PKEY_eq(r, k) == 1);
    first("d2i_PUBKEY_bio");
    EVP_PKEY_free(r);

    /* Public-only key: no private key to write. */
    a = public_of(k);
    printf("public only: PrivateKey=%d\n", PEM_write_bio_PrivateKey(b, a, NULL, NULL, 0, NULL, NULL));
    first("public only");
    printf("public only: i2d_PrivateKey=%d\n", i2d_PrivateKey(a, NULL));
    first("public only i2d");
    printf("public only: PUBKEY=%d\n", PEM_write_bio_PUBKEY(b, a));
    drain(b, 0);
    EVP_PKEY_free(a);
    OPENSSL_free(der);
    OPENSSL_free(pub);
    BIO_free(b);
}

static void section_keys(void)
{
    EVP_PKEY *k;

    for (int i = 0; i < 64; i++)
        SEED[i] = (unsigned char)i;
    k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, SEED, 32);
    key_io("ED25519", k, EVP_PKEY_ED25519, 1);
    EVP_PKEY_free(k);
    k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, SEED, 32);
    key_io("X25519", k, EVP_PKEY_X25519, 1);
    EVP_PKEY_free(k);
    k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, NULL, SEED, 57);
    key_io("ED448", k, EVP_PKEY_ED448, 1);
    EVP_PKEY_free(k);
    k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, NULL, SEED, 56);
    key_io("X448", k, EVP_PKEY_X448, 1);
    EVP_PKEY_free(k);
    k = ec_key();
    key_io("EC P-256", k, EVP_PKEY_EC, 1);
    EVP_PKEY_free(k);
    k = rsa_key(1);
    key_io("RSA", k, EVP_PKEY_RSA, 0);
    EVP_PKEY_free(k);
    k = seed_key("ML-KEM-768", 64);
    key_io("ML-KEM-768", k, 0, 0);
    EVP_PKEY_free(k);
    k = seed_key("ML-DSA-65", 32);
    key_io("ML-DSA-65", k, 0, 0);
    EVP_PKEY_free(k);
    k = seed_key("SLH-DSA-SHA2-128f", 48);
    key_io("SLH-DSA-SHA2-128f", k, 0, 0);
    EVP_PKEY_free(k);
}

/* --- key encryption ------------------------------------------------------ */

static const char ED_PBES2_AES256[] =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAG5DaG5qxg41JzTxRl\n"
    "QW4QAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQjs/VNgkKRKvXFOVp\n"
    "DGDAnQRAJbfQXSd7B3qzju9j1uYeBf2F4d/LwLeG16fRzRQOyD5t4EhloGYcZCoU\n"
    "S4clY5kOHIhtZP7ftOPdpQU1LUOMww==\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";

static const char ED_PBES2_AES128_SHA512[] =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBDv6tX56Ks3JYLvlUlG\n"
    "5sgXAgID6DAMBggqhkiG9w0CCwUAMB0GCWCGSAFlAwQBAgQQB4DD02dWiu/mgMGX\n"
    "/q/vDgRAaDeFXaFG9lHasZuEG/fiHmkgBIEZqaVjJZVLCSH4PksMd/5cyHMgmI+q\n"
    "oI5srhLVLNwfKBw80oby3KrcYOUAlA==\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";

static int calls;

static int cb_pw(char *buf, int size, int rwflag, void *u)
{
    calls++;
    printf("  cb size=%d rwflag=%d u=%s\n", size, rwflag, (const char *)u);
    memcpy(buf, "pw", 2);
    return 2;
}

static int cb_cancel(char *buf, int size, int rwflag, void *u)
{
    (void)buf, (void)size, (void)rwflag, (void)u;
    return -1;
}

static int cb_empty(char *buf, int size, int rwflag, void *u)
{
    (void)buf, (void)size, (void)rwflag, (void)u;
    return 0;
}

static int cb_long(char *buf, int size, int rwflag, void *u)
{
    (void)rwflag, (void)u;
    memset(buf, 'a', (size_t)size);
    return size + 1;
}

/* Reads a fixed PEM key; prints the result and the key re-read in plaintext. */
static void read_fixed(const char *tag, const char *pem, pem_password_cb *cb, void *u, EVP_PKEY *ref)
{
    BIO *in = BIO_new_mem_buf(pem, -1);
    EVP_PKEY *r = PEM_read_bio_PrivateKey(in, NULL, cb, u);

    printf("%s=%d", tag, r != NULL);
    printf(" eq=%d", r != NULL && EVP_PKEY_eq(r, ref) == 1);
    printf(" pending=%ld\n", (long)BIO_ctrl_pending(in));
    first(tag);
    EVP_PKEY_free(r);
    BIO_free(in);
}

static void section_encrypted(void)
{
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, SEED, 32);
    EVP_PKEY *ec = ec_key();
    BIO *b = BIO_new(BIO_s_mem());
    EVP_PKEY *r;
    char *p;
    long n;

    printf("== encrypted (fixed vectors)\n");
    read_fixed("aes256 pw", ED_PBES2_AES256, NULL, "pw", ed);
    read_fixed("aes256 bad", ED_PBES2_AES256, NULL, "bad", ed);
    read_fixed("aes256 cb", ED_PBES2_AES256, cb_pw, "U", ed);
    read_fixed("aes256 cancel", ED_PBES2_AES256, cb_cancel, NULL, ed);
    read_fixed("aes256 empty", ED_PBES2_AES256, cb_empty, NULL, ed);
    read_fixed("aes128 sha512", ED_PBES2_AES128_SHA512, NULL, "pw", ed);

    printf("== encrypted (round trips)\n");
    {
        const EVP_CIPHER *ciphers[] = {EVP_aes_128_cbc(), EVP_aes_192_cbc(), EVP_aes_256_cbc(),
                                       NULL};

        for (int i = 0; ciphers[i] != NULL; i++) {
            printf("write %s=%d\n", EVP_CIPHER_get0_name(ciphers[i]),
                   PEM_write_bio_PrivateKey(b, ec, ciphers[i], (const unsigned char *)"pw", 2, NULL,
                                            NULL));
            n = BIO_get_mem_data(b, &p);
            printf("  head=%.37s\n", p);
            r = PEM_read_bio_PrivateKey(b, NULL, NULL, "pw");
            printf("  read=%d eq=%d\n", r != NULL, r != NULL && EVP_PKEY_eq(r, ec) == 1);
            first("read");
            EVP_PKEY_free(r);
        }
        (void)n;
    }
    calls = 0;
    printf("write cb=%d\n",
           PEM_write_bio_PrivateKey(b, ed, EVP_aes_256_cbc(), NULL, 0, cb_pw, "W"));
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, "pw");
    printf("  read=%d eq=%d calls=%d\n", r != NULL, r != NULL && EVP_PKEY_eq(r, ed) == 1, calls);
    EVP_PKEY_free(r);
    printf("write kstr+cb=%d\n", PEM_write_bio_PrivateKey(b, ed, EVP_aes_256_cbc(),
                                                          (const unsigned char *)"kstr", 4, cb_pw,
                                                          "W"));
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, "pw");
    printf("  read(pw)=%d\n", r != NULL);
    ERR_clear_error();
    EVP_PKEY_free(r);
    (void)BIO_reset(b);
    printf("write u=%d\n", PEM_write_bio_PrivateKey(b, ed, EVP_aes_256_cbc(), NULL, 0, NULL, "upw"));
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, "upw");
    printf("  read=%d\n", r != NULL);
    EVP_PKEY_free(r);
    printf("write cancel=%d\n",
           PEM_write_bio_PrivateKey(b, ed, EVP_aes_256_cbc(), NULL, 0, cb_cancel, NULL));
    first("write cancel");
    printf("write long=%d\n",
           PEM_write_bio_PrivateKey(b, ed, EVP_aes_256_cbc(), NULL, 0, cb_long, NULL));
    first("write long");
    printf("write empty=%d\n",
           PEM_write_bio_PrivateKey(b, ed, EVP_aes_256_cbc(), NULL, 0, cb_empty, NULL));
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, "");
    printf("  read empty=%d\n", r != NULL);
    first("read empty");
    EVP_PKEY_free(r);
    printf("write klen<0=%d\n",
           PEM_write_bio_PrivateKey(b, ed, EVP_aes_256_cbc(), (const unsigned char *)"pw", -1,
                                    NULL, NULL));
    first("write klen<0");
    printf("pkcs8 kstr=%d\n", PEM_write_bio_PKCS8PrivateKey(b, ed, EVP_aes_128_cbc(), "k8", 2,
                                                           NULL, NULL));
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, "k8");
    printf("  read=%d\n", r != NULL);
    EVP_PKEY_free(r);
    printf("i2d pkcs8 enc=%d\n", i2d_PKCS8PrivateKey_bio(b, ed, EVP_aes_128_cbc(), "k8", 2,
                                                         NULL, NULL));
    n = (long)BIO_ctrl_pending(b);
    printf("  der>100=%d\n", n > 100);
    (void)BIO_reset(b);
    EVP_PKEY_free(ed);
    EVP_PKEY_free(ec);
    BIO_free(b);
}

/* --- chained reads and errors -------------------------------------------- */

static const char BAD_BLOCK[] =
    "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";

static void section_reading(void)
{
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, SEED, 32);
    BIO *b = BIO_new(BIO_s_mem());
    EVP_PKEY *r;

    printf("== reading\n");
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("empty=%d\n", r != NULL);
    first("empty");
    BIO_puts(b, "garbage\n");
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("garbage=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
    first("garbage");
    BIO_puts(b, "junk before\n");
    PEM_write_bio_PrivateKey(b, ed, NULL, NULL, 0, NULL, NULL);
    BIO_puts(b, "junk after\n");
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("junk=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
    EVP_PKEY_free(r);
    (void)BIO_reset(b);
    PEM_write_bio_PUBKEY(b, ed);
    PEM_write_bio_PrivateKey(b, ed, NULL, NULL, 0, NULL, NULL);
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("skip pub=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
    EVP_PKEY_free(r);
    PEM_write_bio_PrivateKey(b, ed, NULL, NULL, 0, NULL, NULL);
    PEM_write_bio_PUBKEY(b, ed);
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("priv first pending=%ld\n", (long)BIO_ctrl_pending(b));
    EVP_PKEY_free(r);
    r = PEM_read_bio_PUBKEY(b, NULL, NULL, NULL);
    printf("then pub=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
    EVP_PKEY_free(r);
    PEM_write_bio_PrivateKey(b, ed, NULL, NULL, 0, NULL, NULL);
    r = PEM_read_bio_PUBKEY(b, NULL, NULL, NULL);
    printf("pub from priv=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
    first("pub from priv");
    BIO_puts(b, BAD_BLOCK);
    PEM_write_bio_PrivateKey(b, ed, NULL, NULL, 0, NULL, NULL);
    PEM_write_bio_PUBKEY(b, ed);
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("bad then good=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
    first("bad then good");
    EVP_PKEY_free(r);
    (void)BIO_reset(b);
    BIO_puts(b, BAD_BLOCK);
    PEM_write_bio_PUBKEY(b, ed);
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("bad then pub=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
    first("bad then pub");
    (void)BIO_reset(b);
    BIO_puts(b, BAD_BLOCK);
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("bad only=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
    first("bad only");
    BIO_puts(b, ED_PBES2_AES256);
    PEM_write_bio_PUBKEY(b, ed);
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, "bad");
    printf("bad password pending=%ld\n", (long)BIO_ctrl_pending(b));
    first("bad password");
    (void)BIO_reset(b);
    BIO_puts(b, "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n");
    r = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("no END=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
    first("no END");
    (void)BIO_reset(b);
    BIO_free(b);
    EVP_PKEY_free(ed);
}

static void section_der_errors(void)
{
    static const unsigned char junk[] = {0x30, 0x03, 0x02, 0x01, 0x00};
    EVP_PKEY *ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, SEED, 32);
    EVP_PKEY *ec = ec_key();
    unsigned char *der = NULL, big[300];
    const unsigned char *p;
    EVP_PKEY *r;
    int n;

    printf("== der errors\n");
    p = junk;
    r = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, sizeof(junk));
    printf("rsa junk=%d adv=%ld\n", r != NULL, (long)(p - junk));
    first("rsa junk");
    p = junk;
    r = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, sizeof(junk));
    printf("ec junk=%d\n", r != NULL);
    first("ec junk");
    p = junk;
    r = d2i_PrivateKey(EVP_PKEY_ED25519, NULL, &p, sizeof(junk));
    printf("ed junk=%d\n", r != NULL);
    first("ed junk");
    p = junk;
    r = d2i_AutoPrivateKey(NULL, &p, sizeof(junk));
    printf("auto junk=%d\n", r != NULL);
    first("auto junk");
    p = junk;
    r = d2i_PUBKEY(NULL, &p, sizeof(junk));
    printf("pub junk=%d\n", r != NULL);
    first("pub junk");
    p = junk;
    r = d2i_PrivateKey(9999, NULL, &p, sizeof(junk));
    printf("type 9999=%d\n", r != NULL);
    first("type 9999");
    n = i2d_PrivateKey(ed, &der);
    p = der;
    r = d2i_PrivateKey(EVP_PKEY_X25519, NULL, &p, n);
    printf("ed as x25519=%d adv=%ld\n", r != NULL, (long)(p - der));
    first("ed as x25519");
    p = der;
    r = d2i_AutoPrivateKey(NULL, &p, n - 1);
    printf("short=%d\n", r != NULL);
    first("short");
    p = der;
    r = d2i_AutoPrivateKey(NULL, &p, 0);
    printf("len 0=%d\n", r != NULL);
    first("len 0");
    OPENSSL_free(der);
    der = NULL;
    n = i2d_PrivateKey(ec, &der);
    memcpy(big, der, (size_t)n);
    big[n] = 0x05;
    big[n + 1] = 0x00;
    p = big;
    r = d2i_AutoPrivateKey(NULL, &p, n + 2);
    printf("trailing=%d adv=%ld n=%d\n", r != NULL, (long)(p - big), n);
    EVP_PKEY_free(r);
    p = big;
    r = d2i_PrivateKey(EVP_PKEY_RSA, NULL, &p, n);
    printf("ec as rsa=%d\n", r != NULL);
    first("ec as rsa");
    p = big;
    r = d2i_PrivateKey(EVP_PKEY_EC, NULL, &p, n);
    printf("ec as ec=%d eq=%d\n", r != NULL, r != NULL && EVP_PKEY_eq(r, ec) == 1);
    EVP_PKEY_free(r);
    OPENSSL_free(der);
    {
        BIO *b = BIO_new(BIO_s_mem());

        BIO_puts(b, "xyz");
        r = d2i_PrivateKey_bio(b, NULL);
        printf("d2i bio junk=%d pending=%ld\n", r != NULL, (long)BIO_ctrl_pending(b));
        first("d2i bio junk");
        r = d2i_PUBKEY_bio(b, NULL);
        printf("d2i pub bio empty=%d\n", r != NULL);
        first("d2i pub bio empty");
        BIO_free(b);
    }
    EVP_PKEY_free(ed);
    EVP_PKEY_free(ec);
}

static void section_encode_errors(void)
{
    BIO *b = BIO_new(BIO_s_mem());
    EVP_PKEY *em = EVP_PKEY_new();
    EVP_PKEY *hy = EVP_PKEY_Q_keygen(NULL, NULL, "X25519MLKEM768");

    printf("== encode errors\n");
    printf("empty PrivateKey=%d\n", PEM_write_bio_PrivateKey(b, em, NULL, NULL, 0, NULL, NULL));
    first("empty PrivateKey");
    printf("empty PKCS8=%d\n", PEM_write_bio_PKCS8PrivateKey(b, em, NULL, NULL, 0, NULL, NULL));
    first("empty PKCS8");
    printf("empty PUBKEY=%d\n", PEM_write_bio_PUBKEY(b, em));
    first("empty PUBKEY");
    printf("empty traditional=%d\n",
           PEM_write_bio_PrivateKey_traditional(b, em, NULL, NULL, 0, NULL, NULL));
    first("empty traditional");
    printf("empty i2d_PrivateKey=%d\n", i2d_PrivateKey(em, NULL));
    first("empty i2d_PrivateKey");
    printf("empty i2d_PUBKEY=%d\n", i2d_PUBKEY(em, NULL));
    first("empty i2d_PUBKEY");
    printf("empty i2d_PUBKEY_bio=%d\n", i2d_PUBKEY_bio(b, em));
    first("empty i2d_PUBKEY_bio");
    printf("null PrivateKey=%d\n", PEM_write_bio_PrivateKey(b, NULL, NULL, NULL, 0, NULL, NULL));
    first("null PrivateKey");
    printf("null PUBKEY=%d\n", PEM_write_bio_PUBKEY(b, NULL));
    first("null PUBKEY");
    printf("null i2d_PUBKEY=%d\n", i2d_PUBKEY(NULL, NULL));
    first("null i2d_PUBKEY");
    printf("hybrid PrivateKey=%d\n", PEM_write_bio_PrivateKey(b, hy, NULL, NULL, 0, NULL, NULL));
    first("hybrid PrivateKey");
    printf("hybrid PUBKEY=%d\n", PEM_write_bio_PUBKEY(b, hy));
    first("hybrid PUBKEY");
    printf("hybrid i2d_PrivateKey=%d\n", i2d_PrivateKey(hy, NULL));
    first("hybrid i2d_PrivateKey");
    printf("pending=%ld\n", (long)BIO_ctrl_pending(b));
    EVP_PKEY_free(em);
    EVP_PKEY_free(hy);
    BIO_free(b);
}

int main(void)
{
    section_bio_mem();
    section_bio_file();
    section_printf();
    section_keys();
    section_encrypted();
    section_reading();
    section_der_errors();
    section_encode_errors();
    return 0;
}
