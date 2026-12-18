/*
 * Differential test of compat-openssl sub-batch 4c (RSA EVP_PKEY): same binary
 * run with the OpenSSL 4.0 libcrypto and with OpenTLS's, outputs
 * compared byte for byte.
 *
 * Key: "testRSA2048" from RFC 9500 (public test keys, published for this
 * use: not a secret). PKCS#1 v1.5 signatures are deterministic and
 * compared; PSS and OAEP (randomised) are verified by round trip.
 *
 * Intended deviations excluded (policy_lot4c.c): RSAES-PKCS1-v1_5
 * (OpenSSL's default encryption padding), OAEP-SHA-1 (default OAEP
 * digest), raw RSA, X9.31, keys < 2048 bits. OpenSSL distinguishes the
 * exact cause of a refused RSA signature (padding, salt…), OpenTLS does
 * not: for these cases only the return code is compared.
 */
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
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

static const char *RSA_N =
    "B0F9E81943A7AE9892AADE17CA7C40F8744FED2F8148E6C8EAA27B7D001548FB"
    "5192AB28B56C5060B118CCD131E594874C6CA989B56C27296F09FB93A034DF32"
    "E97C6FF0998CFD8E6F42DDA58ACD1FA97986F144F3D154D67650175E6854B3A9"
    "52003BC06887B8455AC2B19F7B2F76504EBC98EC945571B07892150DDC6A74CA"
    "0FBCD35497CE81534DAF9418844B13AEA31F9D5A6B9557BBDF619EFD4E887F2D"
    "42B8DD8BC987EAE1BF89CAB85EE21E356305DF6C07A8838E3EF41C595DCCE43D"
    "AFC49123EF4D8ABBA93D3905E4028D7BA91484A27596E07B4B6ED992F077B524"
    "D3DCFE7DDD5549BE7CCE8DA035CFA0B3FB8F9E46F732B2A86B460165C08F5313";
static const char *RSA_E =
    "10001";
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

/* BIGNUM parameter (native order) from hexadecimal. */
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

static EVP_PKEY *load(int private_key)
{
    static unsigned char bufs[8][300];
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[9];
    int n = 0;

    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_N, RSA_N, bufs[0]);
    p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_E, RSA_E, bufs[1]);
    if (private_key) {
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_D, RSA_D, bufs[2]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_FACTOR1, RSA_P, bufs[3]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_FACTOR2, RSA_Q, bufs[4]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT1, RSA_DP, bufs[5]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT2, RSA_DQ, bufs[6]);
        p[n++] = bn_param(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, RSA_QINV, bufs[7]);
    }
    p[n] = OSSL_PARAM_construct_end();
    EVP_PKEY_fromdata_init(c);
    printf("fromdata(%s)=%d\n", private_key ? "pair" : "public",
           EVP_PKEY_fromdata(c, &k, private_key ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, p));
    errs("fromdata");
    EVP_PKEY_CTX_free(c);
    return k;
}

static void info(const char *tag, EVP_PKEY *k)
{
    printf("%s: id=%d", tag, EVP_PKEY_get_id(k));
    printf(" bits=%d", EVP_PKEY_get_bits(k));
    printf(" sec=%d", EVP_PKEY_get_security_bits(k));
    printf(" size=%d", EVP_PKEY_get_size(k));
    printf(" name=%s desc=%s is_a=%d %d\n", EVP_PKEY_get0_type_name(k), EVP_PKEY_get0_description(k),
           EVP_PKEY_is_a(k, "RSA"), EVP_PKEY_is_a(k, "rsaEncryption"));
    errs(tag);
}

static void section_keys(EVP_PKEY *k, EVP_PKEY *pub)
{
    static const char *names[] = {"n", "e", "d", "rsa-factor1", "rsa-factor2", "rsa-exponent1",
                                  "rsa-exponent2", "rsa-coefficient1", NULL};
    size_t len;

    printf("== keys\n");
    info("pair", k);
    info("public", pub);
    for (int i = 0; names[i] != NULL; i++) {
        BIGNUM *b = NULL;
        int r = EVP_PKEY_get_bn_param(k, names[i], &b);
        char *s = r ? BN_bn2hex(b) : NULL;

        printf("bn %s=%d %.24s\n", names[i], r, s ? s : "-");
        OPENSSL_free(s);
        BN_free(b);
        b = NULL;
        printf("  public %s=%d\n", names[i], EVP_PKEY_get_bn_param(pub, names[i], &b));
        BN_free(b);
    }
    printf("eq=%d\n", EVP_PKEY_eq(k, pub));
    len = 0;
    printf("raw pub=%d\n", EVP_PKEY_get_raw_public_key(k, NULL, &len));
    ERR_clear_error();
    {
        EVP_PKEY *g = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048), *g2 = NULL;
        EVP_PKEY_CTX *c;

        info("Q_keygen", g);
        c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
        EVP_PKEY_keygen_init(c);
        printf("set bits=%d", EVP_PKEY_CTX_set_rsa_keygen_bits(c, 3072));
        printf(" keygen=%d\n", EVP_PKEY_keygen(c, &g2));
        info("gen3072", g2);
        EVP_PKEY_free(g);
        EVP_PKEY_free(g2);
        EVP_PKEY_CTX_free(c);
    }
}

static void section_sign(EVP_PKEY *k, EVP_PKEY *pub)
{
    static const char *mds[] = {"SHA256", "SHA384", "SHA512", "SHA3-256", NULL};
    unsigned char sig[600], sig2[600];
    size_t len, len2;

    printf("== sign pkcs1\n");
    for (int i = 0; mds[i] != NULL; i++) {
        EVP_MD_CTX *m = EVP_MD_CTX_new();
        EVP_PKEY_CTX *pc = NULL;

        printf("%s init=%d", mds[i], EVP_DigestSignInit_ex(m, &pc, mds[i], NULL, NULL, k, NULL));
        len = 0;
        printf(" size=%d", EVP_DigestSign(m, NULL, &len, (const unsigned char *)"abc", 3));
        printf(" len=%zu", len);
        len = sizeof(sig);
        printf(" sign=%d ", EVP_DigestSign(m, sig, &len, (const unsigned char *)"abc", 3));
        hex("sig", sig, 32);
        len2 = sizeof(sig2);
        printf("  again (cumulative)=%d same=%d\n", EVP_DigestSign(m, sig2, &len2, (const unsigned char *)"abc", 3),
               memcmp(sig, sig2, len) == 0);
        EVP_MD_CTX_reset(m);
        EVP_DigestSignInit_ex(m, NULL, mds[i], NULL, NULL, k, NULL);
        EVP_DigestSignUpdate(m, "a", 1);
        EVP_DigestSignUpdate(m, "bc", 2);
        len2 = sizeof(sig2);
        printf("  stream=%d", EVP_DigestSignFinal(m, sig2, &len2));
        printf(" same=%d\n", len2 == len && memcmp(sig, sig2, len) == 0);
        EVP_MD_CTX_reset(m);
        EVP_DigestVerifyInit_ex(m, NULL, mds[i], NULL, NULL, pub, NULL);
        printf("  verify=%d\n", EVP_DigestVerify(m, sig, len, (const unsigned char *)"abc", 3));
        EVP_MD_CTX_reset(m);
        EVP_DigestVerifyInit_ex(m, NULL, mds[i], NULL, NULL, pub, NULL);
        sig[100] ^= 1;
        printf("  bad=%d\n", EVP_DigestVerify(m, sig, len, (const unsigned char *)"abc", 3));
        ERR_clear_error();
        sig[100] ^= 1;
        EVP_MD_CTX_reset(m);
        EVP_DigestVerifyInit_ex(m, NULL, mds[i], NULL, NULL, pub, NULL);
        printf("  short=%d\n", EVP_DigestVerify(m, sig, len - 1, (const unsigned char *)"abc", 3));
        errs("short");
        EVP_MD_CTX_reset(m);
        EVP_DigestVerifyInit_ex(m, NULL, mds[i], NULL, NULL, pub, NULL);
        printf("  other=%d\n", EVP_DigestVerify(m, sig, len, (const unsigned char *)"abd", 3));
        ERR_clear_error();
        EVP_MD_CTX_free(m);
    }
    {
        EVP_MD_CTX *m = EVP_MD_CTX_new();

        printf("default md init=%d", EVP_DigestSignInit(m, NULL, NULL, NULL, k));
        len2 = sizeof(sig2);
        printf(" sign=%d ", EVP_DigestSign(m, sig2, &len2, (const unsigned char *)"abc", 3));
        hex("sig", sig2, 32);
        EVP_MD_CTX_reset(m);
        EVP_DigestSignInit(m, NULL, EVP_sha256(), NULL, k);
        len = 10;
        printf("small=%d", EVP_DigestSign(m, sig, &len, (const unsigned char *)"abc", 3));
        printf(" len=%zu\n", len);
        errs("small");
        EVP_MD_CTX_free(m);
    }

    printf("== sign pss\n");
    {
        static const int salts[] = {-1, -2, -3, -4, 0, 32, 48};
        for (int i = 0; i < 7; i++) {
            EVP_MD_CTX *m = EVP_MD_CTX_new();
            EVP_PKEY_CTX *pc = NULL;
            int r;

            EVP_DigestSignInit(m, &pc, EVP_sha384(), NULL, k);
            r = EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING);
            printf("salt %d: pad=%d", salts[i], r);
            printf(" saltlen=%d", EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, salts[i]));
            printf(" mgf1=%d", EVP_PKEY_CTX_set_rsa_mgf1_md(pc, EVP_sha256()));
            len = sizeof(sig);
            printf(" sign=%d len=%zu", EVP_DigestSign(m, sig, &len, (const unsigned char *)"msg", 3), len);
            EVP_MD_CTX_reset(m);
            EVP_DigestVerifyInit(m, &pc, EVP_sha384(), NULL, pub);
            EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING);
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, salts[i]);
            EVP_PKEY_CTX_set_rsa_mgf1_md(pc, EVP_sha256());
            printf(" verify=%d\n", EVP_DigestVerify(m, sig, len, (const unsigned char *)"msg", 3));
            errs("pss");
            EVP_MD_CTX_reset(m);
            EVP_DigestVerifyInit(m, &pc, EVP_sha384(), NULL, pub);
            EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING);
            EVP_PKEY_CTX_set_rsa_mgf1_md(pc, EVP_sha256());
            printf("  verify auto=%d", EVP_DigestVerify(m, sig, len, (const unsigned char *)"msg", 3));
            EVP_MD_CTX_reset(m);
            EVP_DigestVerifyInit(m, &pc, EVP_sha384(), NULL, pub);
            printf(" as pkcs1=%d\n", EVP_DigestVerify(m, sig, len, (const unsigned char *)"msg", 3));
            ERR_clear_error();
            EVP_MD_CTX_free(m);
        }
    }
    {
        EVP_MD_CTX *m = EVP_MD_CTX_new();
        EVP_PKEY_CTX *pc = NULL;

        EVP_DigestSignInit(m, &pc, EVP_sha256(), NULL, k);
        printf("saltlen without pss=%d\n", EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, 20));
        errs("nopss");
        printf("pad oaep on sign=%d\n", EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_OAEP_PADDING));
        errs("oaepsign");
        printf("pad none on sign=%d\n", EVP_PKEY_CTX_set_rsa_padding(pc, RSA_NO_PADDING));
        errs("nonesign");
        printf("pad 7=%d\n", EVP_PKEY_CTX_set_rsa_padding(pc, 7));
        errs("pad7");
        EVP_MD_CTX_free(m);
    }

    printf("== pkey_sign\n");
    {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
        unsigned char dg[48];

        for (int i = 0; i < 48; i++)
            dg[i] = (unsigned char)(i * 5);
        EVP_PKEY_sign_init(c);
        printf("set md=%d", EVP_PKEY_CTX_set_signature_md(c, EVP_sha256()));
        len = 0;
        printf(" size=%d", EVP_PKEY_sign(c, NULL, &len, dg, 32));
        printf(" len=%zu", len);
        len = sizeof(sig);
        printf(" sign=%d ", EVP_PKEY_sign(c, sig, &len, dg, 32));
        hex("sig", sig, 32);
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new(pub, NULL);
        EVP_PKEY_verify_init(c);
        EVP_PKEY_CTX_set_signature_md(c, EVP_sha256());
        printf("verify=%d\n", EVP_PKEY_verify(c, sig, len, dg, 32));
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new(k, NULL);
        EVP_PKEY_sign_init(c);
        len = sizeof(sig);
        printf("no md sign=%d ", EVP_PKEY_sign(c, sig, &len, dg, 20));
        hex("sig", sig, 32);
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new(pub, NULL);
        EVP_PKEY_verify_init(c);
        printf("no md verify=%d\n", EVP_PKEY_verify(c, sig, len, dg, 20));
        EVP_PKEY_CTX_free(c);
    }
}

static void section_oaep(EVP_PKEY *k, EVP_PKEY *pub)
{
    static const char *mds[] = {"SHA256", "SHA384", "SHA512", NULL};

    printf("== oaep\n");
    for (int i = 0; mds[i] != NULL; i++) {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pub, NULL);
        unsigned char ct[300], pt[300], *lab = OPENSSL_malloc(5);
        size_t len, pl;
        EVP_MD *md = EVP_MD_fetch(NULL, mds[i], NULL);

        memcpy(lab, "label", 5);
        printf("%s init=%d", mds[i], EVP_PKEY_encrypt_init(c));
        printf(" pad=%d", EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING));
        printf(" md=%d", EVP_PKEY_CTX_set_rsa_oaep_md(c, md));
        printf(" mgf1=%d", EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha256()));
        printf(" label=%d\n", EVP_PKEY_CTX_set0_rsa_oaep_label(c, lab, 5));
        len = 0;
        printf("  size=%d", EVP_PKEY_encrypt(c, NULL, &len, (const unsigned char *)"secret", 6));
        printf(" len=%zu", len);
        len = sizeof(ct);
        printf(" enc=%d len=%zu\n", EVP_PKEY_encrypt(c, ct, &len, (const unsigned char *)"secret", 6), len);
        {
            unsigned char big[300] = {0};
            size_t bl = sizeof(ct);

            printf("  too long=%d\n", EVP_PKEY_encrypt(c, ct + 0, &bl, big, 250));
            errs("toolong");
            len = 256;
        }
        len = sizeof(ct);
        EVP_PKEY_encrypt(c, ct, &len, (const unsigned char *)"secret", 6);
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new(k, NULL);
        lab = OPENSSL_malloc(5);
        memcpy(lab, "label", 5);
        EVP_PKEY_decrypt_init(c);
        EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING);
        EVP_PKEY_CTX_set_rsa_oaep_md(c, md);
        EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha256());
        EVP_PKEY_CTX_set0_rsa_oaep_label(c, lab, 5);
        pl = 0;
        printf("  dec size=%d", EVP_PKEY_decrypt(c, NULL, &pl, ct, len));
        printf(" pl=%zu", pl);
        pl = sizeof(pt);
        printf(" dec=%d pl=%zu same=%d\n", EVP_PKEY_decrypt(c, pt, &pl, ct, len), pl, memcmp(pt, "secret", 6) == 0);
        ct[7] ^= 1;
        pl = sizeof(pt);
        printf("  dec bad=%d\n", EVP_PKEY_decrypt(c, pt, &pl, ct, len));
        errs("decbad");
        pl = 10;
        printf("  dec small=%d\n", EVP_PKEY_decrypt(c, pt, &pl, ct, len));
        errs("decsmall");
        pl = sizeof(pt);
        printf("  dec short ct=%d\n", EVP_PKEY_decrypt(c, pt, &pl, ct, len - 1));
        errs("decshort");
        EVP_PKEY_CTX_free(c);
        EVP_MD_free(md);
    }
    {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(pub, NULL);
        unsigned char ct[300];
        size_t len = 10;

        EVP_PKEY_encrypt_init(c);
        EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING);
        EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256());
        printf("enc small out=%d len=%zu\n", EVP_PKEY_encrypt(c, ct, &len, (const unsigned char *)"x", 1), len);
        errs("encsmall");
        printf("enc pss pad=%d\n", EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PSS_PADDING));
        errs("encpss");
        EVP_PKEY_CTX_free(c);
    }
}

int main(void)
{
    EVP_PKEY *k = load(1), *pub = load(0);

    section_keys(k, pub);
    section_sign(k, pub);
    section_oaep(k, pub);
    EVP_PKEY_free(k);
    EVP_PKEY_free(pub);
    return 0;
}
