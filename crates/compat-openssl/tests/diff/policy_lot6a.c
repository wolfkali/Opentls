/*
 * Security policy refusals and deviations for RSA-PSS keys
 * (batch 6a): run with the OpenTLS libcrypto only, output
 * compared with policy_lot6a.expected.
 *
 * - restriction to SHA-1 (digest or MGF1) refused, including through the
 *   RFC 4055 default values (empty parameters, salt only);
 * - unspecified MGF1: that of the message (OpenSSL then imposes
 *   MGF1-SHA-1, refused); such a key written by OpenSSL is refused.
 *
 * Key: "testRSA2048" from RFC 9500 (public test key); RSA-PSS public
 * keys produced from it by OpenSSL 4.0.3.
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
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

static const char *RSA_N =
    "B0F9E81943A7AE9892AADE17CA7C40F8744FED2F8148E6C8EAA27B7D001548FB"
    "5192AB28B56C5060B118CCD131E594874C6CA989B56C27296F09FB93A034DF32"
    "E97C6FF0998CFD8E6F42DDA58ACD1FA97986F144F3D154D67650175E6854B3A9"
    "52003BC06887B8455AC2B19F7B2F76504EBC98EC945571B07892150DDC6A74CA"
    "0FBCD35497CE81534DAF9418844B13AEA31F9D5A6B9557BBDF619EFD4E887F2D"
    "42B8DD8BC987EAE1BF89CAB85EE21E356305DF6C07A8838E3EF41C595DCCE43D"
    "AFC49123EF4D8ABBA93D3905E4028D7BA91484A27596E07B4B6ED992F077B524"
    "D3DCFE7DDD5549BE7CCE8DA035CFA0B3FB8F9E46F732B2A86B460165C08F5313";

/* RSA-PSS restricted to SHA-1 everywhere (empty parameters: RFC 4055 defaults). */
static const char PSS_SHA1_PUB[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQowAAOCAQ8AMIIBCgKCAQEAsPnoGUOnrpiSqt4XynxA\n"
    "+HRP7S+BSObI6qJ7fQAVSPtRkqsotWxQYLEYzNEx5ZSHTGypibVsJylvCfuToDTf\n"
    "Mul8b/CZjP2Ob0LdpYrNH6l5hvFE89FU1nZQF15oVLOpUgA7wGiHuEVawrGfey92\n"
    "UE68mOyUVXGweJIVDdxqdMoPvNNUl86BU02vlBiESxOuox+dWmuVV7vfYZ79Toh/\n"
    "LUK43YvJh+rhv4nKuF7iHjVjBd9sB6iDjj70HFldzOQ9r8SRI+9NirupPTkF5AKN\n"
    "e6kUhKJ1luB7S27ZkvB3tSTT3P593VVJvnzOjaA1z6Cz+4+eRvcysqhrRgFlwI9T\n"
    "EwIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

/* RSA-PSS SHA-256, salt 32, MGF1 absent (hence MGF1-SHA-1 for OpenSSL). */
static const char PSS_MGF1_SHA1_PUB[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBODAjBgkqhkiG9w0BAQowFqAPMA0GCWCGSAFlAwQCAQUAogMCASADggEPADCC\n"
    "AQoCggEBALD56BlDp66YkqreF8p8QPh0T+0vgUjmyOqie30AFUj7UZKrKLVsUGCx\n"
    "GMzRMeWUh0xsqYm1bCcpbwn7k6A03zLpfG/wmYz9jm9C3aWKzR+peYbxRPPRVNZ2\n"
    "UBdeaFSzqVIAO8Boh7hFWsKxn3svdlBOvJjslFVxsHiSFQ3canTKD7zTVJfOgVNN\n"
    "r5QYhEsTrqMfnVprlVe732Ge/U6Ify1CuN2LyYfq4b+Jyrhe4h41YwXfbAeog44+\n"
    "9BxZXczkPa/EkSPvTYq7qT05BeQCjXupFISidZbge0tu2ZLwd7Uk09z+fd1VSb58\n"
    "zo2gNc+gs/uPnkb3MrKoa0YBZcCPUxMCAwEAAQ==\n"
    "-----END PUBLIC KEY-----\n";

static EVP_PKEY *load(const char *md, const char *mgf, int salt)
{
    static unsigned char n[300], e[4];
    static int s;
    OSSL_PARAM p[6];
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "RSA-PSS", NULL);
    EVP_PKEY *k = NULL;
    BIGNUM *b = NULL;
    int i = 0, len;

    BN_hex2bn(&b, RSA_N);
    len = BN_num_bytes(b);
    BN_bn2nativepad(b, n, len);
    BN_free(b);
    e[0] = 1;
    e[1] = 0;
    e[2] = 1;
    p[i++] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_N, n, (size_t)len);
    p[i++] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_E, e, 3);
    s = salt;
    if (md != NULL)
        p[i++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_RSA_DIGEST, (char *)md, 0);
    if (mgf != NULL)
        p[i++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_RSA_MGF1_DIGEST, (char *)mgf, 0);
    if (salt >= 0)
        p[i++] = OSSL_PARAM_construct_int(OSSL_PKEY_PARAM_RSA_PSS_SALTLEN, &s);
    p[i] = OSSL_PARAM_construct_end();
    EVP_PKEY_fromdata_init(c);
    printf("fromdata(md=%s mgf1=%s salt=%d)=", md ? md : "-", mgf ? mgf : "-", salt);
    printf("%d ", EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, p));
    errs("fromdata");
    EVP_PKEY_CTX_free(c);
    return k;
}

static void keygen(const char *md, const char *mgf, int salt)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "RSA-PSS", NULL);
    EVP_PKEY *k = NULL;

    EVP_PKEY_keygen_init(c);
    printf("keygen(md=%s mgf1=%s salt=%d): ", md ? md : "-", mgf ? mgf : "-", salt);
    if (md != NULL)
        printf("md=%d ", EVP_PKEY_CTX_set_rsa_pss_keygen_md_name(c, md, NULL));
    if (mgf != NULL)
        printf("mgf1=%d ", EVP_PKEY_CTX_set_rsa_pss_keygen_mgf1_md_name(c, mgf));
    if (salt >= 0)
        printf("salt=%d ", EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen(c, salt));
    printf("generate=%d ", EVP_PKEY_generate(c, &k));
    errs("keygen");
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
}

static void read_pub(const char *tag, const char *pem)
{
    BIO *b = BIO_new_mem_buf(pem, -1);
    EVP_PKEY *k = PEM_read_bio_PUBKEY(b, NULL, NULL, NULL);

    printf("%s=%s ", tag, k != NULL ? "key" : "NULL");
    errs(tag);
    EVP_PKEY_free(k);
    BIO_free(b);
}

int main(void)
{
    EVP_PKEY *k;
    char name[64];
    size_t l;
    BIO *out = BIO_new_fp(stdout, BIO_NOCLOSE);

    printf("== SHA-1 restrictions\n");
    k = load("SHA1", "SHA256", 20);
    EVP_PKEY_free(k);
    k = load("SHA256", "SHA1", 32);
    EVP_PKEY_free(k);
    k = load(NULL, NULL, 20);
    EVP_PKEY_free(k);
    k = load(NULL, "SHA256", -1);
    EVP_PKEY_free(k);
    read_pub("spki sha1 (empty params)", PSS_SHA1_PUB);
    read_pub("spki mgf1 absent (sha1)", PSS_MGF1_SHA1_PUB);

    printf("== MGF1 not given: message digest\n");
    k = load("SHA256", NULL, 32);
    name[0] = '\0';
    printf("mgf1 param=%d", EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_RSA_MGF1_DIGEST,
                                                          name, sizeof(name), &l));
    printf(" (%s)\n", name);
    PEM_write_bio_PUBKEY(out, k);
    EVP_PKEY_free(k);

    printf("== key generation\n");
    keygen("SHA1", NULL, -1);
    keygen("SHA256", "SHA1", -1);
    keygen(NULL, NULL, 32);
    keygen(NULL, "SHA256", -1);
    keygen("SHAKE256", NULL, -1);
    BIO_free(out);
    return 0;
}
