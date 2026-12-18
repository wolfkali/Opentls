/*
 * Differential test of compat-openssl batch 7a (X.509 certificates: reading,
 * names, chains, dates, extensions, checks, printing): same binary
 * run with the OpenSSL 4.0 libcrypto and with OpenTLS's, outputs
 * compared.
 *
 * Test certificates (public, without a private key) produced by OpenSSL
 * 4.0.3: EC P-256 root, RSA-2048 intermediate, Ed25519 leaf with
 * alternative names (DNS, wildcard, IPv4, IPv6, email), UTF-8 names and a
 * multi-valued RDN.
 */
/* X509_NAME_get_text_by_NID: deprecated since OpenSSL 4.0, still exported. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static const char ROOT_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBsTCCAVegAwIBAgIBATAKBggqhkjOPQQDAjBAMQswCQYDVQQGEwJGUjEVMBMG\n"
    "A1UECgwMT3BlblRMUyBUZXN0MRowGAYDVQQDDBFPcGVuVExTIFRlc3QgUm9vdDAe\n"
    "Fw0yNjAxMDEwMDAwMDBaFw00NjAxMDEwMDAwMDBaMEAxCzAJBgNVBAYTAkZSMRUw\n"
    "EwYDVQQKDAxPcGVuVExTIFRlc3QxGjAYBgNVBAMMEU9wZW5UTFMgVGVzdCBSb290\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEz9sx8ph7/Oj4PAs88z0315Myt4zj\n"
    "qGrCKPvoz/O4nkkXD/nPF0L5Ff4yZLssOiQXoRj2Pec79mBktxQJb8tCwqNCMEAw\n"
    "DwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFL2ddQwt\n"
    "X7g875HtPmWR8YYyp7X7MAoGCCqGSM49BAMCA0gAMEUCIHx5mWrB/f6DsuDOzxcL\n"
    "RP36uFRBPSiABGEbpHWDio79AiEAidBNK1Zpe1VvTwePkkdKlOLMblbeYZoSpU7i\n"
    "67QQry0=\n"
    "-----END CERTIFICATE-----\n"
    ;
static const char INT_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIICtjCCAl2gAwIBAgICEAEwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCRlIxFTAT\n"
    "BgNVBAoMDE9wZW5UTFMgVGVzdDEaMBgGA1UEAwwRT3BlblRMUyBUZXN0IFJvb3Qw\n"
    "HhcNMjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjBWMQswCQYDVQQGEwJGUjEV\n"
    "MBMGA1UECgwMT3BlblRMUyBUZXN0MQwwCgYDVQQLDANQS0kxIjAgBgNVBAMMGU9w\n"
    "ZW5UTFMgVGVzdCBJbnRlcm1lZGlhdGUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw\n"
    "ggEKAoIBAQDV0lzzDajsvTGH9KwJe5J9+0A8zKCm2AmQ2wqX4WLNf0MzOVPoq6bG\n"
    "s0b3K2MHKbJa1T0pESsc6CFXKm4Jzedh7KJytoMIuOq3CFUr6NgajbNa060OtI/z\n"
    "QZOo9PAAT3+6TuJk/XOFJlN7KjpWzud7UZDumTUNApt9MK1uhHgSIR0sj8qVTlHp\n"
    "ICJTPplJQ9bCQLaRh1gbEnPOGY1dUBi9kC6PkT3qcE9JtXpxkRnvN9s5rrqsM9O6\n"
    "NJRBN2oJbxtzPOgk2w9gUnat5xvgJidET3UwnG2LxqjosOC9wCeCRlTsTUqy7hGO\n"
    "I3MB/7ZZcIGcvzzjQNeMYEacbQZV07uxAgMBAAGjZjBkMBIGA1UdEwEB/wQIMAYB\n"
    "Af8CAQAwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBSlF3xtYqRgktT6eYaHuX1b\n"
    "pt5pwzAfBgNVHSMEGDAWgBS9nXUMLV+4PO+R7T5lkfGGMqe1+zAKBggqhkjOPQQD\n"
    "AgNHADBEAiAFsNQ5m5XT8V9napa4D/hlkYk3o+ukU5AGTwLC4aR15AIgImRDGcOR\n"
    "NB2T07ifeETWYO8RpHKdVqswnNH2tqsSFs0=\n"
    "-----END CERTIFICATE-----\n"
    ;
static const char LEAF_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDXzCCAkegAwIBAgIJAKGyw9Tl9gcYMA0GCSqGSIb3DQEBCwUAMFYxCzAJBgNV\n"
    "BAYTAkZSMRUwEwYDVQQKDAxPcGVuVExTIFRlc3QxDDAKBgNVBAsMA1BLSTEiMCAG\n"
    "A1UEAwwZT3BlblRMUyBUZXN0IEludGVybWVkaWF0ZTAeFw0yNjA2MDEwMDAwMDBa\n"
    "Fw0yNzA2MDEwMDAwMDBaMIGoMQswCQYDVQQGEwJGUjEXMBUGA1UECAwOw45sZS1k\n"
    "ZS1GcmFuY2UxDjAMBgNVBAcMBVBhcmlzMRowGAYDVQQKDBFTb2Npw6l0w6kgRXhl\n"
    "bXBsZTEYMAoGA1UECwwDT3BzMAoGA1UECwwDV2ViMRgwFgYDVQQDDA93d3cuZXhh\n"
    "bXBsZS5jb20xIDAeBgkqhkiG9w0BCQEWEWFkbWluQGV4YW1wbGUuY29tMCowBQYD\n"
    "K2VwAyEAkttn4loy42/YQC34MzBfQjn40wvnAeiGmg9DYbuvEcWjgdYwgdMwDAYD\n"
    "VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEG\n"
    "CCsGAQUFBwMCMFQGA1UdEQRNMEuCD3d3dy5leGFtcGxlLmNvbYINKi5leGFtcGxl\n"
    "Lm9yZ4cEwAACAYcQIAENuAAAAAAAAAAAAAAAAYERYWRtaW5AZXhhbXBsZS5jb20w\n"
    "HQYDVR0OBBYEFBwcDgfTQCSr7eSdx3I0TIEbhhKEMB8GA1UdIwQYMBaAFKUXfG1i\n"
    "pGCS1Pp5hoe5fVum3mnDMA0GCSqGSIb3DQEBCwUAA4IBAQAhUaUIEsxMAfD7pE3U\n"
    "/7wphrh7U/V4mRz9NEIfZ8cYwhL7ZeGCpNHxYcHsWPspiaC5gJ5uy0Wj4yo6maMb\n"
    "FcMvUI6/wgdaKAMWiJdsDTw/yQxkyCzfSlxLUa490qmg1dcsj2wjUM8T4mgfsDdc\n"
    "ZeugEZPFleMdltVClSGlHUlG0Byi55I4kpJVMhgzdoZU7rRhcD1FDhNLKO0W8E8u\n"
    "lWuZxX0QEnJAnB7NsrqWzQG4hVlT1NBZhqeDP5Sz2lN6U/Q7THz6yki5xQETV4lf\n"
    "93uToiJ8l+dlFt28wlu0CnflhAq9gq02pq+6hAnzg/o8qy8VFxe/lXLM8KSamr8n\n"
    "Bp22\n"
    "-----END CERTIFICATE-----\n"
    ;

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

static X509 *load(const char *pem)
{
    BIO *b = BIO_new_mem_buf(pem, -1);
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);

    BIO_free(b);
    return x;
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
    unsigned char *u = NULL;
    int n;

    printf("%s: type=%d len=%d data=", tag, ASN1_STRING_type(s), ASN1_STRING_length(s));
    hex(ASN1_STRING_get0_data(s), (size_t)ASN1_STRING_length(s));
    n = ASN1_STRING_to_UTF8(&u, s);
    printf(" utf8=%d'%s'\n", n, n >= 0 ? (char *)u : "");
    OPENSSL_free(u);
}

static void name(const char *tag, const X509_NAME *n)
{
    BIO *b = BIO_new(BIO_s_mem());
    char buf[256], small[10], *one;
    unsigned long flags[] = {XN_FLAG_COMPAT, XN_FLAG_ONELINE, XN_FLAG_RFC2253,
                             XN_FLAG_ONELINE & ~ASN1_STRFLGS_ESC_MSB, XN_FLAG_MULTILINE};
    int ok = 0;

    printf("== name %s: count=%d\n", tag, X509_NAME_entry_count(n));
    one = X509_NAME_oneline(n, NULL, 0);
    printf("oneline=%s\n", one);
    OPENSSL_free(one);
    printf("oneline(small)=%s\n", X509_NAME_oneline(n, small, sizeof(small)));
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
        printf("print_ex(%lx)=%d\n", flags[i], X509_NAME_print_ex(b, n, 2, flags[i]));
        print_bio(b);
        printf("|\n");
    }
    for (int i = 0; i < X509_NAME_entry_count(n); i++) {
        const X509_NAME_ENTRY *e = X509_NAME_get_entry(n, i);
        char obj[80];

        OBJ_obj2txt(obj, sizeof(obj), X509_NAME_ENTRY_get_object(e), 0);
        printf("  entry %d set=%d obj=%s nid=%d ", i, X509_NAME_ENTRY_set(e), obj,
               OBJ_obj2nid(X509_NAME_ENTRY_get_object(e)));
        string("value", X509_NAME_ENTRY_get_data(e));
    }
    printf("get_entry(99)=%d\n", X509_NAME_get_entry(n, 99) != NULL);
    printf("text CN=%d", X509_NAME_get_text_by_NID(n, NID_commonName, buf, sizeof(buf)));
    printf(" '%s'", buf);
    printf(" OU=%d", X509_NAME_get_text_by_NID(n, NID_organizationalUnitName, buf, sizeof(buf)));
    printf(" '%s'", buf);
    printf(" small=%d", X509_NAME_get_text_by_NID(n, NID_commonName, small, 5));
    printf(" '%s'", small);
    printf(" none=%d\n", X509_NAME_get_text_by_NID(n, NID_title, buf, sizeof(buf)));
    printf("index OU: %d", X509_NAME_get_index_by_NID(n, NID_organizationalUnitName, -1));
    printf(" %d", X509_NAME_get_index_by_NID(n, NID_organizationalUnitName, 4));
    printf(" %d", X509_NAME_get_index_by_NID(n, NID_organizationalUnitName, 5));
    printf(" bad=%d\n", X509_NAME_get_index_by_NID(n, 99999, -1));
    ERR_clear_error();
    printf("hash=%08lx", X509_NAME_hash_ex(n, NULL, NULL, &ok));
    printf(" ok=%d\n", ok);
    BIO_free(b);
}

static void cert(const char *tag, X509 *x)
{
    BIO *b = BIO_new(BIO_s_mem());
    const ASN1_INTEGER *sn = X509_get0_serialNumber(x);
    BIGNUM *bn;
    char *h;
    struct tm tm;
    unsigned char md[64];
    unsigned int mdlen = 0;

    printf("==== cert %s\n", tag);
    printf("version=%ld sig_nid=%d", X509_get_version(x), X509_get_signature_nid(x));
    printf(" (%s)\n", OBJ_nid2sn(X509_get_signature_nid(x)));
    string("serial", sn);
    printf("serial get=%ld ", ASN1_INTEGER_get(sn));
    errs("serial get");
    bn = ASN1_INTEGER_to_BN(sn, NULL);
    h = BN_bn2hex(bn);
    printf("serial bn=%s\n", h);
    OPENSSL_free(h);
    BN_free(bn);
    name("subject", X509_get_subject_name(x));
    name("issuer", X509_get_issuer_name(x));
    string("notBefore", X509_get0_notBefore(x));
    string("notAfter", X509_get0_notAfter(x));
    printf("notBefore print=%d ", ASN1_TIME_print(b, X509_get0_notBefore(x)));
    print_bio(b);
    printf("\n");
    memset(&tm, 0, sizeof(tm));
    printf("to_tm=%d %d-%d-%d %d:%d:%d wday=%d yday=%d\n",
           ASN1_TIME_to_tm(X509_get0_notAfter(x), &tm), tm.tm_year, tm.tm_mon, tm.tm_mday,
           tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_wday, tm.tm_yday);
    {
        time_t t1 = 1767225600; /* 2026-01-01 */
        time_t t2 = 1798761600; /* 2027-01-01 */
        int d = 0, s = 0;

        printf("cmp_time notBefore vs 2026-01-01=%d", X509_cmp_time(X509_get0_notBefore(x), &t1));
        printf(" vs 2027=%d", X509_cmp_time(X509_get0_notBefore(x), &t2));
        printf(" notAfter vs 2027=%d", X509_cmp_time(X509_get0_notAfter(x), &t2));
        printf(" diff=%d", ASN1_TIME_diff(&d, &s, X509_get0_notBefore(x), X509_get0_notAfter(x)));
        printf(" %d %d\n", d, s);
    }
    printf("ext count=%d\n", X509_get_ext_count(x));
    for (int i = 0; i < X509_get_ext_count(x); i++) {
        const X509_EXTENSION *e = X509_get_ext(x, i);
        char obj[80];

        OBJ_obj2txt(obj, sizeof(obj), X509_EXTENSION_get_object(e), 0);
        printf("  ext %d %s crit=%d ", i, obj, X509_EXTENSION_get_critical(e));
        string("data", X509_EXTENSION_get_data(e));
    }
    printf("ext by nid: san=%d", X509_get_ext_by_NID(x, NID_subject_alt_name, -1));
    printf(" ku=%d", X509_get_ext_by_NID(x, NID_key_usage, -1));
    printf(" ku next=%d", X509_get_ext_by_NID(x, NID_key_usage, 5));
    printf(" none=%d\n", X509_get_ext_by_NID(x, NID_crl_distribution_points, -1));
    printf("flags=%x ku=%x xku=%x ca=%d", X509_get_extension_flags(x), X509_get_key_usage(x),
           X509_get_extended_key_usage(x), X509_check_ca(x));
    printf(" self_signed=%d\n", X509_self_signed(x, 1));
    printf("pubkey id=%d", EVP_PKEY_get_id(X509_get0_pubkey(x)));
    printf(" bits=%d\n", EVP_PKEY_get_bits(X509_get0_pubkey(x)));
    printf("digest=%d ", X509_digest(x, EVP_sha256(), md, &mdlen));
    hex(md, mdlen);
    printf("\npubkey_digest=%d ", X509_pubkey_digest(x, EVP_sha256(), md, &mdlen));
    hex(md, mdlen);
    printf("\n");
    printf("print=%d\n", X509_print(b, x));
    print_bio(b);
    printf("print_ex(oneline)=%d\n", X509_print_ex(b, x, XN_FLAG_ONELINE, 0));
    print_bio(b);
    ERR_clear_error();
    BIO_free(b);
}

static void io(X509 *x)
{
    BIO *b = BIO_new(BIO_s_mem());
    unsigned char *der = NULL, buf[2048], *p2;
    const unsigned char *p;
    X509 *y, *z;
    int n;

    printf("== io\n");
    printf("PEM write=%d\n", PEM_write_bio_X509(b, x));
    print_bio(b);
    n = i2d_X509(x, NULL);
    printf("i2d len=%d", n);
    n = i2d_X509(x, &der);
    printf(" alloc=%d", n);
    p2 = buf;
    printf(" buf=%d adv=%ld\n", i2d_X509(x, &p2), (long)(p2 - buf));
    p = der;
    y = d2i_X509(NULL, &p, n);
    printf("d2i=%d adv=%ld cmp=%d\n", y != NULL, (long)(p - der), X509_cmp(x, y));
    z = X509_dup(x);
    printf("dup cmp=%d same=%d\n", X509_cmp(x, z), x == z);
    p = der;
    printf("d2i short=%d ", d2i_X509(NULL, &p, n - 1) != NULL);
    first("short");
    i2d_X509_bio(b, x);
    BIO_puts(b, "tail");
    X509_free(y);
    y = d2i_X509_bio(b, NULL);
    printf("d2i_bio=%d pending=%ld cmp=%d\n", y != NULL, (long)BIO_ctrl_pending(b), X509_cmp(x, y));
    (void)BIO_reset(b);
    BIO_puts(b, "junk\n");
    printf("PEM read none=%d ", PEM_read_bio_X509(b, NULL, NULL, NULL) != NULL);
    first("none");
    PEM_write_bio_X509(b, x);
    BIO_puts(b, "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n");
    PEM_write_bio_X509(b, z);
    X509_free(y);
    y = PEM_read_bio_X509(b, NULL, NULL, NULL);
    printf("PEM read first=%d pending>0=%d\n", y != NULL, BIO_ctrl_pending(b) > 0);
    X509_free(y);
    y = PEM_read_bio_X509(b, NULL, NULL, NULL);
    printf("PEM read second (skips key)=%d pending=%ld\n", y != NULL, (long)BIO_ctrl_pending(b));
    printf("up_ref=%d\n", X509_up_ref(y));
    X509_free(y);
    X509_free(y);
    X509_free(z);
    OPENSSL_free(der);
    BIO_free(b);
}

static void checks(X509 *root, X509 *inter, X509 *leaf)
{
    static const char *hosts[] = {"www.example.com", "WWW.EXAMPLE.COM", "example.com",
                                  "foo.example.org", "a.b.example.org", "example.org",
                                  ".example.com", ".example.org", "www.example.com.",
                                  "admin@example.com", "192.0.2.1", NULL};
    static const char *emails[] = {"admin@example.com", "admin@EXAMPLE.com", "Admin@example.com",
                                   "root@example.com", NULL};
    static const char *ips[] = {"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:DB8:0:0:0:0:0:1",
                                "2001:db8::2", "garbage", "1.2.3", NULL};
    static const unsigned char ip4[] = {192, 0, 2, 1};
    char *peer = NULL;

    printf("== checks\n");
    for (int i = 0; hosts[i] != NULL; i++) {
        peer = NULL;
        printf("host %s=%d", hosts[i], X509_check_host(leaf, hosts[i], 0, 0, &peer));
        printf(" peer=%s", peer ? peer : "-");
        printf(" nowild=%d\n", X509_check_host(leaf, hosts[i], 0, X509_CHECK_FLAG_NO_WILDCARDS, NULL));
        OPENSSL_free(peer);
    }
    printf("host len=%d", X509_check_host(leaf, "www.example.comXX", 15, 0, NULL));
    printf(" nul=%d", X509_check_host(leaf, "www\0example.com", 15, 0, NULL));
    printf(" trailing nul=%d", X509_check_host(leaf, "www.example.com", 16, 0, NULL));
    printf(" null=%d\n", X509_check_host(leaf, NULL, 0, 0, NULL));
    for (int i = 0; emails[i] != NULL; i++)
        printf("email %s=%d\n", emails[i], X509_check_email(leaf, emails[i], 0, 0));
    for (int i = 0; ips[i] != NULL; i++)
        printf("ip %s=%d\n", ips[i], X509_check_ip_asc(leaf, ips[i], 0));
    printf("ip bin=%d short=%d\n", X509_check_ip(leaf, ip4, 4, 0), X509_check_ip(leaf, ip4, 3, 0));
    printf("issued: root->inter=%d", X509_check_issued(root, inter));
    printf(" inter->leaf=%d", X509_check_issued(inter, leaf));
    printf(" root->leaf=%d", X509_check_issued(root, leaf));
    printf(" leaf->leaf=%d", X509_check_issued(leaf, leaf));
    printf(" root->root=%d\n", X509_check_issued(root, root));
    printf("verify: inter by root=%d", X509_verify(inter, X509_get0_pubkey(root)));
    printf(" leaf by inter=%d", X509_verify(leaf, X509_get0_pubkey(inter)));
    printf(" root by root=%d", X509_verify(root, X509_get0_pubkey(root)));
    ERR_clear_error();
    printf(" leaf by root=%d\n", X509_verify(leaf, X509_get0_pubkey(root)));
    ERR_clear_error();
    printf("check_private_key(leaf, leaf pub)=%d", X509_check_private_key(leaf, X509_get0_pubkey(leaf)));
    printf(" (leaf, root pub)=%d ", X509_check_private_key(leaf, X509_get0_pubkey(root)));
    errs("cpk");
    printf("names: issuer cmp=%d", X509_issuer_name_cmp(inter, leaf));
    printf(" subject cmp=%d", X509_subject_name_cmp(root, inter));
    printf(" name cmp=%d", X509_NAME_cmp(X509_get_subject_name(root), X509_get_issuer_name(inter)));
    printf(" x509 cmp=%d\n", X509_cmp(root, inter) != 0);
}

int main(void)
{
    X509 *root = load(ROOT_PEM), *inter = load(INT_PEM), *leaf = load(LEAF_PEM);

    printf("loaded=%d %d %d\n", root != NULL, inter != NULL, leaf != NULL);
    errs("load");
    cert("root", root);
    cert("intermediate", inter);
    cert("leaf", leaf);
    io(leaf);
    checks(root, inter, leaf);
    X509_free(root);
    X509_free(inter);
    X509_free(leaf);
    return 0;
}
