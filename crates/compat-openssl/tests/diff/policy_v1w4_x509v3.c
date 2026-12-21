/*
 * Intended libcrypto deviations of the v1 targets (worker 4): run with
 * OpenTLS only, output compared with policy_v1w4_x509v3.expected.
 *
 * - X509_NAME_digest with SHA-1 refused (CLAUDE.md §0.2; decisions.md
 *   §1.11 keeps SHA-1 for identifiers computed by the library itself, such
 *   as the CApath hash and the OCSP CertID);
 * - OBJ_create of a new object refused (static object table);
 * - X509_get_ext_d2i gives NULL for extension types without a typed form
 *   (authority key identifier, certificate policies);
 * - X509V3_EXT_print with X509V3_EXT_PARSE_UNKNOWN on an unknown
 *   extension prints nothing and returns 0.
 */
#include <stdio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static void errs(void)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        printf("    %s", buf);
        if ((flags & ERR_TXT_STRING) && data && *data)
            printf(" (%s)", data);
        printf("\n");
    }
}

static const char LEAF_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDvTCCA2OgAwIBAgIMAKq7zN3u/wARIjNEMAoGCCqGSM49BAMCMCcxEzARBgNV\n"
    "BAMMClc0IFRlc3QgQ0ExEDAOBgNVBAoMB09wZW5UTFMwHhcNMjYxMjIxMTE0NDQ2\n"
    "WhcNMzUwMzA5MTE0NDQ2WjAwMRgwFgYDVQQDDA93d3cuZXhhbXBsZS5vcmcxFDAS\n"
    "BgNVBAoMC0V4YW1wbGUgT3JnMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYFLF\n"
    "CYWMSoo8ljUOq/xnAK/qeLC37P/ODizbSPXT6rJvyPeH/7aeNjCz/E4gtS8BEv8n\n"
    "EgmILc/1fm6phmAuiKOCAmowggJmMAwGA1UdEwEB/wQCMAAwCwYDVR0PBAQDAgWg\n"
    "MB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcDAjCBwgYDVR0RBIG6MIG3gg93\n"
    "d3cuZXhhbXBsZS5vcmeCDSouZXhhbXBsZS5uZXSHBMAAAgeHECABDbgAAAAAAAAA\n"
    "AAAAAAGBEWFkbWluQGV4YW1wbGUub3JnhhVodHRwczovL2V4YW1wbGUub3JnL3iI\n"
    "BCoDBAWkKzApMREwDwYDVQQDDAhEaXIgTmFtZTEUMBIGA1UECgwLRXhhbXBsZSBP\n"
    "cmegIAYKKwYBBAGCNxQCA6ASDBB1c2VyQGV4YW1wbGUub3JnMIGfBggrBgEFBQcB\n"
    "AQSBkjCBjzAhBggrBgEFBQcwAYYVaHR0cDovL29jc3AuZXhhbXBsZS9hMCEGCCsG\n"
    "AQUFBzABhhVodHRwOi8vb2NzcC5leGFtcGxlL2EwIQYIKwYBBQUHMAGGFWh0dHA6\n"
    "Ly9vY3NwMi5leGFtcGxlLzAkBggrBgEFBQcwAoYYaHR0cDovL2NhLmV4YW1wbGUv\n"
    "Y2EuY3J0MEYGA1UdHwQ/MD0wH6AdoBuGGWh0dHA6Ly9jcmwuZXhhbXBsZS9jYS5j\n"
    "cmwwGqAYoBaGFGxkYXA6Ly9jcmwuZXhhbXBsZS94MBEGCCsGAQUFBwEYBAUwAwIB\n"
    "BTAQBgNVHSAECTAHMAUGAyoDBDAWBglghkgBhvhCAQ0ECRYHVzQgdGVzdDAdBgNV\n"
    "HQ4EFgQUz8lJlkfL6Wt+XFLcD1WmQhgS/nAwHwYDVR0jBBgwFoAUDz9Aon075QTd\n"
    "QdtjcEq8OgLKAxQwCgYIKoZIzj0EAwIDSAAwRQIgIiqC1XGd28cDr+uUNv6cYSv8\n"
    "+Fh1spydL0QSXr18O0ACIQCvZPMcoD6odBqHPkNXz98c10K0GLft23xpf5W7+tNU\n"
    "ZQ==\n"
    "-----END CERTIFICATE-----\n"
    ;

int main(void)
{
    BIO *b = BIO_new_mem_buf(LEAF_PEM, -1);
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;

    printf("X509_NAME_digest sha1: %d", X509_NAME_digest(X509_get_subject_name(x), EVP_sha1(), md, &len));
    printf(" len=%u\n", len);
    errs();
    printf("OBJ_create new: %d\n", OBJ_create("1.3.6.1.4.1.99999.1", "w4Test", "W4 test object"));
    errs();
    printf("OBJ_sn2nid after: %d\n", OBJ_sn2nid("w4Test"));
    int crit = 0;
    void *akid = X509_get_ext_d2i(x, NID_authority_key_identifier, &crit, NULL);
    printf("akid d2i null=%d crit=%d\n", akid == NULL, crit);
    void *pol = X509_get_ext_d2i(x, NID_certificate_policies, &crit, NULL);
    printf("policies d2i null=%d crit=%d\n", pol == NULL, crit);
    errs();

    ASN1_OBJECT *o = OBJ_txt2obj("1.3.6.1.4.1.99999.2", 1);
    ASN1_OCTET_STRING *v = ASN1_OCTET_STRING_new();
    static const unsigned char val[] = {0x04, 0x02, 'h', 'i'};
    ASN1_OCTET_STRING_set(v, val, sizeof val);
    X509_EXTENSION *ext = X509_EXTENSION_create_by_OBJ(NULL, o, 0, v);
    BIO *out = BIO_new(BIO_s_mem());
    printf("EXT_print parse_unknown: %d", X509V3_EXT_print(out, ext, X509V3_EXT_PARSE_UNKNOWN, 0));
    printf(" pending=%d\n", (int)BIO_pending(out));
    printf("EXT_print error_unknown: %d", X509V3_EXT_print(out, ext, X509V3_EXT_ERROR_UNKNOWN, 0));
    char *p;
    long n = BIO_get_mem_data(out, &p);
    printf(" [%.*s]\n", (int)n, p);
    errs();
    BIO_free(out);
    X509_EXTENSION_free(ext);
    ASN1_OCTET_STRING_free(v);
    ASN1_OBJECT_free(o);
    X509_free(x);
    return 0;
}
