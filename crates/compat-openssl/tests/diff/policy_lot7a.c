/*
 * Intended deviations of batch 7a (certificates): run with the OpenTLS
 * libcrypto only, output compared with policy_lot7a.expected.
 *
 * Peer identity following RFC 9525:
 * - never a fallback to the subject (commonName, emailAddress), even without
 *   an alternative name (OpenSSL then compares the CN);
 * - wildcard only as a complete first label: f*.example.net refused
 *   (OpenSSL accepts it without X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS),
 *   X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS has no effect.
 *
 * Public test certificates produced by OpenSSL 4.0.3.
 */
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>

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
static const char WILD_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIICPDCCASSgAwIBAgICIAIwDQYJKoZIhvcNAQELBQAwVjELMAkGA1UEBhMCRlIx\n"
    "FTATBgNVBAoMDE9wZW5UTFMgVGVzdDEMMAoGA1UECwwDUEtJMSIwIAYDVQQDDBlP\n"
    "cGVuVExTIFRlc3QgSW50ZXJtZWRpYXRlMB4XDTI2MDYwMTAwMDAwMFoXDTI3MDYw\n"
    "MTAwMDAwMFowGTEXMBUGA1UEAwwOY24uZXhhbXBsZS5jb20wKjAFBgMrZXADIQD4\n"
    "tC4kHfN7hy7GeAxoXzudKIDwSHMvaX726hlbP/6XVqNLMEkwDAYDVR0TAQH/BAIw\n"
    "ADA5BgNVHREEMjAwgg5mKi5leGFtcGxlLm5ldIIPKi4qLmV4YW1wbGUub3Jngg0q\n"
    "LmV4YW1wbGUuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQB5a0E4E5LPhpsWKtbpE9pn\n"
    "Ko34U3Bc8XAQC9NZGssMQCGoUC4M99B/5djPZUnxRyXFjZSzsH18AL1VYMfEeD1T\n"
    "verbFppmBPaFCUwpOXwOCI2V+zhGDLWzb6B8u+I6Pi9cQQZXHmO0SNKg+MalT00d\n"
    "dLZDKicAmumykfNM+d20T7Cdwz2fjsI7a4Aw+MqjsYhBJnSBYlqtGPEVfDE4e2Ib\n"
    "dyhNJwrbfw8s+6Zj52VyGv6m2gwi5/0JE78C8F04PMOEBlVZEL8T2KWHy9xXWp6j\n"
    "3AYKik9PVaaeU/C0ZUZ/OyU0nunAfUwoT2u2WmH7Pt4NQ+8Wf6bXbT3aWaSzMHss\n"
    "-----END CERTIFICATE-----\n"
    ;

static X509 *load(const char *pem)
{
    BIO *b = BIO_new_mem_buf(pem, -1);
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);

    BIO_free(b);
    return x;
}

int main(void)
{
    X509 *root = load(ROOT_PEM), *wild = load(WILD_PEM);
    static const char *hosts[] = {"foo.example.net", "f.example.net", "a.b.example.org",
                                  "www.example.com", "example.com", NULL};

    printf("== no subject fallback (RFC 9525)\n");
    printf("root CN 'OpenTLS Test Root'=%d\n", X509_check_host(root, "OpenTLS Test Root", 0, 0, NULL));
    printf("root CN, ALWAYS_CHECK_SUBJECT=%d\n",
           X509_check_host(root, "OpenTLS Test Root", 0, X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT, NULL));
    printf("== wildcards\n");
    for (int i = 0; hosts[i] != NULL; i++) {
        printf("%s: default=%d", hosts[i], X509_check_host(wild, hosts[i], 0, 0, NULL));
        printf(" multi_label=%d\n",
               X509_check_host(wild, hosts[i], 0, X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS, NULL));
    }
    X509_free(root);
    X509_free(wild);
    return 0;
}
