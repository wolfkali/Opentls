/*
 * libcrypto differential, v1 targets (worker 4): typed X.509 v3 extensions
 * (X509_get_ext_d2i, GENERAL_NAME, BASIC_CONSTRAINTS, AIA, CRL distribution
 * points, key usage, EKU, TLS feature), extension printing, X509_PUBKEY,
 * signature information, validity, stacks, ex_data, d2i_X509_AUX, ASN.1
 * printing, d2i_DISPLAYTEXT, a2i_IPADDRESS, OBJ_create, store objects and
 * lookups (file, hashed directory, CRL file), X509_STORE_CTX_get1_issuer,
 * current issuer, OCSP request building and response creation, as used by
 * nginx, mod_ssl, lighttpd, curl and Python's ssl module. Fixtures: an EC
 * P-256 CA and leaf, an RSA-PSS and an Ed25519 self-signed certificate, a
 * CRL, an OCSP request / response made by `openssl ocsp`; public material
 * only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

static const char CA_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBgjCCASmgAwIBAgICRAEwCgYIKoZIzj0EAwIwJzETMBEGA1UEAwwKVzQgVGVz\n"
    "dCBDQTEQMA4GA1UECgwHT3BlblRMUzAeFw0yNjEyMjExMTQ0NDZaFw0zNjEyMTgx\n"
    "MTQ0NDZaMCcxEzARBgNVBAMMClc0IFRlc3QgQ0ExEDAOBgNVBAoMB09wZW5UTFMw\n"
    "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARSvcgtfSY4U34bff+7cJBekBR/BLdU\n"
    "kGb3EN/CZ4lTfarxWLurGw694INugB64vF9C5P0k1ODBeBhefFQjnvyuo0UwQzAS\n"
    "BgNVHRMBAf8ECDAGAQH/AgECMA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUDz9A\n"
    "on075QTdQdtjcEq8OgLKAxQwCgYIKoZIzj0EAwIDRwAwRAIgFwjIExiu6W6hozAY\n"
    "WZ7wgxq+Q3BjkCg0gOhQIvCFUn4CIDVF3qcXbVAy9cfZTBeKGKBC2EWiY9BNYxIu\n"
    "nABQW+9A\n"
    "-----END CERTIFICATE-----\n"
    ;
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
static const char PSS_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDTjCCAgKgAwIBAgIUZjva+lb3wcQXnjIMT6QZUl9CE/UwQQYJKoZIhvcNAQEK\n"
    "MDSgDzANBglghkgBZQMEAgIFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgIF\n"
    "AKIDAgEwMBMxETAPBgNVBAMMCFBTUyBjZXJ0MB4XDTI2MTIyMTExNDQ0NloXDTM2\n"
    "MTIxODExNDQ0NlowEzERMA8GA1UEAwwIUFNTIGNlcnQwggEiMA0GCSqGSIb3DQEB\n"
    "AQUAA4IBDwAwggEKAoIBAQCc1Y4TkXzaIwHQLuh7weXHDt0SyWJBamNjgYMH2a9f\n"
    "7cDt5g1DMUMlxYBcCMrPmJ7gH13wIHnRnljDFY7SukVjuPrUryuJzGsHVfAR4+hw\n"
    "XYo3IsCm8ltH7t+vKhxFpUFlyXyJeiaUMN7inPRXGtefEfwa9wUv5GY9lT+KA7pZ\n"
    "sEs8qlMY3sCjt+poVIM8GlbXauNVT5JwVVYlZ/NaU7zIX3pSZhtXo5IWBLqttbOi\n"
    "1jEv2mqX58dWTVuQrQmEYPWnVb0DP9bAJ1/gtcQqt0lDG9CYSJcuvWSfAD9DLxn3\n"
    "m+m9TZ5RuJkXn1STACti//+t7gDWFyLx2JSzFil2VjZLAgMBAAGjMjAwMB0GA1Ud\n"
    "DgQWBBSulI7Gn6x1tLShIOMwPloqfrIayzAPBgNVHRMBAf8EBTADAQH/MEEGCSqG\n"
    "SIb3DQEBCjA0oA8wDQYJYIZIAWUDBAICBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZI\n"
    "AWUDBAICBQCiAwIBMAOCAQEAjCix1YVxEerusjYnt3hNSDUUOani6QRZM6X944PP\n"
    "4D6w/Te0wR1CuEEUpZZ8jtGoSySpVnXr5WYmPjRXLKvZq6LMD2oroAQqWwPcuXKq\n"
    "NGhM95aHjUyrSQVCeHqWsTdcvJrV7eJfX1VVdgPJoZ/guo11MaLoxkAgxOlyJUSy\n"
    "lFUlU37foVLO/EzZG6CU5zLNgC+iQWJImuWhsBhQ+3BRYdzVrCDXPTSmGv5MIlq+\n"
    "C6OgVQowWmuclxMmLgIAuLSEbIU4zg2bd6OPnzWqw50o3bZrjGAIWTsB+3D0wSNW\n"
    "r9xAUe+87P10MGA/mAhQGGVWo4l+/jPexpNCRc+qdOB6cQ==\n"
    "-----END CERTIFICATE-----\n"
    ;
static const char ED_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBFzCByqADAgECAhRqH48ne8cWm3TWVjBW9zJl7jPhmDAFBgMrZXAwEjEQMA4G\n"
    "A1UEAwwHRWQgY2VydDAeFw0yNjEyMjExMTQ0NDZaFw0zNjEyMTgxMTQ0NDZaMBIx\n"
    "EDAOBgNVBAMMB0VkIGNlcnQwKjAFBgMrZXADIQD6ijnz7e3LlCOtCWFyKE03I69A\n"
    "l41UNs8zojmaoKucOaMyMDAwHQYDVR0OBBYEFCLnbYGd1y2mnwwgcFp6sAMBcy/2\n"
    "MA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EAbp/VmI/rc6r12E73xcqVpiEC2fPk\n"
    "WXq0AqRLYztVymasHU8Nki4StHn3cAFz4vcAHcrs0EvLCTFUwgHnq5qWBA==\n"
    "-----END CERTIFICATE-----\n"
    ;
static const char CRL_PEM[] =
    "-----BEGIN X509 CRL-----\n"
    "MIG9MGYCAQEwCgYIKoZIzj0EAwIwJzETMBEGA1UEAwwKVzQgVGVzdCBDQTEQMA4G\n"
    "A1UECgwHT3BlblRMUxcNMjYxMjIxMTE0NDQ2WhcNMzYxMjE4MTE0NDQ2WqAOMAww\n"
    "CgYDVR0UBAMCAQEwCgYIKoZIzj0EAwIDRwAwRAIgOGTRhVu2G3DExMmT/uvd8Dbm\n"
    "MX1WV8rJmxHRiMk736sCICeQLh6angcFha2YE6wpWPWUynQsL9qdEoml///LKz+2\n"
    "-----END X509 CRL-----\n"
    ;
static const unsigned char REQ_DER[] = {
  0x30, 0x72, 0x30, 0x70, 0x30, 0x49, 0x30, 0x47, 0x30, 0x45, 0x30, 0x09,
  0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14, 0x1f,
  0x15, 0xad, 0x27, 0x8d, 0x75, 0x5e, 0x88, 0x87, 0x48, 0x6a, 0x4a, 0xf4,
  0x7b, 0x7a, 0x9e, 0x91, 0xed, 0xbc, 0xad, 0x04, 0x14, 0x0f, 0x3f, 0x40,
  0xa2, 0x7d, 0x3b, 0xe5, 0x04, 0xdd, 0x41, 0xdb, 0x63, 0x70, 0x4a, 0xbc,
  0x3a, 0x02, 0xca, 0x03, 0x14, 0x02, 0x0c, 0x00, 0xaa, 0xbb, 0xcc, 0xdd,
  0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0xa2, 0x23, 0x30, 0x21, 0x30,
  0x1f, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02,
  0x04, 0x12, 0x04, 0x10, 0xdc, 0x1f, 0x4f, 0xec, 0xbf, 0x59, 0xe5, 0x78,
  0xf8, 0xe0, 0x00, 0xd4, 0xdf, 0xdd, 0xc4, 0xcb
};
static const unsigned char RESP_DER[] = {
  0x30, 0x82, 0x02, 0xd7, 0x0a, 0x01, 0x00, 0xa0, 0x82, 0x02, 0xd0, 0x30,
  0x82, 0x02, 0xcc, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30,
  0x01, 0x01, 0x04, 0x82, 0x02, 0xbd, 0x30, 0x82, 0x02, 0xb9, 0x30, 0x81,
  0xd2, 0xa1, 0x29, 0x30, 0x27, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55,
  0x04, 0x03, 0x0c, 0x0a, 0x57, 0x34, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20,
  0x43, 0x41, 0x31, 0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c,
  0x07, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x4c, 0x53, 0x18, 0x0f, 0x32, 0x30,
  0x32, 0x36, 0x31, 0x32, 0x32, 0x31, 0x31, 0x31, 0x34, 0x34, 0x35, 0x34,
  0x5a, 0x30, 0x6f, 0x30, 0x6d, 0x30, 0x45, 0x30, 0x09, 0x06, 0x05, 0x2b,
  0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14, 0x1f, 0x15, 0xad, 0x27,
  0x8d, 0x75, 0x5e, 0x88, 0x87, 0x48, 0x6a, 0x4a, 0xf4, 0x7b, 0x7a, 0x9e,
  0x91, 0xed, 0xbc, 0xad, 0x04, 0x14, 0x0f, 0x3f, 0x40, 0xa2, 0x7d, 0x3b,
  0xe5, 0x04, 0xdd, 0x41, 0xdb, 0x63, 0x70, 0x4a, 0xbc, 0x3a, 0x02, 0xca,
  0x03, 0x14, 0x02, 0x0c, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
  0x11, 0x22, 0x33, 0x44, 0x80, 0x00, 0x18, 0x0f, 0x32, 0x30, 0x32, 0x36,
  0x31, 0x32, 0x32, 0x31, 0x31, 0x31, 0x34, 0x34, 0x35, 0x34, 0x5a, 0xa0,
  0x11, 0x18, 0x0f, 0x32, 0x30, 0x33, 0x36, 0x31, 0x32, 0x31, 0x38, 0x31,
  0x31, 0x34, 0x34, 0x35, 0x34, 0x5a, 0xa1, 0x23, 0x30, 0x21, 0x30, 0x1f,
  0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02, 0x04,
  0x12, 0x04, 0x10, 0xdc, 0x1f, 0x4f, 0xec, 0xbf, 0x59, 0xe5, 0x78, 0xf8,
  0xe0, 0x00, 0xd4, 0xdf, 0xdd, 0xc4, 0xcb, 0x30, 0x0a, 0x06, 0x08, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45,
  0x02, 0x21, 0x00, 0x8d, 0x1b, 0xd9, 0x7f, 0x40, 0xeb, 0xd5, 0xe4, 0x9f,
  0x7c, 0x56, 0x8c, 0xa2, 0x79, 0xb3, 0x2a, 0xc7, 0x5f, 0x9a, 0x6a, 0xda,
  0xf8, 0x82, 0xf4, 0x71, 0x71, 0x45, 0x05, 0x61, 0xbf, 0x9c, 0x8a, 0x02,
  0x20, 0x7d, 0xd2, 0x22, 0xbf, 0x19, 0xe8, 0x84, 0x47, 0x3d, 0x22, 0x31,
  0xdd, 0x6a, 0x93, 0x71, 0x14, 0x9f, 0x4f, 0x08, 0x9c, 0x2f, 0xb4, 0x91,
  0x0f, 0xb5, 0x55, 0x39, 0xe5, 0xe1, 0x9b, 0xdd, 0xd9, 0xa0, 0x82, 0x01,
  0x8a, 0x30, 0x82, 0x01, 0x86, 0x30, 0x82, 0x01, 0x82, 0x30, 0x82, 0x01,
  0x29, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x44, 0x01, 0x30, 0x0a,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x27,
  0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0a, 0x57,
  0x34, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x43, 0x41, 0x31, 0x10, 0x30,
  0x0e, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x07, 0x4f, 0x70, 0x65, 0x6e,
  0x54, 0x4c, 0x53, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32, 0x32,
  0x31, 0x31, 0x31, 0x34, 0x34, 0x34, 0x36, 0x5a, 0x17, 0x0d, 0x33, 0x36,
  0x31, 0x32, 0x31, 0x38, 0x31, 0x31, 0x34, 0x34, 0x34, 0x36, 0x5a, 0x30,
  0x27, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0a,
  0x57, 0x34, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x43, 0x41, 0x31, 0x10,
  0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x07, 0x4f, 0x70, 0x65,
  0x6e, 0x54, 0x4c, 0x53, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
  0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
  0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x52, 0xbd, 0xc8, 0x2d, 0x7d,
  0x26, 0x38, 0x53, 0x7e, 0x1b, 0x7d, 0xff, 0xbb, 0x70, 0x90, 0x5e, 0x90,
  0x14, 0x7f, 0x04, 0xb7, 0x54, 0x90, 0x66, 0xf7, 0x10, 0xdf, 0xc2, 0x67,
  0x89, 0x53, 0x7d, 0xaa, 0xf1, 0x58, 0xbb, 0xab, 0x1b, 0x0e, 0xbd, 0xe0,
  0x83, 0x6e, 0x80, 0x1e, 0xb8, 0xbc, 0x5f, 0x42, 0xe4, 0xfd, 0x24, 0xd4,
  0xe0, 0xc1, 0x78, 0x18, 0x5e, 0x7c, 0x54, 0x23, 0x9e, 0xfc, 0xae, 0xa3,
  0x45, 0x30, 0x43, 0x30, 0x12, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
  0xff, 0x04, 0x08, 0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x02, 0x30,
  0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03,
  0x02, 0x01, 0x06, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16,
  0x04, 0x14, 0x0f, 0x3f, 0x40, 0xa2, 0x7d, 0x3b, 0xe5, 0x04, 0xdd, 0x41,
  0xdb, 0x63, 0x70, 0x4a, 0xbc, 0x3a, 0x02, 0xca, 0x03, 0x14, 0x30, 0x0a,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47,
  0x00, 0x30, 0x44, 0x02, 0x20, 0x17, 0x08, 0xc8, 0x13, 0x18, 0xae, 0xe9,
  0x6e, 0xa1, 0xa3, 0x30, 0x18, 0x59, 0x9e, 0xf0, 0x83, 0x1a, 0xbe, 0x43,
  0x70, 0x63, 0x90, 0x28, 0x34, 0x80, 0xe8, 0x50, 0x22, 0xf0, 0x85, 0x52,
  0x7e, 0x02, 0x20, 0x35, 0x45, 0xde, 0xa7, 0x17, 0x6d, 0x50, 0x32, 0xf5,
  0xc7, 0xd9, 0x4c, 0x17, 0x8a, 0x18, 0xa0, 0x42, 0xd8, 0x45, 0xa2, 0x63,
  0xd0, 0x4d, 0x63, 0x12, 0x2e, 0x9c, 0x00, 0x50, 0x5b, 0xef, 0x40
};

static void errs(const char *tag)
{
    unsigned long e;
    int n = 0;
    while ((e = ERR_get_error()) != 0) {
        printf("%s: err lib=%d reason=%d\n", tag, ERR_GET_LIB(e), ERR_GET_REASON(e));
        n++;
    }
    if (n == 0)
        printf("%s: no error\n", tag);
}

static void hex(const char *tag, const unsigned char *p, size_t n)
{
    printf("%s (%zu):", tag, n);
    for (size_t i = 0; i < n; i++)
        printf("%02X", p[i]);
    printf("\n");
}

static BIO *out;

static void flush(const char *tag)
{
    char *p;
    long n = BIO_get_mem_data(out, &p);
    printf("%s [%.*s]\n", tag, (int)n, p);
    (void)BIO_reset(out);
}

static X509 *load(const char *pem)
{
    BIO *b = BIO_new_mem_buf(pem, -1);
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    return x;
}

static void print_gn(const GENERAL_NAME *g)
{
    printf("  type=%d ", g->type);
    GENERAL_NAME_print(out, (GENERAL_NAME *)g);
    flush("print");
    switch (g->type) {
    case GEN_DNS: case GEN_EMAIL: case GEN_URI:
        printf("    ia5 len=%d [%s] type=%d\n", ASN1_STRING_length(g->d.ia5),
               (const char *)ASN1_STRING_get0_data(g->d.ia5), ASN1_STRING_type(g->d.ia5));
        break;
    case GEN_IPADD:
        hex("    ip", ASN1_STRING_get0_data(g->d.ip), (size_t)ASN1_STRING_length(g->d.ip));
        break;
    case GEN_DIRNAME: {
        char buf[256];
        X509_NAME_oneline(g->d.dirn, buf, sizeof(buf));
        printf("    dirn %s\n", buf);
        break;
    }
    case GEN_RID: {
        char buf[128];
        OBJ_obj2txt(buf, sizeof(buf), g->d.rid, 1);
        printf("    rid %s\n", buf);
        break;
    }
    case GEN_OTHERNAME: {
        char buf[128];
        OBJ_obj2txt(buf, sizeof(buf), g->d.otherName->type_id, 1);
        printf("    other %s nid=%d vtype=%d [%.*s]\n", buf, OBJ_obj2nid(g->d.otherName->type_id),
               g->d.otherName->value->type,
               ASN1_STRING_length(g->d.otherName->value->value.utf8string),
               (const char *)ASN1_STRING_get0_data(g->d.otherName->value->value.utf8string));
        break;
    }
    }
}

static void ext_d2i(X509 *leaf, X509 *ca)
{
    int crit = 7, idx = -1;
    GENERAL_NAMES *san = X509_get_ext_d2i(leaf, NID_subject_alt_name, &crit, NULL);
    printf("san nonnull=%d crit=%d n=%d\n", san != NULL, crit, sk_GENERAL_NAME_num(san));
    for (int i = 0; i < sk_GENERAL_NAME_num(san); i++)
        print_gn(sk_GENERAL_NAME_value(san, i));
    GENERAL_NAME *g0 = sk_GENERAL_NAME_shift(san);
    GENERAL_NAME_free(g0);
    GENERAL_NAMES_free(san);

    void *none = X509_get_ext_d2i(leaf, NID_issuer_alt_name, &crit, &idx);
    printf("ian null=%d crit=%d idx=%d\n", none == NULL, crit, idx);
    idx = -1;
    BASIC_CONSTRAINTS *bc = X509_get_ext_d2i(leaf, NID_basic_constraints, &crit, &idx);
    printf("bc leaf ca=%d pathlen_null=%d crit=%d idx=%d\n", bc->ca, bc->pathlen == NULL, crit, idx);
    BASIC_CONSTRAINTS_free(bc);
    bc = X509_get_ext_d2i(leaf, NID_basic_constraints, &crit, &idx);
    printf("bc again null=%d crit=%d idx=%d\n", bc == NULL, crit, idx);
    bc = X509_get_ext_d2i(ca, NID_basic_constraints, &crit, NULL);
    printf("bc ca ca=%d pathlen=%ld crit=%d\n", bc->ca != 0, ASN1_INTEGER_get(bc->pathlen), crit);
    BASIC_CONSTRAINTS_free(bc);

    AUTHORITY_INFO_ACCESS *aia = X509_get_ext_d2i(leaf, NID_info_access, &crit, NULL);
    printf("aia n=%d crit=%d\n", sk_ACCESS_DESCRIPTION_num(aia), crit);
    for (int i = 0; i < sk_ACCESS_DESCRIPTION_num(aia); i++) {
        ACCESS_DESCRIPTION *ad = sk_ACCESS_DESCRIPTION_value(aia, i);
        printf("  method=%d loc=%d [%s]\n", OBJ_obj2nid(ad->method), ad->location->type,
               (const char *)ASN1_STRING_get0_data(ad->location->d.uniformResourceIdentifier));
    }
    AUTHORITY_INFO_ACCESS_free(aia);

    CRL_DIST_POINTS *dps = X509_get_ext_d2i(leaf, NID_crl_distribution_points, &crit, NULL);
    printf("crldp n=%d crit=%d\n", sk_DIST_POINT_num(dps), crit);
    for (int i = 0; i < sk_DIST_POINT_num(dps); i++) {
        DIST_POINT *dp = sk_DIST_POINT_value(dps, i);
        printf("  dpname type=%d reasons=%d issuer=%d\n", dp->distpoint->type,
               dp->reasons != NULL, dp->CRLissuer != NULL);
        GENERAL_NAMES *gns = dp->distpoint->name.fullname;
        for (int j = 0; j < sk_GENERAL_NAME_num(gns); j++)
            print_gn(sk_GENERAL_NAME_value(gns, j));
    }
    CRL_DIST_POINTS_free(dps);

    ASN1_BIT_STRING *ku = X509_get_ext_d2i(leaf, NID_key_usage, &crit, NULL);
    hex("ku", ASN1_STRING_get0_data(ku), (size_t)ASN1_STRING_length(ku));
    ASN1_STRING_free(ku);
    EXTENDED_KEY_USAGE *eku = X509_get_ext_d2i(leaf, NID_ext_key_usage, &crit, NULL);
    printf("eku n=%d", sk_ASN1_OBJECT_num(eku));
    for (int i = 0; i < sk_ASN1_OBJECT_num(eku); i++)
        printf(" %d", OBJ_obj2nid(sk_ASN1_OBJECT_value(eku, i)));
    printf("\n");
    sk_ASN1_OBJECT_pop_free(eku, ASN1_OBJECT_free);
    ASN1_OCTET_STRING *skid = X509_get_ext_d2i(leaf, NID_subject_key_identifier, &crit, NULL);
    hex("skid", ASN1_STRING_get0_data(skid), (size_t)ASN1_STRING_length(skid));
    ASN1_OCTET_STRING_free(skid);
    STACK_OF(ASN1_INTEGER) *tlsf = X509_get_ext_d2i(leaf, NID_tlsfeature, &crit, NULL);
    printf("tlsfeature n=%d v0=%ld\n", sk_ASN1_INTEGER_num(tlsf), ASN1_INTEGER_get(sk_ASN1_INTEGER_value(tlsf, 0)));
    sk_ASN1_INTEGER_pop_free(tlsf, ASN1_INTEGER_free);
}

static void ext_print(X509 *leaf)
{
    const STACK_OF(X509_EXTENSION) *exts = X509_get0_extensions(leaf);
    printf("exts n=%d same=%d\n", sk_X509_EXTENSION_num(exts), exts == X509_get0_extensions(leaf));
    for (int i = 0; i < sk_X509_EXTENSION_num(exts); i++) {
        X509_EXTENSION *e = sk_X509_EXTENSION_value(exts, i);
        int n = i2a_ASN1_OBJECT(out, X509_EXTENSION_get_object(e));
        printf("obj ret=%d ", n);
        flush("");
        int r = X509V3_EXT_print(out, e, 0, 4);
        printf("ext_print ret=%d\n", r);
        flush("body");
        if (!r) {
            ASN1_STRING_print(out, X509_EXTENSION_get_data(e));
            flush("raw");
        }
        int nid = OBJ_obj2nid(X509_EXTENSION_get_object(e));
        if (nid == NID_subject_alt_name || nid == NID_info_access || nid == NID_basic_constraints) {
            void *d = X509V3_EXT_d2i(e);
            printf("ext_d2i %d nonnull=%d\n", nid, d != NULL);
            if (nid == NID_subject_alt_name)
                GENERAL_NAMES_free(d);
            else if (nid == NID_info_access)
                AUTHORITY_INFO_ACCESS_free(d);
            else
                BASIC_CONSTRAINTS_free(d);
        }
    }
    printf("x509v3 std=%d\n", X509V3_add_standard_extensions());
    STACK_OF(OPENSSL_STRING) *ocsp = X509_get1_ocsp(leaf);
    printf("ocsp n=%d\n", sk_OPENSSL_STRING_num(ocsp));
    for (int i = 0; i < sk_OPENSSL_STRING_num(ocsp); i++)
        printf("  %s\n", sk_OPENSSL_STRING_value(ocsp, i));
    X509_email_free(ocsp);
}

static void pubkey_sig(X509 **all, int n)
{
    for (int i = 0; i < n; i++) {
        const X509_PUBKEY *pk = X509_get_X509_PUBKEY(all[i]);
        unsigned char *der = NULL;
        int len = i2d_X509_PUBKEY(pk, &der);
        printf("pubkey %d same=%d len=%d\n", i, pk == X509_get_X509_PUBKEY(all[i]), len);
        hex("  spki", der, (size_t)len);
        OPENSSL_free(der);
        ASN1_OBJECT *alg;
        const unsigned char *k;
        int klen;
        X509_ALGOR *pa;
        printf("  get0_param=%d", X509_PUBKEY_get0_param(&alg, &k, &klen, &pa, pk));
        const ASN1_OBJECT *ao;
        X509_ALGOR_get0(&ao, NULL, NULL, pa);
        printf(" alg=%d algor=%d klen=%d first=%02X\n", OBJ_obj2nid(alg), OBJ_obj2nid(ao), klen, k[0]);
        int md = -9, pkn = -9, sec = -9;
        uint32_t fl = 99;
        int r = X509_get_signature_info(all[i], &md, &pkn, &sec, &fl);
        printf("  siginfo r=%d md=%d pk=%d sec=%d flags=%u\n", r, md, pkn, sec, fl);
        int err = -1;
        printf("  times=%d", X509_check_certificate_times(NULL, all[i], &err));
        printf(" err=%d", err);
        X509_VERIFY_PARAM *vp = X509_VERIFY_PARAM_new();
        X509_VERIFY_PARAM_set_time(vp, 1000000000);
        printf(" past=%d", X509_check_certificate_times(vp, all[i], &err));
        printf(" err=%d", err);
        X509_VERIFY_PARAM_set_time(vp, 4102444800LL);
        printf(" future=%d", X509_check_certificate_times(vp, all[i], &err));
        printf(" err=%d\n", err);
        X509_VERIFY_PARAM_free(vp);
    }
}

static void names(X509 *leaf, X509 *ca)
{
    const unsigned char *der;
    size_t dl;
    printf("get0_der=%d", X509_NAME_get0_der(X509_get_subject_name(leaf), &der, &dl));
    hex(" der", der, dl);
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int ml = 0;
    printf("name_digest=%d", X509_NAME_digest(X509_get_subject_name(leaf), EVP_sha256(), md, &ml));
    hex(" sha256", md, ml);
    printf("subject_hash %08lx %08lx\n", X509_subject_name_hash(leaf), X509_subject_name_hash(ca));
}

static void stacks(X509 *leaf, X509 *ca, X509 *pss)
{
    STACK_OF(X509) *sk = sk_X509_new_null();
    printf("add null=%d\n", X509_add_cert(NULL, leaf, 0));
    errs("add null");
    printf("add=%d", X509_add_cert(sk, leaf, X509_ADD_FLAG_UP_REF));
    printf(" dup=%d", X509_add_cert(sk, leaf, X509_ADD_FLAG_UP_REF | X509_ADD_FLAG_NO_DUP));
    printf(" ss=%d", X509_add_cert(sk, ca, X509_ADD_FLAG_UP_REF | X509_ADD_FLAG_NO_SS));
    printf(" prepend=%d n=%d\n", X509_add_cert(sk, pss, X509_ADD_FLAG_UP_REF | X509_ADD_FLAG_PREPEND), sk_X509_num(sk));
    printf("first is pss=%d\n", sk_X509_value(sk, 0) == pss);
    STACK_OF(X509) *c = X509_chain_up_ref(sk);
    printf("chain n=%d same=%d\n", sk_X509_num(c), sk_X509_value(c, 1) == leaf);
    STACK_OF(X509) *e = X509_chain_up_ref(NULL);
    printf("chain null n=%d\n", e == NULL ? -5 : sk_X509_num(e));
    sk_X509_free(e);
    sk_X509_pop_free(c, X509_free);
    sk_X509_pop_free(sk, X509_free);

    int i1 = X509_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    int i2 = X509_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    static int v1, v2;
    printf("ex idx ok=%d\n", i2 == i1 + 1);
    printf("ex get empty=%p\n", X509_get_ex_data(leaf, i1));
    printf("ex set=%d %d\n", X509_set_ex_data(leaf, i1, &v1), X509_set_ex_data(leaf, i2, &v2));
    printf("ex get=%d %d\n", X509_get_ex_data(leaf, i1) == &v1, X509_get_ex_data(leaf, i2) == &v2);

    unsigned char *der = NULL;
    int len = i2d_X509(leaf, &der);
    unsigned char *buf = OPENSSL_malloc((size_t)len + 2);
    memcpy(buf, der, (size_t)len);
    buf[len] = 0x30;
    buf[len + 1] = 0x00;
    const unsigned char *p = buf;
    X509 *a = d2i_X509_AUX(NULL, &p, len);
    printf("aux plain ok=%d adv=%ld cmp=%d\n", a != NULL, (long)(p - buf), X509_cmp(a, leaf));
    X509_free(a);
    p = buf;
    a = d2i_X509_AUX(NULL, &p, len + 2);
    printf("aux with ok=%d adv=%ld\n", a != NULL, (long)(p - buf));
    X509_free(a);
    OPENSSL_free(buf);
    OPENSSL_free(der);
}

static void asn1(X509 *leaf)
{
    ASN1_STRING *s = ASN1_STRING_type_new(V_ASN1_UTF8STRING);
    ASN1_STRING_set(s, "caf\xc3\xa9 \x01 \"q\",+", -1);
    unsigned long fl[] = {0, ASN1_STRFLGS_RFC2253, ASN1_STRFLGS_ESC_CTRL | ASN1_STRFLGS_ESC_MSB,
                          ASN1_STRFLGS_SHOW_TYPE | ASN1_STRFLGS_UTF8_CONVERT, ASN1_STRFLGS_DUMP_ALL,
                          ASN1_STRFLGS_DUMP_ALL | ASN1_STRFLGS_DUMP_DER, ASN1_STRFLGS_ESC_QUOTE | ASN1_STRFLGS_ESC_2253};
    for (size_t i = 0; i < sizeof(fl) / sizeof(fl[0]); i++) {
        printf("print_ex %lx ret=%d ", fl[i], ASN1_STRING_print_ex(out, s, fl[i]));
        flush("");
    }
    printf("print ret=%d ", ASN1_STRING_print(out, s));
    flush("");
    ASN1_STRING_free(s);
    printf("gt utc=%d ", ASN1_GENERALIZEDTIME_print(out, X509_get0_notBefore(leaf)));
    flush("");
    ASN1_TIME *g = ASN1_TIME_new();
    ASN1_TIME_set_string(g, "20261221114454Z");
    printf("gt=%d ", ASN1_GENERALIZEDTIME_print(out, g));
    flush("");
    ASN1_STRING_free(g);
    printf("i2a serial=%d ", i2a_ASN1_INTEGER(out, X509_get0_serialNumber(leaf)));
    flush("");
    ASN1_INTEGER *n = ASN1_INTEGER_new();
    ASN1_INTEGER_set(n, -5);
    printf("i2a neg=%d ", i2a_ASN1_INTEGER(out, n));
    flush("");
    ASN1_INTEGER_set(n, 0);
    printf("i2a zero=%d ", i2a_ASN1_INTEGER(out, n));
    flush("");
    unsigned char big[40];
    for (int i = 0; i < 40; i++)
        big[i] = (unsigned char)(i + 1);
    ASN1_STRING_set(n, big, 40);
    printf("i2a big=%d ", i2a_ASN1_INTEGER(out, n));
    flush("");
    ASN1_INTEGER_free(n);
    printf("i2a null=%d\n", i2a_ASN1_INTEGER(out, NULL));
    ASN1_OBJECT *o = OBJ_txt2obj("1.2.3.4.5", 1);
    printf("i2a obj=%d ", i2a_ASN1_OBJECT(out, o));
    flush("");
    ASN1_OBJECT_free(o);
    printf("i2a nid=%d ", i2a_ASN1_OBJECT(out, OBJ_nid2obj(NID_subject_alt_name)));
    flush("");
    printf("i2a NULL=%d ", i2a_ASN1_OBJECT(out, NULL));
    flush("");

    static const unsigned char dt1[] = {0x1a, 0x03, 'a', 'b', 'c', 0xff};
    static const unsigned char dt2[] = {0x0c, 0x02, 'h', 'i'};
    static const unsigned char dt3[] = {0x04, 0x01, 'x'};
    const unsigned char *p = dt1;
    ASN1_STRING *d = d2i_DISPLAYTEXT(NULL, &p, sizeof(dt1));
    printf("dt1 type=%d len=%d adv=%ld\n", ASN1_STRING_type(d), ASN1_STRING_length(d), (long)(p - dt1));
    ASN1_STRING_free(d);
    p = dt2;
    d = d2i_DISPLAYTEXT(NULL, &p, sizeof(dt2));
    printf("dt2 type=%d [%s]\n", ASN1_STRING_type(d), ASN1_STRING_get0_data(d));
    ASN1_STRING_free(d);
    p = dt3;
    d = d2i_DISPLAYTEXT(NULL, &p, sizeof(dt3));
    printf("dt3 null=%d\n", d == NULL);
    ERR_clear_error();

    const char *ips[] = {"192.0.2.1", "::1", "2001:db8::ff00:42:8329", "host.example", "1.2.3", ""};
    for (size_t i = 0; i < sizeof(ips) / sizeof(ips[0]); i++) {
        ASN1_OCTET_STRING *ip = a2i_IPADDRESS(ips[i]);
        if (ip == NULL) {
            printf("a2i %s NULL ", ips[i]);
            errs("a2i");
        } else {
            hex("a2i", ASN1_STRING_get0_data(ip), (size_t)ASN1_STRING_length(ip));
            ASN1_OCTET_STRING_free(ip);
        }
    }
    printf("txt2nid srv=%d\n", OBJ_txt2nid("id-on-dnsSRV"));
    printf("obj_create exists=%d\n", OBJ_create("1.3.6.1.5.5.7.8.7", "id-on-dnsSRV", "SRVName"));
    errs("obj_create");
    printf("obj_create oid exists=%d\n", OBJ_create("2.5.29.17", "w4sn", "w4 long name"));
    errs("obj_create oid");
}

static int depth_cb(int ok, X509_STORE_CTX *ctx)
{
    char a[128] = "", b[128] = "";
    X509 *cur = X509_STORE_CTX_get_current_cert(ctx);
    X509 *iss = X509_STORE_CTX_get0_current_issuer(ctx);
    if (cur)
        X509_NAME_oneline(X509_get_subject_name(cur), a, sizeof(a));
    if (iss)
        X509_NAME_oneline(X509_get_subject_name(iss), b, sizeof(b));
    printf("  cb ok=%d depth=%d err=%d cur=%s issuer=%s\n", ok, X509_STORE_CTX_get_error_depth(ctx),
           X509_STORE_CTX_get_error(ctx), a, b);
    return ok;
}

static char *tmpfile_with(const char *data)
{
    static char names[4][64];
    static int k;
    char *n = names[k++ % 4];
    strcpy(n, "/tmp/v1w4XXXXXX");
    int fd = mkstemp(n);
    FILE *f = fdopen(fd, "w");
    fputs(data, f);
    fclose(f);
    return n;
}

static void store(X509 *leaf, X509 *ca, X509 *pss)
{
    printf("defaults %s %s %s %s\n", X509_get_default_cert_dir(), X509_get_default_cert_dir_env(),
           X509_get_default_cert_file(), X509_get_default_cert_file_env());
    char bundle[8192];
    snprintf(bundle, sizeof(bundle), "%s%s", CA_PEM, PSS_PEM);
    char *f = tmpfile_with(bundle);
    char *crl = tmpfile_with(CRL_PEM);
    X509_STORE *st = X509_STORE_new();
    X509_LOOKUP *lu = X509_STORE_add_lookup(st, X509_LOOKUP_file());
    printf("lookup same=%d\n", lu == X509_STORE_add_lookup(st, X509_LOOKUP_file()));
    printf("load_file=%d\n", X509_LOOKUP_load_file(lu, f, X509_FILETYPE_PEM));
    printf("load_crl=%d\n", X509_load_crl_file(lu, crl, X509_FILETYPE_PEM));
    printf("load_crl null=%d\n", X509_load_crl_file(lu, NULL, X509_FILETYPE_PEM));
    printf("load_crl missing=%d\n", X509_load_crl_file(lu, "/nonexistent/w4.crl", X509_FILETYPE_PEM));
    ERR_clear_error();
    printf("load_crl nocrl=%d\n", X509_load_crl_file(lu, f, X509_FILETYPE_PEM));
    ERR_clear_error();
    printf("ctrl bad=%d\n", X509_LOOKUP_ctrl(lu, 99, NULL, 0, NULL));
    STACK_OF(X509_OBJECT) *objs = X509_STORE_get1_objects(st);
    printf("objects n=%d\n", sk_X509_OBJECT_num(objs));
    for (int i = 0; i < sk_X509_OBJECT_num(objs); i++) {
        X509_OBJECT *o = sk_X509_OBJECT_value(objs, i);
        char buf[128] = "";
        X509 *x = X509_OBJECT_get0_X509(o);
        if (x)
            X509_NAME_oneline(X509_get_subject_name(x), buf, sizeof(buf));
        printf("  type=%d x509=%d %s\n", X509_OBJECT_get_type(o), x != NULL, buf);
    }
    sk_X509_OBJECT_pop_free(objs, X509_OBJECT_free);

    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, st, NULL, NULL);
    X509 *iss = NULL;
    printf("get1_issuer leaf=%d", X509_STORE_CTX_get1_issuer(&iss, ctx, leaf));
    printf(" cmp=%d\n", iss ? X509_cmp(iss, ca) : -9);
    X509_free(iss);
    iss = NULL;
    printf("get1_issuer pss=%d", X509_STORE_CTX_get1_issuer(&iss, ctx, pss));
    printf(" same=%d\n", iss ? X509_cmp(iss, pss) : -9);
    X509_free(iss);
    iss = (X509 *)1;
    X509_STORE_CTX_cleanup(ctx);
    X509_STORE *empty = X509_STORE_new();
    X509_STORE_CTX_init(ctx, empty, NULL, NULL);
    printf("get1_issuer none=%d null=%d\n", X509_STORE_CTX_get1_issuer(&iss, ctx, leaf), iss == NULL);
    X509_STORE_CTX_cleanup(ctx);
    X509_STORE_free(empty);

    X509_STORE_CTX_init(ctx, st, leaf, NULL);
    printf("current_issuer before=%p\n", (void *)X509_STORE_CTX_get0_current_issuer(ctx));
    X509_STORE_CTX_set_verify_cb(ctx, depth_cb);
    X509_VERIFY_PARAM *p = X509_STORE_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set_hostflags(p, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    printf("hostflags=%u\n", X509_VERIFY_PARAM_get_hostflags(p));
    static const unsigned char ip[] = {192, 0, 2, 7}, ip2[] = {192, 0, 2, 8};
    printf("set1_ip bad=%d\n", X509_VERIFY_PARAM_set1_ip(p, ip, 5));
    printf("set1_ip=%d\n", X509_VERIFY_PARAM_set1_ip(p, ip, 4));
    printf("verify=%d err=%d\n", X509_verify_cert(ctx), X509_STORE_CTX_get_error(ctx));
    X509_STORE_CTX_cleanup(ctx);
    X509_STORE_CTX_init(ctx, st, leaf, NULL);
    p = X509_STORE_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set1_ip(p, ip2, 4);
    printf("verify other ip=%d err=%d\n", X509_verify_cert(ctx), X509_STORE_CTX_get_error(ctx));
    X509_STORE_CTX_cleanup(ctx);
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(st);

    /* hashed directory lookup */
    char dir[] = "/tmp/v1w4dXXXXXX";
    mkdtemp(dir);
    char path[256];
    snprintf(path, sizeof(path), "%s/%08lx.0", dir, X509_subject_name_hash(ca));
    FILE *fp = fopen(path, "w");
    fputs(CA_PEM, fp);
    fclose(fp);
    st = X509_STORE_new();
    lu = X509_STORE_add_lookup(st, X509_LOOKUP_hash_dir());
    printf("add_dir=%d\n", X509_LOOKUP_add_dir(lu, dir, X509_FILETYPE_PEM));
    ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, st, leaf, NULL);
    printf("verify dir=%d err=%d\n", X509_verify_cert(ctx), X509_STORE_CTX_get_error(ctx));
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(st);
    unlink(path);
    rmdir(dir);
    unlink(f);
    unlink(crl);
}

static void ocsp(X509 *leaf, X509 *ca)
{
    OCSP_CERTID *id = OCSP_cert_to_id(NULL, leaf, ca);
    OCSP_CERTID *dup = OCSP_CERTID_dup(id);
    printf("dup cmp=%d\n", OCSP_id_cmp(id, dup));
    ASN1_OCTET_STRING *nh, *kh;
    ASN1_OBJECT *md;
    ASN1_INTEGER *serial;
    printf("get0_info=%d\n", OCSP_id_get0_info(&nh, &md, &kh, &serial, dup));
    hex(" name", ASN1_STRING_get0_data(nh), (size_t)ASN1_STRING_length(nh));
    hex(" key", ASN1_STRING_get0_data(kh), (size_t)ASN1_STRING_length(kh));
    printf(" md=%d ", OBJ_obj2nid(md));
    i2a_ASN1_INTEGER(out, serial);
    flush("serial");
    printf("get0_info partial=%d\n", OCSP_id_get0_info(NULL, NULL, NULL, &serial, dup));

    static unsigned char nonce[] = {0xDC, 0x1F, 0x4F, 0xEC, 0xBF, 0x59, 0xE5, 0x78,
                                    0xF8, 0xE0, 0x00, 0xD4, 0xDF, 0xDD, 0xC4, 0xCB};
    OCSP_REQUEST *req = OCSP_REQUEST_new();
    printf("add0_id nonnull=%d\n", OCSP_request_add0_id(req, dup) != NULL);
    printf("nonce=%d\n", OCSP_request_add1_nonce(req, nonce, sizeof(nonce)));
    printf("nonce again=%d\n", OCSP_request_add1_nonce(req, nonce, sizeof(nonce)));
    errs("nonce again");
    unsigned char *der = NULL;
    int len = i2d_OCSP_REQUEST(req, &der);
    printf("req len=%d same_as_openssl_cli=%d\n", len,
           len == (int)sizeof(REQ_DER) && memcmp(der, REQ_DER, sizeof(REQ_DER)) == 0);
    OPENSSL_free(der);
    BIO *mb = BIO_new(BIO_s_mem());
    printf("i2d_bio=%d pending=%d\n", i2d_OCSP_REQUEST_bio(mb, req), (int)BIO_pending(mb));
    BIO_free(mb);

    BIO *rb = BIO_new_mem_buf(RESP_DER, sizeof(RESP_DER));
    OCSP_RESPONSE *resp = d2i_OCSP_RESPONSE_bio(rb, NULL);
    printf("d2i_bio ok=%d status=%d\n", resp != NULL, OCSP_response_status(resp));
    OCSP_RESPONSE *again = d2i_OCSP_RESPONSE_bio(rb, NULL);
    printf("d2i_bio eof null=%d\n", again == NULL);
    ERR_clear_error();
    BIO_free(rb);
    OCSP_BASICRESP *bs = OCSP_response_get1_basic(resp);
    printf("check_nonce=%d\n", OCSP_check_nonce(req, bs));
    OCSP_REQUEST *req2 = OCSP_REQUEST_new();
    printf("check_nonce none in req=%d\n", OCSP_check_nonce(req2, bs));
    OCSP_request_add1_nonce(req2, NULL, -1);
    der = NULL;
    len = i2d_OCSP_REQUEST(req2, &der);
    printf("random nonce req len=%d\n", len);
    OPENSSL_free(der);
    printf("check_nonce differ=%d\n", OCSP_check_nonce(req2, bs));
    OCSP_REQUEST_free(req2);
    req2 = OCSP_REQUEST_new();
    X509_EXTENSION *ex = (X509_EXTENSION *)X509_get_ext(leaf, X509_get_ext_by_NID(leaf, NID_tlsfeature, -1));
    printf("add_ext=%d\n", OCSP_REQUEST_add_ext(req2, ex, -1));
    OCSP_request_add1_nonce(req2, nonce, 4);
    X509_EXTENSION *ex2 = (X509_EXTENSION *)X509_get_ext(leaf, X509_get_ext_by_NID(leaf, NID_subject_key_identifier, -1));
    printf("add_ext front=%d\n", OCSP_REQUEST_add_ext(req2, ex2, 0));
    der = NULL;
    len = i2d_OCSP_REQUEST(req2, &der);
    hex("req2", der, (size_t)len);
    OPENSSL_free(der);
    OCSP_REQUEST_free(req2);

    OCSP_RESPONSE *r = OCSP_response_create(OCSP_RESPONSE_STATUS_TRYLATER, NULL);
    der = NULL;
    len = i2d_OCSP_RESPONSE(r, &der);
    hex("trylater", der, (size_t)len);
    printf("trylater status=%d\n", OCSP_response_status(r));
    OPENSSL_free(der);
    OCSP_RESPONSE_free(r);
    r = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, bs);
    der = NULL;
    len = i2d_OCSP_RESPONSE(r, &der);
    printf("recreate same=%d\n", len == (int)sizeof(RESP_DER) && memcmp(der, RESP_DER, sizeof(RESP_DER)) == 0);
    OPENSSL_free(der);
    OCSP_RESPONSE_free(r);
    OCSP_RESPONSE *e = OCSP_RESPONSE_new();
    printf("new status=%d\n", OCSP_response_status(e));
    OCSP_RESPONSE_free(e);
    OCSP_BASICRESP_free(bs);
    OCSP_RESPONSE_free(resp);
    OCSP_REQUEST_free(req);
    OCSP_CERTID_free(id);
}

int main(void)
{
    out = BIO_new(BIO_s_mem());
    X509 *ca = load(CA_PEM), *leaf = load(LEAF_PEM), *pss = load(PSS_PEM), *ed = load(ED_PEM);
    if (!ca || !leaf || !pss || !ed) {
        printf("load failed\n");
        return 1;
    }
    ext_d2i(leaf, ca);
    ext_print(leaf);
    X509 *all[] = {leaf, ca, pss, ed};
    pubkey_sig(all, 4);
    names(leaf, ca);
    stacks(leaf, ca, pss);
    asn1(leaf);
    store(leaf, ca, pss);
    ocsp(leaf, ca);
    BIO *mb = BIO_new(BIO_s_mem());
    printf("i2d_bio=%d", ASN1_i2d_bio((i2d_of_void *)i2d_X509, mb, leaf));
    printf(" pending=%d\n", (int)BIO_pending(mb));
    ASN1_i2d_bio((i2d_of_void *)i2d_X509, mb, ca);
    X509 *r1 = ASN1_d2i_bio((void *(*)(void))X509_new, (d2i_of_void *)d2i_X509, mb, NULL);
    X509 *r2 = ASN1_d2i_bio((void *(*)(void))X509_new, (d2i_of_void *)d2i_X509, mb, NULL);
    printf("d2i_bio cmp=%d %d", X509_cmp(r1, leaf), X509_cmp(r2, ca));
    X509 *r3 = ASN1_d2i_bio((void *(*)(void))X509_new, (d2i_of_void *)d2i_X509, mb, NULL);
    printf(" eof null=%d\n", r3 == NULL);
    ERR_clear_error();
    X509_free(r1);
    X509_free(r2);
    BIO_free(mb);
    errs("end");
    X509_free(ca);
    X509_free(leaf);
    X509_free(pss);
    X509_free(ed);
    BIO_free(out);
    return 0;
}
