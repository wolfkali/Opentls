/*
 * Policy (OpenTLS only, compared with policy_ocsp.expected): the default
 * (NULL) keeps OpenSSL's SHA-1 CertID, an identifier chosen by the
 * responder (decisions.md §1.11, case 3), and SHA-256 is accepted. An
 * explicit EVP_sha1() gives the same CertID as NULL (decisions.md §1.29,
 * compared with OpenSSL in libcrypto_v1w7_sha1.c).
 */
#include <stdio.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

static const char CA_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBcTCCARagAwIBAgIUNUy4de5H8MnmVjflKjkH6JCXdekwCgYIKoZIzj0EAwIw\n"
    "FjEUMBIGA1UEAwwLQ1JMIFRlc3QgQ0EwHhcNMjYxMjE2MDAxMDI1WhcNMzYxMjEz\n"
    "MDAxMDI1WjAWMRQwEgYDVQQDDAtDUkwgVGVzdCBDQTBZMBMGByqGSM49AgEGCCqG\n"
    "SM49AwEHA0IABNX66rrx53O1sDv/UsPHcfyluM9BQi/2CstTpPOTOnor8/z6p/4W\n"
    "HOPc/JPeZo7uGEjkwl4Gxwig3oelNtJgcmGjQjBAMA8GA1UdEwEB/wQFMAMBAf8w\n"
    "DgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBTdTme41HXGODZmAHF+5DNCN3VxAjAK\n"
    "BggqhkjOPQQDAgNJADBGAiEA30xJDezsbl4hwLRQ8+U4SB2jgwp/yoVLIXRHT7Ac\n"
    "cVUCIQDi6IzYwqxcyI2/ULwUTdGWmRZaZQTW0s5706iNJJhCmA==\n"
    "-----END CERTIFICATE-----\n";

static const char GOOD_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBVzCB/qADAgECAgIQADAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAtDUkwgVGVz\n"
    "dCBDQTAeFw0yNjEyMTYwMDEwMjVaFw0zNjEyMTMwMDEwMjVaMBcxFTATBgNVBAMM\n"
    "DGdvb2QuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAdphUSYnaKo\n"
    "4FyAnTLD9zlzPKhbGOaezK1M8etyYCDm6p997XaxRIrek8HPJXnfsSyZls6zD1Pv\n"
    "i84zGlv3SzyjOzA5MAkGA1UdEwQCMAAwCwYDVR0PBAQDAgeAMB8GA1UdIwQYMBaA\n"
    "FN1OZ7jUdcY4NmYAcX7kM0I3dXECMAoGCCqGSM49BAMCA0gAMEUCIBLKcGUGqd+x\n"
    "Ky2Rogw5odi0UeryRhBGH9y8getdedSTAiEAyj08Hz+VKfZ6ts3WmklDVauhLRKO\n"
    "e8zGfKExPkALLJQ=\n"
    "-----END CERTIFICATE-----\n";


static X509 *cert_of(const char *pem)
{
    BIO *b = BIO_new_mem_buf(pem, -1);
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    return x;
}

static void try_md(const char *label, const EVP_MD *md, X509 *subject, X509 *issuer)
{
    char buf[256];
    unsigned long e;
    OCSP_CERTID *id = OCSP_cert_to_id(md, subject, issuer);
    printf("%s: %s", label, id != NULL ? "id" : "NULL");
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s}", buf);
    }
    printf("\n");
    OCSP_CERTID_free(id);
}

int main(void)
{
    X509 *ca = cert_of(CA_PEM), *good = cert_of(GOOD_PEM);
    try_md("default", NULL, good, ca);
    try_md("SHA-256", EVP_sha256(), good, ca);
    try_md("issuer only, default", NULL, NULL, ca);
    X509_free(ca);
    X509_free(good);
    return 0;
}
