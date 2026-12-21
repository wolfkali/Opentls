/*
 * SHA-1 as a plain digest in the C ABI (decisions.md §1.29, fifth §1.11
 * exception), compared with OpenSSL: EVP_sha1() / EVP_MD_fetch("SHA1") /
 * EVP_get_digestbyname metadata, EVP_Digest, EVP_Q_digest, incremental
 * hashing with context copies, X509_digest, X509_NAME_digest,
 * X509_pubkey_digest, OCSP_cert_to_id(EVP_sha1()) (same
 * CertID as the NULL default). The refused consumers are in
 * policy_v1w7_sha1.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static void hex(const char *tag, int r, const unsigned char *md, size_t n)
{
    printf("%s=%d ", tag, r);
    for (size_t i = 0; i < n; i++)
        printf("%02x", md[i]);
    printf("\n");
}

static void errs(void)
{
    unsigned long e;
    char buf[256];

    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf("  err %s\n", buf);
    }
}

static void meta(const char *tag, const EVP_MD *m)
{
    if (m == NULL) {
        printf("%s: NULL\n", tag);
        errs();
        return;
    }
    printf("%s: name=%s desc=%s size=%d block=%d type=%d pkey=%d flags=%lx xof=%d\n",
           tag, EVP_MD_get0_name(m), EVP_MD_get0_description(m), EVP_MD_get_size(m),
           EVP_MD_get_block_size(m), EVP_MD_get_type(m), EVP_MD_get_pkey_type(m),
           EVP_MD_get_flags(m), EVP_MD_xof(m));
    printf("  is_a:");
    static const char *const isa[] = {"SHA1", "sha1", "SHA-1", "SSL3-SHA1", "1.3.14.3.2.26",
                                      "SHA256", "SHA2-256", "sha256", NULL};
    for (int i = 0; isa[i] != NULL; i++)
        printf(" %s=%d", isa[i], EVP_MD_is_a(m, isa[i]));
    printf("\n");
}

static char names_buf[256];

static void collect(const char *name, void *arg)
{
    (void)arg;
    strncat(names_buf, name, sizeof(names_buf) - strlen(names_buf) - 2);
    strcat(names_buf, ",");
}

static int cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Names of a digest, sorted (the order is not part of the contract). */
static void names(const char *tag, const EVP_MD *m)
{
    char *v[16];
    int n = 0;

    names_buf[0] = '\0';
    int r = EVP_MD_names_do_all(m, collect, NULL);
    for (char *p = strtok(names_buf, ","); p != NULL && n < 16; p = strtok(NULL, ","))
        v[n++] = p;
    qsort(v, (size_t)n, sizeof(v[0]), cmp);
    printf("%s names r=%d:", tag, r);
    for (int i = 0; i < n; i++)
        printf(" %s", v[i]);
    printf("\n");
}

int main(void)
{
    unsigned char md[EVP_MAX_MD_SIZE], md2[EVP_MAX_MD_SIZE];
    unsigned int len = 0, len2 = 0;
    size_t qlen = 0;
    static const char *const fetch_names[] = {"SHA1", "sha1", "SHA-1", "sha-1", "SSL3-SHA1",
                                              "1.3.14.3.2.26", NULL};
    static const char *const byname[] = {"SHA1", "sha1", "SHA-1", "SSL3-SHA1", "1.3.14.3.2.26",
                                         "RSA-SHA1", "sha1WithRSAEncryption", "RSA-SHA1-2",
                                         NULL};

    meta("EVP_sha1", EVP_sha1());
    meta("EVP_sha256", EVP_sha256());
    names("EVP_sha1", EVP_sha1());
    for (int i = 0; fetch_names[i] != NULL; i++) {
        EVP_MD *f = EVP_MD_fetch(NULL, fetch_names[i], NULL);
        char tag[64];
        snprintf(tag, sizeof(tag), "fetch(%s)", fetch_names[i]);
        meta(tag, f);
        if (i == 0)
            names(tag, f);
        EVP_MD_free(f);
    }
    for (int i = 0; byname[i] != NULL; i++) {
        const EVP_MD *m = EVP_get_digestbyname(byname[i]);
        printf("byname(%s): same=%d\n", byname[i], m == EVP_sha1());
    }

    /* One-shot. */
    static const char *const msgs[] = {"", "abc",
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", NULL};
    for (int i = 0; msgs[i] != NULL; i++) {
        int r = EVP_Digest(msgs[i], strlen(msgs[i]), md, &len, EVP_sha1(), NULL);
        hex("EVP_Digest", r, md, len);
    }
    int r = EVP_Q_digest(NULL, "SHA1", NULL, "abc", 3, md, &qlen);
    hex("EVP_Q_digest", r, md, qlen);
    errs();

    /* Million 'a', incremental (odd chunks), with copies. */
    EVP_MD_CTX *c = EVP_MD_CTX_new(), *c2 = EVP_MD_CTX_new();
    char chunk[997];
    memset(chunk, 'a', sizeof(chunk));
    r = EVP_DigestInit_ex(c, EVP_sha1(), NULL);
    printf("init=%d size_ex=%d md=%s\n", r, EVP_MD_CTX_get_size_ex(c),
           EVP_MD_get0_name(EVP_MD_CTX_get0_md(c)));
    size_t left = 1000000;
    while (left > 0) {
        size_t n = left < sizeof(chunk) ? left : sizeof(chunk);
        EVP_DigestUpdate(c, chunk, n);
        left -= n;
        if (left < 500000 && left + n >= 500000)
            printf("copy_ex=%d\n", EVP_MD_CTX_copy_ex(c2, c));
    }
    r = EVP_DigestFinal_ex(c, md, &len);
    hex("million", r, md, len);
    r = EVP_DigestUpdate(c2, "x", 1);
    r = EVP_DigestFinal_ex(c2, md, &len) && r;
    hex("copy+x", r, md, len);
    printf("final again=%d\n", EVP_DigestFinal_ex(c2, md, &len));
    errs();

    /* EVP_DigestInit / EVP_DigestFinal, EVP_MD_CTX_copy, dup, fetched object. */
    EVP_MD *f = EVP_MD_fetch(NULL, "SHA1", NULL);
    r = EVP_DigestInit(c, f) && EVP_DigestUpdate(c, "ab", 2);
    r = r && EVP_MD_CTX_copy(c2, c);
    EVP_MD_CTX *d = EVP_MD_CTX_dup(c);
    r = r && d != NULL && EVP_DigestUpdate(c, "c", 1) && EVP_DigestUpdate(c2, "c", 1)
        && EVP_DigestUpdate(d, "c", 1);
    r = r && EVP_DigestFinal(c, md, &len) && EVP_DigestFinal_ex(c2, md2, &len2);
    hex("init/final", r, md, len);
    printf("copy same=%d\n", len == len2 && memcmp(md, md2, len) == 0);
    r = EVP_DigestFinal_ex(d, md2, &len2);
    printf("dup same=%d %d\n", r, len == len2 && memcmp(md, md2, len) == 0);
    printf("xof=%d\n", EVP_DigestFinalXOF(c2, md, 5));
    errs();
    EVP_MD_CTX_free(d);
    EVP_MD_CTX_free(c);
    EVP_MD_CTX_free(c2);
    EVP_MD_free(f);

    /* Certificates and names. */
    X509 *ca = cert_of(CA_PEM), *good = cert_of(GOOD_PEM);
    r = X509_digest(good, EVP_sha1(), md, &len);
    hex("X509_digest", r, md, len);
    r = X509_digest(ca, EVP_sha1(), md, &len);
    hex("X509_digest(ca)", r, md, len);
    r = X509_NAME_digest(X509_get_subject_name(good), EVP_sha1(), md, &len);
    hex("X509_NAME_digest(subject)", r, md, len);
    r = X509_NAME_digest(X509_get_issuer_name(good), EVP_sha1(), md, &len);
    hex("X509_NAME_digest(issuer)", r, md, len);
    r = X509_pubkey_digest(good, EVP_sha1(), md, &len);
    hex("X509_pubkey_digest", r, md, len);
    f = EVP_MD_fetch(NULL, "SHA-1", NULL);
    r = X509_digest(good, f, md, &len);
    hex("X509_digest(fetched)", r, md, len);
    EVP_MD_free(f);
    errs();

    /* OCSP CertID: EVP_sha1() and NULL give the same identifier. */
    OCSP_CERTID *a = OCSP_cert_to_id(NULL, good, ca), *b = OCSP_cert_to_id(EVP_sha1(), good, ca);
    printf("certid null=%d,%d cmp=%d\n", a == NULL, b == NULL,
           a != NULL && b != NULL ? OCSP_id_cmp(a, b) : -2);
    OCSP_CERTID_free(a);
    OCSP_CERTID_free(b);
    errs();
    X509_free(ca);
    X509_free(good);
    return 0;
}
