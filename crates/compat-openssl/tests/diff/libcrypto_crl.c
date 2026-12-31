/*
 * libcrypto differential: certificate revocation lists (X509_CRL,
 * X509_REVOKED). PEM / DER reading and writing, accessors and extensions,
 * signature verification, lookup by serial number and certificate,
 * X509_STORE_add_crl with X509_V_FLAG_CRL_CHECK(_ALL). Fixtures: EC P-256 CA,
 * two leaves (one revoked, keyCompromise) and a v2 CRL (CRL number,
 * authority key identifier) made with `openssl ca`; public material only.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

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

static const char REVOKED_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBWzCCAQGgAwIBAgICEAEwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLQ1JMIFRl\n"
    "c3QgQ0EwHhcNMjYxMjE2MDAxMDI1WhcNMzYxMjEzMDAxMDI1WjAaMRgwFgYDVQQD\n"
    "DA9yZXZva2VkLmV4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASueA3i\n"
    "VTxoUFAVKNBen7yLFOjXhiLieyRSGoUHyE77BOB6ifOLKR1LgX0XdEl5fB1xogk/\n"
    "uxWWKGMZ+EWhYGXfozswOTAJBgNVHRMEAjAAMAsGA1UdDwQEAwIHgDAfBgNVHSME\n"
    "GDAWgBTdTme41HXGODZmAHF+5DNCN3VxAjAKBggqhkjOPQQDAgNIADBFAiEAk5qe\n"
    "ojT6G132T+igAD2vWw3n65KtgoHTqNNaIrhj5FcCIDyJyhQDrsZ+ICjeU84IpnDv\n"
    "/oShrSFiWF4uIPs1bB0d\n"
    "-----END CERTIFICATE-----\n";

static const char CRL_PEM[] =
    "-----BEGIN X509 CRL-----\n"
    "MIH0MIGbAgEBMAoGCCqGSM49BAMCMBYxFDASBgNVBAMMC0NSTCBUZXN0IENBFw0y\n"
    "NjEyMTYwMDEwMjVaFw0zNjEyMTMwMDEwMjVaMCMwIQICEAEXDTI2MTIxNjAwMTAy\n"
    "NVowDDAKBgNVHRUEAwoBAaAvMC0wHwYDVR0jBBgwFoAU3U5nuNR1xjg2ZgBxfuQz\n"
    "Qjd1cQIwCgYDVR0UBAMCAQEwCgYIKoZIzj0EAwIDSAAwRQIhAOYeiD/bKLPFNInz\n"
    "++WUq0yQ1E0pnhFBX53MCVch0ALSAiAWJQTXlk6SxrH1DIN2RGUseaAnMvgmGn/F\n"
    "kYLQWBS+0w==\n"
    "-----END X509 CRL-----\n";

static X509 *cert_of(const char *pem)
{
    BIO *b = BIO_new_mem_buf(pem, -1);
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
    BIO_free(b);
    return x;
}

static void errors(const char *what)
{
    unsigned long e;
    printf("  [%s]", what);
    while ((e = ERR_get_error()) != 0)
        printf(" lib=%d reason=%d", ERR_GET_LIB(e), ERR_GET_REASON(e));
    printf("\n");
}

static void print_time(const char *label, const ASN1_TIME *t)
{
    BIO *out = BIO_new_fp(stdout, BIO_NOCLOSE);
    printf("%s ", label);
    if (t == NULL)
        printf("(none)");
    else
        ASN1_TIME_print(out, t);
    BIO_free(out);
    printf("\n");
}

static void print_exts(const char *indent, int n, const X509_EXTENSION *(*get)(const void *, int),
                       const void *o)
{
    for (int i = 0; i < n; i++) {
        const X509_EXTENSION *e = get(o, i);
        printf("%sext %s critical %d\n", indent,
               OBJ_nid2sn(OBJ_obj2nid(X509_EXTENSION_get_object(e))),
               X509_EXTENSION_get_critical(e));
    }
}

static const X509_EXTENSION *crl_ext(const void *o, int i)
{
    return X509_CRL_get_ext((const X509_CRL *)o, i);
}

static const X509_EXTENSION *rev_ext(const void *o, int i)
{
    return X509_REVOKED_get_ext((const X509_REVOKED *)o, i);
}

static int verify(X509_STORE *st, X509 *leaf, unsigned long flags)
{
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, st, leaf, NULL);
    X509_STORE_CTX_set_flags(ctx, flags);
    int ok = X509_verify_cert(ctx);
    int e = X509_STORE_CTX_get_error(ctx);
    X509_STORE_CTX_free(ctx);
    ERR_clear_error();
    printf("  verify=%d error=%d\n", ok, e);
    return ok;
}

int main(void)
{
    X509 *ca = cert_of(CA_PEM), *good = cert_of(GOOD_PEM), *rev = cert_of(REVOKED_PEM);
    BIO *b = BIO_new_mem_buf(CRL_PEM, -1);
    X509_CRL *crl = PEM_read_bio_X509_CRL(b, NULL, NULL, NULL);
    BIO_free(b);
    printf("read %d\n", crl != NULL);
    if (crl == NULL)
        return 1;

    printf("== fields\n");
    char name[256];
    X509_NAME_oneline(X509_CRL_get_issuer(crl), name, sizeof(name));
    printf("version %ld issuer %s\n", X509_CRL_get_version(crl), name);
    print_time("lastUpdate", X509_CRL_get0_lastUpdate(crl));
    print_time("nextUpdate", X509_CRL_get0_nextUpdate(crl));
    printf("signature %s\n", OBJ_nid2sn(X509_CRL_get_signature_nid(crl)));
    const ASN1_BIT_STRING *sig;
    const X509_ALGOR *alg;
    X509_CRL_get0_signature(crl, &sig, &alg);
    const ASN1_OBJECT *aobj;
    X509_ALGOR_get0(&aobj, NULL, NULL, alg);
    printf("get0_signature alg %s sig_len>0 %d\n", OBJ_nid2sn(OBJ_obj2nid(aobj)),
           ASN1_STRING_length(sig) > 0);
    printf("ext count %d by_NID crl_number %d akid %d crl_reason %d\n", X509_CRL_get_ext_count(crl),
           X509_CRL_get_ext_by_NID(crl, NID_crl_number, -1),
           X509_CRL_get_ext_by_NID(crl, NID_authority_key_identifier, -1),
           X509_CRL_get_ext_by_NID(crl, NID_crl_reason, -1));
    print_exts("  ", X509_CRL_get_ext_count(crl), crl_ext, crl);
    printf("ext out of range %d\n", X509_CRL_get_ext(crl, 99) == NULL);
    STACK_OF(X509_REVOKED) *rs = X509_CRL_get_REVOKED(crl);
    printf("revoked %d\n", sk_X509_REVOKED_num(rs));
    for (int i = 0; i < sk_X509_REVOKED_num(rs); i++) {
        X509_REVOKED *r = sk_X509_REVOKED_value(rs, i);
        printf("  serial %ld\n", ASN1_INTEGER_get(X509_REVOKED_get0_serialNumber(r)));
        print_time("  date", X509_REVOKED_get0_revocationDate(r));
        printf("  ext count %d\n", X509_REVOKED_get_ext_count(r));
        print_exts("    ", X509_REVOKED_get_ext_count(r), rev_ext, r);
    }

    printf("== decoded extensions (HAProxy)\n");
    int crit = 9, at = -1;
    ASN1_INTEGER *num = X509_CRL_get_ext_d2i(crl, NID_crl_number, &crit, NULL);
    printf("crl number %ld critical %d\n", num ? ASN1_INTEGER_get(num) : -1, crit);
    ASN1_INTEGER_free(num);
    AUTHORITY_KEYID *ak = X509_CRL_get_ext_d2i(crl, NID_authority_key_identifier, &crit, &at);
    printf("akid %d critical %d at %d keyid %d issuer %d serial %d\n", ak != NULL, crit, at,
           ak && ak->keyid ? ASN1_STRING_length(ak->keyid) : -1, ak && ak->issuer, ak && ak->serial);
    ASN1_OCTET_STRING *skid = X509_get_ext_d2i(ca, NID_subject_key_identifier, NULL, NULL);
    printf("same as the CA's %d\n", ak && ak->keyid && skid &&
           ASN1_STRING_cmp(ak->keyid, skid) == 0);
    ASN1_OCTET_STRING_free(skid);
    AUTHORITY_KEYID_free(ak);
    AUTHORITY_KEYID_free(NULL);
    void *none = X509_CRL_get_ext_d2i(crl, NID_authority_key_identifier, &crit, &at);
    printf("next akid %d critical %d at %d\n", none != NULL, crit, at);
    none = X509_CRL_get_ext_d2i(crl, NID_info_access, &crit, NULL);
    printf("absent %d critical %d\n", none != NULL, crit);
    ak = X509_get_ext_d2i(good, NID_authority_key_identifier, NULL, NULL);
    printf("certificate akid %d\n", ak && ak->keyid ? ASN1_STRING_length(ak->keyid) : -1);
    AUTHORITY_KEYID_free(ak);

    printf("== encoding\n");
    unsigned char *der = NULL;
    int n = i2d_X509_CRL(crl, &der);
    printf("i2d %d\n", n);
    const unsigned char *p = der;
    X509_CRL *again = d2i_X509_CRL(NULL, &p, n);
    printf("d2i %d consumed %d\n", again != NULL, (int)(p - der));
    unsigned char *der2 = NULL;
    int n2 = i2d_X509_CRL(again, &der2);
    printf("same der %d\n", n2 == n && memcmp(der, der2, (size_t)n) == 0);
    BIO *mem = BIO_new(BIO_s_mem());
    printf("PEM_write %d\n", PEM_write_bio_X509_CRL(mem, crl));
    char *pem;
    long pl = BIO_get_mem_data(mem, &pem);
    printf("same pem %d\n", pl == (long)strlen(CRL_PEM) && memcmp(pem, CRL_PEM, (size_t)pl) == 0);
    BIO_free(mem);
    mem = BIO_new(BIO_s_mem());
    printf("i2d_bio %d\n", i2d_X509_CRL_bio(mem, crl));
    X509_CRL *from_bio = d2i_X509_CRL_bio(mem, NULL);
    printf("d2i_bio %d\n", from_bio != NULL);
    X509_CRL_free(from_bio);
    BIO_free(mem);
    OPENSSL_free(der);
    OPENSSL_free(der2);
    printf("up_ref %d\n", X509_CRL_up_ref(again));
    X509_CRL_free(again);
    X509_CRL_free(again);

    printf("== errors\n");
    static const unsigned char junk[] = {0x30, 0x03, 0x02, 0x01, 0x01};
    p = junk;
    printf("d2i junk %d\n", d2i_X509_CRL(NULL, &p, sizeof(junk)) != NULL);
    ERR_clear_error();
    b = BIO_new_mem_buf(CA_PEM, -1);
    printf("PEM_read of a certificate %d\n", PEM_read_bio_X509_CRL(b, NULL, NULL, NULL) != NULL);
    errors("no crl");
    BIO_free(b);

    printf("== signature\n");
    printf("verify CA key %d\n", X509_CRL_verify(crl, X509_get0_pubkey(ca)));
    printf("verify other key %d\n", X509_CRL_verify(crl, X509_get0_pubkey(good)));
    errors("bad signature");

    printf("== lookup\n");
    X509_REVOKED *found = NULL;
    printf("by_serial revoked %d", X509_CRL_get0_by_serial(crl, &found, X509_get_serialNumber(rev)));
    printf(" entry %d\n", found != NULL && ASN1_INTEGER_cmp(X509_REVOKED_get0_serialNumber(found),
                                                            X509_get_serialNumber(rev)) == 0);
    found = (X509_REVOKED *)1;
    printf("by_serial good %d untouched %d\n",
           X509_CRL_get0_by_serial(crl, &found, X509_get_serialNumber(good)),
           found == (X509_REVOKED *)1);
    printf("by_serial NULL ret %d\n", X509_CRL_get0_by_serial(crl, NULL, X509_get_serialNumber(rev)));
    printf("by_cert revoked %d good %d\n", X509_CRL_get0_by_cert(crl, NULL, rev),
           X509_CRL_get0_by_cert(crl, NULL, good));
    printf("by_cert of a certificate from another issuer %d\n", X509_CRL_get0_by_cert(crl, NULL, ca));

    printf("== store\n");
    X509_STORE *st = X509_STORE_new();
    X509_STORE_add_cert(st, ca);
    printf("no CRL check, revoked\n");
    verify(st, rev, 0);
    printf("CRL check without CRL\n");
    verify(st, rev, X509_V_FLAG_CRL_CHECK);
    printf("add_crl %d again %d NULL %d\n", X509_STORE_add_crl(st, crl), X509_STORE_add_crl(st, crl),
           X509_STORE_add_crl(st, NULL));
    STACK_OF(X509_OBJECT) *objs = X509_STORE_get1_objects(st);
    for (int i = 0; i < sk_X509_OBJECT_num(objs); i++) {
        const X509_OBJECT *o = sk_X509_OBJECT_value(objs, i);
        X509_CRL *c = X509_OBJECT_get0_X509_CRL(o);
        printf("object type %d crl %d\n", X509_OBJECT_get_type(o), c != NULL);
    }
    printf("crl of NULL %d\n", X509_OBJECT_get0_X509_CRL(NULL) != NULL);
    sk_X509_OBJECT_pop_free(objs, X509_OBJECT_free);
    printf("CRL check, revoked\n");
    verify(st, rev, X509_V_FLAG_CRL_CHECK);
    printf("CRL check, good\n");
    verify(st, good, X509_V_FLAG_CRL_CHECK);
    printf("CRL check all, good\n");
    verify(st, good, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL);
    X509_STORE_free(st);

    X509_CRL_free(crl);
    X509_free(ca);
    X509_free(good);
    X509_free(rev);
    return 0;
}
