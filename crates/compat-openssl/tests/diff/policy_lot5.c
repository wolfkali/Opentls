/*
 * Security policy refusals for batch 5 (BIO, PEM / DER keys):
 * run with the OpenTLS libcrypto only, output compared with
 * policy_lot5.expected.
 *
 * - key encryption: PBES2 with AES-CBC only (3DES, AES-GCM,
 *   AES-WRAP refused; a refused constructor never returns NULL, which
 *   would make the key be written in plaintext);
 * - legacy PEM encryption (Proc-Type, EVP_BytesToKey with MD5) refused
 *   for reading and writing; PBES1 and PBES2-3DES refused for reading;
 * - DSA, DH, RSA < 2048 bits refused; RSA-PSS key accepted (batch 6a);
 * - never reading a password from the terminal;
 * - null pointers that upstream OpenSSL dereferences: error.
 *
 * Keys: Ed25519 test key (seed 00 01 02 … 1f) encrypted with "pw"
 * by `openssl pkcs8 -topk8 -v1 PBE-SHA1-3DES` / `-v2 des-ede3-cbc`;
 * RSA public keys generated for the test (no private key).
 */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ui.h>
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

static const char ED_PBES1_3DES[] =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MFgwHAYKKoZIhvcNAQwBAzAOBAjhnLLNgvqRHgICCAAEOJqqzGWJDlczD4r9/yjt\n"
    "VgJoii5kwXwgzN52LmBsMzTg8ZTOmJJpHLtYTrbVxaHqG6OblUQnuyuD\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";

static const char ED_PBES2_3DES[] =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGSMFYGCSqGSIb3DQEFDTBJMDEGCSqGSIb3DQEFDDAkBBCE385qrSrZpnHAJheq\n"
    "Q+xqAgIIADAMBggqhkiG9w0CCQUAMBQGCCqGSIb3DQMHBAgOqECuCNqtawQ4wD8D\n"
    "flfz3KhGdVEvRbJ5pXrE684rvBMphO3L60q4eWJjt516ql2a2euuM8vmVAL7wSNG\n"
    "49XWgpM=\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";

static const char ED_PBES2_AES256[] =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAG5DaG5qxg41JzTxRl\n"
    "QW4QAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQjs/VNgkKRKvXFOVp\n"
    "DGDAnQRAJbfQXSd7B3qzju9j1uYeBf2F4d/LwLeG16fRzRQOyD5t4EhloGYcZCoU\n"
    "S4clY5kOHIhtZP7ftOPdpQU1LUOMww==\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";

/* Legacy encryption headers: refused before any decoding. */
static const char LEGACY_ENCRYPTED[] =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "Proc-Type: 4,ENCRYPTED\n"
    "DEK-Info: AES-128-CBC,43C2FCEBE5D59764F2B5244FD1F88DF8\n"
    "\n"
    "AAAA\n"
    "-----END EC PRIVATE KEY-----\n";

static const char DSA_KEY[] =
    "-----BEGIN DSA PRIVATE KEY-----\n"
    "MAA=\n"
    "-----END DSA PRIVATE KEY-----\n";

static const char RSA1024_PUB[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDVB0jmihRHFzTsghos6ZwmI/dg\n"
    "N0Jn2yR8fTop1SU0LD4IkshluZPuU0tLHksen2DIZYUDFuOWTl3J6cwl2WQed0K7\n"
    "SscnildA85qV0USZdhRbMw827WGpfEriuiKPGVOfmUXsGFM8Kg9cVEmvAHctuCmf\n"
    "XbtOxdWCS1q9eDMFfQIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

static const char RSA_PSS_PUB[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIDALBgkqhkiG9w0BAQoDggEPADCCAQoCggEBAKVK9GvZoxQJFklBISa9NmUF\n"
    "wnSE5ugvJ1DC2A85nuFOk2NDvwmYUMteTOmapWQYEKgiYFyQt3W+BRaNd7MLthqN\n"
    "H+dFGZag4MC1X8R5uI332PerNpgzwpwZWq+6z7l/FqrlfgKOoSPDB9sxIW9BcZDK\n"
    "dHSnGmoxrLXXWZvmME34DTOu7hjRD3MACV6JASrJOEwDwrxYBwi7JYqbRs6BvSHx\n"
    "qPeauXYZcijPwG1dqvnk+oCrpp2TSMQ2qDEydkOz82BG5eL5g8gHiCd3QBNcdagv\n"
    "eFMRvM9emfXtohunNcdFX6nYbNjOdb447xQfUwh56E8urYuvssaYdxhU8D7gjJEC\n"
    "AwEAAQ==\n"
    "-----END PUBLIC KEY-----\n";

static void read_priv(const char *tag, const char *pem, void *u)
{
    BIO *b = BIO_new_mem_buf(pem, -1);
    EVP_PKEY *k = PEM_read_bio_PrivateKey(b, NULL, NULL, u);

    printf("%s=%s ", tag, k != NULL ? "key" : "NULL");
    errs(tag);
    EVP_PKEY_free(k);
    BIO_free(b);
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

static void write_enc(const char *tag, EVP_PKEY *k, const EVP_CIPHER *c)
{
    BIO *b = BIO_new(BIO_s_mem());

    ERR_clear_error();
    printf("%s: cipher=%s ", tag, c == NULL ? "NULL" : "non-NULL");
    printf("write=%d ", PEM_write_bio_PrivateKey(b, k, c, (const unsigned char *)"pw", 2, NULL,
                                                 NULL));
    printf("written=%ld ", (long)BIO_ctrl_pending(b));
    errs(tag);
    BIO_free(b);
}

int main(void)
{
    unsigned char seed[32], key[32] = {0}, iv[16] = {0};
    EVP_PKEY *ed, *ec, *k;
    EVP_CIPHER_CTX *x;
    BIO *b;
    char buf[8];
    const unsigned char *p;

    for (int i = 0; i < 32; i++)
        seed[i] = (unsigned char)i;
    ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");

    printf("== key encryption\n");
    write_enc("des-ede3-cbc", ed, EVP_des_ede3_cbc());
    write_enc("aes-128-gcm", ed, EVP_aes_128_gcm());
    write_enc("aes-128-wrap", ed, EVP_aes_128_wrap());
    write_enc("chacha20-poly1305", ed, EVP_chacha20_poly1305());
    write_enc("aes-256-cbc", ed, EVP_aes_256_cbc());
    b = BIO_new(BIO_s_mem());
    printf("traditional+enc=%d ", PEM_write_bio_PrivateKey_traditional(
                                      b, ec, EVP_aes_128_cbc(), (const unsigned char *)"pw", 2,
                                      NULL, NULL));
    errs("traditional+enc");
    /* No password source: OpenSSL's terminal prompt (decisions.md §1.29),
     * answered here by UI_null() (cancelled) so the test never waits. */
    UI_set_default_method(UI_null());
    printf("no password source=%d ",
           PEM_write_bio_PrivateKey(b, ed, EVP_aes_256_cbc(), NULL, 0, NULL, NULL));
    errs("no password source");
    UI_set_default_method(UI_OpenSSL());
    printf("written=%ld\n", (long)BIO_ctrl_pending(b));
    BIO_free(b);

    printf("== AES-CBC outside PBES2\n");
    x = EVP_CIPHER_CTX_new();
    printf("EVP_aes_256_cbc init=%d ", EVP_EncryptInit_ex2(x, EVP_aes_256_cbc(), key, iv, NULL));
    errs("init");
    printf("fetch AES-256-CBC init=%d ",
           EVP_EncryptInit_ex2(x, EVP_CIPHER_fetch(NULL, "AES-256-CBC", NULL), key, iv, NULL));
    errs("init");
    printf("name=%s key=%d iv=%d mode=%d\n", EVP_CIPHER_get0_name(EVP_aes_256_cbc()),
           EVP_CIPHER_get_key_length(EVP_aes_256_cbc()),
           EVP_CIPHER_get_iv_length(EVP_aes_256_cbc()), EVP_CIPHER_get_mode(EVP_aes_256_cbc()));
    EVP_CIPHER_CTX_free(x);

    printf("== reading\n");
    read_priv("pbes2-aes256 (accepted)", ED_PBES2_AES256, "pw");
    read_priv("pbes1-3des", ED_PBES1_3DES, "pw");
    read_priv("pbes2-3des", ED_PBES2_3DES, "pw");
    read_priv("proc-type", LEGACY_ENCRYPTED, "pw");
    read_priv("dsa", DSA_KEY, NULL);
    UI_set_default_method(UI_null());
    read_priv("no password source", ED_PBES2_AES256, NULL);
    UI_set_default_method(UI_OpenSSL());
    read_pub("rsa-1024", RSA1024_PUB);
    read_pub("rsa-pss", RSA_PSS_PUB);

    printf("== d2i types\n");
    {
        static const unsigned char der[] = {0x30, 0x03, 0x02, 0x01, 0x00};

        p = der;
        k = d2i_PrivateKey(EVP_PKEY_DSA, NULL, &p, sizeof(der));
        printf("dsa=%s ", k != NULL ? "key" : "NULL");
        errs("dsa");
        p = der;
        k = d2i_PrivateKey(EVP_PKEY_DH, NULL, &p, sizeof(der));
        printf("dh=%s ", k != NULL ? "key" : "NULL");
        errs("dh");
        p = der;
        k = d2i_PrivateKey(EVP_PKEY_RSA_PSS, NULL, &p, sizeof(der));
        printf("rsa-pss=%s ", k != NULL ? "key" : "NULL");
        errs("rsa-pss");
    }

    printf("== null pointers\n");
    b = BIO_new(BIO_s_mem());
    printf("BIO_puts(NULL)=%d ", BIO_puts(b, NULL));
    errs("puts");
    printf("BIO_gets(NULL)=%d ", BIO_gets(b, NULL, 3));
    errs("gets");
    printf("BIO_gets(buf)=%d ", BIO_gets(b, buf, sizeof(buf)));
    errs("gets");
    printf("BIO_new(NULL)=%s ", BIO_new(NULL) == NULL ? "NULL" : "non-NULL");
    errs("new");
    BIO_free(b);

    EVP_PKEY_free(ed);
    EVP_PKEY_free(ec);
    return 0;
}
