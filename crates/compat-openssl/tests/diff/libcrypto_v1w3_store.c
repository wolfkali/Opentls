/*
 * v1 worker 3: OSSL_STORE on file: URIs and paths (PEM, DER, several
 * objects, encrypted PKCS#8), OSSL_STORE_expect, refused schemes, missing
 * files; providers (default / base / unknown), library contexts,
 * OPENSSL_INIT settings and a missing configuration file. Objects are
 * generated at run time in a temporary directory.
 */
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/store.h>
#include <openssl/ui.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void errs(const char *tag)
{
    unsigned long e;
    const char *data;
    int flags;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
}

static char dir[] = "/tmp/opentls-v1w3-store-XXXXXX";
static char path[64];

/* Relative names (the program runs in `dir`): error texts stay stable. */
static const char *file(const char *name)
{
    snprintf(path, sizeof(path), "%s", name);
    return path;
}

static EVP_PKEY *key;
static X509 *cert;

static void make_files(void)
{
    X509_NAME *n = X509_NAME_new();
    BIO *b;
    unsigned char *der = NULL;
    int len;
    FILE *f;

    key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    cert = X509_new();
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 42);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"store", -1, -1, 0);
    X509_set_subject_name(cert, n);
    X509_set_issuer_name(cert, n);
    X509_NAME_free(n);
    X509_set_pubkey(cert, key);
    X509_sign(cert, key, EVP_sha256());

    b = BIO_new_file(file("cert.pem"), "w");
    PEM_write_bio_X509(b, cert);
    BIO_free(b);
    b = BIO_new_file(file("bundle.pem"), "w");
    BIO_puts(b, "comment before\n");
    PEM_write_bio_PrivateKey(b, key, NULL, NULL, 0, NULL, NULL);
    PEM_write_bio_X509(b, cert);
    PEM_write_bio_PUBKEY(b, key);
    BIO_free(b);
    b = BIO_new_file(file("enc.pem"), "w");
    PEM_write_bio_PKCS8PrivateKey(b, key, EVP_aes_256_cbc(), NULL, 0, NULL, (void *)"store-test");
    BIO_free(b);
    len = i2d_X509(cert, &der);
    f = fopen(file("cert.der"), "wb");
    fwrite(der, 1, len, f);
    fclose(f);
    OPENSSL_free(der);
    f = fopen(file("junk.txt"), "w");
    fputs("not a PEM file\n", f);
    fclose(f);
}

static int pass_cb(char *buf, int size, int rwflag, void *u)
{
    (void)rwflag;
    strncpy(buf, (const char *)u, size);
    return (int)strlen((const char *)u);
}

static void walk(const char *uri, int expect, const UI_METHOD *ui, void *ud, const char *tag)
{
    OSSL_STORE_CTX *ctx = OSSL_STORE_open(uri, ui, ud, NULL, NULL);
    OSSL_STORE_INFO *info;

    printf("%s: open %d\n", tag, ctx != NULL);
    errs(tag);
    if (ctx == NULL)
        return;
    if (expect != 0)
        printf("  expect %d\n", OSSL_STORE_expect(ctx, expect));
    while (!OSSL_STORE_eof(ctx)) {
        info = OSSL_STORE_load(ctx);
        if (info == NULL) {
            printf("  load NULL eof %d\n", OSSL_STORE_eof(ctx));
            errs(tag);
            continue;
        }
        switch (OSSL_STORE_INFO_get_type(info)) {
        case OSSL_STORE_INFO_CERT: {
            X509 *x = OSSL_STORE_INFO_get1_CERT(info);
            printf("  cert same %d\n", X509_cmp(x, cert) == 0);
            X509_free(x);
            break;
        }
        case OSSL_STORE_INFO_PKEY: {
            EVP_PKEY *k = OSSL_STORE_INFO_get1_PKEY(info);
            EVP_PKEY *p = OSSL_STORE_INFO_get1_PUBKEY(info);
            printf("  pkey eq %d public %d\n", EVP_PKEY_eq(k, key), p != NULL);
            errs("  as public");
            EVP_PKEY_free(p);
            EVP_PKEY_free(k);
            break;
        }
        case OSSL_STORE_INFO_PUBKEY: {
            EVP_PKEY *k = OSSL_STORE_INFO_get1_PUBKEY(info);
            X509 *x = OSSL_STORE_INFO_get1_CERT(info);
            printf("  pubkey eq %d cert %d\n", EVP_PKEY_eq(k, key), x != NULL);
            errs("  as cert");
            EVP_PKEY_free(k);
            break;
        }
        default:
            printf("  type %d\n", OSSL_STORE_INFO_get_type(info));
        }
        OSSL_STORE_INFO_free(info);
    }
    printf("  after eof load %d\n", OSSL_STORE_load(ctx) != NULL);
    printf("  close %d\n", OSSL_STORE_close(ctx));
    errs(tag);
}

static void providers(void)
{
    OSSL_LIB_CTX *lc = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *d, *b, *x;
    OPENSSL_INIT_SETTINGS *s;

    printf("== providers\n");
    printf("available default %d base %d\n", OSSL_PROVIDER_available(NULL, "default"),
           OSSL_PROVIDER_available(NULL, "base"));
    d = OSSL_PROVIDER_load(NULL, "default");
    b = OSSL_PROVIDER_load(NULL, "base");
    printf("load default %d base %d\n", d != NULL, b != NULL);
    printf("available default %d base %d\n", OSSL_PROVIDER_available(NULL, "default"),
           OSSL_PROVIDER_available(NULL, "base"));
    printf("unload %d %d\n", OSSL_PROVIDER_unload(b), OSSL_PROVIDER_unload(d));
    printf("available base after unload %d\n", OSSL_PROVIDER_available(NULL, "base"));
    x = OSSL_PROVIDER_load(NULL, "nosuch");
    printf("load nosuch %d\n", x != NULL);
    errs("nosuch");
    x = OSSL_PROVIDER_try_load(lc, "nosuch", 1);
    printf("try_load nosuch %d\n", x != NULL);
    errs("try nosuch");
    printf("new ctx available default %d\n", OSSL_PROVIDER_available(lc, "default"));
    x = OSSL_PROVIDER_try_load(lc, "base", 1);
    printf("try_load base %d default now %d\n", x != NULL, OSSL_PROVIDER_available(lc, "default"));
    OSSL_PROVIDER_unload(x);
    printf("load_config NULL %d\n", OSSL_LIB_CTX_load_config(lc, NULL));
    errs("config NULL");
    printf("load_config missing %d\n", OSSL_LIB_CTX_load_config(lc, "/nonexistent/opentls.cnf"));
    errs("config missing");
    OSSL_LIB_CTX_free(lc);
    s = OPENSSL_INIT_new();
    printf("init settings %d appname %d\n", s != NULL, OPENSSL_INIT_set_config_appname(s, "myapp"));
    OPENSSL_INIT_free(s);
}

int main(void)
{
    char uri[600];
    UI_METHOD *ui;

    if (mkdtemp(dir) == NULL || chdir(dir) != 0)
        return 1;
    make_files();
    ui = UI_UTIL_wrap_read_pem_callback(pass_cb, 0);

    walk(file("cert.pem"), 0, NULL, NULL, "cert.pem");
    snprintf(uri, sizeof(uri), "file:%s", file("cert.der"));
    walk(uri, 0, NULL, NULL, "file:cert.der");
    snprintf(uri, sizeof(uri), "file://%s/bundle.pem", dir);
    walk(uri, 0, NULL, NULL, "bundle");
    walk(file("bundle.pem"), OSSL_STORE_INFO_CERT, NULL, NULL, "bundle certs");
    walk(file("bundle.pem"), OSSL_STORE_INFO_PKEY, NULL, NULL, "bundle keys");
    walk(file("enc.pem"), 0, ui, (void *)"store-test", "encrypted");
    walk(file("enc.pem"), 0, ui, (void *)"wrong", "encrypted wrong");
    walk(file("enc.pem"), 0, NULL, NULL, "encrypted no ui");
    walk(file("enc.pem"), OSSL_STORE_INFO_CERT, NULL, NULL, "encrypted certs only");
    walk(file("junk.txt"), 0, NULL, NULL, "junk");
    walk(file("missing.pem"), 0, NULL, NULL, "missing");
    walk("http://example.invalid/cert.pem", 0, NULL, NULL, "http");
    walk("pkcs11:token=x", 0, NULL, NULL, "pkcs11");
    UI_destroy_method(ui);

    providers();

    unlink(file("cert.pem"));
    unlink(file("cert.der"));
    unlink(file("bundle.pem"));
    unlink(file("enc.pem"));
    unlink(file("junk.txt"));
    if (chdir("/") == 0)
        rmdir(dir);
    X509_free(cert);
    EVP_PKEY_free(key);
    return 0;
}
