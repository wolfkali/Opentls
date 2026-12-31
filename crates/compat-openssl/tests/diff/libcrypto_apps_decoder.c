/*
 * Target applications (PostgreSQL, Valkey, HAProxy): OSSL_DECODER contexts
 * made for a key (types, selections, PEM and DER, encrypted keys, position
 * after success and failure, errors), PEM_read_X509, BIO_get_new_index.
 * Keys are generated at run time. OSSL_DECODER_CTX_get_num_decoders is only
 * compared as "some / none" (docs/compat-openssl-abi.md).
 */
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ui.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void errs(void)
{
    unsigned long e;
    const char *data;
    int flags;
    char buf[256];

    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        printf("    %s|%s\n", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
}

static int pw_cb(char *b, int n, int rw, void *u)
{
    printf("  [callback size=%d rw=%d]", n, rw);
    if (u == NULL)
        return -1;
    strcpy(b, u);
    return (int)strlen(u);
}

/* Passphrase: none, set_passphrase, or callback. */
enum pw { NONE, SET, CB };

static BIO *m;
static unsigned char in[20000];
static size_t inl;

/* Input of the next cases: what has been written to `m`. */
static void take(void)
{
    char *p;
    long n = BIO_get_mem_data(m, &p);

    memcpy(in, p, (size_t)n);
    inl = (size_t)n;
    BIO_free(m);
    m = BIO_new(BIO_s_mem());
}

static void der_in(unsigned char *d, int n)
{
    memcpy(in, d, (size_t)n);
    inl = (size_t)n;
    OPENSSL_free(d);
}

/* Base64 lines of `d` written to `m`. */
static void base64(const unsigned char *d, int n)
{
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int i;

    for (i = 0; i < n; i += 3) {
        unsigned v = (unsigned)d[i] << 16 | (i + 1 < n ? (unsigned)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
        char q[6] = {A[v >> 18], A[v >> 12 & 63], i + 1 < n ? A[v >> 6 & 63] : '=', i + 2 < n ? A[v & 63] : '='};

        if ((i / 3) % 16 == 15 || i + 3 >= n)
            q[4] = '\n';
        BIO_puts(m, q);
    }
}

static void t(const char *what, const char *it, const char *is, const char *kt, int sel, enum pw how, const char *pw)
{
    EVP_PKEY *k = NULL;
    OSSL_DECODER_CTX *c = OSSL_DECODER_CTX_new_for_pkey(&k, it, is, kt, sel, NULL, NULL);
    const unsigned char *p = in;
    size_t l = inl;
    int r;

    printf("%s in=%s struct=%s type=%s sel=%x: ctx=%d some=%d", what, it ? it : "-", is ? is : "-",
        kt ? kt : "-", (unsigned)sel, c != NULL, OSSL_DECODER_CTX_get_num_decoders(c) > 0);
    if (how == SET)
        printf(" pw=%d", OSSL_DECODER_CTX_set_passphrase(c, (const unsigned char *)pw, strlen(pw)));
    if (how == CB)
        printf(" cb=%d", OSSL_DECODER_CTX_set_pem_password_cb(c, pw_cb, (void *)pw));
    r = OSSL_DECODER_from_data(c, &p, &l);
    printf(" -> %d", r);
    if (r) {
        unsigned char *o = NULL;
        int n = i2d_PrivateKey(k, &o);

        ERR_clear_error();
        printf(" key=%s private=%d", EVP_PKEY_get0_type_name(k), n > 0);
        OPENSSL_free(o);
    }
    printf(" advanced=%d left=%d\n", p != in, l != inl ? (int)l : -1);
    errs();
    EVP_PKEY_free(k);
    OSSL_DECODER_CTX_free(c);
}

int main(void)
{
    const int KP = EVP_PKEY_KEYPAIR, PUB = EVP_PKEY_PUBLIC_KEY, PAR = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS;
    static const char *types[] = {"EC", "RSA", "RSA-PSS", "X25519", "X448", "ED25519", "ED448", "ML-DSA-44",
        "ML-DSA-65", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "SLH-DSA-SHA2-128s", "id-ecPublicKey",
        "rsaEncryption", "1.2.840.10045.2.1", "ec", "NOPE", "", "X25519MLKEM768", "HMAC", "HKDF", "TLS1-NOPE"};
    EVP_PKEY *ec = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    EVP_PKEY *rsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    EVP_PKEY *ed = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    EVP_PKEY *ml = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-44");
    X509 *x = X509_new(), *y;
    X509_NAME *name = X509_NAME_new();
    unsigned char *d;
    size_t i;
    int n;

    m = BIO_new(BIO_s_mem());
    X509_set_version(x, X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 7);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"decoder", -1, -1, 0);
    X509_set_subject_name(x, name);
    X509_set_issuer_name(x, name);
    X509_NAME_free(name);
    X509_gmtime_adj(X509_getm_notBefore(x), 0);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, ec);
    X509_sign(x, ec, EVP_sha256());

    printf("== types\n");
    for (i = 0; i < sizeof types / sizeof *types; i++) {
        EVP_PKEY *k = NULL;
        OSSL_DECODER_CTX *c = OSSL_DECODER_CTX_new_for_pkey(&k, "PEM", NULL, types[i], KP, NULL, NULL);

        printf("%s: ctx=%d some=%d\n", types[i], c != NULL, OSSL_DECODER_CTX_get_num_decoders(c) > 0);
        errs();
        OSSL_DECODER_CTX_free(c);
    }

    printf("== PKCS#8\n");
    PEM_write_bio_PrivateKey(m, ec, NULL, NULL, 0, NULL, NULL);
    BIO_puts(m, "trailer\n");
    take();
    t("p8", NULL, NULL, NULL, 0, NONE, NULL);
    t("p8", "PEM", NULL, NULL, KP, NONE, NULL);
    t("p8", "pem", NULL, "EC", KP, NONE, NULL);
    t("p8", "PEM", NULL, "RSA", KP, NONE, NULL);
    t("p8", "DER", NULL, "EC", KP, NONE, NULL);
    t("p8", "XYZ", NULL, "EC", KP, NONE, NULL);
    t("p8", "", NULL, "EC", KP, NONE, NULL);
    t("p8", "PEM", "PrivateKeyInfo", "EC", KP, NONE, NULL);
    t("p8", "PEM", "type-specific", "EC", KP, NONE, NULL);
    t("p8", "PEM", "nostruct", "EC", KP, NONE, NULL);
    t("p8", "PEM", NULL, "1.2.840.10045.2.1", KP, NONE, NULL);
    t("p8", "PEM", NULL, "NOPE", KP, NONE, NULL);
    t("p8", "PEM", NULL, "EC", PUB, NONE, NULL);
    t("p8", "PEM", NULL, "EC", PAR, NONE, NULL);
    t("p8", "PEM", NULL, "EC", 1, NONE, NULL);
    t("p8", "PEM", NULL, "EC", 2, NONE, NULL);
    t("p8", "PEM", NULL, "EC", 0x80, NONE, NULL);
    t("p8", "PEM", NULL, "EC", -1, NONE, NULL);
    PEM_write_bio_PrivateKey(m, ed, NULL, NULL, 0, NULL, NULL);
    take();
    t("ed25519", "PEM", NULL, "ED25519", KP, NONE, NULL);
    PEM_write_bio_PrivateKey(m, ml, NULL, NULL, 0, NULL, NULL);
    take();
    t("mldsa", "PEM", NULL, "ML-DSA-44", KP, NONE, NULL);
    t("mldsa", "PEM", NULL, "ML-DSA-65", KP, NONE, NULL);
    t("mldsa", "PEM", NULL, NULL, 0, NONE, NULL);

    printf("== traditional\n");
    PEM_write_bio_PrivateKey_traditional(m, ec, NULL, NULL, 0, NULL, NULL);
    take();
    t("sec1", "PEM", NULL, "EC", KP, NONE, NULL);
    t("sec1", "PEM", NULL, "RSA", 0, NONE, NULL);
    PEM_write_bio_PrivateKey_traditional(m, rsa, NULL, NULL, 0, NULL, NULL);
    take();
    t("pkcs1", "PEM", NULL, "RSA", KP, NONE, NULL);
    t("pkcs1", "PEM", NULL, "RSA-PSS", KP, NONE, NULL);
    d = NULL;
    /* RSAPublicKey: SPKI of a 2048-bit key without its 24-byte header. */
    n = i2d_PUBKEY(rsa, &d);
    BIO_puts(m, "-----BEGIN RSA PUBLIC KEY-----\n");
    base64(d + 24, n - 24);
    BIO_puts(m, "-----END RSA PUBLIC KEY-----\n");
    OPENSSL_free(d);
    take();
    t("pkcs1 public", "PEM", NULL, "RSA", PUB, NONE, NULL);
    t("pkcs1 public", "PEM", NULL, NULL, 0, NONE, NULL);

    printf("== public keys and parameters\n");
    PEM_write_bio_PUBKEY(m, ec);
    take();
    t("spki", "PEM", NULL, "EC", PUB, NONE, NULL);
    t("spki", "PEM", NULL, "EC", 0, NONE, NULL);
    t("spki", "PEM", NULL, NULL, KP, NONE, NULL);
    t("spki", "PEM", NULL, "RSA", PUB, NONE, NULL);
    t("spki", "PEM", NULL, "EC", PAR, NONE, NULL);
    BIO_puts(m, "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n");
    take();
    t("params", "PEM", NULL, "EC", PAR, NONE, NULL);
    t("params", "PEM", NULL, NULL, PAR, NONE, NULL);
    t("params", "PEM", NULL, NULL, 0, NONE, NULL);
    t("params", "PEM", NULL, "EC", 0x80, NONE, NULL);
    t("params", "PEM", NULL, "EC", KP, NONE, NULL);

    printf("== encrypted\n");
    PEM_write_bio_PrivateKey(m, ec, EVP_aes_256_cbc(), (const unsigned char *)"abcd", 4, NULL, NULL);
    take();
    t("enc", "PEM", NULL, "EC", KP, SET, "abcd");
    t("enc", "PEM", NULL, "EC", KP, CB, "abcd");
    t("enc", "PEM", NULL, "EC", KP, CB, NULL);
    t("enc", "PEM", NULL, "EC", KP, SET, "wrong");
    t("enc", "PEM", NULL, "EC", KP, CB, "wrong");
    t("enc", "PEM", NULL, "EC", KP, NONE, NULL);
    t("enc", "PEM", NULL, "EC", PUB, CB, "abcd");
    t("enc", "PEM", NULL, "RSA", KP, CB, "abcd");
    t("enc", "PEM", NULL, NULL, 0, CB, "abcd");

    printf("== DER\n");
    d = NULL;
    n = i2d_PrivateKey(ec, &d);
    der_in(d, n);
    t("der sec1", "DER", NULL, "EC", KP, NONE, NULL);
    t("der sec1", NULL, NULL, NULL, 0, NONE, NULL);
    t("der sec1", "PEM", NULL, NULL, 0, NONE, NULL);
    d = NULL;
    n = i2d_PUBKEY(ec, &d);
    der_in(d, n);
    t("der spki", "DER", NULL, "EC", PUB, NONE, NULL);
    t("der spki", NULL, NULL, NULL, 0, NONE, NULL);
    inl -= 3;
    t("der truncated", "DER", NULL, NULL, 0, NONE, NULL);
    {
        i2d_PKCS8PrivateKey_bio(m, ec, NULL, NULL, 0, NULL, NULL);
        take();
        memset(in + inl, 7, 5);
        inl += 5;
        t("der p8 + 5 bytes", "DER", NULL, "EC", KP, NONE, NULL);
        i2d_PKCS8PrivateKey_bio(m, ec, EVP_aes_128_cbc(), "abcd", 4, NULL, NULL);
        take();
        t("der encrypted", "DER", NULL, "EC", KP, CB, "abcd");
        t("der encrypted", NULL, NULL, NULL, 0, NONE, NULL);
    }
    memcpy(in, "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", inl = 10);
    t("der params", NULL, NULL, "EC", PAR, NONE, NULL);
    t("der params", NULL, NULL, NULL, 0, NONE, NULL);

    printf("== other inputs\n");
    PEM_write_bio_X509(m, x);
    take();
    t("certificate", "PEM", NULL, "EC", KP, NONE, NULL);
    t("certificate", NULL, NULL, NULL, 0, NONE, NULL);
    PEM_write_bio_X509(m, x);
    PEM_write_bio_PrivateKey(m, ec, NULL, NULL, 0, NULL, NULL);
    take();
    t("certificate then key", "PEM", NULL, "EC", KP, NONE, NULL);
    BIO_puts(m, "some text\n\n");
    PEM_write_bio_PrivateKey(m, ec, NULL, NULL, 0, NULL, NULL);
    take();
    t("text then key", "PEM", NULL, "EC", KP, NONE, NULL);
    BIO_puts(m, "hello\n");
    take();
    t("text", "PEM", NULL, "EC", KP, NONE, NULL);
    t("text", NULL, NULL, NULL, 0, NONE, NULL);
    BIO_puts(m, "-----BEGIN PRIVATE KEY-----\nMAYCAQcCAQI=\n-----END PRIVATE KEY-----\n");
    take();
    t("not a key", "PEM", NULL, "EC", KP, NONE, NULL);
    BIO_puts(m, "-----BEGIN PRIVATE KEY-----\nMAYCAQcCAQI=\n");
    take();
    t("truncated", "PEM", NULL, "EC", KP, NONE, NULL);
    inl = 0;
    t("empty", NULL, NULL, NULL, 0, NONE, NULL);

    printf("== BIO and FILE positions\n");
    {
        EVP_PKEY *k = NULL, *old;
        OSSL_DECODER_CTX *c = OSSL_DECODER_CTX_new_for_pkey(&k, "PEM", NULL, "EC", KP, NULL, NULL);
        FILE *f = tmpfile();
        int r;

        PEM_write_bio_PUBKEY(m, ec);
        PEM_write_bio_PrivateKey(m, ec, NULL, NULL, 0, NULL, NULL);
        BIO_puts(m, "end\n");
        for (i = 0; i < 3; i++) {
            r = OSSL_DECODER_from_bio(c, m);
            printf("bio %d: %d key=%d left=%d\n", (int)i, r, k != NULL, (int)BIO_pending(m));
            errs();
        }
        EVP_PKEY_free(k);
        k = NULL;
        PEM_write_bio_X509(m, x);
        PEM_write_bio_PrivateKey(m, ec, NULL, NULL, 0, NULL, NULL);
        PEM_write_bio_PUBKEY(m, ec);
        PEM_write_bio_X509(m, x);
        take();
        fwrite(in, 1, inl, f);
        rewind(f);
        for (i = 0; i < 4; i++) {
            r = OSSL_DECODER_from_fp(c, f);
            printf("fp %d: %d key=%d tell=%s\n", (int)i, r, k != NULL, feof(f) ? "end" : ftell(f) > 0 ? "moved" : "start");
            errs();
        }
        old = k;
        rewind(f);
        ERR_clear_error();
        /* The first block is a certificate, then the key: the previous key
         * of the caller is overwritten, not freed. */
        OSSL_DECODER_from_fp(c, f);
        ERR_clear_error();
        r = OSSL_DECODER_from_fp(c, f);
        printf("again: %d new key=%d\n", r, k != old && k != NULL);
        EVP_PKEY_free(old);
        EVP_PKEY_free(k);

        rewind(f);
        y = PEM_read_X509(f, NULL, NULL, NULL);
        printf("PEM_read_X509: same=%d\n", y != NULL && X509_cmp(x, y) == 0);
        r = PEM_read_X509(f, &y, NULL, NULL) == y;
        printf("PEM_read_X509 reuse: %d", r);
        printf(" same=%d\n", X509_cmp(x, y) == 0);
        errs();
        X509_free(y);
        printf("PEM_read_X509 at the end: %d\n", PEM_read_X509(f, NULL, NULL, NULL) != NULL);
        errs();
        fclose(f);

        printf("frozen: selection %d", OSSL_DECODER_CTX_set_selection(c, PUB));
        printf(" type %d", OSSL_DECODER_CTX_set_input_type(c, "DER"));
        printf(" structure %d\n", OSSL_DECODER_CTX_set_input_structure(c, "pkcs1"));
        errs();
        printf("null bio: %d\n", OSSL_DECODER_from_bio(c, NULL));
        errs();
        printf("null passphrase: %d", OSSL_DECODER_CTX_set_passphrase(c, NULL, 0));
        printf(" empty: %d", OSSL_DECODER_CTX_set_passphrase(c, (const unsigned char *)"", 0));
        printf(" null callback: %d", OSSL_DECODER_CTX_set_pem_password_cb(c, NULL, NULL));
        printf(" null UI: %d", OSSL_DECODER_CTX_set_passphrase_ui(c, NULL, NULL));
        printf(" UI: %d\n", OSSL_DECODER_CTX_set_passphrase_ui(c, UI_null(), NULL));
        errs();
        OSSL_DECODER_CTX_free(c);
    }

    printf("== bare context\n");
    {
        OSSL_DECODER_CTX *c = OSSL_DECODER_CTX_new();
        const unsigned char *p = in;
        size_t l = 1;

        printf("decoders %d", OSSL_DECODER_CTX_get_num_decoders(c));
        printf(" selection %d", OSSL_DECODER_CTX_set_selection(c, KP));
        printf(" type %d %d", OSSL_DECODER_CTX_set_input_type(c, "PEM"), OSSL_DECODER_CTX_set_input_type(c, NULL));
        printf(" structure %d", OSSL_DECODER_CTX_set_input_structure(c, NULL));
        printf(" decode %d\n", OSSL_DECODER_from_data(c, &p, &l));
        errs();
        printf("null data: %d", OSSL_DECODER_from_data(c, NULL, &l));
        p = NULL;
        printf(" %d", OSSL_DECODER_from_data(c, &p, &l));
        printf(" null context: %d\n", OSSL_DECODER_from_data(NULL, &p, &l));
        errs();
        OSSL_DECODER_CTX_free(c);
        OSSL_DECODER_CTX_free(NULL);
        printf("null context: decoders %d", OSSL_DECODER_CTX_get_num_decoders(NULL));
        printf(" selection %d", OSSL_DECODER_CTX_set_selection(NULL, 0));
        printf(" type %d", OSSL_DECODER_CTX_set_input_type(NULL, "PEM"));
        printf(" structure %d\n", OSSL_DECODER_CTX_set_input_structure(NULL, "x"));
        errs();
    }

    printf("== BIO_get_new_index\n");
    {
        int a = BIO_get_new_index(), b = BIO_get_new_index(), last = b, count = 2, r;
        BIO_METHOD *meth = BIO_meth_new(a | BIO_TYPE_SOURCE_SINK, "indexed");
        BIO *q = BIO_new(meth);

        printf("%d %d", a, b);
        BIO_set_init(q, 1);
        printf(" method type %d\n", BIO_method_type(q) == (a | BIO_TYPE_SOURCE_SINK));
        while (count < 1000 && (r = BIO_get_new_index()) != -1) {
            last = r;
            count++;
        }
        printf("last %d count %d then %d\n", last, count, BIO_get_new_index());
        errs();
        BIO_free(q);
        BIO_meth_free(meth);
    }

    X509_free(x);
    EVP_PKEY_free(ec);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ed);
    EVP_PKEY_free(ml);
    BIO_free(m);
    return 0;
}
