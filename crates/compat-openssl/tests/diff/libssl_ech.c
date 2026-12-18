/*
 * libssl differential: ECH through the C ABI (<openssl/ech.h>). OSSL_ECHSTORE
 * store (key creation, PEM, lists in binary and in Base64, description,
 * selection, flush), attachment to contexts and connections, in-memory
 * handshakes: ECH accepted, client without ECH, wrong configuration
 * (refusal with retry configurations), GREASE; statuses and names on both
 * sides. Random fields (identifier, public key) masked. KEM outside the
 * base (P-384…): deviation, not compared.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/ech.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

static void err(const char *what)
{
    unsigned long e = ERR_get_error();
    printf("  %s: error %d/%d\n", what, ERR_GET_LIB(e), ERR_GET_REASON(e));
    ERR_clear_error();
}

/* Description without the identifier or the public key (random). */
static void show_info(OSSL_ECHSTORE *es, int i)
{
    time_t age = -1;
    char *pn = NULL, *ec = NULL;
    int hp = -1, fr = -1;
    int r = OSSL_ECHSTORE_get1_info(es, i, &age, &pn, &ec, &hp, &fr);
    if (r != 1) {
        printf("  info %d: %d\n", i, r);
        err("info");
        return;
    }
    printf("  info %d: %s private %d retry %d age<5 %d [", i, pn, hp, fr, age >= 0 && age < 5);
    int field = 0, depth = 0;
    for (const char *p = ec; *p; p++) {
        if (*p == '[')
            depth++;
        if (*p == ']')
            depth--;
        if (*p == ',' && depth == 1)
            field++;
        if ((field == 1 || field == 4) && *p != ',') {
            if (p[-1] == ',')
                putchar('*');
            continue;
        }
        if (p != ec)
            putchar(*p);
    }
    printf("\n");
    OPENSSL_free(pn);
    OPENSSL_free(ec);
}

/* Base64 → binary (without blanks); decoded length. */
static int unb64(const char *in, unsigned char *out)
{
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int n = 0, bits = 0, acc = 0;
    for (; *in && *in != '='; in++) {
        acc = (acc << 6) | (int)(strchr(A, *in) - A);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[n++] = (unsigned char)(acc >> bits);
        }
    }
    return n;
}

static void counts(const char *what, OSSL_ECHSTORE *es)
{
    int n = -1, k = -1;
    OSSL_ECHSTORE_num_entries(es, &n);
    OSSL_ECHSTORE_num_keys(es, &k);
    printf("  %s: entries %d keys %d\n", what, n, k);
}

/* ECHConfigList in Base64 (one line) of an entry with a key, from its PEM. */
static void b64_of(OSSL_ECHSTORE *es, int i, char *out, size_t cap)
{
    BIO *b = BIO_new(BIO_s_mem());
    OSSL_ECHSTORE_write_pem(es, i, b);
    char *t;
    long l = BIO_get_mem_data(b, &t);
    const char *p = memmem(t, l, "ECHCONFIG-----\n", 15);
    size_t j = 0;
    for (p += 15; strncmp(p, "-----", 5) && j + 1 < cap; p++)
        if (*p != '\n')
            out[j++] = *p;
    out[j] = 0;
    BIO_free(b);
}

static X509 *make_cert(EVP_PKEY *k)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 1);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"ech", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, k);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                                            "DNS:secret.example,DNS:public.example");
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, k, EVP_sha256());
    return c;
}

static int handshake(SSL *c, SSL *s)
{
    int cd = 0, sd = 0;
    for (int i = 0; i < 100 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1)
                cd = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ) {
                err("client");
                return 0;
            }
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1)
                sd = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ) {
                ERR_clear_error();
                return 0;
            }
        }
    }
    return cd && sd;
}

static void status(const char *who, SSL *x)
{
    char *i = NULL, *o = NULL;
    int r = SSL_ech_get1_status(x, &i, &o);
    printf("  %s: status %d inner %s outer %s\n", who, r, i ? i : "(null)", o ? o : "(null)");
    OPENSSL_free(i);
    OPENSSL_free(o);
}

/* GREASE: OpenSSL keeps the retry configurations (status 3),
 * OpenTLS ignores them as the RFC requires (§6.2): not compared. */
static int grease;

static void run(const char *title, SSL_CTX *cc, SSL_CTX *sc, const char *list)
{
    printf("%s\n", title);
    SSL *c = SSL_new(cc), *s = SSL_new(sc);
    BIO *a = BIO_new(BIO_s_mem()), *b = BIO_new(BIO_s_mem());
    BIO_up_ref(a);
    BIO_up_ref(b);
    SSL_set_bio(c, a, b);
    SSL_set_bio(s, b, a);
    SSL_set_tlsext_host_name(c, "secret.example");
    if (list)
        printf("  set1_ech_config_list %d\n",
               SSL_set1_ech_config_list(c, (const uint8_t *)list, strlen(list)));
    status("client before", c);
    int ok = handshake(c, s);
    printf("  established %d verification %ld\n", ok, SSL_get_verify_result(c));
    if (!grease)
        status("client", c);
    status("server", s);
    const char *sn = SSL_get_servername(s, TLSEXT_NAMETYPE_host_name);
    printf("  name seen by the server %s\n", sn ? sn : "(null)");
    unsigned char *rc = NULL;
    size_t rl = 0;
    int r = SSL_ech_get1_retry_config(c, &rc, &rl);
    if (grease)
        rl = 0;
    printf("  retry %d present %d", r, rl > 0);
    if (rl > 0) {
        OSSL_ECHSTORE *t = OSSL_ECHSTORE_new(NULL, NULL);
        BIO *in = BIO_new_mem_buf(rc, (int)rl);
        printf(" re-read %d", OSSL_ECHSTORE_read_echconfiglist(t, in));
        int n = -1;
        OSSL_ECHSTORE_num_entries(t, &n);
        printf(" entries %d", n);
        BIO_free(in);
        OSSL_ECHSTORE_free(t);
    }
    printf("\n");
    OPENSSL_free(rc);
    ERR_clear_error();
    SSL_free(c);
    SSL_free(s);
}

int main(void)
{
    OSSL_HPKE_SUITE def = OSSL_HPKE_SUITE_DEFAULT;
    OSSL_HPKE_SUITE p256 = {OSSL_HPKE_KEM_ID_P256, OSSL_HPKE_KDF_ID_HKDF_SHA256,
                            OSSL_HPKE_AEAD_ID_CHACHA_POLY1305};

    printf("Magasin\n");
    OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
    counts("empty", es);
    printf("  new_config %d\n", OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0,
                                                         "public.example", def));
    printf("  new_config P-256 %d\n", OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 32,
                                                               "public.example", p256));
    counts("two keys", es);
    show_info(es, 0);
    show_info(es, 1);
    show_info(es, 7);
    printf("  wrong version %d\n", OSSL_ECHSTORE_new_config(es, 0xfe0c, 0, "p.example", def));
    err("new_config");
    printf("  null name %d\n", OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0, NULL, def));
    err("new_config");
    OSSL_HPKE_SUITE export_only = {OSSL_HPKE_KEM_ID_X25519, OSSL_HPKE_KDF_ID_HKDF_SHA256,
                                   OSSL_HPKE_AEAD_ID_EXPORTONLY};
    printf("  export-only AEAD %d\n",
           OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0, "p.example", export_only));
    err("new_config");
    int n = 0;
    printf("  num_entries NULL %d\n", OSSL_ECHSTORE_num_entries(NULL, &n));
    err("num_entries");

    printf("PEM\n");
    BIO *pem = BIO_new(BIO_s_mem());
    printf("  write_pem %d", OSSL_ECHSTORE_write_pem(es, 0, pem));
    char *t;
    long tl = BIO_get_mem_data(pem, &t);
    printf(" key %d config %d\n", memmem(t, tl, "-----BEGIN PRIVATE KEY-----\n", 28) == t,
           memmem(t, tl, "-----BEGIN ECHCONFIG-----\n", 26) != NULL);
    OSSL_ECHSTORE *srv = OSSL_ECHSTORE_new(NULL, NULL);
    printf("  read_pem retry %d\n", OSSL_ECHSTORE_read_pem(srv, pem, OSSL_ECH_FOR_RETRY));
    counts("re-read", srv);
    show_info(srv, 0);
    /* Key and configuration given separately. */
    BIO *pem2 = BIO_new(BIO_s_mem());
    OSSL_ECHSTORE_write_pem(es, 0, pem2);
    EVP_PKEY *priv = PEM_read_bio_PrivateKey(pem2, NULL, NULL, NULL);
    OSSL_ECHSTORE *sep = OSSL_ECHSTORE_new(NULL, NULL);
    printf("  set1_key_and_read_pem %d\n",
           OSSL_ECHSTORE_set1_key_and_read_pem(sep, priv, pem2, OSSL_ECH_NO_RETRY));
    counts("separate", sep);
    OSSL_ECHSTORE_free(sep);
    EVP_PKEY_free(priv);
    BIO_free(pem2);
    BIO *junk = BIO_new_mem_buf("not a PEM", 10);
    printf("  read_pem invalid %d\n", OSSL_ECHSTORE_read_pem(srv, junk, OSSL_ECH_NO_RETRY));
    ERR_clear_error();
    BIO_free(junk);
    BIO_free(pem);

    printf("Lists\n");
    char b64[600], other[600];
    b64_of(es, 0, b64, sizeof b64);
    OSSL_ECHSTORE *cl = OSSL_ECHSTORE_new(NULL, NULL);
    BIO *in = BIO_new_mem_buf(b64, (int)strlen(b64));
    printf("  Base64 %d\n", OSSL_ECHSTORE_read_echconfiglist(cl, in));
    BIO_free(in);
    counts("client", cl);
    show_info(cl, 0);
    unsigned char bin[600];
    in = BIO_new_mem_buf(bin, unb64(b64, bin));
    printf("  binary %d\n", OSSL_ECHSTORE_read_echconfiglist(cl, in));
    BIO_free(in);
    counts("client", cl);
    char nl[620];
    snprintf(nl, sizeof nl, "%s\n", b64);
    in = BIO_new_mem_buf(nl, (int)strlen(nl));
    printf("  Base64 with end of line %d\n", OSSL_ECHSTORE_read_echconfiglist(cl, in));
    err("read_echconfiglist");
    BIO_free(in);
    in = BIO_new_mem_buf("zzzz", 4);
    printf("  invalid %d\n", OSSL_ECHSTORE_read_echconfiglist(cl, in));
    err("read_echconfiglist");
    BIO_free(in);
    printf("  downselect 1 %d", OSSL_ECHSTORE_downselect(cl, 1));
    counts("", cl);
    printf("  downselect 5 %d\n", OSSL_ECHSTORE_downselect(cl, 5));
    err("downselect");
    printf("  flush_keys %d", OSSL_ECHSTORE_flush_keys(es, 0));
    counts("", es);
    printf("  flush_keys without a key %d", OSSL_ECHSTORE_flush_keys(cl, 0));
    counts("", cl);

    printf("Contexts\n");
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x = make_cert(k);
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc, x);
    SSL_CTX_use_PrivateKey(sc, k);
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), x);
    printf("  get1 index LAST %d\n",
           OSSL_ECHSTORE_get1_info(srv, OSSL_ECHSTORE_LAST, NULL, NULL, NULL, NULL, NULL));
    ERR_clear_error();
    printf("  get1 without a store %d\n", SSL_CTX_get1_echstore(sc) == NULL);
    printf("  set1_echstore %d\n", SSL_CTX_set1_echstore(sc, srv));
    OSSL_ECHSTORE *back = SSL_CTX_get1_echstore(sc);
    printf("  get1 copy %d", back != NULL && back != srv);
    counts("", back);
    OSSL_ECHSTORE_free(back);
    SSL *c = SSL_new(cc);
    status("client without a configuration", c);
    printf("  set1_ech_config_list %d\n",
           SSL_set1_ech_config_list(c, (const uint8_t *)b64, strlen(b64)));
    back = SSL_get1_echstore(c);
    counts("get1 connection", back);
    OSSL_ECHSTORE_free(back);
    /* Imposed outer name: accepted by OpenSSL, refused by OpenTLS
     * (policy_libssl_ech.c). */
    printf("  set1_echstore connection %d\n", SSL_set1_echstore(c, cl));
    back = SSL_get1_echstore(c);
    counts("get1 after set1", back);
    OSSL_ECHSTORE_free(back);
    printf("  default outer name %d\n", SSL_ech_set1_outer_server_name(c, NULL, 0));
    printf("  names %d\n", SSL_ech_set1_server_names(c, "secret.example", NULL, 0));
    SSL_free(c);
    printf("  status NULL %d\n", SSL_ech_get1_status(NULL, NULL, NULL));

    OSSL_ECHSTORE *wrong = OSSL_ECHSTORE_new(NULL, NULL);
    OSSL_ECHSTORE_new_config(wrong, OSSL_ECH_CURRENT_VERSION, 0, "public.example", def);
    b64_of(wrong, 0, other, sizeof other);

    run("ECH accepted", cc, sc, b64);
    run("Client without ECH", cc, sc, NULL);
    run("Wrong configuration", cc, sc, other);
    SSL_CTX_set_options(cc, SSL_OP_ECH_GREASE);
    grease = 1;
    run("GREASE", cc, sc, NULL);

    OSSL_ECHSTORE_free(es);
    OSSL_ECHSTORE_free(srv);
    OSSL_ECHSTORE_free(cl);
    OSSL_ECHSTORE_free(wrong);
    SSL_CTX_free(cc);
    SSL_CTX_free(sc);
    X509_free(x);
    EVP_PKEY_free(k);
    return 0;
}
