/*
 * Differential test of compat-openssl batch 7b (chain verification:
 * X509_STORE, X509_STORE_CTX, X509_VERIFY_PARAM, X509_verify_cert): same
 * binary run with the OpenSSL 4.0 libcrypto and with
 * OpenTLS's, outputs compared.
 *
 * Public test PKI (EC P-256 root → RSA-2048 intermediate → Ed25519
 * leaf), verified at fixed dates (X509_VERIFY_PARAM_set_time).
 */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
static const char INT_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIICtjCCAl2gAwIBAgICEAEwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCRlIxFTAT\n"
    "BgNVBAoMDE9wZW5UTFMgVGVzdDEaMBgGA1UEAwwRT3BlblRMUyBUZXN0IFJvb3Qw\n"
    "HhcNMjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjBWMQswCQYDVQQGEwJGUjEV\n"
    "MBMGA1UECgwMT3BlblRMUyBUZXN0MQwwCgYDVQQLDANQS0kxIjAgBgNVBAMMGU9w\n"
    "ZW5UTFMgVGVzdCBJbnRlcm1lZGlhdGUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw\n"
    "ggEKAoIBAQDV0lzzDajsvTGH9KwJe5J9+0A8zKCm2AmQ2wqX4WLNf0MzOVPoq6bG\n"
    "s0b3K2MHKbJa1T0pESsc6CFXKm4Jzedh7KJytoMIuOq3CFUr6NgajbNa060OtI/z\n"
    "QZOo9PAAT3+6TuJk/XOFJlN7KjpWzud7UZDumTUNApt9MK1uhHgSIR0sj8qVTlHp\n"
    "ICJTPplJQ9bCQLaRh1gbEnPOGY1dUBi9kC6PkT3qcE9JtXpxkRnvN9s5rrqsM9O6\n"
    "NJRBN2oJbxtzPOgk2w9gUnat5xvgJidET3UwnG2LxqjosOC9wCeCRlTsTUqy7hGO\n"
    "I3MB/7ZZcIGcvzzjQNeMYEacbQZV07uxAgMBAAGjZjBkMBIGA1UdEwEB/wQIMAYB\n"
    "Af8CAQAwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBSlF3xtYqRgktT6eYaHuX1b\n"
    "pt5pwzAfBgNVHSMEGDAWgBS9nXUMLV+4PO+R7T5lkfGGMqe1+zAKBggqhkjOPQQD\n"
    "AgNHADBEAiAFsNQ5m5XT8V9napa4D/hlkYk3o+ukU5AGTwLC4aR15AIgImRDGcOR\n"
    "NB2T07ifeETWYO8RpHKdVqswnNH2tqsSFs0=\n"
    "-----END CERTIFICATE-----\n"
    ;
static const char LEAF_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDXzCCAkegAwIBAgIJAKGyw9Tl9gcYMA0GCSqGSIb3DQEBCwUAMFYxCzAJBgNV\n"
    "BAYTAkZSMRUwEwYDVQQKDAxPcGVuVExTIFRlc3QxDDAKBgNVBAsMA1BLSTEiMCAG\n"
    "A1UEAwwZT3BlblRMUyBUZXN0IEludGVybWVkaWF0ZTAeFw0yNjA2MDEwMDAwMDBa\n"
    "Fw0yNzA2MDEwMDAwMDBaMIGoMQswCQYDVQQGEwJGUjEXMBUGA1UECAwOw45sZS1k\n"
    "ZS1GcmFuY2UxDjAMBgNVBAcMBVBhcmlzMRowGAYDVQQKDBFTb2Npw6l0w6kgRXhl\n"
    "bXBsZTEYMAoGA1UECwwDT3BzMAoGA1UECwwDV2ViMRgwFgYDVQQDDA93d3cuZXhh\n"
    "bXBsZS5jb20xIDAeBgkqhkiG9w0BCQEWEWFkbWluQGV4YW1wbGUuY29tMCowBQYD\n"
    "K2VwAyEAkttn4loy42/YQC34MzBfQjn40wvnAeiGmg9DYbuvEcWjgdYwgdMwDAYD\n"
    "VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEG\n"
    "CCsGAQUFBwMCMFQGA1UdEQRNMEuCD3d3dy5leGFtcGxlLmNvbYINKi5leGFtcGxl\n"
    "Lm9yZ4cEwAACAYcQIAENuAAAAAAAAAAAAAAAAYERYWRtaW5AZXhhbXBsZS5jb20w\n"
    "HQYDVR0OBBYEFBwcDgfTQCSr7eSdx3I0TIEbhhKEMB8GA1UdIwQYMBaAFKUXfG1i\n"
    "pGCS1Pp5hoe5fVum3mnDMA0GCSqGSIb3DQEBCwUAA4IBAQAhUaUIEsxMAfD7pE3U\n"
    "/7wphrh7U/V4mRz9NEIfZ8cYwhL7ZeGCpNHxYcHsWPspiaC5gJ5uy0Wj4yo6maMb\n"
    "FcMvUI6/wgdaKAMWiJdsDTw/yQxkyCzfSlxLUa490qmg1dcsj2wjUM8T4mgfsDdc\n"
    "ZeugEZPFleMdltVClSGlHUlG0Byi55I4kpJVMhgzdoZU7rRhcD1FDhNLKO0W8E8u\n"
    "lWuZxX0QEnJAnB7NsrqWzQG4hVlT1NBZhqeDP5Sz2lN6U/Q7THz6yki5xQETV4lf\n"
    "93uToiJ8l+dlFt28wlu0CnflhAq9gq02pq+6hAnzg/o8qy8VFxe/lXLM8KSamr8n\n"
    "Bp22\n"
    "-----END CERTIFICATE-----\n"
    ;

#define T_2025 1735689600L /* 2025-01-01 */
#define T_2026 1782864000L /* 2026-07-01 */
#define T_2028 1830297600L /* 2028-01-01 */

static X509 *load(const char *pem)
{
    BIO *b = BIO_new_mem_buf(pem, -1);
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);

    BIO_free(b);
    return x;
}

static const char *cn(X509 *x)
{
    static char buf[128];

    if (x == NULL)
        return "(none)";
    buf[0] = '\0';
    X509_NAME_oneline(X509_get_subject_name(x), buf, sizeof(buf));
    return buf;
}

static int mode;

static int cb(int ok, X509_STORE_CTX *ctx)
{
    int e = X509_STORE_CTX_get_error(ctx);

    printf("    cb ok=%d depth=%d err=%d(%s) cert=%s\n", ok, X509_STORE_CTX_get_error_depth(ctx), e,
           X509_verify_cert_error_string(e), cn(X509_STORE_CTX_get_current_cert(ctx)));
    return mode == 1 ? 1 : ok;
}

static X509 *ROOT, *INTER, *LEAF;

/* Verifies the leaf; `with_inter`: intermediate provided as untrusted. */
static void run(const char *tag, X509_STORE *st, int with_inter, long t, int purpose, const char *host,
                unsigned long flags, int use_cb)
{
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null(), *chain;
    X509_VERIFY_PARAM *vp;
    int r;

    if (with_inter)
        sk_X509_push(untrusted, INTER);
    printf("== %s\n", tag);
    X509_STORE_CTX_init(ctx, st, LEAF, untrusted);
    vp = X509_STORE_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set_time(vp, (time_t)t);
    if (flags)
        X509_VERIFY_PARAM_set_flags(vp, flags);
    if (purpose)
        printf("  purpose=%d\n", X509_VERIFY_PARAM_set_purpose(vp, purpose));
    if (host)
        printf("  host=%d\n", X509_VERIFY_PARAM_set1_host(vp, host, 0));
    if (use_cb)
        X509_STORE_CTX_set_verify_cb(ctx, cb);
    r = X509_verify_cert(ctx);
    printf("  verify=%d err=%d(%s) depth=%d\n", r, X509_STORE_CTX_get_error(ctx),
           X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)),
           X509_STORE_CTX_get_error_depth(ctx));
    printf("  current=%s\n", cn(X509_STORE_CTX_get_current_cert(ctx)));
    chain = X509_STORE_CTX_get1_chain(ctx);
    printf("  chain=%d", chain ? sk_X509_num(chain) : -1);
    for (int i = 0; chain != NULL && i < sk_X509_num(chain); i++)
        printf(" [%s]", cn(sk_X509_value(chain, i)));
    printf("\n");
    sk_X509_pop_free(chain, X509_free);
    ERR_clear_error();
    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted);
}

int main(void)
{
    X509_STORE *st = X509_STORE_new(), *empty = X509_STORE_new(), *inter_only = X509_STORE_new();
    FILE *f;

    ROOT = load(ROOT_PEM);
    INTER = load(INT_PEM);
    LEAF = load(LEAF_PEM);
    printf("add root=%d\n", X509_STORE_add_cert(st, ROOT));
    printf("add root again=%d\n", X509_STORE_add_cert(st, ROOT));
    ERR_clear_error();
    X509_STORE_add_cert(inter_only, INTER);

    run("ok", st, 1, T_2026, 0, NULL, 0, 0);
    run("ok with callback", st, 1, T_2026, 0, NULL, 0, 1);
    run("missing intermediate", st, 0, T_2026, 0, NULL, 0, 1);
    run("empty store", empty, 1, T_2026, 0, NULL, 0, 0);
    run("expired", st, 1, T_2028, 0, NULL, 0, 1);
    run("not yet valid", st, 1, T_2025, 0, NULL, 0, 0);
    mode = 1;
    run("expired, callback accepts", st, 1, T_2028, 0, NULL, 0, 1);
    mode = 0;
    run("purpose sslserver", st, 1, T_2026, X509_PURPOSE_SSL_SERVER, NULL, 0, 0);
    run("purpose sslclient", st, 1, T_2026, X509_PURPOSE_SSL_CLIENT, NULL, 0, 0);
    run("purpose smime sign", st, 1, T_2026, X509_PURPOSE_SMIME_SIGN, NULL, 0, 1);
    run("purpose invalid", st, 1, T_2026, 99, NULL, 0, 0);
    run("host ok", st, 1, T_2026, 0, "www.example.com", 0, 0);
    run("host wildcard", st, 1, T_2026, 0, "foo.example.org", 0, 0);
    run("host mismatch", st, 1, T_2026, 0, "bad.example.net", 0, 1);
    run("partial chain refused", inter_only, 0, T_2026, 0, NULL, 0, 0);
    run("partial chain allowed", inter_only, 0, T_2026, 0, NULL, X509_V_FLAG_PARTIAL_CHAIN, 1);
    run("no check time", st, 1, T_2028, 0, NULL, X509_V_FLAG_NO_CHECK_TIME, 0);

    /* Store loaded from a file. */
    /* Temporary file (does not depend on the working directory or on
       CARGO_TARGET_DIR). */
    char root_path[] = "/tmp/opentls-lot7b-XXXXXX";
    int fd = mkstemp(root_path);
    if (fd < 0)
        return 1;
    f = fdopen(fd, "w");
    fputs(ROOT_PEM, f);
    fclose(f);
    {
        X509_STORE *fs = X509_STORE_new();

        printf("load_file=%d\n", X509_STORE_load_file(fs, root_path));
        printf("load_file missing=%d\n", X509_STORE_load_file(fs, "/nonexistent/opentls/none.pem"));
        ERR_clear_error();
        run("from file", fs, 1, T_2026, 0, NULL, 0, 0);
        X509_STORE_free(fs);
    }
    {
        X509_STORE *fs = X509_STORE_new();

        printf("load_locations=%d\n", X509_STORE_load_locations(fs, root_path, NULL));
        run("from load_locations", fs, 1, T_2026, 0, NULL, 0, 0);
        X509_STORE_free(fs);
    }
    /* Hashed directory (load_path). */
    {
        char dir[] = "/tmp/opentls-lot7b-dir-XXXXXX", link[128];
        int ok = 0;
        if (mkdtemp(dir) != NULL) {
            snprintf(link, sizeof link, "%s/%08lx.0", dir,
                     X509_NAME_hash_ex(X509_get_subject_name(ROOT), NULL, NULL, &ok));
            FILE *h = fopen(link, "w");
            if (h != NULL) {
                fputs(ROOT_PEM, h);
                fclose(h);
            }
            X509_STORE *ds = X509_STORE_new();
            printf("hash ok=%d load_path=%d\n", ok, X509_STORE_load_path(ds, dir));
            run("from load_path", ds, 1, T_2026, 0, NULL, 0, 0);
            X509_STORE_free(ds);
            remove(link);
            remove(dir);
        }
    }
    remove(root_path);

    /* Store defaults: depth, flags, purpose, callback. */
    {
        X509_STORE *ds = X509_STORE_new();
        X509_STORE_add_cert(ds, ROOT);
        printf("store set_depth=%d set_flags=%d set_purpose=%d\n", X509_STORE_set_depth(ds, 0),
               X509_STORE_set_flags(ds, X509_V_FLAG_X509_STRICT),
               X509_STORE_set_purpose(ds, X509_PURPOSE_SSL_SERVER));
        X509_STORE_set_verify_cb(ds, cb);
        run("store depth 0 with callback", ds, 1, T_2026, 0, NULL, 0, 0);
        X509_STORE_set_depth(ds, 5);
        run("store depth 5", ds, 1, T_2026, 0, NULL, 0, 0);
        X509_STORE_free(ds);
    }

    /* X509_VERIFY_PARAM on its own. */
    {
        X509_VERIFY_PARAM *vp = X509_VERIFY_PARAM_new();
        X509_VERIFY_PARAM_set_depth(vp, 3);
        printf("param depth set");
        X509_VERIFY_PARAM_set_flags(vp, X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_X509_STRICT);
        printf(" flags=%lx", X509_VERIFY_PARAM_get_flags(vp));
        X509_VERIFY_PARAM_clear_flags(vp, X509_V_FLAG_PARTIAL_CHAIN);
        printf(" cleared=%lx\n", X509_VERIFY_PARAM_get_flags(vp));
        printf("param email=%d ip=%d bad ip=%d\n",
               X509_VERIFY_PARAM_set1_email(vp, "admin@example.com", 0),
               X509_VERIFY_PARAM_set1_ip_asc(vp, "192.0.2.1"),
               X509_VERIFY_PARAM_set1_ip_asc(vp, "not-an-ip"));
        ERR_clear_error();
        X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        printf("param hostflags set\n");
        X509_VERIFY_PARAM_free(vp);
    }

    /* X509_STORE_CTX setters and getters. */
    {
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        STACK_OF(X509) *untrusted = sk_X509_new_null();
        sk_X509_push(untrusted, INTER);
        X509_STORE_CTX_init(ctx, st, LEAF, untrusted);
        int idx = X509_STORE_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);
        static int marker;
        printf("ctx set_ex_data=%d", X509_STORE_CTX_set_ex_data(ctx, idx, &marker));
        printf(" get=%d", X509_STORE_CTX_get_ex_data(ctx, idx) == &marker);
        printf(" store=%d cert=%d\n", X509_STORE_CTX_get0_store(ctx) == st,
               X509_STORE_CTX_get0_cert(ctx) == LEAF);
        X509_STORE_CTX_set_time(ctx, 0, (time_t)T_2026);
        X509_STORE_CTX_set_depth(ctx, 5);
        X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_X509_STRICT);
        printf("ctx set_purpose=%d", X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER));
        int r = X509_verify_cert(ctx);
        STACK_OF(X509) *chain = X509_STORE_CTX_get0_chain(ctx);
        printf(" verify=%d err=%d chain=%d\n", r, X509_STORE_CTX_get_error(ctx),
               chain ? sk_X509_num(chain) : -1);
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_CERT_REVOKED);
        printf("ctx set_error -> %d\n", X509_STORE_CTX_get_error(ctx));
        X509_STORE_CTX_cleanup(ctx);
        /* (OpenSSL keeps the certificate pointer after cleanup, OpenTLS
           clears it: not compared.) */
        ERR_clear_error();
        X509_STORE_CTX_free(ctx);
        sk_X509_free(untrusted);
    }

    {
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();

        printf("no cert: init=%d", X509_STORE_CTX_init(ctx, st, NULL, NULL));
        printf(" verify=%d\n", X509_verify_cert(ctx));
        ERR_clear_error();
        X509_STORE_CTX_free(ctx);
    }
    for (int e = 0; e <= 30; e++)
        printf("error %d: %s\n", e, X509_verify_cert_error_string(e));
    printf("error 62: %s\n", X509_verify_cert_error_string(62));

    printf("up_ref store=%d\n", X509_STORE_up_ref(st));
    X509_STORE_free(st);
    X509_STORE_free(st);
    X509_STORE_free(empty);
    X509_STORE_free(inter_only);
    X509_free(ROOT);
    X509_free(INTER);
    X509_free(LEAF);
    return 0;
}
