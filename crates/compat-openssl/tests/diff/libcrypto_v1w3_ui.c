/*
 * v1 worker 3: UI methods (UI_create_method and accessors, UI_null,
 * default method, UI_set_result bounds, UI_UTIL_wrap_read_pem_callback)
 * driven through OSSL_STORE password prompts, and EVP_read_pw_string
 * (exported, not called here: it reads the terminal).
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/store.h>
#include <openssl/ui.h>
#include <stdio.h>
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

static int opens, writes, reads, closes;
static const char *answer;

static int s_open(UI *ui)
{
    (void)ui;
    opens++;
    return 1;
}

static int s_write(UI *ui, UI_STRING *uis)
{
    (void)ui;
    writes++;
    printf("  prompt type %d flags %d max %d '%s'\n", UI_get_string_type(uis),
           UI_get_input_flags(uis), UI_get_result_maxsize(uis), UI_get0_output_string(uis));
    return 1;
}

static int s_read(UI *ui, UI_STRING *uis)
{
    reads++;
    printf("  user data %s\n", UI_get0_user_data(ui) ? (const char *)UI_get0_user_data(ui) : "(null)");
    if (UI_get_string_type(uis) != UIT_PROMPT && UI_get_string_type(uis) != UIT_VERIFY)
        return 1;
    if (answer == NULL)
        return -1;
    printf("  set_result %d\n", UI_set_result(ui, uis, answer));
    return 1;
}

static int s_close(UI *ui)
{
    (void)ui;
    closes++;
    return 1;
}

static const char *KEY_PASS = "test-only-passphrase";

/* Writes an encrypted PKCS#8 test key (generated now) to `path`. */
static void make_key(const char *path)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    BIO *f = BIO_new_file(path, "w");
    PEM_write_bio_PKCS8PrivateKey(f, k, EVP_aes_256_cbc(), NULL, 0, NULL, (void *)KEY_PASS);
    BIO_free(f);
    EVP_PKEY_free(k);
}

static void load(const char *path, const UI_METHOD *m, void *data, const char *tag)
{
    OSSL_STORE_CTX *ctx = OSSL_STORE_open(path, m, data, NULL, NULL);
    OSSL_STORE_INFO *info;

    printf("%s: open %d\n", tag, ctx != NULL);
    while (ctx != NULL && !OSSL_STORE_eof(ctx)) {
        info = OSSL_STORE_load(ctx);
        if (info == NULL) {
            printf("  load NULL\n");
            errs(tag);
            continue;
        }
        printf("  type %d\n", OSSL_STORE_INFO_get_type(info));
        OSSL_STORE_INFO_free(info);
    }
    OSSL_STORE_close(ctx);
    errs(tag);
}

static int pem_cb(char *buf, int size, int rwflag, void *u)
{
    printf("  pem cb size %d rwflag %d u %s\n", size, rwflag, (const char *)u);
    strncpy(buf, KEY_PASS, size);
    return (int)strlen(KEY_PASS);
}

int main(void)
{
    char path[] = "/tmp/opentls-v1w3-ui-XXXXXX";
    int fd = mkstemp(path);
    UI_METHOD *m;

    close(fd);
    make_key(path);

    printf("default is OpenSSL %d\n", UI_get_default_method() == UI_OpenSSL());
    m = UI_create_method("scripted");
    printf("setters %d %d %d %d\n", UI_method_set_opener(m, s_open), UI_method_set_writer(m, s_write),
           UI_method_set_reader(m, s_read), UI_method_set_closer(m, s_close));
    printf("getters %d %d %d %d\n", UI_method_get_opener(m) == s_open,
           UI_method_get_writer(m) == s_write, UI_method_get_reader(m) == s_read,
           UI_method_get_closer(m) == s_close);
    printf("setter NULL %d\n", UI_method_set_opener(NULL, s_open));

    answer = KEY_PASS;
    load(path, m, (void *)"ud", "right");
    printf("calls open %d write %d read %d close %d\n", opens, writes, reads, closes);
    answer = "wrong-passphrase";
    load(path, m, NULL, "wrong");
    answer = NULL;
    load(path, m, NULL, "reader fails");
    answer = "x";
    load(path, m, NULL, "too short");
    load(path, UI_null(), NULL, "null");

    {
        UI_METHOD *w = UI_UTIL_wrap_read_pem_callback(pem_cb, 0);
        load(path, w, (void *)"wrapped", "wrapped");
        UI_destroy_method(w);
    }

    UI_set_default_method(m);
    printf("default set %d\n", UI_get_default_method() == m);
    answer = KEY_PASS;
    load(path, NULL, NULL, "default");
    UI_set_default_method(UI_OpenSSL());
    UI_destroy_method(m);

    unlink(path);
    return 0;
}
