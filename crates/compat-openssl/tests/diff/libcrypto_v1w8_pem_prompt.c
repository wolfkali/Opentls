/*
 * Differential test, worker 8 (decisions.md §1.29): PEM_read_bio_* and
 * PEM_write_bio_* with neither password callback nor password string ask
 * on the terminal through the default UI method (PEM_def_callback), as
 * OpenSSL 4.0. Every case runs in a child process without a controlling
 * terminal (setsid), so the UI falls back to standard input (a pipe
 * holding the typed answers, or /dev/null: failure path) and standard
 * error (captured and printed: the prompts are compared too). The test
 * never waits for a person.
 *
 * Also: PEM_def_callback, EVP_read_pw_string(_min), OSSL_STORE with the
 * default UI method, and OSSL_STORE with no UI method (no prompt in
 * OpenSSL 4.0 either: "No password method specified").
 */
#include <signal.h>
#include <errno.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/store.h>
#include <openssl/ui.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static char enc_pem[4096];
static char enc_path[] = "/tmp/opentls-v1w8-XXXXXX";

static void errs(void)
{
    unsigned long first = ERR_peek_error(), last = ERR_peek_last_error();
    printf(" first=%d/%d last=%d/%d\n", ERR_GET_LIB(first), ERR_GET_REASON(first),
           ERR_GET_LIB(last), ERR_GET_REASON(last));
    ERR_clear_error();
}

static BIO *enc_bio(void)
{
    return BIO_new_mem_buf(enc_pem, (int)strlen(enc_pem));
}

static void read_key(void)
{
    BIO *b = enc_bio();
    EVP_PKEY *k = PEM_read_bio_PrivateKey(b, NULL, NULL, NULL);
    printf("PEM_read_bio_PrivateKey=%s", k ? "key" : "NULL");
    errs();
    EVP_PKEY_free(k);
    BIO_free(b);
}

static void write_key(void)
{
    BIO *b = enc_bio();
    EVP_PKEY *k = PEM_read_bio_PrivateKey(b, NULL, NULL, (void *)"secret1");
    BIO_free(b);
    BIO *o = BIO_new(BIO_s_mem());
    int r = PEM_write_bio_PrivateKey(o, k, EVP_aes_256_cbc(), NULL, 0, NULL, NULL);
    printf("PEM_write_bio_PrivateKey=%d", r);
    errs();
    if (r == 1) {
        /* Read back with the password typed twice (last line of input). */
        EVP_PKEY *back = PEM_read_bio_PrivateKey(o, NULL, NULL, (void *)"abcd1234");
        printf("read back=%s eq=%d", back ? "key" : "NULL", back ? EVP_PKEY_eq(k, back) : -2);
        errs();
        EVP_PKEY_free(back);
    }
    BIO_free(o);
    EVP_PKEY_free(k);
}

static void def_callback(void)
{
    char buf[64];
    memset(buf, 'x', sizeof(buf));
    int n = PEM_def_callback(buf, sizeof(buf), 0, NULL);
    printf("PEM_def_callback(no data)=%d", n);
    if (n >= 0)
        printf(" [%.*s] nul=%d", n, buf, buf[n] == 0);
    errs();
}

static void def_callback_w(void)
{
    char buf[64];
    int n = PEM_def_callback(buf, sizeof(buf), 1, NULL);
    printf("PEM_def_callback(no data, write)=%d", n);
    if (n >= 0)
        printf(" [%.*s]", n, buf);
    errs();
}

static void read_pw_min(void)
{
    char buf[16];
    int r = EVP_read_pw_string_min(buf, 4, sizeof(buf), "Password:", 0);
    printf("EVP_read_pw_string_min(4)=%d", r);
    if (r == 0)
        printf(" [%s]", buf);
    errs();
}

static void read_pw(void)
{
    char buf[16];
    int r = EVP_read_pw_string(buf, sizeof(buf), "Password:", 1);
    printf("EVP_read_pw_string(verify)=%d", r);
    if (r == 0)
        printf(" [%s]", buf);
    errs();
}

static void store(const UI_METHOD *m)
{
    OSSL_STORE_CTX *s = OSSL_STORE_open(enc_path, m, NULL, NULL, NULL);
    int keys = 0;
    for (int i = 0; s != NULL && i < 4 && !OSSL_STORE_eof(s); i++) {
        OSSL_STORE_INFO *info = OSSL_STORE_load(s);
        keys += info != NULL && OSSL_STORE_INFO_get_type(info) == OSSL_STORE_INFO_PKEY;
        OSSL_STORE_INFO_free(info);
    }
    printf("OSSL_STORE(%s) keys=%d", m ? "default UI" : "no UI", keys);
    errs();
    OSSL_STORE_close(s);
}

static void store_default(void)
{
    store(UI_get_default_method());
}

static void store_none(void)
{
    store(NULL);
}

/* Runs f in a child without a controlling terminal, `input` on its
 * standard input (NULL: /dev/null); prints its output then its standard
 * error (the prompts). */
static void run(const char *label, const char *input, void (*f)(void))
{
    int in[2], err[2];
    printf("-- %s\n", label);
    fflush(stdout);
    if (pipe(in) != 0 || pipe(err) != 0)
        exit(1);
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        close(in[1]);
        close(err[0]);
        if (input == NULL) {
            int nul = open("/dev/null", O_RDONLY);
            dup2(nul, 0);
        } else {
            dup2(in[0], 0);
        }
        dup2(err[1], 2);
        f();
        fflush(stdout);
        fflush(stderr);
        _exit(0);
    }
    close(in[0]);
    close(err[1]);
    /* A child that asks for nothing may already have exited (EPIPE). */
    if (input != NULL && write(in[1], input, strlen(input)) < 0 && errno != EPIPE)
        exit(1);
    close(in[1]);
    char out[2048];
    size_t n = 0;
    ssize_t r;
    while (n < sizeof(out) - 1 && (r = read(err[0], out + n, sizeof(out) - 1 - n)) > 0)
        n += (size_t)r;
    out[n] = 0;
    close(err[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    printf("stderr: ");
    for (size_t i = 0; i < n; i++)
        putchar(out[i] == '\n' ? '|' : out[i]);
    printf("\nexit=%d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    /* Encrypted PKCS#8 key (password "secret1"). */
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    BIO *m = BIO_new(BIO_s_mem());
    PEM_write_bio_PKCS8PrivateKey(m, k, EVP_aes_256_cbc(), "secret1", 7, NULL, NULL);
    int n = BIO_read(m, enc_pem, sizeof(enc_pem) - 1);
    enc_pem[n > 0 ? n : 0] = 0;
    BIO_free(m);
    EVP_PKEY_free(k);
    int fd = mkstemp(enc_path);
    if (fd < 0 || write(fd, enc_pem, strlen(enc_pem)) < 0)
        return 1;
    close(fd);

    run("read, password typed", "secret1\n", read_key);
    run("read, no terminal and no input", NULL, read_key);
    run("write, password typed twice", "abcd1234\nabcd1234\n", write_key);
    run("write, verification differs", "abcd1234\nabcd1235\n", write_key);
    run("write, too short", "abc\nabc\n", write_key);
    run("write, no input", NULL, write_key);
    run("PEM_def_callback, typed", "typed pw\n", def_callback);
    run("PEM_def_callback, no input", NULL, def_callback);
    run("PEM_def_callback write, typed twice", "abcd\nabcd\n", def_callback_w);
    run("EVP_read_pw_string_min, long enough", "abcd\n", read_pw_min);
    run("EVP_read_pw_string_min, too short", "ab\n", read_pw_min);
    run("EVP_read_pw_string verify", "same\nsame\n", read_pw);
    run("EVP_read_pw_string verify differs", "same\nother\n", read_pw);
    run("OSSL_STORE default UI, typed", "secret1\n", store_default);
    run("OSSL_STORE no UI method", "secret1\n", store_none);

    char buf[8];
    memset(buf, 'x', sizeof(buf));
    n = PEM_def_callback(buf, sizeof(buf), 0, (void *)"given");
    printf("PEM_def_callback(data)=%d [%.*s] next=%c\n", n, n, buf, buf[n]);
    n = PEM_def_callback(buf, 3, 0, (void *)"truncated");
    printf("PEM_def_callback(data, num 3)=%d [%.*s]\n", n, n, buf);
    unlink(enc_path);
    return 0;
}
