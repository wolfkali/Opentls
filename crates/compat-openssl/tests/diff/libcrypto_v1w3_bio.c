/*
 * v1 worker 3: application BIO methods (BIO_meth_*), BIO plumbing
 * (data, init, shutdown, callbacks, BIO_push) and the BIO_f_base64 filter,
 * as libcurl and Apache mod_ssl use them.
 */
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <string.h>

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

/* A queue BIO: writes append, reads consume; empty read = retry. */
struct q {
    char buf[4096];
    int len;
    int creates, destroys, flushes;
};

static int q_create(BIO *b)
{
    BIO_set_init(b, 1);
    return 1;
}

static int q_destroy(BIO *b)
{
    struct q *q = BIO_get_data(b);
    if (q != NULL)
        q->destroys++;
    return 1;
}

static int q_write(BIO *b, const char *in, int n)
{
    struct q *q = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (n > (int)sizeof(q->buf) - q->len) {
        BIO_set_retry_write(b);
        return -1;
    }
    memcpy(q->buf + q->len, in, n);
    q->len += n;
    return n;
}

static int q_read(BIO *b, char *out, int n)
{
    struct q *q = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (q->len == 0) {
        BIO_set_retry_read(b);
        return -1;
    }
    if (n > q->len)
        n = q->len;
    memcpy(out, q->buf, n);
    memmove(q->buf, q->buf + n, q->len - n);
    q->len -= n;
    return n;
}

static int q_puts(BIO *b, const char *s)
{
    return q_write(b, s, (int)strlen(s));
}

static int q_gets(BIO *b, char *out, int size)
{
    struct q *q = BIO_get_data(b);
    int i = 0;
    while (i < size - 1 && i < q->len) {
        out[i] = q->buf[i];
        if (q->buf[i++] == '\n')
            break;
    }
    out[i] = 0;
    memmove(q->buf, q->buf + i, q->len - i);
    q->len -= i;
    return i;
}

static long q_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    struct q *q = BIO_get_data(b);
    (void)ptr;
    switch (cmd) {
    case BIO_CTRL_FLUSH:
        q->flushes++;
        return 1;
    case BIO_CTRL_PENDING:
        return q->len;
    case BIO_CTRL_EOF:
        return q->len == 0;
    case BIO_CTRL_GET_CLOSE:
        return BIO_get_shutdown(b);
    case BIO_CTRL_SET_CLOSE:
        BIO_set_shutdown(b, (int)num);
        return 1;
    default:
        return 0;
    }
}

static int safe_calls;
static int safe_read(BIO *b, char *out, int n)
{
    (void)b;
    (void)out;
    safe_calls++;
    return n > 2 ? 2 : n;
}

static int cb_count[16];
static long cb(BIO *b, int oper, const char *argp, size_t len, int argi,
               long argl, int ret, size_t *processed)
{
    (void)b; (void)argp; (void)len; (void)argi; (void)argl; (void)processed;
    if ((oper & 0x7f) < 16)
        cb_count[oper & 0x7f] += (oper & BIO_CB_RETURN) ? 0 : 1;
    if (oper == (BIO_CB_READ | BIO_CB_RETURN) && processed != NULL)
        printf("  cb read return ret=%d processed=%zu\n", ret, *processed);
    if (oper == (BIO_CB_WRITE | BIO_CB_RETURN) && processed != NULL)
        printf("  cb write return ret=%d processed=%zu\n", ret, *processed);
    return ret;
}

static void custom(void)
{
    struct q q;
    char buf[64];
    BIO_METHOD *m;
    BIO *b;
    int r;

    printf("== custom method\n");
    memset(&q, 0, sizeof(q));
    m = BIO_meth_new(200 | BIO_TYPE_SOURCE_SINK, "queue");
    printf("meth %d\n", m != NULL);
    printf("set %d %d %d %d %d %d %d\n", BIO_meth_set_write(m, q_write),
           BIO_meth_set_read(m, q_read), BIO_meth_set_puts(m, q_puts),
           BIO_meth_set_gets(m, q_gets), BIO_meth_set_ctrl(m, q_ctrl),
           BIO_meth_set_create(m, q_create), BIO_meth_set_destroy(m, q_destroy));
    b = BIO_new(m);
    BIO_set_data(b, &q);
    printf("data %d shutdown %d name %s type-ok %d\n", BIO_get_data(b) == &q,
           BIO_get_shutdown(b), BIO_method_name(b),
           (BIO_method_type(b) & BIO_TYPE_SOURCE_SINK) != 0);
    BIO_set_shutdown(b, 0);
    printf("shutdown %d get_close %ld\n", BIO_get_shutdown(b), (long)BIO_get_close(b));
    r = BIO_read(b, buf, sizeof(buf));
    printf("read empty %d retry %d read %d\n", r, BIO_should_retry(b), BIO_should_read(b));
    r = BIO_write(b, "hello\nworld\n", 12);
    printf("write %d pending %zu eof %d\n", r, BIO_ctrl_pending(b), BIO_eof(b));
    r = BIO_gets(b, buf, sizeof(buf));
    printf("gets %d '%.*s'\n", r, r > 0 ? r - 1 : 0, buf);
    r = BIO_puts(b, "more");
    printf("puts %d written %llu\n", r, (unsigned long long)BIO_number_written(b));
    r = BIO_read(b, buf, sizeof(buf));
    printf("read %d '%.*s' total %llu\n", r, r, buf, (unsigned long long)BIO_number_read(b));
    printf("flush %d flushes %d\n", BIO_flush(b), q.flushes);

    BIO_set_callback_ex(b, cb);
    BIO_set_callback_arg(b, (char *)"arg");
    printf("cbarg %s\n", BIO_get_callback_arg(b));
    BIO_write(b, "abc", 3);
    BIO_read(b, buf, 2);
    BIO_ctrl_pending(b);
    BIO_puts(b, "x");
    printf("cb counts read %d write %d puts %d ctrl %d\n", cb_count[BIO_CB_READ],
           cb_count[BIO_CB_WRITE], cb_count[BIO_CB_PUTS], cb_count[BIO_CB_CTRL]);
    printf("free %d destroys %d free-cb %d\n", BIO_free(b), q.destroys, cb_count[BIO_CB_FREE]);
    errs("custom");

    /* Methods without callbacks; uninitialised BIO. */
    {
        BIO_METHOD *m2 = BIO_meth_new(BIO_TYPE_SOURCE_SINK | 0x80, "bare");
        BIO *b2 = BIO_new(m2);
        printf("bare read %d\n", BIO_read(b2, buf, 4));
        errs("bare read");
        printf("bare write %d\n", BIO_write(b2, "a", 1));
        errs("bare write");
        printf("bare puts %d gets %d ctrl %ld\n", BIO_puts(b2, "a"),
               BIO_gets(b2, buf, 4), BIO_ctrl(b2, BIO_CTRL_FLUSH, 0, NULL));
        errs("bare other");
        BIO_meth_set_read(m2, safe_read);
        printf("no-create read %d calls %d\n", BIO_read(b2, buf, 4), safe_calls);
        errs("no-create");
        BIO_set_init(b2, 0);
        printf("uninit read %d calls %d\n", BIO_read(b2, buf, 4), safe_calls);
        errs("uninit");
        BIO_free(b2);
        BIO_meth_free(m2);
    }
    /* A failing create. */
    {
        BIO_METHOD *m3 = BIO_meth_new(BIO_TYPE_SOURCE_SINK | 0x81, "nocreate");
        BIO_meth_set_create(m3, (int (*)(BIO *))q_destroy);
        BIO_meth_set_create(m3, NULL);
        printf("create NULL ok %d\n", BIO_new(m3) != NULL);
        errs("nocreate");
        BIO_meth_free(m3);
    }
    BIO_meth_free(m);
}

static int zero_create(BIO *b)
{
    (void)b;
    return 0;
}

static void failing_create(void)
{
    BIO_METHOD *m = BIO_meth_new(BIO_TYPE_SOURCE_SINK | 0x82, "fail");
    BIO_meth_set_create(m, zero_create);
    printf("== failing create %d\n", BIO_new(m) == NULL);
    errs("failing create");
    BIO_meth_free(m);
}

static void base64(int flags, const char *label)
{
    static const unsigned char data[100] = "The quick brown fox jumps over the lazy dog, "
                                            "then again and again until a hundred bytes!";
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO *mem = BIO_new(BIO_s_mem());
    BIO *chain;
    char *p;
    long n;
    char out[256];
    int r, total = 0;

    printf("== base64 %s\n", label);
    BIO_set_flags(b64, flags);
    chain = BIO_push(b64, mem);
    printf("push top %d name %s\n", chain == b64, BIO_method_name(b64));
    printf("write %d\n", BIO_write(chain, data, 30));
    printf("write %d\n", BIO_write(chain, data + 30, 70));
    printf("flush %d\n", BIO_flush(chain));
    n = BIO_get_mem_data(mem, &p);
    printf("encoded %ld:\n%.*s|\n", n, (int)n, p);

    /* Read back through a new filter over the encoded text. */
    {
        BIO *in = BIO_new_mem_buf(p, (int)n);
        BIO *d = BIO_new(BIO_f_base64());
        BIO_set_flags(d, flags);
        BIO_push(d, in);
        while ((r = BIO_read(d, out + total, 7)) > 0)
            total += r;
        printf("decoded %d same %d last %d eof %d\n", total,
               total == 100 && memcmp(out, data, 100) == 0, r, BIO_eof(d));
        BIO_free_all(d);
    }
    BIO_free_all(chain);
    errs("base64");
}

static void pem_through_filter(void)
{
    /* A PEM writer and reader through a custom method BIO. */
    struct q q;
    BIO_METHOD *m = BIO_meth_new(BIO_TYPE_SOURCE_SINK | 0x83, "pemq");
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519"), *k2;
    BIO *b;

    memset(&q, 0, sizeof(q));
    BIO_meth_set_write(m, q_write);
    BIO_meth_set_read(m, q_read);
    BIO_meth_set_gets(m, q_gets);
    BIO_meth_set_ctrl(m, q_ctrl);
    BIO_meth_set_create(m, q_create);
    b = BIO_new(m);
    BIO_set_data(b, &q);
    printf("== PEM through a custom BIO\n");
    printf("write pubkey %d\n", PEM_write_bio_PUBKEY(b, k));
    printf("len %d\n", q.len);
    k2 = PEM_read_bio_PUBKEY(b, NULL, NULL, NULL);
    printf("read back %d eq %d\n", k2 != NULL, EVP_PKEY_eq(k, k2));
    errs("pem custom");
    EVP_PKEY_free(k2);
    EVP_PKEY_free(k);
    BIO_free(b);
    BIO_meth_free(m);
}

int main(void)
{
    custom();
    failing_create();
    base64(0, "lines");
    base64(BIO_FLAGS_BASE64_NO_NL, "no newline");
    pem_through_filter();
    printf("push NULL %d\n", BIO_push(NULL, NULL) == NULL);
    return 0;
}
