/*
 * Variadic functions of the OpenSSL 4.0 ABI that stable Rust cannot
 * define (`...` and `va_list`).
 *
 * They only format the text, then hand it to the error stack written in
 * Rust (`crates/compat-openssl/src/err/mod.rs`): no logic and no state
 * here. Compiled and linked by `scripts/build-libcrypto.sh`.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* Implemented in Rust (not exported by the version script). */
void opentls_err_set_error(int lib, int reason, const char *data);
void opentls_err_add_data_begin(void);
void opentls_err_add_data(const char *part);

/* Quick key generation (crates/compat-openssl/src/pkey.rs). */
void *opentls_pkey_q_keygen(const char *type, const char *curve, size_t bits);

/* OpenSSL's ERR_MAX_DATA_SIZE. */
#define OPENTLS_ERR_MAX_DATA_SIZE 1024

void ERR_vset_error(int lib, int reason, const char *fmt, va_list args)
{
    char buf[OPENTLS_ERR_MAX_DATA_SIZE];
    int n;

    if (fmt == NULL) {
        opentls_err_set_error(lib, reason, NULL);
        return;
    }
    n = vsnprintf(buf, sizeof(buf), fmt, args);
    /*
     * Like OpenSSL's BIO_vsnprintf, which fails (-1) when the text does not
     * fit: the text is then empty.
     */
    if (n < 0 || (size_t)n >= sizeof(buf))
        buf[0] = '\0';
    opentls_err_set_error(lib, reason, buf);
}

void ERR_set_error(int lib, int reason, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    ERR_vset_error(lib, reason, fmt, args);
    va_end(args);
}

void ERR_add_error_vdata(int num, va_list args)
{
    opentls_err_add_data_begin();
    while (--num >= 0)
        opentls_err_add_data(va_arg(args, const char *));
}

void ERR_add_error_data(int num, ...)
{
    va_list args;

    va_start(args, num);
    ERR_add_error_vdata(num, args);
    va_end(args);
}

/*
 * EVP_PKEY_Q_keygen(libctx, propq, type, ...): X25519, X448, ED25519 and
 * ED448 without a variable argument; EC followed by the curve name
 * (const char *); RSA followed by the size (size_t). The generation
 * itself is in Rust.
 */
void *EVP_PKEY_Q_keygen(void *libctx, const char *propq, const char *type, ...)
{
    const char *curve = NULL;
    size_t bits = 0;
    va_list ap;

    (void)libctx;
    (void)propq;
    if (type != NULL && strcasecmp(type, "EC") == 0) {
        va_start(ap, type);
        curve = va_arg(ap, const char *);
        va_end(ap);
    } else if (type != NULL && strcasecmp(type, "RSA") == 0) {
        va_start(ap, type);
        bits = va_arg(ap, size_t);
        va_end(ap);
    }
    return opentls_pkey_q_keygen(type, curve, bits);
}

/*
 * BIO_printf and friends (crypto/bio/bio_print.c of OpenSSL 4.0, which
 * also relies on the libc vsnprintf). Deviation: a text of exactly
 * 512 bytes is written in full (OpenSSL 4.0.3 loses its last byte).
 */
int BIO_write(void *b, const void *data, int dlen);

int BIO_vprintf(void *bio, const char *format, va_list args)
{
    va_list cp_args;
    char buf[512];
    char *abuf;
    int sz;
    int ret = -1;

    va_copy(cp_args, args);
    sz = vsnprintf(buf, sizeof(buf), format, args);
    if (sz >= 0) {
        if ((size_t)sz >= sizeof(buf)) {
            abuf = malloc((size_t)sz + 1);
            if (abuf != NULL) {
                sz = vsnprintf(abuf, (size_t)sz + 1, format, cp_args);
                ret = BIO_write(bio, abuf, sz);
                /* The text may contain a secret: wiped before free. */
                explicit_bzero(abuf, (size_t)sz + 1);
                free(abuf);
            }
        } else {
            ret = BIO_write(bio, buf, sz);
        }
    }
    explicit_bzero(buf, sizeof(buf));
    va_end(cp_args);
    return ret;
}

int BIO_printf(void *bio, const char *format, ...)
{
    va_list args;
    int ret;

    va_start(args, format);
    ret = BIO_vprintf(bio, format, args);
    va_end(args);
    return ret;
}

int BIO_vsnprintf(char *buf, size_t n, const char *format, va_list args)
{
    int ret = vsnprintf(buf, n, format, args);

    if ((size_t)ret >= n)
        ret = -1;
    return ret;
}

int BIO_snprintf(char *buf, size_t n, const char *format, ...)
{
    va_list args;
    int ret;

    va_start(args, format);
    ret = BIO_vsnprintf(buf, n, format, args);
    va_end(args);
    return ret;
}
