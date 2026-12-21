/*
 * libssl differential (v1 targets, W1): application ticket keys, as
 * lighttpd / Apache mod_ssl (SSL_CTX_set_tlsext_ticket_key_evp_cb with
 * EVP_MAC_CTX) and nginx (legacy SSL_CTX_set_tlsext_ticket_key_cb with
 * HMAC_CTX) set them: encryption and decryption calls, unknown key name
 * (full handshake), renewal (return 2), callback failure. TLS 1.3 and
 * TLS 1.2. Only the observable behaviour is compared (the OpenTLS ticket
 * format differs, see docs/compat-openssl-abi.md).
 */
#include "libssl_v1w1_common.h"
#include <openssl/core_names.h>
#include <openssl/hmac.h>

static const unsigned char NAME[17] = "v1w1-ticket-key!";
static const unsigned char AES[33] = "0123456789abcdef0123456789abcdef";
static const unsigned char MACKEY[33] = "fedcba9876543210fedcba9876543210";
static int n_enc, n_dec, dec_result = 1;

static int evp_cb(SSL *s, unsigned char *name, unsigned char *iv, EVP_CIPHER_CTX *ctx,
                  EVP_MAC_CTX *hctx, int enc)
{
    (void)s;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0);
    params[1] = OSSL_PARAM_construct_end();
    if (enc) {
        n_enc++;
        memcpy(name, NAME, 16);
        memset(iv, 7, 16);
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, AES, iv) != 1)
            return -1;
        if (EVP_MAC_CTX_set_params(hctx, params) != 1)
            return -1;
        OSSL_PARAM kp[2] = {OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, (void *)MACKEY, 32),
                            OSSL_PARAM_construct_end()};
        return EVP_MAC_CTX_set_params(hctx, kp) == 1 ? 1 : -1;
    }
    n_dec++;
    if (memcmp(name, NAME, 16) != 0)
        return 0;
    if (dec_result <= 0)
        return dec_result;
    OSSL_PARAM kp[3] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0),
                        OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, (void *)MACKEY, 32),
                        OSSL_PARAM_construct_end()};
    if (EVP_MAC_CTX_set_params(hctx, kp) != 1)
        return -1;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, AES, iv) != 1)
        return -1;
    return dec_result;
}

static int hmac_cb(SSL *s, unsigned char *name, unsigned char *iv, EVP_CIPHER_CTX *ctx,
                   HMAC_CTX *hctx, int enc)
{
    (void)s;
    if (enc) {
        n_enc++;
        memcpy(name, NAME, 16);
        memset(iv, 9, 16);
        if (EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, AES, iv) != 1)
            return -1;
        return HMAC_Init_ex(hctx, MACKEY, 16, EVP_sha256(), NULL) == 1 ? 1 : -1;
    }
    n_dec++;
    if (memcmp(name, NAME, 16) != 0)
        return 0;
    if (dec_result <= 0)
        return dec_result;
    if (HMAC_Init_ex(hctx, MACKEY, 16, EVP_sha256(), NULL) != 1)
        return -1;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, AES, iv) != 1)
        return -1;
    return dec_result;
}

static void scenario(const char *tag, int legacy, int tls12)
{
    printf("%s\n", tag);
    SSL_CTX *cc = client_ctx(), *sc = server_ctx();
    if (tls12) {
        SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
        SSL_CTX_set_max_proto_version(sc, TLS1_2_VERSION);
    }
    if (legacy)
        SSL_CTX_set_tlsext_ticket_key_cb(sc, hmac_cb);
    else
        printf("  set %d\n", SSL_CTX_set_tlsext_ticket_key_evp_cb(sc, evp_cb));
    SSL_SESSION *sess = NULL;
    n_enc = n_dec = 0;
    dec_result = 1;
    connect_once(cc, sc, NULL, &sess);
    printf("  enc %d dec %d ticket %d\n", n_enc, n_dec, sess ? SSL_SESSION_has_ticket(sess) : -1);
    connect_once(cc, sc, sess, NULL);
    printf("  resumed: enc %d dec %d\n", n_enc, n_dec);
    dec_result = 2;
    connect_once(cc, sc, sess, NULL);
    printf("  renewed: enc %d dec %d\n", n_enc, n_dec);
    SSL_SESSION_free(sess);
    dec_result = 1;
    connect_once(cc, sc, NULL, &sess);
    dec_result = 0;
    connect_once(cc, sc, sess, NULL);
    printf("  refused: enc %d dec %d\n", n_enc, n_dec);
    SSL_SESSION_free(sess);
    dec_result = 1;
    connect_once(cc, sc, NULL, &sess);
    dec_result = -1;
    connect_once(cc, sc, sess, NULL);
    printf("  failed: enc %d dec %d\n", n_enc, n_dec);
    SSL_SESSION_free(sess);
    dec_result = 1;

    /* Another server key: unknown name, full handshake. */
    SSL_CTX *other = server_ctx();
    if (tls12)
        SSL_CTX_set_max_proto_version(other, TLS1_2_VERSION);
    connect_once(cc, other, NULL, &sess);
    connect_once(cc, sc, sess, NULL);
    printf("  foreign ticket: enc %d dec %d\n", n_enc, n_dec);
    SSL_SESSION_free(sess);
    SSL_CTX_free(other);
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
}

int main(void)
{
    scenario("TLS 1.3, EVP_MAC_CTX callback", 0, 0);
    scenario("TLS 1.3, legacy HMAC_CTX callback (nginx)", 1, 0);
    scenario("TLS 1.2, EVP_MAC_CTX callback", 0, 1);
    scenario("TLS 1.2, legacy HMAC_CTX callback (nginx)", 1, 1);
    return 0;
}
