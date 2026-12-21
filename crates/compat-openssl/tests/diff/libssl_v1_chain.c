/*
 * libssl differential: certificate chain controls of SSL_CTX and SSL
 * (SSL_CTX_set0_chain / set1_chain, SSL_CTX_add0_chain_cert /
 * add1_chain_cert, SSL_set0_chain), as nginx uses them: an empty stack
 * for a leaf-only certificate file, NULL to clear. Then a handshake
 * whose server sends leaf + intermediate set by set1_chain; the client
 * prints the length of the received chain.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static X509 *make_cert(EVP_PKEY *k, EVP_PKEY *signer, const char *cn, const char *issuer, int ca)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), ca ? 7 : 8);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_NAME_free(n);
    n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)issuer, -1, -1, 0);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, k);
    X509V3_CTX v;
    X509V3_set_ctx_nodb(&v);
    X509V3_set_ctx(&v, c, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, NID_basic_constraints,
                                            ca ? "critical,CA:TRUE" : "CA:FALSE");
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, signer, EVP_sha256());
    return c;
}

static int pump(SSL *cl, SSL *sv)
{
    int i, c = 0, s = 0;
    for (i = 0; i < 200 && (c != 1 || s != 1); i++) {
        if (c != 1)
            c = SSL_do_handshake(cl);
        if (s != 1)
            s = SSL_do_handshake(sv);
    }
    return c == 1 && s == 1;
}

int main(void)
{
    EVP_PKEY *ik = EVP_EC_gen("P-256"), *lk = EVP_EC_gen("P-256");
    X509 *inter = make_cert(ik, ik, "chain-inter", "chain-inter", 1);
    X509 *leaf = make_cert(lk, ik, "chain-leaf", "chain-inter", 0);
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());

    printf("use_certificate %d\n", SSL_CTX_use_certificate(sc, leaf));
    printf("use_PrivateKey %d\n", SSL_CTX_use_PrivateKey(sc, lk));
    printf("set0_chain(empty) %ld\n", (long)SSL_CTX_set0_chain(sc, sk_X509_new_null()));
    printf("set0_chain(NULL) %ld\n", (long)SSL_CTX_set0_chain(sc, NULL));
    printf("add1_chain_cert %ld\n", (long)SSL_CTX_add1_chain_cert(sc, inter));
    printf("clear_chain_certs %ld\n", (long)SSL_CTX_clear_chain_certs(sc));
    STACK_OF(X509) *st = sk_X509_new_null();
    sk_X509_push(st, inter);
    printf("set1_chain %ld\n", (long)SSL_CTX_set1_chain(sc, st));
    sk_X509_free(st);

    SSL *cl = SSL_new(cc), *sv = SSL_new(sc);
    BIO *a = BIO_new(BIO_s_mem()), *b = BIO_new(BIO_s_mem());
    BIO_up_ref(a);
    BIO_up_ref(b);
    SSL_set_bio(cl, a, b);
    SSL_set_bio(sv, b, a);
    SSL_set_connect_state(cl);
    SSL_set_accept_state(sv);
    printf("handshake %d\n", pump(cl, sv));
    STACK_OF(X509) *got = SSL_get_peer_cert_chain(cl);
    printf("peer chain length %d\n", got ? sk_X509_num(got) : -1);
    if (got)
        for (int i = 0; i < sk_X509_num(got); i++) {
            char buf[128];
            X509_NAME_oneline(X509_get_subject_name(sk_X509_value(got, i)), buf, sizeof buf);
            printf("  %d %s\n", i, buf);
        }
    SSL_free(cl);
    SSL_free(sv);
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
    X509_free(leaf);
    X509_free(inter);
    EVP_PKEY_free(ik);
    EVP_PKEY_free(lk);
    return 0;
}
