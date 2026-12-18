/*
 * libssl differential (batch 6a): client and server in the same process,
 * over a pair of non-blocking Unix sockets (SSL_set_fd). Only
 * deterministic properties are printed (return codes, version, suite,
 * group, ALPN, verification result, peer subject, data, errors).
 * Certificates generated at run time (no key in the repository). */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static const char *HOST = "serveur.example";

/* Self-signed P-256 (or Ed25519) certificate for `host`. */
static X509 *make_cert(EVP_PKEY *key, const char *host) {
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 7);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"essai", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    char san[128];
    snprintf(san, sizeof san, "DNS:%s", host);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    e = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints, "critical,CA:TRUE");
    X509_add_ext(c, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(c, key, EVP_PKEY_get_id(key) == EVP_PKEY_ED25519 ? NULL : EVP_sha256());
    return c;
}

static void errors(const char *who) {
    unsigned long e = ERR_get_error();
    if (e) printf("  %s error %08lX %s\n", who, e, ERR_reason_error_string(e) ? ERR_reason_error_string(e) : "?");
    ERR_clear_error();
}

/* Handshake; returns 1 if both sides succeeded. */
static int handshake(SSL *c, SSL *s) {
    int cd = 0, sd = 0;
    for (int i = 0; i < 200 && !(cd && sd); i++) {
        if (!cd) {
            int r = SSL_connect(c);
            if (r == 1) cd = 1;
            else {
                int e = SSL_get_error(c, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    printf("  client failure %d err %d\n", r, e);
                    errors("client");
                    /* Let the server read the alert. */
                    int r2 = SSL_accept(s);
                    printf("  server %d err %d\n", r2, SSL_get_error(s, r2));
                    errors("server");
                    return 0;
                }
            }
        }
        if (!sd) {
            int r = SSL_accept(s);
            if (r == 1) sd = 1;
            else {
                int e = SSL_get_error(s, r);
                if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
                    printf("  server failure %d err %d\n", r, e);
                    errors("server");
                    int r2 = SSL_connect(c);
                    printf("  client %d err %d\n", r2, SSL_get_error(c, r2));
                    errors("client");
                    return 0;
                }
            }
        }
    }
    return cd && sd;
}

static void pair(SSL_CTX *cc, SSL_CTX *sc, SSL **c, SSL **s, int *fds) {
    socketpair(AF_UNIX, SOCK_STREAM, 0, fds);
    fcntl(fds[0], F_SETFL, O_NONBLOCK);
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    *c = SSL_new(cc);
    *s = SSL_new(sc);
    SSL_set_fd(*c, fds[0]);
    SSL_set_fd(*s, fds[1]);
}

static void describe(SSL *c, SSL *s) {
    printf("  version %s / %s\n", SSL_get_version(c), SSL_get_version(s));
    printf("  suite %s\n", SSL_CIPHER_get_name(SSL_get_current_cipher(c)));
    printf("  group %s\n", SSL_get0_group_name(c) ? SSL_get0_group_name(c) : "(none)");
    const unsigned char *a; unsigned int al;
    SSL_get0_alpn_selected(c, &a, &al);
    printf("  alpn client %.*s\n", (int)al, al ? (const char *)a : "");
    SSL_get0_alpn_selected(s, &a, &al);
    printf("  server alpn %.*s\n", (int)al, al ? (const char *)a : "");
    printf("  server sni %s\n", SSL_get_servername(s, TLSEXT_NAMETYPE_host_name) ? SSL_get_servername(s, TLSEXT_NAMETYPE_host_name) : "(none)");
    printf("  verification %ld\n", SSL_get_verify_result(c));
    X509 *p = SSL_get1_peer_certificate(c);
    char buf[128] = "";
    if (p) X509_NAME_oneline(X509_get_subject_name(p), buf, sizeof buf);
    printf("  peer %s\n", p ? buf : "(none)");
    X509_free(p);
    printf("  resumption %d %d\n", SSL_session_reused(c), SSL_session_reused(s));
}

/* Data exchange, then shutdown. */
static void talk(SSL *c, SSL *s) {
    int r = SSL_write(c, "bonjour", 7);
    printf("  written %d\n", r);
    char buf[64];
    for (int i = 0; i < 20; i++) {
        r = SSL_read(s, buf, sizeof buf);
        if (r > 0) break;
        SSL_read(c, buf, 0); /* possible tickets */
    }
    printf("  read %d %.*s\n", r, r > 0 ? r : 0, buf);
    r = SSL_write(s, "salut", 5);
    for (int i = 0; i < 20; i++) {
        r = SSL_read(c, buf, sizeof buf);
        if (r > 0) break;
    }
    printf("  read %d %.*s pending %d\n", r, r > 0 ? r : 0, buf, SSL_pending(c));
    printf("  shutdown client %d\n", SSL_shutdown(c));
    r = SSL_read(s, buf, sizeof buf);
    printf("  server reads %d err %d\n", r, SSL_get_error(s, r));
    printf("  server shutdown %d\n", SSL_shutdown(s));
    printf("  shutdown client %d\n", SSL_shutdown(c));
}

static int alpn_cb(SSL *s, const unsigned char **out, unsigned char *outlen,
                   const unsigned char *in, unsigned int inlen, void *arg) {
    (void)s; (void)arg;
    if (SSL_select_next_proto((unsigned char **)out, outlen, (const unsigned char *)"\x08http/1.1", 9, in, inlen) == OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static void run(const char *title, SSL_CTX *cc, SSL_CTX *sc, int sni, SSL_SESSION **sess) {
    SSL *c, *s;
    int fds[2];
    printf("%s\n", title);
    pair(cc, sc, &c, &s, fds);
    if (sni) SSL_set_tlsext_host_name(c, HOST);
    if (sess && *sess) SSL_set_session(c, *sess);
    if (handshake(c, s)) {
        describe(c, s);
        talk(c, s);
        if (sess) {
            SSL_SESSION_free(*sess);
            *sess = SSL_get1_session(c);
            printf("  session %s\n", *sess ? "yes" : "no");
        }
    }
    SSL_free(c);
    SSL_free(s);
    close(fds[0]);
    close(fds[1]);
}

int main(void) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = make_cert(key, HOST);
    EVP_PKEY *other = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    X509 *other_cert = make_cert(other, "autre.example");

    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    printf("use_certificate %d\n", SSL_CTX_use_certificate(sc, cert));
    printf("use_PrivateKey %d\n", SSL_CTX_use_PrivateKey(sc, key));
    printf("check_private_key %d\n", SSL_CTX_check_private_key(sc));
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    printf("store add %d\n", X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), cert));

    run("default", cc, sc, 1, NULL);

    SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
    printf("alpn client %d\n", SSL_CTX_set_alpn_protos(cc, (const unsigned char *)"\x02h2\x08http/1.1", 12));
    SSL_CTX_set_alpn_select_cb(sc, alpn_cb, NULL);
    SSL_SESSION *sess = NULL;
    run("verification and alpn", cc, sc, 1, &sess);
    run("resumption", cc, sc, 1, &sess);
    SSL_SESSION_free(sess);

    printf("ciphersuites %d\n", SSL_CTX_set_ciphersuites(cc, "TLS_CHACHA20_POLY1305_SHA256"));
    printf("groups %ld\n", SSL_CTX_set1_groups_list(cc, "secp384r1"));
    run("chacha and p-384 without sni", cc, sc, 0, NULL);

    printf("min 1.2 %ld\n", SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION));
    printf("max 1.2 %ld\n", SSL_CTX_set_max_proto_version(cc, TLS1_2_VERSION));
    printf("server min 1.2 %ld\n", SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION));
    printf("groups %ld\n", SSL_CTX_set1_groups_list(cc, "X25519:secp256r1"));
    printf("min read back %ld max read back %ld\n", SSL_CTX_get_min_proto_version(cc), SSL_CTX_get_max_proto_version(cc));
    run("tls 1.2", cc, sc, 1, NULL);
    printf("cipher_list %d\n", SSL_CTX_set_cipher_list(cc, "ECDHE-ECDSA-AES128-GCM-SHA256"));
    run("tls 1.2 aes128", cc, sc, 1, NULL);
    printf("unknown cipher_list %d\n", SSL_CTX_set_cipher_list(cc, "NOT-A-SUITE"));
    errors("cipher_list");

    /* Verification failure: other certificate on the server side. */
    SSL_CTX *sc2 = SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sc2, other_cert);
    SSL_CTX_use_PrivateKey(sc2, other);
    SSL_CTX *cc2 = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(cc2, SSL_VERIFY_PEER, NULL);
    run("unknown certificate", cc2, sc2, 1, NULL);

    SSL_CTX_free(cc); SSL_CTX_free(sc); SSL_CTX_free(cc2); SSL_CTX_free(sc2);
    X509_free(cert); X509_free(other_cert); EVP_PKEY_free(key); EVP_PKEY_free(other);
    return 0;
}
