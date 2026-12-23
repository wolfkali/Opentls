/*
 * libssl differential: the server certificate, chain, key and signature
 * restriction change between handshakes on the SAME SSL_CTX (and on one
 * SSL), and every handshake serves the current ones. OpenTLS caches the
 * certified key per context (ssl/cert_cache.rs); this checks that no stale
 * certificate, chain, key or signature scheme is ever served:
 *
 *   - certificate and key replaced (same key type);
 *   - the installed X509 modified in place (serial, re-signed);
 *   - another key type (slot switch) and back;
 *   - chain set, then cleared;
 *   - SSL_CTX_set1_sigalgs_list changed;
 *   - one SSL with its own pair, the next one on the context's pair;
 *   - a pair freed by the application and replaced by fresh objects.
 *
 * For each handshake the client prints which certificate it received, the
 * peer chain length and the server's signature scheme. Keys and certificates
 * are generated at run time (no key in the repository).
 */
#include "libssl_v1w1_common.h"

static X509 *ca, *cb, *crsa, *cint;
static EVP_PKEY *ka, *kb, *krsa;

/* Same current DER encoding? */
static int same_der(X509 *a, X509 *b)
{
    unsigned char *da = NULL, *db = NULL;
    int la = i2d_X509(a, &da), lb = i2d_X509(b, &db);
    int r = la > 0 && la == lb && memcmp(da, db, (size_t)la) == 0;
    OPENSSL_free(da);
    OPENSSL_free(db);
    return r;
}

static const char *which(X509 *peer)
{
    if (peer == NULL) return "none";
    if (same_der(peer, ca)) return "A";
    if (same_der(peer, cb)) return "B";
    if (same_der(peer, crsa)) return "RSA";
    return "other";
}

/* One handshake; the server SSL gets its own pair if `own_cert`. */
static void serve(const char *label, SSL_CTX *cc, SSL_CTX *sc, X509 *own_cert, EVP_PKEY *own_key)
{
    struct pair p;
    pair_new(&p, cc, sc);
    if (own_cert) {
        SSL_use_certificate(p.s, own_cert);
        SSL_use_PrivateKey(p.s, own_key);
    }
    int ok = handshake(p.c, p.s);
    X509 *peer = SSL_get0_peer_certificate(p.c);
    STACK_OF(X509) *chain = SSL_get_peer_cert_chain(p.c);
    int nid = 0, md = 0;
    SSL_get_peer_signature_type_nid(p.c, &nid);
    SSL_get_peer_signature_nid(p.c, &md);
    printf("%s: handshake %d cert %s chain %d sig %s %s\n", label, ok, which(peer),
           chain ? sk_X509_num(chain) : -1, nid ? OBJ_nid2sn(nid) : "none", md ? OBJ_nid2sn(md) : "none");
    pair_free(&p);
    ERR_clear_error();
}

int main(void)
{
    ka = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    kb = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    krsa = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    EVP_PKEY *kint = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    ca = make_cert(ka, "serveur.example");
    cb = make_cert(kb, "serveur.example");
    crsa = make_cert(krsa, "serveur.example");
    cint = make_cert(kint, "intermediaire.example");

    /* Both libraries serve the current slot when the client offers only its
     * schemes (OpenSSL otherwise picks among all the slots): `cc` for the
     * EC pairs (its preference), `cc_rsa` (RSA-PSS only) for the RSA pair. */
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL_CTX *cc_rsa = SSL_CTX_new(TLS_client_method());
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(cc, TLS1_3_VERSION);
    SSL_CTX_set_min_proto_version(cc_rsa, TLS1_3_VERSION);
    SSL_CTX_set1_sigalgs_list(cc_rsa, "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512");
    SSL_CTX_set_options(sc, SSL_OP_NO_TICKET);

    SSL_CTX_use_certificate(sc, ca);
    SSL_CTX_use_PrivateKey(sc, ka);
    serve("pair A", cc, sc, NULL, NULL);
    serve("pair A again", cc, sc, NULL, NULL);

    SSL_CTX_use_certificate(sc, cb);
    SSL_CTX_use_PrivateKey(sc, kb);
    serve("pair B", cc, sc, NULL, NULL);

    /* In-place modification of the installed certificate: the new encoding
     * is served. */
    ASN1_INTEGER_set(X509_get_serialNumber(cb), 8);
    X509_sign(cb, kb, EVP_sha256());
    {
        struct pair p;
        pair_new(&p, cc, sc);
        int ok = handshake(p.c, p.s);
        X509 *peer = SSL_get0_peer_certificate(p.c);
        long serial = peer ? ASN1_INTEGER_get(X509_get_serialNumber(peer)) : -1;
        printf("B modified: handshake %d serial %ld %s\n", ok, serial, which(peer));
        pair_free(&p);
        ERR_clear_error();
    }

    /* Another key type: the RSA slot becomes current, then EC comes back. */
    SSL_CTX_use_certificate(sc, crsa);
    SSL_CTX_use_PrivateKey(sc, krsa);
    serve("RSA slot", cc_rsa, sc, NULL, NULL);
    SSL_CTX_use_certificate(sc, cb);
    serve("EC slot back", cc, sc, NULL, NULL);

    /* Chain set, then cleared. */
    STACK_OF(X509) *st = sk_X509_new_null();
    sk_X509_push(st, cint);
    SSL_CTX_set1_chain(sc, st);
    sk_X509_free(st);
    serve("chain set", cc, sc, NULL, NULL);
    SSL_CTX_set1_chain(sc, NULL);
    serve("chain cleared", cc, sc, NULL, NULL);

    /* Signature restriction on the RSA pair. */
    SSL_CTX_use_certificate(sc, crsa);
    serve("RSA no restriction", cc_rsa, sc, NULL, NULL);
    SSL_CTX_set1_sigalgs_list(sc, "rsa_pss_rsae_sha384");
    serve("RSA sigalgs sha384", cc_rsa, sc, NULL, NULL);
    SSL_CTX_set1_sigalgs_list(sc, "rsa_pss_rsae_sha512");
    serve("RSA sigalgs sha512", cc_rsa, sc, NULL, NULL);
    SSL_CTX_set1_sigalgs_list(sc, "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256");
    serve("RSA sigalgs sha256", cc_rsa, sc, NULL, NULL);

    /* One connection with its own pair, the next on the context's. */
    serve("SSL own pair A", cc, sc, ca, ka);
    serve("context pair after", cc_rsa, sc, NULL, NULL);

    /* The application drops its references to a fresh pair once installed,
     * then installs another fresh pair: the context's objects are freed and
     * new ones may reuse their addresses. */
    for (int i = 0; i < 3; i++) {
        EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
        X509 *c = make_cert(k, "serveur.example");
        SSL_CTX_use_certificate(sc, c);
        SSL_CTX_use_PrivateKey(sc, k);
        struct pair p;
        pair_new(&p, cc, sc);
        int ok = handshake(p.c, p.s);
        X509 *peer = SSL_get0_peer_certificate(p.c);
        printf("fresh pair %d: handshake %d served %d\n", i, ok, peer ? same_der(peer, c) : -1);
        pair_free(&p);
        ERR_clear_error();
        X509_free(c);
        EVP_PKEY_free(k);
    }

    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
    SSL_CTX_free(cc_rsa);
    X509_free(ca);
    X509_free(cb);
    X509_free(crsa);
    X509_free(cint);
    EVP_PKEY_free(ka);
    EVP_PKEY_free(kb);
    EVP_PKEY_free(krsa);
    EVP_PKEY_free(kint);
    return 0;
}
