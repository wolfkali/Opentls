/*
 * libssl differential: pure ML-KEM TLS 1.3 groups (draft-ietf-tls-mlkem,
 * MLKEM512 / MLKEM768 / MLKEM1024) configured through
 * SSL_CTX_set1_groups_list / SSL_set1_groups_list: list parsing, in-process
 * handshakes (direct key share and HelloRetryRequest), negotiated group NID
 * and names, TLS 1.2 dropped when only post-quantum groups are configured,
 * and pure ML-KEM absent from the default client list.
 */
#include "libssl_v1w1_common.h"

static void run(const char *label, const char *cgroups, const char *sgroups, int cmax)
{
    SSL_CTX *cc = client_ctx();
    SSL_CTX *sc = server_ctx();
    if (cmax)
        SSL_CTX_set_max_proto_version(cc, cmax);
    SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
    SSL_CTX_set_min_proto_version(sc, TLS1_2_VERSION);
    struct pair p;
    pair_new(&p, cc, sc);
    SSL_set_verify(p.c, SSL_VERIFY_NONE, NULL);
    int rc = cgroups ? (int)SSL_set1_groups_list(p.c, cgroups) : 1;
    int rs = sgroups ? (int)SSL_set1_groups_list(p.s, sgroups) : 1;
    printf("%s: set %d %d\n", label, rc, rs);
    int ok = handshake(p.c, p.s);
    if (ok) {
        long nid = SSL_get_negotiated_group(p.c);
        const char *n = SSL_group_to_name(p.c, (int)nid);
        const char *n0 = SSL_get0_group_name(p.s);
        printf("  handshake 1 %s group %ld/%ld name %s %s\n", SSL_get_version(p.c), nid,
               SSL_get_negotiated_group(p.s), n ? n : "NULL", n0 ? n0 : "NULL");
    } else {
        printf("  handshake 0\n");
    }
    pair_free(&p);
    ERR_clear_error();
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
}

int main(void)
{
    printf("Group lists\n");
    SSL_CTX *cc = client_ctx();
    const char *lists[] = {"MLKEM512",          "MLKEM768",          "MLKEM1024",
                           "mlkem768",          "MLKEM768:x25519",   "x25519/MLKEM1024",
                           "*MLKEM768:*x25519", "?MLKEM768:secp256r1", "ML-KEM-768",
                           "MLKEM2048"};
    for (size_t i = 0; i < sizeof lists / sizeof lists[0]; i++) {
        printf("  %s -> %d\n", lists[i], (int)SSL_CTX_set1_groups_list(cc, lists[i]));
        ERR_clear_error();
    }
    SSL_CTX_free(cc);

    printf("Group names\n");
    SSL_CTX *c2 = client_ctx();
    SSL *s = SSL_new(c2);
    int ids[] = {TLSEXT_nid_unknown | 0x0200, TLSEXT_nid_unknown | 0x0201,
                 TLSEXT_nid_unknown | 0x0202, 0x0201};
    for (size_t i = 0; i < sizeof ids / sizeof ids[0]; i++) {
        const char *n = SSL_group_to_name(s, ids[i]);
        printf("  %d -> %s\n", ids[i], n ? n : "NULL");
    }
    SSL_free(s);
    SSL_CTX_free(c2);

    printf("Handshakes\n");
    run("MLKEM512", "MLKEM512", "MLKEM512", 0);
    run("MLKEM768", "MLKEM768", "MLKEM768", 0);
    run("MLKEM1024", "MLKEM1024", "MLKEM1024", 0);
    run("HRR x25519 -> MLKEM768", "x25519:MLKEM768", "MLKEM768", 0);
    run("HRR x25519 -> MLKEM1024", "x25519:MLKEM1024", "MLKEM1024", 0);
    run("hybrid preferred by server", "MLKEM768:X25519MLKEM768", "X25519MLKEM768:MLKEM768", 0);
    run("default client vs MLKEM768 server", NULL, "MLKEM768", 0);
    run("default server accepts MLKEM768", "MLKEM768", NULL, 0);
    run("TLS 1.2 + 1.3, only MLKEM768", "MLKEM768", "MLKEM768", 0);
    /* TLS 1.2 ECDSA: the certificate curve must be offered (RFC 8422). */
    run("TLS 1.2 max, MLKEM768:x25519:secp256r1", "MLKEM768:x25519:secp256r1", NULL,
        TLS1_2_VERSION);
    return 0;
}
