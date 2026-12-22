/*
 * Intended libssl deviations for post-quantum groups: run with OpenTLS only,
 * output compared with policy_libssl_mlkem_groups.expected.
 *
 * - MLKEM1024X448 (IANA 0x11ef, draft-preussmattsson-tls-mlkem1024-x448):
 *   unknown to OpenSSL 4.0.4, accepted by OpenTLS under its IANA name and
 *   the alias X448MLKEM1024 (name of the same KEM in OpenSSL); negotiated
 *   group reported as TLSEXT_nid_unknown | 0x11ef;
 * - a client limited to TLS 1.2 with only post-quantum groups (pure ML-KEM
 *   or hybrid) fails locally (configuration refused) instead of sending a
 *   ClientHello that no server can answer.
 */
#include "libssl_v1w1_common.h"

static void run(const char *label, const char *cgroups, const char *sgroups, int cmax)
{
    SSL_CTX *cc = client_ctx();
    SSL_CTX *sc = server_ctx();
    if (cmax)
        SSL_CTX_set_max_proto_version(cc, cmax);
    SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
    struct pair p;
    pair_new(&p, cc, sc);
    SSL_set_verify(p.c, SSL_VERIFY_NONE, NULL);
    int rc = (int)SSL_set1_groups_list(p.c, cgroups);
    int rs = (int)SSL_set1_groups_list(p.s, sgroups);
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
    SSL_CTX *cc = client_ctx();
    const char *lists[] = {"MLKEM1024X448", "mlkem1024x448", "X448MLKEM1024",
                           "?MLKEM1024X448:x25519", "MLKEM768X448"};
    for (size_t i = 0; i < sizeof lists / sizeof lists[0]; i++) {
        printf("%s -> %d\n", lists[i], (int)SSL_CTX_set1_groups_list(cc, lists[i]));
        ERR_clear_error();
    }
    SSL *s = SSL_new(cc);
    const char *n = SSL_group_to_name(s, TLSEXT_nid_unknown | 0x11ef);
    printf("name of 0x11ef: %s\n", n ? n : "NULL");
    SSL_free(s);
    SSL_CTX_free(cc);

    run("MLKEM1024X448", "MLKEM1024X448", "MLKEM1024X448", 0);
    run("HRR x25519 -> MLKEM1024X448", "x25519:MLKEM1024X448", "MLKEM1024X448", 0);
    run("TLS 1.2 max, only MLKEM768", "MLKEM768", "MLKEM768:x25519", TLS1_2_VERSION);
    run("TLS 1.2 max, only X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768:x25519",
        TLS1_2_VERSION);
    return 0;
}
