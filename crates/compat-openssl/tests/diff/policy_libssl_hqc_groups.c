/*
 * Intended libssl deviation for the experimental HQC groups (decisions.md
 * §1.36): run with OpenTLS only, output compared with
 * policy_libssl_hqc_groups.expected.
 *
 * - the nine group names of draft-preussmattsson-tls-hqckem-03 (HQCKEM128
 *   ... HQCKEM256MLKEM1024X448) are accepted by SSL_CTX_set1_groups_list /
 *   SSL_set1_groups_list, as OpenSSL accepts the group names a provider
 *   declares; OpenSSL 4.0.4 has no HQC provider;
 * - their code points are OpenTLS's provisional private-use values
 *   0xFE30-0xFE38 (negotiated group reported as TLSEXT_nid_unknown | id):
 *   OpenTLS-to-OpenTLS only;
 * - never in the default list: a default client and an HQC-only server
 *   share no group;
 * - TLS 1.3 only: a client limited to TLS 1.2 with only HQC groups fails
 *   locally, as with the other post-quantum groups.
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
    int rc = cgroups ? (int)SSL_set1_groups_list(p.c, cgroups) : -1;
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
    const char *lists[] = {"HQCKEM128", "HQCKEM192", "HQCKEM256", "HQCKEM192X25519",
                           "HQCKEM256X448", "HQCKEM192MLKEM768", "HQCKEM256MLKEM1024",
                           "HQCKEM192MLKEM768X25519", "hqckem256mlkem1024x448",
                           "?HQCKEM512:x25519", "HQCKEM512", "HQC-128"};
    for (size_t i = 0; i < sizeof lists / sizeof lists[0]; i++) {
        printf("%s -> %d\n", lists[i], (int)SSL_CTX_set1_groups_list(cc, lists[i]));
        ERR_clear_error();
    }
    SSL *s = SSL_new(cc);
    for (int id = 0xfe30; id <= 0xfe39; id++) {
        const char *n = SSL_group_to_name(s, TLSEXT_nid_unknown | id);
        printf("name of 0x%04x: %s\n", id, n ? n : "NULL");
    }
    SSL_free(s);
    SSL_CTX_free(cc);

    run("HQCKEM128", "HQCKEM128", "HQCKEM128", 0);
    run("HQCKEM256MLKEM1024X448", "HQCKEM256MLKEM1024X448", "HQCKEM256MLKEM1024X448", 0);
    run("HRR x25519 -> HQCKEM192MLKEM768X25519", "x25519:HQCKEM192MLKEM768X25519",
        "HQCKEM192MLKEM768X25519", 0);
    run("server prefers HQC, client default", NULL, "HQCKEM192X25519:x25519", 0);
    run("default client, HQC-only server", NULL, "HQCKEM192X25519", 0);
    run("TLS 1.2 max, only HQCKEM256", "HQCKEM256", "HQCKEM256:x25519", TLS1_2_VERSION);
    return 0;
}
