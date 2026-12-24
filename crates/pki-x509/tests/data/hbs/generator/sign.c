/* Test-fixture signer on the xmss-reference implementation (commit 171ccbd):
 * deterministic key pair (seed byte i = 0x40 + i), then signs each file given
 * on the command line with successive leaf indexes. Prints the RFC 8391
 * public key (OID || root || SEED) then one signature per line, in hex. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "params.h"
#include "xmss_core.h"
static void hex(const unsigned char *b, unsigned long long n) { for (unsigned long long i = 0; i < n; i++) printf("%02x", b[i]); printf("\n"); }
int main(int argc, char **argv) {
    int mt = argv[1][0] == 'm'; uint32_t oid = strtoul(argv[2], 0, 0);
    xmss_params p; if (mt) xmssmt_parse_oid(&p, oid); else xmss_parse_oid(&p, oid);
    unsigned char seed[96], *pk = malloc(p.pk_bytes + 4), *sk = malloc(p.sk_bytes);
    for (unsigned i = 0; i < 3 * p.n; i++) seed[i] = 0x40 + i;
    xmssmt_core_seed_keypair(&p, pk + 4, sk, seed);
    pk[0] = oid >> 24; pk[1] = oid >> 16; pk[2] = oid >> 8; pk[3] = oid;
    hex(pk, p.pk_bytes + 4);
    for (int a = 3; a < argc; a++) {
        FILE *f = fopen(argv[a], "rb"); fseek(f, 0, SEEK_END); long len = ftell(f); fseek(f, 0, SEEK_SET);
        unsigned char *m = malloc(len); if (fread(m, 1, len, f) != (size_t)len) return 1; fclose(f);
        unsigned char *sm = malloc(p.sig_bytes + len); unsigned long long smlen;
        if (mt) xmssmt_core_sign(&p, sk, sm, &smlen, m, len); else xmss_core_sign(&p, sk, sm, &smlen, m, len);
        hex(sm, p.sig_bytes);
    }
    return 0;
}
