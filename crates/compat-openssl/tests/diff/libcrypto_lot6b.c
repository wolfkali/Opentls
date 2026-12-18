/*
 * Differential test of compat-openssl batch 6b (object identifiers: OBJ_*,
 * ASN1_OBJECT): same binary run with the OpenSSL 4.0 libcrypto and
 * with OpenTLS's, outputs compared.
 *
 * The whole NID table is traversed (names, OIDs, reverse lookups), then
 * the particular textual forms, the errors, DER and signature
 * algorithms.
 */
#include <openssl/err.h>
#include <openssl/objects.h>
#include <stdio.h>
#include <string.h>

static void errs(const char *tag)
{
    const char *data;
    int flags;
    unsigned long e;
    char buf[256];

    printf("[%s]", tag);
    while ((e = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        ERR_error_string_n(e, buf, sizeof(buf));
        printf(" {%s|%s}", buf, (flags & ERR_TXT_STRING) ? data : "");
    }
    printf("\n");
}

static void hex(const unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
}

/* The whole table: one line per known NID. */
static void section_table(void)
{
    char t0[256], t1[256];
    int count = 0;

    printf("== table\n");
    for (int n = -1; n < 1600; n++) {
        const char *sn = OBJ_nid2sn(n);
        const char *ln;
        ASN1_OBJECT *o;
        int l0, l1;

        if (sn == NULL) {
            ERR_clear_error();
            continue;
        }
        count++;
        ln = OBJ_nid2ln(n);
        o = OBJ_nid2obj(n);
        l0 = OBJ_obj2txt(t0, sizeof(t0), o, 0);
        l1 = OBJ_obj2txt(t1, sizeof(t1), o, 1);
        printf("%d|%s|%s|%zu|", n, sn, ln, OBJ_length(o));
        hex(OBJ_get0_data(o), OBJ_length(o));
        printf("|%d:%s|%d:%s", l0, t0, l1, t1);
        printf("|sn=%d ln=%d", OBJ_sn2nid(sn), OBJ_ln2nid(ln));
        printf(" txt(sn)=%d txt(ln)=%d", OBJ_txt2nid(sn), OBJ_txt2nid(ln));
        ERR_clear_error();
        if (l1 > 0)
            printf(" txt(oid)=%d", OBJ_txt2nid(t1));
        printf(" obj2nid=%d\n", OBJ_obj2nid(o));
        ERR_clear_error();
    }
    printf("count=%d\n", count);
    printf("nid2sn(1600)=%s ", OBJ_nid2sn(1600) == NULL ? "NULL" : "?");
    errs("1600");
    printf("nid2ln(-1)=%s ", OBJ_nid2ln(-1) == NULL ? "NULL" : "?");
    errs("-1");
    printf("nid2obj(118)=%s ", OBJ_nid2obj(118) == NULL ? "NULL" : "?");
    errs("118");
}

static void text(const char *t)
{
    ASN1_OBJECT *o0, *o1;
    char b0[128] = "", b1[128] = "";

    printf("'%s': sn2nid=%d", t, OBJ_sn2nid(t));
    printf(" ln2nid=%d", OBJ_ln2nid(t));
    printf(" txt2nid=%d ", OBJ_txt2nid(t));
    errs("txt2nid");
    o0 = OBJ_txt2obj(t, 0);
    printf("  obj(0)=%d ", o0 != NULL);
    errs("obj0");
    o1 = OBJ_txt2obj(t, 1);
    printf("  obj(1)=%d ", o1 != NULL);
    errs("obj1");
    if (o0 != NULL) {
        printf("  nid=%d len=%zu", OBJ_obj2nid(o0), OBJ_length(o0));
        printf(" txt0=%d", OBJ_obj2txt(b0, sizeof(b0), o0, 0));
        printf("'%s' txt1=%d", b0, OBJ_obj2txt(b1, sizeof(b1), o0, 1));
        printf("'%s' i2t=%d\n", b1, i2t_ASN1_OBJECT(b0, sizeof(b0), o0));
    }
    if (o1 != NULL) {
        printf("  obj(1): nid=%d", OBJ_obj2nid(o1));
        printf(" same=%d", o0 != NULL && OBJ_cmp(o0, o1) == 0);
        printf(" static=%d\n", o1 == OBJ_nid2obj(OBJ_obj2nid(o1)));
        ERR_clear_error();
    }
    ASN1_OBJECT_free(o0);
    ASN1_OBJECT_free(o1);
}

static void section_text(void)
{
    static const char *t[] = {"SHA256", "sha256", "SHA2-256", "sha256WithRSAEncryption",
                              "RSA-SHA256", "2.16.840.1.101.3.4.2.1", "1.2.3.4", "commonName",
                              "CN", "cn", "rsaEncryption", "RSA", "X25519", "ML-DSA-65",
                              "id-ml-dsa-65", "1.2.3", "2.999.1", "1", "garbage", "", " 1.2.3",
                              "1.2.3 ", "1..2", "0.40.1", "1.39.5", "2.40", "3.1",
                              "1.2.840.10045.3.1.7", "prime256v1", "P-256", "1.2.x", "1 2 3",
                              "1x2", "2.25.340282366920938463463374607431768211455",
                              "1.2.840.113549.1.1.1.99999999999999999999999.5", "UNDEF",
                              "undefined", "0.0", "2.5.4.3", "1.3.6.1.4.1.311.60.2.1.3", NULL};

    printf("== text forms\n");
    for (int i = 0; t[i] != NULL; i++)
        text(t[i]);
}

static void section_misc(void)
{
    ASN1_OBJECT *a = OBJ_nid2obj(672), *b, *c, *u, *u2, *d;
    char small[5], buf[64];
    unsigned char *der = NULL, tmp[64], *tp;
    const unsigned char *p;
    int n;

    printf("== misc\n");
    b = OBJ_txt2obj("2.16.840.1.101.3.4.2.1", 1);
    printf("cmp(same)=%d", OBJ_cmp(a, b));
    printf(" cmp(673)=%d", OBJ_cmp(a, OBJ_nid2obj(673)));
    printf(" cmp(673,672)=%d", OBJ_cmp(OBJ_nid2obj(673), a));
    printf(" cmp(len)=%d\n", OBJ_cmp(a, OBJ_nid2obj(13)));
    c = OBJ_dup(a);
    printf("dup(static) same=%d nid=%d\n", c == a, OBJ_obj2nid(c));
    u = OBJ_txt2obj("1.2.3.4.5", 1);
    u2 = OBJ_dup(u);
    printf("dup(dynamic) same=%d cmp=%d nid=%d\n", u2 == u, OBJ_cmp(u, u2), OBJ_obj2nid(u2));
    printf("obj2txt small=%d", OBJ_obj2txt(small, sizeof(small), a, 1));
    printf(" '%s'", small);
    printf(" name=%d", OBJ_obj2txt(small, sizeof(small), a, 0));
    printf(" '%s'", small);
    printf(" null buf=%d", OBJ_obj2txt(NULL, 0, a, 1));
    printf(" len 1=%d", OBJ_obj2txt(small, 1, a, 1));
    printf(" '%s'", small);
    printf(" len 2=%d", OBJ_obj2txt(small, 2, a, 1));
    printf(" '%s'\n", small);
    printf("obj2txt(NULL)=%d ", OBJ_obj2txt(buf, sizeof(buf), NULL, 0));
    errs("null");
    printf("undef: len=%zu data=%d txt=%d\n", OBJ_length(OBJ_nid2obj(0)),
           OBJ_get0_data(OBJ_nid2obj(0)) != NULL, OBJ_obj2txt(buf, sizeof(buf), OBJ_nid2obj(0), 0));
    printf("obj2nid(NULL)=%d length(NULL)=%zu\n", OBJ_obj2nid(NULL), OBJ_length(NULL));

    printf("== der\n");
    n = i2d_ASN1_OBJECT(a, NULL);
    printf("i2d len=%d", n);
    n = i2d_ASN1_OBJECT(a, &der);
    printf(" alloc=%d ", n);
    hex(der, (size_t)n);
    tp = tmp;
    printf(" buf=%d adv=%ld\n", i2d_ASN1_OBJECT(u, &tp), (long)(tp - tmp));
    p = der;
    d = d2i_ASN1_OBJECT(NULL, &p, n);
    printf("d2i nid=%d adv=%ld static=%d\n", OBJ_obj2nid(d), (long)(p - der), d == a);
    p = tmp;
    d = d2i_ASN1_OBJECT(NULL, &p, (long)(tp - tmp));
    printf("d2i unknown nid=%d len=%zu ", OBJ_obj2nid(d), OBJ_length(d));
    OBJ_obj2txt(buf, sizeof(buf), d, 0);
    printf("'%s'\n", buf);
    ASN1_OBJECT_free(d);
    {
        static const unsigned char bad1[] = {0x06, 0x02, 0x2a, 0x86};
        static const unsigned char bad2[] = {0x06, 0x02, 0x80, 0x01};
        static const unsigned char bad3[] = {0x04, 0x01, 0x2a};
        static const unsigned char bad4[] = {0x06, 0x05, 0x2a};
        static const unsigned char bad5[] = {0x06, 0x00};

        p = bad1;
        printf("d2i continuation=%d ", d2i_ASN1_OBJECT(NULL, &p, sizeof(bad1)) != NULL);
        errs("bad1");
        p = bad2;
        printf("d2i leading 0x80=%d ", d2i_ASN1_OBJECT(NULL, &p, sizeof(bad2)) != NULL);
        errs("bad2");
        p = bad3;
        printf("d2i wrong tag=%d ", d2i_ASN1_OBJECT(NULL, &p, sizeof(bad3)) != NULL);
        errs("bad3");
        p = bad4;
        printf("d2i short=%d ", d2i_ASN1_OBJECT(NULL, &p, sizeof(bad4)) != NULL);
        errs("bad4");
        p = bad5;
        printf("d2i empty=%d ", d2i_ASN1_OBJECT(NULL, &p, sizeof(bad5)) != NULL);
        errs("bad5");
    }
    OPENSSL_free(der);
    ASN1_OBJECT_free(b);
    ASN1_OBJECT_free(c);
    ASN1_OBJECT_free(u);
    ASN1_OBJECT_free(u2);
}

static void section_sigid(void)
{
    int dig, pk, sig, count = 0;

    printf("== sigid\n");
    for (int n = 0; n < 1600; n++) {
        if (!OBJ_find_sigid_algs(n, &dig, &pk))
            continue;
        count++;
        printf("%d(%s): dig=%d pk=%d", n, OBJ_nid2sn(n), dig, pk);
        sig = -1;
        printf(" back=%d", OBJ_find_sigid_by_algs(&sig, dig, pk));
        printf("(%d)\n", sig);
    }
    printf("count=%d\n", count);
    printf("unknown=%d", OBJ_find_sigid_algs(6, &dig, &pk));
    printf(" by_algs(none)=%d\n", OBJ_find_sigid_by_algs(&sig, 6, 6));
    ERR_clear_error();
}

int main(void)
{
    section_table();
    section_text();
    section_misc();
    section_sigid();
    return 0;
}
