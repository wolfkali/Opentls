/*
 * libssl differential: DTLS 1.2 over loopback UDP sockets
 * (BIO_s_datagram / BIO_new_dgram), server through DTLSv1_listen (stateless
 * cookie request), BIO_ADDR addresses, datagram BIO controls.
 * The cookie callbacks (required by OpenSSL) are set; OpenTLS computes
 * its cookies itself: their calls are not compared.
 */
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static int gen(SSL *s, unsigned char *c, unsigned int *l)
{
    (void)s;
    memcpy(c, "cookie-12345", 12);
    *l = 12;
    return 1;
}

static int ver(SSL *s, const unsigned char *c, unsigned int l)
{
    (void)s;
    return l == 12 && memcmp(c, "cookie-12345", 12) == 0;
}

static X509 *make_cert(EVP_PKEY *k)
{
    X509 *c = X509_new();
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 1);
    X509_gmtime_adj(X509_getm_notBefore(c), -60);
    X509_gmtime_adj(X509_getm_notAfter(c), 3600);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"udp", -1, -1, 0);
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, n);
    X509_NAME_free(n);
    X509_set_pubkey(c, k);
    X509_sign(c, k, EVP_sha256());
    return c;
}

static void addresses(void)
{
    printf("BIO_ADDR\n");
    BIO_ADDR *a = BIO_ADDR_new();
    printf("  new family %d\n", BIO_ADDR_family(a));
    unsigned char lo[4] = {127, 0, 0, 1};
    int r0 = BIO_ADDR_rawmake(a, AF_INET, lo, 4, htons(4433));
    printf("  rawmake %d family %d port %u\n", r0, BIO_ADDR_family(a), ntohs(BIO_ADDR_rawport(a)));
    unsigned char raw[16];
    size_t rl = 0;
    r0 = BIO_ADDR_rawaddress(a, raw, &rl);
    printf("  rawaddress %d length %zu [%d.%d.%d.%d]\n", r0, rl, raw[0], raw[1], raw[2], raw[3]);
    char *h = BIO_ADDR_hostname_string(a, 1), *sv = BIO_ADDR_service_string(a, 1);
    printf("  strings %s %s\n", h, sv);
    OPENSSL_free(h);
    OPENSSL_free(sv);
    BIO_ADDR *d = BIO_ADDR_dup(a);
    BIO_ADDR *c = BIO_ADDR_new();
    r0 = BIO_ADDR_copy(c, a);
    printf("  dup %d copy %d port %u\n", BIO_ADDR_rawport(d) == BIO_ADDR_rawport(a), r0,
           ntohs(BIO_ADDR_rawport(c)));
    unsigned char six[16] = {0};
    six[15] = 1;
    r0 = BIO_ADDR_rawmake(c, AF_INET6, six, 16, htons(853));
    printf("  IPv6 %d family %d", r0, BIO_ADDR_family(c));
    h = BIO_ADDR_hostname_string(c, 1);
    printf(" [%s]\n", h);
    OPENSSL_free(h);
    printf("  rawmake wrong length %d\n", BIO_ADDR_rawmake(c, AF_INET, lo, 3, 0));
    BIO_ADDR_clear(a);
    printf("  clear family %d\n", BIO_ADDR_family(a));
    printf("  non_fatal EAGAIN %d EPIPE %d\n", BIO_dgram_non_fatal_error(EAGAIN),
           BIO_dgram_non_fatal_error(EPIPE));
    BIO_ADDR_free(a);
    BIO_ADDR_free(c);
    BIO_ADDR_free(d);
    ERR_clear_error();
}

int main(void)
{
    addresses();

    int sfd = socket(AF_INET, SOCK_DGRAM, 0), cfd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(sfd, (struct sockaddr *)&sa, sizeof sa);
    socklen_t sl = sizeof sa;
    getsockname(sfd, (struct sockaddr *)&sa, &sl);
    connect(cfd, (struct sockaddr *)&sa, sizeof sa);
    fcntl(sfd, F_SETFL, O_NONBLOCK);
    fcntl(cfd, F_SETFL, O_NONBLOCK);

    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x = make_cert(k);
    SSL_CTX *sc = SSL_CTX_new(DTLS_server_method());
    SSL_CTX_use_certificate(sc, x);
    SSL_CTX_use_PrivateKey(sc, k);
    SSL_CTX_set_min_proto_version(sc, DTLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(sc, DTLS1_2_VERSION);
    SSL_CTX_set_cookie_generate_cb(sc, gen);
    SSL_CTX_set_cookie_verify_cb(sc, ver);
    SSL_CTX_set_options(sc, SSL_OP_COOKIE_EXCHANGE);
    SSL_CTX *cc = SSL_CTX_new(DTLS_client_method());
    SSL_CTX_set_min_proto_version(cc, DTLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(cc, DTLS1_2_VERSION);

    printf("Datagram BIO\n");
    BIO *sb = BIO_new_dgram(sfd, BIO_NOCLOSE), *cb = BIO_new_dgram(cfd, BIO_NOCLOSE);
    printf("  type %x name %s fd %d\n", BIO_method_type(sb), BIO_method_name(sb),
           BIO_get_fd(sb, NULL) == sfd);
    printf("  set_connected %ld\n", BIO_ctrl(cb, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &sa));
    struct timeval tv = {5, 0};
    printf("  receive timeout %ld\n", BIO_ctrl(sb, BIO_CTRL_DGRAM_SET_RECV_TIMEOUT, 0, &tv));
    long m = BIO_ctrl(sb, BIO_CTRL_DGRAM_SET_MTU, 1400, NULL);
    printf("  MTU set %ld read %ld\n", m, BIO_ctrl(sb, BIO_CTRL_DGRAM_GET_MTU, 0, NULL));

    printf("Listen\n");
    SSL *s = SSL_new(sc), *c = SSL_new(cc);
    SSL_set_bio(s, sb, sb);
    SSL_set_bio(c, cb, cb);
    BIO_ADDR *peer = BIO_ADDR_new();
    int r = DTLSv1_listen(s, peer);
    printf("  without a datagram %d error %d\n", r, SSL_get_error(s, r));
    r = SSL_connect(c);
    printf("  client %d waiting %d\n", r, SSL_get_error(c, r) == SSL_ERROR_WANT_READ);
    r = DTLSv1_listen(s, peer);
    printf("  first ClientHello %d\n", r);
    usleep(10000);
    r = SSL_connect(c);
    printf("  client %d waiting %d\n", r, SSL_get_error(c, r) == SSL_ERROR_WANT_READ);
    usleep(10000);
    r = DTLSv1_listen(s, peer);
    printf("  ClientHello with cookie %d family %d port %d\n", r, BIO_ADDR_family(peer),
           BIO_ADDR_rawport(peer) != 0);
    /* Like OpenSSL servers: socket connected to the selected client. */
    struct sockaddr_in pa = {0};
    size_t pl = 4;
    pa.sin_family = AF_INET;
    pa.sin_port = BIO_ADDR_rawport(peer);
    BIO_ADDR_rawaddress(peer, &pa.sin_addr, &pl);
    connect(sfd, (struct sockaddr *)&pa, sizeof pa);
    BIO_ctrl(sb, BIO_CTRL_DGRAM_SET_CONNECTED, 0, peer);
    int cd = 0, sd = 0;
    for (int i = 0; i < 400 && !(cd && sd); i++) {
        if (!cd && SSL_connect(c) == 1)
            cd = 1;
        if (!sd && SSL_accept(s) == 1)
            sd = 1;
        usleep(1000);
    }
    printf("  established %d %d %s %s\n", cd, sd, SSL_get_version(c),
           SSL_CIPHER_get_name(SSL_get_current_cipher(c)));

    printf("Data\n");
    char buf[64];
    SSL_write(c, "datagramme", 10);
    int n = -1;
    for (int i = 0; i < 200 && n <= 0; i++) {
        n = SSL_read(s, buf, sizeof buf);
        usleep(1000);
    }
    printf("  server reads %d [%.*s]\n", n, n > 0 ? n : 0, buf);
    SSL_write(s, "retour", 6);
    n = -1;
    for (int i = 0; i < 200 && n <= 0; i++) {
        n = SSL_read(c, buf, sizeof buf);
        usleep(1000);
    }
    printf("  client reads %d\n", n);
    struct sockaddr_in got = {0};
    BIO_dgram_get_peer(sb, &got);
    printf("  server's peer %d\n", got.sin_family == AF_INET && got.sin_port != 0);
    ERR_clear_error();

    SSL_free(s);
    SSL_free(c);
    BIO_ADDR_free(peer);
    SSL_CTX_free(sc);
    SSL_CTX_free(cc);
    X509_free(x);
    EVP_PKEY_free(k);
    close(sfd);
    close(cfd);
    return 0;
}
