/*
 * Blocking streams over a socketpair: the server runs in a thread
 * (otls_stream_accept_fd), the client in the main thread
 * (otls_stream_connect_fd). The descriptors stay owned by the test, which
 * closes them itself after otls_stream_free.
 */
#include "common.h"

#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

struct server_args {
    const char *dir;
    int fd;
    otls_status status;
};

static void *server_main(void *p) {
    struct server_args *a = p;
    otls_identity *id = load_identity(a->dir, "server.pem", "server.key");
    otls_server_config_builder *b = NULL;
    otls_server_config *sc = NULL;
    otls_server_config_builder_new(id, &b);
    otls_server_config_builder_build(b, &sc);
    otls_server_config_builder_free(b);
    otls_identity_free(id);

    otls_stream *s = NULL;
    a->status = otls_stream_accept_fd(sc, a->fd, &s);
    otls_server_config_free(sc);
    if (a->status != OTLS_OK)
        return NULL;
    uint8_t buf[64];
    size_t got = 0;
    a->status = otls_stream_read(s, buf, sizeof buf, &got);
    if (a->status == OTLS_OK)
        a->status = otls_stream_write(s, buf, got); /* echo */
    if (a->status == OTLS_OK)
        a->status = otls_stream_read(s, buf, sizeof buf, &got);
    if (a->status == OTLS_OK && got != 0)
        a->status = -1; /* expected a clean close */
    if (a->status == OTLS_OK)
        a->status = otls_stream_shutdown(s);
    otls_stream_free(s);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s PKI_DIR\n", argv[0]);
        return 2;
    }
    const char *dir = argv[1];
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        perror("socketpair");
        return 2;
    }
    struct server_args args = {dir, sv[1], OTLS_OK};
    pthread_t t;
    pthread_create(&t, NULL, server_main, &args);

    otls_client_config_builder *b = NULL;
    otls_client_config *cc = NULL;
    CHECK_OK(otls_client_config_builder_new(&b));
    otls_trust_store *store = load_store(dir, "ca.pem");
    CHECK_OK(otls_client_config_builder_set_trust_store(b, store));
    otls_trust_store_free(store);
    CHECK_OK(otls_client_config_builder_build(b, &cc));
    otls_client_config_builder_free(b);

    otls_stream *s = NULL;
    CHECK_ST(otls_stream_connect_fd(cc, "server.example", -1, &s),
             OTLS_ERR_INVALID_INPUT);
    CHECK_ST(otls_stream_connect_fd(cc, NULL, sv[0], &s),
             OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_stream_connect_fd(cc, "server.example", sv[0], &s));
    otls_client_config_free(cc);

    otls_connection_info *info = NULL;
    CHECK_OK(otls_stream_get_info(s, &info));
    uint16_t version = 0;
    int pq = 0;
    CHECK_OK(otls_connection_info_protocol_version(info, &version));
    CHECK(version == 0x0304);
    CHECK_OK(otls_connection_info_is_post_quantum(info, &pq));
    CHECK(pq == 1); /* hybrid group by default */
    otls_connection_info_free(info);

    CHECK_OK(otls_stream_write(s, (const uint8_t *)"hello", 5));
    uint8_t buf[64];
    size_t got = 0;
    CHECK_OK(otls_stream_read(s, buf, sizeof buf, &got));
    CHECK(got == 5 && memcmp(buf, "hello", 5) == 0);
    CHECK_ST(otls_stream_read(s, NULL, 4, &got), OTLS_ERR_NULL_POINTER);
    CHECK_ST(otls_stream_write(NULL, buf, 1), OTLS_ERR_NULL_POINTER);
    CHECK_OK(otls_stream_shutdown(s));
    CHECK_OK(otls_stream_read(s, buf, sizeof buf, &got));
    CHECK(got == 0);
    otls_stream_free(s);
    otls_stream_free(NULL);

    pthread_join(t, NULL);
    CHECK_OK(args.status);
    /* The descriptors are still open: closing them succeeds. */
    CHECK(close(sv[0]) == 0);
    CHECK(close(sv[1]) == 0);
    return finish("test_stream");
}
