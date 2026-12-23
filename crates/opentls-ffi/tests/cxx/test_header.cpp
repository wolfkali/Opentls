// C++ use of opentls.h (scripts/opentls-ffi-tests.sh --sanitize): the
// header must compile as C++17 with -Wall -Wextra -Werror -pedantic (g++
// and clang++), its extern "C" guards must give C linkage to every
// function, and a small program must link against libopentls.so.0.
// Usage: test_header [PKI_DIR] (the directory is not needed).
#include "opentls.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <type_traits>

namespace {

// RAII owners over the opaque handles, as a C++ application would write.
struct KeyFree {
    void operator()(otls_key_pair *k) const noexcept { otls_key_pair_free(k); }
};
struct PubFree {
    void operator()(otls_public_key *k) const noexcept { otls_public_key_free(k); }
};
struct SealFree {
    void operator()(otls_sealing_key *k) const noexcept { otls_sealing_key_free(k); }
};
struct BufFree {
    void operator()(otls_buffer *b) const noexcept { otls_buffer_free(b); }
};
using Key = std::unique_ptr<otls_key_pair, KeyFree>;
using Pub = std::unique_ptr<otls_public_key, PubFree>;
using Seal = std::unique_ptr<otls_sealing_key, SealFree>;
using Buf = std::unique_ptr<otls_buffer, BufFree>;

int failures = 0;

void check(bool ok, const char *what) {
    if (!ok) {
        std::fprintf(stderr, "test_header: %s failed (%s)\n", what,
                     otls_last_error_message());
        failures++;
    }
}

// The audit callback types must accept functions with C++ linkage that
// match their signature (and noexcept ones: they must not unwind).
void on_handshake(void *, const otls_connection_info *) noexcept {}
void on_release(void *) noexcept {}

}  // namespace

static_assert(std::is_same<otls_status, int>::value, "otls_status is int");
static_assert(OTLS_MAX_INPUT == (std::size_t{64} << 20), "OTLS_MAX_INPUT");
static_assert(OTLS_OK == 0 && OTLS_ERR_NULL_POINTER == 1001, "status codes");

int main() {
    otls_audit_callback cb = on_handshake;
    otls_audit_user_free rel = on_release;
    (void)cb;
    (void)rel;

    check(std::string(otls_version()).rfind("OpenTLS ", 0) == 0, "version");

    otls_key_pair *raw = nullptr;
    check(otls_key_pair_generate(OTLS_PROFILE_STANDARD, &raw) == OTLS_OK,
          "key_pair_generate");
    Key key(raw);

    const std::string msg = "signed from C++";
    otls_buffer *sig_raw = nullptr;
    check(otls_key_pair_sign(key.get(),
                             reinterpret_cast<const std::uint8_t *>(msg.data()),
                             msg.size(), &sig_raw) == OTLS_OK,
          "sign");
    Buf sig(sig_raw);

    otls_public_key *pub_raw = nullptr;
    check(otls_key_pair_public_key(key.get(), &pub_raw) == OTLS_OK, "public_key");
    Pub pub(pub_raw);
    check(otls_public_key_verify(
              pub.get(), reinterpret_cast<const std::uint8_t *>(msg.data()),
              msg.size(), otls_buffer_data(sig.get()),
              otls_buffer_len(sig.get())) == OTLS_OK,
          "verify");
    check(otls_public_key_verify(pub.get(),
                                 reinterpret_cast<const std::uint8_t *>("x"), 1,
                                 otls_buffer_data(sig.get()),
                                 otls_buffer_len(sig.get())) ==
              OTLS_ERR_BAD_SIGNATURE,
          "verify (wrong data)");

    otls_sealing_key *sk_raw = nullptr;
    check(otls_sealing_key_generate(&sk_raw) == OTLS_OK, "sealing_key_generate");
    Seal sk(sk_raw);
    otls_buffer *env_raw = nullptr;
    check(otls_sealing_key_seal(sk.get(),
                                reinterpret_cast<const std::uint8_t *>("pt"), 2,
                                nullptr, 0, &env_raw) == OTLS_OK,
          "seal");
    Buf env(env_raw);
    otls_buffer *pt_raw = nullptr;
    check(otls_sealing_key_open(sk.get(), otls_buffer_data(env.get()),
                                otls_buffer_len(env.get()), nullptr, 0,
                                &pt_raw) == OTLS_OK,
          "open");
    Buf pt(pt_raw);
    check(otls_buffer_len(pt.get()) == 2 &&
              std::memcmp(otls_buffer_data(pt.get()), "pt", 2) == 0,
          "open content");

    check(otls_key_pair_generate(OTLS_PROFILE_STANDARD, nullptr) ==
              OTLS_ERR_NULL_POINTER,
          "NULL out");

    if (failures) {
        std::fprintf(stderr, "test_header: %d failure(s)\n", failures);
        return 1;
    }
    std::printf("test_header: ok\n");
    return 0;
}
