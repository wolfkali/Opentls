/*
 * Intended libssl deviation for stapled OCSP: run with OpenTLS
 * only, output compared with policy_libssl_status.expected. The response
 * set by the server callback is stapled as is (OpenTLS does not
 * interpret it, as for the response set by the application); the
 * client callback reads it and decides. OpenSSL 4.0 only staples a
 * response that it ties to the certificate.
 */
#define POLICY_STAPLE 1
#include "libssl_status.c"
