#ifndef AIRALPHA_TLS_SESSION_H
#define AIRALPHA_TLS_SESSION_H
#include "negotiation.h"
#include <openssl/ssl.h>

// Turns one verified OpenSSL 3 client connection into an aa_session with
// AA_AUTH_CHAIN. Performs no I/O. Call it after SSL_connect succeeds and before
// sending any request. Calling it again on the same connection gives the same id.
//
// The caller configures before the handshake:
//   trust anchors provisioned for this purpose, in the SSL or SSL_CTX store
//   SSL_VERIFY_PEER
//   SSL_OP_NO_RENEGOTIATION, in TLS 1.3 too
//   preferably also SSL_set1_host or the IP equivalent, so that a wrong peer
//   already fails in the handshake
//
// peer: DNS name or IP address literal the certificate must carry as a
//   subjectAltName. Must come from configuration or an authenticated source,
//   never from this connection or unauthenticated discovery.
//   Common Name and wildcards do not match. No port, brackets or zone id.
// host: Host header for aa_session.host, not an identity. Only the pointer is
//   kept, so the string must outlive the session. negotiation.h checks its syntax.
//
// Returns 1, or 0 with *out zeroed, which negotiation.h rejects. There is no
// override. On 0 close the connection. Resumed and PSK sessions are refused
// because the peer certificate is not verified in them.
//
// The chain is verified a second time here against the same store, at the
// current system time, without application callbacks. So a wrong system clock
// makes valid certificates fail or expired ones pass.
//
// This says only that the peer holds a key certified for `peer` by an anchor the
// caller chose. It is not evidence of an Apple device or Apple trust. Stock
// AirDrop receivers are not known to present such a certificate, and no Apple
// anchor is supplied or assumed here. AA_AUTH_PIN is not implemented.
int aa_tls_session(SSL *ssl, const char *peer, const char *host, aa_session *out);
#endif
