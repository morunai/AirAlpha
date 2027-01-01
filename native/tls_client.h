#ifndef AIRALPHA_TLS_CLIENT_H
#define AIRALPHA_TLS_CLIENT_H
#include "tls_session.h"
#include <stddef.h>

// Opens the client connection that the other aa_tls_* functions use, with the
// OpenSSL 3 copy linked into this library.
//
//   aa_tls_client_new         on a socket that is already connected
//   aa_tls_client_new_bio     or on another transport, such as a userspace TCP stack
//   aa_tls_client_handshake   until READY, on WANT_* wait for the socket
//   aa_tls_session            still required before any request
//   aa_tls_client_free        always, also after FAILED
//
// The returned SSL belongs to that OpenSSL copy. Pass it only to aa_* functions,
// never to another OpenSSL, and pass no SSL from elsewhere to the functions here.
//
// TLS 1.2 or later, and the chain and name are verified in the handshake. There is
// no way to relax this. Resumption, renegotiation and client certificates are not
// used, and a transport that ends without close_notify is an error. Revocation is
// not checked. As with aa_tls_session, success is not evidence of an Apple device.
typedef enum {
    AA_TLS_CLIENT_FAILED = 0, // final. Free ssl and close the socket
    AA_TLS_CLIENT_WANT_READ,  // wait until the socket is readable
    AA_TLS_CLIENT_WANT_WRITE, // wait until it is writable
    AA_TLS_CLIENT_READY       // verified
} aa_tls_client_status;

// fd: connected, non-blocking stream socket. Borrowed: it must stay open until
//   aa_tls_client_free, is never closed here, and the caller closes it afterwards.
//   Ignore SIGPIPE, or a closed peer may kill the process.
// peer: as for aa_tls_session, and pass the same one there. An exact DNS name, sent
//   unencrypted as SNI, or an IP address literal. Copied.
// pem, pem_size: one or more CERTIFICATE blocks with only white space around them.
//   Verification must end at a self-signed certificate from here. These are the
//   only anchors, system and OpenSSL default stores are never read. Not kept.
//
// Returns NULL on invalid arguments or lack of memory, and performs no TLS I/O.
// Adds nothing to this thread's OpenSSL error queue and keeps what is there, but
// OpenSSL itself may empty the queue when memory runs out.
// Disables openssl.cnf for this OpenSSL copy, unless it was loaded before.
SSL *aa_tls_client_new(int fd, const char *peer, const char *pem, size_t pem_size);

// The same connection over a transport that is not a socket. peer, pem, pem_size,
// verification, limits and result are as for aa_tls_client_new.
// bio: connected, from this same OpenSSL copy, for reading and writing. It must be
//   fresh: not used by another SSL or BIO chain, with one reference, held by the caller.
//   That reference is ALWAYS taken, also when NULL is returned, so do not use or free
//   bio afterwards. aa_tls_client_free frees it, or this call itself on failure.
//   What lies under the BIO is released only if its own free callback does that.
//   It must never block and must set the BIO retry flags when it cannot proceed. This
//   cannot be checked here. Without the flags the handshake fails instead of waiting.
// NULL bio returns NULL. Performs no TLS I/O.
SSL *aa_tls_client_new_bio(BIO *bio, const char *peer, const char *pem, size_t pem_size);

// One step, never waits. There is no clock here: use one absolute deadline for the
// whole handshake, check it before every step, and call aa_tls_client_free once it
// has passed. FAILED and READY are returned again without I/O. READY becomes FAILED
// once the connection is marked as shut down.
// On a BIO, WANT_* means that it asked for a retry, in that direction.
// A step that does I/O clears this thread's OpenSSL error queue, as SSL_get_error requires.
aa_tls_client_status aa_tls_client_handshake(SSL *ssl);

// Sends nothing, not even close_notify, and leaves a socket given as fd open. NULL is ignored.
void aa_tls_client_free(SSL *ssl);
#endif
