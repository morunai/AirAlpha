#ifndef AIRALPHA_TLS_WRITER_H
#define AIRALPHA_TLS_WRITER_H
#include "tls_session.h"
#include "upload.h"

// An aa_write sink for one verified OpenSSL 3 client connection.
//
//   aa_session s;     aa_tls_session(ssl, peer, host, &s) after the handshake
//   aa_tls_writer w;  aa_tls_writer_init(&w, ssl, peer, &s)
//   aa_photo_transfer_send(&t, &s, ..., &w, aa_tls_write)
//
// Every write first runs aa_tls_session again and compares id, key, TLS version
// and auth with the pinned session. Another SSL, a new handshake in the same SSL,
// a shut down or failed connection, or a certificate that no longer verifies, for
// example because it expired, is refused before any byte is written.
// This costs one chain verification per write.
//
// BLOCKING BIO. The write BIO must block until it has taken all bytes or failed.
// WANT_READ and WANT_WRITE are terminal errors here, there is no wait or retry.
// On a socket that means:
//   leave it in blocking mode
//   a send timeout (SO_SNDTIMEO) ends the transfer. Without one a stalled peer
//   blocks aa_tls_write forever, there is no deadline here
//   a signal handler without SA_RESTART can also end it
//   ignore SIGPIPE, or a closed peer may kill the process
//
// Success means that the BIO took the bytes, not that the peer received them.
// Writes do not read, so a close or alert from the peer is noticed only after the
// caller has read it from the SSL, or when the BIO reports an error.
typedef struct {
    // Private to this library. All zero is refused by aa_tls_write.
    SSL *ssl;
    const char *peer;
    aa_session session;
    int open;
} aa_tls_writer;

// peer and expected are those of the aa_tls_session call for this ssl. Returns 1,
// or 0 with *w zeroed if the connection is not the expected one. Performs no I/O.
// *expected is copied. ssl, peer and expected->host are borrowed and must outlive
// w. Use one thread, and no other SSL_write on the connection while w is in use.
int aa_tls_writer_init(aa_tls_writer *w, SSL *ssl, const char *peer,
                       const aa_session *expected);

// aa_write with an aa_tls_writer as context. Returns 0 only once all n bytes are
// written, continuing after partial writes. Any other result is final: w refuses
// all later writes.
//
// If the failure came from SSL_write, part of the data may have been sent. The SSL
// is then marked as shut down for sending, so aa_tls_session, a new writer and
// SSL_write refuse it too, and SSL_shutdown sends no close_notify that would make
// the truncated stream look complete. An early reply can still be read. Then close
// the connection and never send the request again automatically.
int aa_tls_write(void *writer, const uint8_t *p, size_t n);
#endif
