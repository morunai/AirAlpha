#ifndef AIRALPHA_TLS_WRITER_H
#define AIRALPHA_TLS_WRITER_H
#include "tls_session.h"
#include "upload.h"

// An aa_write sink for one verified OpenSSL 3 client connection.
//
//   aa_session s;     aa_tls_session(ssl, peer, host, &s) after the handshake
//   aa_tls_writer w;  aa_tls_writer_init(&w, ssl, peer, &s)
//   aa_tls_photo_send(&t, &w, pseudonym, push_token)   from tls_photo.h
//
// Never pass a writer to aa_photo_transfer_send directly. That function cannot tell
// whether the sink belongs to the session the consent came from.
//
// Every write first runs aa_tls_session again and compares id, key, TLS version
// and auth with the pinned session. Another SSL, a new handshake in the same SSL,
// a shut down or failed connection, or a certificate that no longer verifies, for
// example because it expired, is refused before any byte is written.
// This costs one chain verification per write.
//
// BLOCKING BIO, the default. The write BIO must block until it has taken all bytes
// or failed. WANT_READ and WANT_WRITE are terminal errors, there is no wait or
// retry. On a socket that means:
//   leave it in blocking mode
//   a send timeout (SO_SNDTIMEO) ends the transfer. Without one a stalled peer
//   blocks aa_tls_write forever, there is no deadline here
//   a signal handler without SA_RESTART can also end it
//   ignore SIGPIPE, or a closed peer may kill the process
//
// NON-BLOCKING BIO, as tls_reply.h requires. Set a wait callback with
// aa_tls_writer_set_wait. SIGPIPE must be ignored here too.
//
// Success means that the BIO took the bytes, not that the peer received them.
// Writes do not read, so a close or alert from the peer is noticed only after the
// caller has read it from the SSL, or when the BIO reports an error.

// Called when the transport cannot go on: blocks until it is writable, or readable
// if writable is 0. Returns 0 when it is ready, anything else to give up.
//
// The deadline is enforced here and nowhere else. Use an absolute one for the whole
// transfer and return nonzero once it has passed: a peer that takes a few bytes at
// a time causes many calls. Never return 0 without readiness, or the write spins.
//
// May read an early reply from the SSL, for example with aa_tls_reply_read. Must not
// write to it, shut it down, clear it or free it, nor touch the writer or the data
// being written.
typedef int (*aa_tls_wait)(void *ctx, int writable);

// Called at the start of every aa_tls_write with data, also when the transport never
// blocks and the wait callback is thus never called. Must not block. Returns 0 to go
// on, anything else to give up. Same rules on the SSL as for aa_tls_wait.
typedef int (*aa_tls_check)(void *ctx);

typedef struct {
    // Private to this library. All zero is refused by aa_tls_write.
    SSL *ssl;
    const char *peer;
    aa_session session;
    int open;
    aa_tls_wait wait;
    void *wait_ctx;
    aa_tls_check check;
    void *check_ctx;
} aa_tls_writer;

// peer and expected are those of the aa_tls_session call for this ssl. Returns 1,
// or 0 with *w zeroed if the connection is not the expected one. Performs no I/O.
// *expected is copied. ssl, peer and expected->host are borrowed and must outlive
// w. Use one thread, and no other SSL_write on the connection while w is in use.
int aa_tls_writer_init(aa_tls_writer *w, SSL *ssl, const char *peer,
                       const aa_session *expected);

// Sets the wait callback, or with NULL goes back to the default. Call it after init
// and between writes. ctx is borrowed. Returns 1, or 0 if w refuses writes anyway.
//
// After each wait that reports readiness the connection is verified again like
// before a write, and the same pending SSL write continues with the same buffer. No
// data is sent twice. Giving up, a connection that is no longer the expected one and
// any other SSL error are final, see aa_tls_write.
// While a callback is set, aa_tls_write clears this thread's OpenSSL error queue, as
// SSL_get_error requires.
int aa_tls_writer_set_wait(aa_tls_writer *w, aa_tls_wait wait, void *ctx);

// Sets the check callback, or with NULL removes it. Otherwise like
// aa_tls_writer_set_wait. Only the gaps between aa_tls_write calls are covered: one
// call with much data is not interrupted by it. The connection is verified after the
// check, so the check cannot move the write to another one.
//
// Giving up writes no byte of that call, is final, and marks the SSL as shut down for
// sending like a failed wait, because earlier calls may have written part of a request.
int aa_tls_writer_set_check(aa_tls_writer *w, aa_tls_check check, void *ctx);

// aa_write with an aa_tls_writer as context. Returns 0 only once all n bytes are
// written, continuing after partial writes. Any other result is final: w refuses
// all later writes.
//
// If the failure came from SSL_write, a wait or a check, part of the request may have been
// sent. The SSL
// is then marked as shut down for sending, so aa_tls_session, a new writer and
// SSL_write refuse it too, and SSL_shutdown sends no close_notify that would make
// the truncated stream look complete. An early reply can still be read. Then close
// the connection and never send the request again automatically.
int aa_tls_write(void *writer, const uint8_t *p, size_t n);
#endif
