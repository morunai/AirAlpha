#ifndef AIRALPHA_TLS_REPLY_H
#define AIRALPHA_TLS_REPLY_H
#include "tls_session.h"
#include "upload_reply.h"

// Reads the reply to one /Upload from a verified OpenSSL 3 client connection into
// an aa_reply. Only calls SSL_read: no waiting, clock, request writes or retry.
//
//   aa_tls_session            -> session
//   aa_tls_reply_open         before the first request byte
//   aa_transfer_send          or aa_reply_begin, write, aa_reply_sent
//   aa_tls_reply_read         on WANT_*, wait for the transport and call again
//   aa_tls_reply_timeout      when the caller's own deadline passes
//
// The status says why reading stopped, reply->outcome says what is known about
// delivery. Always decide by the outcome. Only AA_REPLY_ACKNOWLEDGED and
// AA_REPLY_REJECTED are known results, and nothing here permits an automatic retry.
typedef enum {
    AA_TLS_REPLY_INVALID = 0, // not opened, or NULL argument. Nothing was read
    AA_TLS_REPLY_WANT_READ,   // wait until the transport is readable. Not final
    AA_TLS_REPLY_WANT_WRITE,  // wait until it is writable, TLS must answer. Not final
    AA_TLS_REPLY_FINAL,       // the outcome was settled by the reply itself, or by
                              // other aa_reply calls
    AA_TLS_REPLY_CLOSED,      // the peer's close_notify arrived. The outcome is still
                              // AA_REPLY_UNKNOWN if the reply was incomplete
    AA_TLS_REPLY_TRUNCATED,   // transport ended without close_notify
    AA_TLS_REPLY_TLS_ERROR,   // fatal alert, bad record or other TLS failure
    AA_TLS_REPLY_TRANSPORT,   // transport read or write failed, e.g. a reset
    AA_TLS_REPLY_TIMEOUT      // aa_tls_reply_timeout was called
} aa_tls_reply_status;

// Read status, tls_error and system_error, treat the rest as private.
typedef struct {
    aa_tls_reply_status status;
    unsigned long tls_error; // ERR code for TRUNCATED and TLS_ERROR, else 0
    int system_error;        // errno for TRANSPORT, else 0. May be 0 there too
    SSL *ssl;
    aa_session session;
} aa_tls_reply;

// Runs aa_tls_session again with the same expected peer and requires the same ID
// and key as in session, so a session from another connection is refused. Also
// refuses SSL_OP_IGNORE_UNEXPECTED_EOF, which reports truncation as close_notify.
// Returns 1, or 0 with *t zeroed. Turns on SSL_MODE_AUTO_RETRY, so that WANT_READ
// always means the transport has no more data.
//
// ssl is borrowed until a final status. Until then do not read from it, change its
// options or shutdown state, clear or free it elsewhere. Its transport must be
// non-blocking, or SSL_read can block past any deadline.
int aa_tls_reply_open(aa_tls_reply *t, SSL *ssl, const char *peer, const aa_session *session);

// Reads until the reply is settled, the transport would block, or reading fails.
// Call only when the transport is ready, never in a tight loop. May be called
// while the request is being written, to notice an early rejection.
// Every status except WANT_* is final: reply->outcome is then not AA_REPLY_WAITING,
// and later calls return the same status without touching ssl.
// A reply begun on another session becomes AA_REPLY_UNKNOWN.
// Clears this thread's OpenSSL error queue, as SSL_get_error requires.
// After TRUNCATED, TLS_ERROR or TRANSPORT only free ssl, do not SSL_shutdown it.
aa_tls_reply_status aa_tls_reply_read(aa_tls_reply *t, aa_reply *reply);

// Ends an unsettled reply as AA_REPLY_UNKNOWN without reading. Keeps an earlier
// final status or settled outcome. The connection must not be used again.
aa_tls_reply_status aa_tls_reply_timeout(aa_tls_reply *t, aa_reply *reply);
#endif
