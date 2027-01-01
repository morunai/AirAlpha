#ifndef AIRALPHA_TLS_DISCOVER_H
#define AIRALPHA_TLS_DISCOVER_H
#include "negotiation.h"
#include "tls_session.h"
#include "tls_writer.h"

// Sends one /Discover on a verified OpenSSL 3 client connection and receives the
// reply from that same connection. Use it instead of passing SSL_read data to
// aa_receive with a session of your own, which cannot tell where the bytes came from.
//
// There is no session argument. Every call derives the session with aa_tls_session
// from the connection it is about to use, and the negotiation compares it with the
// session of the request. So AA_DISCOVERED can only come from the asked connection.
//
//   aa_negotiation_init
//   aa_tls_discover_start     writes the whole request
//   aa_tls_discover_read      on WANT_* wait for the transport, on MORE call again
//   aa_tls_discover_timeout   when the caller's deadline passes
//   aa_tls_discover_cancel    when the user cancels
//
// THE NAME IS NOT AN IDENTITY. After DISCOVERED, n->receiver_name and
// n->receiver_model are whatever text the peer chose to send. TLS shows only that
// the holder of the certificate for `peer` sent them. Never compare them with `peer`,
// look up trust or a pin by them, or show them as verified. What was authenticated
// is the configured `peer` and the key in n->peer_key.
//
// Reading has no waiting, clock or retry. Check the deadline before every read, also
// after MORE: each call makes at most one SSL_read.
//
// WANT_READ, WANT_WRITE and MORE are not final. Every other status is. Unless it is
// DISCOVERED, n cannot be used for /Ask, the receiver texts are empty, and ssl is
// marked as shut down. aa_tls_session refuses it from then on, because a late reply
// could be taken for the answer to a later request. SSL_shutdown sends nothing. Free
// ssl and do not retry automatically.
typedef enum {
    AA_TLS_DISCOVER_INVALID = 0, // not started, or NULL argument. Nothing was read
    AA_TLS_DISCOVER_WANT_READ,   // wait until the transport is readable
    AA_TLS_DISCOVER_WANT_WRITE,  // wait until it is writable, TLS must answer
    AA_TLS_DISCOVER_MORE,        // incomplete, more may be buffered. Do not wait
    AA_TLS_DISCOVER_DISCOVERED,  // complete reply, n is ready for aa_ask
    AA_TLS_DISCOVER_REFUSED,     // see n->http_status
    AA_TLS_DISCOVER_BAD_REPLY,   // malformed, no name, too large, or surplus bytes
    AA_TLS_DISCOVER_MISMATCH,    // no longer the verified connection of an open
                                 // request. Nothing was read
    AA_TLS_DISCOVER_CLOSED,      // close_notify before the reply was complete
    AA_TLS_DISCOVER_TLS_ERROR,   // truncation, fatal alert, bad record, other TLS
                                 // error. Also, with tls_error 0, a post-handshake
                                 // message that blocked half way: the connection
                                 // cannot be verified then, so it is not waited for
    AA_TLS_DISCOVER_TRANSPORT,   // transport read or write failed, e.g. a reset
    AA_TLS_DISCOVER_TIMEOUT,     // aa_tls_discover_timeout was called
    AA_TLS_DISCOVER_CANCELLED    // aa_tls_discover_cancel was called
} aa_tls_discover_status;

// Read status, tls_error and system_error, treat the rest as private.
typedef struct {
    aa_tls_discover_status status;
    unsigned long tls_error; // ERR code for TLS_ERROR, may be 0. Else 0
    int system_error;        // errno for TRANSPORT, else 0. May be 0 there too
    SSL *ssl;
    const char *peer, *host;
    aa_negotiation *n;
} aa_tls_discover;

// peer and host as for aa_tls_session. n must be freshly initialised. Writes the
// request with aa_tls_write and reads nothing. Returns 1, or 0 with *d zeroed and n
// failed. If 0 comes back after writing began, ssl is marked as shut down. Close the
// connection on any 0.
//
// wait and wait_ctx as for aa_tls_writer_set_wait: wait blocks until the transport is
// ready and enforces the deadline for writing. It must not read from ssl here, or the
// reply is lost. With wait NULL a transport that cannot take the request at once is
// an error, never a partial success.
//
// Refuses a connection on which SSL_pending reports unread data. Data still in the
// transport is not noticed: read earlier replies to their end first.
//
// All pointers but wait_ctx are borrowed until a final status. Until then do not use
// n, read from ssl, or clear or free it elsewhere. Its transport must be
// non-blocking, or SSL_read can block past any deadline. Turns on SSL_MODE_AUTO_RETRY,
// so that WANT_READ always means the transport has no more data.
int aa_tls_discover_start(aa_tls_discover *d, aa_negotiation *n, SSL *ssl,
                          const char *peer, const char *host,
                          aa_tls_wait wait, void *wait_ctx);

// One step. The connection is verified again first, which costs one chain
// verification. After a final status returns that status again and touches nothing.
// Clears this thread's OpenSSL error queue, as SSL_get_error requires.
aa_tls_discover_status aa_tls_discover_read(aa_tls_discover *d);

// Give up without reading, even if an answer has already arrived. An earlier final
// status is kept and returned, including DISCOVERED: use aa_abort on n then.
aa_tls_discover_status aa_tls_discover_timeout(aa_tls_discover *d);
aa_tls_discover_status aa_tls_discover_cancel(aa_tls_discover *d);
#endif
