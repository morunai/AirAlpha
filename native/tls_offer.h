#ifndef AIRALPHA_TLS_OFFER_H
#define AIRALPHA_TLS_OFFER_H
#include "photo_transfer.h"
#include "tls_session.h"

// Receives the reply to one /Ask from the verified OpenSSL 3 client connection it
// was sent on. Use it instead of passing SSL_read data to aa_photo_transfer_receive
// with a session of your own, which cannot tell where the bytes came from.
//
// There is no session argument. Every call derives the session with aa_tls_session
// from the connection it is about to read, and aa_photo_transfer compares that with
// the session of the ask. So consent can only come from the asked connection.
//
//   aa_photo_transfer_ask   -> write all of it, e.g. with aa_tls_write
//   aa_tls_offer_open       once the whole request is written
//   aa_tls_offer_read       on WANT_* wait for the transport, on MORE call again
//   aa_tls_offer_cancel     when the caller's deadline passes or the user cancels
//   aa_tls_photo_send       only after AA_TLS_OFFER_ACCEPTED
//
// No waiting, clock or retry. Check the deadline before every read, also after
// MORE: each call makes at most one SSL_read, so a peer that keeps sending cannot
// hold the caller past it.
//
// WANT_READ, WANT_WRITE and MORE are not final. Every other status is. Unless it is
// ACCEPTED, t is then used up, its RAM is released, and ssl is marked as shut down.
// aa_tls_session refuses it from then on, because a late reply could be taken for
// the answer to a later ask. SSL_shutdown sends nothing. Free ssl and do not retry
// automatically.
typedef enum {
    AA_TLS_OFFER_INVALID = 0, // not opened, or NULL argument. Nothing was read
    AA_TLS_OFFER_WANT_READ,   // wait until the transport is readable
    AA_TLS_OFFER_WANT_WRITE,  // wait until it is writable, TLS must answer
    AA_TLS_OFFER_MORE,        // reply incomplete, more may be buffered. Do not wait
    AA_TLS_OFFER_ACCEPTED,    // t holds consent for this connection
    AA_TLS_OFFER_REFUSED,     // see t->negotiation.http_status
    AA_TLS_OFFER_BAD_REPLY,   // malformed, too large, or followed by surplus bytes
    AA_TLS_OFFER_MISMATCH,    // no longer the verified connection of an open ask.
                              // Nothing was read
    AA_TLS_OFFER_CLOSED,      // close_notify before the reply was complete
    AA_TLS_OFFER_TLS_ERROR,   // truncation, fatal alert, bad record, other TLS error.
                              // Also, with tls_error 0, a post-handshake message that
                              // blocked half way: the connection cannot be verified
                              // in that state, so this is not waited for
    AA_TLS_OFFER_TRANSPORT,   // transport read or write failed, e.g. a reset
    AA_TLS_OFFER_CANCELLED    // aa_tls_offer_cancel was called
} aa_tls_offer_status;

// Read status, tls_error and system_error, treat the rest as private.
typedef struct {
    aa_tls_offer_status status;
    unsigned long tls_error; // ERR code for TLS_ERROR, may be 0. Else 0
    int system_error;        // errno for TRANSPORT, else 0. May be 0 there too
    SSL *ssl;
    const char *peer, *host;
    aa_photo_transfer *t;
} aa_tls_offer;

// peer and host as for aa_tls_session. t must have an open ask, made with the
// session of this same connection. Performs no I/O. Returns 1, or 0 with *o zeroed
// and t used up. A failed open does not touch ssl, which may be the wrong one: also
// close the connection that the ask was written to.
//
// All pointers are borrowed until a final status. Until then do not use t, read from
// ssl, or clear or free it elsewhere. Its transport must be non-blocking, or
// SSL_read can block past any deadline. Turns on SSL_MODE_AUTO_RETRY, so that
// WANT_READ always means the transport has no more data.
int aa_tls_offer_open(aa_tls_offer *o, aa_photo_transfer *t, SSL *ssl,
                      const char *peer, const char *host);

// One step. The connection is verified again first, which costs one chain
// verification. After a final status returns that status again and touches nothing.
// Clears this thread's OpenSSL error queue, as SSL_get_error requires.
aa_tls_offer_status aa_tls_offer_read(aa_tls_offer *o);

// Gives up without reading, even if an answer has already arrived. Keeps an earlier
// final status. In particular it returns ACCEPTED, and the consent stays, if that
// was already reported: o has let go of t, so use aa_photo_transfer_abort then.
aa_tls_offer_status aa_tls_offer_cancel(aa_tls_offer *o);
#endif
