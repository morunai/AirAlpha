#ifndef AIRALPHA_ENDPOINT_TLS_H
#define AIRALPHA_ENDPOINT_TLS_H
#include "endpoint_connect.h"
#include "tls_client.h"

// One TCP connect and one verified TLS handshake to one endpoint the user selected.
// Joins aa_connect_* and aa_tls_client_*, and keeps watching the selection until the
// handshake is done. Never waits, retries or tries another address. No clock here.
//
//   aa_endpoint_tls_start    once
//   aa_endpoint_tls_step     when t->fd is ready as the status asks, or has an error
//                            (ready = 1), and with ready = 0 at e->deadline and whenever
//                            the link or table changes
//   aa_endpoint_tls_cancel   to give up. Harmless at any other time
//   aa_tls_session           still required after READY, before any request
//
// TRUST comes only from trusted_peer and pem. They must be configured separately from
// discovery: never fill trusted_peer from an aa_peer, an aa_endpoint or a receiver's
// displayed name. No discovered name is ever used for TLS here. AA_TLS_ANYONE gives up
// this trust, and pem is the sender's own identity then, see tls_session.h.
//
// OWNERSHIP. While the status is WANT_*, the socket and the SSL belong to *t: the caller
// may only wait on t->fd. READY gives both away, exactly once. In every other case the
// SSL is freed and then the socket closed, once each, before the function that ends the
// attempt returns. Remove t->fd from any poll set then. Dropping a pending *t leaks them.

enum {
    AA_ENDPOINT_TLS_IDLE = 0,       // never started, so zero *t before the first call
    AA_ENDPOINT_TLS_WANT_READ = 1,  // wait until t->fd is readable
    AA_ENDPOINT_TLS_WANT_WRITE = 2, // wait until it is writable. Also while connecting
    AA_ENDPOINT_TLS_READY = 3,      // verified, and given to the caller
    // AA_ENDPOINT_* and negative AA_CONNECT_* failures are returned as they are
    AA_ENDPOINT_TLS_SETUP = -30,    // aa_tls_client_new failed: bad trusted_peer or pem,
                                    // unusable socket or no memory
    AA_ENDPOINT_TLS_FAILED = -31    // the handshake or its verification failed
};

// Read only for callers, who need only fd, status and error. Do not copy while pending.
typedef struct {
    aa_connect tcp;
    aa_endpoint *endpoint;           // borrowed while pending. Must stay in place
    aa_endpoint pin;                 // the selection as it was at the start
    const char *trusted_peer, *pem;  // borrowed while pending
    size_t pem_size;
    SSL *ssl;                        // NULL while connecting
    int fd;                          // valid only while status is WANT_*
    int status;
    int error;                       // errno value, only for AA_CONNECT_SYSTEM
} aa_endpoint_tls;

// What READY gives to the caller: aa_tls_client_free(ssl) first, then close(fd).
typedef struct {
    SSL *ssl;
    int fd;
} aa_endpoint_tls_connection;

// trusted_peer, pem and pem_size are as for aa_tls_client_new and all required, except
// that pem may be NULL with size 0 for AA_TLS_ANYONE. Both
// must stay unchanged until the attempt ends. NULL or empty ones are
// AA_ENDPOINT_ARGUMENT before any socket is opened, other bad ones AA_ENDPOINT_TLS_SETUP
// once connected. The rest is as for aa_connect_start.
// Returns AA_ENDPOINT_TLS_WANT_WRITE, or a final failure with nothing left open.
// *t must be zeroed and is good for one attempt: if it is not AA_ENDPOINT_TLS_IDLE this
// returns AA_ENDPOINT_ARGUMENT and changes nothing.
int aa_endpoint_tls_start(aa_endpoint_tls *t, aa_endpoint *e, const aa_peers *peers,
                          aa_link link, uint64_t now, const char *trusted_peer,
                          const char *pem, size_t pem_size);

// Every step first checks, whatever ready is, that the deadline has not passed, the link
// is the same, the current table still has the selected peer unchanged, and *endpoint
// still holds the same selection, see aa_connect_step. Any failure ends the attempt. Only
// then, and only if ready is nonzero, does one step of the connect or the handshake.
// The address the socket is connected to is compared once, when the connect completes.
//
// Only AA_ENDPOINT_TLS_READY fills *out. Otherwise it is {NULL, -1}. From then on the
// deadline and the selection are no longer watched here. A failed attempt returns its
// failure again. One that was never started or is already READY returns
// AA_ENDPOINT_ARGUMENT. A NULL out ends a pending attempt.
// Ignore SIGPIPE, or a closed peer may kill the process.
int aa_endpoint_tls_step(aa_endpoint_tls *t, const aa_peers *peers, aa_link link,
                         uint64_t now, int ready, aa_endpoint_tls_connection *out);

// Ends a pending attempt, which becomes AA_CONNECT_CANCELLED. Sends nothing. Does
// nothing in any other state, so never touches what was given away. NULL is ignored.
void aa_endpoint_tls_cancel(aa_endpoint_tls *t);
#endif
