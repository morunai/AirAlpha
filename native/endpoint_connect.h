#ifndef AIRALPHA_ENDPOINT_CONNECT_H
#define AIRALPHA_ENDPOINT_CONNECT_H
#include "endpoint.h"

// One non-blocking TCP connect to one endpoint the user selected, on an IPv6 interface
// that is already up. Never waits, retries, tries another address, resolves a name or
// changes an interface. There is no clock here: the caller waits and supplies the time.
//
//   aa_connect_start    once
//   aa_connect_step     when the socket is writable or has an error (ready = 1), and with
//                       ready = 0 at e->deadline and whenever the link or table changes
//   aa_connect_cancel   to give up. Harmless at any other time
//
// NOT TRUST. AA_CONNECT_CONNECTED means only that something accepted a connection at the
// selected address. TLS peer checks and consent are still required before any data.
//
// SOCKET OWNERSHIP. While the status is AA_CONNECT_PENDING, c->fd belongs to *c: the
// caller may only wait on it. aa_connect_step gives it away exactly once, by returning
// AA_CONNECT_CONNECTED, and from then on the caller must close it. In every other case
// it is closed here, before the function that ends the attempt returns. Remove it from
// any poll set then, as its number may be reused. Dropping a pending *c leaks it.

enum {
    AA_CONNECT_IDLE = 0,      // never started, so zero *c before the first call
    AA_CONNECT_PENDING = 1,
    AA_CONNECT_CONNECTED = 2,
    // AA_ENDPOINT_* failures, -1 to -7, are returned as they are
    AA_CONNECT_SYSTEM = -20,  // a system call failed or the peer refused, see c->error
    AA_CONNECT_CANCELLED = -21,
    AA_CONNECT_PEER = -22     // connected, but not to the selected address, port and scope
};

// Read only for callers. Do not copy while pending, or the socket has two owners.
typedef struct {
    aa_endpoint *endpoint;       // borrowed while pending. Must stay in place
    aa_endpoint_address address; // what connect was given
    uint8_t instance[64];        // names of the selected peer, encoded as in aa_peer
    uint8_t host[255];
    aa_link link;
    uint64_t deadline;
    int fd;                      // valid only while status is AA_CONNECT_PENDING
    int status;
    int error;                   // errno value, only for AA_CONNECT_SYSTEM
} aa_connect;

// Runs aa_endpoint_use, then starts connecting. peers, link and now are the current ones,
// as for aa_endpoint_use, and are not kept. Returns AA_CONNECT_PENDING, also if the
// system connected at once, or a final failure with no socket left open.
// *c must be zeroed and is good for one attempt: if it is not AA_CONNECT_IDLE this returns
// AA_ENDPOINT_ARGUMENT and changes nothing. Another attempt needs a new user action.
int aa_connect_start(aa_connect *c, aa_endpoint *e, const aa_peers *peers,
                     aa_link link, uint64_t now);

// Runs aa_endpoint_use first, whatever ready is, so expiry, a link change or a changed
// record closes the socket even if it has connected. So does selecting something else
// into the same aa_endpoint, even another instance or host at the same address and port.
// Names are compared as in DNS, ignoring ASCII case, and the peer may be at any index.
// Selecting the same peer again with the same link and deadline changes nothing.
// Only then, and only if ready is nonzero, looks at the result. The system must report
// exactly the selected address, port and scope as the peer, or this is AA_CONNECT_PEER.
// A wrong ready is harmless: an unfinished connect stays AA_CONNECT_PENDING.
//
// For AA_CONNECT_CONNECTED, *fd is a non-blocking, close-on-exec socket now owned by the
// caller, for whom the deadline and link are no longer watched here. Otherwise *fd is -1.
// A failed attempt returns its failure again. One that was never started or has already
// given its socket away returns AA_ENDPOINT_ARGUMENT. A NULL fd ends a pending attempt.
int aa_connect_step(aa_connect *c, const aa_peers *peers, aa_link link, uint64_t now,
                    int ready, int *fd);

// Closes the socket of a pending attempt, which becomes AA_CONNECT_CANCELLED. Does nothing
// in any other state, so never closes a socket already given away. NULL is ignored.
void aa_connect_cancel(aa_connect *c);
#endif
