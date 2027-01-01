#ifndef AIRALPHA_ENDPOINT_H
#define AIRALPHA_ENDPOINT_H
#include "discovery.h"

// Pins one discovered peer, chosen once, to one link and one deadline. Offline: no
// sockets, clock or allocation.
//
// NOT TRUST. Everything here comes from unauthenticated DNS-SD. AA_ENDPOINT_OK means
// only that the current table still says what it said at selection. It says nothing
// about who answers at that address, and never replaces TLS peer checks or consent.
//
// NOT DETECTED: a peer withdrawn and added again unchanged between two checks, and
// another instance that advertises the same address and port. TXT flags are only a
// hint: peer.flags keeps the value from selection and later changes are ignored.

typedef struct {
    uint32_t scope_id;   // IPv6 interface index, nonzero
    uint64_t generation; // nonzero. The caller must change it, never reusing a value,
                         // whenever the interface goes down, rejoins or is replaced
} aa_link;

// A DIRECT PEER is not from DNS-SD: an AWDL peer that the node has heard on this link, at the
// address made from its MAC address and AirDrop's usual port. Its row has no instance, host,
// port or flags, which no DNS-SD row can look like, and no packet can change it. It does not
// say that the peer is a receiver. Only aa_link_search_direct adds one. An endpoint for it
// fails as GONE once the row is removed, because the peer was lost.
//
// SHORT LOSS. aa_link_search_keep delays that removal for the selected peer, whichever way it
// was found. An endpoint then needs no second selection and may be used for a further
// connection, until the first failure of aa_endpoint_use, which stays final.
enum { AA_ENDPOINT_DIRECT_PORT = 8770 };
static inline int aa_endpoint_is_direct(const aa_peer *p) {
    return !p->instance[0] && !p->host[0] && !p->port && p->has_ipv6;
}

enum {
    AA_ENDPOINT_OK = 0,
    AA_ENDPOINT_ARGUMENT = -1,  // bad argument, never selected, or the clock went back
    AA_ENDPOINT_INCOMPLETE = -2,// selection only: no usable host, port or fe80::/10 address
    AA_ENDPOINT_EXPIRED = -3,   // now >= deadline
    AA_ENDPOINT_LINK = -4,      // scope or generation differs
    AA_ENDPOINT_GONE = -5,      // instance no longer in the table
    AA_ENDPOINT_CHANGED = -6,   // host, port or address differs or was withdrawn
    AA_ENDPOINT_AMBIGUOUS = -7  // several rows have this instance name
};

// Read only for callers. aa_endpoint_is_direct(&e->peer) tells how it was found. Holds no
// pointers, so the table may change or go away.
// Keep one object: a copy does not learn that the original has failed.
typedef struct {
    aa_peer peer;
    aa_link link;
    uint64_t deadline, seen; // seen is the latest time given
    int status;
} aa_endpoint;

// What to connect to. port is in host byte order.
typedef struct {
    uint8_t ipv6[16];
    uint32_t scope_id;
    uint16_t port;
} aa_endpoint_address;

// Copies peers->peer[index]. index counts in the table as it is now, so do not use one
// remembered from before a later aa_response: select when the rows are shown instead.
// link must be the one the table was received on. This cannot be checked here.
// now and deadline are absolute times of one monotonic clock, in any one unit. DNS
// TTLs are not available here, so the deadline is the caller's choice entirely.
// Overwrites *e. After a failure it holds only the status and can never be used.
int aa_endpoint_select(aa_endpoint *e, const aa_peers *peers, size_t index,
                       aa_link link, uint64_t now, uint64_t deadline);

// Call immediately before every connect, with the current table, link and time. Finds
// the peer by instance name (ASCII case-insensitive, as in DNS), or a direct one by its
// address, at any index. Fills
// *out only for AA_ENDPOINT_OK and zeroes it otherwise. Any failure is final for e, even
// if the old record returns: the user has to select again.
int aa_endpoint_use(aa_endpoint *e, const aa_peers *peers, aa_link link,
                    uint64_t now, aa_endpoint_address *out);
#endif
