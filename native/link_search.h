#ifndef AIRALPHA_LINK_SEARCH_H
#define AIRALPHA_LINK_SEARCH_H
#include "endpoint.h"

// Owns one discovery table for as long as one link and one bounded search last. Offline:
// no radio, sockets, clock or allocation. The caller reports link events, supplies the
// time and brings received payloads here instead of calling aa_response itself.
//
// Every accepted up or rejoin empties the table and takes a generation never used before
// by this owner. So an interface index may be reused without reviving old peers, late
// packets or endpoints selected earlier.
//
// NOT TRUST. Scope and generation only tell which link lifetime a payload belongs to.
// Names and addresses in the table stay unauthenticated, also if they return unchanged.
//
// now and deadline are absolute times of one monotonic clock, in any one unit.

enum {
    // AA_MALFORMED, AA_OK, AA_IGNORED and AA_FULL from aa_response are returned as they are
    AA_LINK_ARGUMENT = -40,  // bad argument, or up while a search is running
    AA_LINK_DOWN = -41,      // never up, or lost
    AA_LINK_EXPIRED = -42,   // now >= deadline
    AA_LINK_CLOCK = -43,     // the clock went back
    AA_LINK_STALE = -44,     // not the current interface or generation. Nothing changed
    AA_LINK_EXHAUSTED = -45  // every generation was used. Final
};

// Read only for callers. Zero it once, before the first call, and never again: that would
// repeat generations. Do not copy it. Use one owner for everything that is compared with
// its links, as two owners issue the same generations.
typedef struct {
    aa_peers peers;      // empty unless a search is running
    aa_link link;        // zero unless a search is running
    uint64_t generation; // last one issued
    uint64_t deadline, seen; // seen is the latest time given
    int status;          // why the last search ended
} aa_link_search;

// The interface came up: start a search. Refused while one is running, as an event was
// then missed. After expiry it starts the next search on a link that stayed up.
// On AA_OK the new link is s->link. Any failure ends the running search too.
int aa_link_search_up(aa_link_search *s, uint32_t scope_id, uint64_t now, uint64_t deadline);

// As up, but replaces a running search. For an interface that left and joined again or
// was replaced, with the same or another index.
int aa_link_search_rejoin(aa_link_search *s, uint32_t scope_id, uint64_t now, uint64_t deadline);

// The interface went down: end the search. Needs no time, so loss cannot be refused
// because of the clock. AA_LINK_STALE if no search is running on scope_id. A late event
// for a reused index ends the new search, as an index alone cannot tell them apart.
int aa_link_search_down(aa_link_search *s, uint32_t scope_id);

// Merge one UDP payload. from.scope_id is the interface it arrived on, from the receive
// metadata. from.generation is the one current when its socket was opened, NOT the one
// current now: s->link here would defeat the check. now is the time of this call.
// Nothing in the packet is read unless the search is running and from is its link.
int aa_link_search_response(aa_link_search *s, aa_link from, uint64_t now,
                            const uint8_t *packet, size_t length);

// The address of an AWDL peer, made from its MAC address as AWDL does.
static inline void aa_link_address(uint8_t ipv6[16], const uint8_t mac[6]) {
    for (int i = 0; i < 16; ++i) ipv6[i] = 0;
    ipv6[0] = 0xfe; ipv6[1] = 0x80; ipv6[8] = mac[0] ^ 2; ipv6[9] = mac[1]; ipv6[10] = mac[2];
    ipv6[11] = 0xff; ipv6[12] = 0xfe; ipv6[13] = mac[3]; ipv6[14] = mac[4]; ipv6[15] = mac[5];
}

// Adds a direct peer, see endpoint.h. Only for a MAC address that the AWDL node of this link
// has reported as up and not as down since. from and now are as above. AA_OK, also if it is
// there already, AA_FULL, or AA_LINK_*. Nothing is added then.
int aa_link_search_direct(aa_link_search *s, aa_link from, uint64_t now, const uint8_t mac[6]);

// Removes the direct peer, and if the peer was lost also every DNS-SD row with its address,
// as nobody is there any more. Needs no time. Does nothing if from is not the current link.
void aa_link_search_forget(aa_link_search *s, aa_link from, const uint8_t mac[6], int lost);

// Call before every aa_endpoint_select, aa_endpoint_use, aa_connect_start and
// aa_connect_step, and pass on both results, also after a failure: then the table is
// empty and the link zero, which makes those calls fail. Only for AA_OK is there a
// search. *peers points into *s, so it changes with the next call here. An endpoint
// deadline after s->deadline is useless, as the link ends at s->deadline.
int aa_link_search_current(aa_link_search *s, uint64_t now,
                           const aa_peers **peers, aa_link *link);
#endif
