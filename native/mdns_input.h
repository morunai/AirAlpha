#ifndef AIRALPHA_MDNS_INPUT_H
#define AIRALPHA_MDNS_INPUT_H
#include "link_search.h"

// Takes one UDP datagram that a userspace IPv6 stack has already decoded, applies the
// rules of mdns_rx.h to its metadata and feeds its payload to aa_link_search_response.
// For use where no kernel socket, and so no msghdr, exists. Offline: no sockets, clock,
// allocation or system headers.
//
// NOT AUTHENTICATION. Anyone on the link can send from port 5353 with any fe80::/10
// source. AA_OK proves no device, person or DNS record, and never replaces TLS peer checks.
//
// NOT CHECKED, as it cannot be seen here. A kernel does this before recvmsg, so the
// decoder must, and must drop the datagram otherwise:
// - the IPv6 payload and UDP lengths fit the captured frame and agree with length
// - the UDP checksum is present and correct
// - fragments are completely reassembled, and extension headers were understood
// - the payload is from the same datagram as the addresses and ports

enum {
    // AA_MALFORMED, AA_OK, AA_IGNORED, AA_FULL and the AA_LINK_* results of
    // aa_link_search_response are returned as they are
    AA_MDNS_INPUT_ARGUMENT = -60,   // NULL, zero link scope, or local not fe80::/10
    AA_MDNS_INPUT_LENGTH = -61,     // shorter than a DNS header or over AA_MAX_PACKET
    AA_MDNS_INPUT_SOURCE = -62,     // not fe80::/10 and port 5353
    AA_MDNS_INPUT_INTERFACE = -63,  // arrived on another interface than link.scope_id
    AA_MDNS_INPUT_DESTINATION = -64 // not ff02::fb or local, or not port 5353
};

// Addresses are in network order, ports in host order. Zero the struct first: a field
// left out is then refused, except local.
typedef struct {
    const uint8_t *payload; // the DNS message, only read during the call
    size_t length;          // its full size
    uint8_t source[16], destination[16]; // from the IPv6 header
    uint16_t source_port, destination_port;
    uint32_t interface;     // where this datagram really arrived, not copied from link.
                            // It is also the scope of the link-local source
    const uint8_t *local;   // one own fe80::/10 address (16 bytes) on link, to accept
                            // unicast answers to it, or NULL to accept multicast only
    aa_link link;           // captured from s->link when reception on this link began.
                            // Keep it with queued datagrams. NOT s->link at the time of
                            // the call, which would defeat the check for stale ones
} aa_mdns_input;

// Any result but AA_OK and AA_FULL means that nothing was merged. AA_MDNS_INPUT_*
// leaves *s as it was: neither time nor expiry is noted. After that AA_LINK_* comes
// before any look at the payload. now is the time of this call, on the clock of s.
int aa_mdns_input_feed(aa_link_search *s, const aa_mdns_input *in, uint64_t now);
#endif
