#ifndef AIRALPHA_MDNS_RX_H
#define AIRALPHA_MDNS_RX_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/socket.h>

// Checks what recvmsg reported about one datagram on an IPv6 UDP socket, before its
// payload goes to aa_link_search_response. Offline: no socket calls, clock or allocation.
//
// NOT AUTHENTICATION. The metadata is what the kernel says about delivery: which
// interface, which addresses. Anyone on that link can send from port 5353 with any
// fe80::/10 source. AA_MDNS_RX_OK therefore proves no device, person or DNS record. The
// source need not be the address advertised inside, and never replaces TLS peer checks.
//
// The payload is not read, so it may still be a query or malformed: aa_response decides.
// The hop limit is not checked either.
//
// Before every recvmsg the caller sets msg_namelen, msg_controllen and iov_len again, as
// the call changes the first two. IPV6_RECVPKTINFO must be on before the socket is bound.
// The one iovec should hold AA_MAX_PACKET bytes.

enum {
    AA_MDNS_RX_OK = 0,
    AA_MDNS_RX_ARGUMENT = -50,    // bad argument, recvmsg failed, or not exactly one iovec
    AA_MDNS_RX_TRUNCATED = -51,   // payload or control data was cut off
    AA_MDNS_RX_LENGTH = -52,      // shorter than a DNS header or over AA_MAX_PACKET
    AA_MDNS_RX_SOURCE = -53,      // not fe80::/10, port 5353 and the expected scope
    AA_MDNS_RX_CONTROL = -54,     // malformed control data, or not exactly one IPV6_PKTINFO
    AA_MDNS_RX_INTERFACE = -55,   // arrived on another interface
    AA_MDNS_RX_DESTINATION = -56, // neither ff02::fb nor local
    AA_MDNS_RX_FLAGS = -57        // out-of-band data or an error queue entry
};

typedef struct {
    const uint8_t *payload; // borrowed from the iovec: valid until that buffer changes
    size_t length;
    uint8_t source[16];     // unauthenticated, for information only
    uint32_t scope_id;      // ingress interface, as confirmed by IPV6_PKTINFO
    uint8_t multicast;      // 1 if sent to ff02::fb, 0 if sent to local
} aa_mdns_rx;

// received is the return value of recvmsg, m the msghdr it filled in. ifindex is the
// interface of the current link, nonzero. local is one own fe80::/10 address on it, in
// network order, to accept unicast answers to it, or NULL to accept multicast only.
// Everything but AA_MDNS_RX_OK means drop the datagram. *out is then zero.
//
// To build the aa_link for aa_link_search_response, add to scope_id the generation kept
// since the socket was opened. It is not known here: an index can be reused.
int aa_mdns_rx_check(aa_mdns_rx *out, const struct msghdr *m, ssize_t received,
                     uint32_t ifindex, const uint8_t local[16]);
#endif
