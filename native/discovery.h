#ifndef AIRALPHA_DISCOVERY_H
#define AIRALPHA_DISCOVERY_H
#include <stdint.h>
#include <stddef.h>

// DNS-SD messages for _airdrop._tcp.local. Codec only: no sockets, clock or
// allocation. The caller owns transport, source checks and the IPv6 scope.
// Everything decoded is unauthenticated. Never treat a peer as a verified person.
enum {
    AA_MAX_PEERS = 16,
    AA_MAX_PACKET = 9000, // RFC 6762 section 17
    AA_MAX_QUERY = 512    // enough for every query below
};

typedef struct {
    uint8_t instance[64]; // length byte, then raw label. Not NUL terminated
    uint8_t host[255];    // uncompressed DNS name, valid when port != 0
    uint8_t ipv6[16];     // fe80::/10 only, valid when has_ipv6
    uint16_t port;        // 0 until SRV is known
    uint32_t flags;       // TXT "flags", valid when has_flags
    uint8_t has_ipv6, has_flags;
} aa_peer;

// Zero this at the start of each bounded search. TTLs are not tracked, so do not
// keep entries beyond that search. Removal shifts indices. An instance is often a random ID
// and no name to show: lwip_discover.h asks for one.
typedef struct {
    aa_peer peer[AA_MAX_PEERS];
    size_t count;
} aa_peers;

// Return bytes written, or 0 if the buffer is too small or nothing is needed.
// unicast sets the QU bit. Transaction ID is always 0, as for multicast DNS.
size_t aa_query_browse(uint8_t *out, size_t cap, int unicast);   // PTR
// Next lookup for one peer: SRV + TXT, then AAAA, then 0 once connectable.
size_t aa_query_resolve(uint8_t *out, size_t cap, const aa_peer *peer, int unicast);

enum {
    AA_MALFORMED = -1, // table unchanged
    AA_OK = 0,
    AA_IGNORED = 1,    // query, other opcode or error response. Table unchanged
    AA_FULL = 2        // applied, but at least one new peer did not fit
};
// Merge one UDP payload. Only PTR adds a peer. TTL 0 withdraws the record.
int aa_response(aa_peers *peers, const uint8_t *packet, size_t length);
#endif
