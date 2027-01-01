#ifndef AIRALPHA_LWIP_MDNS_H
#define AIRALPHA_LWIP_MDNS_H
#include "mdns_input.h"

// Receives mDNS on one lwIP netif and feeds it to one aa_link_search. Sends questions, and
// those only in aa_lwip_mdns_query. But lwIP itself announces that ff02::fb was joined or left
// (MLD), through the output function of the netif, during start and stop and from its timers.
//
// SINGLE OWNER. Only the thread that owns lwIP may use this, the search and the netif.
//
// SCOPE. The search must have been started with scope_id = netif_get_index(netif), which is
// not the kernel's interface index. Endpoints from it are for lwIP, never kernel sockets.
//
// NOT AUTHENTICATION, as mdns_input.h explains.
//
// Life of one link: aa_link_search_up, start, ..., stop, aa_link_search_down. After any
// new up or rejoin, stop and start again: until then everything is refused as stale.

enum {
    AA_LWIP_MDNS_ARGUMENT = -70, // NULL, netif not added to lwIP, or already started
    AA_LWIP_MDNS_SCOPE = -71,    // the search runs on another interface than netif
    AA_LWIP_MDNS_PORT = -72,     // port 5353 is in use in lwIP, even if on another netif
    AA_LWIP_MDNS_MEMORY = -73,   // no free lwIP UDP pcb or MLD group, or no room to send
    AA_LWIP_MDNS_UDP = -74,      // UDP length wrong, or no checksum, which IPv6 requires
    AA_LWIP_MDNS_ZONE = -75      // an address is not of the zone of the ingress interface
};

struct netif;
struct udp_pcb;

// Zero it once before the first start. lwIP points to it while started: do not move, copy
// or free it then. Only result is for callers.
typedef struct {
    int result;             // for the latest datagram: AA_LWIP_MDNS_UDP or _ZONE, or what
                            // aa_mdns_input_feed returned. AA_OK if there was none
    struct udp_pcb *pcb;    // NULL unless started
    struct netif *netif;
    aa_link_search *search;
    aa_link link;           // captured by start
    uint64_t (*now)(void *);
    void *now_arg;
    uint64_t next_query;    // for callers too: when to call aa_lwip_mdns_query again
    uint64_t last_query, interval;
    size_t unresolved;      // rows that lacked a record at the latest call
    uint8_t buffer[AA_MAX_PACKET]; // for payloads split over several pbufs
} aa_lwip_mdns;

// Binds port 5353 and joins ff02::fb on netif, for the link that s has now. Answers to
// ff02::fb and to a link-local address of netif are merged while lwIP handles its input.
// now(now_arg) gives the time on the clock of s. It must not call stop or lwIP.
// s and netif must outlive the reception. Returns AA_OK, AA_LWIP_MDNS_*, or the reason of
// aa_link_search_current why no search runs. After a failure nothing is left behind.
int aa_lwip_mdns_start(aa_lwip_mdns *rx, struct netif *netif, aa_link_search *s,
                       uint64_t (*now)(void *), void *now_arg);

// Asks for AirDrop receivers, and for what is missing in the rows found, all to ff02::fb on
// netif and from port 5353. Call it after input was handled and at rx->next_query: it sends
// only if that is due, otherwise it returns AA_OK. The first round is due at once, the next
// ones after 1, 2, 4 and then every 8 s, until the search ends. A new incomplete row, or again
// nonzero (somebody new is on the link), starts this over, but never within 1 s of the last
// round. At most 1 + AA_MAX_PEERS packets a round. second is one second on the clock of now.
//
// Sends nothing and returns why if the search has ended (AA_LINK_*), runs on another link than
// at start (AA_LINK_STALE), or netif or its link is down (AA_LINK_DOWN).
// AA_LWIP_MDNS_MEMORY if lwIP did not take all packets of a round. They are not repeated
// before the next one. Not from an lwIP callback.
int aa_lwip_mdns_query(aa_lwip_mdns *rx, uint64_t second, int again);

// Frees the port and leaves the group. No datagram is merged afterwards. Does not touch the
// search. May be repeated. Call it before netif_remove, and not while lwIP handles input.
void aa_lwip_mdns_stop(aa_lwip_mdns *rx);

// The checks that lwIP leaves out, then aa_mdns_input_feed. Without lwIP, so that it can be
// tested alone. *in is complete except for the ports, which are taken from udp, the 8 byte
// UDP header. lwIP has verified the checksum only if the sender supplied one.
static inline int aa_lwip_mdns_feed(aa_link_search *s, aa_mdns_input *in, const uint8_t *udp,
                                    uint32_t source_zone, uint32_t destination_zone,
                                    uint64_t now) {
    size_t length = (size_t)udp[4] << 8 | udp[5];
    if (length < 8 || length - 8 != in->length || !(udp[6] | udp[7])) return AA_LWIP_MDNS_UDP;
    if (source_zone != in->interface || destination_zone != in->interface)
        return AA_LWIP_MDNS_ZONE;
    in->source_port = (uint16_t)(udp[0] << 8 | udp[1]);
    in->destination_port = (uint16_t)(udp[2] << 8 | udp[3]);
    return aa_mdns_input_feed(s, in, now);
}
#endif
