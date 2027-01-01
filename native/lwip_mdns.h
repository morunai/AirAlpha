#ifndef AIRALPHA_LWIP_MDNS_H
#define AIRALPHA_LWIP_MDNS_H
#include "mdns_input.h"

// Receives mDNS on one lwIP netif and feeds it to one aa_link_search. Receive only: it
// builds and sends no packet. But lwIP itself announces that ff02::fb was joined or left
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
    AA_LWIP_MDNS_MEMORY = -73,   // no free lwIP UDP pcb or MLD group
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
    uint8_t buffer[AA_MAX_PACKET]; // for payloads split over several pbufs
} aa_lwip_mdns;

// Binds port 5353 and joins ff02::fb on netif, for the link that s has now. Answers to
// ff02::fb and to a link-local address of netif are merged while lwIP handles its input.
// now(now_arg) gives the time on the clock of s. It must not call stop or lwIP.
// s and netif must outlive the reception. Returns AA_OK, AA_LWIP_MDNS_*, or the reason of
// aa_link_search_current why no search runs. After a failure nothing is left behind.
int aa_lwip_mdns_start(aa_lwip_mdns *rx, struct netif *netif, aa_link_search *s,
                       uint64_t (*now)(void *), void *now_arg);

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
