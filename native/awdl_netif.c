#include "awdl_netif.h"
#include "lwip/ip6.h"
#include "lwip/ip6_addr.h"
#include "lwip/pbuf.h"
#include <string.h>

#if LWIP_IPV4 || !LWIP_IPV6_SCOPES || IPV6_CUSTOM_SCOPES || !NO_SYS
#error "needs the single-threaded, IPv6-only, scoped lwIP of lwip_port/lwipopts.h"
#endif
_Static_assert((int)AA_AWDL_NETIF_MTU <= (int)AA_AWDL_PACKET_MAX, "MTU");

// The MAC address for an on-link IPv6 address. 0 if it has none.
static int mac_of(const void *ip, uint8_t mac[6]) {
    uint8_t a[16];
    memcpy(a, ip, sizeof a); // network order
    if (a[0] == 0xff) {
        mac[0] = mac[1] = 0x33;
        memcpy(mac + 2, a + 12, 4);
        return 1;
    }
    static const uint8_t prefix[8] = {0xfe, 0x80};
    if (memcmp(a, prefix, sizeof prefix) || a[11] != 0xff || a[12] != 0xfe) return 0;
    mac[0] = a[8] ^ 2;
    memcpy(mac + 1, a + 9, 2);
    memcpy(mac + 3, a + 13, 3);
    return !(mac[0] & 1);
}

// The time for what lwIP sends. While it gets a frame that had to wait this is the time of
// that frame, or the next one would already be too late for the node.
static uint64_t time_now(aa_awdl_netif *n) {
    return n->last = n->at ? LWIP_MAX(n->at, n->last) : n->now(n->ctx);
}

// Called by lwIP. Only queues: the node gives nothing back to lwIP from here.
//
// A packet that cannot be sent now counts as lost on the air, and is not an error: TCP then
// repeats it. After an error it would keep the segment unsent, without any timer for it.
static err_t output(struct netif *netif, struct pbuf *p, const ip6_addr_t *to) {
    aa_awdl_netif *n = netif->state;
    uint8_t mac[6];
    // lwIP does not check the link for every packet.
    if (!n->awdl || !netif_is_link_up(netif)) return ERR_IF;
    if (p->tot_len > sizeof n->packet) return ERR_VAL;
    if (!mac_of(to->addr, mac)) return ERR_RTE;
    pbuf_copy_partial(p, n->packet, p->tot_len, 0);
    int status = aa_awdl_send(n->awdl, mac, n->packet, p->tot_len, time_now(n));
    if (status == AA_AWDL_NO_PEER || status == AA_AWDL_FULL) ++n->lost_out;
    else if (status) return ERR_IF;
    return ERR_OK;
}

static err_t setup(struct netif *netif) {
    aa_awdl_netif *n = netif->state;
    netif->name[0] = 'a';
    netif->name[1] = 'w';
    memcpy(netif->hwaddr, n->config.mac, sizeof n->config.mac);
    netif->hwaddr_len = sizeof n->config.mac;
    netif->mtu = AA_AWDL_NETIF_MTU;
    netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_MLD6; // not ETHERNET: input is IPv6
    netif->output_ip6 = output;
    return ERR_OK;
}

// Gives lwIP what the node has received.
static void drain(aa_awdl_netif *n) {
    aa_awdl_event e;
    n->busy = 1;
    while (aa_awdl_take_event(n->awdl, &e)) {
        if (e.kind != AA_AWDL_PACKET) {
            n->peer_rssi = e.rssi;
            if (n->peer) n->peer(n->ctx, e.kind, e.mac, e.data, e.length);
            continue;
        }
        struct pbuf *p = e.length <= UINT16_MAX ?
                         pbuf_alloc(PBUF_RAW, (u16_t)e.length, PBUF_POOL) : NULL;
        if (!p || pbuf_take(p, e.data, (u16_t)e.length) != ERR_OK) {
            if (p) pbuf_free(p);
            ++n->lost_in;
        } else if (n->netif.input(p, &n->netif) != ERR_OK) {
            pbuf_free(p);
            ++n->lost_in;
        }
    }
    n->busy = 0;
}

int aa_awdl_netif_add(aa_awdl_netif *n, const aa_awdl_config *config, uint64_t (*now)(void *),
                      aa_awdl_netif_peer peer, void *ctx) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!n || !config || !now) return AA_AWDL_ARGUMENT;
    if (n->now) return AA_AWDL_NETIF_STATE;
    // The node checks the config. Find out now rather than at the first link_up.
    aa_awdl *probe = aa_awdl_create(config, 0);
    if (!probe) return AA_AWDL_ARGUMENT;
    aa_awdl_destroy(probe);
    *n = (aa_awdl_netif){.config = *config, .now = now, .peer = peer, .ctx = ctx};
    if (!netif_add(&n->netif, n, setup, ip6_input)) {
        *n = (aa_awdl_netif){0};
        return AA_AWDL_NETIF_STATE;
    }
    netif_create_ip6_linklocal_address(&n->netif, 1); // with its zone
    netif_ip6_addr_set_state(&n->netif, 0, IP6_ADDR_PREFERRED);
    netif_set_up(&n->netif);
    return AA_AWDL_OK;
}

int aa_awdl_netif_link_up(aa_awdl_netif *n) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!n || !n->now) return AA_AWDL_ARGUMENT;
    if (n->busy || n->awdl || netif_is_link_up(&n->netif)) return AA_AWDL_NETIF_STATE;
    n->awdl = aa_awdl_create(&n->config, time_now(n));
    if (!n->awdl) return AA_AWDL_ARGUMENT;
    netif_ip6_addr_set_state(&n->netif, 0, IP6_ADDR_PREFERRED); // whatever became of it
    netif_set_up(&n->netif);
    netif_set_link_up(&n->netif); // may send multicast reports at once
    return AA_AWDL_OK;
}

int aa_awdl_netif_link_down(aa_awdl_netif *n) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!n || !n->now) return AA_AWDL_ARGUMENT;
    if (n->busy) return AA_AWDL_NETIF_STATE;
    netif_set_link_down(&n->netif);
    netif_set_down(&n->netif);
    aa_awdl_destroy(n->awdl); // no packet for the old link may go out over the next one
    n->awdl = NULL;
    return AA_AWDL_OK;
}

int aa_awdl_netif_remove(aa_awdl_netif *n) {
    int status = aa_awdl_netif_link_down(n);
    if (status) return status;
    netif_remove(&n->netif);
    *n = (aa_awdl_netif){0};
    return AA_AWDL_OK;
}

int aa_awdl_netif_receive(aa_awdl_netif *n, const uint8_t *frame, size_t length, uint64_t at,
                          int rssi) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!n || !n->now) return AA_AWDL_ARGUMENT;
    if (n->busy || !n->awdl) return AA_AWDL_NETIF_STATE;
    at = LWIP_MIN(at, n->now(n->ctx)); // or the next tick would go back
    int status = aa_awdl_receive(n->awdl, frame, length, at, rssi);
    n->at = at;
    drain(n);
    n->at = 0;
    return status;
}

int aa_awdl_netif_tick(aa_awdl_netif *n) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!n || !n->now) return AA_AWDL_ARGUMENT;
    if (n->busy || !n->awdl) return AA_AWDL_NETIF_STATE;
    int status = aa_awdl_tick(n->awdl, time_now(n));
    drain(n);
    return status;
}

int aa_awdl_netif_take_frame(aa_awdl_netif *n, aa_awdl_frame *frame) {
    return n && n->awdl ? aa_awdl_take_frame(n->awdl, time_now(n), frame) : 0;
}

uint64_t aa_awdl_netif_deadline(const aa_awdl_netif *n) {
    return n && n->awdl ? aa_awdl_deadline(n->awdl) : UINT64_MAX;
}

uint32_t aa_awdl_netif_present(void *netif, const uint8_t ipv6[16], uint32_t ms) {
    aa_awdl_netif *n = netif;
    uint8_t mac[6];
    if (!n || !n->awdl || !mac_of(ipv6, mac)) return ms;
    return aa_awdl_present(n->awdl, mac, n->now(n->ctx), ms);
}

void aa_awdl_netif_keep_awake(void *netif, const uint8_t ipv6[16], uint32_t ms) {
    aa_awdl_netif *n = netif;
    uint8_t mac[6];
    if (n && n->awdl && mac_of(ipv6, mac)) aa_awdl_keep_awake(n->awdl, mac, n->now(n->ctx), ms);
}

int aa_awdl_netif_status(const aa_awdl_netif *n, aa_awdl_status *out) {
    *out = (aa_awdl_status){0};
    if (!n || !n->awdl) return 0;
    aa_awdl_get_status(n->awdl, n->now(n->ctx), out);
    return 1;
}

int aa_awdl_netif_peer_at(const aa_awdl_netif *n, size_t index, aa_awdl_peer *out) {
    *out = (aa_awdl_peer){0};
    return n && n->awdl ? aa_awdl_get_peer(n->awdl, index, n->now(n->ctx), out) : 0;
}
