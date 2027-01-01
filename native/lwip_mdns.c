#include "lwip_mdns.h"
#include "lwip/ip.h"
#include "lwip/mld6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/udp.h"
#include <string.h>

#if LWIP_IPV4 || !LWIP_IPV6_SCOPES || IPV6_CUSTOM_SCOPES || !LWIP_IPV6_MLD || !NO_SYS
#error "needs the single-threaded, IPv6-only, scoped lwIP of lwip_port/lwipopts.h"
#endif
#if !CHECKSUM_CHECK_UDP || LWIP_CHECKSUM_CTRL_PER_NETIF
#error "lwIP must verify every UDP checksum"
#endif

enum { MDNS_PORT = 5353 };

// ff02::fb in the zone of netif.
static ip6_addr_t group(const struct netif *netif) {
    ip6_addr_t a;
    IP6_ADDR(&a, PP_HTONL(0xff020000UL), 0, 0, PP_HTONL(0xfbUL));
    ip6_addr_assign_zone(&a, IP6_MULTICAST, netif);
    return a;
}

static int feed(aa_lwip_mdns *rx, const struct pbuf *p) {
    // pbuf_get_contiguous gives NULL for these, which would be reported as a bad argument.
    if (p->tot_len > sizeof rx->buffer) return AA_MDNS_INPUT_LENGTH;
    const ip6_addr_t *source = ip6_current_src_addr(), *destination = ip6_current_dest_addr();
    aa_mdns_input in = {
        .payload = pbuf_get_contiguous(p, rx->buffer, sizeof rx->buffer, p->tot_len, 0),
        .length = p->tot_len,
        .interface = netif_get_index(ip_current_input_netif()),
        .link = rx->link
    };
    memcpy(in.source, source->addr, sizeof in.source);
    memcpy(in.destination, destination->addr, sizeof in.destination);
    s8_t own = netif_get_ip6_addr_match(rx->netif, destination);
    if (own >= 0 && ip6_addr_islinklocal(destination))
        in.local = (const uint8_t *)netif_ip6_addr(rx->netif, own)->addr;
    // udp_input has checked that the whole UDP header is in the first pbuf.
    return aa_lwip_mdns_feed(rx->search, &in, ip_next_header_ptr(), ip6_addr_zone(source),
                             ip6_addr_zone(destination), rx->now(rx->now_arg));
}

// Owns p, the whole chain.
static void receive(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *source,
                    u16_t port) {
    (void)pcb; (void)source; (void)port; // all in the headers
    aa_lwip_mdns *rx = arg;
    rx->result = feed(rx, p);
    pbuf_free(p);
}

int aa_lwip_mdns_start(aa_lwip_mdns *rx, struct netif *netif, aa_link_search *s,
                       uint64_t (*now)(void *), void *now_arg) {
    if (!rx || !netif || !s || !now || rx->pcb) return AA_LWIP_MDNS_ARGUMENT;
    u8_t index = netif_get_index(netif);
    if (netif_get_by_index(index) != netif) return AA_LWIP_MDNS_ARGUMENT;
    const aa_peers *peers;
    aa_link link;
    int status = aa_link_search_current(s, now(now_arg), &peers, &link);
    if (status != AA_OK) return status;
    if (link.scope_id != index) return AA_LWIP_MDNS_SCOPE;

    struct udp_pcb *pcb = udp_new();
    if (!pcb) return AA_LWIP_MDNS_MEMORY;
    rx->result = AA_OK;
    rx->netif = netif;
    rx->search = s;
    rx->link = link;
    rx->now = now;
    rx->now_arg = now_arg;
    rx->next_query = rx->last_query = rx->interval = 0;
    rx->unresolved = 0;
    udp_recv(pcb, receive, rx);
    udp_bind_netif(pcb, netif);
    // Any address, as one pcb must get both multicast and unicast answers.
    if (udp_bind(pcb, IP6_ADDR_ANY, MDNS_PORT) != ERR_OK) {
        udp_remove(pcb);
        return AA_LWIP_MDNS_PORT;
    }
    ip6_addr_t to = group(netif);
    if (mld6_joingroup_netif(netif, &to) != ERR_OK) {
        udp_remove(pcb);
        return AA_LWIP_MDNS_MEMORY;
    }
    rx->pcb = pcb;
    return AA_OK;
}

static int send(aa_lwip_mdns *rx, const uint8_t *query, size_t size) {
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)size, PBUF_RAM);
    if (!p) return AA_LWIP_MDNS_MEMORY;
    ip_addr_t to = {0};
    *ip_2_ip6(&to) = group(rx->netif);
    err_t err = pbuf_take(p, query, (u16_t)size);
    if (err == ERR_OK) err = udp_sendto(rx->pcb, p, &to, MDNS_PORT);
    pbuf_free(p);
    return err == ERR_OK ? AA_OK : AA_LWIP_MDNS_MEMORY;
}

int aa_lwip_mdns_query(aa_lwip_mdns *rx, uint64_t second, int again) {
    if (!rx || !rx->pcb || !second) return AA_LWIP_MDNS_ARGUMENT;
    const aa_peers *peers;
    aa_link link;
    uint64_t now = rx->now(rx->now_arg);
    int status = aa_link_search_current(rx->search, now, &peers, &link);
    if (status != AA_OK) return status;
    if (link.scope_id != rx->link.scope_id || link.generation != rx->link.generation)
        return AA_LINK_STALE;
    if (netif_get_by_index((u8_t)link.scope_id) != rx->netif || !netif_is_up(rx->netif) ||
        !netif_is_link_up(rx->netif)) return AA_LINK_DOWN;

    uint8_t query[AA_MAX_QUERY];
    size_t unresolved = 0;
    for (size_t i = 0; i < peers->count; ++i)
        unresolved += aa_query_resolve(query, sizeof query, &peers->peer[i], 0) != 0;
    if (rx->interval && (again || unresolved > rx->unresolved)) {
        rx->next_query = LWIP_MIN(rx->next_query, rx->last_query + second);
        rx->interval = second;
    }
    rx->unresolved = unresolved;
    if (now < rx->next_query) return AA_OK;
    rx->interval = rx->interval ? rx->interval : second;
    rx->last_query = now;
    rx->next_query = now + rx->interval;
    rx->interval = LWIP_MIN(2 * rx->interval, 8 * second);
    status = send(rx, query, aa_query_browse(query, sizeof query, 0));
    for (size_t i = 0; i < peers->count; ++i) {
        size_t size = aa_query_resolve(query, sizeof query, &peers->peer[i], 0);
        if (size && send(rx, query, size) != AA_OK) status = AA_LWIP_MDNS_MEMORY;
    }
    return status;
}

void aa_lwip_mdns_stop(aa_lwip_mdns *rx) {
    if (!rx || !rx->pcb) return;
    udp_remove(rx->pcb); // first, so that nothing is received while leaving
    rx->pcb = NULL;
    // netif_remove would have dropped the membership already.
    if (netif_get_by_index((u8_t)rx->link.scope_id) == rx->netif) {
        ip6_addr_t from = group(rx->netif);
        mld6_leavegroup_netif(rx->netif, &from);
    }
    rx->netif = NULL;
    rx->search = NULL;
    rx->link = (aa_link){0};
}
