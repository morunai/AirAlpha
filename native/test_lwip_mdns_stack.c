// Offline integration test of lwip_mdns.c with real lwIP, built plain and with UBSan by
// test_lwip_mdns_stack.py. One valid local frame goes through lwIP's Ethernet, IPv6 and UDP
// input, and the questions through its output. The netif exists only in memory: what lwIP
// sends is counted and discarded.
// port.c is not used. Its four platform functions are replaced here by a manual clock and
// a fixed number sequence, so neither its OpenSSL random numbers nor its owner check is
// tested. Malformed input is not tested here either, see test_lwip_mdns.c.
#include "lwip_mdns.h"
#include "lwip/ethip6.h"
#include "lwip/init.h"
#include "lwip/mld6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include "netif/ethernet.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
enum { NO_CALL = 99, ETHERNET = 14, HEADERS = ETHERNET + 40 + 8, MLD_REPORT = 131, MLD_DONE = 132 };

// From fe80::9 port 5353 to ff02::fb port 5353. The checksum 0x8dd7 was calculated without lwIP.
static const uint8_t FRAME[] = {
    // Ethernet
    0x33, 0x33, 0, 0, 0, 0xfb, 2, 0, 0, 0, 0, 9, 0x86, 0xdd,
    // IPv6, hop limit 255
    0x60, 0, 0, 0, 0, 130, 17, 255,
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
    0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb,
    // UDP
    0x14, 0xe9, 0x14, 0xe9, 0, 130, 0x8d, 0xd7,
    // DNS: one answer, three additional records
    0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 3,
    // _airdrop._tcp.local PTR a
    8, '_', 'a', 'i', 'r', 'd', 'r', 'o', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0,
    0, 12, 0, 1, 0, 0, 0, 120, 0, 4, 1, 'a', 0xc0, 12,
    // a SRV peer.local port 8770
    0xc0, 43, 0, 33, 0x80, 1, 0, 0, 0, 120, 0, 13, 0, 0, 0, 0, 0x22, 0x42, 4, 'p', 'e', 'e', 'r', 0xc0, 26,
    // a TXT
    0xc0, 43, 0, 16, 0x80, 1, 0, 0, 0, 120, 0, 10, 9, 'f', 'l', 'a', 'g', 's', '=', '5', '0', '7',
    // peer.local AAAA fe80::9
    0xc0, 65, 0, 28, 0x80, 1, 0, 0, 0, 120, 0, 16, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9
};

static uint32_t clock_ms = 1000;
static unsigned calls;              // of now, which the receive callback asks once per datagram
static unsigned reports, dones;     // MLD messages for ff02::fb that were discarded
static unsigned filter_on, filter_off;
static struct netif nif;
static aa_link_search s;
static aa_lwip_mdns rx;

_Noreturn void aa_lwip_fail(void) { fputs("FAIL lwIP assertion\n", stderr); exit(1); }
void aa_lwip_check_owner(void) {}
uint32_t aa_lwip_random(void) { static uint32_t x = 1; return x = x * 1664525 + 1013904223; }
u32_t sys_now(void) { return clock_ms; }

// The clock of the search is finer and moves with every read, like a real one.
enum { MS = 1000000 };
static uint64_t at(void) { static uint32_t reads; return (uint64_t)clock_ms * MS + ++reads; }
static uint64_t now(void *arg) { CHECK(arg == &clock_ms); ++calls; return at(); }

static uint8_t asked[4][AA_MAX_QUERY];  // the latest round of questions
static size_t asked_size[4];
static unsigned questions;
static void question(const uint8_t *b, size_t n) {
    static const uint8_t to[] = {0x33, 0x33, 0, 0, 0, 0xfb}, ports[] = {0x14, 0xe9, 0x14, 0xe9};
    size_t size = n - HEADERS;
    CHECK(!memcmp(b, to, 6) && b[ETHERNET + 7] == 255 && !memcmp(b + ETHERNET + 24, FRAME + ETHERNET + 24, 16));
    CHECK(!memcmp(b + ETHERNET + 8, netif_ip6_addr(&nif, 0)->addr, 16) && !memcmp(b + ETHERNET + 40, ports, 4));
    CHECK(questions < 4 && size <= AA_MAX_QUERY);
    memcpy(asked[questions], b + HEADERS, asked_size[questions] = size);
    ++questions;
}

// The end of all output. Nothing but MLD and our questions may get here.
static err_t discard(struct netif *n, struct pbuf *p) {
    uint8_t any[HEADERS + AA_MAX_QUERY];
    CHECK(p->tot_len <= sizeof any && pbuf_copy_partial(p, any, sizeof any, 0) == p->tot_len);
    if (any[ETHERNET + 6] == 17) { question(any, p->tot_len); return ERR_OK; }
    uint8_t b[ETHERNET + 40 + 8 + 24];
    CHECK(n == &nif && p->tot_len == sizeof b && pbuf_copy_partial(p, b, sizeof b, 0) == sizeof b);
    CHECK(b[12] == 0x86 && b[13] == 0xdd && b[ETHERNET + 6] == 0 && b[ETHERNET + 40] == 58);
    const uint8_t *mld = b + ETHERNET + 48;
    CHECK(mld[0] == MLD_REPORT || mld[0] == MLD_DONE);
    if (!memcmp(mld + 8, FRAME + ETHERNET + 24, 16)) ++*(mld[0] == MLD_REPORT ? &reports : &dones);
    return ERR_OK;
}

static ip6_addr_t group(void) {
    ip6_addr_t a;
    IP6_ADDR(&a, PP_HTONL(0xff020000UL), 0, 0, PP_HTONL(0xfbUL));
    ip6_addr_assign_zone(&a, IP6_MULTICAST, &nif);
    return a;
}
static err_t filter(struct netif *n, const ip6_addr_t *a, enum netif_mac_filter_action action) {
    ip6_addr_t g = group();
    CHECK(n == &nif);
    if (ip6_addr_eq(a, &g)) ++*(action == NETIF_ADD_MAC_FILTER ? &filter_on : &filter_off);
    return ERR_OK;
}
static err_t setup(struct netif *n) {
    static const uint8_t mac[6] = {2, 0, 0, 0, 0, 1};
    n->name[0] = 't'; n->name[1] = 'm';
    memcpy(n->hwaddr, mac, sizeof mac);
    n->hwaddr_len = sizeof mac;
    n->mtu = 1500;
    n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHERNET | NETIF_FLAG_MLD6;
    n->output_ip6 = ethip6_output;
    n->linkoutput = discard;
    n->mld_mac_filter = filter;
    return ERR_OK;
}
static uint32_t add(void) {
    CHECK(netif_add(&nif, NULL, setup, netif_input) == &nif);
    netif_create_ip6_linklocal_address(&nif, 1);
    netif_ip6_addr_set_state(&nif, 0, IP6_ADDR_PREFERRED); // no address detection
    netif_set_link_up(&nif);
    netif_set_up(&nif);
    return netif_get_index(&nif);
}

// Hands FRAME to lwIP in one pbuf, or in two that are split after first bytes.
static void deliver(size_t first) {
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)first, PBUF_POOL);
    CHECK(p);
    if (first < sizeof FRAME) {
        struct pbuf *rest = pbuf_alloc(PBUF_RAW, (u16_t)(sizeof FRAME - first), PBUF_POOL);
        CHECK(rest);
        pbuf_cat(p, rest);
    }
    CHECK(pbuf_take(p, FRAME, sizeof FRAME) == ERR_OK);
    ++clock_ms;
    CHECK(nif.input(p, &nif) == ERR_OK);
}
// Delivers, and expects that the callback ran once with this result.
static void received(size_t first, int want) {
    unsigned before = calls;
    rx.result = NO_CALL;
    deliver(first);
    CHECK(calls == before + 1 && rx.result == want);
}
static void not_received(void) {
    unsigned before = calls;
    size_t count = s.peers.count;
    rx.result = NO_CALL;
    deliver(sizeof FRAME);
    CHECK(calls == before && rx.result == NO_CALL && s.peers.count == count);
}
static void one_peer(void) {
    CHECK(s.peers.count == 1 && s.seen / MS == clock_ms);
    const aa_peer *p = &s.peers.peer[0];
    CHECK(p->instance[0] == 1 && p->instance[1] == 'a');
    CHECK(!memcmp(p->host, "\4peer\5local", 12)); // with the root label
    CHECK(p->port == 8770 && p->has_flags && p->flags == 507);
    CHECK(p->has_ipv6 && !memcmp(p->ipv6, FRAME + ETHERNET + 8, 16));
}
static struct mld_group *member(void) {
    ip6_addr_t g = group();
    return mld6_lookfor_group(&nif, &g);
}
static void start(void) {
    CHECK(aa_lwip_mdns_start(&rx, &nif, &s, now, &clock_ms) == AA_OK);
    CHECK(member() && member()->use == 1);
    CHECK(rx.pcb && udp_pcbs == rx.pcb && !rx.pcb->next && rx.pcb->local_port == 5353);
    CHECK(rx.pcb->netif_idx == netif_get_index(&nif));
}
static void stopped(void) {
    CHECK(!rx.pcb && !rx.netif && !rx.search && !rx.link.scope_id && !rx.link.generation);
    CHECK(!udp_pcbs && !member());
}
static void timers(void) {
    for (int i = 0; i < 20; ++i) { clock_ms += 100; sys_check_timeouts(); }
}

// Questions sent by one call, which must return want.
static unsigned ask(int again, int want) {
    questions = 0;
    CHECK(aa_lwip_mdns_query(&rx, 1000 * (uint64_t)MS, again) == want);
    return questions;
}
static int is_question(unsigned i, const aa_peer *peer) { // NULL: browse
    uint8_t q[AA_MAX_QUERY];
    size_t n = peer ? aa_query_resolve(q, sizeof q, peer, 0) : aa_query_browse(q, sizeof q, 0);
    return n && asked_size[i] == n && !memcmp(asked[i], q, n);
}
static void queries(uint32_t index) {
    CHECK(aa_link_search_rejoin(&s, index, at(), at() + 60000 * (uint64_t)MS) == AA_OK);
    aa_lwip_mdns_stop(&rx);
    CHECK(aa_lwip_mdns_query(&rx, 1000 * (uint64_t)MS, 0) == AA_LWIP_MDNS_ARGUMENT);
    start();
    CHECK(aa_lwip_mdns_query(&rx, 0, 0) == AA_LWIP_MDNS_ARGUMENT);
    // 1, 2, 4, 8 and 8 s apart, and nothing in between.
    const uint32_t gaps[] = {1000, 2000, 4000, 8000, 8000};
    CHECK(ask(0, AA_OK) == 1 && is_question(0, NULL));
    for (size_t i = 0; i < sizeof gaps / sizeof *gaps; ++i) {
        CHECK(rx.next_query / MS == clock_ms + gaps[i] && !ask(0, AA_OK));
        clock_ms += gaps[i] - 1;
        CHECK(!ask(0, AA_OK));
        ++clock_ms;
        CHECK(ask(0, AA_OK) == 1);
    }
    // Starting over, at most once a second.
    clock_ms += 300; CHECK(!ask(1, AA_OK) && !ask(1, AA_OK));
    clock_ms += 699; CHECK(!ask(1, AA_OK));
    clock_ms += 1; CHECK(ask(0, AA_OK) == 1 && rx.next_query / MS == clock_ms + 1000);
    clock_ms += 1000; CHECK(ask(0, AA_OK) == 1 && rx.next_query / MS == clock_ms + 2000);
    // What is incomplete is asked for, soon, and a direct peer is not.
    s.peers.count = 3;
    s.peers.peer[0] = (aa_peer){.instance = "\1a"};
    s.peers.peer[1] = (aa_peer){.instance = "\1b", .host = "\1h", .port = 1};
    s.peers.peer[2] = (aa_peer){.has_ipv6 = 1};
    CHECK(!ask(0, AA_OK) && rx.next_query / MS == clock_ms + 1000);
    clock_ms += 1000;
    CHECK(ask(0, AA_OK) == 3 && is_question(0, NULL) && is_question(1, &s.peers.peer[0]) && is_question(2, &s.peers.peer[1]));
    // Never without the link, on another one, after the end or after stop.
    clock_ms += 10000;
    netif_set_link_down(&nif); CHECK(!ask(0, AA_LINK_DOWN)); netif_set_link_up(&nif);
    netif_set_down(&nif); CHECK(!ask(0, AA_LINK_DOWN)); netif_set_up(&nif);
    CHECK(aa_link_search_rejoin(&s, index, at(), at() + 20000 * (uint64_t)MS) == AA_OK && !ask(1, AA_LINK_STALE));
    aa_lwip_mdns_stop(&rx); start();
    CHECK(ask(0, AA_OK) == 1); // a new search starts anew
    clock_ms += 20000;
    CHECK(!ask(0, AA_LINK_EXPIRED));
    CHECK(aa_link_search_up(&s, index, at(), 1000000 * (uint64_t)MS) == AA_OK);
    aa_lwip_mdns_stop(&rx); start();
    CHECK(aa_link_search_down(&s, index) == AA_OK && !ask(0, AA_LINK_DOWN));
    aa_lwip_mdns_stop(&rx);
    CHECK(!ask(1, AA_LWIP_MDNS_ARGUMENT));
    timers(); // the group's reports
    CHECK(aa_link_search_up(&s, index, at(), 1000000 * (uint64_t)MS) == AA_OK);
    start();
}

int main(void) {
    lwip_init();
    CHECK(!netif_list && !udp_pcbs);
    uint32_t index = add();
    CHECK(aa_link_search_up(&s, index, at(), 1000000 * (uint64_t)MS) == AA_OK);
    CHECK(!member());
    not_received();

    // Membership: reported and in the MAC filter, and the datagram depends on it.
    start();
    CHECK(reports == 1 && !dones && filter_on == 1 && !filter_off);
    timers();
    CHECK(reports == 2); // the delayed repetition
    ip6_addr_t g = group();
    CHECK(mld6_leavegroup_netif(&nif, &g) == ERR_OK && !member());
    not_received();
    CHECK(mld6_joingroup_netif(&nif, &g) == ERR_OK);
    puts("membership ok");

    // Callback and discovery, also with the payload in two pbufs or wholly in the second.
    received(sizeof FRAME, AA_OK); one_peer();
    const size_t splits[] = {HEADERS, HEADERS + 1, HEADERS + 50, sizeof FRAME - 1};
    for (size_t i = 0; i < sizeof splits / sizeof *splits; ++i) {
        CHECK(aa_link_search_rejoin(&s, index, at(), 1000000 * (uint64_t)MS) == AA_OK);
        aa_lwip_mdns_stop(&rx); start();
        received(splits[i], AA_OK); one_peer();
    }
    // More pbufs than the pool has, so the callback must free whole chains.
    for (int i = 0; i < 2 * PBUF_POOL_SIZE; ++i) received(HEADERS + 50, AA_OK);
    one_peer();
    puts("callback and discovery ok");

    // Rejoin: the old reception is stale until it is restarted.
    CHECK(aa_link_search_rejoin(&s, index, at(), 1000000 * (uint64_t)MS) == AA_OK && !s.peers.count);
    received(sizeof FRAME, AA_LINK_STALE);
    CHECK(!s.peers.count);
    CHECK(aa_lwip_mdns_start(&rx, &nif, &s, now, &clock_ms) == AA_LWIP_MDNS_ARGUMENT);
    aa_lwip_mdns_stop(&rx); stopped(); start();
    CHECK(rx.link.generation == s.link.generation);
    received(sizeof FRAME, AA_OK); one_peer();
    puts("rejoin ok");
    queries(index);
    received(sizeof FRAME, AA_OK); one_peer();
    puts("queries ok");

    // Stop: leaves, frees everything, and may be repeated.
    unsigned left = dones;
    aa_lwip_mdns_stop(&rx); stopped();
    CHECK(dones == left + 1 && filter_on == filter_off);
    aa_lwip_mdns_stop(&rx); stopped();
    CHECK(dones == left + 1);
    not_received();
    left = reports;
    timers();
    CHECK(reports == left); // no timer still reports the group
    for (int i = 0; i < 4 * (MEMP_NUM_UDP_PCB + MEMP_NUM_MLD6_GROUP); ++i) {
        start(); aa_lwip_mdns_stop(&rx); stopped();
    }
    CHECK(aa_link_search_down(&s, index) == AA_OK && !s.peers.count);
    CHECK(aa_lwip_mdns_start(&rx, &nif, &s, now, &clock_ms) == AA_LINK_DOWN);
    stopped();

    // The interface is removed before stop, then replaced by a new one.
    for (int i = 0; i < 2 * MEMP_NUM_MLD6_GROUP; ++i) {
        netif_remove(&nif);
        CHECK(!netif_list);
        index = add();
        CHECK(aa_link_search_up(&s, index, at(), 1000000 * (uint64_t)MS) == AA_OK);
        start();
        received(sizeof FRAME, AA_OK); one_peer();
        netif_remove(&nif);
        aa_lwip_mdns_stop(&rx); stopped();
        CHECK(aa_link_search_down(&s, index) == AA_OK);
        index = add();
    }
    netif_remove(&nif);
    timers();
    CHECK(!netif_list && !udp_pcbs && filter_on == filter_off);
    puts("PASS lwip_mdns in lwIP: membership callback discovery rejoin queries cleanup");
}
