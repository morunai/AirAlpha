// Offline tests with the real discovery and endpoint code, built plain and with UBSan by
// test_link_search.py. Every table row comes from a DNS payload.
#include "link_search.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define SVC "\x08_airdrop\x04_tcp\x05local" // literal NUL supplies the root
enum { PTR = 12, AAAA = 28, SRV = 33, NOW = 1000, END = 2000, PORT = 8770, IF = 7 };

static uint8_t pkt[1024];
static size_t len;

static void raw(const void *p, size_t n) { CHECK(len + n <= sizeof pkt); memcpy(pkt+len, p, n); len += n; }
static void u16(unsigned v) { uint8_t b[] = {(uint8_t)(v >> 8), (uint8_t)v}; raw(b, 2); }
static void rr(const void *name, size_t n, unsigned type, unsigned ttl, const void *data, size_t size) {
    raw(name, n); u16(type); u16(1); u16(0); u16(ttl); u16((unsigned)size); raw(data, size);
}
// One response that fully describes instance c at hc.local, fe80::c.
static void packet(char c, unsigned ttl) {
    uint8_t name[2 + sizeof SVC] = {1, (uint8_t)c}, host[10], srv[16] = {0};
    uint8_t ip[16] = {0xfe, 0x80, [15] = (uint8_t)c};
    memcpy(name+2, SVC, sizeof SVC);
    memcpy(host, "\x02h?\x05local", 10); host[2] = (uint8_t)c;
    srv[4] = PORT >> 8; srv[5] = PORT & 255; memcpy(srv+6, host, 10);
    len = 0;
    raw("\0\0\x84\0\0\0\0\3\0\0\0\0", 12);
    rr(SVC, sizeof SVC, PTR, ttl, name, sizeof name);
    rr(name, sizeof name, SRV, ttl, srv, sizeof srv);
    rr(host, sizeof host, AAAA, ttl, ip, 16);
}
static int feed(aa_link_search *s, aa_link from, uint64_t now, char c) {
    packet(c, 120);
    return aa_link_search_response(s, from, now, pkt, len);
}
static aa_link up(aa_link_search *s, uint32_t scope, uint64_t now, uint64_t deadline) {
    uint64_t old = s->generation;
    CHECK(aa_link_search_up(s, scope, now, deadline) == AA_OK);
    CHECK(s->link.scope_id == scope && s->link.generation > old && !s->peers.count);
    return s->link;
}
static int empty(const aa_link_search *s) {
    static const aa_peers none;
    return !memcmp(&s->peers, &none, sizeof none) && !s->link.scope_id && !s->link.generation;
}
static aa_endpoint pick(aa_link_search *s, uint64_t now) {
    const aa_peers *p; aa_link l; aa_endpoint e;
    CHECK(aa_link_search_current(s, now, &p, &l) == AA_OK);
    CHECK(aa_endpoint_select(&e, p, 0, l, now, UINT64_MAX) == AA_ENDPOINT_OK);
    return e;
}
// Takes a copy, so that one selection can be tried against several states.
static int use(aa_endpoint e, aa_link_search *s, uint64_t now) {
    const aa_peers *p; aa_link l; aa_endpoint_address a;
    int current = aa_link_search_current(s, now, &p, &l);
    int status = aa_endpoint_use(&e, p, l, now, &a);
    CHECK(!current || status);
    CHECK(status ? !a.port : a.port == PORT && a.scope_id == l.scope_id && a.ipv6[15] == e.peer.ipv6[15]);
    return status;
}
// Ended with want: nothing can be fed, selected or used.
static void over(aa_link_search *s, uint64_t now, aa_link was, aa_endpoint e, int want) {
    const aa_peers *p; aa_link l; aa_endpoint none;
    CHECK(aa_link_search_current(s, now, &p, &l) == want && empty(s));
    CHECK(p == &s->peers && !l.scope_id && !l.generation);
    CHECK(feed(s, was, now, 'a') == want && feed(s, (aa_link){0, 0}, now, 'a') == want && empty(s));
    // The endpoint checks its own clock and deadline before the link.
    CHECK(use(e, s, now) == (now < e.seen ? AA_ENDPOINT_ARGUMENT :
                             now >= e.deadline ? AA_ENDPOINT_EXPIRED : AA_ENDPOINT_LINK));
    CHECK(aa_endpoint_select(&none, p, 0, l, now, UINT64_MAX) == AA_ENDPOINT_ARGUMENT);
}

static void test_flow(void) {
    aa_link_search s = {0};
    const aa_peers *p; aa_link l;
    CHECK(aa_link_search_current(&s, NOW, &p, &l) == AA_LINK_DOWN && !p->count && !l.scope_id);
    CHECK(feed(&s, (aa_link){0, 0}, NOW, 'a') == AA_LINK_DOWN);
    l = up(&s, IF, NOW, END);
    CHECK(feed(&s, l, NOW, 'a') == AA_OK && s.peers.count == 1);
    aa_endpoint e = pick(&s, NOW);
    CHECK(use(e, &s, NOW+1) == AA_ENDPOINT_OK);
    CHECK(feed(&s, l, NOW+1, 'b') == AA_OK && s.peers.count == 2);
    // Codec results pass through, and a bad packet changes nothing.
    aa_peers before = s.peers;
    CHECK(aa_link_search_response(&s, l, NOW+1, pkt, len-1) == AA_MALFORMED);
    CHECK(aa_link_search_response(&s, l, NOW+1, NULL, 99) == AA_MALFORMED);
    pkt[2] = 0;
    CHECK(aa_link_search_response(&s, l, NOW+1, pkt, len) == AA_IGNORED);
    CHECK(!memcmp(&before, &s.peers, sizeof before));
    packet('a', 0); // a real goodbye
    CHECK(aa_link_search_response(&s, l, NOW+1, pkt, len) == AA_OK && s.peers.count == 1);
    CHECK(use(e, &s, NOW+1) == AA_ENDPOINT_GONE);
    for (char c = 'c'; c < 'c' + AA_MAX_PEERS-1; ++c) CHECK(feed(&s, l, NOW+1, c) == AA_OK);
    CHECK(feed(&s, l, NOW+1, 'z') == AA_FULL && s.peers.count == AA_MAX_PEERS);
}

static void test_reused_index(void) {
    aa_link_search s = {0};
    aa_link a = up(&s, IF, NOW, END);
    CHECK(feed(&s, a, NOW, 'a') == AA_OK);
    aa_endpoint e = pick(&s, NOW);
    CHECK(aa_link_search_down(&s, IF+1) == AA_LINK_STALE && s.peers.count == 1); // another interface
    CHECK(use(e, &s, NOW) == AA_ENDPOINT_OK);
    CHECK(aa_link_search_down(&s, IF) == AA_OK && empty(&s));
    over(&s, NOW, a, e, AA_LINK_DOWN);
    CHECK(aa_link_search_down(&s, IF) == AA_LINK_STALE);

    aa_link b = up(&s, IF, NOW, END); // same index, same time
    CHECK(b.scope_id == a.scope_id && b.generation != a.generation);
    CHECK(feed(&s, a, NOW, 'a') == AA_LINK_STALE && !s.peers.count); // late packet
    CHECK(use(e, &s, NOW) == AA_ENDPOINT_LINK);
    CHECK(feed(&s, b, NOW, 'a') == AA_OK && s.peers.count == 1);
    CHECK(use(e, &s, NOW) == AA_ENDPOINT_LINK); // identical record, still not the same link
    CHECK(use(pick(&s, NOW), &s, NOW) == AA_ENDPOINT_OK);
}

static void test_rejoin(void) {
    aa_link_search s = {0};
    aa_link a = up(&s, IF, NOW, END);
    CHECK(feed(&s, a, NOW, 'a') == AA_OK);
    aa_endpoint e = pick(&s, NOW);
    for (uint32_t scope = IF; scope < IF+2; ++scope) { // same index, then another
        aa_link old = s.link;
        CHECK(aa_link_search_rejoin(&s, scope, NOW+1, END) == AA_OK && !s.peers.count);
        CHECK(s.link.scope_id == scope && s.link.generation > old.generation);
        CHECK(feed(&s, old, NOW+1, 'a') == AA_LINK_STALE);
        CHECK(feed(&s, s.link, NOW+1, 'a') == AA_OK && use(e, &s, NOW+1) == AA_ENDPOINT_LINK);
    }
    CHECK(aa_link_search_down(&s, IF) == AA_LINK_STALE && s.peers.count == 1); // replaced interface
}

static void test_stale(void) {
    aa_link_search s = {0};
    up(&s, IF, NOW, END); CHECK(aa_link_search_rejoin(&s, IF, NOW, END) == AA_OK);
    aa_link l = s.link;
    CHECK(feed(&s, l, NOW, 'a') == AA_OK);
    aa_endpoint e = pick(&s, NOW);
    aa_peers before = s.peers;
    const aa_link other[] = {{IF+1, l.generation}, {IF, l.generation-1}, {IF, l.generation+1}, {IF, 0},
                             {0, l.generation}, {0, 0}, {IF, l.generation | 1ull << 32}};
    for (size_t i = 0; i < sizeof other / sizeof *other; ++i) {
        CHECK(feed(&s, other[i], NOW, 'b') == AA_LINK_STALE);
        packet('a', 0); // a stale goodbye must not remove anything either
        CHECK(aa_link_search_response(&s, other[i], NOW, pkt, len) == AA_LINK_STALE);
        // Refused before the payload is looked at.
        CHECK(aa_link_search_response(&s, other[i], NOW, NULL, SIZE_MAX) == AA_LINK_STALE);
    }
    CHECK(!memcmp(&before, &s.peers, sizeof before) && use(e, &s, NOW) == AA_ENDPOINT_OK);
}

static void test_expiry(void) {
    const uint64_t late[] = {END, END+1, UINT64_MAX};
    for (size_t i = 0; i < 3; ++i)
        for (int by_packet = 0; by_packet < 2; ++by_packet) {
            aa_link_search s = {0};
            aa_link l = up(&s, IF, NOW, END);
            CHECK(feed(&s, l, END-1, 'a') == AA_OK);
            aa_endpoint e = pick(&s, END-1);
            CHECK(use(e, &s, END-1) == AA_ENDPOINT_OK);
            if (by_packet) CHECK(feed(&s, l, late[i], 'b') == AA_LINK_EXPIRED && empty(&s));
            over(&s, late[i], l, e, AA_LINK_EXPIRED);
            over(&s, NOW, l, e, AA_LINK_EXPIRED); // an earlier time does not bring it back
        }
    aa_link_search s = {0};
    aa_link a = up(&s, IF, NOW, END);
    CHECK(feed(&s, a, NOW, 'a') == AA_OK);
    aa_endpoint e = pick(&s, NOW);
    aa_link b = up(&s, IF, END, END+10); // next search, though nobody noticed the expiry
    CHECK(feed(&s, a, END, 'a') == AA_LINK_STALE && feed(&s, b, END, 'a') == AA_OK);
    CHECK(use(e, &s, END) == AA_ENDPOINT_LINK);
    CHECK(aa_link_search_rejoin(&s, IF, END+1, END+1) == AA_LINK_EXPIRED);
    over(&s, END+1, b, e, AA_LINK_EXPIRED);
    CHECK(aa_link_search_up(&s, IF, END+1, 0) == AA_LINK_EXPIRED); // no default deadline
    CHECK(s.generation == b.generation);
}

static void test_refused(void) {
    for (int i = 0; i < 6; ++i) { // each failure ends a running search
        aa_link_search s = {0};
        aa_link l = up(&s, IF, NOW, END);
        CHECK(feed(&s, l, NOW+5, 'a') == AA_OK);
        aa_endpoint e = pick(&s, NOW+5);
        const aa_peers *p;
        aa_link c;
        int want = i < 3 ? AA_LINK_ARGUMENT : AA_LINK_CLOCK, got = 0;
        if (i == 0) got = aa_link_search_up(&s, IF, NOW+5, END); // event missed
        if (i == 1) got = aa_link_search_up(&s, IF+1, NOW+5, END);
        if (i == 2) got = aa_link_search_rejoin(&s, 0, NOW+5, END);
        if (i == 3) got = aa_link_search_rejoin(&s, IF, NOW+4, END);
        if (i == 4) got = feed(&s, l, NOW+4, 'b');
        if (i == 5) got = aa_link_search_current(&s, NOW+4, &p, &c);
        CHECK(got == want);
        over(&s, NOW+5, l, e, want);
        CHECK(aa_link_search_up(&s, IF, NOW+4, END) == AA_LINK_CLOCK);
        CHECK(up(&s, IF, NOW+5, END).generation == l.generation+1);
    }
    aa_link_search s = {0};
    const aa_peers *p = NULL;
    aa_link l = up(&s, IF, NOW, END), c = l;
    CHECK(aa_link_search_up(NULL, IF, NOW, END) == AA_LINK_ARGUMENT);
    CHECK(aa_link_search_rejoin(NULL, IF, NOW, END) == AA_LINK_ARGUMENT);
    CHECK(aa_link_search_down(NULL, IF) == AA_LINK_ARGUMENT);
    CHECK(aa_link_search_down(&s, 0) == AA_LINK_ARGUMENT);
    CHECK(feed(NULL, l, NOW, 'a') == AA_LINK_ARGUMENT);
    CHECK(aa_link_search_current(NULL, NOW, &p, &c) == AA_LINK_ARGUMENT && !p && !c.scope_id);
    CHECK(aa_link_search_current(&s, NOW, NULL, &c) == AA_LINK_ARGUMENT);
    CHECK(aa_link_search_current(&s, NOW, &p, NULL) == AA_LINK_ARGUMENT);
    CHECK(aa_link_search_current(&s, NOW, &p, &c) == AA_OK && c.generation == l.generation);
}

static void test_exhausted(void) {
    aa_link_search s = {.generation = UINT64_MAX-1}; // not reachable by counting
    aa_link l = up(&s, IF, NOW, END);
    CHECK(l.generation == UINT64_MAX && feed(&s, l, NOW, 'a') == AA_OK);
    aa_endpoint e = pick(&s, NOW);
    CHECK(aa_link_search_rejoin(&s, IF, NOW, END) == AA_LINK_EXHAUSTED);
    over(&s, NOW, l, e, AA_LINK_EXHAUSTED);
    for (int i = 0; i < 3; ++i) {
        CHECK(aa_link_search_up(&s, IF, NOW, END) == AA_LINK_EXHAUSTED);
        CHECK(aa_link_search_rejoin(&s, IF+1, NOW, END) == AA_LINK_EXHAUSTED);
    }
    CHECK(s.generation == UINT64_MAX && empty(&s));
}

static void test_direct(void) {
    static const uint8_t mac[6] = {0, 0x11, 0x22, 0x33, 0x44, 0x55}, group[6] = {1}, other[6] = {2};
    static const uint8_t ip[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 2, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55};
    aa_link_search s = {0};
    CHECK(aa_link_search_direct(&s, (aa_link){0, 0}, NOW, mac) == AA_LINK_DOWN);
    aa_link l = up(&s, IF, NOW, END), stale = {IF, l.generation - 1};
    CHECK(feed(&s, l, NOW, 'a') == AA_OK);
    CHECK(aa_link_search_direct(NULL, l, NOW, mac) == AA_LINK_ARGUMENT);
    CHECK(aa_link_search_direct(&s, l, NOW, NULL) == AA_LINK_ARGUMENT);
    CHECK(aa_link_search_direct(&s, l, NOW, group) == AA_LINK_ARGUMENT);
    CHECK(aa_link_search_direct(&s, stale, NOW, mac) == AA_LINK_STALE && s.peers.count == 1);
    for (int i = 0; i < 2; ++i) CHECK(aa_link_search_direct(&s, l, NOW, mac) == AA_OK && s.peers.count == 2);
    CHECK(aa_endpoint_is_direct(&s.peers.peer[1]) && !memcmp(s.peers.peer[1].ipv6, ip, 16));
    // DNS-SD for the same address. Losing the attempt keeps it, losing the peer does not.
    CHECK(feed(&s, l, NOW, 'b') == AA_OK && feed(&s, l, NOW, 'c') == AA_OK);
    memcpy(s.peers.peer[2].ipv6, ip, 16);
    aa_link_search_forget(&s, stale, mac, 1);
    aa_link_search_forget(&s, l, other, 1);
    CHECK(s.peers.count == 4);
    aa_link_search_forget(&s, l, mac, 0);
    CHECK(s.peers.count == 3 && s.peers.peer[1].instance[1] == 'b');
    aa_link_search_forget(&s, l, mac, 1);
    CHECK(s.peers.count == 2 && s.peers.peer[0].instance[1] == 'a' && s.peers.peer[1].instance[1] == 'c');
    for (char c = 'd'; s.peers.count < AA_MAX_PEERS; ++c) CHECK(feed(&s, l, NOW, c) == AA_OK);
    CHECK(aa_link_search_direct(&s, l, NOW, mac) == AA_FULL && s.peers.count == AA_MAX_PEERS);
    CHECK(aa_link_search_direct(&s, l, END, mac) == AA_LINK_EXPIRED && empty(&s));
}

// The selected peer may be lost for a while.
static void test_keep(void) {
    enum { GRACE = 50 };
    static const uint8_t mac[6] = {0, 0x11, 0x22, 0x33, 0x44, 0x55}, other[6] = {2, 9};
    const aa_peers *p; aa_link l;
    for (int dns = 0; dns < 2; ++dns) for (int how = 0; how < 9; ++how) {
        aa_link_search s = {0};
        aa_link link = up(&s, IF, NOW, END);
        CHECK(aa_link_search_direct(&s, link, NOW, mac) == AA_OK);
        if (dns) { // the same address by DNS-SD, and no direct row
            uint8_t ip[16];
            memcpy(ip, s.peers.peer[0].ipv6, 16);
            CHECK(!aa_link_search_forget(&s, link, mac, 0) && feed(&s, link, NOW, 'a') == AA_OK);
            memcpy(s.peers.peer[0].ipv6, ip, 16);
        }
        aa_endpoint e = pick(&s, NOW);
        CHECK(aa_link_search_direct(&s, link, NOW, other) == AA_OK);
        CHECK(aa_link_search_keep(&s, &e, GRACE) == AA_OK && !aa_link_search_away(&s, &e));
        // Only for this peer.
        CHECK(!aa_link_search_forget(&s, link, other, 1) && s.peers.count == 1);
        CHECK(aa_link_search_direct(&s, link, NOW, other) == AA_OK);
        for (int i = 0; i < 2; ++i) CHECK(aa_link_search_forget(&s, link, mac, 1) == 1 && s.peers.count == 2);
        CHECK(aa_link_search_away(&s, &e));
        // Counted from the next call, not from the loss.
        CHECK(use(e, &s, NOW+10) == AA_ENDPOINT_OK && use(e, &s, NOW+10+GRACE-1) == AA_ENDPOINT_OK);
        int want = AA_ENDPOINT_GONE;
        size_t rows = 1;
        if (how == 0) want = AA_ENDPOINT_OK; // back in time, and lost again with a whole grace
        if (how == 1) aa_link_search_back(&s, link, other); // somebody else
        if (how == 2) aa_link_search_back(&s, (aa_link){IF, link.generation + 1}, mac);
        if (how == 3) { CHECK(aa_link_search_keep(&s, NULL, 0) == AA_OK); CHECK(s.peers.count == 1); }
        if (how == 4) { // another choice
            aa_endpoint f;
            CHECK(aa_endpoint_select(&f, &s.peers, 1, link, NOW+59, END) == AA_ENDPOINT_OK);
            CHECK(aa_link_search_keep(&s, &f, GRACE) == AA_OK && s.peers.count == 1);
            CHECK(aa_link_search_forget(&s, link, other, 1) == 1 && use(f, &s, NOW+59) == AA_ENDPOINT_OK);
            CHECK(aa_link_search_away(&s, &f) && !aa_link_search_away(&s, &e));
            rows = 0; // that one does not come back either
        }
        if (how == 5) { CHECK(aa_link_search_down(&s, IF) == AA_OK && !aa_link_search_away(&s, &e)); over(&s, NOW+59, link, e, AA_LINK_DOWN); continue; }
        if (how == 6) { // the same again after a rejoin is another link
            CHECK(aa_link_search_rejoin(&s, IF, NOW+59, END) == AA_OK);
            aa_link_search_back(&s, link, mac); aa_link_search_back(&s, s.link, mac);
            CHECK(aa_link_search_keep(&s, &e, GRACE) == AA_LINK_STALE);
            CHECK(aa_link_search_direct(&s, s.link, NOW+59, mac) == AA_OK && use(e, &s, NOW+59) == AA_ENDPOINT_LINK);
            CHECK(!aa_link_search_forget(&s, s.link, mac, 1) && !s.peers.count);
            continue;
        }
        if (how == 7 && dns) { packet('a', 0); CHECK(aa_link_search_response(&s, link, NOW+59, pkt, len) == AA_OK); }
        if (how == 8) { // chosen again: the time goes on
            CHECK(aa_link_search_keep(&s, &e, GRACE) == AA_OK && s.peers.count == 2);
        }
        if (how == 0) {
            aa_link_search_back(&s, link, mac);
            CHECK(!aa_link_search_away(&s, &e) && use(e, &s, NOW+500) == AA_ENDPOINT_OK);
            CHECK(aa_link_search_forget(&s, link, mac, 1) == 1 && use(e, &s, NOW+510) == AA_ENDPOINT_OK);
            CHECK(use(e, &s, NOW+510+GRACE-1) == AA_ENDPOINT_OK);
            aa_link_search_back(&s, link, mac);
            rows = 2;
        }
        CHECK(use(e, &s, NOW+600) == want && s.peers.count == rows && !aa_link_search_away(&s, &e));
        if (want) { // too late
            aa_link_search_back(&s, link, mac);
            CHECK(use(e, &s, NOW+600) == want);
        }
    }
    aa_link_search s = {0};
    aa_link link = up(&s, IF, NOW, UINT64_MAX);
    CHECK(aa_link_search_direct(&s, link, NOW, mac) == AA_OK);
    aa_endpoint e = pick(&s, NOW), none = {0};
    CHECK(aa_link_search_keep(NULL, &e, 1) == AA_LINK_ARGUMENT && aa_link_search_keep(&s, &none, 1) == AA_LINK_ARGUMENT);
    none.status = AA_ENDPOINT_GONE; CHECK(aa_link_search_keep(&s, &none, 1) == AA_LINK_ARGUMENT);
    CHECK(!aa_link_search_away(NULL, &e) && !aa_link_search_away(&s, NULL) && !aa_link_search_away(&s, &e));
    CHECK(aa_link_search_keep(&s, &e, UINT64_MAX) == AA_OK && aa_link_search_forget(&s, link, mac, 1));
    CHECK(aa_link_search_current(&s, UINT64_MAX-1, &p, &l) == AA_OK && p->count == 1); // no overflow
    CHECK(aa_link_search_keep(&s, NULL, 0) == AA_OK && !s.peers.count);
    s = (aa_link_search){0};
    link = up(&s, IF, NOW, END);
    CHECK(aa_link_search_direct(&s, link, NOW, mac) == AA_OK);
    e = pick(&s, NOW);
    CHECK(aa_link_search_keep(&s, &e, 0) == AA_OK && aa_link_search_forget(&s, link, mac, 1));
    CHECK(use(e, &s, NOW) == AA_ENDPOINT_GONE);
}

int main(void) {
    test_flow(); test_reused_index(); test_rejoin(); test_stale();
    test_expiry(); test_refused(); test_exhausted(); test_direct(); test_keep();
    puts("PASS link search: flow reused-index rejoin stale expiry refused exhausted direct keep");
}
