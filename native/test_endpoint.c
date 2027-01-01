// Offline unit tests, built plain and with UBSan by test_endpoint.py. Tables are
// changed through aa_response wherever real packets can produce the state.
#include "endpoint.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define SVC "\x08_airdrop\x04_tcp\x05local" // literal NUL supplies the root
enum { PTR = 12, TXT = 16, AAAA = 28, SRV = 33, NOW = 1000, END = 2000, PORT = 8770 };

static const aa_link LINK = {7, 3};
static uint8_t pkt[1024];
static size_t len;

static void raw(const void *p, size_t n) { CHECK(len + n <= sizeof pkt); memcpy(pkt+len, p, n); len += n; }
static void u16(unsigned v) { uint8_t b[] = {(uint8_t)(v >> 8), (uint8_t)v}; raw(b, 2); }

// One response holding one record.
static void feed(aa_peers *t, const void *name, size_t n, unsigned type, unsigned ttl,
                 const void *data, size_t size) {
    len = 0;
    raw("\0\0\x84\0\0\0\0\1\0\0\0\0", 12);
    raw(name, n); u16(type); u16(1); u16(0); u16(ttl); u16((unsigned)size); raw(data, size);
    CHECK(aa_response(t, pkt, len) == AA_OK);
}
// Peer c has instance "c" and host "hc.local".
static size_t instance(uint8_t *out, char c) {
    out[0] = 1; out[1] = (uint8_t)c;
    memcpy(out+2, SVC, sizeof SVC);
    return 2 + sizeof SVC;
}
static size_t host(uint8_t *out, char c) {
    memcpy(out, "\x02h?\x05local", 10);
    out[2] = (uint8_t)c;
    return 10;
}
static void ptr(aa_peers *t, char c, unsigned ttl) {
    uint8_t d[64];
    feed(t, SVC, sizeof SVC, PTR, ttl, d, instance(d, c));
}
static void srv(aa_peers *t, char c, char h, unsigned port, unsigned ttl) {
    uint8_t name[64], d[64] = {0};
    d[4] = (uint8_t)(port >> 8); d[5] = (uint8_t)port;
    feed(t, name, instance(name, c), SRV, ttl, d, 6 + host(d+6, h));
}
static void addr(aa_peers *t, char h, unsigned last, unsigned ttl) {
    uint8_t name[64], ip[16] = {0xfe, 0x80, [15] = (uint8_t)last};
    feed(t, name, host(name, h), AAAA, ttl, ip, 16);
}
static void txt(aa_peers *t, char c, const char *s) {
    uint8_t name[64];
    feed(t, name, instance(name, c), TXT, 120, s, strlen(s));
}
static void add(aa_peers *t, char c) {
    ptr(t, c, 120); srv(t, c, c, PORT, 120); addr(t, c, (uint8_t)c, 120);
}
static aa_peers table(const char *names) {
    aa_peers t = {0};
    while (*names) add(&t, *names++);
    return t;
}
static aa_endpoint chosen(const aa_peers *t, size_t i) {
    aa_endpoint e;
    memset(&e, 0xa5, sizeof e);
    CHECK(aa_endpoint_select(&e, t, i, LINK, NOW, END) == AA_ENDPOINT_OK);
    CHECK(!memcmp(&e.peer, &t->peer[i], sizeof e.peer));
    return e;
}
static int zero(const aa_endpoint_address *a) {
    static const uint8_t none[16];
    return !memcmp(a->ipv6, none, 16) && !a->scope_id && !a->port;
}
static void good(aa_endpoint *e, const aa_peers *t, uint64_t now, char c) {
    aa_endpoint_address a;
    memset(&a, 0xa5, sizeof a);
    CHECK(aa_endpoint_use(e, t, LINK, now, &a) == AA_ENDPOINT_OK);
    CHECK(a.ipv6[0] == 0xfe && a.ipv6[1] == 0x80 && a.ipv6[15] == c);
    CHECK(a.port == PORT && a.scope_id == LINK.scope_id);
}
// Fails with want, and stays failed even for the original table, link and time.
static void bad(aa_endpoint e, const aa_peers *t, aa_link l, uint64_t now,
                const aa_peers *original, int want) {
    aa_endpoint_address a;
    memset(&a, 0xa5, sizeof a);
    CHECK(aa_endpoint_use(&e, t, l, now, &a) == want && zero(&a));
    memset(&a, 0xa5, sizeof a);
    CHECK(aa_endpoint_use(&e, original, LINK, NOW, &a) == want && zero(&a));
    CHECK(e.status == want && !e.peer.port && !e.link.scope_id);
}
static void refuse(const aa_peers *t, size_t i, aa_link l, uint64_t now, uint64_t end, int want) {
    aa_peers any = table("a");
    aa_endpoint e = chosen(&any, 0); // failure must also replace a usable selection
    aa_endpoint_address a;
    CHECK(aa_endpoint_select(&e, t, i, l, now, end) == want && e.status == want && !e.peer.port);
    CHECK(aa_endpoint_use(&e, &any, LINK, NOW, &a) == want && zero(&a));
}

static void test_shifts(void) {
    aa_peers t = table("abcd");
    aa_endpoint e = chosen(&t, 2);
    good(&e, &t, NOW, 'c');
    ptr(&t, 'a', 0);
    CHECK(t.count == 3 && t.peer[1].instance[1] == 'c' && t.peer[2].instance[1] == 'd');
    good(&e, &t, NOW, 'c');
    ptr(&t, 'b', 0);
    CHECK(t.peer[0].instance[1] == 'c');
    good(&e, &t, NOW+1, 'c');
    add(&t, 'a');
    ptr(&t, 'd', 0);
    good(&e, &t, NOW+2, 'c');
    t = table("xyzc"); // a new search
    good(&e, &t, NOW+3, 'c');
    for (size_t i = 0; i < t.count; ++i)
        for (size_t j = 0; j < t.count; ++j) {
            aa_peers s = t;
            aa_peer hold = s.peer[i]; s.peer[i] = s.peer[j]; s.peer[j] = hold;
            good(&e, &s, NOW+3, 'c');
        }
    char names[AA_MAX_PEERS+1] = "abcdefghijklmnop";
    t = table(names);
    e = chosen(&t, AA_MAX_PEERS-1);
    for (size_t i = 0; i < AA_MAX_PEERS-1; ++i) { ptr(&t, names[i], 0); good(&e, &t, NOW, 'p'); }
    CHECK(t.count == 1);
}

static void test_removed(void) {
    aa_peers o = table("abc"), t = o, none = {0};
    aa_endpoint e = chosen(&o, 1);
    ptr(&t, 'b', 0);
    CHECK(t.peer[1].instance[1] == 'c'); // another peer now has the old index
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_GONE);
    bad(e, &none, LINK, NOW, &o, AA_ENDPOINT_GONE);
    ptr(&t, 'b', 120); // back, but not resolved yet
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_CHANGED);
    e = chosen(&o, 2); // stale row behind count
    t = o; ptr(&t, 'c', 0); t.peer[2] = o.peer[2];
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_GONE);
}

static void test_changed(void) {
    aa_peers o = table("ab"), t;
    aa_endpoint e = chosen(&o, 1);
    t = o; srv(&t, 'b', 'b', PORT+1, 120); CHECK(t.peer[1].has_ipv6);
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_CHANGED);
    t = o; srv(&t, 'b', 'b', PORT, 0); // SRV withdrawn
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_CHANGED);
    t = o; addr(&t, 'b', 1, 120);
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_CHANGED);
    t = o; addr(&t, 'b', 'b', 0);
    CHECK(!t.peer[1].has_ipv6 && t.peer[1].ipv6[0] == 0xfe); // old bytes remain
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_CHANGED);
    t = o; srv(&t, 'b', 'q', PORT, 120); addr(&t, 'q', 'b', 120); // same address, new host
    CHECK(t.peer[1].has_ipv6);
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_CHANGED);
    // Changes to another peer, letter case, and TXT do not matter.
    t = o; srv(&t, 'a', 'a', 1, 120); addr(&t, 'a', 1, 120);
    t.peer[1].instance[1] = 'B'; t.peer[1].host[2] = 'B';
    txt(&t, 'b', "\x09" "flags=123");
    CHECK(t.peer[1].flags == 123);
    good(&e, &t, NOW, 'b');
    CHECK(!e.peer.has_flags);
    // Every byte of the row: only significant ones may matter, and all of them do.
    for (size_t i = 0; i < sizeof(aa_peer); ++i) {
        t = o;
        ((uint8_t *)&t.peer[1])[i] ^= 1;
        size_t h = offsetof(aa_peer, host), ip = offsetof(aa_peer, ipv6), p = offsetof(aa_peer, port);
        aa_endpoint c = e;
        if (i < 2) bad(c, &t, LINK, NOW, &o, AA_ENDPOINT_GONE);
        else if ((i >= h && i < h+10) || (i >= ip && i < ip+16) || i == p || i == p+1 ||
                 i == offsetof(aa_peer, has_ipv6)) bad(c, &t, LINK, NOW, &o, AA_ENDPOINT_CHANGED);
        else good(&c, &t, NOW, 'b');
    }
}

static void test_time(void) {
    aa_peers t = table("a");
    aa_endpoint e = chosen(&t, 0);
    bad(e, &t, LINK, END, &t, AA_ENDPOINT_EXPIRED);
    bad(e, &t, LINK, UINT64_MAX, &t, AA_ENDPOINT_EXPIRED);
    bad(e, &t, LINK, NOW-1, &t, AA_ENDPOINT_ARGUMENT);
    good(&e, &t, END-1, 'a');
    good(&e, &t, END-1, 'a');
    bad(e, &t, LINK, END-2, &t, AA_ENDPOINT_ARGUMENT); // went back since the last use
    refuse(&t, 0, LINK, END, END, AA_ENDPOINT_EXPIRED);
    refuse(&t, 0, LINK, END+1, END, AA_ENDPOINT_EXPIRED);
    refuse(&t, 0, LINK, 0, 0, AA_ENDPOINT_EXPIRED); // no default deadline
    CHECK(!aa_endpoint_select(&e, &t, 0, LINK, 0, UINT64_MAX));
    good(&e, &t, UINT64_MAX-1, 'a');
}

static void test_link(void) {
    aa_peers t = table("a");
    aa_endpoint e = chosen(&t, 0);
    const aa_link other[] = {{8, 3}, {7, 4}, {7, 2}, {0, 3}, {7, 0}, {0, 0}, {3, 7},
                             {7, 3 | 1ull << 32}};
    for (size_t i = 0; i < sizeof other / sizeof *other; ++i)
        bad(e, &t, other[i], NOW, &t, AA_ENDPOINT_LINK);
    refuse(&t, 0, (aa_link){0, 3}, NOW, END, AA_ENDPOINT_ARGUMENT);
    refuse(&t, 0, (aa_link){7, 0}, NOW, END, AA_ENDPOINT_ARGUMENT);
}

static void test_ambiguous(void) {
    aa_peers o = table("abc"), t = o;
    aa_endpoint e = chosen(&o, 1);
    t.peer[2] = t.peer[1]; // even an identical duplicate
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_AMBIGUOUS);
    refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_AMBIGUOUS);
    refuse(&t, 2, LINK, NOW, END, AA_ENDPOINT_AMBIGUOUS);
    t.peer[2].instance[1] = 'B'; t.peer[2].port = 1; t.peer[2].has_ipv6 = 0;
    bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_AMBIGUOUS);
    refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_AMBIGUOUS);
}

static void test_select(void) {
    aa_peers o = table("ab"), t;
    refuse(NULL, 0, LINK, NOW, END, AA_ENDPOINT_ARGUMENT);
    refuse(&o, 2, LINK, NOW, END, AA_ENDPOINT_ARGUMENT);
    refuse(&o, SIZE_MAX, LINK, NOW, END, AA_ENDPOINT_ARGUMENT);
    t = o; t.count = AA_MAX_PEERS+1; refuse(&t, 0, LINK, NOW, END, AA_ENDPOINT_ARGUMENT);
    t = o; t.peer[1].instance[0] = 0; refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_ARGUMENT);
    t = o; t.peer[1].instance[0] = 64; refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_ARGUMENT);
    t = o; ptr(&t, 'c', 120); refuse(&t, 2, LINK, NOW, END, AA_ENDPOINT_INCOMPLETE);
    srv(&t, 'c', 'c', PORT, 120); refuse(&t, 2, LINK, NOW, END, AA_ENDPOINT_INCOMPLETE);
    addr(&t, 'c', 'c', 120); (void)chosen(&t, 2);
    t = o; t.peer[1].port = 0; refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_INCOMPLETE);
    t = o; t.peer[1].ipv6[0] = 0x20; refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_INCOMPLETE);
    t = o; t.peer[1].ipv6[1] = 0xc0; refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_INCOMPLETE);
    t = o; t.peer[1].host[0] = 0; refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_INCOMPLETE);
    t = o; t.peer[1].host[0] = 64; refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_INCOMPLETE);
    t = o; memset(t.peer[1].host, 63, 255); refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_INCOMPLETE);
    // Longest names, ending exactly at the end of their arrays.
    t = o; memset(t.peer[1].instance, 63, 64); memset(t.peer[1].host, 1, 254); t.peer[1].host[254] = 0;
    aa_endpoint e = chosen(&t, 1);
    good(&e, &t, NOW, 'b');
}

// A direct peer, next to a DNS-SD row with the same address.
static void test_direct(void) {
    static const uint8_t ip[16] = {0xfe, 0x80, [8] = 2, [11] = 0xff, [12] = 0xfe, [15] = 9};
    aa_peers t = table("a"), o;
    aa_endpoint_address a;
    aa_endpoint e, d;
    memcpy(t.peer[0].ipv6, ip, 16);
    t.peer[t.count] = (aa_peer){.has_ipv6 = 1};
    memcpy(t.peer[t.count++].ipv6, ip, 16);
    CHECK(!aa_endpoint_is_direct(&t.peer[0]) && aa_endpoint_is_direct(&t.peer[1]));
    CHECK(!aa_endpoint_select(&e, &t, 1, LINK, NOW, END) && !aa_endpoint_select(&d, &t, 0, LINK, NOW, END));
    // No packet reaches the row, not even one for the root name, which is its empty host.
    static const uint8_t root[] = {0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 28, 0, 1, 0, 0, 0, 120,
                                   0, 16, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    CHECK(aa_response(&t, root, sizeof root) == AA_OK && !memcmp(t.peer[1].ipv6, ip, 16));
    uint8_t q[AA_MAX_QUERY];
    CHECK(!aa_query_resolve(q, sizeof q, &t.peer[1], 0));
    o = t;
    CHECK(!aa_endpoint_use(&e, &t, LINK, NOW, &a) && aa_endpoint_is_direct(&e.peer));
    CHECK(a.port == AA_ENDPOINT_DIRECT_PORT && a.scope_id == LINK.scope_id && !memcmp(a.ipv6, ip, 16));
    // Each needs its own row: neither stands in for the other.
    ptr(&t, 'a', 0);
    CHECK(t.count == 1 && !aa_endpoint_use(&e, &t, LINK, NOW, &a));
    bad(d, &t, LINK, NOW, &o, AA_ENDPOINT_GONE);
    t = o; --t.count; bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_GONE);
    t = o; t.peer[1].ipv6[15] = 8; bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_GONE);
    t = o; t.peer[1].port = 1; bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_GONE);
    t = o; t.peer[2] = t.peer[1]; t.count = 3; bad(e, &t, LINK, NOW, &o, AA_ENDPOINT_AMBIGUOUS);
    bad(e, &o, LINK, END, &o, AA_ENDPOINT_EXPIRED);
    bad(e, &o, (aa_link){LINK.scope_id, LINK.generation + 1}, NOW, &o, AA_ENDPOINT_LINK);
    t = o; t.peer[1].ipv6[0] = 0x20; refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_INCOMPLETE);
    t = o; t.peer[1].has_ipv6 = 0; refuse(&t, 1, LINK, NOW, END, AA_ENDPOINT_ARGUMENT);
}

static void test_arguments(void) {
    aa_peers t = table("a"), big = t;
    aa_endpoint e = chosen(&t, 0), none = {0};
    aa_endpoint_address a;
    CHECK(aa_endpoint_select(NULL, &t, 0, LINK, NOW, END) == AA_ENDPOINT_ARGUMENT);
    CHECK(aa_endpoint_use(NULL, &t, LINK, NOW, &a) == AA_ENDPOINT_ARGUMENT && zero(&a));
    bad(none, &t, LINK, NOW, &t, AA_ENDPOINT_ARGUMENT);
    bad(none, &t, (aa_link){0, 0}, 0, &t, AA_ENDPOINT_ARGUMENT);
    bad(e, NULL, LINK, NOW, &t, AA_ENDPOINT_ARGUMENT);
    big.count = AA_MAX_PEERS+1;
    bad(e, &big, LINK, NOW, &t, AA_ENDPOINT_ARGUMENT);
    aa_endpoint c = e;
    CHECK(aa_endpoint_use(&c, &t, LINK, NOW, NULL) == AA_ENDPOINT_ARGUMENT);
    CHECK(aa_endpoint_use(&c, &t, LINK, NOW, &a) == AA_ENDPOINT_ARGUMENT && zero(&a));
    CHECK(!aa_endpoint_select(&c, &t, 0, LINK, NOW, END)); // an explicit new selection works
    good(&c, &t, NOW, 'a');
    memset(&t, 0xff, sizeof t); // nothing points into the old table
    t = table("za");
    good(&e, &t, NOW, 'a');
}

int main(void) {
    test_shifts(); test_removed(); test_changed(); test_time();
    test_link(); test_ambiguous(); test_select(); test_direct(); test_arguments();
    puts("PASS endpoint: shifts removed changed time link ambiguous select direct arguments");
}
