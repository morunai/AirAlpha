// Offline tests with the real search and codec, built plain and with UBSan by
// test_mdns_input.py. Metadata is made here, so they do not show that a decoder fills it
// in correctly.
#include "mdns_input.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
enum { NOW = 1000, END = 2000, IF = 7, PTR_TTL = 40, INSTANCE = 44 };

static const uint8_t GROUP[16] = {0xff, 2, [15] = 0xfb};
static const uint8_t PEER[16] = {0xfe, 0x80, [15] = 9}, OWN[16] = {0xfe, 0x80, [15] = 1};

// Instance "a" at ha.local port 8770, fe80::a.
static const uint8_t ANSWER[] = {
    0, 0, 0x84, 0, 0, 0, 0, 3, 0, 0, 0, 0,
    8, '_', 'a', 'i', 'r', 'd', 'r', 'o', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0,
    0, 12, 0, 1, 0, 0, 0, 120, 0, 4, 1, 'a', 0xc0, 12,               // PTR
    0xc0, 43, 0, 33, 0x80, 1, 0, 0, 0, 120, 0, 16, 0, 0, 0, 0, 0x22, 0x42, // SRV
    2, 'h', 'a', 5, 'l', 'o', 'c', 'a', 'l', 0,
    0xc0, 65, 0, 28, 0x80, 1, 0, 0, 0, 120, 0, 16,                   // AAAA
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10
};

static uint8_t pkt[AA_MAX_PACKET + 1];
static uint8_t *unreadable; // a crash shows that a refused payload was read
static aa_link_search s;
static aa_mdns_input in;

// A running search with peer a, and a valid datagram for its link that adds peer b.
static void good(void) {
    s = (aa_link_search){0};
    CHECK(aa_link_search_up(&s, IF, NOW, END) == AA_OK);
    memset(pkt, 0, sizeof pkt);
    memcpy(pkt, ANSWER, sizeof ANSWER);
    in = (aa_mdns_input){.payload = pkt, .length = sizeof ANSWER, .source_port = 5353,
                         .destination_port = 5353, .interface = IF, .link = s.link};
    memcpy(in.source, PEER, 16);
    memcpy(in.destination, GROUP, 16);
    CHECK(aa_mdns_input_feed(&s, &in, NOW) == AA_OK && s.peers.count == 1);
    pkt[INSTANCE] = 'b';
}
static int feed(uint64_t now) { return aa_mdns_input_feed(&s, &in, now); }
static void accepted(void) { CHECK(feed(NOW+1) == AA_OK && s.peers.count == 2 && s.seen == NOW+1); }
// Refused without reading the payload or changing anything, even a clock or an expiry.
static void refused(int want) {
    aa_link_search before;
    memcpy(&before, &s, sizeof s);
    if (in.payload) in.payload = unreadable;
    CHECK(feed(NOW+1) == want && feed(0) == want && feed(END) == want);
    CHECK(!memcmp(&before, &s, sizeof s));
}
static int empty(void) {
    static const aa_peers none;
    return !memcmp(&s.peers, &none, sizeof none) && !s.link.scope_id && !s.link.generation;
}

static void test_arguments(void) {
    good(); accepted();
    const aa_peer *p = &s.peers.peer[0];
    CHECK(!memcmp(p->instance, "\1a", 2) && p->port == 8770 && p->has_ipv6);
    CHECK(!memcmp(p->host, "\2ha\5local", 10) && !memcmp(p->ipv6, ANSWER + sizeof ANSWER - 16, 16));
    good(); CHECK(aa_mdns_input_feed(NULL, &in, NOW) == AA_MDNS_INPUT_ARGUMENT);
    CHECK(aa_mdns_input_feed(&s, NULL, NOW) == AA_MDNS_INPUT_ARGUMENT);
    good(); in = (aa_mdns_input){0}; refused(AA_MDNS_INPUT_ARGUMENT);
    good(); in.payload = NULL; refused(AA_MDNS_INPUT_ARGUMENT);
    good(); in.link.scope_id = 0; refused(AA_MDNS_INPUT_ARGUMENT);
    good(); in.link.scope_id = in.interface = 0; refused(AA_MDNS_INPUT_ARGUMENT);
    good(); in.local = GROUP; refused(AA_MDNS_INPUT_ARGUMENT);
}

static void test_lengths(void) {
    const size_t bad[] = {0, 11, AA_MAX_PACKET + 1, SIZE_MAX};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        good(); in.length = bad[i]; refused(AA_MDNS_INPUT_LENGTH);
    }
    good(); pkt[7] = 0; in.length = 12; CHECK(feed(NOW) == AA_OK); // a header without records
    // The largest size: an additional TXT record of zeros fills the rest.
    good();
    size_t size = AA_MAX_PACKET - sizeof ANSWER - 11;
    uint8_t txt[11] = {[2] = 16, [4] = 1, [9] = (uint8_t)(size >> 8), [10] = (uint8_t)size};
    pkt[11] = 1;
    memcpy(pkt + sizeof ANSWER, txt, sizeof txt);
    in.length = AA_MAX_PACKET; accepted();
}

static void test_sources(void) {
    const uint16_t ports[] = {0, 5352, 5354, 0xe914 /* 5353 in the wrong byte order */};
    for (size_t i = 0; i < sizeof ports / sizeof *ports; ++i) {
        good(); in.source_port = ports[i]; refused(AA_MDNS_INPUT_SOURCE);
    }
    static const struct { uint8_t a, b, ok; } prefix[] = {
        {0xfe, 0x80, 1}, {0xfe, 0xbf, 1}, {0xfe, 0x7f, 0}, {0xfe, 0xc0, 0},
        {0x20, 0x80, 0}, {0xff, 0x82, 0}, {0, 0, 0}};
    for (size_t i = 0; i < sizeof prefix / sizeof *prefix; ++i) {
        good(); in.source[0] = prefix[i].a; in.source[1] = prefix[i].b;
        if (prefix[i].ok) accepted(); else refused(AA_MDNS_INPUT_SOURCE);
    }
    static const uint8_t mapped[16] = {[10] = 0xff, 0xff, 169, 254, 0, 1};
    good(); memcpy(in.source, mapped, 16); refused(AA_MDNS_INPUT_SOURCE);
}

static void test_destinations(void) {
    good(); in.interface = 0; refused(AA_MDNS_INPUT_INTERFACE);
    good(); in.interface = IF+1; refused(AA_MDNS_INPUT_INTERFACE);
    good(); in.link.scope_id = IF+1; refused(AA_MDNS_INPUT_INTERFACE);
    good(); in.destination_port = 0; refused(AA_MDNS_INPUT_DESTINATION);
    good(); in.destination_port = 5354; refused(AA_MDNS_INPUT_DESTINATION);
    good(); memcpy(in.destination, OWN, 16); refused(AA_MDNS_INPUT_DESTINATION); // not asked for
    good(); memcpy(in.destination, PEER, 16); in.local = OWN; refused(AA_MDNS_INPUT_DESTINATION);
    good(); memcpy(in.destination, OWN, 16); in.local = OWN; accepted();
    good(); memcpy(in.destination, OWN, 16); in.local = OWN; in.destination_port = 49152;
    refused(AA_MDNS_INPUT_DESTINATION);
    good(); in.local = OWN; accepted(); // multicast stays accepted
    for (int bit = 0; bit < 128; ++bit) // every address one bit away from either
        for (int own = 0; own < 2; ++own) {
            good(); in.local = OWN;
            memcpy(in.destination, own ? OWN : GROUP, 16);
            in.destination[bit / 8] ^= (uint8_t)(1 << bit % 8);
            refused(AA_MDNS_INPUT_DESTINATION);
        }
}

static void test_stale(void) {
    good();
    const aa_link old = in.link;
    const uint64_t wrong[] = {0, old.generation + 1, old.generation | 1ull << 32, UINT64_MAX};
    for (size_t i = 0; i < sizeof wrong / sizeof *wrong; ++i) {
        good(); in.link.generation = wrong[i]; in.payload = unreadable;
        CHECK(feed(NOW) == AA_LINK_STALE && s.peers.count == 1);
    }
    // Same index after a rejoin: a queued answer or goodbye has no effect.
    good();
    CHECK(aa_link_search_rejoin(&s, IF, NOW, END) == AA_OK);
    CHECK(feed(NOW) == AA_LINK_STALE && !s.peers.count);
    in.link = s.link; pkt[INSTANCE] = 'a';
    CHECK(feed(NOW) == AA_OK && s.peers.count == 1);
    pkt[PTR_TTL] = 0; in.link = old;
    CHECK(feed(NOW) == AA_LINK_STALE && s.peers.count == 1);
    in.link = s.link;
    CHECK(feed(NOW) == AA_OK && !s.peers.count);
    // Another index: consistent with its own capture, but not current.
    good();
    CHECK(aa_link_search_rejoin(&s, IF+1, NOW, END) == AA_OK);
    in.payload = unreadable;
    CHECK(feed(NOW) == AA_LINK_STALE && !s.peers.count);
    // Down, then up with the same index.
    good();
    CHECK(aa_link_search_down(&s, IF) == AA_OK);
    in.payload = unreadable;
    CHECK(feed(NOW) == AA_LINK_DOWN && empty());
    CHECK(aa_link_search_up(&s, IF, NOW, END) == AA_OK);
    CHECK(feed(NOW) == AA_LINK_STALE && !s.peers.count);
}

static void test_time(void) {
    good(); CHECK(feed(END-1) == AA_OK && s.peers.count == 2);
    in.payload = unreadable;
    CHECK(feed(END) == AA_LINK_EXPIRED && empty());
    CHECK(feed(NOW) == AA_LINK_EXPIRED && empty()); // an earlier time does not bring it back
    CHECK(aa_link_search_up(&s, IF, END, END+10) == AA_OK);
    CHECK(feed(END) == AA_LINK_STALE && !s.peers.count);
    good(); in.payload = unreadable;
    CHECK(feed(NOW-1) == AA_LINK_CLOCK && empty());
}

static void test_codec(void) {
    good();
    aa_peers before = s.peers;
    in.length = sizeof ANSWER - 1; CHECK(feed(NOW) == AA_MALFORMED);
    in.length = sizeof ANSWER + 1; CHECK(feed(NOW) == AA_MALFORMED);
    in.length = sizeof ANSWER;
    pkt[2] = 0; CHECK(feed(NOW) == AA_IGNORED); // a query
    CHECK(!memcmp(&before, &s.peers, sizeof before));
    pkt[2] = 0x84;
    for (int i = 1; i < AA_MAX_PEERS; ++i) { pkt[INSTANCE] = (uint8_t)('a' + i); CHECK(feed(NOW) == AA_OK); }
    pkt[INSTANCE] = 'z'; CHECK(feed(NOW) == AA_FULL && s.peers.count == AA_MAX_PEERS);
}

int main(void) {
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    void *map = mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(map != MAP_FAILED);
    unreadable = map;
    test_arguments(); test_lengths(); test_sources(); test_destinations();
    test_stale(); test_time(); test_codec();
    puts("PASS mdns_input: arguments lengths sources destinations stale time codec");
}
