// Offline tests of aa_lwip_mdns_feed with the real input check, search and codec, built
// plain and with UBSan by test_lwip_mdns.py. No lwIP code runs, so binding, joining, pbuf
// handling and stop are NOT tested here: lwip_mdns.c is only compiled.
#include "lwip_mdns.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
enum { NOW = 1000, END = 2000, IF = 7 };

// PTR record for instance "a".
static const uint8_t ANSWER[] = {
    0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0,
    8, '_', 'a', 'i', 'r', 'd', 'r', 'o', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0,
    0, 12, 0, 1, 0, 0, 0, 120, 0, 4, 1, 'a', 0xc0, 12
};
static const uint8_t OWN[16] = {0xfe, 0x80, [15] = 1};

static aa_link_search s;
static aa_mdns_input in;
static uint8_t udp[8];

static void good(void) {
    s = (aa_link_search){0};
    CHECK(aa_link_search_up(&s, IF, NOW, END) == AA_OK);
    in = (aa_mdns_input){.payload = ANSWER, .length = sizeof ANSWER, .source = {0xfe, 0x80, [15] = 9},
                         .destination = {0xff, 2, [15] = 0xfb}, .interface = IF, .link = s.link};
    const uint8_t header[8] = {0x14, 0xe9, 0x14, 0xe9, 0, sizeof ANSWER + 8, 0x12, 0x34};
    memcpy(udp, header, 8);
}
static int feed(uint32_t source_zone, uint32_t destination_zone) {
    return aa_lwip_mdns_feed(&s, &in, udp, source_zone, destination_zone, NOW + 1);
}
static void accepted(void) { CHECK(feed(IF, IF) == AA_OK && s.peers.count == 1 && s.seen == NOW + 1); }
static void refused(int want, uint32_t source_zone, uint32_t destination_zone) {
    aa_link_search before;
    memcpy(&before, &s, sizeof s);
    CHECK(feed(source_zone, destination_zone) == want);
    CHECK(!memcmp(&before, &s, sizeof s));
}

static void test_udp(void) {
    good(); accepted();
    CHECK(in.source_port == 5353 && in.destination_port == 5353);
    const int wrong[] = {0, 7, 8, sizeof ANSWER, sizeof ANSWER + 7, sizeof ANSWER + 9,
                         0xffff, (sizeof ANSWER + 8) << 8 /* wrong byte order */};
    for (size_t i = 0; i < sizeof wrong / sizeof *wrong; ++i) {
        good(); udp[4] = (uint8_t)(wrong[i] >> 8); udp[5] = (uint8_t)wrong[i];
        refused(AA_LWIP_MDNS_UDP, IF, IF);
    }
    good(); udp[6] = udp[7] = 0; refused(AA_LWIP_MDNS_UDP, IF, IF);
    good(); udp[6] = 0; accepted(); // half of a checksum may be zero
    good(); udp[7] = 0; accepted();
    // An empty datagram is consistent, but too short for DNS.
    good(); udp[5] = 8; in.length = 0; refused(AA_MDNS_INPUT_LENGTH, IF, IF);
    // 9000 bytes of payload use both length bytes.
    static uint8_t large[AA_MAX_PACKET + 1];
    good(); in.payload = large; in.length = AA_MAX_PACKET; udp[4] = 0x23; udp[5] = 0x30;
    CHECK(feed(IF, IF) == AA_IGNORED); // zeros are a query
    good(); in.payload = large; in.length = AA_MAX_PACKET + 1; udp[4] = 0x23; udp[5] = 0x31;
    refused(AA_MDNS_INPUT_LENGTH, IF, IF);
}

static void test_ports(void) {
    for (int i = 0; i < 4; ++i) {
        good(); udp[i] ^= 1;
        refused(i < 2 ? AA_MDNS_INPUT_SOURCE : AA_MDNS_INPUT_DESTINATION, IF, IF);
    }
}

static void test_zones(void) {
    good(); refused(AA_LWIP_MDNS_ZONE, 0, IF);
    good(); refused(AA_LWIP_MDNS_ZONE, IF, 0);
    good(); refused(AA_LWIP_MDNS_ZONE, IF + 1, IF);
    good(); refused(AA_LWIP_MDNS_ZONE, IF, IF + 1);
    good(); refused(AA_LWIP_MDNS_ZONE, IF + 256, IF); // not cut to 8 bits
    good(); in.interface = IF + 1; refused(AA_LWIP_MDNS_ZONE, IF, IF);
    // Consistent, but not the interface of the captured link.
    good(); in.interface = IF + 1; refused(AA_MDNS_INPUT_INTERFACE, IF + 1, IF + 1);
    good(); in.interface = 0; refused(AA_MDNS_INPUT_INTERFACE, 0, 0);
}

static void test_destination(void) {
    good(); memcpy(in.destination, OWN, 16); refused(AA_MDNS_INPUT_DESTINATION, IF, IF);
    good(); memcpy(in.destination, OWN, 16); in.local = OWN; accepted();
    good(); in.destination[15] = 1; in.local = OWN; refused(AA_MDNS_INPUT_DESTINATION, IF, IF);
}

static void test_generation(void) {
    good(); aa_link old = s.link;
    CHECK(aa_link_search_rejoin(&s, IF, NOW, END) == AA_OK);
    CHECK(feed(IF, IF) == AA_LINK_STALE && !s.peers.count);
    in.link = s.link; accepted();
    in.link = old; CHECK(feed(IF, IF) == AA_LINK_STALE && s.peers.count == 1);
    good();
    CHECK(aa_link_search_down(&s, IF) == AA_OK);
    CHECK(feed(IF, IF) == AA_LINK_DOWN && !s.peers.count);
}

int main(void) {
    test_udp(); test_ports(); test_zones(); test_destination(); test_generation();
    puts("PASS lwip_mdns feed: udp ports zones destination generation");
}
