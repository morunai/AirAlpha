// Offline. From the repository root:
// clang -std=c11 -Wall -Wextra -Werror -g -O1 -fsanitize=undefined \
//   -fno-sanitize-recover=all -fstack-protector-all \
//   native/discovery.c native/test_discovery.c -o /tmp/td && /tmp/td
// Guard pages catch packet over-reads. ASan hangs at startup on some macOS versions.
#include "discovery.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define SVC "\x08_airdrop\x04_tcp\x05local"     // literal NUL supplies the root
#define HOST "\x04host\x05local"
#define INST "\x04" "a.b1" "\xc0\x0c"           // dot inside a label, service at 12
enum { PTR = 12, TXT = 16, AAAA = 28, SRV = 33 };

static uint8_t pkt[AA_MAX_PACKET + 1];
static size_t len;
static const uint8_t ip1[16] = {0xfe, 0x80, [15] = 1}, ip2[16] = {0xfe, 0x80, [15] = 2};

static void raw(const void *p, size_t n) { CHECK(len + n <= sizeof pkt); memcpy(pkt+len, p, n); len += n; }
static void u16(unsigned v) { uint8_t b[] = {(uint8_t)(v >> 8), (uint8_t)v}; raw(b, 2); }

// Starts with one question, which pins the service name at offset 12.
static void begin(void) {
    len = 0;
    raw("\0\0\x84\0\0\1\0\0\0\0\0\0", 12);
    raw(SVC, sizeof SVC);
    u16(PTR); u16(1);
}
static void rr(int count_at, const void *name, size_t n, unsigned type, unsigned ttl,
               const void *data, size_t size) {
    raw(name, n); u16(type); u16(type == PTR ? 1 : 0x8001); u16(0); u16(ttl); u16((unsigned)size);
    raw(data, size);
    ++pkt[count_at+1];
}
enum { AN = 6, NS = 8, AR = 10 };
#define RR(at, name, type, ttl, data) rr(at, name, sizeof(name)-1, type, ttl, data, sizeof(data)-1)
#define SRVDATA "\0\0\0\0\x22\x42" HOST "\0"    // port 8770
static void ptr(unsigned ttl) { RR(AN, "\xc0\x0c", PTR, ttl, INST); }
static void srv(unsigned ttl) { RR(AR, INST, SRV, ttl, SRVDATA); }
static void addr(unsigned ttl, const uint8_t *ip) { rr(AR, HOST, sizeof HOST, AAAA, ttl, ip, 16); }

// Copy touching an inaccessible page, alternately after and before it.
static int feed_n(aa_peers *s, size_t n) {
    enum { PAGE = 65536 }; // multiple of every supported page size
    static uint8_t *map;
    static unsigned turn;
    if (!map) {
        map = mmap(NULL, 3*PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
        CHECK(map != MAP_FAILED);
        CHECK(!mprotect(map+PAGE, PAGE, PROT_READ | PROT_WRITE));
    }
    uint8_t *copy = ++turn & 1 ? map + 2*PAGE - n : map + PAGE;
    memcpy(copy, pkt, n);
    return aa_response(s, copy, n);
}
static int feed(aa_peers *s) { return feed_n(s, len); }

static void full(void) {
    begin(); ptr(120); srv(120); RR(AR, INST, TXT, 120, "\x09" "flags=136"); addr(120, ip1);
}

static void rejects(aa_peers *s) {
    aa_peers before = *s;
    CHECK(feed(s) == AA_MALFORMED && !memcmp(&before, s, sizeof before));
}

static void queries(void) {
    static const uint8_t want[] = "\0\0\0\0\0\1\0\0\0\0\0\0" SVC "\0\0\x0c\0\1";
    uint8_t q[AA_MAX_QUERY];
    size_t n = sizeof want - 1;
    CHECK(aa_query_browse(q, sizeof q, 0) == n && !memcmp(q, want, n));
    CHECK(aa_query_browse(q, n, 1) == n && q[n-2] == 0x80 && q[n-1] == 1);
    CHECK(!aa_query_browse(q, n-1, 0) && !aa_query_browse(NULL, 99, 0));
    aa_peer p = {0};
    CHECK(!aa_query_resolve(q, sizeof q, &p, 0) && !aa_query_resolve(q, sizeof q, NULL, 0));
    memcpy(p.instance, "\4a.b1", 5);
    static const uint8_t resolve[] = "\0\0\0\0\0\2\0\0\0\0\0\0\4a.b1" SVC
        "\0\0\x21\0\1\xc0\x0c\0\x10\0\1";
    n = sizeof resolve - 1;
    CHECK(aa_query_resolve(q, n, &p, 0) == n && !memcmp(q, resolve, n));
    CHECK(!aa_query_resolve(q, n-1, &p, 0));
    p.port = 8770;
    memcpy(p.host, HOST, sizeof HOST);
    static const uint8_t address[] = "\0\0\0\0\0\1\0\0\0\0\0\0" HOST "\0\0\x1c\0\1";
    n = sizeof address - 1;
    CHECK(aa_query_resolve(q, sizeof q, &p, 0) == n && !memcmp(q, address, n));
    p.has_ipv6 = 1;
    CHECK(!aa_query_resolve(q, sizeof q, &p, 0));
}

static void resolved(const aa_peers *s) {
    const aa_peer *p = s->peer;
    CHECK(s->count == 1 && !memcmp(p->instance, "\4a.b1", 5) && p->port == 8770);
    CHECK(!memcmp(p->host, HOST, sizeof HOST) && p->has_ipv6 && !memcmp(p->ipv6, ip1, 16));
    CHECK(p->has_flags && p->flags == 136);
}

static void responses(void) {
    aa_peers s = {0};
    full(); CHECK(feed(&s) == AA_OK); resolved(&s);
    CHECK(feed(&s) == AA_OK); resolved(&s); // duplicate packet

    memset(&s, 0, sizeof s); // reversed record order, upper-case owner
    begin(); addr(120, ip1); RR(AR, INST, TXT, 120, "\1x\x09" "FLAGS=136\x07" "flags=1");
    RR(AR, "\4A.B1" "\x08_AirDrop\x04_TCP\x05LOCAL\0", SRV, 120, SRVDATA);
    ptr(120);
    // PTR must be in the answer section. Here it follows additionals, so count
    // everything as answers instead.
    pkt[AN+1] = 4; pkt[AR+1] = 0;
    CHECK(feed(&s) == AA_OK); resolved(&s);

    memset(&s, 0, sizeof s); // split across packets
    begin(); srv(120); CHECK(feed(&s) == AA_OK && s.count == 0); // only PTR adds
    begin(); ptr(120); CHECK(feed(&s) == AA_OK && s.count == 1 && !s.peer[0].port);
    begin(); srv(120); CHECK(feed(&s) == AA_OK && s.peer[0].port == 8770 && !s.peer[0].has_ipv6);
    begin(); addr(120, ip1); CHECK(feed(&s) == AA_OK && s.peer[0].has_ipv6);

    begin(); addr(0, ip2); CHECK(feed(&s) == AA_OK && s.peer[0].has_ipv6); // other address
    begin(); addr(0, ip1); CHECK(feed(&s) == AA_OK && !s.peer[0].has_ipv6);
    full(); feed(&s);
    begin(); RR(AR, INST, SRV, 120, "\0\0\0\0\x22\x42\5other\5local\0"); // host moved
    CHECK(feed(&s) == AA_OK && s.peer[0].port == 8770 && !s.peer[0].has_ipv6);
    full(); feed(&s);
    begin(); RR(AR, INST, SRV, 120, "\0\0\0\0\x22\x42\0"); // unavailable
    CHECK(feed(&s) == AA_OK && !s.peer[0].port && !s.peer[0].has_ipv6);
    full(); feed(&s);
    begin(); srv(0); CHECK(feed(&s) == AA_OK && !s.peer[0].port);
    begin(); ptr(0); srv(120); CHECK(feed(&s) == AA_OK && s.count == 0);

    // Off-link address, near-miss service and authority data are not used.
    static const uint8_t global[16] = {0x20, 1, [15] = 1};
    full(); feed(&s); begin(); addr(0, ip1); feed(&s);
    begin(); addr(120, global); CHECK(feed(&s) == AA_OK && !s.peer[0].has_ipv6);
    memset(&s, 0, sizeof s);
    begin(); RR(AN, "\xc0\x0c", PTR, 120, "\1a\1b\xc0\x0c"); CHECK(feed(&s) == AA_OK && !s.count);
    begin(); RR(AN, "\x09_airdropx\4_tcp\5local\0", PTR, 120, INST); CHECK(feed(&s) == AA_OK && !s.count);
    begin(); RR(NS, "\xc0\x0c", PTR, 120, INST); CHECK(feed(&s) == AA_OK && !s.count);

    full();
    pkt[2] = 0x04; CHECK(feed(&s) == AA_IGNORED && !s.count); // query
    pkt[2] = 0x8c; CHECK(feed(&s) == AA_IGNORED);             // opcode
    pkt[2] = 0x84; pkt[3] = 3; CHECK(feed(&s) == AA_IGNORED); // rcode
}

static void flags(void) {
    static const struct { const char *txt; int size, ok; uint32_t value; } t[] = {
        {"\x10" "flags=4294967295", 17, 1, UINT32_MAX}, {"\x10" "flags=4294967296", 17, 0, 0},
        {"\6flags=", 7, 0, 0}, {"\5flags", 6, 0, 0}, {"\x08" "flags=-1", 9, 0, 0},
        {"\x07" "flags=x\x07" "flags=1", 16, 0, 0}, {"\x08" "flagsx=1", 9, 0, 0},
        {"\0", 1, 0, 0}, {"", 0, 0, 0}, {"\x07" "flags=0", 8, 1, 0}};
    for (size_t i = 0; i < sizeof t / sizeof *t; ++i) {
        aa_peers s = {0};
        begin(); ptr(120); rr(AR, INST, sizeof INST - 1, TXT, 120, t[i].txt, (size_t)t[i].size);
        CHECK(feed(&s) == AA_OK && s.count == 1);
        CHECK(s.peer[0].has_flags == t[i].ok && s.peer[0].flags == t[i].value);
    }
}

static void limits(void) {
    aa_peers s = {0};
    for (int i = 0; i <= AA_MAX_PEERS; ++i) {
        uint8_t d[] = {1, (uint8_t)('a'+i), 0xc0, 12};
        begin(); rr(AN, "\xc0\x0c", 2, PTR, 120, d, sizeof d);
        CHECK(feed(&s) == (i < AA_MAX_PEERS ? AA_OK : AA_FULL));
    }
    CHECK(s.count == AA_MAX_PEERS);
    begin(); RR(AN, "\xc0\x0c", PTR, 0, "\1b\xc0\x0c"); // remove from the middle
    CHECK(feed(&s) == AA_OK && s.count == AA_MAX_PEERS-1);
    CHECK(s.peer[0].instance[1] == 'a' && s.peer[1].instance[1] == 'c');

    // 63-byte label works. A 255-byte name is the longest legal one.
    uint8_t label[66]; label[0] = 63; memset(label+1, 'z', 63); label[64] = 0xc0; label[65] = 12;
    memset(&s, 0, sizeof s);
    begin(); rr(AN, "\xc0\x0c", 2, PTR, 120, label, sizeof label);
    CHECK(feed(&s) == AA_OK && s.count == 1 && s.peer[0].instance[0] == 63);
    uint8_t q[AA_MAX_QUERY], data[6+256] = {0, 0, 0, 0, 1, 1};
    for (int i = 0; i < 4; ++i) memcpy(data+6+64*i, label, 64);
    data[6+192] = 61; data[6+254] = 0;
    label[64] = 0xc0;
    begin(); rr(AR, label, 66, SRV, 120, data, 6+255);
    CHECK(feed(&s) == AA_OK && s.peer[0].port == 257);
    CHECK(aa_query_resolve(q, sizeof q, &s.peer[0], 1) == 12+255+4);
    data[6+192] = 62; data[6+254] = 'z'; data[6+255] = 0;
    begin(); rr(AR, label, 66, SRV, 120, data, 6+256); rejects(&s);
}

static void malformed(void) {
    aa_peers s = {0};
    full(); feed(&s);
    CHECK(aa_response(NULL, pkt, len) == AA_MALFORMED && aa_response(&s, NULL, 12) == AA_MALFORMED);
    full();
    for (size_t n = 0; n < len; ++n) { // every truncation
        aa_peers t = s;
        CHECK(feed_n(&t, n) == AA_MALFORMED && !memcmp(&s, &t, sizeof s));
    }
    full(); raw("", 1); rejects(&s);                                  // trailing byte
    full(); pkt[AR] = 0xff; rejects(&s);                              // inflated count
    // A valid goodbye before a damaged record must not be applied.
    begin(); ptr(0); RR(AR, INST, SRV, 120, "\0\0\0\0\1"); rejects(&s);
    begin(); RR(AN, "\xc0\x0c", PTR, 120, INST "\0"); rejects(&s);   // slack
    begin(); RR(AR, HOST "\0", AAAA, 120, "1234"); rejects(&s);
    begin(); RR(AR, INST, TXT, 120, "\x09" "flags=1"); rejects(&s);
    begin(); RR(AN, "\x40", PTR, 120, INST); rejects(&s);             // reserved label
    begin(); RR(AN, "\xc0\x02", PTR, 120, INST); rejects(&s);         // into header
    begin(); RR(AN, "\xff\xff", PTR, 120, INST); rejects(&s);         // beyond packet
    begin(); uint8_t self[] = {0xc0, (uint8_t)len};
    rr(AN, self, 2, PTR, 120, INST, sizeof INST - 1); rejects(&s);    // self loop
    begin(); uint8_t loop[] = {1, 'a', 0xc0, (uint8_t)len};
    rr(AN, loop, 4, PTR, 120, INST, sizeof INST - 1); rejects(&s);    // label loop
    memset(pkt, 0, sizeof pkt); pkt[2] = 0x84; len = sizeof pkt; rejects(&s);
}

static uint32_t seed = 1;
static uint32_t rnd(void) { seed ^= seed << 13; seed ^= seed >> 17; return seed ^= seed << 5; }

static void mutations(void) {
    enum { N = 500000 };
    unsigned seen[4] = {0};
    aa_peers s = {0};
    for (int i = 0; i < N; ++i) {
        full();
        for (unsigned k = rnd() % 5; k; --k) pkt[rnd() % 8 ? 12 + rnd() % (len-12) : rnd() % 12] = (uint8_t)rnd();
        size_t n = rnd() % 8 ? len : rnd() % (len+1);
        aa_peers before = s;
        int result = feed_n(&s, n);
        CHECK(result >= AA_MALFORMED && result <= AA_FULL && s.count <= AA_MAX_PEERS);
        ++seen[result+1];
        if (result == AA_MALFORMED || result == AA_IGNORED) CHECK(!memcmp(&before, &s, sizeof s));
        for (size_t k = 0; k < s.count; ++k) {
            uint8_t q[AA_MAX_QUERY];
            const aa_peer *p = &s.peer[k];
            CHECK(p->instance[0] && p->instance[0] < 64);
            CHECK(!p->has_ipv6 || (p->port && p->ipv6[0] == 0xfe));
            CHECK(!!aa_query_resolve(q, sizeof q, p, 0) == !(p->port && p->has_ipv6));
        }
        if (!(rnd() % 64)) memset(&s, 0, sizeof s);
    }
    CHECK(seen[0] && seen[1] && seen[2] && seen[3]);
    printf("mutations: %d (malformed %u, ok %u, ignored %u, full %u)\n", N, seen[0], seen[1], seen[2], seen[3]);
}

int main(void) {
    queries(); responses(); flags(); limits(); malformed(); mutations();
    puts("PASS: discovery codec");
}
