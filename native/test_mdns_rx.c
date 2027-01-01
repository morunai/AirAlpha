// Offline tests, built plain and with UBSan by test_mdns_rx.py. Every msghdr is made here,
// so they show how records are judged, not what a kernel delivers.
#ifdef __APPLE__
#define __APPLE_USE_RFC_3542
#elif !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "mdns_rx.h"
#include "discovery.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define BAD(status) CHECK(check() == (status))
enum { IF = 7, INFO = sizeof(struct in6_pktinfo) };

static const uint8_t GROUP[16] = {0xff, 2, [15] = 0xfb};
static const uint8_t PEER[16] = {0xfe, 0x80, [15] = 9}, OWN[16] = {0xfe, 0x80, [15] = 1};

static uint8_t buf[AA_MAX_PACKET + 1], area[512], *control;
static struct sockaddr_in6 from;
static struct iovec iov;
static struct msghdr m;
static ssize_t received;
static uint32_t ifindex;
static const uint8_t *local;

// Appends one record with the given cmsg_len, and room for size data bytes.
static void record(int level, int type, size_t length, const void *data, size_t size) {
    struct cmsghdr h;
    size_t at = m.msg_controllen;
    CHECK(at + CMSG_SPACE(size) <= sizeof area - 1);
    memset(&h, 0, sizeof h);
    h.cmsg_level = level; h.cmsg_type = type;
    h.cmsg_len = length;
    memcpy(control + at, &h, sizeof h);
    if (size) memcpy(control + at + CMSG_LEN(0), data, size);
    m.msg_controllen += CMSG_SPACE(size);
}
static void pktinfo(const uint8_t *to, unsigned index) {
    struct in6_pktinfo info;
    memset(&info, 0, sizeof info);
    memcpy(&info.ipi6_addr, to, 16);
    info.ipi6_ifindex = index;
    record(IPPROTO_IPV6, IPV6_PKTINFO, CMSG_LEN(INFO), &info, INFO);
}
static void hops(void) {
    int v = 255;
    record(IPPROTO_IPV6, IPV6_HOPLIMIT, CMSG_LEN(sizeof v), &v, sizeof v);
}
// A valid datagram, without control data.
static void bare(void) {
    memset(&from, 0, sizeof from);
    from.sin6_family = AF_INET6;
    from.sin6_port = htons(5353);
    from.sin6_scope_id = IF;
    memcpy(&from.sin6_addr, PEER, 16);
    iov = (struct iovec){buf, sizeof buf};
    memset(&m, 0, sizeof m);
    memset(area, 0, sizeof area);
    control = area;
    m.msg_name = &from; m.msg_namelen = sizeof from;
    m.msg_iov = &iov; m.msg_iovlen = 1;
    m.msg_control = control;
    received = 100; ifindex = IF; local = NULL;
}
static void good(void) { bare(); pktinfo(GROUP, IF); }

static int check(void) {
    static const aa_mdns_rx none;
    aa_mdns_rx out;
    memset(&out, 0xa5, sizeof out);
    int status = aa_mdns_rx_check(&out, &m, received, ifindex, local);
    if (status) {
        CHECK(out.payload == none.payload && !out.length && !out.scope_id && !out.multicast);
        CHECK(!memcmp(out.source, none.source, 16));
    } else {
        CHECK(out.payload == buf && out.length == (size_t)received && out.scope_id == IF);
        CHECK(!memcmp(out.source, &from.sin6_addr, 16));
        CHECK(out.multicast == !local);
    }
    return status;
}

static void arguments(void) {
    good(); CHECK(aa_mdns_rx_check(NULL, &m, received, ifindex, NULL) == AA_MDNS_RX_ARGUMENT);
    aa_mdns_rx out;
    CHECK(aa_mdns_rx_check(&out, NULL, received, ifindex, NULL) == AA_MDNS_RX_ARGUMENT);
    good(); received = -1; BAD(AA_MDNS_RX_ARGUMENT);
    good(); ifindex = 0; BAD(AA_MDNS_RX_ARGUMENT);
    good(); m.msg_iov = NULL; BAD(AA_MDNS_RX_ARGUMENT);
    good(); iov.iov_base = NULL; BAD(AA_MDNS_RX_ARGUMENT);
    good(); m.msg_iovlen = 0; BAD(AA_MDNS_RX_ARGUMENT);
    struct iovec two[2] = {{buf, 50}, {buf + 50, 50}};
    good(); m.msg_iov = two; m.msg_iovlen = 2; BAD(AA_MDNS_RX_ARGUMENT);
    good(); local = GROUP; BAD(AA_MDNS_RX_ARGUMENT);
}
static void lengths(void) {
    good(); m.msg_flags = MSG_TRUNC; BAD(AA_MDNS_RX_TRUNCATED);
    good(); m.msg_flags = MSG_CTRUNC; BAD(AA_MDNS_RX_TRUNCATED);
    good(); iov.iov_len = 99; BAD(AA_MDNS_RX_TRUNCATED);
    good(); iov.iov_len = 100; BAD(AA_MDNS_RX_OK);
    good(); m.msg_flags = MSG_OOB; BAD(AA_MDNS_RX_FLAGS);
#ifdef MSG_ERRQUEUE
    good(); m.msg_flags = MSG_ERRQUEUE; BAD(AA_MDNS_RX_FLAGS);
#endif
    good(); received = 0; BAD(AA_MDNS_RX_LENGTH);
    good(); received = 11; BAD(AA_MDNS_RX_LENGTH);
    good(); received = 12; BAD(AA_MDNS_RX_OK);
    good(); received = AA_MAX_PACKET; BAD(AA_MDNS_RX_OK);
    good(); received = AA_MAX_PACKET + 1; BAD(AA_MDNS_RX_LENGTH);
}
static void sources(void) {
    good(); m.msg_name = NULL; BAD(AA_MDNS_RX_SOURCE);
    good(); m.msg_namelen = 0; BAD(AA_MDNS_RX_SOURCE);
    good(); m.msg_namelen = sizeof from - 1; BAD(AA_MDNS_RX_SOURCE);
    good(); m.msg_namelen = sizeof from + 1; BAD(AA_MDNS_RX_SOURCE);
    good(); from.sin6_family = AF_INET; BAD(AA_MDNS_RX_SOURCE);
    good(); from.sin6_port = htons(5354); BAD(AA_MDNS_RX_SOURCE);
    good(); from.sin6_port = 0; BAD(AA_MDNS_RX_SOURCE);
    good(); from.sin6_scope_id = 0; BAD(AA_MDNS_RX_SOURCE);
    good(); from.sin6_scope_id = IF + 1; BAD(AA_MDNS_RX_SOURCE);
    static const struct { uint8_t a, b; int status; } prefix[] = {
        {0xfe, 0x80, 0}, {0xfe, 0xbf, 0}, {0xfe, 0x7f, AA_MDNS_RX_SOURCE},
        {0xfe, 0xc0, AA_MDNS_RX_SOURCE}, {0x20, 0x80, AA_MDNS_RX_SOURCE},
        {0xff, 0x82, AA_MDNS_RX_SOURCE}, {0, 0, AA_MDNS_RX_SOURCE}};
    for (size_t i = 0; i < sizeof prefix / sizeof *prefix; ++i) {
        good();
        from.sin6_addr.s6_addr[0] = prefix[i].a; from.sin6_addr.s6_addr[1] = prefix[i].b;
        BAD(prefix[i].status);
    }
    static const uint8_t mapped[16] = {[10] = 0xff, 0xff, 169, 254, 0, 1};
    good(); memcpy(&from.sin6_addr, mapped, 16); BAD(AA_MDNS_RX_SOURCE);
}
static void destinations(void) {
    bare(); pktinfo(GROUP, IF + 1); BAD(AA_MDNS_RX_INTERFACE);
    bare(); pktinfo(GROUP, 0); BAD(AA_MDNS_RX_INTERFACE);
    bare(); pktinfo(OWN, IF); BAD(AA_MDNS_RX_DESTINATION); // unicast was not asked for
    bare(); pktinfo(OWN, IF); local = OWN; BAD(AA_MDNS_RX_OK);
    bare(); pktinfo(PEER, IF); local = OWN; BAD(AA_MDNS_RX_DESTINATION);
    bare(); pktinfo(OWN, IF + 1); local = OWN; BAD(AA_MDNS_RX_INTERFACE);
    // Multicast stays accepted when unicast is allowed.
    good();
    aa_mdns_rx out;
    CHECK(aa_mdns_rx_check(&out, &m, received, IF, OWN) == AA_MDNS_RX_OK && out.multicast == 1);
    for (int bit = 0; bit < 128; ++bit) { // every address one bit away from either
        uint8_t to[16];
        memcpy(to, GROUP, 16); to[bit / 8] ^= (uint8_t)(1 << bit % 8);
        bare(); pktinfo(to, IF); local = OWN; BAD(AA_MDNS_RX_DESTINATION);
        memcpy(to, OWN, 16); to[bit / 8] ^= (uint8_t)(1 << bit % 8);
        bare(); pktinfo(to, IF); local = OWN; BAD(AA_MDNS_RX_DESTINATION);
    }
}
static void controls(void) {
    struct in6_pktinfo info;
    memset(&info, 0, sizeof info);
    memcpy(&info.ipi6_addr, GROUP, 16); info.ipi6_ifindex = IF;

    bare(); BAD(AA_MDNS_RX_CONTROL);
    good(); m.msg_control = NULL; BAD(AA_MDNS_RX_CONTROL);
    bare(); hops(); BAD(AA_MDNS_RX_CONTROL);
    bare(); hops(); pktinfo(GROUP, IF); hops(); BAD(AA_MDNS_RX_OK);
    good(); pktinfo(GROUP, IF); BAD(AA_MDNS_RX_CONTROL); // even if both agree
    bare(); record(SOL_SOCKET, IPV6_PKTINFO, CMSG_LEN(INFO), &info, INFO); BAD(AA_MDNS_RX_CONTROL);
    bare(); record(IPPROTO_IPV6, IPV6_PKTINFO, CMSG_LEN(INFO - 1), &info, INFO); BAD(AA_MDNS_RX_CONTROL);
    bare(); record(IPPROTO_IPV6, IPV6_PKTINFO, CMSG_LEN(INFO + 1), &info, INFO); BAD(AA_MDNS_RX_CONTROL);
    // Too long for its type, with the space really there.
    uint8_t wide[INFO + 8] = {0};
    memcpy(wide, &info, INFO);
    bare(); record(IPPROTO_IPV6, IPV6_PKTINFO, CMSG_LEN(sizeof wide), wide, sizeof wide); BAD(AA_MDNS_RX_CONTROL);
    // Bad lengths of an unrelated record, before and after the good one.
    const size_t lengths[] = {0, 1, CMSG_LEN(0) - 1, CMSG_SPACE(4) + 200, 0x7fffffff, 0xffffffff};
    for (size_t i = 0; i < sizeof lengths / sizeof *lengths; ++i) {
        bare(); record(IPPROTO_IPV6, IPV6_HOPLIMIT, lengths[i], "\0\0\0", 4); pktinfo(GROUP, IF);
        BAD(AA_MDNS_RX_CONTROL);
        good(); record(IPPROTO_IPV6, IPV6_HOPLIMIT, lengths[i], "\0\0\0", 4); BAD(AA_MDNS_RX_CONTROL);
    }
    bare(); record(SOL_SOCKET, 99, CMSG_LEN(0), NULL, 0); pktinfo(GROUP, IF); BAD(AA_MDNS_RX_OK);
    // A record with odd size is followed by padding, which the last one may lack.
    bare(); record(SOL_SOCKET, 99, CMSG_LEN(1), "x", 1); pktinfo(GROUP, IF); BAD(AA_MDNS_RX_OK);
    good();
    size_t last = m.msg_controllen;
    record(SOL_SOCKET, 99, CMSG_LEN(1), "x", 1); m.msg_controllen = last + CMSG_LEN(1); BAD(AA_MDNS_RX_OK);

    // Every shorter control length, ending at an unreadable page, so an over-read crashes.
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *map = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    CHECK(map != MAP_FAILED && !mprotect(map + page, page, PROT_NONE));
    good();
    for (size_t n = 0; n <= CMSG_LEN(INFO); ++n) {
        m.msg_control = map + page - n; m.msg_controllen = n;
        memcpy(m.msg_control, area, n);
        BAD(n < CMSG_LEN(INFO) ? AA_MDNS_RX_CONTROL : AA_MDNS_RX_OK);
    }
    CHECK(!munmap(map, 2 * page));
    // Unaligned name and control storage.
    static uint8_t odd[sizeof from + 1];
    bare(); control = area + 1; m.msg_control = control; pktinfo(GROUP, IF);
    memcpy(odd + 1, &from, sizeof from); m.msg_name = odd + 1;
    BAD(AA_MDNS_RX_OK);
}

int main(void) {
    good(); BAD(AA_MDNS_RX_OK);
    arguments();
    lengths();
    sources();
    destinations();
    controls();
    puts("PASS mdns_rx");
    return 0;
}
