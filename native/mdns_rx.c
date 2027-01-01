#ifdef __APPLE__
#define __APPLE_USE_RFC_3542 // for IPV6_PKTINFO
#elif !defined(_GNU_SOURCE)
#define _GNU_SOURCE // for struct in6_pktinfo
#endif
#include "mdns_rx.h"
#include "discovery.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/uio.h>

enum { MDNS_PORT = 5353, DNS_HEADER = 12 };
static const uint8_t GROUP[16] = {0xff, 2, [15] = 0xfb};

static int link_local(const uint8_t *a) { return a[0] == 0xfe && (a[1] & 0xc0) == 0x80; }

// Finds the only IPV6_PKTINFO. Walks by offset and copies, because CMSG_NXTHDR stops
// silently at a bad length on some systems, and the buffer may be unaligned.
static int packet_info(struct in6_pktinfo *info, const struct msghdr *m) {
    const uint8_t *control = m->msg_control;
    size_t left = m->msg_controllen;
    int found = 0;
    if (!control) return AA_MDNS_RX_CONTROL;
    while (left >= sizeof(struct cmsghdr)) {
        struct cmsghdr h;
        memcpy(&h, control, sizeof h);
        size_t size = h.cmsg_len;
        if (size < CMSG_LEN(0) || size > left) return AA_MDNS_RX_CONTROL;
        if (h.cmsg_level == IPPROTO_IPV6 && h.cmsg_type == IPV6_PKTINFO) {
            if (found++ || size != CMSG_LEN(sizeof *info)) return AA_MDNS_RX_CONTROL;
            memcpy(info, control + CMSG_LEN(0), sizeof *info);
        }
        size_t step = CMSG_SPACE(size - CMSG_LEN(0));
        if (step >= left) break; // the last record may lack its padding
        control += step;
        left -= step;
    }
    return found ? AA_MDNS_RX_OK : AA_MDNS_RX_CONTROL;
}

int aa_mdns_rx_check(aa_mdns_rx *out, const struct msghdr *m, ssize_t received,
                     uint32_t ifindex, const uint8_t local[16]) {
    if (!out) return AA_MDNS_RX_ARGUMENT;
    *out = (aa_mdns_rx){0};
    if (!m || received < 0 || !ifindex || (local && !link_local(local)) ||
        m->msg_iovlen != 1 || !m->msg_iov || !m->msg_iov->iov_base)
        return AA_MDNS_RX_ARGUMENT;

    size_t length = (size_t)received;
    // With MSG_TRUNC as an input flag, Linux returns the full size, beyond the buffer.
    if (m->msg_flags & (MSG_TRUNC | MSG_CTRUNC) || length > m->msg_iov->iov_len)
        return AA_MDNS_RX_TRUNCATED;
    if (m->msg_flags & MSG_OOB) return AA_MDNS_RX_FLAGS;
#ifdef MSG_ERRQUEUE
    if (m->msg_flags & MSG_ERRQUEUE) return AA_MDNS_RX_FLAGS; // holds our own packet
#endif
    if (length < DNS_HEADER || length > AA_MAX_PACKET) return AA_MDNS_RX_LENGTH;

    struct sockaddr_in6 from;
    if (!m->msg_name || m->msg_namelen != sizeof from) return AA_MDNS_RX_SOURCE;
    memcpy(&from, m->msg_name, sizeof from);
    if (from.sin6_family != AF_INET6 || from.sin6_port != htons(MDNS_PORT) ||
        !link_local(from.sin6_addr.s6_addr) || from.sin6_scope_id != ifindex)
        return AA_MDNS_RX_SOURCE;

    struct in6_pktinfo info;
    int status = packet_info(&info, m);
    if (status) return status;
    if (info.ipi6_ifindex != ifindex) return AA_MDNS_RX_INTERFACE;
    int multicast = !memcmp(&info.ipi6_addr, GROUP, 16);
    if (!multicast && (!local || memcmp(&info.ipi6_addr, local, 16)))
        return AA_MDNS_RX_DESTINATION;

    *out = (aa_mdns_rx){.payload = m->msg_iov->iov_base, .length = length,
                        .scope_id = ifindex, .multicast = (uint8_t)multicast};
    memcpy(out->source, &from.sin6_addr, 16);
    return AA_MDNS_RX_OK;
}
