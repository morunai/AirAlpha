#ifndef AIRALPHA_LWIPOPTS_H
#define AIRALPHA_LWIPOPTS_H
// lwIP configuration: IPv6 only, one thread, raw callback API. Everything that includes an
// lwIP header must be compiled with this file. Sizes are estimates, not measurements.

// One owner thread, no OS layer. SYS_LIGHTWEIGHT_PROT is off, so nothing here is locked.
#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_ASSERT_CORE_LOCKED() aa_lwip_check_owner()
// Leaves htons and the others to the system headers, which may then be included as well.
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1

// IPv6 with Ethernet framing. fe80::/10 and link-local multicast carry a zone, which is
// the lwIP netif index and not the kernel's sin6_scope_id.
#define LWIP_IPV4 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 1
#define LWIP_IPV6 1
#define LWIP_IPV6_SCOPES 1
#define LWIP_IPV6_MLD 1
#define LWIP_ICMP6 1
#define LWIP_IPV6_NUM_ADDRESSES 1
// Otherwise any neighbour can take our only address away by claiming it. AWDL has no such
// detection either.
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0

// Link-local only: no forwarding, address configuration or fragments. Received fragments
// are dropped. Datagrams to send must fit the MTU, which lwIP does not check then.
#define LWIP_IPV6_FORWARD 0
#define LWIP_IPV6_AUTOCONFIG 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0
#define LWIP_ND6_ALLOW_RA_UPDATES 0
#define LWIP_IPV6_DHCP6 0
#define LWIP_IPV6_FRAG 0
#define LWIP_IPV6_REASS 0

#define LWIP_TCP 1
#define LWIP_UDP 1
#define LWIP_RAW 0
#define LWIP_DNS 0
#define LWIP_STATS 0

// A new random number for each connection, instead of lwIP's predictable counter.
#define LWIP_HOOK_TCP_ISN(local, lport, remote, rport) \
    ((void)(local), (void)(lport), (void)(remote), (void)(rport), aa_lwip_random())
#define LWIP_TCP_TIMESTAMPS 0 // would send the uptime
// Reads options only in a SYN. lwIP would take a new MSS at any time, and then assert on
// segments that are already queued. No option for later was ever agreed. optlen is a variable
// of tcp_input.
#define LWIP_HOOK_TCP_INPACKET_PCB(pcb, hdr, optlen, opt1len, opt2, p) \
    ((void)((TCPH_FLAGS(hdr) & TCP_SYN) || ((optlen) = 0)), ERR_OK)

// 1500 byte MTU less the IPv6 and TCP headers. Lowered per connection to the netif's MTU.
#define TCP_MSS 1440
#define TCP_WND (16 * TCP_MSS)
#define TCP_SND_BUF (40 * TCP_MSS) // below 64 KiB, as there is no window scaling
#define TCP_SND_QUEUELEN (4 * TCP_SND_BUF / TCP_MSS)
#define TCP_OOSEQ_MAX_PBUFS 16     // leaves the other half of the pool for other packets
#define LWIP_TCP_KEEPALIVE 0

// For a radio that loses frames. lwIP counts a retransmission timeout in ticks of twice this
// and never goes below 3, which was 1.5 s with its default of 250 and is now 300 ms. An
// AWDL phone can be away for longer, which then costs some repeated segments. This is also
// how long an ACK is delayed. While there is a connection the owner wakes up as often.
#define TCP_TMR_INTERVAL 50
// Of the first SYN, in ms, and it does not grow. Gives up after about 20 s, as before.
#define LWIP_TCP_RTO_TIME 1500
#define TCP_SYNMAXRTX 12

// Static memory only. A full pool fails that one operation.
#define MEM_ALIGNMENT 8
#define MEM_SIZE (128 * 1024)
#define MEMP_NUM_TCP_PCB 8 // 3 of lwip_discover.h, or 1 of lwip_send.h, and some that still end
#define MEMP_NUM_TCP_PCB_LISTEN 1
#define MEMP_NUM_UDP_PCB 2
#define MEMP_NUM_TCP_SEG (2 * TCP_SND_QUEUELEN)
#define MEMP_NUM_MLD6_GROUP 4
#define MEMP_NUM_PBUF 32
#define PBUF_POOL_SIZE 32
#endif
