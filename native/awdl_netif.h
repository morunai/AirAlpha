#ifndef AIRALPHA_AWDL_NETIF_H
#define AIRALPHA_AWDL_NETIF_H
#include "awdl/awdl.h"
#include "lwip/netif.h"

// An lwIP netif over one AWDL node (awdl/awdl.h). IPv6 only, link-local only, MTU 1450 as
// Owly uses. A radio backend gives it received frames and sends the frames it returns.
//
// SINGLE OWNER. Only the thread that owns lwIP (lwip_port/port.h) may use it.
//
// ADDRESSES. Its address is made from config.mac, with the netif index as zone, and is used
// at once without duplicate address detection. AWDL peers do not rely on neighbour discovery,
// so the MAC address of a peer is always derived from its link-local address. An address that
// was not made from a MAC address cannot be reached. lwIP still answers solicitations.
//
// LOOP, with sys_check_timeouts() after each round:
//   aa_awdl_netif_receive for each received frame, aa_awdl_netif_tick at the deadline
//   aa_awdl_netif_take_frame until it gives 0 or the radio has no room. Also after any
//     other lwIP call that may have sent something
//   sleep until aa_awdl_netif_deadline, sys_timeouts_sleeptime() or a frame
// After a pause, e.g. for a slow card, first give all frames that have waited, in order. They
// then all count, however long it was. One that comes more than 100 ms late after a tick or a
// take is dropped and counted in aa_awdl_status.late.
//
// LINK LOSS. The same four steps as in lwip_connect.h, lwip_stream.h and lwip_send.h:
//   1. aa_awdl_netif_link_down. It calls netif_set_link_down and netif_set_down, and destroys
//      the node with all it had queued. Nothing is sent or given to lwIP from then on
//   2. aa_link_search_down or _rejoin
//   3. aa_lwip_connect_step or _cancel, aa_lwip_stream_close, and the stop of discovery.
//      aa_lwip_send does its part by itself once its pump has returned
//   4. only then aa_awdl_netif_link_up, which starts with a new node that knows no peer
// Do this too when a function here returns AA_AWDL_CLOCK: the clock went back or stood still
// for an hour. Frames that the radio already has are the backend's to drop.
//
// Losing a peer is not a link loss. Its connections then only time out, by the limits of
// lwip_send.h or earlier if the caller gives up on AA_AWDL_PEER_DOWN for the selected peer,
// after the function that reported it has returned.

enum { AA_AWDL_NETIF_MTU = 1450, AA_AWDL_NETIF_STATE = -130 }; // called in the wrong state

// kind is AA_AWDL_PEER_UP or _DOWN. Must not call lwIP or anything here. link_down reports
// no peers, they are all gone then. name is as in aa_awdl_event. How strong a new peer is heard
// is meanwhile in peer_rssi of the netif, as in aa_awdl_event.
typedef void (*aa_awdl_netif_peer)(void *ctx, int kind, const uint8_t mac[6],
                                   const uint8_t *name, size_t length);

// Zero it before add. lwIP points to it until remove: do not move, copy or free it then.
typedef struct {
    struct netif netif;
    uint64_t lost_in;     // packets dropped because lwIP had no memory
    uint64_t lost_out;    // packets from lwIP dropped because there was no peer or no room
    aa_awdl *awdl;        // NULL while the link is down
    uint64_t at, last;    // of the frame being received, and the latest time the node has got
    aa_awdl_config config;
    uint64_t (*now)(void *);
    aa_awdl_netif_peer peer;
    void *ctx;
    int8_t peer_rssi;     // for peer, see above
    uint8_t busy;
    uint8_t packet[AA_AWDL_NETIF_MTU];
} aa_awdl_netif;

// Adds the netif to lwIP, set up but with its link down. now(ctx) gives the time in the
// microseconds of awdl.h and must not call lwIP. peer may be NULL. 0, AA_AWDL_ARGUMENT, or
// AA_AWDL_NETIF_STATE if *n is in use or lwIP refuses it.
int aa_awdl_netif_add(aa_awdl_netif *n, const aa_awdl_config *config, uint64_t (*now)(void *),
                      aa_awdl_netif_peer peer, void *ctx);
// The radio is on the channel and both sends and receives. Also sets the netif up. 0,
// AA_AWDL_ARGUMENT for a bad config, or AA_AWDL_NETIF_STATE if the link is not down.
int aa_awdl_netif_link_up(aa_awdl_netif *n);
// May be repeated. AA_AWDL_NETIF_STATE, without effect, only if called from a callback.
int aa_awdl_netif_link_down(aa_awdl_netif *n);
// The same, then takes the netif out of lwIP. Close what uses it first. *n is zeroed.
int aa_awdl_netif_remove(aa_awdl_netif *n);

// As in awdl.h. Packets go to lwIP before these return. AA_AWDL_NETIF_STATE if link is down.
int aa_awdl_netif_receive(aa_awdl_netif *n, const uint8_t *frame, size_t length, uint64_t at,
                          int rssi);
int aa_awdl_netif_tick(aa_awdl_netif *n);
int aa_awdl_netif_take_frame(aa_awdl_netif *n, aa_awdl_frame *frame); // 0 if link is down
uint64_t aa_awdl_netif_deadline(const aa_awdl_netif *n);              // UINT64_MAX then

// For aa_lwip_send_air in lwip_send.h, with netif a aa_awdl_netif and the link-local address of
// a peer. As aa_awdl_present and aa_awdl_keep_awake. Without a link: ms, and nothing.
uint32_t aa_awdl_netif_present(void *netif, const uint8_t ipv6[16], uint32_t ms);
void aa_awdl_netif_keep_awake(void *netif, const uint8_t ipv6[16], uint32_t ms);

// For logs. As aa_awdl_get_status and aa_awdl_get_peer, now. 0 and *out zeroed without a link.
int aa_awdl_netif_status(const aa_awdl_netif *n, aa_awdl_status *out);
int aa_awdl_netif_peer_at(const aa_awdl_netif *n, size_t index, aa_awdl_peer *out);
#endif
