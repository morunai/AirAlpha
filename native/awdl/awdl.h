#ifndef AIRALPHA_AWDL_H
#define AIRALPHA_AWDL_H
#include <stddef.h>
#include <stdint.h>

// One AWDL node: peers, time slots and framing between 802.11 frames and IPv6 packets.
// A C interface to owly-awdl (MIT). No radio, I/O, thread or clock.
//
// NOT TRUST. Peers, names and packets come from anyone in range. Nothing is encrypted here.
//
// THREADING. One caller at a time for each handle. Different handles are independent.
//
// OWNERSHIP. The handle is allocated here with malloc and freed by aa_awdl_destroy. Input
// is copied before a function returns. What aa_awdl_take_frame gives stays valid until the
// next aa_awdl_take_frame or destroy, and likewise for aa_awdl_take_event.
//
// CLOCK. Every time is in microseconds of one monotonic clock, from 0 to 2^62. Time may not
// go back, except for received frames: one more than 100 ms older than the latest call is
// dropped and counted as late, which is not an error. A gap of more than an hour is refused.
// After AA_AWDL_CLOCK destroy the node, as after any loss of the link.
//
// ABORTS THE PROCESS if memory runs out or Rust finds a bug (panic). It never unwinds into C.
//
// LOOP. After every receive, tick or send:
//   take events until there are none
//   take frames until there are none or the radio has no room. Take the rest once it has
//   sleep until aa_awdl_deadline at most, then call aa_awdl_tick

enum {
    AA_AWDL_OK = 0,
    AA_AWDL_ARGUMENT = -120,
    AA_AWDL_CLOCK = -121,   // see above. Nothing changed
    AA_AWDL_FULL = -122,    // receive: take the events first. send: try again later
    AA_AWDL_NO_PEER = -123, // send: this MAC address is not a known peer. Not sent
};
enum { AA_AWDL_NO_RSSI = 127, AA_AWDL_PACKET_MAX = 1500, AA_AWDL_FRAME_MAX = 2304 };

typedef struct aa_awdl aa_awdl;

typedef struct {
    uint8_t mac[6];     // unicast, and the one the radio sends from and answers with ACKs
    uint8_t channel;    // 6, 44 or 149. The radio must stay on it
    uint8_t shared;     // 0: the radio has the channel to itself and is always there
                        // 1: it shares it, e.g. with an AP, and offers only the master's slots
                        // 2: as 0, and it waits for the ACK of each unicast frame and
                        //    repeats it a few times, but never after until. See README.md
    int8_t rssi_min;    // dBm. Weaker new peers are ignored. 0 accepts any
    uint8_t accept_addba; // 1 only if the radio receives A-MPDUs and sends Block ACKs
    char name[32];      // UTF-8, ends with 0. Broadcast to everyone in range
} aa_awdl_config;

// A frame to send at once on the channel of the node. Starts at the 802.11 header, without
// radiotap or FCS. Sequence number and addresses are set and must not be changed.
typedef struct {
    const uint8_t *data;
    size_t length;
    uint64_t at;        // when the node decided to send it. Sync fields refer to this time
    uint64_t until;     // it must have left the antenna by then, or be dropped. For data at
                        // least 3 ms after the time given to take
    uint8_t to[6];
    uint8_t channel;
    uint8_t rate;       // in 500 kbit/s, OFDM
    uint8_t no_ack;     // 1: send once, without waiting for an ACK. Only if shared is 0
} aa_awdl_frame;

enum { AA_AWDL_PEER_UP = 1, AA_AWDL_PEER_DOWN = 2, AA_AWDL_PACKET = 3 };

typedef struct {
    int kind;
    uint8_t mac[6];       // the peer, or the source of the packet
    const uint8_t *data;  // IPv6 packet, or the name of a new peer: UTF-8 without a 0 at
    size_t length;        // the end, possibly empty
    int8_t rssi;          // dBm, only of a new peer, else AA_AWDL_NO_RSSI
} aa_awdl_event;

typedef struct {
    uint8_t master[6];     // whose schedule it follows, possibly its own
    uint8_t slot;          // now, 0 to 15
    uint32_t slot_left;    // microseconds to the next slot
    uint32_t peers;        // usable ones
    uint64_t sent, received, malformed; // frames
    uint64_t dropped;      // packets and frames that were never sent
    uint64_t late;         // received frames that were too old, see CLOCK
    uint64_t echoes;       // sent by aa_awdl_keep_awake
    int64_t offset;        // microseconds by which the master's schedule was ahead of ours
                           // when it was last heard, corrected then. 0 if we are the master
} aa_awdl_status;

// For logs: what one peer has said about itself. Anyone can say anything.
typedef struct {
    uint8_t mac[6];
    uint8_t usable;        // it has come up
    uint8_t device_class;  // as announced: 1 macOS, 2 iOS, 8 tvOS, 0 none yet
    int8_t rssi;           // dBm of its last action frame, or AA_AWDL_NO_RSSI
    uint8_t slots;         // of 16, in which it is on our channel
    uint8_t channels[16];  // where it is in each slot, 0 for nowhere
    uint64_t silent;       // microseconds since it was last heard
    int64_t offset;        // as in aa_awdl_status
} aa_awdl_peer;

// NULL for a bad argument.
aa_awdl *aa_awdl_create(const aa_awdl_config *config, uint64_t now);
void aa_awdl_destroy(aa_awdl *a); // NULL is ignored

// A frame as the radio received it, without radiotap and FCS, and its time of arrival.
// Anything on the air may be given. What is not AWDL is ignored, also with AA_AWDL_OK.
int aa_awdl_receive(aa_awdl *a, const uint8_t *frame, size_t length, uint64_t at, int rssi);
int aa_awdl_tick(aa_awdl *a, uint64_t now);
// Queues one IPv6 packet of at most AA_AWDL_PACKET_MAX for a peer or an IPv6 multicast MAC
// address. It waits for a slot for up to 2 s and is then dropped.
int aa_awdl_send(aa_awdl *a, const uint8_t to[6], const uint8_t *packet, size_t length,
                 uint64_t now);

// Sends the peer a small echo request every 20 ms while it is on the channel and nothing else
// goes to it, as an iPhone without data soon spends less time there. For ms milliseconds, so
// call it again to go on, and with 0 to stop. For one peer at a time, the last one named. Ends
// by itself once the peer is lost. The answers are not reported. AA_AWDL_NO_PEER if not usable.
int aa_awdl_keep_awake(aa_awdl *a, const uint8_t mac[6], uint64_t now, uint32_t ms);
// Of the ms milliseconds before now, how many the peer was on our channel, by the schedule it
// last announced. ms if it is not known.
uint32_t aa_awdl_present(const aa_awdl *a, const uint8_t mac[6], uint64_t now, uint32_t ms);

// 1 and *frame, or 0 if none may go now. Give the real time: what is too late is dropped,
// and data waits for the next slot of its receiver.
int aa_awdl_take_frame(aa_awdl *a, uint64_t now, aa_awdl_frame *frame);
// 1 and *event, in order, or 0. A peer comes up before its packets.
int aa_awdl_take_event(aa_awdl *a, aa_awdl_event *event);

// When to tick next, as of the latest call above. Frames that wait for the radio, not for a
// slot, do not count.
uint64_t aa_awdl_deadline(const aa_awdl *a);
void aa_awdl_get_status(const aa_awdl *a, uint64_t now, aa_awdl_status *status);
// 1 and *peer, or 0 past the end, also for peers that are not usable yet. In the order of
// their addresses.
int aa_awdl_get_peer(const aa_awdl *a, size_t index, uint64_t now, aa_awdl_peer *peer);
#endif
