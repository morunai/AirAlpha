#ifndef AIRALPHA_AWDL_IBSS_H
#define AIRALPHA_AWDL_IBSS_H
#include "awdl/awdl.h"

// Between the 802.11 frames of awdl/awdl.h and what a Broadcom full-MAC Wi-Fi driver takes and
// gives in an ad-hoc cell with the BSSID of AWDL:
//   action frames in    nl80211
//   action frames out   the driver's own request "actframe", NOT nl80211
//   data                802.3 frames with a length, whose 802.11 header the firmware makes and
//                       removes
// Only converts: no I/O, state, clock or allocation. Input and output must not overlap.
//
// VERIFIED, by reading two public drivers of that family (bcmdhd for BCM4339 and BCM4356):
//   - NL80211_CMD_FRAME asks the firmware to stay 200 ms after each action frame, and then waits
//     for it up to 400 ms, and repeats a frame that failed up to 5 times. Owly sends about 24 a
//     second, so this cannot work
//   - the same driver sends by setting the firmware variable "actframe", which any program with
//     the right to do so can set with the driver's private ioctl. Nothing waits then
//   - its value is, in the byte order of the host: channel (32 bit), dwell time in ms (32), BSSID
//     (6 bytes), 2 unused, destination (6), body length (16 bit), a number of the caller (32),
//     and always 1800 bytes for the body: 1828 in all
//   - received action frames reach nl80211 only if the firmware reports event 75
//     (ACTION_FRAME_RX). The driver enables it only in its P2P mode. It is bit 3 of byte 9 of
//     the variable "event_msgs": read all of it, set the bit, write it back
//   - the driver gives its own address as receiver of such a frame
// REPORTED by others, for cameras with such a chip, and not tested here:
//   - sending by actframe with dwell 0 and receiving by nl80211, registered for action frames that
//     begin with 7f 00 17 f2, works. One project also enables events 59, 60 and 79: 60 is the
//     completion of each frame sent, and the driver turns it off again after NL80211_CMD_FRAME
//   - frequent beacons of such a cell can make an iPhone nearby lose its Wi-Fi
// UNKNOWN: whether the camera's driver, chip and firmware are like these, allow an ad-hoc cell, the
// request and these channels, and what its own software does meanwhile.
//
// RULES FOR A BACKEND. They protect other people's devices and the camera, so none is optional:
//   1. Beacon interval of about 10 s (10000 TU). Set it when joining, read it back from the
//      firmware, and do not start, or leave the cell at once, if it is not that
//   2. Send action frames only by the request above, with dwell 0: other values make the radio
//      leave the channel or stop sending meanwhile
//   3. Channels 149, 44, 6, in this order, each only where the regulatory setting of the camera
//      allows it, and never by changing the country. 5 GHz is faster and leaves 2.4 GHz to
//      Bluetooth. Stay on one channel: the time slots of AWDL cannot be followed from here
//   4. 40 MHz on 149 and 44, with that channel as the lower half, or else 20 MHz. 20 MHz on 6
//   5. Few frames at a time in the driver, e.g. 4: see until below
//   6. A low retry limit, e.g. 2, short and long: a phone that has left the channel cannot
//      answer, and each retry takes air from the others and delays what follows
//   7. Power save off, or the radio sleeps through the slots of the phone
//   8. Read each setting before changing it, and restore all at the end, after a failure and when
//      the program dies: cell, interface mode, beacon interval, channel, width, retries, power
//      save, event_msgs, and the camera's own network
//
// LOST ON THE WAY OUT, as the firmware decides it:
//   sequence number  the firmware counts. Owly never reads it. The receiver drops repeats by
//                    it, for which any counter will do. AWDL's own number, in the data
//                    header, is kept
//   rate             a setting of the driver, for all frames
//   no_ack           the firmware waits for an ACK of unicast and repeats it. So use
//                    aa_awdl_config.shared 1 or 2, not 0
//   until            what the driver has taken cannot be recalled. Give it little at a time,
//                    or frames go out after the receiver has left the channel
//   source of actions  the firmware uses its own. aa_awdl_config.mac must be the same
// LOST ON THE WAY IN: sequence number, retry bit, TID, and for action frames the receiver
// address and BSSID, which the driver makes up. Owly reads none of these. The BSSID is thus
// not checked here but by the firmware. The firmware also takes A-MSDUs apart and answers
// Block Ack requests, so aa_awdl_config.accept_addba must be 0.
//
// TIME is not in either form. Give aa_awdl_receive the time of arrival. Owly follows the
// schedule of the master by it, so a late time shifts every slot by as much.

enum {
    AA_AWDL_IBSS_ETHERNET_MAX = 1514, // 14 and a length of 1500: an IPv6 packet of 1484
    AA_AWDL_IBSS_BODY_MAX = 1800,     // what the request has room for
};

// The values for "actframe", in its order. The backend adds the number, e.g. counting from 1, and
// fills the rest of the 1800 bytes with zeros.
typedef struct {
    uint32_t channel;
    uint32_t dwell;      // always 0
    uint8_t bssid[6];
    uint8_t to[6];
    uint16_t length;     // at most AA_AWDL_IBSS_BODY_MAX
    const uint8_t *body; // from the category on, in the frame that was given
} aa_awdl_ibss_action;

// At most one of these two accepts a frame of aa_awdl_take_frame. If neither does, it cannot
// be sent this way: drop it.
// 1 and *action, or 0 if it is not an AWDL action frame.
int aa_awdl_ibss_action_out(const aa_awdl_frame *frame, aa_awdl_ibss_action *action);
// The length of the 802.3 frame, or 0 if it is not a data frame with one IPv6 packet or is
// too long.
size_t aa_awdl_ibss_data_out(const aa_awdl_frame *frame, uint8_t out[AA_AWDL_IBSS_ETHERNET_MAX]);

// Both give the length of the frame for aa_awdl_receive, or 0 for what is to be ignored: not
// AWDL, damaged, for someone else, or sent by own, the MAC address of this node.
// frame is NL80211_ATTR_FRAME, with its 802.11 header.
size_t aa_awdl_ibss_action_in(const uint8_t own[6], const uint8_t *frame, size_t length,
                              uint8_t out[AA_AWDL_FRAME_MAX]);
// frame starts at the destination address. Bytes after its 802.3 length are ignored.
size_t aa_awdl_ibss_data_in(const uint8_t own[6], const uint8_t *frame, size_t length,
                            uint8_t out[AA_AWDL_FRAME_MAX]);
// For aa_awdl_receive, from NL80211_ATTR_RX_SIGNAL_DBM or 0 if there is none, as with bcmdhd:
// then rssi_min has no effect. For data frames use AA_AWDL_NO_RSSI.
int aa_awdl_ibss_rssi(int dbm);
#endif
