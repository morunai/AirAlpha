#ifndef AIRALPHA_AWDL_IBSS_H
#define AIRALPHA_AWDL_IBSS_H
#include "awdl/awdl.h"

// Between the 802.11 frames of awdl/awdl.h and what a full-MAC Wi-Fi driver takes and gives
// in an ad-hoc cell with the BSSID of AWDL: action frames through nl80211, and data as 802.3
// frames with a length, whose 802.11 header the firmware makes and removes. Only converts:
// no I/O, state, clock or allocation. Input and output must not overlap.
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
    AA_AWDL_IBSS_BODY_MAX = 1800,     // ACTION_FRAME_SIZE of bcmdhd
};

typedef struct {
    uint8_t to[6], bssid[6];
    uint8_t channel;
    uint16_t mhz;        // NL80211_ATTR_WIPHY_FREQ
    const uint8_t *body; // from the category on, in the frame that was given.
    size_t length;       // NL80211_ATTR_FRAME is that whole frame, header included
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
// frame is NL80211_ATTR_FRAME, with its 802.11 header. Events of NL80211_CMD_FRAME_TX_STATUS
// have one too, which is ignored as sent by own.
size_t aa_awdl_ibss_action_in(const uint8_t own[6], const uint8_t *frame, size_t length,
                              uint8_t out[AA_AWDL_FRAME_MAX]);
// frame starts at the destination address. Bytes after its 802.3 length are ignored.
size_t aa_awdl_ibss_data_in(const uint8_t own[6], const uint8_t *frame, size_t length,
                            uint8_t out[AA_AWDL_FRAME_MAX]);
// For aa_awdl_receive, from NL80211_ATTR_RX_SIGNAL_DBM or 0 if there is none, as with bcmdhd:
// then rssi_min has no effect. For data frames use AA_AWDL_NO_RSSI.
int aa_awdl_ibss_rssi(int dbm);
#endif
