#ifndef AIRALPHA_LWIP_DISCOVER_H
#define AIRALPHA_LWIP_DISCOVER_H
#include "awdl_netif.h"
#include "lwip_connect.h"
#include "lwip_mdns.h"
#include "tls_discover.h"

// Finds receivers on one AWDL link, in two ways that end in one list:
//   DNS-SD, by lwip_mdns.h. It gives an instance, which is often a random ID, and no name
//   for an AWDL peer without a DNS-SD record, because an iPhone's answers may not get here:
//     its link-local address and port 8770
// With AA_TLS_ANYONE each AWDL peer is asked for its name, by a connection, TLS and one
// /Discover, at its advertised port or else at 8770. Without a DNS-SD record it is listed only
// once it has answered with a name. A phone that is waking up may refuse or not answer for
// most of a minute, so a peer that is there is asked again until the search ends.
// Never waits. It does not wake a phone: BLE advertising must do that before and meanwhile.
//
// NOT TRUST. Anyone in range can be listed, under any name. Nothing is verified, and a name
// is not an identity. Two entries may have the same one, see same_name, or names that only look
// the same. Without a question to the user nothing may be sent to an entry.
//
// SENT to others here: mDNS questions, and to each peer TLS without a name or certificate and
// the empty /Discover. Nothing of the user, the sender or the photo.
//
// SINGLE OWNER, as lwip_connect.h. Not from an lwIP callback, except where stated.
//
//   zero *d, aa_awdl_netif_add with a peer callback that calls aa_lwip_discover_peer
//   aa_awdl_netif_link_up, aa_link_search_up, aa_lwip_discover_start
//   aa_lwip_discover_step      after every round of the loop in awdl_netif.h, which must also
//                              wake at aa_lwip_discover_deadline
//   aa_lwip_discover_entry     the list as it is now. Show it again after every step
//   aa_lwip_discover_select    what the user chose, for aa_lwip_send
//   step goes on, or at least aa_lwip_discover_peer, while aa_lwip_send runs in the same loop
//   aa_lwip_discover_stop      at the end, or to cancel
//
// LINK LOSS: aa_awdl_netif_link_down, aa_link_search_down, aa_lwip_discover_link_down, and only
// then link_up. Nothing is sent after the first of them.

enum {
    AA_LWIP_DISCOVER_IDLE = 0,     // never started, or stopped
    AA_LWIP_DISCOVER_LOOKING = 1,
    AA_LWIP_DISCOVER_LISTENING = 2, // until passed or something was selected: nothing more is
                                   // asked, but lost and withdrawn receivers still leave the list
    AA_LWIP_DISCOVER_ARGUMENT = -140,
    // Otherwise AA_LINK_* or AA_LWIP_MDNS_*: why it could not start or has ended. Final
};
// For the questions to peers. All but the first are seconds. The values were chosen with the
// cases crowd-* of the test, not with real phones. There, among 15 others of which
// most do not answer, an awake phone was listed after 12 to 17 s, one that opened its port after
// 44 s within 2 s of that, and one that needs 11.5 s to answer after 56 s. With 6 CALLS, and 8
// for MEMP_NUM_TCP_PCB, the first took 4 s and the last 32 s.
enum {
    AA_LWIP_DISCOVER_CALLS = 3,    // connections at a time. lwIP has MEMP_NUM_TCP_PCB, 8. They
                                   // are all over when select returns, for aa_lwip_send
    AA_LWIP_DISCOVER_ATTEMPT = 15, // limit of one. Answers after 11.5 s have been reported
    AA_LWIP_DISCOVER_TURN = 4,     // without progress for so long it ends early if another peer
                                   // waits. Longer by as much after each failure, and
                                   // twice that once it has connected
    AA_LWIP_DISCOVER_PAUSE = 1,    // before the next with a peer that refused the connection.
    AA_LWIP_DISCOVER_PAUSE_MAX = 8,// After any other failure 2, 4 and then always 8
    AA_LWIP_DISCOVER_GRACE = 1,    // for DNS-SD, before the first
    AA_LWIP_DISCOVER_RETURN = 10   // a selected peer that was lost may come back within this
};

typedef struct {
    struct netif *netif;     // of an aa_awdl_netif, as direct addresses come from MAC addresses
    aa_link_search *search;  // running on netif. Its deadline also ends every endpoint, so it
                             // must leave time for the transfer
    uint64_t until;          // stop looking then
    uint64_t second;         // one second on the clock of now
    const char *peer;        // as for aa_lwip_send. Only for AA_TLS_ANYONE are peers asked.
                             // With any other, or NULL, only DNS-SD is used, without names
    uint64_t (*now)(void *); // the clock of search. Must be quick and not call lwIP
    void *ctx;
} aa_lwip_discover_config;

// One receiver. A copy that stays valid, but what it describes may be gone.
typedef struct {
    aa_peer peer;     // aa_endpoint_is_direct(&peer) tells the two kinds apart
    char host[64];    // "[fe80::...]:port", different for each. Also the host for aa_lwip_send
    char name[256];   // UTF-8 as the peer sent it, control characters replaced. Empty until a
    char model[128];  // DNS-SD one has answered, and without AA_TLS_ANYONE. model may be empty
    uint8_t same_name;// another entry has exactly this name, or none too: then show the end of
                      // the address as well
} aa_lwip_receiver;

// How attempts ended, for a first test with real devices. No names or addresses. Attempts of a
// peer that end alike one after the other are one record.
enum { AA_LWIP_DISCOVER_RECORDS = 32 }; // the latest ones
enum { AA_LWIP_DISCOVER_CONNECTING, AA_LWIP_DISCOVER_HANDSHAKE, AA_LWIP_DISCOVER_READING };
enum { // reason, besides 0 for a name, AA_ENDPOINT_*, AA_LINK_*, AA_LWIP_CONNECT_*,
       // AA_LWIP_STREAM_* (TIMEOUT for the limit above) and, above 0, AA_TLS_DISCOVER_*
    AA_LWIP_DISCOVER_TLS = -141,    // the handshake failed
    AA_LWIP_DISCOVER_LOST = -142,   // the AWDL peer went away
    AA_LWIP_DISCOVER_YIELDED = -143,// gave way to another peer, see AA_LWIP_DISCOVER_TURN
    AA_LWIP_DISCOVER_ENDED = -144   // looking is over
};
typedef struct {
    unsigned peer;    // a number for each peer seen, from 1
    unsigned times;   // attempts in this record
    uint16_t port;
    uint8_t phase;    // in which it ended
    int reason;
    int detail;       // lwIP err_t for AA_LWIP_STREAM_RESET, where -14 is a refusal by the peer,
                      // and AA_LWIP_CONNECT_START. HTTP status for AA_TLS_DISCOVER_REFUSED
    uint64_t first, last, longest; // start of the first, end of the last, both since the start
                                   // of the search, and the longest attempt
} aa_lwip_discover_record;

// Private.
typedef struct {
    uint8_t mac[6], used, up, busy, found;
    uint8_t misses;   // attempts since the last refusal or answer
    uint16_t port;    // that answered
    unsigned number, tries;
    uint64_t due;     // of the next attempt. 0 until step has seen the peer
    uint64_t left;    // order of the losses
    char name[256], model[128];
} aa_lwip_discover_slot;
typedef struct {
    struct aa_lwip_discover *owner;
    aa_lwip_discover_slot *slot; // NULL if free
    uint8_t lost, direct;
    uint16_t port;
    int phase, wait;
    uint64_t started, moved, deadline;
    aa_endpoint endpoint;
    aa_lwip_connect tcp;
    aa_lwip_stream stream;
    SSL *ssl;
    char host[64];
    aa_negotiation negotiation;
    aa_tls_discover discover;
} aa_lwip_discover_call;

// About 141 KiB, 41 of them for each call. Only status, ignored and attempts are for callers,
// to read. lwIP points to it until stop: do not move, copy, free or zero it before that.
typedef struct aa_lwip_discover {
    int status;
    unsigned ignored;    // peers that did not fit, or were given up for another. AA_MAX_PEERS
                         // are remembered
    unsigned attempts;   // connections tried in this search
    aa_lwip_discover_config config;
    aa_link link;
    aa_lwip_discover_slot slot[AA_MAX_PEERS];
    unsigned numbers;
    uint64_t losses, started;
    uint8_t fresh;
    aa_lwip_mdns mdns;
    aa_lwip_discover_call call[AA_LWIP_DISCOVER_CALLS];
    aa_lwip_discover_record record[AA_LWIP_DISCOVER_RECORDS];
    size_t records;      // ever written
} aa_lwip_discover;

// For every AA_AWDL_PEER_UP and _DOWN of the link, also before start, between searches and
// after select. Made to be called from the callback of aa_awdl_netif: it calls no lwIP.
// _DOWN ends at once what is listed at that address, and it has to answer again to be listed.
// But the selected peer may come back within AA_LWIP_DISCOVER_RETURN, see aa_link_search_keep.
// Later its endpoint fails as AA_ENDPOINT_GONE. aa_lwip_send looks at that only before it
// connects and until a handshake is done. It does not notice the loss while it is connected, also
// while it waits for a user or during /Upload: its own limits then end it, or a pump that
// returns AA_SEND_FAILED.
//
// In a crowd a new peer takes the place of the one that left first, or else of the one that is
// there but failed most often, at least 3 times. Signal strength is not reported here: set
// rssi_min in aa_awdl_config to leave out peers that are far away.
void aa_lwip_discover_peer(aa_lwip_discover *d, int kind, const uint8_t mac[6]);

// Starts mDNS and sends the first question. AA_LWIP_DISCOVER_LOOKING, or a failure with
// nothing left behind. *d must be zeroed before its first use, and otherwise be stopped or have
// failed: peers reported earlier on this link are then tried again. config is copied.
int aa_lwip_discover_start(aa_lwip_discover *d, const aa_lwip_discover_config *config);

// Goes on. Returns the status. After a failure, which also follows from the deadline or the
// loss of the link of the search, everything is ended and released as by stop.
int aa_lwip_discover_step(aa_lwip_discover *d);

// When to call step at the latest if nothing else happens: 0 for at once, UINT64_MAX for never.
uint64_t aa_lwip_discover_deadline(const aa_lwip_discover *d);

// 1 and *entry, or 0 past the end. index counts in the list as it is now and shifts.
// What has the same address and port is listed only once.
int aa_lwip_discover_entry(const aa_lwip_discover *d, size_t index, aa_lwip_receiver *entry);

// Makes *e an endpoint for an entry that the user was shown and chose, if it is still there
// unchanged. deadline is as for aa_endpoint_select. Ends the attempts with other peers and all
// looking, as the next connection is that of aa_lwip_send. Returns AA_ENDPOINT_*, or why the
// search has ended. After a failure looking goes on.
// *e is good for several connections, and is the one peer that may be lost for a moment.
int aa_lwip_discover_select(aa_lwip_discover *d, const aa_lwip_receiver *entry,
                            aa_endpoint *e, uint64_t deadline);

// 1 and *record, or 0 past the end. The oldest first. Also after the search, until the next.
int aa_lwip_discover_log(const aa_lwip_discover *d, size_t index, aa_lwip_discover_record *record);

// Ends everything, also an attempt, and stops mDNS. The peers are remembered for another start
// on the same link. The search and its rows are left alone, except for direct ones, so an
// endpoint for one fails from now on. May be repeated.
void aa_lwip_discover_stop(aa_lwip_discover *d);
// The same, and forgets all peers.
void aa_lwip_discover_link_down(aa_lwip_discover *d);
#endif
