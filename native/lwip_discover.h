#ifndef AIRALPHA_LWIP_DISCOVER_H
#define AIRALPHA_LWIP_DISCOVER_H
#include "awdl_netif.h"
#include "lwip_connect.h"
#include "lwip_mdns.h"
#include "tls_discover.h"

// Finds receivers on one AWDL link, in two ways that end in one list:
//   DNS-SD, by lwip_mdns.h
//   for an AWDL peer without a usable DNS-SD record, because an iPhone's answers may not get
//     here: a connection to port 8770 of its link-local address, TLS and one /Discover. Only
//     with AA_TLS_ANYONE. It is listed if it answers with a name. Otherwise it is tried again,
//     as a phone that is just waking up may not answer, but only a few times
// Never waits. It does not wake a phone: BLE advertising must do that before and meanwhile.
//
// NOT TRUST. Anyone in range can be listed, under any name. Nothing is verified, and a name
// is not an identity. Two entries may have the same one: then show the end of the address too,
// and never choose one by its name alone. Without a question to the user nothing may be sent
// to an entry. By claiming its address in DNS-SD anyone can keep a direct peer from being asked.
//
// SENT to others here: mDNS questions, and to a direct peer TLS without a name or certificate
// and the empty /Discover. Nothing of the user, the sender or the photo.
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
// For direct peers. One connection at a time, and the peer that waits longest is next. Seconds,
// except for the first.
enum {
    AA_LWIP_DISCOVER_TRIES = 3,   // attempts for each peer in a search
    AA_LWIP_DISCOVER_ATTEMPT = 4, // limit of one, so that a silent peer does not hold up others
    AA_LWIP_DISCOVER_PAUSE = 4,   // from the end of one to the next with the same peer
    AA_LWIP_DISCOVER_GRACE = 1    // for DNS-SD, before the first
};

typedef struct {
    struct netif *netif;     // of an aa_awdl_netif, as direct addresses come from MAC addresses
    aa_link_search *search;  // running on netif. Its deadline also ends every endpoint, so it
                             // must leave time for the transfer
    uint64_t until;          // stop looking then
    uint64_t second;         // one second on the clock of now
    const char *peer;        // as for aa_lwip_send. Only AA_TLS_ANYONE allows direct peers.
                             // With any other, or NULL, only DNS-SD is used
    uint64_t (*now)(void *); // the clock of search. Must be quick and not call lwIP
    void *ctx;
} aa_lwip_discover_config;

// One receiver. A copy that stays valid, but what it describes may be gone.
typedef struct {
    aa_peer peer;     // aa_endpoint_is_direct(&peer) tells the two kinds apart
    char host[64];    // "[fe80::...]:port", different for each. Also the host for aa_lwip_send
    char name[256];   // UTF-8 as the peer sent it, control characters replaced. Empty for
    char model[128];  // DNS-SD, which has only the instance. model may be empty for both
} aa_lwip_receiver;

// Private.
typedef struct {
    uint8_t mac[6], used, up, tries, found;
    uint64_t due;     // of the next attempt. 0 until step has seen the peer
    char name[256], model[128];
} aa_lwip_discover_slot;

// About 65 KiB. Only status, ignored and attempts are for callers, to read. lwIP points to it
// until stop: do not move, copy, free or zero it before that.
typedef struct {
    int status;
    unsigned ignored;    // peers that did not fit. AA_MAX_PEERS are remembered
    unsigned attempts;   // connections tried in this search
    aa_lwip_discover_config config;
    aa_link link;
    aa_lwip_discover_slot slot[AA_MAX_PEERS];
    aa_lwip_discover_slot *active; // the one being tried
    uint8_t lost, fresh;
    uint64_t deadline;   // of the attempt
    aa_lwip_mdns mdns;
    aa_endpoint endpoint;
    aa_lwip_connect tcp;
    aa_lwip_stream stream;
    SSL *ssl;
    int phase, wait;
    char host[64];
    aa_negotiation negotiation;
    aa_tls_discover discover;
} aa_lwip_discover;

// For every AA_AWDL_PEER_UP and _DOWN of the link, also before start, between searches and
// after select. Made to be called from the callback of aa_awdl_netif: it calls no lwIP.
// _DOWN ends at once what is listed or selected at that address, so aa_lwip_send then gives up
// with AA_ENDPOINT_GONE. A peer that comes back keeps the count of its attempts, and has to
// answer again to be listed.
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
// A direct peer that has a DNS-SD record with the same address and port is listed only once.
int aa_lwip_discover_entry(const aa_lwip_discover *d, size_t index, aa_lwip_receiver *entry);

// Makes *e an endpoint for an entry that the user was shown and chose, if it is still there
// unchanged. deadline is as for aa_endpoint_select. Ends the attempt with another peer and all
// looking, as the next connection is that of aa_lwip_send. Returns AA_ENDPOINT_*, or why the
// search has ended. After a failure looking goes on.
int aa_lwip_discover_select(aa_lwip_discover *d, const aa_lwip_receiver *entry,
                            aa_endpoint *e, uint64_t deadline);

// Ends everything, also an attempt, and stops mDNS. The peers are remembered for another start
// on the same link. The search and its rows are left alone, except for direct ones, so an
// endpoint for one fails from now on. May be repeated.
void aa_lwip_discover_stop(aa_lwip_discover *d);
// The same, and forgets all peers.
void aa_lwip_discover_link_down(aa_lwip_discover *d);
#endif
