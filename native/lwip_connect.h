#ifndef AIRALPHA_LWIP_CONNECT_H
#define AIRALPHA_LWIP_CONNECT_H
#include "link_search.h"
#include "lwip_stream.h"

// endpoint_connect.h for lwIP: one TCP connect to one endpoint the user selected, on a
// netif that is already up. Ends in an open aa_lwip_stream and its BIO. Never waits,
// connects again, tries another address, resolves a name or changes an interface.
//
//   aa_lwip_connect_start    once
//   aa_lwip_connect_step     after every round of the wait below, until it is not PENDING
//   aa_lwip_connect_cancel   to give up. Harmless at any other time
//
// NOT TRUST. CONNECTED means only that something accepted a connection at the selected
// address. TLS peer checks and consent are still required before any data.
//
// SINGLE OWNER. Only the thread that owns lwIP (lwip_port/port.h) may call this, and never
// from an lwIP callback or an output function of a netif. Such an output function must not
// pass input to lwIP before it returns.
//
// SCOPE. The search must run with scope_id = netif_get_index(netif), as for lwip_mdns.h.
//
// WAITING AND TIMERS are the caller's job. lwIP does nothing by itself: without its timers
// a lost SYN or neighbour solicitation is never repeated. While pending keep doing this:
//
//   sleep until a frame arrives, sys_timeouts_sleeptime() passes, c->deadline or the
//     deadline of the search passes, or the user cancels
//   give received frames to netif->input, then call sys_check_timeouts()
//   call aa_lwip_connect_step
//
// The deadlines are only noticed by these calls. Independently lwIP gives up by itself
// about 20 s after the first SYN. Its repeated SYNs belong to this one attempt.
//
// LINK LOSS. lwIP's timers may send between two calls here. So
// on every link loss, rejoin or replacement the caller must, in this order
//   1. set the link down and the netif down at once, also if the interface is already back:
//      aa_awdl_netif_link_down for AWDL, else netif_set_link_down and netif_set_down. lwIP
//      then finds no route, and the second call discards packets that still wait for the
//      peer's MAC address. The output function of the netif must drop everything by itself
//      too, as lwIP does not check every packet
//   2. report it to the search, with aa_link_search_down or _rejoin
//   3. call aa_lwip_connect_step or _cancel, or once connected aa_lwip_stream_close
//   4. only then set the netif and its link up again, remove it or change its address.
//      Otherwise the old connection goes on over the new link

enum {
    AA_LWIP_CONNECT_IDLE = 0,      // never started, so zero *c before the first call
    AA_LWIP_CONNECT_PENDING = 1,
    AA_LWIP_CONNECT_CONNECTED = 2,
    // Returned as they are:
    //   AA_ENDPOINT_*     -1 to -7, also ARGUMENT for bad arguments here
    //   AA_LINK_*         -40 to -45, why no search runs
    //   AA_LWIP_STREAM_*  -80 to -88: LINK if the link is not the selected one or is down,
    //                     what check returned, why attach failed, and RESET if the peer
    //                     refused or lwIP gave up, see c->error
    AA_LWIP_CONNECT_SCOPE = -90,   // the search runs on another interface than netif
    AA_LWIP_CONNECT_MEMORY = -91,  // no free lwIP TCP pcb
    AA_LWIP_CONNECT_START = -92,   // lwIP could not start, e.g. no valid address of its own
                                   // (ERR_RTE), see c->error
    AA_LWIP_CONNECT_CANCELLED = -93
};

// Only status, error and deadline are for callers, to read. lwIP points to it while
// pending: do not move, copy, free or zero it then.
typedef struct {
    int status;
    int error;                   // lwIP err_t, for AA_LWIP_CONNECT_START and a RESET
    uint64_t deadline;           // of the endpoint
    aa_endpoint *endpoint;       // all pointers are borrowed while pending
    aa_link_search *search;
    struct netif *netif;
    uint64_t (*now)(void *);
    aa_lwip_stream_check check;
    void *ctx;
    aa_endpoint_address address; // what tcp_connect was given
    uint8_t instance[64];        // names of the selected peer, encoded as in aa_peer
    uint8_t host[255];
    aa_link link;
    struct tcp_pcb *pcb;         // ours until attached or gone
    aa_lwip_stream *stream;
    BIO *bio;                    // set from attach until handed off
    int result;                  // failure noted in a callback, for the next step
    uint8_t busy, cancelled;
} aa_lwip_connect;

// Runs aa_link_search_current and aa_endpoint_use, then sends the SYN.
//
// now(ctx) gives the time on the clock of the search and the endpoint. check(ctx, &link) is
// described in lwip_stream.h and goes on to the stream, so the two share ctx. Both also run
// inside an lwIP callback: they must be quick and call neither lwIP nor anything here.
//
// *stream must be zeroed, and remains the caller's memory. While pending it, e, search,
// netif and ctx must stay in place, and nothing else may use the stream. It is attached in
// the connected callback, so nothing the peer sends at once is lost.
//
// Returns AA_LWIP_CONNECT_PENDING, or a final failure with nothing left behind. *c must be
// zeroed and is good for one attempt: if it is not idle this returns AA_ENDPOINT_ARGUMENT
// and changes nothing. Another attempt needs a new user action, and *c and *stream zeroed.
int aa_lwip_connect_start(aa_lwip_connect *c, aa_endpoint *e, aa_link_search *search,
                          struct netif *netif, uint64_t (*now)(void *),
                          aa_lwip_stream_check check, void *ctx, aa_lwip_stream *stream);

// First runs aa_link_search_current, aa_endpoint_use and check again, so expiry, a link
// change or a changed record ends the attempt even if it has connected. So does selecting
// something else into the same aa_endpoint. Selecting the same peer again with the same
// link and deadline changes nothing. The same is checked in the connected callback.
//
// For AA_LWIP_CONNECT_CONNECTED, given once, *stream is open and *bio is its BIO. The
// caller now owns both, and must call aa_lwip_stream_close and free the BIO, in any order.
// *c refers to nothing any more, and the endpoint is no longer watched here. check, ctx
// and netif must work until the stream is closed, and the timers must go on.
// Otherwise *bio is NULL. A failed attempt returns its failure again. One that was never
// started or has already connected returns AA_ENDPOINT_ARGUMENT. A NULL bio ends a pending
// attempt. Called from where it may not be, it does nothing and returns PENDING.
int aa_lwip_connect_step(aa_lwip_connect *c, BIO **bio);

// Ends a pending attempt, which becomes AA_LWIP_CONNECT_CANCELLED. Does nothing in any
// other state, so never touches a stream already given away. NULL is ignored. 0 when done.
// -1 if called from now or check, or while lwIP handles input for this connection, where an
// abort would be unsafe. The attempt can then no longer succeed but is still pending: call
// this or step again from outside.
int aa_lwip_connect_cancel(aa_lwip_connect *c);

// CLEANUP. Once one of these functions has returned a failure, or 0 from cancel, the pcb
// and BIO are gone, the stream is closed and lwIP refers to neither *c nor *stream. Nothing
// is sent, except a RST if the stream was attached and its link is still the same. But a SYN
// that lwIP already holds until it knows the peer's MAC address may still go out, unless the
// netif is set down. lwIP then answers the peer's SYN ACK with a RST.
// A failure noted by lwIP between two calls leaves *c pending until the next step or cancel.
// Dropping a pending *c leaves lwIP with dangling pointers.
#endif
