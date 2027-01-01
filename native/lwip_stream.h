#ifndef AIRALPHA_LWIP_STREAM_H
#define AIRALPHA_LWIP_STREAM_H
#include "endpoint.h"
#include <openssl/bio.h>

// An OpenSSL BIO over one lwIP TCP connection that the caller has already established.
// No socket, thread or clock, and no connect, retry or reconnect. Never waits.
//
// NOT TRUST. Only the address is compared. TLS peer checks and consent are still required.
//
// SINGLE OWNER. Only the thread that owns lwIP (lwip_port/port.h) may use the stream, its
// BIO and the SSL on top. Call nothing here, and no SSL function that does I/O, from
// inside an lwIP callback, a netif output function or check, except as said at attach.
// The output functions of the netif must not pass input to lwIP before they return.
//
// WAITING is the caller's job. lwIP does nothing by itself: without its timers there are
// no retransmissions or delayed ACKs, and the peer stalls. After SSL_ERROR_WANT_READ or
// _WRITE, and while anything else blocks, e.g. a user prompt, keep doing this:
//
//   sleep until a frame arrives, sys_timeouts_sleeptime() passes, the deadline passes,
//     or the user cancels
//   give received frames to netif->input, then call sys_check_timeouts()
//   stop waiting when aa_lwip_stream_ready(s, writable) is 1, then repeat the SSL call
//
// LOST SEGMENTS. lwIP has no SACK and repairs one loss for each round trip at best, or only
// after its timeout. So a stream also repeats the first segment without an ACK, once no new
// ACK has come for clearly longer than has been usual on this connection, and the next missing
// one at once when an ACK shows that more than one was lost. All through lwIP, whose timeout
// goes on. Time in which the peer cannot hear us does not count for either, if
// aa_lwip_stream_set_present says so. lwIP then gives up a silent peer later, so have a limit
// of your own.
//
// SENT BYTES NEVER CHANGE. lwIP adds new data, or the FIN, to its last unsent segment. After
// a repeat that can be one from the middle of the stream. So while the last unsent segment
// was sent before, nothing is written and ready says 0. Nagle is on, but not for that one.
//
// LINK LOSS. lwIP's timers may send between two calls here, which this module cannot see. So
// on every link loss, rejoin or replacement the caller must, in this order
//   1. set the link down and the netif down at once, also if the interface is already back:
//      aa_awdl_netif_link_down for AWDL, else netif_set_link_down and netif_set_down. lwIP
//      then finds no route, and the second call discards packets that still wait for the
//      peer's MAC address. The output function of the netif must drop everything by itself
//      too, as lwIP does not check every packet
//   2. report it to the search, with aa_link_search_down or _rejoin
//   3. call aa_lwip_stream_close
//   4. only then set the netif and its link up again, remove it or change its address.
//      Otherwise the old connection goes on over the new link

enum {
    AA_LWIP_STREAM_IDLE = 0,        // never attached, so zero the struct first
    AA_LWIP_STREAM_OPEN = 1,
    AA_LWIP_STREAM_ARGUMENT = -80,  // bad argument, or the struct is not idle
    AA_LWIP_STREAM_MISMATCH = -81,  // not a fresh connection to the selected endpoint
    AA_LWIP_STREAM_LINK = -82,      // the link is down or not the one selected
    AA_LWIP_STREAM_TIMEOUT = -83,   // from check: the deadline passed
    AA_LWIP_STREAM_CANCELLED = -84, // from check, or closing was refused, see close
    AA_LWIP_STREAM_CHECK = -85,     // check returned anything else
    AA_LWIP_STREAM_MEMORY = -86,    // no BIO could be allocated
    AA_LWIP_STREAM_RESET = -87,     // ended by the peer or lwIP, see error
    AA_LWIP_STREAM_CLOSED = -88     // closed by aa_lwip_stream_close while open
};

// Called before every I/O and by ready and close. Must be quick and must not block.
// Returns 0 to go on, AA_LWIP_STREAM_TIMEOUT or AA_LWIP_STREAM_CANCELLED.
// Always sets *current, zero before, to the link as it is now, whatever it returns, e.g.
// from aa_link_search_current. scope_id is the lwIP netif index, not the kernel's.
// If it differs from the selected link the stream ends, even if this returned 0.
typedef int (*aa_lwip_stream_check)(void *ctx, aa_link *current);

struct netif;
struct tcp_pcb;

enum { AA_LWIP_STREAM_RX = 16 * 1440 }; // TCP_WND: all that the peer may send unread

// About 23 KiB. Only status and error are for callers. lwIP and the BIO point to it while
// attached: do not move, copy, free or zero it before aa_lwip_stream_close returned 0.
typedef struct {
    int status;
    int error;              // lwIP err_t, only for AA_LWIP_STREAM_RESET
    struct tcp_pcb *pcb;    // NULL once it is gone
    struct netif *netif;
    BIO *bio;               // not owned. NULL once it was freed
    aa_link link;
    aa_lwip_stream_check check;
    void *ctx;
    uint8_t busy;           // inside check or an lwIP call that may send
    uint8_t stalled;        // lwIP took less than offered, and nothing was freed since
    uint8_t eof;            // the peer sent FIN
    uint8_t finishing;      // aa_lwip_stream_finish was called
    uint8_t quiet;          // repeats since the last new ACK
    uint8_t tries;          // pcb->nrtx as last seen
    uint8_t holes;          // segments before recover were lost
    uint32_t recover;
    uint32_t heard;         // sys_now() of the last new ACK, or when it began to wait for one
    uint8_t alone;          // nothing was on its way before that
    uint32_t usual, least;  // ms from there to the next ACK, without loss
    uint32_t repeated;      // sys_now() of the last repeat
    uint32_t looked;        // and of the last look for one
    uint32_t watched;       // ms of silence that the owner was there for
    uint32_t (*present)(void *ctx, uint32_t ms);
    uint32_t repeats, lwip_repeats, longest;
    uint64_t written, acked;
    size_t head, used;      // ring
    uint8_t rx[AA_LWIP_STREAM_RX]; // received data is copied here, so no pbuf is kept
} aa_lwip_stream;

// Takes over pcb if it is connected to exactly *address, in the zone of link, and link is
// current by check and by the state of the netif. address is from aa_endpoint_use and link
// is the one given there. check and ctx must work until close has returned 0.
//
// pcb must be unused: nothing queued, and nothing received, as lwIP discards what arrives
// without a receive callback. So call this from the connected callback of tcp_connect, or
// before the next input. In that callback only attach is allowed, no I/O and no close. If
// it fails there, the caller must follow lwIP's rule for tcp_abort in callbacks (ERR_ABRT).
//
// Returns AA_LWIP_STREAM_OPEN. pcb now belongs to *s, all its callbacks are replaced and
// any tcp_bind_netif is undone, because lwIP sends over a bound netif even when its link is
// down. The zone of the address still fixes the netif. *bio belongs to the caller, e.g. for
// SSL_set_bio(ssl, bio, bio). BIO and stream may end in any order, and freeing the BIO does
// not close the stream.
// Any other value is a failure: pcb is unchanged and still the caller's, and *bio is NULL.
// *s then holds the failure, except that a struct that was not idle is not changed.
int aa_lwip_stream_attach(aa_lwip_stream *s, struct tcp_pcb *pcb,
                          const aa_endpoint_address *address, aa_link link,
                          aa_lwip_stream_check check, void *ctx, BIO **bio);

// What the BIO does:
//   read    data; or -1 with the read retry flag; or 0 after the peer's FIN, once all data
//           was read (BIO_eof is then 1). TLS must still treat that as truncation unless
//           close_notify came first
//   write   as many bytes as fit, copied; or -1 with the write retry flag if none do.
//           Written only means queued in lwIP, not sent or received
//   flush   asks lwIP to send what the windows allow, never waits
//   -1 without a retry flag is final. SSL_get_error gives SSL_ERROR_SYSCALL, errno means
//   nothing, and s->status has the reason
// Check comes first each time. If it gives up, or the link differs, the connection is
// aborted and unread data is dropped. After AA_LWIP_STREAM_RESET, data received before is
// still readable, e.g. an early rejection, and status may yet become a reason from check.

// Optional, after attach: of the last ms milliseconds, how many the peer could hear us, e.g.
// from aa_awdl_netif_present. Gets the ctx of check, also inside lwIP's timers, and must be
// quick and not call lwIP. NULL: always.
void aa_lwip_stream_set_present(aa_lwip_stream *s, uint32_t (*present)(void *ctx, uint32_t ms));

// For limits and logs. Also after the connection has ended, until *s is zeroed.
typedef struct {
    uint64_t acked;        // bytes that the peer has acknowledged
    uint32_t unacked;      // bytes written that it has not, also once the connection is gone
    uint32_t waiting_ms;   // how long there has been no new ACK, 0 if nothing waits for one
    uint32_t longest_ms;   // the longest of these times
    uint32_t repeats;      // segments repeated early by the stream
    uint32_t lwip_repeats; // times lwIP repeated by itself, as far as seen
} aa_lwip_stream_stats;
aa_lwip_stream_stats aa_lwip_stream_get_stats(const aa_lwip_stream *s);

// 1 if the SSL call that wanted to write, or to read if writable is 0, should be repeated,
// also because it will now fail. 0 to go on waiting. Runs check like any I/O, so calling it
// in each round of the wait also enforces the cancel, the deadline and the link.
int aa_lwip_stream_ready(aa_lwip_stream *s, int writable);

// A polite end before close, e.g. after SSL_shutdown: sends FIN behind all that was written.
// From then on the BIO only fails, and what still arrives is discarded. Call it again after
// each round of the wait, and stop waiting at a short deadline of your own. Runs check like
// any I/O, which may abort. Then, or whenever it is enough, call close.
enum {
    AA_LWIP_STREAM_FINISHED = 0,     // nothing to wait for: both ends are done, or it broke
    AA_LWIP_STREAM_FINISHING = 1,    // the peer has not acknowledged everything
    AA_LWIP_STREAM_ACKNOWLEDGED = 2  // it has, also the FIN, but may still send
};
int aa_lwip_stream_finish(aa_lwip_stream *s);

// Ends the connection, in any state and as often as wanted. This is an abort, not a FIN:
// what lwIP had queued is dropped, so a close_notify may not arrive, and nothing of the
// connection is left for the timers. The peer gets a RST, but only if check still gives
// the same link and the netif is up. Otherwise not a byte is sent. Nor is there a RST once
// aa_lwip_stream_finish has returned FINISHED or ACKNOWLEDGED, as the peer then has it all.
// 0 when done: lwIP and the BIO no longer refer to *s, and a BIO still in use only fails.
// status keeps an earlier failure. NULL is ignored.
// -1 if called from check, from an output function during I/O here, or while lwIP handles
// input for this connection, where an abort would be unsafe. No more I/O is possible then,
// but the connection still exists: call it again from outside.
int aa_lwip_stream_close(aa_lwip_stream *s);
#endif
