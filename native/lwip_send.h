#ifndef AIRALPHA_LWIP_SEND_H
#define AIRALPHA_LWIP_SEND_H
#include "lwip_connect.h"
#include "send_photo.h"

// endpoint_send.h for lwIP: sends one photo to one endpoint the user selected. Connects,
// does the TLS handshake and /Discover, asks the user, ends that connection, and then makes
// a second one in the same way for /Ask, /Upload and the reply. Joins aa_lwip_connect,
// aa_tls_client_new_bio and aa_send_photo_two_sessions, and blocks until all is over.
//
// RETRY. Only the second connection, before a byte of /Ask is written: if the receiver does not
// take it, ends it or stays silent it is tried again, AA_LWIP_SEND_ATTEMPTS times in all. To the
// same address, and only with the same key. While the peer is away, see aa_link_search_keep, it
// waits. Nothing else is tried again. Never more than one connection at a time, no other
// address, and no fallback: not to one connection, and never from a verified peer to
// AA_TLS_ANYONE.
//
// IDENTITY. req->peer, pem and pem_size are given unchanged to aa_tls_client_new_bio for
// every connection, and req->peer also to every later check. For AA_TLS_ANYONE, pem is the
// identity from aa_tls_identity_new, or NULL with size 0 to show none. For any other peer
// NULL is refused. Take req->peer from configuration, never from
// discovery. The second connection must show the key that answered /Discover, or it gets
// not a byte.
//
// LOST PEER. Until the second connection is made, a selection that is gone, changed or withdrawn
// ends this at once, also during the question, with AA_ENDPOINT_* in status. After that only
// an AWDL peer that stays away for longer than aa_link_search_keep allows, with
// AA_ENDPOINT_GONE, as a receiver may stop advertising once it has accepted. One that comes
// back in time goes on where it was.
//
// EARLY REPLY. A receiver may answer 200 once it has read the end of the archive, before the
// last bytes of /Upload. If bytes are then still on their way, it is a success only if the
// receiver acknowledges them all in the polite end below, and else AA_SEND_UNKNOWN.
//
// TIME. endpoint->deadline as it is at the call, or that of the search if earlier, covers
// everything including the question to the user. So choose it for a slow user and a large
// photo, e.g. 15 minutes. The limits below end what hangs long before that.
//
// SINGLE OWNER. Call this only from the thread that owns lwIP (lwip_port/port.h), and not
// from an lwIP callback, a netif output function, or any callback below.

// One round of waiting. lwIP does nothing by itself, so this must, in this order
//   1. hand the radio what is to be sent: for AWDL aa_awdl_netif_take_frame until it gives 0 or
//      the radio has no room
//   2. sleep until a frame arrives, the radio has room again, sys_timeouts_sleeptime() passes,
//      for AWDL aa_awdl_netif_deadline passes, deadline passes (in the time of now), the user
//      cancels, or confirm has an answer. Not if one of these is so already
//   3. give ALL received frames to aa_awdl_netif_receive or netif->input. Discovery may go on
//      here too
//   4. for AWDL aa_awdl_netif_tick if its deadline has passed
//   5. call sys_check_timeouts()
// and return AA_SEND_GO, also if nothing happened. AA_SEND_FAILED means that the link is lost
// or that the peer was given up. Any other aa_send_stop gives up too.
//
// LINK LOSS. Do steps 1 and 2 of lwip_connect.h, and return AA_SEND_FAILED or AA_SEND_GO at
// once. Step 3 is done here, without sending anything. Do step 4 only after aa_lwip_send has
// returned. AA_AWDL_CLOCK is a link loss.
//
// Must not call anything here or in lwip_connect.h, lwip_stream.h and send_photo.h.
typedef int (*aa_lwip_pump)(void *ctx, uint64_t deadline);

// In milliseconds of sys_now(), 0 for the default. Time in which the caller's own functions
// block counts for at most a second each. After one passes, send.stop is AA_SEND_TIMEOUT
// and status tells which. The outcome is exact as always: AA_SEND_UNKNOWN once a byte of
// /Upload was written.
enum { AA_LWIP_SEND_ATTEMPTS = 3, AA_LWIP_SEND_SETUP_MS = 30000, AA_LWIP_SEND_ANSWER_MS = 120000,
       AA_LWIP_SEND_PROGRESS_MS = 30000, AA_LWIP_SEND_REPLY_MS = 60000 };
typedef struct {
    uint32_t setup;    // each connection with its handshake, and again the reply to /Discover
    uint32_t answer;   // /Ask, until the receiver's user has decided
    uint32_t progress; // during /Upload, without any new ACK
    uint32_t reply;    // the final reply, once all was acknowledged
} aa_lwip_send_limits;

// For a peer that is not always there. Optional, each by itself. ctx is their first argument.
// ipv6 is the address of the endpoint.
typedef struct {
    void *ctx;
    // See aa_lwip_stream_set_present. For AWDL aa_awdl_netif_present.
    uint32_t (*present)(void *ctx, const uint8_t ipv6[16], uint32_t ms);
    // Keep the peer on the channel for the next ms milliseconds, 0 to stop now. Called again
    // and again from the start to the end of aa_lwip_send, also while the user or the receiver
    // is asked, and then with 0 before the return. An idle iPhone is reported to leave the
    // channel for longer and then to miss what is sent. For AWDL aa_awdl_netif_keep_awake.
    void (*keep_awake)(void *ctx, const uint8_t ipv6[16], uint32_t ms);
} aa_lwip_send_air;

// What confirm returns besides an aa_send_stop: the user has not answered yet.
enum { AA_LWIP_SEND_ASKING = 100 };

typedef struct {
    aa_endpoint *endpoint;   // selected, see endpoint.h. Do not select into it meanwhile
    aa_link_search *search;  // with scope_id = netif_get_index(netif)
    struct netif *netif;     // up, with its address
    const char *pem;         // as for aa_tls_client_new_bio, see above
    size_t pem_size;
    uint64_t (*now)(void *ctx); // the clock of search and endpoint
    aa_lwip_pump pump;

    // NOT as in send_photo.h: this MUST NOT BLOCK, or lwIP's timers stop, and the receiver
    // gets no ACKs. The first call shows the question and returns AA_LWIP_SEND_ASKING.
    // It is then called again after each pump until it returns AA_SEND_GO for an explicit
    // yes, or AA_SEND_CANCELLED. So the timers, the deadline, a cancel and a link loss all
    // work while the user thinks. It may never get an answer: if this gives up, remove the
    // question after aa_lwip_send has returned. A user interface on another thread stores
    // the answer and wakes the pump.
    aa_send_confirm confirm;

    // As in send_photo.h, with these differences. ssl and wait must be NULL. check is the
    // user's cancel. It and now also run inside lwIP callbacks, so they must be quick and not
    // call lwIP. All callbacks get req.ctx. A source that reads slowly stops the timers
    // meanwhile.
    aa_send_request req;

    aa_lwip_send_limits limits;
    aa_lwip_send_air air;
    // Optional. Called with req.ctx once the receiver has accepted, before the first byte of
    // /Upload, e.g. to stop BLE advertising, which shares the radio. Must be quick and not call
    // lwIP. If it is never called, stop that after the return.
    void (*accepted)(void *ctx);
} aa_lwip_send_request;

// Memory for one call, about 127 KiB. Needs no initialisation. Nothing refers to it after
// the return. Like aa_send_work it keeps the offer's text and preview, and received data.
typedef struct {
    aa_send_work send;
    aa_lwip_stream stream; // of the one connection there is at a time
    aa_lwip_connect tcp;
} aa_lwip_send_work;

enum { // in addition to those of aa_lwip_connect and aa_lwip_stream
    AA_LWIP_SEND_TLS_SETUP = -100, // bad peer or pem, or no memory
    AA_LWIP_SEND_TLS_FAILED = -101,// the handshake or its verification failed
    AA_LWIP_SEND_CLOSED = -102,    // the receiver ended the connection before /Ask
    AA_LWIP_SEND_NEW_KEY = -103,   // the second connection is to another key. Not tried again
    AA_LWIP_SEND_EARLY_DATA = -104,// it has sent something before it was asked. Nor this
    AA_LWIP_SEND_GIVEN_UP = -105,  // a callback returned AA_SEND_FAILED, but the link is there
    // A limit passed:
    AA_LWIP_SEND_NO_SETUP = -106, AA_LWIP_SEND_NO_ANSWER = -107,
    AA_LWIP_SEND_NO_PROGRESS = -108, AA_LWIP_SEND_NO_REPLY = -109,
    AA_LWIP_SEND_EARLY_REPLY = -110 // the receiver said 200 before it had everything, and did
                                   // not acknowledge the rest. AA_SEND_UNKNOWN
};

typedef struct {
    // As in send_photo.h. Decide by send.outcome: after AA_SEND_UNKNOWN the photo may be on
    // the receiver. A first connection that fails is AA_SEND_NOT_SENT at AA_SEND_AT_START,
    // a second one the same at AA_SEND_AT_DISCOVER. send.stop is AA_SEND_WAIT_FAILED only if
    // a callback returned something unknown, and AA_SEND_FAILED for a lost link. tls_status
    // is not set for what is found out here, see status.
    aa_send_result send;
    // Diagnostic, only if send.stop is set: why there is no connection, or 0. One of
    // AA_ENDPOINT_*, AA_LINK_*, AA_LWIP_CONNECT_*, AA_LWIP_STREAM_* and the above.
    int status;
    int error; // lwIP err_t for AA_LWIP_CONNECT_START and AA_LWIP_STREAM_RESET
    // For logs:
    int attempts;                  // at the second connection
    aa_lwip_stream_stats stream;   // of the last connection
} aa_lwip_send_result;

// *s is copied first. What it points to must stay in place, and the photo, offer and texts
// unchanged, until the return. Missing or contradictory fields are AA_SEND_ARGUMENT, and
// nothing is done.
//
// On every path each SSL is freed and each connection ended once before this returns, and
// lwIP keeps nothing of it. After the user's yes to /Discover, and after success, a
// connection ends with close_notify and FIN. That takes until the peer has acknowledged and
// ended too, at most 0.5 s after the former and 2 s in all, and one pump. It can not change a
// success, also if it is cut short, except after an EARLY REPLY, which also gets more time as
// long as the receiver acknowledges more. In every other case the connection ends with a RST.
// Nothing at all is sent once the link is lost. Keep the loop of the netif going for a moment
// after the return, as it may still hold the last frame.
// An early rejection that arrives together with a cancel or the deadline is not read: the
// outcome is then AA_SEND_UNKNOWN. Clears this thread's OpenSSL error queue.
aa_lwip_send_result aa_lwip_send(const aa_lwip_send_request *s, aa_lwip_send_work *work);
#endif
