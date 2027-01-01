#ifndef AIRALPHA_LWIP_SEND_H
#define AIRALPHA_LWIP_SEND_H
#include "lwip_connect.h"
#include "send_photo.h"

// endpoint_send.h for lwIP: sends one photo to one endpoint the user selected. Connects,
// does the TLS handshake and /Discover, asks the user, ends that connection, and then makes
// a second one in the same way for /Ask, /Upload and the reply. Joins aa_lwip_connect,
// aa_tls_client_new_bio and aa_send_photo_two_sessions, and blocks until all is over.
//
// At most two connections, each tried once. No retry, no other address, and no fallback:
// not to one connection, and never from a verified peer to AA_TLS_ANYONE.
//
// IDENTITY. req->peer, pem and pem_size are given unchanged to aa_tls_client_new_bio for
// both connections, and req->peer also to every later check. For AA_TLS_ANYONE, pem is the
// identity from aa_tls_identity_new, or NULL with size 0 to show none. For any other peer
// NULL is refused. Take req->peer from configuration, never from
// discovery. The second connection must show the key that answered /Discover, or it gets
// not a byte.
//
// ONE DEADLINE, endpoint->deadline as it is at the call, or that of the search if earlier,
// covers everything including the question to the user. It is enforced here.
//
// SINGLE OWNER. Call this only from the thread that owns lwIP (lwip_port/port.h), and not
// from an lwIP callback, a netif output function, or any callback below.

// One round of waiting. lwIP does nothing by itself, so this must, in this order
//   1. sleep until a frame arrives, sys_timeouts_sleeptime() passes, deadline passes (in
//      the time of now), the user cancels, or confirm has an answer. Not if it is ready
//   2. give received frames to netif->input. Discovery may go on here too
//   3. call sys_check_timeouts()
// and return AA_SEND_GO, also if nothing happened. Any other aa_send_stop gives up.
//
// LINK LOSS, rejoin or replacement: call netif_set_link_down, netif_set_down and then
// aa_link_search_down, and return at once. The connection is then ended here without
// sending anything. Bring the netif up again only after aa_lwip_send has returned.
//
// Must not call anything here or in lwip_connect.h, lwip_stream.h and send_photo.h.
typedef int (*aa_lwip_pump)(void *ctx, uint64_t deadline);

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
    AA_LWIP_SEND_TLS_FAILED = -101 // the handshake or its verification failed
};

typedef struct {
    // As in send_photo.h. Decide by send.outcome: after AA_SEND_UNKNOWN the photo may be on
    // the receiver. A first connection that fails is AA_SEND_NOT_SENT at AA_SEND_AT_START,
    // a second one the same at AA_SEND_AT_DISCOVER. send.stop is AA_SEND_WAIT_FAILED only if
    // a callback returned something unknown, and AA_SEND_FAILED for a lost link.
    aa_send_result send;
    // Diagnostic, only if send.stop is set: why there is no connection, or 0. One of
    // AA_ENDPOINT_*, AA_LINK_*, AA_LWIP_CONNECT_*, AA_LWIP_STREAM_* and the above.
    int status;
    int error; // lwIP err_t for AA_LWIP_CONNECT_START and AA_LWIP_STREAM_RESET
} aa_lwip_send_result;

// *s is copied first. What it points to must stay in place, and the photo, offer and texts
// unchanged, until the return. Missing or contradictory fields are AA_SEND_ARGUMENT, and
// nothing is done.
//
// On every path each SSL is freed and each connection ended once before this returns, and
// lwIP keeps nothing of it. After the user's yes to /Discover, and after success, a
// connection ends with close_notify and FIN. That takes until the peer has acknowledged and
// ended too, at most 0.5 s after the former and 2 s in all, and one pump. It can not change a
// success, also if it is cut short. In every other case the connection ends with a RST.
// Nothing at all is sent once the link is lost. Keep the loop of the netif going for a moment
// after the return, as it may still hold the last frame.
// An early rejection that arrives together with a cancel or the deadline is not read: the
// outcome is then AA_SEND_UNKNOWN. Clears this thread's OpenSSL error queue.
aa_lwip_send_result aa_lwip_send(const aa_lwip_send_request *s, aa_lwip_send_work *work);
#endif
