#ifndef AIRALPHA_SEND_PHOTO_H
#define AIRALPHA_SEND_PHOTO_H
#include "snapshot.h"
#include "tls_discover.h"
#include "tls_offer.h"
#include "tls_photo.h"
#include "tls_reply.h"

// Sends one JPEG to one receiver over one connection that is already verified:
// /Discover, /Ask, /Upload and the final reply, in that order, each at most once.
// Blocks in the caller's wait callback. Opens no connection, has no clock and
// allocates nothing itself.
//
//   aa_tls_client_handshake    until READY, or an equivalent verified connection
//   aa_snapshot_take
//   aa_send_photo              once per connection
//   aa_tls_client_free         for connections created by aa_tls_client_new
//   close the borrowed socket in the caller
//
// The receiver is chosen by req->peer before the call. aa_send_photo does not stop
// between /Discover and /Ask, and the receiver's name is not checked against anything.
// Use aa_send_photo_confirmed to ask the user at that point, or
// aa_send_photo_two_sessions to also use another connection from there on.
//
// NO AUTOMATIC RETRY. Nothing is sent twice here, and no outcome permits the caller
// to call again without asking the user. After AA_SEND_UNKNOWN the photo may already
// be on the receiver. A new attempt needs a new connection and a new transfer_id.

typedef enum {
    AA_SEND_NOT_SENT = 0,  // no byte of /Upload was written. The receiver may have
                           // got /Discover and /Ask, and may still show a prompt
    AA_SEND_REFUSED,       // as NOT_SENT. /Discover or /Ask was answered with
                           // another status than 200, see http_status
    AA_SEND_UNKNOWN,       // /Upload was started and its result is not known
    AA_SEND_REJECTED,      // complete 3xx, 4xx or 5xx to /Upload, possibly before
                           // all of it was written. Not proof that nothing was kept
    AA_SEND_ACKNOWLEDGED   // all written and a complete 200 received. Not proof that
                           // the photo was saved
} aa_send_outcome;

// How far it got.
typedef enum {
    AA_SEND_AT_START = 0, // nothing was written
    AA_SEND_AT_DISCOVER,
    AA_SEND_AT_ASK,
    AA_SEND_AT_UPLOAD,    // the request was not completely written
    AA_SEND_AT_REPLY      // it was, the final reply was being read
} aa_send_stage;

// Why it stopped there. The first three are also what the callbacks return.
typedef enum {
    AA_SEND_GO = 0,       // result: the receiver answered. Callback: go on
    AA_SEND_TIMEOUT,      // the deadline passed
    AA_SEND_CANCELLED,    // the user cancelled
    AA_SEND_WAIT_FAILED,  // a callback returned anything else
    AA_SEND_ARGUMENT,     // NULL argument, or aa_send_photo for AA_TLS_ANYONE, which
                          // needs a confirm. Nothing was done
    AA_SEND_FAILED        // connection not verified, offer, snapshot or ID not
                          // usable, write failed, or bad or missing reply
} aa_send_stop;

typedef struct {
    aa_send_outcome outcome; // decide by this one, the rest is diagnostic
    aa_send_stage stage;
    aa_send_stop stop;
    int http_status; // final status seen at this stage, 0 if none. May be 200 while
                     // the outcome is AA_SEND_UNKNOWN
    int tls_status;  // aa_tls_discover_status, aa_tls_offer_status or, for the last
                     // two stages, aa_tls_reply_status. 0 if it gave none. After a
                     // callback gave up it is CANCELLED, or TIMEOUT for the reply,
                     // whatever the reason: see stop
    unsigned long tls_error; // as in those modules
    int system_error;
} aa_send_result;

// All pointers are borrowed until aa_send_photo returns, and then no longer used.
// Everything must stay unchanged until then, above all the RAM behind snapshot->data.
typedef struct {
    // Verified client connection with no unread data, see tls_session.h. Its
    // transport must be non-blocking, or reading can block past any deadline.
    // Ignore SIGPIPE.
    SSL *ssl;
    const char *peer, *host;     // as for aa_tls_session
    const aa_snapshot *snapshot; // the selected photo, or NULL if source is set
    const aa_offer *offer;       // basename and file_size are ignored, they come
                                 // from snapshot or source. New random transfer_id every time
    const char *pseudonym, *push_token; // optional, see aa_upload_ids

    // Both callbacks are required and return an aa_send_stop: AA_SEND_GO,
    // AA_SEND_TIMEOUT or AA_SEND_CANCELLED. They must not use ssl, the aa_send_work
    // or anything above, nor call aa_send_photo with the same objects.
    //
    // wait blocks until the transport is writable, or readable if writable is 0, and
    // must itself end at the deadline or on cancel. Use one absolute deadline for
    // the whole call. Never return AA_SEND_GO without readiness, or this spins.
    int (*wait)(void *ctx, int writable);
    // Same answer at once, without blocking. Called before each request, before each
    // read, after each wait, and during /Upload before each write of at most 4 KiB of
    // JPEG, also when the transport takes everything without blocking. That is several
    // thousand calls for a large photo, so keep it cheap. /Discover and /Ask are short
    // and are checked inside only when they have to wait.
    int (*check)(void *ctx);
    void *ctx;

    // Opt-in, else NULL: the selected photo as a source that is not in RAM, see
    // aa_verified_as_source. Exactly one of snapshot and source must be set, anything
    // else is AA_SEND_ARGUMENT. Neither ever stands in for the other.
    //
    // It is primed after the consent and before /Upload. If that fails, e.g. because
    // the first block has changed, the outcome is AA_SEND_NOT_SENT at AA_SEND_AT_ASK.
    // If it fails later, the upload stops there without its final chunk and the outcome
    // is AA_SEND_UNKNOWN at AA_SEND_AT_UPLOAD. stop is AA_SEND_FAILED in both cases
    // unless check gave up too. The status of the source itself has the reason. Its
    // callbacks run inside aa_send_photo, block it, and must not use ssl or work.
    const aa_photo_source *source;
} aa_send_request;

// Scratch space, about 110 KiB, so not for a small stack. Contents are private and
// need no initialisation. One per call in progress. Must not overlap the snapshot
// RAM or anything in the request. Holds no pointer into the snapshot RAM after the
// return, but does keep the offer's text and preview: wipe it if that matters.
typedef struct {
    aa_negotiation negotiation;
    aa_photo_transfer transfer;
    uint8_t request[AA_ASK_MAX + AA_ICON_MAX];
} aa_send_work;

// Consent, upload and reply are all tied to the one connection, which is verified
// again at each step by the modules above. A cancel or deadline noticed after the
// receiver accepted, but before /Upload, still sends no photo byte.
//
// During /Upload every wait is followed by one read that does not block, also when
// the wait gave up, so an early rejection stops the upload and is reported. A check
// that gives up between two writes is followed by one such read too. Nothing more of
// the photo is written then, and the outcome is AA_SEND_UNKNOWN at AA_SEND_AT_UPLOAD
// unless that read found a rejection. While nothing waits and no check gives up, an
// early rejection is noticed only after the last byte.
//
// Never frees ssl or closes its transport. Unless the outcome is ACKNOWLEDGED, or
// stage is AA_SEND_AT_START, ssl is marked as shut down: all aa_tls_* functions refuse
// it and SSL_shutdown sends nothing, so no later request can read a late reply.
// Only free it then. At AA_SEND_AT_START it may be unmarked, but free it too.
// Clears this thread's OpenSSL error queue.
aa_send_result aa_send_photo(const aa_send_request *req, aa_send_work *work);

// UNTRUSTED. Whatever text the peer chose to send, see tls_discover.h: any peer can
// call itself anything. Only for display, as a hint. Never compare it with anything to
// decide about trust, and never show it as verified. Verified is only req->peer.
typedef struct {
    const char *name;  // UTF-8, not empty, control characters replaced
    const char *model; // the same, but may be empty
} aa_send_receiver_hint;

// Asks the user whether to go on with the discovered receiver. Called with req->ctx, at
// most once, after a complete /Discover reply and before anything of /Ask is written.
// Returns an aa_send_stop like wait and check, and obeys the same rules: it may block,
// but must itself end at the same absolute deadline or on cancel, and must not use
// anything in the request or work. Return AA_SEND_GO only for an explicit yes. hint and
// its texts are valid only until it returns.
typedef int (*aa_send_confirm)(void *ctx, const aa_send_receiver_hint *hint);

// As aa_send_photo, but asks confirm between /Discover and /Ask, which then go over the
// same connection. confirm NULL is AA_SEND_ARGUMENT, never a send without asking.
//
// After AA_SEND_GO, check is called again, so a deadline that passed meanwhile counts.
// Then the connection must still be the verified one that answered /Discover, and the
// receiver must not have closed it or sent anything in the meantime, as far as the
// transport already shows. Otherwise nothing of /Ask or the photo is written and the
// outcome is AA_SEND_NOT_SENT at AA_SEND_AT_DISCOVER with http_status 200. stop has the
// callback's reason, or AA_SEND_FAILED with tls_status AA_TLS_DISCOVER_MISMATCH if it
// was the connection.
//
// This yes is the sender's. The receiver is still asked by /Ask.
aa_send_result aa_send_photo_confirmed(const aa_send_request *req, aa_send_work *work,
                                       aa_send_confirm confirm);

// Supplies the connection for /Ask and /Upload. Called with req->ctx, at most once, after
// confirm returned AA_SEND_GO and check agreed. Returns an aa_send_stop like wait and
// check, and must itself end at the same absolute deadline or on cancel: the handshake
// gets no time of its own. With AA_SEND_GO, *ssl, NULL before, must be another connection
//   to the same receiver, verified for the same req->peer exactly as req->ssl was, with a
//   full handshake: a resumed session is refused
//   on which nothing has been written yet, with a non-blocking transport
// req->ssl is no longer used by then and is marked as shut down. So this callback, and
// only this one, may close and free it, e.g. for a receiver that takes one connection at
// a time. From its return on, wait is called for the new transport only: change what ctx
// refers to here, e.g. the fd of an aa_send_wait. Use nothing else in the request or work.
// With any other return *ssl is ignored.
typedef int (*aa_send_connect)(void *ctx, SSL **ssl);

// Opt-in, for receivers that expect or force a new connection after /Discover. As
// aa_send_photo_confirmed, but only /Discover goes over req->ssl. /Ask, /Upload and the
// reply all go over the one connection from connect. confirm or connect NULL is
// AA_SEND_ARGUMENT. *req is copied at the start, later changes to it have no effect.
//
// Before anything of /Ask is composed or written, the new connection must pass
// aa_tls_session for req->peer, be a different session, have the same peer_key as the one
// that answered /Discover, and be open with nothing to read. A receiver that changed its
// key is refused, also if its new certificate is valid. Then the new connection gets not
// a byte, so it learns nothing of the sender or photo, and the result is that of a
// changed connection in aa_send_photo_confirmed. The same if connect gives up or the
// deadline passes meanwhile, with stop having the reason.
//
// It does not matter whether the receiver closed req->ssl after its complete /Discover
// reply. There is no fallback to req->ssl and no third connection.
//
// The caller frees both connections. Once connect was called, what is said above about
// marking ssl applies to the new one, and req->ssl stays marked on every outcome.
aa_send_result aa_send_photo_two_sessions(const aa_send_request *req, aa_send_work *work,
                                          aa_send_confirm confirm, aa_send_connect connect);
#endif
