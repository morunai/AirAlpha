#ifndef AIRALPHA_PHOTO_TRANSFER_H
#define AIRALPHA_PHOTO_TRANSFER_H
#include "transfer.h"

// One photo, one /Ask and one /Upload, all from a single held snapshot: joins
// aa_ask to aa_transfer_send. The photo is an argument of the ask only, so it
// cannot be swapped for another one after the user has accepted. No sockets,
// clock, allocation or retry.
//
//   aa_snapshot_take, aa_discover ... until AA_DISCOVERED
//   aa_photo_transfer t = {0};     one per photo and /Ask, never reset or reused
//   aa_photo_transfer_ask          -> write out
//   aa_photo_transfer_receive      until AA_ACCEPTED
//   aa_photo_transfer_send         or aa_photo_transfer_abort. Over TLS send with
//                                  aa_tls_photo_send from tls_photo.h instead
//   aa_reply_receive(&t.reply, ...) and aa_reply_end, as described in transfer.h
//
// CONSENT LIFETIME. The ask moves the negotiation into t, so only a reply given to
// aa_photo_transfer_receive for this t can permit its send. The caller's
// aa_negotiation is left in AA_FAILED and is no longer used: it may be freed, or
// reset with aa_negotiation_init and reused at once, even with an identical offer
// on the same session. Nothing that happens to it affects t, or the reverse.
// Feeding the reply to the caller's object instead leaves t without consent.
// Which ask a reply belongs to is known only from the connection it arrived on,
// so the caller must still pass each reply to the right transfer.
//
// t holds the negotiation by value, about 18 KiB, and must stay at one address
// from the ask until completion. A copy at another address is refused. Do not
// save t and restore it in place: that would also restore used consent.
//
// BUFFER LIFETIME. The snapshot's metadata is copied, its JPEG bytes are not:
// t borrows the RAM given to aa_snapshot_take. From aa_photo_transfer_ask until
// completion, that RAM must stay allocated and unchanged. Completion is the
// return of aa_photo_transfer_send or of aa_photo_transfer_abort, e.g. after a
// refusal. A failed ask holds nothing. Waiting for the reply to /Upload does not
// need the RAM. The caller's aa_snapshot itself may go after the ask.
// out, and anything the sink writes to, must not overlap the RAM.
//
// This is a contract, not protection. Nothing here can prevent or detect code
// that writes to the RAM through another pointer, a thread or DMA. Changed bytes
// of the same length would be sent under the old consent and reported as AA_PB_OK.
typedef struct {
    aa_reply reply;      // pass to aa_reply_receive and aa_reply_end, else read only
    aa_negotiation negotiation; // owned. Read its first four fields only, and
                                // pass it to no aa_ function
    // Private to this library.
    aa_snapshot held;    // data is NULL unless an ask is open
    const void *self;    // address of t at the ask
    int stage;
    aa_photo_source source; // read is NULL unless the open ask was for a source
} aa_photo_transfer;

// aa_ask with basename and file_size taken from the snapshot. file_size is the
// JPEG size, never the dvzip body size. Those two fields of the offer are ignored.
// The negotiation must be in AA_DISCOVERED and is moved into t, see CONSENT
// LIFETIME. Use a new random transfer_id for every ask.
//
// Returns the request size, or 0 on failure, which uses up t. The caller's
// negotiation ends in AA_FAILED either way. Exception: a NULL or already used t
// returns 0 and changes nothing, so a transfer in progress survives. Check the
// return value, not the state.
size_t aa_photo_transfer_ask(aa_photo_transfer *t, aa_negotiation *, const aa_session *,
                             const aa_snapshot *, const aa_offer *,
                             uint8_t *out, size_t cap);

// The same for a photo that is not in RAM. The source is bound to t: the send reads from
// it and from nothing else. source->ctx must stay usable until completion, in place of
// the RAM above. A later aa_photo_transfer_send can then also return AA_PB_SOURCE:
// priming failed and nothing was written. Nothing is read from the source here.
size_t aa_photo_transfer_ask_source(aa_photo_transfer *t, aa_negotiation *, const aa_session *,
                                    const aa_photo_source *, const aa_offer *,
                                    uint8_t *out, size_t cap);

// aa_receive for the reply to this ask, with the same rules. Returns the new state.
// Without an open ask it returns AA_FAILED and changes nothing.
aa_state aa_photo_transfer_receive(aa_photo_transfer *t, const aa_session *,
                                   const uint8_t *, size_t);

// Call between ask and send on deadline, user cancel, TLS error, close, or to give
// up after a refusal. Drops the consent and the RAM and uses up t. Without an open
// ask, and during or after the send, it changes nothing: use aa_reply_end then.
void aa_photo_transfer_abort(aa_photo_transfer *t);

// aa_transfer_send with the held snapshot and transfer ID. Same return codes and
// sink rules. pseudonym and push_token are optional, see aa_upload_ids. Call once
// after AA_ACCEPTED: any call uses up t, including one made too early. Without an
// open ask it returns AA_PB_ARGUMENT and changes nothing.
//
// TRUSTED SINK. Only the session is checked against the consent. sink and sink_ctx
// are opaque: a sink that writes to another connection is not noticed, and that
// peer gets a photo it was never asked about. The caller must guarantee that the
// sink writes to the connection described by the session and nowhere else. Meant
// for offline use and tests. For TLS never pass aa_tls_write here, call
// aa_tls_photo_send, which takes the session from the writer itself.
int aa_photo_transfer_send(aa_photo_transfer *t, const aa_session *,
                           const char *pseudonym, const char *push_token,
                           void *sink_ctx, aa_write sink);
#endif
