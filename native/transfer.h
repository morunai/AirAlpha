#ifndef AIRALPHA_TRANSFER_H
#define AIRALPHA_TRANSFER_H
#include "upload_http.h"
#include "upload_reply.h"

// Sends one accepted photo and tracks its reply on the same session: joins
// aa_upload_http to aa_reply_*. No sockets, clock, allocation or retry.
//
//   aa_reply reply = {0};         one per accepted /Ask, never reset or reused
//   aa_transfer_send              calls aa_reply_begin and aa_reply_sent itself
//   aa_reply_receive(&reply, ...) until the outcome is not AA_REPLY_WAITING
//   aa_reply_end(&reply, ...)     on deadline, cancel, TLS error or close
//
// sink may call aa_reply_receive or aa_reply_end on this reply, from the same
// thread only. A final outcome, such as an early rejection, stops all further
// writes. An early 200 does not: it counts only once the request is complete.
//
// Returns the aa_upload_http code. Delivery is reply->outcome, never the code:
// AA_PB_OK: whole request written. Keep receiving while AA_REPLY_WAITING.
// AA_PB_TRANSFER: incomplete, possibly partly written. Close the connection.
//   AA_REPLY_REJECTED if that arrived first, otherwise AA_REPLY_UNKNOWN.
// AA_PB_CONSENT, AA_PB_ARGUMENT: this call wrote nothing. AA_REPLY_UNKNOWN.
// A NULL or already used reply gives AA_PB_ARGUMENT and changes nothing, so an
// earlier outcome survives. Otherwise the consent is used up in every case.
int aa_transfer_send(aa_reply *reply, aa_negotiation *, const aa_session *,
                     const aa_snapshot *, const aa_upload_ids *,
                     void *sink_ctx, aa_write sink);

// The same over aa_upload_http_source. AA_PB_SOURCE also means this call wrote nothing.
int aa_transfer_send_source(aa_reply *reply, aa_negotiation *, const aa_session *,
                            const aa_photo_source *, const aa_upload_ids *,
                            void *sink_ctx, aa_write sink);
#endif
