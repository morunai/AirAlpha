#ifndef AIRALPHA_ENDPOINT_SEND_H
#define AIRALPHA_ENDPOINT_SEND_H
#include "endpoint_tls.h"
#include "send_photo.h"

// Sends one photo over the connection that AA_ENDPOINT_TLS_READY gave away, after asking
// the user, and then ends that connection. Joins aa_endpoint_tls_step to
// aa_send_photo_confirmed, which it calls at most once. Never retries, reconnects or
// handshakes. Has no clock.
//
// IDENTITY. There is none to pass: req->ssl and req->peer must be NULL. The peer is read
// back from the connection, where aa_tls_client_new stored the trusted_peer given to
// aa_endpoint_tls_start, so the send verifies the same identity as the handshake.
// req->host is only the Host header, and the name shown to confirm is only a hint.
//
// OWNERSHIP. *c is taken over and becomes {NULL, -1} at once. On every path, also for bad
// arguments, the SSL is freed without sending close_notify and then the socket is closed,
// once each, before this returns. Remove c->fd from any poll set that outlives the call.
// Only a NULL c leaves nothing to own. Everything in req and work stays the caller's.
//
// DEADLINE. READY ended the watch over aa_endpoint.deadline. req->wait, req->check and
// confirm must go on with one absolute deadline, see send_photo.h. wait polls the socket,
// so copy c->fd into the ctx before the call, only for poll: never read, write or close it.
//
// The result is that of aa_send_photo_confirmed, unchanged: after AA_SEND_UNKNOWN the photo
// may already be on the receiver, and no outcome permits a new attempt without asking the
// user. AA_SEND_ARGUMENT also covers a set req->ssl or req->peer, and a *c whose SSL does
// not use its fd. AA_SEND_FAILED at AA_SEND_AT_START covers an SSL without exactly one
// expected identity. Nothing was sent in any of these cases.
// *req is copied first, so later changes to it have no effect. What it points to must
// stay unchanged. Ignore SIGPIPE.
aa_send_result aa_endpoint_send(aa_endpoint_tls_connection *c, const aa_send_request *req,
                                aa_send_work *work, aa_send_confirm confirm);
#endif
