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

// Supplies the connection for /Ask and /Upload: run one new, zeroed aa_endpoint_tls to
// READY and pass c on as its out. Called with req->ctx, at most once, after the user said
// yes. The first SSL is freed and its socket closed by then, so its number may come back
// as that of the new one: drop it from any poll set at the start. wait is called for the
// new socket from the return on, so put c->fd into the ctx.
//
// Use the same trusted_peer and pem as for the first connection, from configuration, and
// the same absolute deadline for the aa_endpoint: there is no extra time. Make one
// attempt, and on a timeout or cancel end it with aa_endpoint_tls_cancel.
//
// Returns an aa_send_stop like wait and check. *c is {NULL, -1} before. What is in it at
// the return is taken over and released, whatever is returned, so keep no other use of it.
typedef int (*aa_endpoint_send_connect)(void *ctx, aa_endpoint_tls_connection *c);

// Use this one for stock receivers: owly's capture of an iPhone transfer has a separate
// connection for /Discover, and it reports a Mac that ignored /Ask on the old one.
//
// Opt-in, for receivers that close or stop using the connection after /Discover. As
// aa_endpoint_send, but by aa_send_photo_two_sessions: /Discover goes over *c, the user is
// asked, and /Ask, /Upload and the reply go over the one connection from connect.
// aa_endpoint_send never does this by itself, and this never falls back to one connection.
//
// The identity read back from *c counts for both. The new connection must have been told
// to require the same one in its handshake, use its fd, pass aa_tls_session, be another
// session and have the key that answered /Discover. Otherwise it gets not a byte, and the
// outcome is AA_SEND_NOT_SENT at AA_SEND_AT_DISCOVER with AA_SEND_FAILED. The same with
// the reason in stop if connect gives up or the deadline passes meanwhile.
//
// OWNERSHIP is as above for both connections: each SSL is freed without close_notify and
// then its socket closed, once each, before this returns. connect NULL is
// AA_SEND_ARGUMENT, and *c is released then too.
aa_send_result aa_endpoint_send_two_sessions(aa_endpoint_tls_connection *c,
                                             const aa_send_request *req, aa_send_work *work,
                                             aa_send_confirm confirm,
                                             aa_endpoint_send_connect connect);
#endif
