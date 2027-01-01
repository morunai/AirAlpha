// The real encoders and decoders for test_interop_owly.rs. Memory only.
#include "discovery.h"
#include "snapshot.h"
#include "upload_http.h"
#include "upload_reply.h"
#include <string.h>

static aa_peers peers;

size_t interop_browse(uint8_t *out, size_t cap) {
    memset(&peers, 0, sizeof peers);
    return aa_query_browse(out, cap, 1);
}
int interop_learn(const uint8_t *p, size_t n) { return aa_response(&peers, p, n); }
size_t interop_resolve(uint8_t *out, size_t cap) {
    return peers.count == 1 ? aa_query_resolve(out, cap, peers.peer, 0) : 0;
}
int interop_peer(uint8_t ip[16], uint16_t *port, uint32_t *flags) {
    memcpy(ip, peers.peer[0].ipv6, 16);
    *port = peers.peer[0].port;
    *flags = peers.peer[0].flags;
    return peers.count == 1 && peers.peer[0].has_ipv6 && peers.peer[0].has_flags;
}

typedef size_t (*reply_fn)(void *, uint8_t *, size_t);

// /Discover, /Ask and /Upload against send and reply. Replies are fed split bytes at a
// time. Returns 0, or the line that gave up. status is the last HTTP status.
int interop_transfer(const char *name, const uint8_t *jpeg, size_t n, size_t split, void *ctx,
                     aa_write send, reply_fn reply, char receiver[256], int *status) {
    static aa_negotiation x;
    static uint8_t buf[AA_RESPONSE_MAX + 4096];
    static const char id[] = "01234567-89AB-4DEF-8123-456789ABCDEF";
    aa_session s = {.id = 1, .tls_version = 0x0304, .auth = AA_AUTH_OPEN, .peer_key = {1},
                    .host = "[fe80::1]:8770"};
    aa_offer offer = {.sender_name = "AirAlpha", .sender_model = "ILCE-6700",
                      .bundle_id = "com.apple.finder", .sender_id = "0123456789ab",
                      .transfer_id = id, .basename = name, .file_size = n};
    aa_negotiation_init(&x);
    size_t size = aa_discover(&x, &s, buf, sizeof buf);
    if (!size || send(ctx, buf, size)) return __LINE__;
    size = reply(ctx, buf, sizeof buf);
    for (size_t i = 0; i < size; i += split)
        aa_receive(&x, &s, buf + i, size - i < split ? size - i : split);
    *status = x.http_status;
    if (x.state != AA_DISCOVERED) return __LINE__;
    memcpy(receiver, x.receiver_name, sizeof x.receiver_name);

    size = aa_ask(&x, &s, &offer, buf, sizeof buf);
    if (!size || send(ctx, buf, size)) return __LINE__;
    size = reply(ctx, buf, sizeof buf);
    for (size_t i = 0; i < size; i += split)
        aa_receive(&x, &s, buf + i, size - i < split ? size - i : split);
    *status = x.http_status;
    if (x.state != AA_ACCEPTED) return __LINE__;

    aa_snapshot photo = {.data = jpeg, .bytes = n, .body_bytes = aa_body_size(name, n)};
    strncpy(photo.name, name, sizeof photo.name - 1);
    aa_upload_ids ids = {.transfer_id = id};
    aa_reply r;
    aa_reply_begin(&r, &s);
    if (aa_upload_http(&x, &s, &photo, &ids, ctx, send)) return __LINE__;
    aa_reply_sent(&r);
    size = reply(ctx, buf, sizeof buf);
    for (size_t i = 0; i < size; i += split)
        aa_reply_receive(&r, &s, buf + i, size - i < split ? size - i : split);
    *status = r.http_status;
    return r.outcome == AA_REPLY_ACKNOWLEDGED ? 0 : __LINE__;
}
