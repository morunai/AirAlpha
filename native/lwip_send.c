#include "lwip_send.h"
#include "tls_client.h"
#include "lwip/sys.h"
#include <openssl/err.h>
#include <string.h>

enum { END_MS = 2000, // for the polite end of a connection
       LATE_MS = 500 }; // of that, for the peer's own end once it has acknowledged ours

typedef struct {
    aa_lwip_send_request s;
    aa_lwip_send_work *w;
    aa_endpoint pin;   // the selection as it was at the start
    uint64_t deadline;
    SSL *ssl;
    aa_send_stop stop; // the first reason to give up
    int status, error; // the first one
} run;

// The answer of a caller's callback.
static int give_up(run *r, int answer) {
    if (answer && !r->stop)
        r->stop = answer == AA_SEND_TIMEOUT || answer == AA_SEND_CANCELLED ?
                  (aa_send_stop)answer : AA_SEND_WAIT_FAILED;
    return r->stop;
}

static int fail(run *r, int status, int error) {
    if (!r->status) {
        r->status = status;
        r->error = error;
    }
    if (!r->stop) switch (status) {
    case AA_ENDPOINT_EXPIRED: case AA_LINK_EXPIRED: case AA_LWIP_STREAM_TIMEOUT:
        r->stop = AA_SEND_TIMEOUT; break;
    case AA_LWIP_CONNECT_CANCELLED: case AA_LWIP_STREAM_CANCELLED:
        r->stop = AA_SEND_CANCELLED; break;
    default: r->stop = AA_SEND_FAILED;
    }
    return r->stop;
}

// aa_lwip_stream_check. Once given up, the caller is not asked again, but the link still
// decides whether a RST may be sent.
static int stream_check(void *ctx, aa_link *current) {
    run *r = ctx;
    const aa_peers *peers;
    uint64_t now = r->s.now(r->s.req.ctx);
    aa_link_search_current(r->s.search, now, &peers, current);
    if (!r->stop && !give_up(r, r->s.req.check(r->s.req.ctx)) && now >= r->deadline)
        r->stop = AA_SEND_TIMEOUT;
    return !r->stop ? 0 : r->stop == AA_SEND_TIMEOUT ? AA_LWIP_STREAM_TIMEOUT :
           r->stop == AA_SEND_CANCELLED ? AA_LWIP_STREAM_CANCELLED : AA_LWIP_STREAM_CHECK;
}

static uint64_t stream_now(void *ctx) {
    const run *r = ctx;
    return r->s.now(r->s.req.ctx);
}

static int paused(run *r) {
    return give_up(r, r->s.pump(r->s.req.ctx, r->deadline));
}

// Cancel, deadline and link. Ends the connection if it has to, so call it after every
// pump. A connection that the peer has reset may still have data to read.
static int stopped(run *r) {
    const aa_lwip_stream *t = &r->w->stream;
    aa_lwip_stream_ready(&r->w->stream, 0);
    if (!r->stop && t->status != AA_LWIP_STREAM_OPEN && t->status != AA_LWIP_STREAM_RESET)
        fail(r, t->status, t->error);
    return r->stop;
}

// Whether the endpoint is valid and still the selection of the start, as in endpoint_tls.c.
static int selected(run *r) {
    const aa_peers *peers;
    aa_link link;
    aa_endpoint_address to;
    uint64_t now = stream_now(r);
    int search = aa_link_search_current(r->s.search, now, &peers, &link);
    int status = aa_endpoint_use(r->s.endpoint, peers, link, now, &to);
    if (search != AA_OK) return search;
    if (status) return status;
    aa_peers current = {.peer = {r->s.endpoint->peer}, .count = 1};
    status = aa_endpoint_use(&r->pin, &current, link, now, &to);
    if (status == AA_ENDPOINT_GONE) return AA_ENDPOINT_CHANGED;
    if (status) return status;
    return r->s.endpoint->deadline == r->pin.deadline ? AA_ENDPOINT_OK : AA_ENDPOINT_CHANGED;
}

static void release(run *r) {
    SSL *ssl = r->ssl;
    r->ssl = NULL;
    aa_tls_client_free(ssl); // and its BIO
    aa_lwip_stream_close(&r->w->stream);
}

// close_notify and FIN after a complete reply, for release to follow. Nothing here changes
// what was achieved. Everything was acknowledged or has room, so one try for close_notify.
static void finish(run *r) {
    SSL_set_shutdown(r->ssl, SSL_RECEIVED_SHUTDOWN); // send_photo.h marks the first one
    SSL_shutdown(r->ssl);
    ERR_clear_error();
    uint32_t start = sys_now(), limit = END_MS;
    int state, acknowledged = 0;
    while ((state = aa_lwip_stream_finish(&r->w->stream)) != AA_LWIP_STREAM_FINISHED) {
        uint32_t spent = sys_now() - start;
        if (state == AA_LWIP_STREAM_ACKNOWLEDGED && !acknowledged++)
            limit = spent + LATE_MS < limit ? spent + LATE_MS : limit;
        if (spent >= limit || paused(r)) break;
    }
}

static int handshake(run *r) {
    for (int writable = 1;;) {
        int status = selected(r);
        if (status) return fail(r, status, 0);
        if (aa_lwip_stream_ready(&r->w->stream, writable)) {
            switch (aa_tls_client_handshake(r->ssl)) {
            case AA_TLS_CLIENT_READY: return 0;
            case AA_TLS_CLIENT_WANT_READ: writable = 0; break;
            case AA_TLS_CLIENT_WANT_WRITE: writable = 1; break;
            default: // a broken connection has its own reason
                if (r->stop) return r->stop;
                status = r->w->stream.status;
                return status == AA_LWIP_STREAM_OPEN ? fail(r, AA_LWIP_SEND_TLS_FAILED, 0) :
                       fail(r, status, r->w->stream.error);
            }
        }
        if (paused(r)) return r->stop;
    }
}

// One connection up to the verified session in r->ssl. 0, or the reason in r->stop.
static int connect_tls(run *r) {
    aa_lwip_connect *tcp = &r->w->tcp;
    BIO *bio = NULL;
    memset(tcp, 0, sizeof *tcp);
    memset(&r->w->stream, 0, sizeof r->w->stream);
    int status = selected(r);
    if (status) return fail(r, status, 0);
    status = aa_lwip_connect_start(tcp, r->s.endpoint, r->s.search, r->s.netif, stream_now,
                                   stream_check, r, &r->w->stream);
    while (status == AA_LWIP_CONNECT_PENDING) {
        if (paused(r)) {
            aa_lwip_connect_cancel(tcp);
            return r->stop;
        }
        status = aa_lwip_connect_step(tcp, &bio);
    }
    if (status != AA_LWIP_CONNECT_CONNECTED) return fail(r, status, tcp->error);
    r->ssl = aa_tls_client_new_bio(bio, r->s.req.peer, r->s.pem, r->s.pem_size);
    if (!r->ssl) return fail(r, AA_LWIP_SEND_TLS_SETUP, 0);
    return handshake(r);
}

// The callbacks of aa_send_photo_two_sessions.

static int send_wait(void *ctx, int writable) {
    run *r = ctx;
    while (!aa_lwip_stream_ready(&r->w->stream, writable)) if (paused(r)) return r->stop;
    return stopped(r);
}

static int send_check(void *ctx) { return stopped(ctx); }

static int send_confirm(void *ctx, const aa_send_receiver_hint *hint) {
    run *r = ctx;
    while (!stopped(r)) {
        int answer = r->s.confirm(r->s.req.ctx, hint);
        if (answer != AA_LWIP_SEND_ASKING) return give_up(r, answer);
        if (paused(r)) break;
    }
    return r->stop;
}

static int send_connect(void *ctx, SSL **ssl) {
    run *r = ctx;
    finish(r);
    release(r);
    if (r->stop || connect_tls(r)) return r->stop;
    *ssl = r->ssl;
    return AA_SEND_GO;
}

static int valid(const aa_lwip_send_request *s) {
    const aa_send_request *q = &s->req;
    if (!s->endpoint || !s->search || !s->netif || !s->now || !s->pump || !s->confirm || q->ssl ||
        q->wait || !q->check || !q->peer || !q->peer[0] || !q->host || !q->offer ||
        !q->snapshot == !q->source || !s->pem != !s->pem_size) return 0;
    return s->pem || !strcmp(q->peer, AA_TLS_ANYONE);
}

aa_lwip_send_result aa_lwip_send(const aa_lwip_send_request *s, aa_lwip_send_work *work) {
    aa_lwip_send_result out = {.send = {.stop = AA_SEND_ARGUMENT}};
    if (!s || !work || !valid(s)) return out;
    run r = {.s = *s, .w = work, .pin = *s->endpoint, .deadline = s->endpoint->deadline};
    // A search that is not running has none, and is refused by selected.
    if (s->search->deadline && s->search->deadline < r.deadline) r.deadline = s->search->deadline;

    out.send.stop = (aa_send_stop)connect_tls(&r);
    if (!out.send.stop) {
        aa_send_request q = r.s.req;
        q.ssl = r.ssl;
        q.wait = send_wait;
        q.check = send_check;
        q.ctx = &r;
        out.send = aa_send_photo_two_sessions(&q, &work->send, send_confirm, send_connect);
        // It cannot tell a lost link from a callback that failed.
        if (out.send.stop == AA_SEND_WAIT_FAILED) out.send.stop = r.stop;
    }
    if (out.send.outcome == AA_SEND_ACKNOWLEDGED) finish(&r);
    const int status = work->stream.status;
    if (out.send.stop && status < 0 && status != AA_LWIP_STREAM_CLOSED)
        fail(&r, status, work->stream.error);
    release(&r);
    ERR_clear_error();
    if (out.send.stop) {
        out.status = r.status;
        out.error = r.error;
    }
    return out;
}
