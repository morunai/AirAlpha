#include "lwip_send.h"
#include "tls_client.h"
#include "lwip/netif.h"
#include "lwip/sys.h"
#include <openssl/err.h>
#include <string.h>

enum { END_MS = 2000, // for the polite end of a connection
       LATE_MS = 500,   // of that, for the peer's own end once it has acknowledged ours
       AGAIN_MS = 500,  // between two attempts
       ROUND_MS = 1000, // the most that one round counts
       AWAKE_MS = 1000 };

enum phase { FREE, SETUP, ASK, UPLOAD }; // no limit, and what each limit is for

typedef struct {
    aa_lwip_send_request s;
    aa_lwip_send_work *w;
    aa_endpoint pin;   // the selection as it was at the start
    uint64_t deadline;
    SSL *ssl;
    aa_send_stop stop; // the first reason to give up
    int status, error; // the first one
    enum phase phase;
    int reading;       // of UPLOAD: all was written
    uint32_t waited, round;
    uint64_t acked;
    int attempts, keyed, away, awake, cancelled;
    uint8_t key[32];   // that answered /Discover
    uint8_t ipv6[16];  // of the peer, also when pin has failed
} run;

static int selected(run *r);
static int fail(run *r, int status, int error);

static void enter(run *r, enum phase phase) {
    r->phase = phase;
    r->waited = 0;
    r->round = sys_now();
}

// Why no connection can be made or go on: link, search or selection. 0 if nothing is wrong.
static int unreachable(run *r) {
    int status = selected(r);
    if (status) return status;
    return netif_is_up(r->s.netif) && netif_is_link_up(r->s.netif) ? 0 : AA_LWIP_STREAM_LINK;
}

// The answer of a caller's callback.
static int give_up(run *r, int answer) {
    if (answer == AA_SEND_CANCELLED) r->cancelled = 1; // also if something else came first
    if (!answer || r->stop) return r->stop;
    if (answer == AA_SEND_TIMEOUT || answer == AA_SEND_CANCELLED)
        return r->stop = (aa_send_stop)answer;
    if (answer != AA_SEND_FAILED) return r->stop = AA_SEND_WAIT_FAILED;
    int status = unreachable(r);
    return fail(r, status ? status : AA_LWIP_SEND_GIVEN_UP, 0);
}

static int fail(run *r, int status, int error) {
    if (!r->status) {
        r->status = status;
        r->error = error;
    }
    if (!r->stop) switch (status) {
    case AA_ENDPOINT_EXPIRED: case AA_LINK_EXPIRED: case AA_LWIP_STREAM_TIMEOUT:
    case AA_LWIP_SEND_NO_SETUP: case AA_LWIP_SEND_NO_ANSWER:
    case AA_LWIP_SEND_NO_PROGRESS: case AA_LWIP_SEND_NO_REPLY:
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

// Ends what hangs. Only after a round, so that whatever has arrived counts first.
static int limited(run *r) {
    const aa_lwip_send_limits *l = &r->s.limits;
    const aa_lwip_stream *t = &r->w->stream;
    const aa_lwip_stream_stats now = aa_lwip_stream_get_stats(t);
    uint32_t time = sys_now() - r->round;
    r->round += time;
    r->waited += LWIP_MIN(time, ROUND_MS);
    if (r->phase == UPLOAD && now.acked != r->acked) r->waited = 0;
    r->acked = now.acked;
    uint32_t limit, standard;
    int status;
    switch (r->phase) {
    case SETUP:
        limit = l->setup; standard = AA_LWIP_SEND_SETUP_MS; status = AA_LWIP_SEND_NO_SETUP;
        break;
    case ASK:
        limit = l->answer; standard = AA_LWIP_SEND_ANSWER_MS; status = AA_LWIP_SEND_NO_ANSWER;
        break;
    case UPLOAD:
        if (r->reading && !now.unacked) {
            limit = l->reply; standard = AA_LWIP_SEND_REPLY_MS; status = AA_LWIP_SEND_NO_REPLY;
        } else {
            limit = l->progress; standard = AA_LWIP_SEND_PROGRESS_MS;
            status = AA_LWIP_SEND_NO_PROGRESS;
        }
        break;
    default: return 0;
    }
    return r->waited < (limit ? limit : standard) || t->used ? 0 : fail(r, status, 0);
}

static void keep_awake(run *r, uint32_t ms) {
    if (!r->s.air.keep_awake || (!ms && !r->awake)) return;
    r->awake = ms != 0;
    r->s.air.keep_awake(r->s.air.ctx, r->ipv6, ms);
}

static int paused(run *r) {
    keep_awake(r, AWAKE_MS); // above all while a person thinks and nothing else is sent
    return give_up(r, r->s.pump(r->s.req.ctx, r->deadline)) || limited(r) ? (int)r->stop : 0;
}

static uint32_t present(void *ctx, uint32_t ms) {
    const run *r = ctx;
    return r->s.air.present(r->s.air.ctx, r->ipv6, ms);
}

// Whether the selected peer is gone. Once /Ask may have been sent a withdrawn record does not
// matter, only a peer that was away for too long.
static int deserted(run *r) {
    int was = r->away;
    r->away = aa_link_search_away(r->s.search, r->s.endpoint);
    int status = r->phase < ASK || (was && !r->away) ? selected(r) : 0;
    return r->phase < ASK || status == AA_ENDPOINT_GONE ? status : 0;
}

// Cancel, deadline, peer and link. Ends the connection if it has to, so call it after every
// pump. A connection that the peer has reset may still have data to read.
static int stopped(run *r) {
    const aa_lwip_stream *t = &r->w->stream;
    aa_lwip_stream_ready(&r->w->stream, 0);
    int status = r->stop ? 0 : deserted(r);
    if (status) return fail(r, status, 0);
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

// close_notify and FIN after a complete reply, for release to follow. Everything was
// acknowledged or has room, so one try for close_notify. Whether the peer has acknowledged all
// that was written before. While it still acknowledges more of that there is more time.
static int finish(run *r) {
    aa_lwip_stream_stats now = aa_lwip_stream_get_stats(&r->w->stream);
    const uint64_t all = now.acked + now.unacked;

    SSL_set_shutdown(r->ssl, SSL_RECEIVED_SHUTDOWN); // send_photo.h marks the first one
    SSL_shutdown(r->ssl);
    ERR_clear_error();
    uint32_t start = sys_now(), limit = END_MS;
    int state, acknowledged = 0;
    while ((state = aa_lwip_stream_finish(&r->w->stream)) != AA_LWIP_STREAM_FINISHED) {
        uint64_t acked = now.acked;
        now = aa_lwip_stream_get_stats(&r->w->stream);
        if (acked < all && now.acked > acked) start = sys_now();
        uint32_t spent = sys_now() - start;
        if (state == AA_LWIP_STREAM_ACKNOWLEDGED && !acknowledged++)
            limit = spent + LATE_MS < limit ? spent + LATE_MS : limit;
        if (spent >= limit || paused(r)) break;
    }
    return aa_lwip_stream_get_stats(&r->w->stream).acked >= all;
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
                return status != AA_LWIP_STREAM_OPEN ? fail(r, status, r->w->stream.error) :
                       fail(r, r->w->stream.eof ? AA_LWIP_SEND_CLOSED : AA_LWIP_SEND_TLS_FAILED, 0);
            }
        }
        if (paused(r)) return r->stop;
    }
}

// Whether a verified connection may be used. send_photo.c checks the same again, and decides,
// but it cannot say why.
static int accept_session(run *r) {
    aa_session now;
    unsigned char byte;
    if (!aa_tls_session(r->ssl, r->s.req.peer, r->s.req.host, &now))
        return fail(r, AA_LWIP_SEND_TLS_FAILED, 0);
    if (!r->keyed) {
        memcpy(r->key, now.peer_key, sizeof r->key);
        r->keyed = 1;
        return 0;
    }
    if (memcmp(r->key, now.peer_key, sizeof r->key)) return fail(r, AA_LWIP_SEND_NEW_KEY, 0);
    SSL_set_mode(r->ssl, SSL_MODE_AUTO_RETRY); // past session tickets
    ERR_clear_error();
    int n = SSL_peek(r->ssl, &byte, 1);
    int quiet = n <= 0 && SSL_get_error(r->ssl, n) == SSL_ERROR_WANT_READ;
    ERR_clear_error();
    if (quiet || r->stop) return r->stop;
    return fail(r, n > 0 ? AA_LWIP_SEND_EARLY_DATA : AA_LWIP_SEND_CLOSED, 0);
}

// One connection up to the verified session in r->ssl. 0, or the reason in r->stop.
static int connect_tls(run *r) {
    aa_lwip_connect *tcp = &r->w->tcp;
    BIO *bio = NULL;
    enter(r, SETUP);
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
    if (r->s.air.present) aa_lwip_stream_set_present(&r->w->stream, present);
    r->ssl = aa_tls_client_new_bio(bio, r->s.req.peer, r->s.pem, r->s.pem_size);
    if (!r->ssl) return fail(r, AA_LWIP_SEND_TLS_SETUP, 0);
    if (handshake(r) || accept_session(r)) return r->stop;
    enter(r, SETUP);
    return 0;
}

// While there is no connection: for ms and until the peer is back. 0 to go on.
static int rest(run *r, uint32_t ms) {
    enter(r, FREE);
    uint32_t from = sys_now();
    for (;;) {
        aa_link link;
        if (stream_check(r, &link)) return r->stop;
        int status = unreachable(r);
        if (status) return fail(r, status, 0);
        if (sys_now() - from >= ms && !aa_link_search_away(r->s.search, r->s.endpoint)) return 0;
        if (paused(r)) return r->stop;
    }
}

// Whether another attempt may help. Nothing of /Ask was written yet.
static int worth_retry(const run *r) {
    if (r->cancelled || (r->stop != AA_SEND_FAILED && r->status != AA_LWIP_SEND_NO_SETUP)) return 0;
    switch (r->status) {
    case AA_LWIP_STREAM_RESET: case AA_LWIP_CONNECT_START:
    case AA_LWIP_SEND_CLOSED: case AA_LWIP_SEND_NO_SETUP: return 1;
    default: return 0;
    }
}

// The second connection, a few times if need be.
static int connect_again(run *r) {
    for (r->attempts = 1; connect_tls(r); ++r->attempts) {
        if (!worth_retry(r) || r->attempts == AA_LWIP_SEND_ATTEMPTS) return r->stop;
        release(r);
        r->stop = AA_SEND_GO;
        r->status = r->error = 0;
        if (rest(r, AGAIN_MS)) return r->stop;
    }
    return 0;
}

// The callbacks of aa_send_photo_two_sessions.

static int send_wait(void *ctx, int writable) {
    run *r = ctx;
    r->reading = !writable;
    while (!aa_lwip_stream_ready(&r->w->stream, writable))
        if (paused(r) || stopped(r)) return r->stop;
    return stopped(r);
}

static int send_check(void *ctx) {
    run *r = ctx;
    // The first check after the receiver's yes comes before anything of /Upload.
    if (r->phase == ASK && r->w->send.transfer.negotiation.state == AA_ACCEPTED) {
        if (r->s.accepted) r->s.accepted(r->s.req.ctx);
        enter(r, UPLOAD);
    }
    return stopped(r);
}

static int send_confirm(void *ctx, const aa_send_receiver_hint *hint) {
    run *r = ctx;
    enter(r, FREE);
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
    if (r->stop || rest(r, 0) || connect_again(r)) return r->stop;
    enter(r, ASK);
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
    memcpy(r.ipv6, r.pin.peer.ipv6, sizeof r.ipv6);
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
        enter(&r, FREE);
    }
    if (out.send.outcome == AA_SEND_ACKNOWLEDGED && !finish(&r)) {
        out.send.outcome = AA_SEND_UNKNOWN;
        r.status = AA_LWIP_SEND_EARLY_REPLY;
        out.send.stop = r.stop ? r.stop : AA_SEND_FAILED;
    }
    keep_awake(&r, 0);
    const int status = work->stream.status;
    if (out.send.stop && status < 0 && status != AA_LWIP_STREAM_CLOSED)
        fail(&r, status, work->stream.error);
    release(&r);
    ERR_clear_error();
    out.attempts = r.attempts;
    out.stream = aa_lwip_stream_get_stats(&work->stream);
    if (out.send.stop) {
        out.status = r.status;
        out.error = r.error;
    }
    return out;
}
