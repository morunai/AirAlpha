#include "send_photo.h"
#include <openssl/err.h>
#include <string.h>

typedef struct {
    const aa_send_request *req;
    aa_send_confirm confirm; // NULL for aa_send_photo
    aa_send_connect connect; // only for aa_send_photo_two_sessions, then req is &own
    aa_send_request own;
    aa_send_stop stop; // first reason to give up that a callback gave
    aa_tls_reply *early; // only during /Upload
    aa_reply *reply;
    int uploading; // the first write of /Upload was let through
} control;

static int give_up(control *c, int answer) {
    if (answer && !c->stop)
        c->stop = answer == AA_SEND_TIMEOUT || answer == AA_SEND_CANCELLED ?
                  (aa_send_stop)answer : AA_SEND_WAIT_FAILED;
    return c->stop != AA_SEND_GO;
}

static int stopped(control *c) {
    return give_up(c, c->req->check(c->req->ctx));
}

static int paused(control *c, int writable) {
    return give_up(c, c->req->wait(c->req->ctx, writable));
}

// One read that does not block. Returns 1 if there is no point in writing on:
// rejected, closed or broken.
static int read_early(control *c) {
    aa_tls_reply_status s = aa_tls_reply_read(c->early, c->reply);
    return s != AA_TLS_REPLY_WANT_READ && s != AA_TLS_REPLY_WANT_WRITE;
}

// aa_tls_wait for all three requests.
static int write_wait(void *ctx, int writable) {
    control *c = ctx;
    int no = paused(c, writable) || stopped(c);
    if (c->early && read_early(c)) no = 1;
    return no;
}

// aa_tls_check for /Upload, whose transport may never have to wait.
static int upload_check(void *ctx) {
    control *c = ctx;
    // upload() has just checked. Giving up here would report an upload that was
    // never started as AA_SEND_UNKNOWN.
    if (!c->uploading) {
        c->uploading = 1;
        return 0;
    }
    if (!stopped(c)) return 0;
    read_early(c); // a rejection that is already here still counts
    return 1;
}

static aa_tls_discover_status read_discover(control *c, aa_tls_discover *d) {
    for (;;) {
        // stop says whether it was the deadline or the user.
        if (stopped(c)) return aa_tls_discover_cancel(d);
        aa_tls_discover_status s = aa_tls_discover_read(d);
        if (s == AA_TLS_DISCOVER_MORE) continue;
        if (s != AA_TLS_DISCOVER_WANT_READ && s != AA_TLS_DISCOVER_WANT_WRITE) return s;
        if (paused(c, s == AA_TLS_DISCOVER_WANT_WRITE)) return aa_tls_discover_cancel(d);
    }
}

static aa_tls_offer_status read_offer(control *c, aa_tls_offer *o) {
    for (;;) {
        if (stopped(c)) return aa_tls_offer_cancel(o);
        aa_tls_offer_status s = aa_tls_offer_read(o);
        if (s == AA_TLS_OFFER_MORE) continue;
        if (s != AA_TLS_OFFER_WANT_READ && s != AA_TLS_OFFER_WANT_WRITE) return s;
        if (paused(c, s == AA_TLS_OFFER_WANT_WRITE)) return aa_tls_offer_cancel(o);
    }
}

static void read_reply(control *c, aa_tls_reply *r, aa_reply *reply) {
    for (;;) {
        // An early reply may have settled it when the last byte was written.
        if (reply->outcome == AA_REPLY_WAITING && stopped(c)) break;
        aa_tls_reply_status s = aa_tls_reply_read(r, reply);
        if (s != AA_TLS_REPLY_WANT_READ && s != AA_TLS_REPLY_WANT_WRITE) return;
        if (paused(c, s == AA_TLS_REPLY_WANT_WRITE)) break;
    }
    aa_tls_reply_timeout(r, reply); // delivery unknown, also on cancel
}

// For a source only. May read the card, so a cancel during that must still be noticed
// before /Upload: the caller checks again after success.
static int unprimed(control *c, const aa_photo_transfer *t) {
    const aa_photo_source *s = &t->source;
    if (!s->prime) return 0;
    if (stopped(c)) return 1;
    if (!s->prime(s->ctx, s->photo.name, s->photo.bytes)) return 0;
    stopped(c); // the source may have given up for the same reason
    return 1;
}

static void upload(control *c, aa_photo_transfer *t, aa_send_result *out) {
    const aa_send_request *q = c->req;
    aa_session session;
    aa_tls_writer writer;
    aa_tls_reply r;
    // The last moment at which giving up certainly sends nothing.
    if (unprimed(c, t) || stopped(c) ||
        !aa_tls_session(q->ssl, q->peer, q->host, &session) ||
        !aa_tls_writer_init(&writer, q->ssl, q->peer, &session) ||
        !aa_tls_writer_set_wait(&writer, write_wait, c) ||
        !aa_tls_writer_set_check(&writer, upload_check, c) ||
        !aa_tls_reply_open(&r, q->ssl, q->peer, &session)) {
        aa_photo_transfer_abort(t);
        return;
    }
    c->early = &r;
    c->reply = &t->reply;
    int rc = aa_tls_photo_send(t, &writer, q->pseudonym, q->push_token);
    c->early = NULL;
    if (rc != AA_PB_OK && rc != AA_PB_TRANSFER) return; // refused before any byte
    out->stage = rc == AA_PB_OK ? AA_SEND_AT_REPLY : AA_SEND_AT_UPLOAD;
    if (rc == AA_PB_OK) read_reply(c, &r, &t->reply);
    out->http_status = t->reply.http_status;
    out->tls_status = r.status;
    // Not read again after a failed write, so WANT_* can remain from the last wait.
    if (r.status == AA_TLS_REPLY_WANT_READ || r.status == AA_TLS_REPLY_WANT_WRITE)
        out->tls_status = 0;
    out->tls_error = r.tls_error;
    out->system_error = r.system_error;
    out->outcome = t->reply.outcome == AA_REPLY_ACKNOWLEDGED ? AA_SEND_ACKNOWLEDGED :
                   t->reply.outcome == AA_REPLY_REJECTED ? AA_SEND_REJECTED : AA_SEND_UNKNOWN;
}

static void shut(SSL *ssl) {
    SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
}

// After the confirmation, which may have taken long. True if ssl is still the verified
// connection of `then`, or with fresh set another verified one to the same key, open, and
// with nothing to read: the receiver owes no answer, and anything it sent could be taken
// for the answer to /Ask.
static int usable(const aa_send_request *q, const aa_session *then, int fresh) {
    aa_session now;
    unsigned char byte;
    // First, so that nothing is read from another connection.
    if (!aa_tls_session(q->ssl, q->peer, q->host, &now) ||
        (now.id != then->id) != fresh ||
        memcmp(now.peer_key, then->peer_key, sizeof now.peer_key)) return 0;
    // So that WANT_READ means that there is nothing behind a session ticket either.
    SSL_set_mode(q->ssl, SSL_MODE_AUTO_RETRY);
    ERR_clear_error();
    int n = SSL_peek(q->ssl, &byte, 1);
    int quiet = n <= 0 && SSL_get_error(q->ssl, n) == SSL_ERROR_WANT_READ;
    ERR_clear_error();
    return quiet; // the session is verified once more before /Ask is written
}

static int confirmed(control *c, const aa_negotiation *n) {
    const aa_send_receiver_hint hint = {n->receiver_name, n->receiver_model};
    return !give_up(c, c->confirm(c->req->ctx, &hint)) && !stopped(c);
}

// Lets go of the discovered connection for good and gets the other one, once.
static int reconnected(control *c) {
    SSL *fresh = NULL;
    shut(c->own.ssl);
    c->own.ssl = NULL; // connect may free it
    if (give_up(c, c->connect(c->own.ctx, &fresh))) return 0;
    c->own.ssl = fresh;
    return !stopped(c);
}

// aa_tls_offer_start for the other connection, which that function refuses by design.
// What binds the two is aa_ask: it composes nothing for a key other than the one that
// answered /Discover. From here on the consent is tied to this connection only.
static int start_fresh_offer(control *c, aa_tls_offer *o, aa_send_work *w) {
    const aa_send_request *q = c->req;
    aa_session now;
    aa_tls_writer writer;
    size_t size = 0;
    if (aa_tls_session(q->ssl, q->peer, q->host, &now) && !SSL_pending(q->ssl) &&
        aa_tls_writer_init(&writer, q->ssl, q->peer, &now) &&
        aa_tls_writer_set_wait(&writer, write_wait, c))
        size = q->source ?
            aa_photo_transfer_ask_source(&w->transfer, &w->negotiation, &now, q->source,
                                         q->offer, w->request, sizeof w->request) :
            aa_photo_transfer_ask(&w->transfer, &w->negotiation, &now, q->snapshot,
                                  q->offer, w->request, sizeof w->request);
    aa_abort(&w->negotiation);
    if (size && !aa_tls_write(&writer, w->request, size) &&
        aa_tls_offer_open(o, &w->transfer, q->ssl, q->peer, q->host)) return 1;
    aa_photo_transfer_abort(&w->transfer);
    return 0; // send_photo marks ssl
}

static void run(control *c, aa_send_work *w, aa_send_result *out) {
    const aa_send_request *q = c->req;
    aa_tls_discover d;
    aa_tls_offer o;

    if (stopped(c)) return;
    // Before anything is written, so that a failure here is known to be AT_START.
    aa_session session;
    if (!aa_tls_session(q->ssl, q->peer, q->host, &session) || SSL_pending(q->ssl)) return;
    out->stage = AA_SEND_AT_DISCOVER;
    if (!aa_tls_discover_start(&d, &w->negotiation, q->ssl, q->peer, q->host,
                               write_wait, c)) return;
    out->tls_status = read_discover(c, &d);
    out->http_status = w->negotiation.http_status;
    out->tls_error = d.tls_error;
    out->system_error = d.system_error;
    if (out->tls_status == AA_TLS_DISCOVER_REFUSED) out->outcome = AA_SEND_REFUSED;
    if (out->tls_status != AA_TLS_DISCOVER_DISCOVERED || stopped(c)) return;
    if (c->confirm) {
        if (!confirmed(c, &w->negotiation)) return;
        if (c->connect && !reconnected(c)) return;
        if (!usable(q, &session, !!c->connect)) {
            out->tls_status = AA_TLS_DISCOVER_MISMATCH;
            return;
        }
    }

    out->stage = AA_SEND_AT_ASK;
    out->http_status = out->tls_status = 0;
    int asked = c->connect ? start_fresh_offer(c, &o, w) : q->source ?
        aa_tls_offer_start_source(&o, &w->transfer, &w->negotiation, q->source, q->offer,
                                  w->request, sizeof w->request, q->ssl, q->peer, q->host,
                                  write_wait, c) :
        aa_tls_offer_start(&o, &w->transfer, &w->negotiation, q->snapshot, q->offer,
                           w->request, sizeof w->request, q->ssl, q->peer, q->host,
                           write_wait, c);
    if (!asked) return;
    out->tls_status = read_offer(c, &o);
    out->http_status = w->transfer.negotiation.http_status;
    out->tls_error = o.tls_error;
    out->system_error = o.system_error;
    if (out->tls_status == AA_TLS_OFFER_REFUSED) out->outcome = AA_SEND_REFUSED;
    if (out->tls_status == AA_TLS_OFFER_ACCEPTED) upload(c, &w->transfer, out);
}

static aa_send_result send_photo(const aa_send_request *req, aa_send_work *work,
                                 aa_send_confirm confirm, aa_send_connect connect) {
    aa_send_result out = {0};
    if (!req || !work || !req->ssl || !req->peer || !req->host ||
        !req->snapshot == !req->source || !req->offer || !req->wait || !req->check ||
        (!confirm && aa_tls_is_open(req->ssl))) { // nothing else says who it is
        out.stop = AA_SEND_ARGUMENT;
        return out;
    }
    control c = {.req = req, .confirm = confirm, .connect = connect};
    if (connect) {
        c.own = *req;
        c.req = &c.own;
    }
    memset(&work->transfer, 0, sizeof work->transfer);
    aa_negotiation_init(&work->negotiation);
    run(&c, work, &out);
    // An answer that settled the matter counts, even if a callback gave up as well.
    if (out.outcome == AA_SEND_NOT_SENT || out.outcome == AA_SEND_UNKNOWN)
        out.stop = c.stop ? c.stop : AA_SEND_FAILED;
    // NULL if connect supplied none. The discovered one was marked before that.
    if (c.req->ssl && out.stage != AA_SEND_AT_START && out.outcome != AA_SEND_ACKNOWLEDGED)
        shut(c.req->ssl);
    return out;
}

aa_send_result aa_send_photo(const aa_send_request *req, aa_send_work *work) {
    return send_photo(req, work, NULL, NULL);
}

aa_send_result aa_send_photo_confirmed(const aa_send_request *req, aa_send_work *work,
                                       aa_send_confirm confirm) {
    if (!confirm) return (aa_send_result){.stop = AA_SEND_ARGUMENT};
    return send_photo(req, work, confirm, NULL);
}

aa_send_result aa_send_photo_two_sessions(const aa_send_request *req, aa_send_work *work,
                                          aa_send_confirm confirm, aa_send_connect connect) {
    if (!confirm || !connect) return (aa_send_result){.stop = AA_SEND_ARGUMENT};
    return send_photo(req, work, confirm, connect);
}
