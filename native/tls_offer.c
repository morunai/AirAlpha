#include "tls_offer.h"
#include <errno.h>
#include <openssl/err.h>
#include <string.h>

// True if ssl is now the verified connection of t's ask and the reply is incomplete.
// Otherwise t can no longer get consent. Feeding no bytes runs the session check.
static int same_connection(aa_photo_transfer *t, SSL *ssl, const char *peer,
                           const char *host, aa_session *now) {
    return aa_tls_session(ssl, peer, host, now) &&
           aa_photo_transfer_receive(t, now, NULL, 0) == AA_ASKING;
}

int aa_tls_offer_open(aa_tls_offer *o, aa_photo_transfer *t, SSL *ssl,
                      const char *peer, const char *host) {
    aa_session now;
    if (o) memset(o, 0, sizeof *o);
    if (!o || !t || !same_connection(t, ssl, peer, host, &now)) {
        if (t) aa_photo_transfer_abort(t);
        return 0;
    }
    SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
    o->ssl = ssl;
    o->peer = peer;
    o->host = host;
    o->t = t;
    return 1;
}

// The reply may still arrive. No later ask on ssl may read it.
static void shut(SSL *ssl) {
    SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
}

// Without a source the snapshot is used. Either may be NULL, which is refused.
static int start(aa_tls_offer *o, aa_photo_transfer *t, aa_negotiation *n,
                 const aa_snapshot *snapshot, const aa_photo_source *source,
                 const aa_offer *offer, uint8_t *out, size_t cap,
                 SSL *ssl, const char *peer, const char *host,
                 aa_tls_wait wait, void *wait_ctx) {
    aa_session now;
    aa_tls_writer writer;
    if (o) memset(o, 0, sizeof *o);
    // aa_ask compares only the peer key, which another connection can share.
    int same = o && n && aa_tls_session(ssl, peer, host, &now) && now.id == n->session &&
               !SSL_pending(ssl) && aa_tls_writer_init(&writer, ssl, peer, &now) &&
               aa_tls_writer_set_wait(&writer, wait, wait_ctx);
    // Without a session this composes nothing and uses up t and n.
    const aa_session *session = same ? &now : NULL;
    size_t size = source ?
        aa_photo_transfer_ask_source(t, n, session, source, offer, out, cap) :
        aa_photo_transfer_ask(t, n, session, snapshot, offer, out, cap);
    aa_abort(n); // also if t was unusable
    if (!size) return 0;
    if (aa_tls_write(&writer, out, size) || !aa_tls_offer_open(o, t, ssl, peer, host)) {
        aa_photo_transfer_abort(t);
        shut(ssl);
        return 0;
    }
    return 1;
}

int aa_tls_offer_start(aa_tls_offer *o, aa_photo_transfer *t, aa_negotiation *n,
                       const aa_snapshot *snapshot, const aa_offer *offer,
                       uint8_t *out, size_t cap,
                       SSL *ssl, const char *peer, const char *host,
                       aa_tls_wait wait, void *wait_ctx) {
    return start(o, t, n, snapshot, NULL, offer, out, cap, ssl, peer, host, wait, wait_ctx);
}

int aa_tls_offer_start_source(aa_tls_offer *o, aa_photo_transfer *t, aa_negotiation *n,
                              const aa_photo_source *source, const aa_offer *offer,
                              uint8_t *out, size_t cap,
                              SSL *ssl, const char *peer, const char *host,
                              aa_tls_wait wait, void *wait_ctx) {
    return start(o, t, n, NULL, source, offer, out, cap, ssl, peer, host, wait, wait_ctx);
}

static aa_tls_offer_status stop(aa_tls_offer *o, aa_tls_offer_status why) {
    if (why != AA_TLS_OFFER_ACCEPTED) {
        aa_photo_transfer_abort(o->t);
        shut(o->ssl);
    }
    o->ssl = NULL;
    o->t = NULL;
    o->peer = o->host = NULL;
    return o->status = why;
}

// SSL_read returned n <= 0. Nothing may touch errno or the error queue before this.
static aa_tls_offer_status failed(aa_tls_offer *o, int n) {
    int system_error = errno;
    int kind = SSL_get_error(o->ssl, n);
    unsigned long tls_error = ERR_peek_error();
    ERR_clear_error();
    // Stuck inside a post-handshake message. aa_tls_session refuses that state, and
    // reading on without its check is not an option.
    if ((kind == SSL_ERROR_WANT_READ || kind == SSL_ERROR_WANT_WRITE) &&
        !SSL_is_init_finished(o->ssl)) return stop(o, AA_TLS_OFFER_TLS_ERROR);
    switch (kind) {
    case SSL_ERROR_WANT_READ: return o->status = AA_TLS_OFFER_WANT_READ;
    case SSL_ERROR_WANT_WRITE: return o->status = AA_TLS_OFFER_WANT_WRITE;
    case SSL_ERROR_ZERO_RETURN: return stop(o, AA_TLS_OFFER_CLOSED);
    case SSL_ERROR_SYSCALL:
        o->system_error = system_error;
        return stop(o, AA_TLS_OFFER_TRANSPORT);
    }
    o->tls_error = tls_error;
    return stop(o, AA_TLS_OFFER_TLS_ERROR);
}

aa_tls_offer_status aa_tls_offer_read(aa_tls_offer *o) {
    if (!o) return AA_TLS_OFFER_INVALID;
    if (!o->ssl) return o->status;
    aa_session now;
    // Before SSL_read, which would otherwise consume bytes of another connection or
    // even continue a new handshake.
    if (!same_connection(o->t, o->ssl, o->peer, o->host, &now))
        return stop(o, AA_TLS_OFFER_MISMATCH);
    uint8_t data[4096];
    ERR_clear_error();
    errno = 0;
    int n = SSL_read(o->ssl, data, sizeof data);
    if (n <= 0) return failed(o, n);
    switch (aa_photo_transfer_receive(o->t, &now, data, (size_t)n)) {
    case AA_ASKING: return o->status = AA_TLS_OFFER_MORE;
    case AA_REFUSED: return stop(o, AA_TLS_OFFER_REFUSED);
    case AA_ACCEPTED:
        // Surplus bytes spoil the reply, also past the end of this buffer.
        if (!SSL_pending(o->ssl)) return stop(o, AA_TLS_OFFER_ACCEPTED);
        break;
    default: break;
    }
    return stop(o, AA_TLS_OFFER_BAD_REPLY);
}

aa_tls_offer_status aa_tls_offer_cancel(aa_tls_offer *o) {
    if (!o) return AA_TLS_OFFER_INVALID;
    return o->ssl ? stop(o, AA_TLS_OFFER_CANCELLED) : o->status;
}
