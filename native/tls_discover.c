#include "tls_discover.h"
#include <errno.h>
#include <openssl/err.h>
#include <string.h>

// No text from an incomplete or rejected reply may be shown.
static void spoil(aa_negotiation *n) {
    if (n->state != AA_REFUSED) aa_abort(n);
    memset(n->receiver_name, 0, sizeof n->receiver_name);
    memset(n->receiver_model, 0, sizeof n->receiver_model);
}

// The reply may still arrive. No later request on ssl may read it.
static void shut(SSL *ssl) {
    SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
}

int aa_tls_discover_start(aa_tls_discover *d, aa_negotiation *n, SSL *ssl,
                          const char *peer, const char *host,
                          aa_tls_wait wait, void *wait_ctx) {
    uint8_t request[AA_DISCOVER_MAX];
    aa_session session;
    aa_tls_writer writer;
    size_t size = 0;
    if (d) memset(d, 0, sizeof *d);
    if (d && n && aa_tls_session(ssl, peer, host, &session) && !SSL_pending(ssl) &&
        aa_tls_writer_init(&writer, ssl, peer, &session) &&
        aa_tls_writer_set_wait(&writer, wait, wait_ctx))
        size = aa_discover(n, &session, request, sizeof request);
    if (!size) {
        if (n) spoil(n);
        return 0;
    }
    if (aa_tls_write(&writer, request, size)) {
        spoil(n);
        shut(ssl);
        return 0;
    }
    SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
    d->ssl = ssl;
    d->peer = peer;
    d->host = host;
    d->n = n;
    return 1;
}

static aa_tls_discover_status stop(aa_tls_discover *d, aa_tls_discover_status why) {
    if (why != AA_TLS_DISCOVER_DISCOVERED) {
        spoil(d->n);
        shut(d->ssl);
    }
    d->ssl = NULL;
    d->n = NULL;
    d->peer = d->host = NULL;
    return d->status = why;
}

// SSL_read returned n <= 0. Nothing may touch errno or the error queue before this.
static aa_tls_discover_status failed(aa_tls_discover *d, int n) {
    int system_error = errno;
    int kind = SSL_get_error(d->ssl, n);
    unsigned long tls_error = ERR_peek_error();
    ERR_clear_error();
    // Stuck inside a post-handshake message. aa_tls_session refuses that state, and
    // reading on without its check is not an option.
    if ((kind == SSL_ERROR_WANT_READ || kind == SSL_ERROR_WANT_WRITE) &&
        !SSL_is_init_finished(d->ssl)) return stop(d, AA_TLS_DISCOVER_TLS_ERROR);
    switch (kind) {
    case SSL_ERROR_WANT_READ: return d->status = AA_TLS_DISCOVER_WANT_READ;
    case SSL_ERROR_WANT_WRITE: return d->status = AA_TLS_DISCOVER_WANT_WRITE;
    case SSL_ERROR_ZERO_RETURN: return stop(d, AA_TLS_DISCOVER_CLOSED);
    case SSL_ERROR_SYSCALL:
        d->system_error = system_error;
        return stop(d, AA_TLS_DISCOVER_TRANSPORT);
    }
    d->tls_error = tls_error;
    return stop(d, AA_TLS_DISCOVER_TLS_ERROR);
}

aa_tls_discover_status aa_tls_discover_read(aa_tls_discover *d) {
    if (!d) return AA_TLS_DISCOVER_INVALID;
    if (!d->ssl) return d->status;
    aa_session now;
    // Before SSL_read, which would otherwise consume bytes of another connection or
    // even continue a new handshake. Feeding no bytes runs the session check.
    if (!aa_tls_session(d->ssl, d->peer, d->host, &now) ||
        aa_receive(d->n, &now, NULL, 0) != AA_DISCOVERING)
        return stop(d, AA_TLS_DISCOVER_MISMATCH);
    uint8_t data[4096];
    ERR_clear_error();
    errno = 0;
    int n = SSL_read(d->ssl, data, sizeof data);
    if (n <= 0) return failed(d, n);
    switch (aa_receive(d->n, &now, data, (size_t)n)) {
    case AA_DISCOVERING: return d->status = AA_TLS_DISCOVER_MORE;
    case AA_REFUSED: return stop(d, AA_TLS_DISCOVER_REFUSED);
    case AA_DISCOVERED:
        // Surplus bytes spoil the reply, also past the end of this buffer.
        if (!SSL_pending(d->ssl)) return stop(d, AA_TLS_DISCOVER_DISCOVERED);
        break;
    default: break;
    }
    return stop(d, AA_TLS_DISCOVER_BAD_REPLY);
}

static aa_tls_discover_status give_up(aa_tls_discover *d, aa_tls_discover_status why) {
    if (!d) return AA_TLS_DISCOVER_INVALID;
    return d->ssl ? stop(d, why) : d->status;
}

aa_tls_discover_status aa_tls_discover_timeout(aa_tls_discover *d) {
    return give_up(d, AA_TLS_DISCOVER_TIMEOUT);
}

aa_tls_discover_status aa_tls_discover_cancel(aa_tls_discover *d) {
    return give_up(d, AA_TLS_DISCOVER_CANCELLED);
}
