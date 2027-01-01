#include "endpoint_tls.h"
#include <unistd.h>

static int pending(const aa_endpoint_tls *t) {
    return t->status == AA_ENDPOINT_TLS_WANT_READ || t->status == AA_ENDPOINT_TLS_WANT_WRITE;
}

// Ends the attempt. tcp owns the socket until it is connected, then t does.
static int end(aa_endpoint_tls *t, int status, int error) {
    if (t->tcp.status == AA_CONNECT_PENDING) {
        aa_connect_cancel(&t->tcp);
    } else if (t->fd >= 0) {
        aa_tls_client_free(t->ssl); // uses the socket, so before close
        close(t->fd);               // once: after EINTR the number may belong to others
    }
    *t = (aa_endpoint_tls){.fd = -1, .status = status, .error = error};
    return status;
}

// What aa_connect_step checks while connecting, for the time after that.
static int still_selected(aa_endpoint_tls *t, const aa_peers *peers, aa_link link, uint64_t now) {
    aa_endpoint_address to;
    int status = aa_endpoint_use(t->endpoint, peers, link, now, &to);
    if (status) return status;
    // The endpoint is valid, but must also still be the selection this socket is for.
    // Looking up the pinned peer in a table of only the current one compares them.
    aa_peers current = {.peer = {t->endpoint->peer}, .count = 1};
    status = aa_endpoint_use(&t->pin, &current, link, now, &to);
    if (status == AA_ENDPOINT_GONE) return AA_ENDPOINT_CHANGED;
    if (status) return status;
    return t->endpoint->deadline == t->pin.deadline ? AA_ENDPOINT_OK : AA_ENDPOINT_CHANGED;
}

int aa_endpoint_tls_start(aa_endpoint_tls *t, aa_endpoint *e, const aa_peers *peers,
                          aa_link link, uint64_t now, const char *trusted_peer,
                          const char *pem, size_t pem_size) {
    if (!t || t->status != AA_ENDPOINT_TLS_IDLE) return AA_ENDPOINT_ARGUMENT;
    *t = (aa_endpoint_tls){.fd = -1};
    if (!trusted_peer || !trusted_peer[0] || !pem != !pem_size ||
        (!pem && (trusted_peer[0] != '*' || trusted_peer[1])))
        return end(t, AA_ENDPOINT_ARGUMENT, 0);
    int status = aa_connect_start(&t->tcp, e, peers, link, now);
    if (status != AA_CONNECT_PENDING) return end(t, status, t->tcp.error);
    t->endpoint = e;
    t->pin = *e;
    t->trusted_peer = trusted_peer;
    t->pem = pem;
    t->pem_size = pem_size;
    t->fd = t->tcp.fd;
    return t->status = AA_ENDPOINT_TLS_WANT_WRITE;
}

int aa_endpoint_tls_step(aa_endpoint_tls *t, const aa_peers *peers, aa_link link,
                         uint64_t now, int ready, aa_endpoint_tls_connection *out) {
    if (out) *out = (aa_endpoint_tls_connection){.ssl = NULL, .fd = -1};
    if (!t) return AA_ENDPOINT_ARGUMENT;
    if (!pending(t)) return t->status < 0 ? t->status : AA_ENDPOINT_ARGUMENT;
    if (!out) return end(t, AA_ENDPOINT_ARGUMENT, 0);

    if (!t->ssl) {
        int fd, status = aa_connect_step(&t->tcp, peers, link, now, ready, &fd);
        if (status == AA_CONNECT_PENDING) return t->status;
        t->fd = fd; // now owned here, or -1 if tcp has closed it
        if (status != AA_CONNECT_CONNECTED) return end(t, status, t->tcp.error);
        t->ssl = aa_tls_client_new(fd, t->trusted_peer, t->pem, t->pem_size);
        if (!t->ssl) return end(t, AA_ENDPOINT_TLS_SETUP, 0);
        // No I/O yet, so that the next step checks the selection again before it.
        return t->status;
    }

    int status = still_selected(t, peers, link, now);
    if (status) return end(t, status, 0);
    if (!ready) return t->status;
    switch (aa_tls_client_handshake(t->ssl)) {
    case AA_TLS_CLIENT_WANT_READ: return t->status = AA_ENDPOINT_TLS_WANT_READ;
    case AA_TLS_CLIENT_WANT_WRITE: return t->status = AA_ENDPOINT_TLS_WANT_WRITE;
    case AA_TLS_CLIENT_READY: break;
    default: return end(t, AA_ENDPOINT_TLS_FAILED, 0);
    }
    *out = (aa_endpoint_tls_connection){.ssl = t->ssl, .fd = t->fd};
    *t = (aa_endpoint_tls){.fd = -1, .status = AA_ENDPOINT_TLS_READY};
    return AA_ENDPOINT_TLS_READY;
}

void aa_endpoint_tls_cancel(aa_endpoint_tls *t) {
    if (t && pending(t)) end(t, AA_CONNECT_CANCELLED, 0);
}
