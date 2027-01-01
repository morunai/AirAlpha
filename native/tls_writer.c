#include "tls_writer.h"
#include <openssl/err.h>
#include <string.h>

static int same_connection(SSL *ssl, const char *peer, const aa_session *expected) {
    aa_session now;
    return aa_tls_session(ssl, peer, expected->host, &now) && now.id == expected->id &&
           now.tls_version == expected->tls_version && now.auth == expected->auth &&
           !memcmp(now.peer_key, expected->peer_key, sizeof now.peer_key);
}

int aa_tls_writer_init(aa_tls_writer *w, SSL *ssl, const char *peer,
                       const aa_session *expected) {
    if (!w) return 0;
    memset(w, 0, sizeof *w);
    if (!expected || !same_connection(ssl, peer, expected)) return 0;
    w->ssl = ssl;
    w->peer = peer;
    w->session = *expected;
    w->open = 1;
    return 1;
}

int aa_tls_writer_set_wait(aa_tls_writer *w, aa_tls_wait wait, void *ctx) {
    if (!w || !w->open) return 0;
    w->wait = wait;
    w->wait_ctx = ctx;
    return 1;
}

int aa_tls_writer_set_check(aa_tls_writer *w, aa_tls_check check, void *ctx) {
    if (!w || !w->open) return 0;
    w->check = check;
    w->check_ctx = ctx;
    return 1;
}

// Nobody may complete an unfinished record or request, or start over on this connection.
static void end_sending(SSL *ssl) {
    SSL_set_shutdown(ssl, SSL_get_shutdown(ssl) | SSL_SENT_SHUTDOWN);
}

// SSL_write_ex failed. Returns 1 if the same call may be made again.
static int ready(aa_tls_writer *w) {
    if (!w->wait) return 0;
    int kind = SSL_get_error(w->ssl, 0);
    if (kind != SSL_ERROR_WANT_WRITE && kind != SSL_ERROR_WANT_READ) return 0;
    // The callback may have read a close_notify, so verify the connection again.
    return !w->wait(w->wait_ctx, kind == SSL_ERROR_WANT_WRITE) &&
           same_connection(w->ssl, w->peer, &w->session);
}

int aa_tls_write(void *writer, const uint8_t *p, size_t n) {
    aa_tls_writer *w = writer;
    if (!w || !w->open) return -1;
    w->open = 0; // stays so on every path but success
    if (!p && n) return -1;
    if (n && w->check && w->check(w->check_ctx)) {
        end_sending(w->ssl);
        return -1;
    }
    // After the check, which may have read a close_notify.
    if (!same_connection(w->ssl, w->peer, &w->session)) return -1;
    // Leave no errors behind, SSL_get_error for a later read uses the same queue.
    ERR_set_mark();
    while (n) {
        size_t done = 0;
        // An older error would make SSL_get_error report a failure.
        if (w->wait) ERR_clear_error();
        int ok = SSL_write_ex(w->ssl, p, n, &done);
        if (ok != 1 && ready(w)) continue; // p and n unchanged, as OpenSSL requires
        if (ok != 1 || !done || done > n) {
            end_sending(w->ssl); // OpenSSL may hold an unfinished record
            if (w->wait) ERR_clear_error();
            else ERR_pop_to_mark();
            return -1;
        }
        p += done; // shorter only with SSL_MODE_ENABLE_PARTIAL_WRITE
        n -= done;
    }
    if (w->wait) ERR_clear_error();
    else ERR_pop_to_mark();
    w->open = 1;
    return 0;
}
