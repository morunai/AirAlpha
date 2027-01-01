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

int aa_tls_write(void *writer, const uint8_t *p, size_t n) {
    aa_tls_writer *w = writer;
    if (!w || !w->open) return -1;
    w->open = 0; // stays so on every path but success
    if ((!p && n) || !same_connection(w->ssl, w->peer, &w->session)) return -1;
    // Leave no errors behind, SSL_get_error for a later read uses the same queue.
    ERR_set_mark();
    while (n) {
        size_t done = 0;
        if (SSL_write_ex(w->ssl, p, n, &done) != 1 || !done || done > n) {
            // OpenSSL may hold an unfinished record. Nobody may complete it or
            // start over on this connection.
            SSL_set_shutdown(w->ssl, SSL_get_shutdown(w->ssl) | SSL_SENT_SHUTDOWN);
            ERR_pop_to_mark();
            return -1;
        }
        p += done; // shorter only with SSL_MODE_ENABLE_PARTIAL_WRITE
        n -= done;
    }
    ERR_pop_to_mark();
    w->open = 1;
    return 0;
}
