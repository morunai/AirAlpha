#include "tls_reply.h"
#include <errno.h>
#include <openssl/err.h>
#include <string.h>

int aa_tls_reply_open(aa_tls_reply *t, SSL *ssl, const char *peer, const aa_session *session) {
    if (!t) return 0;
    aa_session now;
    int ok = session && aa_tls_session(ssl, peer, session->host, &now) &&
             now.id == session->id && !memcmp(now.peer_key, session->peer_key, 32) &&
             !(SSL_get_options(ssl) & SSL_OP_IGNORE_UNEXPECTED_EOF);
    memset(t, 0, sizeof *t);
    if (!ok) return 0;
    SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
    t->ssl = ssl;
    t->session = now;
    return 1;
}

static aa_tls_reply_status stop(aa_tls_reply *t, aa_reply *reply, aa_tls_reply_status why) {
    aa_reply_end(reply, why == AA_TLS_REPLY_CLOSED);
    t->ssl = NULL;
    return t->status = why;
}

// Nothing more will be read, so never leave the reply waiting.
static aa_tls_reply_status stopped(const aa_tls_reply *t, aa_reply *reply) {
    aa_reply_end(reply, 0);
    return t && !t->ssl ? t->status : AA_TLS_REPLY_INVALID;
}

// SSL_read returned n <= 0. Nothing may touch errno or the error queue before this.
static aa_tls_reply_status failed(aa_tls_reply *t, aa_reply *reply, int n) {
    int system_error = errno;
    int kind = SSL_get_error(t->ssl, n);
    unsigned long tls_error = ERR_peek_error();
    ERR_clear_error();
    switch (kind) {
    case SSL_ERROR_WANT_READ: return t->status = AA_TLS_REPLY_WANT_READ;
    case SSL_ERROR_WANT_WRITE: return t->status = AA_TLS_REPLY_WANT_WRITE;
    case SSL_ERROR_ZERO_RETURN: return stop(t, reply, AA_TLS_REPLY_CLOSED);
    case SSL_ERROR_SYSCALL:
        t->system_error = system_error;
        return stop(t, reply, AA_TLS_REPLY_TRANSPORT);
    }
    t->tls_error = tls_error;
    return stop(t, reply, ERR_GET_LIB(tls_error) == ERR_LIB_SSL &&
                          ERR_GET_REASON(tls_error) == SSL_R_UNEXPECTED_EOF_WHILE_READING ?
                          AA_TLS_REPLY_TRUNCATED : AA_TLS_REPLY_TLS_ERROR);
}

aa_tls_reply_status aa_tls_reply_read(aa_tls_reply *t, aa_reply *reply) {
    if (!t || !t->ssl || !reply) return stopped(t, reply);
    // aa_reply_end does not check the session, so check it here with no bytes.
    if (reply->outcome != AA_REPLY_WAITING ||
        aa_reply_receive(reply, &t->session, NULL, 0) != AA_REPLY_WAITING)
        return stop(t, reply, AA_TLS_REPLY_FINAL);
    // Each turn consumes reply bytes and aa_reply limits how many it takes.
    for (;;) {
        uint8_t data[4096];
        ERR_clear_error();
        errno = 0;
        int n = SSL_read(t->ssl, data, sizeof data);
        if (n <= 0) return failed(t, reply, n);
        aa_reply_outcome outcome = aa_reply_receive(reply, &t->session, data, (size_t)n);
        // Also parse the rest of a decrypted record: surplus bytes spoil the reply.
        if (outcome == AA_REPLY_UNKNOWN ||
            (outcome != AA_REPLY_WAITING && !SSL_pending(t->ssl)))
            return stop(t, reply, AA_TLS_REPLY_FINAL);
    }
}

aa_tls_reply_status aa_tls_reply_timeout(aa_tls_reply *t, aa_reply *reply) {
    if (!t || !t->ssl || !reply) return stopped(t, reply);
    return stop(t, reply, reply->outcome == AA_REPLY_WAITING ? AA_TLS_REPLY_TIMEOUT
                                                             : AA_TLS_REPLY_FINAL);
}
