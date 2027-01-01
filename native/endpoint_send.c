#include "endpoint_send.h"
#include <openssl/crypto.h>
#include <openssl/x509_vfy.h>
#include <string.h>
#include <unistd.h>

// What the handshake was told to require, not what the certificate says. A copy for
// OPENSSL_free, because the SSL may be freed first. NULL unless there is exactly one.
static char *required_peer(SSL *ssl) {
    if (aa_tls_is_open(ssl)) return OPENSSL_strdup(AA_TLS_ANYONE);
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    const char *host = X509_VERIFY_PARAM_get0_host(param, 0); // owned by ssl
    char *ip = X509_VERIFY_PARAM_get1_ip_asc(param);
    if (!host) return ip;
    if (!ip && !X509_VERIFY_PARAM_get0_host(param, 1)) return OPENSSL_strdup(host);
    OPENSSL_free(ip);
    return NULL;
}

static int matched(const aa_endpoint_tls_connection *c) {
    return c->ssl && c->fd >= 0 && SSL_get_fd(c->ssl) == c->fd;
}

// Takes it out of *c first, so that a second call does nothing.
static void release(aa_endpoint_tls_connection *c) {
    const aa_endpoint_tls_connection own = *c;
    *c = (aa_endpoint_tls_connection){.ssl = NULL, .fd = -1};
    aa_tls_client_free(own.ssl);     // uses the socket, so before close
    if (own.fd >= 0) close(own.fd);  // once: after EINTR the number may belong to others
}

// The ctx of aa_send_photo_two_sessions. The caller's callbacks still get their own.
typedef struct {
    aa_send_request req;
    aa_send_confirm confirm;
    aa_endpoint_send_connect connect;
    aa_endpoint_tls_connection *first, second;
} sessions;

static int pass_wait(void *ctx, int writable) {
    const sessions *s = ctx;
    return s->req.wait(s->req.ctx, writable);
}

static int pass_check(void *ctx) {
    const sessions *s = ctx;
    return s->req.check(s->req.ctx);
}

static int pass_confirm(void *ctx, const aa_send_receiver_hint *hint) {
    const sessions *s = ctx;
    return s->confirm(s->req.ctx, hint);
}

static int next_connection(void *ctx, SSL **ssl) {
    sessions *s = ctx;
    release(s->first);
    int answer = s->connect(s->req.ctx, &s->second); // owned here now, whatever the answer
    if (answer != AA_SEND_GO || !matched(&s->second)) return answer;
    // aa_send_photo_two_sessions verifies the session and compares the keys. This is only
    // visible here: the handshake itself must have required the same identity.
    char *peer = required_peer(s->second.ssl);
    if (peer && !strcmp(peer, s->req.peer)) *ssl = s->second.ssl;
    OPENSSL_free(peer);
    return answer; // without *ssl this is AA_SEND_FAILED
}

static aa_send_result send_as_verified(aa_endpoint_tls_connection *first, aa_send_request q,
                                       aa_send_work *work, aa_send_confirm confirm,
                                       aa_endpoint_send_connect connect) {
    char *peer = required_peer(first->ssl);
    if (!peer) return (aa_send_result){.stop = AA_SEND_FAILED};
    aa_send_result out;
    q.ssl = first->ssl;
    q.peer = peer;
    if (connect) {
        sessions s = {.req = q, .confirm = confirm, .connect = connect, .first = first,
                      .second = {.ssl = NULL, .fd = -1}};
        q.wait = q.wait ? pass_wait : NULL; // a missing one must still be refused
        q.check = q.check ? pass_check : NULL;
        q.ctx = &s;
        out = aa_send_photo_two_sessions(&q, work, confirm ? pass_confirm : NULL,
                                         next_connection);
        release(&s.second);
    } else {
        out = aa_send_photo_confirmed(&q, work, confirm);
    }
    OPENSSL_free(peer);
    return out;
}

static aa_send_result consume(aa_endpoint_tls_connection *c, const aa_send_request *req,
                              aa_send_work *work, aa_send_confirm confirm,
                              aa_endpoint_send_connect connect, int valid) {
    aa_send_result out = {.stop = AA_SEND_ARGUMENT};
    if (!c) return out;
    aa_endpoint_tls_connection own = *c;
    *c = (aa_endpoint_tls_connection){.ssl = NULL, .fd = -1};
    if (valid && matched(&own) && req && !req->ssl && !req->peer)
        out = send_as_verified(&own, *req, work, confirm, connect);
    release(&own); // nothing is left if the other session was asked for
    return out;
}

aa_send_result aa_endpoint_send(aa_endpoint_tls_connection *c, const aa_send_request *req,
                                aa_send_work *work, aa_send_confirm confirm) {
    return consume(c, req, work, confirm, NULL, 1);
}

aa_send_result aa_endpoint_send_two_sessions(aa_endpoint_tls_connection *c,
                                             const aa_send_request *req, aa_send_work *work,
                                             aa_send_confirm confirm,
                                             aa_endpoint_send_connect connect) {
    // Never one session instead of two.
    return consume(c, req, work, confirm, connect, connect != NULL);
}
