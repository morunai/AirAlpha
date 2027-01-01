#include "tls_session.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <string.h>

int aa_tls_accept_anyone(int ok, X509_STORE_CTX *ctx) {
    (void)ok; (void)ctx; // the verify result of the connection keeps the error
    return 1;
}

int aa_tls_is_open(const SSL *ssl) {
    return ssl && SSL_get_verify_callback(ssl) == aa_tls_accept_anyone;
}

// Overrides a callback inherited from the store: keep OpenSSL's own verdict.
static int keep_verdict(int ok, X509_STORE_CTX *ctx) {
    (void)ctx;
    return ok;
}

static int set_identity(X509_VERIFY_PARAM *param, const char *peer) {
    // An empty name disables the check and a leading dot matches any subdomain.
    if (!peer[0] || peer[0] == '.') return 0;
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_WILDCARDS |
                                           X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(peer);
    int ok = ip ? X509_VERIFY_PARAM_set1_ip_asc(param, peer)
                : X509_VERIFY_PARAM_set1_host(param, peer, strlen(peer));
    ASN1_OCTET_STRING_free(ip);
    return ok == 1;
}

// A stored X509_V_OK may come from an application callback, so it is necessary
// but not sufficient. Repeat the verification with the identity included.
static int verify(SSL *ssl, X509 *leaf, const char *peer) {
    X509_STORE *store = NULL;
    SSL_get0_verify_cert_store(ssl, &store);
    if (!store) store = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int ok = 0;
    if (store && ctx && X509_STORE_CTX_init(ctx, store, leaf, SSL_get_peer_cert_chain(ssl))) {
        X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(ctx);
        X509_STORE_CTX_set_verify_cb(ctx, keep_verdict);
        // Keep the connection's stricter settings (CRL, depth), drop relaxations.
        ok = X509_VERIFY_PARAM_set1(param, SSL_get0_param(ssl)) == 1 &&
             X509_VERIFY_PARAM_clear_flags(param, X509_V_FLAG_NO_CHECK_TIME |
                 X509_V_FLAG_USE_CHECK_TIME | X509_V_FLAG_IGNORE_CRITICAL) == 1 &&
             X509_VERIFY_PARAM_set_purpose(param, X509_PURPOSE_SSL_SERVER) == 1 &&
             X509_VERIFY_PARAM_set_trust(param, X509_TRUST_SSL_SERVER) == 1 &&
             set_identity(param, peer);
        X509_VERIFY_PARAM_set_auth_level(param, SSL_get_security_level(ssl));
        ok = ok && X509_verify_cert(ctx) == 1 && X509_STORE_CTX_get_error(ctx) == X509_V_OK;
    }
    X509_STORE_CTX_free(ctx);
    return ok;
}

// Whole SubjectPublicKeyInfo. X509_pubkey_digest would hash only its key bits.
static int hash_key(X509 *leaf, uint8_t out[32]) {
    uint8_t *der = NULL;
    unsigned size = 0;
    int n = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(leaf), &der);
    int ok = n > 0 && EVP_Digest(der, (size_t)n, out, &size, EVP_sha256(), NULL) == 1 &&
             size == 32;
    OPENSSL_free(der);
    return ok;
}

static int fill(SSL *ssl, const char *peer, const char *host, aa_session *s) {
    static const char label[] = "EXPERIMENTAL airalpha session id";
    if (!ssl || !peer || !host || !host[0] || SSL_is_server(ssl) ||
        !SSL_is_init_finished(ssl) || SSL_get_shutdown(ssl)) return 0;
    int version = SSL_version(ssl);
    if ((version != TLS1_2_VERSION && version != TLS1_3_VERSION) ||
        !(SSL_get_options(ssl) & SSL_OP_NO_RENEGOTIATION) || SSL_session_reused(ssl) ||
        !(SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER)) return 0;
    int open = aa_tls_is_open(ssl);
    if (open != !strcmp(peer, AA_TLS_ANYONE)) return 0;
    X509 *leaf = SSL_get0_peer_certificate(ssl);
    STACK_OF(X509) *chain = SSL_get0_verified_chain(ssl);
    // X509_V_OK is also the result when no certificate was sent.
    if (!leaf || !hash_key(leaf, s->peer_key)) return 0;
    if (!open && (SSL_get_verify_result(ssl) != X509_V_OK || !chain || sk_X509_num(chain) < 1 ||
                  X509_cmp(sk_X509_value(chain, 0), leaf) || !verify(ssl, leaf, peer))) return 0;
    // Derived from the handshake secrets, so it is tied to this connection.
    if (SSL_export_keying_material(ssl, (unsigned char *)&s->id, sizeof s->id,
                                   label, sizeof label - 1, NULL, 0, 0) != 1 || !s->id) return 0;
    s->tls_version = (uint32_t)version;
    s->host = host;
    s->auth = open ? AA_AUTH_OPEN : AA_AUTH_CHAIN;
    return 1;
}

int aa_tls_session(SSL *ssl, const char *peer, const char *host, aa_session *out) {
    if (!out) return 0;
    aa_session s = {0};
    memset(out, 0, sizeof *out);
    // Leave no stale errors behind, SSL_get_error reads the same queue.
    ERR_set_mark();
    int ok = fill(ssl, peer, host, &s);
    ERR_pop_to_mark();
    if (ok) *out = s;
    return ok;
}
