// Real OpenSSL handshakes over in-memory BIO pairs, with keys and certificates
// made in memory for each run. No sockets, files or trust stores.
// Run by test_tls_session.py.
#include "tls_session.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); ERR_print_errors_fp(stderr); exit(1); } } while (0)
#define PEER "receiver.test"
#define HOST "[fe80::1]:8770"

typedef struct { X509 *cert; EVP_PKEY *key; } identity;

static void extension(X509 *c, X509 *issuer, int nid, const char *value) {
    X509V3_CTX v;
    X509V3_set_ctx(&v, issuer, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, nid, value);
    CHECK(e && X509_add_ext(c, e, -1));
    X509_EXTENSION_free(e);
}

// ca NULL makes a self-signed CA. Lifetime is relative to now, in seconds.
static identity make(const identity *ca, const char *cn, const char *san, const char *eku,
                     long from, long to) {
    static long serial;
    identity id = {X509_new(), EVP_EC_gen("P-256")};
    CHECK(id.cert && id.key && X509_set_version(id.cert, X509_VERSION_3));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(id.cert), ++serial));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(id.cert), from));
    CHECK(X509_gmtime_adj(X509_getm_notAfter(id.cert), to));
    CHECK(X509_NAME_add_entry_by_txt(X509_get_subject_name(id.cert), "CN", MBSTRING_ASC,
                                     (const unsigned char *)cn, -1, -1, 0));
    CHECK(X509_set_pubkey(id.cert, id.key));
    X509 *issuer = ca ? ca->cert : id.cert;
    CHECK(X509_set_issuer_name(id.cert, X509_get_subject_name(issuer)));
    extension(id.cert, issuer, NID_basic_constraints, ca ? "critical,CA:FALSE" : "critical,CA:TRUE");
    if (san) extension(id.cert, issuer, NID_subject_alt_name, san);
    if (eku) extension(id.cert, issuer, NID_ext_key_usage, eku);
    CHECK(X509_sign(id.cert, ca ? ca->key : id.key, EVP_sha256()));
    return id;
}

static identity ca, other_ca, good;

typedef struct {
    const identity *server;        // NULL: no certificate, anonymous key exchange
    const identity *anchor;
    int version, mode;
    int skip_no_renegotiation;
    unsigned long flags;           // extra X509 verify flags
    int purpose;
    SSL_verify_cb callback;
    int (*replace)(X509_STORE_CTX *, void *);
    X509_STORE_CTX_verify_cb store_callback;
    const char *ciphers;
    SSL_SESSION *resume;
    SSL_CTX *server_ctx;           // reuse, needed to resume
    int own_store;                 // anchor in the SSL, not in the SSL_CTX
} setup;

typedef struct { SSL *client, *server; } link_;

static setup base(int version) {
    return (setup){.server = &good, .anchor = &ca, .version = version, .mode = SSL_VERIFY_PEER};
}

static SSL_CTX *context(const SSL_METHOD *method, const setup *s) {
    SSL_CTX *c = SSL_CTX_new(method);
    CHECK(c && SSL_CTX_set_min_proto_version(c, s->version) &&
          SSL_CTX_set_max_proto_version(c, s->version));
    if (s->ciphers) CHECK(SSL_CTX_set_cipher_list(c, s->ciphers));
    return c;
}

static SSL_CTX *server_context(const setup *s) {
    SSL_CTX *c = context(TLS_server_method(), s);
    if (s->server) CHECK(SSL_CTX_use_certificate(c, s->server->cert) &&
                         SSL_CTX_use_PrivateKey(c, s->server->key));
    return c;
}

static link_ prepare(const setup *s) {
    SSL_CTX *cc = context(TLS_client_method(), s);
    SSL_CTX *sc = s->server_ctx ? s->server_ctx : server_context(s);
    X509_STORE *store = s->own_store ? X509_STORE_new() : SSL_CTX_get_cert_store(cc);
    CHECK(store && X509_STORE_add_cert(store, s->anchor->cert));
    if (s->store_callback) X509_STORE_set_verify_cb(store, s->store_callback);
    SSL_CTX_set_verify(cc, s->mode, s->callback);
    if (s->replace) SSL_CTX_set_cert_verify_callback(cc, s->replace, NULL);
    if (s->flags) CHECK(X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(cc), s->flags));
    if (s->purpose) CHECK(SSL_CTX_set_purpose(cc, s->purpose));
    if (!s->skip_no_renegotiation) SSL_CTX_set_options(cc, SSL_OP_NO_RENEGOTIATION);
    link_ l = {SSL_new(cc), SSL_new(sc)};
    BIO *a, *b;
    CHECK(l.client && l.server && BIO_new_bio_pair(&a, 0, &b, 0));
    SSL_set_bio(l.client, a, a);
    SSL_set_bio(l.server, b, b);
    SSL_set_connect_state(l.client);
    SSL_set_accept_state(l.server);
    if (s->own_store) CHECK(SSL_set0_verify_cert_store(l.client, store));
    if (s->resume) CHECK(SSL_set_session(l.client, s->resume));
    SSL_CTX_free(cc);
    if (!s->server_ctx) SSL_CTX_free(sc);
    return l;
}

static int handshake(link_ l) {
    for (int i = 0; i < 20; ++i) {
        int c = SSL_do_handshake(l.client), s = SSL_do_handshake(l.server);
        if (c == 1 && s == 1) return 1;
        if ((c != 1 && SSL_get_error(l.client, c) != SSL_ERROR_WANT_READ) ||
            (s != 1 && SSL_get_error(l.server, s) != SSL_ERROR_WANT_READ)) break;
    }
    ERR_clear_error();
    return 0;
}

static link_ establish(const setup *s) {
    link_ l = prepare(s);
    CHECK(handshake(l));
    return l;
}

static void finish(link_ l) { SSL_free(l.client); SSL_free(l.server); }

static int refused(SSL *ssl, const char *peer, const char *host) {
    static const aa_session zero;
    aa_session s;
    memset(&s, 0xff, sizeof s);
    ERR_clear_error();
    int r = aa_tls_session(ssl, peer, host, &s);
    return !r && !ERR_peek_error() && s.id == zero.id && !s.tls_version && !s.auth &&
           !s.host && !memcmp(s.peer_key, zero.peer_key, 32);
}

// The handshake itself completes, and still no session may come out.
static void must_refuse(const char *what, const setup *s, const char *peer) {
    link_ l = establish(s);
    if (!refused(l.client, peer, HOST)) {
        fprintf(stderr, "accepted: %s\n", what);
        exit(1);
    }
    finish(l);
    printf("refused: %s\n", what);
}

static int allow(int ok, X509_STORE_CTX *ctx) {
    (void)ok;
    X509_STORE_CTX_set_error(ctx, X509_V_OK);
    return 1;
}

// Lets the handshake continue but records the application's objection.
static int object(int ok, X509_STORE_CTX *ctx) {
    (void)ok;
    X509_STORE_CTX_set_error(ctx, X509_V_ERR_APPLICATION_VERIFICATION);
    return 1;
}

static int always(X509_STORE_CTX *ctx, void *arg) { (void)ctx; (void)arg; return 1; }

static int verify_then_allow(X509_STORE_CTX *ctx, void *arg) {
    (void)arg;
    X509_STORE_CTX_set_verify_cb(ctx, allow);
    return X509_verify_cert(ctx);
}

static void accepts(int version) {
    setup s = base(version);
    link_ l = prepare(&s);
    CHECK(refused(l.client, PEER, HOST)); // not started
    SSL_do_handshake(l.client);
    CHECK(refused(l.client, PEER, HOST)); // ClientHello sent
    ERR_clear_error();
    CHECK(handshake(l));

    aa_session one, again, two;
    CHECK(aa_tls_session(l.client, PEER, HOST, &one));
    CHECK(one.id && one.tls_version == (uint32_t)version && one.auth == AA_AUTH_CHAIN);
    CHECK(!strcmp(one.host, HOST));
    unsigned char *der = NULL, hash[32];
    int n = i2d_PUBKEY(good.key, &der); // from the server's own key
    CHECK(n > 0 && EVP_Digest(der, (size_t)n, hash, NULL, EVP_sha256(), NULL));
    OPENSSL_free(der);
    CHECK(!memcmp(hash, one.peer_key, 32));
    CHECK(aa_tls_session(l.client, PEER, HOST, &again) && again.id == one.id);
    CHECK(aa_tls_session(l.client, "192.0.2.7", HOST, &again));
    CHECK(aa_tls_session(l.client, "2001:db8::7", HOST, &again));

    // negotiation.c accepts the result, and refuses the zeroed one.
    static aa_negotiation neg;
    static uint8_t out[AA_DISCOVER_MAX];
    static const aa_session zero;
    aa_negotiation_init(&neg);
    CHECK(aa_discover(&neg, &one, out, sizeof out));
    aa_negotiation_init(&neg);
    CHECK(!aa_discover(&neg, &zero, out, sizeof out));

    static const char *const wrong[] = {"", ".", ".test", "other.test", "test", "a." PEER,
        "192.0.2.8", "2001:db8::8", "[2001:db8::7]", "fe80::1%en0", PEER ":8770", "Common Name"};
    for (size_t i = 0; i < sizeof wrong / sizeof *wrong; ++i)
        CHECK(refused(l.client, wrong[i], HOST));
    CHECK(refused(l.client, NULL, HOST) && refused(l.client, PEER, NULL));
    CHECK(refused(l.client, PEER, "") && refused(NULL, PEER, HOST));
    CHECK(!aa_tls_session(l.client, PEER, HOST, NULL));
    CHECK(refused(l.server, PEER, HOST)); // wrong side

    s.own_store = 1; // also a second connection to the same key
    link_ m = establish(&s);
    CHECK(aa_tls_session(m.client, PEER, HOST, &two));
    CHECK(two.id != one.id && !memcmp(two.peer_key, one.peer_key, 32));
    finish(m);

    SSL_shutdown(l.server);
    unsigned char byte;
    CHECK(SSL_read(l.client, &byte, 1) <= 0);
    CHECK(SSL_get_shutdown(l.client) & SSL_RECEIVED_SHUTDOWN);
    CHECK(refused(l.client, PEER, HOST)); // peer closed
    finish(l);
    printf("accepted: %s\n", version == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
}

static void refuses(int version) {
    const long hour = 3600;
    identity rogue = make(&other_ca, PEER, "DNS:" PEER, NULL, -hour, hour);
    identity self = make(NULL, PEER, "DNS:" PEER, NULL, -hour, hour);
    identity expired = make(&ca, PEER, "DNS:" PEER, NULL, -2 * hour, -hour);
    identity future = make(&ca, PEER, "DNS:" PEER, NULL, hour, 2 * hour);
    identity client = make(&ca, PEER, "DNS:" PEER, "clientAuth", -hour, hour);
    identity cn = make(&ca, PEER, NULL, NULL, -hour, hour);
    identity wild = make(&ca, "x", "DNS:*.wild.test", NULL, -hour, hour);
    setup s;

    // Without tampering OpenSSL stops these in the handshake.
    const identity *bad[] = {&rogue, &self, &expired, &future, &client};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        s = base(version);
        s.server = bad[i];
        link_ l = prepare(&s);
        CHECK(!handshake(l) && refused(l.client, PEER, HOST));
        finish(l);
        s.callback = allow; // application callback erases the error
        must_refuse("bad certificate, SSL callback override", &s, PEER);
        s.callback = NULL;
        s.store_callback = allow;
        must_refuse("bad certificate, store callback override", &s, PEER);
        s.store_callback = NULL;
        s.replace = verify_then_allow;
        must_refuse("bad certificate, replaced verifier with chain", &s, PEER);
        s.replace = always;
        must_refuse("bad certificate, replaced verifier without chain", &s, PEER);
        s.replace = NULL;
        s.mode = SSL_VERIFY_NONE;
        must_refuse("bad certificate, SSL_VERIFY_NONE", &s, PEER);
    }

    s = base(version); s.mode = SSL_VERIFY_NONE;
    must_refuse("good certificate, SSL_VERIFY_NONE", &s, PEER);
    s = base(version); s.replace = always;
    must_refuse("good certificate, no verified chain", &s, PEER);
    s = base(version); s.callback = object;
    must_refuse("good certificate, error recorded by callback", &s, PEER);
    s = base(version); s.server = &expired; s.flags = X509_V_FLAG_NO_CHECK_TIME;
    must_refuse("expired, time check disabled", &s, PEER);
    s = base(version); s.server = &client; s.purpose = X509_PURPOSE_ANY;
    must_refuse("client-only certificate, purpose any", &s, PEER);
    s = base(version); s.server = &cn;
    must_refuse("name only in Common Name", &s, PEER);
    s = base(version); s.server = &wild;
    must_refuse("wildcard certificate", &s, "a.wild.test");
    s = base(version); s.skip_no_renegotiation = 1;
    must_refuse("renegotiation not disabled", &s, PEER);

    identity all[] = {rogue, self, expired, future, client, cn, wild};
    for (size_t i = 0; i < sizeof all / sizeof *all; ++i) {
        X509_free(all[i].cert);
        EVP_PKEY_free(all[i].key);
    }
}

static void resumed(int version) {
    setup s = base(version);
    s.server_ctx = server_context(&s);
    link_ l = establish(&s);
    unsigned char byte;
    CHECK(SSL_write(l.server, "x", 1) == 1);
    CHECK(SSL_read(l.client, &byte, 1) == 1); // also takes TLS 1.3 tickets
    s.resume = SSL_get1_session(l.client);
    CHECK(s.resume && SSL_SESSION_is_resumable(s.resume));
    link_ m = establish(&s);
    CHECK(SSL_session_reused(m.client) && refused(m.client, PEER, HOST));
    finish(m);
    finish(l);
    SSL_SESSION_free(s.resume);
    SSL_CTX_free(s.server_ctx);
    puts("refused: resumed session");
}

int main(void) {
    // Ignore any openssl.cnf on the host.
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca = make(NULL, "AirAlpha test CA", NULL, NULL, -3600, 3600);
    other_ca = make(NULL, "AirAlpha other CA", NULL, NULL, -3600, 3600);
    good = make(&ca, "Common Name", "DNS:" PEER ",IP:192.0.2.7,IP:2001:db8::7", "serverAuth",
                -3600, 3600);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        accepts(v);
        refuses(v);
        resumed(v);
    }
    setup s = base(TLS1_1_VERSION);
    s.ciphers = "DEFAULT@SECLEVEL=0";
    must_refuse("TLS 1.1", &s, PEER);
    s = base(TLS1_2_VERSION);
    s.server = NULL;
    s.ciphers = "AECDH-AES128-SHA@SECLEVEL=0";
    must_refuse("anonymous key exchange, no certificate", &s, PEER);
    identity *all[] = {&ca, &other_ca, &good};
    for (size_t i = 0; i < 3; ++i) { X509_free(all[i]->cert); EVP_PKEY_free(all[i]->key); }
    puts("PASS");
    return 0;
}
