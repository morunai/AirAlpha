// aa_tls_client against an OpenSSL server over in-memory BIO pairs, with keys and
// certificates made in memory for each run. No files, and no sockets but one local
// socketpair, for the setup in aa_tls_client_new. Handshakes do not run on a socket.
// Includes the source to reach configure() and to fail allocations in it.
// Run by test_tls_client.py.
#include "tls_client.c"
#include <errno.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); ERR_print_errors_fp(stderr); exit(1); } } while (0)
#define PEER "receiver.test"
#define HOST "[fe80::1]:8770"

typedef struct { X509 *cert; EVP_PKEY *key; } identity;
typedef struct { SSL *client, *server; BIO *far; } link_;

static identity ca, other_ca, good;
static char *ca_pem, *other_pem;

// Allocations until one fails, and with lasting all after it. Negative: none fails.
static long countdown = -1;
static int lasting;
static int fails(void) {
    if (countdown < 0) return 0;
    if (countdown) { --countdown; return 0; }
    if (!lasting) countdown = -1;
    return 1;
}
static void *allocate(size_t n, const char *file, int line) {
    (void)file; (void)line;
    return fails() ? NULL : malloc(n);
}
static void *reallocate(void *p, size_t n, const char *file, int line) {
    (void)file; (void)line;
    return fails() ? NULL : realloc(p, n);
}
static void release(void *p, const char *file, int line) { (void)file; (void)line; free(p); }

static void extension(X509 *c, X509 *issuer, int nid, const char *value) {
    X509V3_CTX v;
    X509V3_set_ctx(&v, issuer, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, nid, value);
    CHECK(e && X509_add_ext(c, e, -1));
    X509_EXTENSION_free(e);
}

// ca NULL makes a self-signed CA. Lifetime is relative to now, in seconds.
static identity make(const identity *by, const char *cn, const char *san, long from, long to) {
    static long serial;
    identity id = {X509_new(), EVP_EC_gen("P-256")};
    CHECK(id.cert && id.key && X509_set_version(id.cert, X509_VERSION_3));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(id.cert), ++serial));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(id.cert), from));
    CHECK(X509_gmtime_adj(X509_getm_notAfter(id.cert), to));
    CHECK(X509_NAME_add_entry_by_txt(X509_get_subject_name(id.cert), "CN", MBSTRING_ASC,
                                     (const unsigned char *)cn, -1, -1, 0));
    CHECK(X509_set_pubkey(id.cert, id.key));
    X509 *issuer = by ? by->cert : id.cert;
    CHECK(X509_set_issuer_name(id.cert, X509_get_subject_name(issuer)));
    extension(id.cert, issuer, NID_basic_constraints, by ? "critical,CA:FALSE" : "critical,CA:TRUE");
    if (san) extension(id.cert, issuer, NID_subject_alt_name, san);
    CHECK(X509_sign(id.cert, by ? by->key : id.key, EVP_sha256()));
    return id;
}

static void drop(identity id) { X509_free(id.cert); EVP_PKEY_free(id.key); }

static char *text(X509 *cert, int trusted) {
    BIO *b = BIO_new(BIO_s_mem());
    CHECK(b && (trusted ? PEM_write_bio_X509_AUX(b, cert) : PEM_write_bio_X509(b, cert)));
    char *data, *copy;
    long n = BIO_get_mem_data(b, &data);
    CHECK(n > 0 && (copy = calloc(1, (size_t)n + 1)));
    memcpy(copy, data, (size_t)n);
    BIO_free(b);
    return copy;
}

// Takes what aa_tls_client_new does after its socket check, with a BIO pair instead.
// room limits the bytes in flight, 0 is the default size.
static link_ prepare(const identity *server, int version, const char *peer, const char *pem,
                     size_t room) {
    link_ l = {configure(peer, pem, strlen(pem)), NULL, NULL};
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    CHECK(l.client && c);
    if (version < TLS1_2_VERSION) SSL_CTX_set_security_level(c, 0);
    CHECK(SSL_CTX_set_min_proto_version(c, version) && SSL_CTX_set_max_proto_version(c, version));
    CHECK(SSL_CTX_use_certificate(c, server->cert) && SSL_CTX_use_PrivateKey(c, server->key));
    // Tickets follow the handshake and would block the server, since run() reads no data.
    if (room) CHECK(SSL_CTX_set_num_tickets(c, 0));
    CHECK((l.server = SSL_new(c)));
    BIO *near;
    CHECK(BIO_new_bio_pair(&near, room, &l.far, room));
    SSL_set_bio(l.client, near, near);
    SSL_set_bio(l.server, l.far, l.far);
    SSL_set_accept_state(l.server);
    SSL_CTX_free(c);
    return l;
}

static void finish(link_ l) { aa_tls_client_free(l.client); SSL_free(l.server); }

static aa_tls_client_status run(link_ l, int *blocked) {
    for (int i = 0; i < 2000; ++i) {
        // Stale errors must not matter.
        if (!SSL_is_init_finished(l.client)) ERR_raise(ERR_LIB_USER, 1);
        aa_tls_client_status r = aa_tls_client_handshake(l.client);
        CHECK(!ERR_peek_error());
        if (r == AA_TLS_CLIENT_FAILED) return r;
        if (blocked && r == AA_TLS_CLIENT_WANT_WRITE) ++*blocked;
        int s = SSL_do_handshake(l.server);
        ERR_clear_error();
        if (r == AA_TLS_CLIENT_READY && s == 1) return r;
    }
    CHECK(!"handshake did not end");
    return AA_TLS_CLIENT_FAILED;
}

static void stays_failed(link_ l) {
    aa_session s;
    size_t sent = BIO_ctrl_pending(l.far);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_FAILED);
    CHECK(BIO_ctrl_pending(l.far) == sent);
    CHECK(!aa_tls_session(l.client, PEER, HOST, &s));
}

static void accepts(int version, const char *peer, const char *pem, size_t room) {
    link_ l = prepare(&good, version, peer, pem, room);
    aa_session s;
    int blocked = 0;
    CHECK(aa_tls_client_handshake(l.client) != AA_TLS_CLIENT_READY);
    CHECK(!aa_tls_session(l.client, peer, HOST, &s));
    CHECK(run(l, &blocked) == AA_TLS_CLIENT_READY && (!room || blocked));
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_READY);
    CHECK(aa_tls_session(l.client, peer, HOST, &s) && s.tls_version == (uint32_t)version);
    const char *sni = SSL_get_servername(l.server, TLSEXT_NAMETYPE_host_name);
    CHECK(strcmp(peer, PEER) ? !sni : sni && !strcmp(sni, PEER));
    SSL_set_shutdown(l.client, SSL_SENT_SHUTDOWN); // as a failed aa_tls_write does
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_FAILED);
    finish(l);
    printf("accepted: %s\n", peer);
}

// error: the expected verification error, 0 for any, -1 if it fails before that.
static void refuses(const char *what, const identity *server, int version, const char *peer,
                    const char *pem, long error) {
    link_ l = prepare(server, version, peer, pem, 0);
    CHECK(run(l, NULL) == AA_TLS_CLIENT_FAILED);
    long found = SSL_get_verify_result(l.client);
    CHECK(error > 0 ? found == error : error < 0 || found != X509_V_OK);
    stays_failed(l);
    finish(l);
    printf("refused: %s\n", what);
}

static void transport(int version) {
    unsigned char byte;
    // Ends before and after the handshake.
    link_ l = prepare(&good, version, PEER, ca_pem, 0);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_WANT_READ);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_WANT_READ);
    CHECK(BIO_shutdown_wr(l.far) == 1);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_FAILED);
    stays_failed(l);
    finish(l);

    l = prepare(&good, version, PEER, ca_pem, 0);
    CHECK(run(l, NULL) == AA_TLS_CLIENT_READY);
    CHECK(BIO_shutdown_wr(l.far) == 1);
    int n = SSL_read(l.client, &byte, 1);
    CHECK(n <= 0 && SSL_get_error(l.client, n) == SSL_ERROR_SSL);
    CHECK(ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING);
    ERR_clear_error();
    finish(l);

    l = prepare(&good, version, PEER, ca_pem, 0);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_WANT_READ);
    CHECK(BIO_write(l.far, "HTTP/1.1 400 Bad Request\r\n\r\n", 28) == 28);
    CHECK(aa_tls_client_handshake(l.client) == AA_TLS_CLIENT_FAILED);
    stays_failed(l);
    finish(l);
    puts("refused: end of transport, bytes that are not TLS");
}

static void no_reuse(int version) {
    link_ l = prepare(&good, version, PEER, ca_pem, 0);
    SSL_CTX *ctx = SSL_get_SSL_CTX(l.client);
    CHECK(SSL_get_verify_mode(l.client) == SSL_VERIFY_PEER && !SSL_get_verify_callback(l.client));
    CHECK(SSL_get_min_proto_version(l.client) == TLS1_2_VERSION);
    CHECK(SSL_get_options(l.client) & SSL_OP_NO_RENEGOTIATION);
    CHECK(!(SSL_get_options(l.client) & SSL_OP_IGNORE_UNEXPECTED_EOF));
    CHECK(SSL_CTX_get_session_cache_mode(ctx) == SSL_SESS_CACHE_OFF);
    CHECK(sk_X509_OBJECT_num(X509_STORE_get0_objects(SSL_CTX_get_cert_store(ctx))) == 1);
    CHECK(run(l, NULL) == AA_TLS_CLIENT_READY && !SSL_session_reused(l.client));
    if (version == TLS1_2_VERSION) {
        unsigned char byte;
        aa_session before, after;
        CHECK(!SSL_SESSION_has_ticket(SSL_get0_session(l.client)));
        CHECK(aa_tls_session(l.client, PEER, HOST, &before));
        CHECK(SSL_renegotiate(l.server) == 1);
        SSL_do_handshake(l.server); // HelloRequest
        CHECK(BIO_ctrl_pending(SSL_get_rbio(l.client)) > 0);
        CHECK(SSL_read(l.client, &byte, 1) <= 0);
        CHECK(SSL_is_init_finished(l.client)); // no new ClientHello
        ERR_clear_error();
        CHECK(aa_tls_session(l.client, PEER, HOST, &after) && before.id == after.id);
        puts("refused: renegotiation");
    }
    finish(l);
}

static void bad_anchors(const char *what, const char *pem, size_t size) {
    CHECK(!configure(PEER, pem, size));
    ERR_clear_error();
    printf("refused: anchors, %s\n", what);
}

static void arguments(void) {
    static const char *const names[] = {"", ".", ".test", "receiver.test.", "*.test", "*",
        "a b", PEER ":8770", "[2001:db8::7]", "fe80::1%en0", "receiver.test/x", "r\xc3\xa9.test"};
    char buffer[8192];
    size_t n = strlen(ca_pem);
    for (size_t i = 0; i < sizeof names / sizeof *names; ++i)
        CHECK(!configure(names[i], ca_pem, n));
    memset(buffer, 'a', 254);
    buffer[254] = 0;
    CHECK(!configure(buffer, ca_pem, n) && !configure(NULL, ca_pem, n));
    puts("refused: malformed names");

    bad_anchors("NULL", NULL, 0);
    bad_anchors("NULL with size", NULL, 10);
    bad_anchors("empty", "", 0);
    bad_anchors("white space", " \r\n", 3);
    bad_anchors("not PEM", "hello\n", 6);
    bad_anchors("no body", "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n", 54);
    bad_anchors("not a certificate",
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", 59);
    bad_anchors("too large", ca_pem, (size_t)INT_MAX + 1);
    for (size_t i = 0; i + 1 < n; ++i) { // all but the final newline
        SSL *ssl = configure(PEER, ca_pem, i);
        CHECK(!ssl);
    }
    ERR_clear_error();
    puts("refused: anchors, every truncation");
    snprintf(buffer, sizeof buffer, "%sjunk\n", ca_pem);
    bad_anchors("text after", buffer, strlen(buffer));
    snprintf(buffer, sizeof buffer, "junk\n%s", ca_pem);
    bad_anchors("text before", buffer, strlen(buffer));
    snprintf(buffer, sizeof buffer, "%s%.*s", ca_pem, 100, other_pem);
    bad_anchors("second one truncated", buffer, strlen(buffer));
    memcpy(buffer, ca_pem, n);
    buffer[n] = 0;
    bad_anchors("NUL after", buffer, n + 1);
    buffer[n / 2] = '!';
    bad_anchors("bad base64", buffer, n);
    X509 *leaf = X509_dup(good.cert);
    CHECK(leaf && X509_add1_trust_object(leaf, OBJ_nid2obj(NID_server_auth)));
    char *trusted = text(leaf, 1);
    CHECK(strstr(trusted, "BEGIN TRUSTED CERTIFICATE"));
    bad_anchors("TRUSTED CERTIFICATE", trusted, strlen(trusted));
    free(trusted);
    X509_free(leaf);

    // No descriptor is opened. These numbers do not name one.
    CHECK(!aa_tls_client_new(-1, PEER, ca_pem, n) && !aa_tls_client_new(INT_MAX, PEER, ca_pem, n));
    CHECK(aa_tls_client_handshake(NULL) == AA_TLS_CLIENT_FAILED);
    aa_tls_client_free(NULL);
    puts("refused: invalid descriptors, NULL");
}

// aa_tls_client_new with no failure, then with each of its allocations failing, alone and
// with all that follow.
static void memory(void) {
    const long many = 1000000;
    size_t n = strlen(ca_pem);
    int fds[2];
    char byte;
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
    CHECK(!aa_tls_client_new(fds[0], PEER, ca_pem, n)); // blocking
    for (int i = 0; i < 2; ++i) CHECK(!fcntl(fds[i], F_SETFL, O_NONBLOCK));
    countdown = many;
    SSL *ssl = aa_tls_client_new(fds[0], PEER, ca_pem, n);
    long total = many - countdown, failures = 0;
    countdown = -1;
    CHECK(ssl && SSL_get_fd(ssl) == fds[0] && total > 0 && total < many);
    aa_tls_client_free(ssl);
    for (long i = 0; i < 2 * total; ++i) {
        long at = i % total;
        lasting = i >= total;
        ERR_raise(ERR_LIB_USER, 1); // an earlier error of the caller
        unsigned long mine = ERR_peek_error();
        countdown = at;
        ssl = aa_tls_client_new(fds[0], PEER, ca_pem, n);
        CHECK(countdown == (lasting ? 0 : -1));
        countdown = -1;
        // OpenSSL may empty the queue itself when memory stays short. Nothing is added.
        unsigned long left = ERR_get_error();
        CHECK((left == mine || (lasting && !left)) && !ERR_peek_error());
        if (ssl) { // OpenSSL could do without the memory
            const char *name = X509_VERIFY_PARAM_get0_host(SSL_get0_param(ssl), 0);
            CHECK(SSL_get_verify_mode(ssl) == SSL_VERIFY_PEER && name && !strcmp(name, PEER));
            CHECK(SSL_get_fd(ssl) == fds[0]);
        } else {
            ++failures;
        }
        aa_tls_client_free(ssl);
    }
    lasting = 0;
    CHECK(failures);
    // Nothing was sent, and the descriptor is still open.
    CHECK(read(fds[1], &byte, 1) == -1 && errno == EAGAIN);
    CHECK(write(fds[0], "x", 1) == 1 && read(fds[1], &byte, 1) == 1 && byte == 'x');
    CHECK(!close(fds[0]) && !close(fds[1]));
    printf("memory: %ld allocations failed in turn, alone and lasting, %ld calls returned NULL\n", total, failures);
}

int main(void) {
    const long hour = 3600;
    CHECK(CRYPTO_set_mem_functions(allocate, reallocate, release));
    // Ignore any openssl.cnf on the host.
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca = make(NULL, "AirAlpha test CA", NULL, -hour, hour);
    // Same name, other key: refused by signature, not only by lookup.
    other_ca = make(NULL, "AirAlpha test CA", NULL, -hour, hour);
    good = make(&ca, "Common Name", "DNS:" PEER ",IP:192.0.2.7,IP:2001:db8::7", -hour, hour);
    identity cn = make(&ca, PEER, NULL, -hour, hour);
    identity wild = make(&ca, "x", "DNS:*.wild.test", -hour, hour);
    identity expired = make(&ca, "x", "DNS:" PEER, -2 * hour, -hour);
    identity self = make(NULL, PEER, "DNS:" PEER, -hour, hour);
    identity unrelated = make(NULL, "unrelated CA", NULL, -hour, hour);
    ca_pem = text(ca.cert, 0);
    other_pem = text(other_ca.cert, 0);
    char *unrelated_pem = text(unrelated.cert, 0), *leaf_pem = text(good.cert, 0);
    char both[8192];
    snprintf(both, sizeof both, "\n%s\r\n%s ", unrelated_pem, ca_pem);

    arguments();
    memory();
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        puts(v == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
        accepts(v, PEER, ca_pem, 0);
        accepts(v, PEER, both, 64); // blocks in both directions
        accepts(v, "192.0.2.7", ca_pem, 0);
        accepts(v, "2001:db8::7", ca_pem, 0);
        refuses("wrong name", &good, v, "other.test", ca_pem, X509_V_ERR_HOSTNAME_MISMATCH);
        refuses("subdomain", &good, v, "a." PEER, ca_pem, X509_V_ERR_HOSTNAME_MISMATCH);
        refuses("wrong IPv4", &good, v, "192.0.2.8", ca_pem, X509_V_ERR_IP_ADDRESS_MISMATCH);
        refuses("wrong IPv6", &good, v, "2001:db8::8", ca_pem, X509_V_ERR_IP_ADDRESS_MISMATCH);
        refuses("Common Name", &good, v, "Common-Name", ca_pem, X509_V_ERR_HOSTNAME_MISMATCH);
        refuses("only Common Name", &cn, v, PEER, ca_pem, X509_V_ERR_HOSTNAME_MISMATCH);
        refuses("wildcard", &wild, v, "a.wild.test", ca_pem, X509_V_ERR_HOSTNAME_MISMATCH);
        refuses("expired", &expired, v, PEER, ca_pem, X509_V_ERR_CERT_HAS_EXPIRED);
        refuses("wrong anchor", &good, v, PEER, unrelated_pem,
                X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
        refuses("wrong anchor of the same name", &good, v, PEER, other_pem, 0);
        refuses("self-signed", &self, v, PEER, ca_pem, X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
        refuses("leaf as anchor", &good, v, PEER, leaf_pem, 0);
        transport(v);
        no_reuse(v);
    }
    refuses("TLS 1.1", &good, TLS1_1_VERSION, PEER, ca_pem, -1);

    drop(ca); drop(other_ca); drop(good); drop(cn); drop(wild); drop(expired); drop(self);
    drop(unrelated);
    free(ca_pem); free(other_pem); free(unrelated_pem); free(leaf_pem);
    puts("PASS");
    return 0;
}
