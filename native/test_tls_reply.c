// Replies over real OpenSSL connections on in-memory BIO pairs, with keys and
// certificates made in memory for each run. No sockets, files or trust stores.
// Run by test_tls_reply.py.
#include "tls_reply.h"
#include <errno.h>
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
#define SIZED "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
#define CHUNKED "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
#define UNTIL_CLOSE "HTTP/1.1 200 OK\r\n\r\nhello"
#define REJECTED "HTTP/1.1 406 Not Acceptable\r\nContent-Length: 2\r\n\r\nno"

static X509 *ca, *leaf;
static EVP_PKEY *ca_key, *leaf_key;

static void extension(X509 *c, X509 *issuer, int nid, const char *value) {
    X509V3_CTX v;
    X509V3_set_ctx(&v, issuer, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, nid, value);
    CHECK(e && X509_add_ext(c, e, -1));
    X509_EXTENSION_free(e);
}

static X509 *certify(const char *cn, EVP_PKEY *key, X509 *issuer, EVP_PKEY *issuer_key) {
    static long serial;
    X509 *c = X509_new();
    CHECK(c && key && X509_set_version(c, X509_VERSION_3) && X509_set_pubkey(c, key));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(c), ++serial));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(c), -3600));
    CHECK(X509_gmtime_adj(X509_getm_notAfter(c), 3600));
    CHECK(X509_NAME_add_entry_by_txt(X509_get_subject_name(c), "CN", MBSTRING_ASC,
                                     (const unsigned char *)cn, -1, -1, 0));
    CHECK(X509_set_issuer_name(c, X509_get_subject_name(issuer ? issuer : c)));
    extension(c, issuer ? issuer : c, NID_basic_constraints,
              issuer ? "critical,CA:FALSE" : "critical,CA:TRUE");
    if (issuer) extension(c, issuer, NID_subject_alt_name, "DNS:" PEER);
    CHECK(X509_sign(c, issuer_key, EVP_sha256()));
    return c;
}

typedef struct {
    SSL *client, *server;
    BIO *near, *far; // the pair: client end, server end
    aa_session session;
    aa_reply reply;
    aa_tls_reply tls;
} link_;

static int reads; // transport reads made by the client
static int answer_late_auth;

static long count(BIO *b, int op, const char *p, size_t n, int i, long l, int ret, size_t *done) {
    (void)b; (void)p; (void)n; (void)i; (void)l; (void)done;
    if (op == BIO_CB_READ) ++reads;
    return ret;
}

// Verified connection, before the request.
static link_ start(int version) {
    static SSL_CTX *cc, *sc;
    if (!cc) {
        cc = SSL_CTX_new(TLS_client_method());
        sc = SSL_CTX_new(TLS_server_method());
        CHECK(cc && sc && X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), ca));
        CHECK(SSL_CTX_use_certificate(sc, leaf) && SSL_CTX_use_PrivateKey(sc, leaf_key));
        SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_options(cc, SSL_OP_NO_RENEGOTIATION);
    }
    link_ l = {.client = SSL_new(cc), .server = SSL_new(sc)};
    CHECK(l.client && l.server && BIO_new_bio_pair(&l.near, 65536, &l.far, 65536));
    SSL_set_bio(l.client, l.near, l.near);
    SSL_set_bio(l.server, l.far, l.far);
    CHECK(SSL_set_min_proto_version(l.client, version) && SSL_set_max_proto_version(l.client, version));
    CHECK(SSL_set1_host(l.client, PEER));
    SSL_set_post_handshake_auth(l.client, answer_late_auth);
    SSL_set_connect_state(l.client);
    SSL_set_accept_state(l.server);
    int c = 0, s = 0;
    for (int i = 0; i < 20 && (c != 1 || s != 1); ++i) {
        c = SSL_do_handshake(l.client);
        s = SSL_do_handshake(l.server);
    }
    CHECK(c == 1 && s == 1);
    ERR_clear_error();
    CHECK(aa_tls_session(l.client, PEER, HOST, &l.session));
    CHECK(aa_reply_begin(&l.reply, &l.session) == AA_REPLY_WAITING);
    BIO_set_callback_ex(l.near, count);
    return l;
}

static void request(link_ *l) {
    static const char text[] = "POST /Upload HTTP/1.1\r\n\r\n";
    char got[sizeof text];
    CHECK(SSL_write(l->client, text, sizeof text) == sizeof text);
    CHECK(SSL_read(l->server, got, sizeof got) == sizeof got && !memcmp(got, text, sizeof got));
    CHECK(aa_reply_sent(&l->reply) != AA_REPLY_UNKNOWN);
}

// Opened, and the whole request written.
static link_ ready(int version) {
    link_ l = start(version);
    CHECK(aa_tls_reply_open(&l.tls, l.client, PEER, &l.session));
    request(&l);
    return l;
}

static void say(link_ *l, const char *text, size_t n) {
    if (n) CHECK(SSL_write(l->server, text, (int)n) == (int)n);
}

static void finish(link_ *l) { SSL_free(l->client); SSL_free(l->server); ERR_clear_error(); }

static int is(link_ *l, aa_tls_reply_status status, aa_reply_outcome outcome) {
    aa_tls_reply_status got = aa_tls_reply_read(&l->tls, &l->reply);
    if (got == status && l->tls.status == status && l->reply.outcome == outcome &&
        !ERR_peek_error()) return 1;
    fprintf(stderr, "status %d outcome %d\n", got, l->reply.outcome);
    return 0;
}

// Final results stay, and the connection is left alone.
static void expect(link_ *l, aa_tls_reply_status status, aa_reply_outcome outcome) {
    CHECK(is(l, status, outcome));
    int before = reads;
    CHECK(is(l, status, outcome));
    CHECK(aa_tls_reply_timeout(&l->tls, &l->reply) == status && l->reply.outcome == outcome);
    CHECK(reads == before);
    finish(l);
}

static void complete(int version) {
    static const struct { const char *text; aa_reply_outcome outcome; } all[] = {
        {SIZED, AA_REPLY_ACKNOWLEDGED}, {CHUNKED, AA_REPLY_ACKNOWLEDGED},
        {"HTTP/1.1 100 Continue\r\n\r\n" SIZED, AA_REPLY_ACKNOWLEDGED},
        {REJECTED, AA_REPLY_REJECTED}, {SIZED "x", AA_REPLY_UNKNOWN}, {"junk\n", AA_REPLY_UNKNOWN}};
    for (size_t i = 0; i < sizeof all / sizeof *all; ++i) {
        size_t size = strlen(all[i].text);
        link_ l = ready(version); // one record
        say(&l, all[i].text, size);
        expect(&l, AA_TLS_REPLY_FINAL, all[i].outcome);
        if (all[i].outcome == AA_REPLY_UNKNOWN) continue;
        l = ready(version); // one byte at a time, arriving separately
        for (size_t j = 0; j < size; ++j) {
            CHECK(is(&l, AA_TLS_REPLY_WANT_READ, AA_REPLY_WAITING));
            say(&l, all[i].text + j, 1);
        }
        expect(&l, AA_TLS_REPLY_FINAL, all[i].outcome);
    }
    // Largest body, then surplus bytes in the same record beyond one read buffer.
    static char big[16384];
    int head = snprintf(big, sizeof big, "HTTP/1.1 200 OK\r\nContent-Length: 16000\r\n\r\n");
    memset(big + head, 'x', sizeof big - (size_t)head);
    link_ l = ready(version);
    say(&l, big, (size_t)head + 16000);
    expect(&l, AA_TLS_REPLY_FINAL, AA_REPLY_ACKNOWLEDGED);
    head = snprintf(big, sizeof big, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", 4096 - 41);
    CHECK(head == 41);
    big[head] = 'x';
    l = ready(version);
    say(&l, big, 4097);
    expect(&l, AA_TLS_REPLY_FINAL, AA_REPLY_UNKNOWN);
}

// Clean and abrupt end after every prefix of the reply.
static void endings(int version) {
    static const char *const all[] = {SIZED, CHUNKED, UNTIL_CLOSE, REJECTED};
    for (size_t i = 0; i < sizeof all / sizeof *all; ++i) {
        size_t size = strlen(all[i]), limit = all[i] == all[2] ? size : size - 1;
        size_t headers = (size_t)(strstr(all[i], "\r\n\r\n") + 4 - all[i]);
        for (size_t cut = 0; cut <= limit; ++cut) {
            link_ l = ready(version);
            say(&l, all[i], cut);
            SSL_shutdown(l.server); // close_notify, then transport end
            CHECK(BIO_shutdown_wr(l.far));
            expect(&l, AA_TLS_REPLY_CLOSED, i == 2 && cut >= headers ?
                   AA_REPLY_ACKNOWLEDGED : AA_REPLY_UNKNOWN);

            l = ready(version);
            say(&l, all[i], cut);
            CHECK(BIO_shutdown_wr(l.far));
            CHECK(is(&l, AA_TLS_REPLY_TRUNCATED, AA_REPLY_UNKNOWN) && l.tls.tls_error);
            expect(&l, AA_TLS_REPLY_TRUNCATED, AA_REPLY_UNKNOWN);
        }
    }
    // Transport ends inside the record that carries the reply or the close_notify.
    for (int notify = 0; notify < 2; ++notify) {
        for (int cut = 0, size = 1; cut < size; ++cut) {
            link_ l = ready(version);
            say(&l, UNTIL_CLOSE, notify ? strlen(UNTIL_CLOSE) : 0);
            BIO *wire = BIO_new(BIO_s_mem());
            CHECK(wire && BIO_up_ref(l.far));
            SSL_set0_wbio(l.server, wire);
            if (notify) SSL_shutdown(l.server);
            else say(&l, SIZED, strlen(SIZED));
            char *bytes;
            size = (int)BIO_get_mem_data(wire, &bytes);
            CHECK(size > 0 && (!cut || BIO_write(l.far, bytes, cut) == cut));
            CHECK(BIO_shutdown_wr(l.far));
            BIO_free(l.far); // the extra reference
            expect(&l, AA_TLS_REPLY_TRUNCATED, AA_REPLY_UNKNOWN);
        }
    }
}

static int broken_read(BIO *b, char *p, int n) {
    (void)p; (void)n;
    BIO_clear_retry_flags(b);
    errno = ECONNRESET;
    return -1;
}

// Not at EOF. Without this OpenSSL queues an unsupported method error.
static long broken_ctrl(BIO *b, int cmd, long n, void *p) {
    (void)b; (void)cmd; (void)n; (void)p;
    return 0;
}

static void failures(int version) {
    BIO_METHOD *method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "broken");
    CHECK(method && BIO_meth_set_read(method, broken_read) &&
          BIO_meth_set_ctrl(method, broken_ctrl));
    link_ l = ready(version);
    say(&l, UNTIL_CLOSE, strlen(UNTIL_CLOSE));
    CHECK(is(&l, AA_TLS_REPLY_WANT_READ, AA_REPLY_WAITING));
    BIO *broken = BIO_new(method);
    CHECK(broken);
    BIO_set_init(broken, 1);
    SSL_set0_rbio(l.client, broken);
    CHECK(is(&l, AA_TLS_REPLY_TRANSPORT, AA_REPLY_UNKNOWN));
    CHECK(l.tls.system_error == ECONNRESET && !l.tls.tls_error);
    expect(&l, AA_TLS_REPLY_TRANSPORT, AA_REPLY_UNKNOWN);
    BIO_meth_free(method);

    l = ready(version); // record that fails authentication
    say(&l, UNTIL_CLOSE, strlen(UNTIL_CLOSE));
    static const unsigned char forged[] = "\x17\x03\x03\x00\x20" "0123456789abcdef0123456789abcdef";
    CHECK(BIO_write(l.far, forged, 37) == 37);
    CHECK(is(&l, AA_TLS_REPLY_TLS_ERROR, AA_REPLY_UNKNOWN) && l.tls.tls_error);
    expect(&l, AA_TLS_REPLY_TLS_ERROR, AA_REPLY_UNKNOWN);
}

static void waiting(int version) {
    link_ l = ready(version);
    ERR_raise(ERR_LIB_SSL, SSL_R_UNEXPECTED_EOF_WHILE_READING); // stale, unrelated
    errno = ECONNRESET;
    for (int i = 0; i < 3; ++i) {
        int before = reads;
        CHECK(is(&l, AA_TLS_REPLY_WANT_READ, AA_REPLY_WAITING));
        // The first call may also take TLS 1.3 tickets. Then one try per call.
        CHECK(reads > before && reads - before <= (i ? 1 : 8));
    }
    say(&l, SIZED, 20);
    CHECK(is(&l, AA_TLS_REPLY_WANT_READ, AA_REPLY_WAITING));
    CHECK(aa_tls_reply_timeout(&l.tls, &l.reply) == AA_TLS_REPLY_TIMEOUT);
    say(&l, &SIZED[20], strlen(SIZED) - 20); // too late
    expect(&l, AA_TLS_REPLY_TIMEOUT, AA_REPLY_UNKNOWN);

    // Early replies, before the request is complete.
    l = start(version);
    CHECK(aa_tls_reply_open(&l.tls, l.client, PEER, &l.session));
    say(&l, REJECTED, strlen(REJECTED));
    expect(&l, AA_TLS_REPLY_FINAL, AA_REPLY_REJECTED);
    l = start(version);
    CHECK(aa_tls_reply_open(&l.tls, l.client, PEER, &l.session));
    say(&l, SIZED, strlen(SIZED));
    CHECK(is(&l, AA_TLS_REPLY_WANT_READ, AA_REPLY_WAITING));
    request(&l);
    CHECK(aa_tls_reply_timeout(&l.tls, &l.reply) == AA_TLS_REPLY_FINAL); // already settled
    expect(&l, AA_TLS_REPLY_FINAL, AA_REPLY_ACKNOWLEDGED);
    l = start(version);
    CHECK(aa_tls_reply_open(&l.tls, l.client, PEER, &l.session));
    say(&l, SIZED, strlen(SIZED));
    SSL_shutdown(l.server);
    expect(&l, AA_TLS_REPLY_CLOSED, AA_REPLY_UNKNOWN);
}

// A post-handshake certificate request must be answered inside SSL_read, and the
// outgoing transport is full. The client has no certificate and says so.
static void want_write(void) {
    answer_late_auth = 1;
    link_ l = ready(TLS1_3_VERSION);
    answer_late_auth = 0;
    static char fill[65536];
    CHECK(BIO_write(l.near, fill, sizeof fill) == (int)sizeof fill);
    SSL_set_verify(l.server, SSL_VERIFY_PEER, NULL);
    CHECK(SSL_verify_client_post_handshake(l.server) && SSL_do_handshake(l.server) == 1);
    say(&l, SIZED, strlen(SIZED));
    for (int i = 0; i < 2; ++i) {
        int before = reads;
        CHECK(is(&l, AA_TLS_REPLY_WANT_WRITE, AA_REPLY_WAITING) && reads - before <= 8);
    }
    CHECK(BIO_read(l.far, fill, sizeof fill) == (int)sizeof fill);
    expect(&l, AA_TLS_REPLY_FINAL, AA_REPLY_ACKNOWLEDGED);
}

static int refused(aa_tls_reply *t, SSL *ssl, const char *peer, const aa_session *s) {
    static const aa_tls_reply zero;
    memset(t, 0xff, sizeof *t);
    return !aa_tls_reply_open(t, ssl, peer, s) && !memcmp(t, &zero, sizeof zero);
}

static void binding(int version) {
    link_ l = start(version), other = start(version);
    CHECK(l.session.id != other.session.id);
    aa_session key = l.session;
    key.peer_key[31] ^= 1;
    CHECK(refused(&l.tls, l.client, PEER, &other.session)); // same key, other connection
    CHECK(refused(&l.tls, l.client, PEER, &key));
    CHECK(refused(&l.tls, l.client, "other.test", &l.session));
    CHECK(refused(&l.tls, l.client, PEER, NULL) && refused(&l.tls, NULL, PEER, &l.session));
    CHECK(!aa_tls_reply_open(NULL, l.client, PEER, &l.session));
    SSL_set_options(l.client, SSL_OP_IGNORE_UNEXPECTED_EOF);
    CHECK(refused(&l.tls, l.client, PEER, &l.session));
    SSL_clear_options(l.client, SSL_OP_IGNORE_UNEXPECTED_EOF);

    // Not opened: no read, and the reply is not left waiting.
    say(&l, SIZED, strlen(SIZED));
    int before = reads;
    CHECK(is(&l, AA_TLS_REPLY_INVALID, AA_REPLY_UNKNOWN) && reads == before);
    CHECK(aa_tls_reply_read(NULL, &l.reply) == AA_TLS_REPLY_INVALID);
    CHECK(aa_tls_reply_timeout(NULL, NULL) == AA_TLS_REPLY_INVALID);

    // Reply begun on the other connection.
    CHECK(aa_tls_reply_open(&l.tls, l.client, PEER, &l.session));
    CHECK(aa_tls_reply_read(&l.tls, NULL) == AA_TLS_REPLY_INVALID);
    CHECK(aa_reply_sent(&other.reply) == AA_REPLY_WAITING);
    CHECK(aa_tls_reply_read(&l.tls, &other.reply) == AA_TLS_REPLY_FINAL);
    CHECK(other.reply.outcome == AA_REPLY_UNKNOWN && reads == before);
    finish(&other);
    finish(&l);
}

int main(void) {
    // Ignore any openssl.cnf on the host.
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca_key = EVP_EC_gen("P-256");
    leaf_key = EVP_EC_gen("P-256");
    ca = certify("AirAlpha test CA", ca_key, NULL, ca_key);
    leaf = certify("receiver", leaf_key, ca, ca_key);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        puts(v == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
        complete(v);  puts("  complete replies");
        endings(v);   puts("  close_notify and truncation at every byte");
        failures(v);  puts("  transport and TLS errors");
        waiting(v);   puts("  waiting, timeout and early replies");
        binding(v);   puts("  session binding");
    }
    want_write();
    puts("  read that must write, with a full transport");
    puts("PASS");
    return 0;
}
