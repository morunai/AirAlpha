// Encrypted round trips through aa_tls_write over in-memory BIO pairs. No sockets,
// files or trust stores. Run by test_tls_writer.py.
// Certificates and handshakes come from test_tls_session.c, whose main is unused.
#define main tls_session_main
#include "test_tls_session.c"
#undef main
#include "tls_writer.h"

enum { BIG = 100000, WIRE = 1 << 20 };
static uint8_t data[BIG], got[WIRE];

typedef struct { link_ l; aa_session s; aa_tls_writer w; } conn;

// New BIO pair of the given size. Both directions must be empty.
static void rewire(link_ l, size_t size) {
    BIO *a, *b;
    CHECK(!BIO_ctrl_pending(SSL_get_rbio(l.client)) && !BIO_ctrl_pending(SSL_get_rbio(l.server)));
    CHECK(BIO_new_bio_pair(&a, size, &b, size));
    SSL_set_bio(l.client, a, a);
    SSL_set_bio(l.server, b, b);
}

static conn start(int version, size_t size) {
    setup s = base(version);
    conn c = {.l = establish(&s)};
    unsigned char byte;
    CHECK(SSL_read(c.l.client, &byte, 1) <= 0); // takes TLS 1.3 tickets
    ERR_clear_error();
    rewire(c.l, size);
    CHECK(aa_tls_session(c.l.client, PEER, HOST, &c.s));
    CHECK(aa_tls_writer_init(&c.w, c.l.client, PEER, &c.s));
    return c;
}

// Ciphertext waiting for the server.
static size_t wire(link_ l) { return BIO_ctrl_pending(SSL_get_rbio(l.server)); }

static size_t receive(SSL *ssl) {
    size_t total = 0, n;
    while (SSL_read_ex(ssl, got + total, sizeof got - total, &n) == 1) total += n;
    CHECK(SSL_get_error(ssl, 0) == SSL_ERROR_WANT_READ);
    ERR_clear_error();
    return total;
}

static int contains(const char *p, size_t size, const uint8_t *s, size_t n) {
    for (size_t i = 0; i + n <= size; ++i) if (!memcmp(p + i, s, n)) return 1;
    return 0;
}

// Refused twice, without a byte on the wire or an error in the queue.
static void dead(aa_tls_writer *w, link_ l) {
    size_t before = wire(l);
    ERR_clear_error();
    CHECK(aa_tls_write(w, data, 100) && aa_tls_write(w, data, 100));
    CHECK(wire(l) == before && !ERR_peek_error());
}

static void round_trip(int version, int partial) {
    conn c = start(version, WIRE);
    if (partial) SSL_set_mode(c.l.client, SSL_MODE_ENABLE_PARTIAL_WRITE);
    static const size_t sizes[] = {1, 4, 4096, 16384, 16385, BIG};
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; ++i) {
        size_t n = sizes[i];
        CHECK(!aa_tls_write(&c.w, data, n) && wire(c.l) > n);
        char *p;
        int held = BIO_nread0(SSL_get_rbio(c.l.server), &p);
        CHECK(held > 0);
        if (n >= 4096) CHECK(!contains(p, (size_t)held, data, 16)); // not plaintext
        CHECK(receive(c.l.server) == n && !memcmp(got, data, n));
        // The other direction stays usable.
        CHECK(SSL_write(c.l.server, "reply", 5) == 5);
        CHECK(receive(c.l.client) == 5 && !memcmp(got, "reply", 5));
    }
    CHECK(!aa_tls_write(&c.w, data, 0) && !aa_tls_write(&c.w, NULL, 0) && !wire(c.l));
    CHECK(aa_tls_write(&c.w, NULL, 1));
    dead(&c.w, c.l);
    finish(c.l);
}

typedef struct { aa_tls_writer *w; size_t read, copied; uint8_t copy[2 * BIG]; } upload;

static int source(void *ctx, uint8_t *p, size_t n) {
    upload *u = ctx;
    memcpy(p, data + u->read, n);
    u->read += n;
    return 0;
}

static int sink(void *ctx, const uint8_t *p, size_t n) {
    upload *u = ctx;
    memcpy(u->copy + u->copied, p, n);
    u->copied += n;
    return aa_tls_write(u->w, p, n);
}

static void uploads(int version) {
    static upload u;
    conn c = start(version, WIRE);
    memset(&u, 0, sizeof u);
    u.w = &c.w;
    CHECK(!aa_upload("TEST.JPG", BIG, &u, source, sink));
    CHECK(u.copied == aa_body_size("TEST.JPG", BIG));
    CHECK(receive(c.l.server) == u.copied && !memcmp(got, u.copy, u.copied));
    finish(c.l);
}

static void not_expected(SSL *ssl, const char *peer, const aa_session *s, link_ l) {
    aa_tls_writer w;
    memset(&w, 0xff, sizeof w);
    ERR_clear_error();
    CHECK(!aa_tls_writer_init(&w, ssl, peer, s) && !w.ssl && !w.open);
    dead(&w, l);
}

static void pins(int version) {
    conn a = start(version, WIRE), b = start(version, WIRE);
    CHECK(a.s.id != b.s.id && !memcmp(a.s.peer_key, b.s.peer_key, 32));
    SSL *ssl = a.l.client;
    not_expected(b.l.client, PEER, &a.s, b.l); // same key, other connection
    not_expected(NULL, PEER, &a.s, a.l);
    not_expected(a.l.server, PEER, &a.s, a.l);
    not_expected(ssl, NULL, &a.s, a.l);
    not_expected(ssl, "other.test", &a.s, a.l);
    not_expected(ssl, PEER, NULL, a.l);
    CHECK(!aa_tls_writer_init(NULL, ssl, PEER, &a.s) && aa_tls_write(NULL, data, 1));
    aa_session s = {0};
    not_expected(ssl, PEER, &s, a.l);
    s = a.s; s.id ^= 1; not_expected(ssl, PEER, &s, a.l);
    s = a.s; s.peer_key[31] ^= 1; not_expected(ssl, PEER, &s, a.l);
    s = a.s; s.tls_version ^= 7; not_expected(ssl, PEER, &s, a.l);
    s = a.s; s.auth = AA_AUTH_PIN; not_expected(ssl, PEER, &s, a.l);

    // Switched after init. Going back does not revive the writer.
    a.w.ssl = b.l.client;
    dead(&a.w, b.l);
    a.w.ssl = ssl;
    dead(&a.w, a.l);
    // Neither connection was touched, so both still work.
    CHECK(aa_tls_writer_init(&a.w, ssl, PEER, &a.s) && !aa_tls_write(&a.w, data, 9));
    CHECK(!aa_tls_write(&b.w, data, 9));
    CHECK(receive(a.l.server) == 9 && receive(b.l.server) == 9);
    a.w.session.peer_key[0] ^= 1;
    dead(&a.w, a.l);

    // A new, valid handshake in the same SSL object.
    CHECK(SSL_clear(b.l.client) && SSL_clear(b.l.server));
    CHECK(SSL_set_session(b.l.client, NULL) && SSL_set_session(b.l.server, NULL));
    rewire(b.l, WIRE);
    CHECK(handshake(b.l));
    CHECK(aa_tls_session(b.l.client, PEER, HOST, &s) && s.id != b.s.id);
    dead(&b.w, b.l);
    finish(a.l);
    finish(b.l);
}

static void closed(int version) {
    conn c = start(version, WIRE);
    SSL_shutdown(c.l.server);
    unsigned char byte;
    CHECK(SSL_read(c.l.client, &byte, 1) <= 0);
    dead(&c.w, c.l);
    CHECK(!wire(c.l));
    finish(c.l);

    c = start(version, WIRE);
    SSL_shutdown(c.l.client);
    dead(&c.w, c.l);
    finish(c.l);

    c = start(version, WIRE); // a corrupt record breaks the connection
    CHECK(BIO_write(SSL_get_wbio(c.l.server), "\x17\x03\x03\x00\x20" "0123456789abcdef"
                    "0123456789abcdef", 37) == 37);
    CHECK(SSL_read(c.l.client, &byte, 1) <= 0);
    dead(&c.w, c.l);
    finish(c.l);
}

static void spent(conn *c) {
    dead(&c->w, c->l);
    aa_tls_writer copy = c->w;
    copy.open = 1; // as if copied before the failure
    dead(&copy, c->l);
    not_expected(c->l.client, PEER, &c->s, c->l);
    size_t before = wire(c->l);
    CHECK(SSL_write(c->l.client, data, BIG) <= 0);
    SSL_shutdown(c->l.client);
    CHECK(wire(c->l) == before);
    ERR_clear_error();
}

static void write_errors(int version) {
    // The BIO fills up in the second record: WANT_WRITE after some data went out.
    for (int partial = 0; partial < 2; ++partial) {
        conn c = start(version, 20000);
        if (partial) SSL_set_mode(c.l.client, SSL_MODE_ENABLE_PARTIAL_WRITE);
        CHECK(aa_tls_write(&c.w, data, BIG) && !ERR_peek_error());
        CHECK(wire(c.l) == 20000);
        CHECK(receive(c.l.server) == 16384 && !memcmp(got, data, 16384));
        CHECK(!wire(c.l)); // there is room again, and still nothing may follow
        CHECK(SSL_write(c.l.server, "early", 5) == 5);
        CHECK(receive(c.l.client) == 5 && !memcmp(got, "early", 5));
        spent(&c);
        CHECK(!receive(c.l.server));
        finish(c.l);
    }
    conn c = start(version, WIRE);
    CHECK(BIO_shutdown_wr(SSL_get_wbio(c.l.client))); // broken pipe
    CHECK(aa_tls_write(&c.w, data, 100) && !ERR_peek_error() && !wire(c.l));
    spent(&c);
    finish(c.l);
}

enum { READY = 0, GIVE_UP = 1 };

// Stands in for poll with a deadline, counted in calls instead of time.
typedef struct {
    conn *c;
    int calls, deadline;      // gives up at this call, 0 for never
    int idle;                 // early calls that leave the transport full
    int want_read;            // make the BIO ask for reading instead
    void (*event)(conn *);    // runs in the first call
    int broken;               // BIO writes fail for good, without a retry flag
    int attempts;             // BIO writes since the last call
    size_t total;
    uint8_t all[2 * BIG];     // what the server decrypted
} peer_;
static peer_ q;

static long watch(BIO *b, int oper, const char *p, size_t len, int argi, long argl, int ret,
                  size_t *processed) {
    (void)p; (void)len; (void)argi; (void)argl; (void)processed;
    if (oper == BIO_CB_WRITE) ++q.attempts;
    if (oper == BIO_CB_WRITE && q.broken) {
        BIO_clear_retry_flags(b);
        return -1;
    }
    if (oper == (BIO_CB_WRITE | BIO_CB_RETURN) && q.want_read && BIO_should_write(b)) {
        BIO_clear_retry_flags(b);
        BIO_set_retry_read(b);
    }
    return ret;
}

static void drain(void) {
    size_t n = receive(q.c->l.server);
    CHECK(n <= sizeof q.all - q.total);
    memcpy(q.all + q.total, got, n);
    q.total += n;
}

static int wait_(void *ctx, int writable) {
    CHECK(ctx == &q && writable == !q.want_read);
    CHECK(!BIO_ctrl_get_write_guarantee(SSL_get_wbio(q.c->l.client))); // only when full
    ++q.calls;
    // One attempt for each wait that changed nothing.
    if (q.calls > 1 && q.calls <= q.idle + 1) CHECK(q.attempts == 1);
    q.attempts = 0;
    // The writer is busy, nothing can get between the pieces of the pending write.
    CHECK(aa_tls_write(&q.c->w, data, 1) && !aa_tls_writer_set_wait(&q.c->w, NULL, NULL));
    CHECK(!q.attempts);
    if (q.calls == q.deadline) return GIVE_UP;
    if (q.calls == 1 && q.event) q.event(q.c);
    if (q.calls > q.idle) drain();
    ERR_raise(ERR_LIB_USER, 1); // must not disturb the next attempt
    return READY;
}

static void waiting(conn *c) {
    memset(&q, 0, sizeof q);
    q.c = c;
    BIO_set_callback_ex(SSL_get_wbio(c->l.client), watch);
    CHECK(aa_tls_writer_set_wait(&c->w, wait_, &q));
}

static void early_reply(conn *c) {
    CHECK(SSL_write(c->l.server, "early", 5) == 5);
    CHECK(receive(c->l.client) == 5 && !memcmp(got, "early", 5));
}

static void peer_closes(conn *c) {
    unsigned char byte;
    SSL_shutdown(c->l.server);
    CHECK(SSL_read(c->l.client, &byte, 1) <= 0);
}

static void pipe_breaks(conn *c) { (void)c; q.broken = 1; }

static void new_pin(conn *c) { c->w.session.peer_key[0] ^= 1; } // as if another peer

static void backpressure(int version) {
    static const size_t sizes[] = {1000, 20000};
    for (int i = 0; i < 8; ++i) {
        size_t size = sizes[i & 1];
        conn c = start(version, size);
        if (i & 2) SSL_set_mode(c.l.client, SSL_MODE_ENABLE_PARTIAL_WRITE);
        waiting(&c);
        q.want_read = i >> 2;
        q.idle = 3;
        q.event = early_reply;
        ERR_raise(ERR_LIB_USER, 1);
        CHECK(!aa_tls_write(&c.w, data, BIG) && !ERR_peek_error());
        drain();
        CHECK(q.total == BIG && !memcmp(q.all, data, BIG));
        // Every later wait follows a whole BIO of ciphertext.
        CHECK(q.calls > 3 && (size_t)q.calls <= 3 + (BIG + 7 * 64) / size + 1);
        // Same session, still usable, and no wait while there is room.
        aa_session s;
        int calls = q.calls;
        CHECK(aa_tls_session(c.l.client, PEER, HOST, &s) && s.id == c.s.id);
        CHECK(!aa_tls_write(&c.w, data, 100) && q.calls == calls);
        CHECK(receive(c.l.server) == 100 && !memcmp(got, data, 100));
        finish(c.l);
    }

    // Many writes of an upload, some of them ending with the BIO almost full.
    static upload u;
    conn c = start(version, 1000);
    memset(&u, 0, sizeof u);
    u.w = &c.w;
    waiting(&c);
    CHECK(!aa_upload("TEST.JPG", BIG, &u, source, sink));
    drain();
    CHECK(q.calls && u.copied == aa_body_size("TEST.JPG", BIG));
    CHECK(q.total == u.copied && !memcmp(q.all, u.copy, u.copied));
    finish(c.l);

    // Without the callback WANT_WRITE is terminal again.
    c = start(version, 1000);
    waiting(&c);
    CHECK(aa_tls_writer_set_wait(&c.w, NULL, NULL));
    CHECK(aa_tls_write(&c.w, data, BIG) && !q.calls);
    CHECK(!aa_tls_writer_set_wait(&c.w, wait_, &q) && !aa_tls_writer_set_wait(NULL, wait_, &q));
    finish(c.l);
}

// The write failed after the given number of waits. Nothing more may follow.
static void aborted(conn *c, int calls) {
    CHECK(aa_tls_write(&c->w, data, BIG) && !ERR_peek_error() && q.calls == calls);
    drain();
    CHECK(q.total < BIG && !memcmp(q.all, data, q.total) && !wire(c->l));
    q.attempts = 0;
    spent(c);
    CHECK(q.calls == calls && !q.attempts && !receive(c->l.server));
}

static void gives_up(int version) {
    static const int deadlines[] = {1, 2, 5};
    for (int i = 0; i < 6; ++i) {
        conn c = start(version, 20000);
        waiting(&c);
        q.deadline = deadlines[i % 3];
        q.want_read = i / 3;
        aborted(&c, q.deadline);
        CHECK(q.total >= 16384);
        early_reply(&c); // can still be read
        finish(c.l);
    }
    // The transport has room again in these, and still the write must not go on.
    static void (*const events[])(conn *) = {peer_closes, pipe_breaks, new_pin};
    for (size_t i = 0; i < sizeof events / sizeof *events; ++i) {
        conn c = start(version, 20000);
        waiting(&c);
        q.event = events[i];
        aborted(&c, 1);
        CHECK(q.total == 16384);
        finish(c.l);
    }
}

int main(void) {
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    for (size_t i = 0; i < BIG; ++i) data[i] = (uint8_t)(i * 31 + i / 251);
    ca = make(NULL, "AirAlpha test CA", NULL, NULL, -3600, 3600);
    good = make(&ca, "Common Name", "DNS:" PEER, "serverAuth", -3600, 3600);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        round_trip(v, 0);
        round_trip(v, 1);
        uploads(v);
        pins(v);
        closed(v);
        write_errors(v);
        backpressure(v);
        gives_up(v);
        printf("%s: round trip, pins, closed, write errors, backpressure, timeout\n",
               v == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
    }
    identity all[] = {ca, good};
    for (size_t i = 0; i < 2; ++i) { X509_free(all[i].cert); EVP_PKEY_free(all[i].key); }
    puts("PASS");
    return 0;
}
