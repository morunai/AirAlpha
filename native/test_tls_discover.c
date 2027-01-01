// One /Discover through aa_tls_discover and the real project modules, over OpenSSL
// connections on in-memory BIO pairs. No sockets, files or trust stores.
// Run by test_tls_discover.py.
// Certificates and handshakes come from test_tls_session.c, whose main is unused.
#define main tls_session_main
#include "test_tls_session.c"
#undef main
#include "tls_discover.h"
#include <errno.h>

#define NO "HTTP/1.1 406 No\r\nContent-Length: 2\r\n\r\nno"

enum { WIRE = 65536 };
static uint8_t got[WIRE];
static aa_negotiation n;
static aa_tls_discover d;
static int reads; // transport reads made by clients
static int answer_late_auth;

typedef struct { link_ l; aa_session s; } conn;
typedef struct { char p[512]; size_t size; } text;

static long count(BIO *b, int op, const char *p, size_t len, int i, long l, int ret, size_t *done) {
    (void)b; (void)p; (void)len; (void)i; (void)l; (void)done;
    if (op == BIO_CB_READ) ++reads;
    return ret;
}

// Takes TLS 1.3 tickets, then gives both ends an empty pair. outgoing is the room for
// client data.
static void attach(conn *c, size_t outgoing) {
    unsigned char byte;
    CHECK(SSL_read(c->l.client, &byte, 1) <= 0);
    ERR_clear_error();
    CHECK(!BIO_ctrl_pending(SSL_get_rbio(c->l.client)) &&
          !BIO_ctrl_pending(SSL_get_rbio(c->l.server)));
    BIO *a, *b;
    CHECK(BIO_new_bio_pair(&a, outgoing, &b, WIRE));
    BIO_set_callback_ex(a, count);
    SSL_set_bio(c->l.client, a, a);
    SSL_set_bio(c->l.server, b, b);
    CHECK(aa_tls_session(c->l.client, PEER, HOST, &c->s));
}

static conn start(int version, size_t outgoing) {
    setup s = base(version);
    conn c = {.l = prepare(&s)};
    SSL_set_post_handshake_auth(c.l.client, answer_late_auth);
    CHECK(handshake(c.l));
    attach(&c, outgoing);
    return c;
}

static size_t received; // bytes in got

// Appends everything that one side can decrypt now to got.
static void receive(SSL *ssl) {
    size_t size;
    while (SSL_read_ex(ssl, got + received, sizeof got - received, &size) == 1) received += size;
    CHECK(SSL_get_error(ssl, 0) == SSL_ERROR_WANT_READ);
    ERR_clear_error();
}

static void say(const conn *c, const char *p, size_t size) {
    if (size) CHECK(SSL_write(c->l.server, p, (int)size) == (int)size);
}

// The peer got exactly one request, the one the encoder makes for this session.
static void requested(const conn *c) {
    static aa_negotiation other;
    uint8_t want[AA_DISCOVER_MAX];
    aa_negotiation_init(&other);
    size_t size = aa_discover(&other, &c->s, want, sizeof want);
    receive(c->l.server);
    CHECK(size && received == size && !memcmp(got, want, size));
    CHECK(size > 15 && !memcmp(got, "POST /Discover ", 15));
}

static conn opened(int version) {
    conn c = start(version, WIRE);
    aa_negotiation_init(&n);
    received = 0;
    int before = reads;
    CHECK(aa_tls_discover_start(&d, &n, c.l.client, PEER, HOST, NULL, NULL) && reads == before);
    requested(&c);
    return c;
}

// Reply with this receiver name, at most 14 ASCII characters. 0 gives no name key.
static text found(const char *name, int chunked) {
    uint8_t plist[128];
    size_t len = name ? strlen(name) : 0, at = 0;
    CHECK(len < 15);
#define PUT(p, size) (memcpy(plist + at, p, size), at += (size))
    PUT("bplist00", 8);
    if (name) {
        PUT("\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName", 26);
        plist[at++] = (uint8_t)(0x50 | len);
        PUT(name, len);
    } else {
        PUT("\xd0", 1);
    }
    uint8_t table = (uint8_t)at;
    if (name) PUT("\x08\x0b\x22", 3);
    else PUT("\x08", 1);
    PUT("\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0", 15);
    plist[at++] = name ? 3 : 1;
    PUT("\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0", 15);
    plist[at++] = table;
#undef PUT
    text t;
    int head = snprintf(t.p, sizeof t.p, chunked ?
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%zx\r\n" :
        "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n", at);
    memcpy(t.p + head, plist, at);
    t.size = (size_t)head + at;
    if (chunked) {
        memcpy(t.p + t.size, "\r\n0\r\n\r\n", 7);
        t.size += 7;
    }
    return t;
}

static text raw(const char *s) {
    text t = {.size = strlen(s)};
    memcpy(t.p, s, t.size);
    return t;
}

static int is(aa_tls_discover_status status) {
    aa_tls_discover_status r = aa_tls_discover_read(&d);
    if (r == status && d.status == status && !ERR_peek_error()) return 1;
    fprintf(stderr, "status %d, expected %d\n", r, status);
    return 0;
}

static aa_tls_discover_status settle(void) {
    aa_tls_discover_status r;
    while ((r = aa_tls_discover_read(&d)) == AA_TLS_DISCOVER_MORE) {}
    return r;
}

static int nameless(void) {
    static const char zero[sizeof n.receiver_name];
    return !memcmp(n.receiver_name, zero, sizeof n.receiver_name) &&
           !memcmp(n.receiver_model, zero, sizeof n.receiver_model);
}

static size_t ask(const aa_session *s) {
    static uint8_t out[AA_ASK_MAX];
    aa_offer offer = {.sender_name = "A6700", .sender_model = "ILCE-6700",
                      .bundle_id = "org.example.sender", .sender_id = "0123456789ab",
                      .transfer_id = "01234567-89ab-4def-8123-456789ABCDEF",
                      .basename = "DSC01234.JPG"};
    return aa_ask(&n, s, &offer, out, sizeof out);
}

static void discovered(conn *c, const char *name) {
    int before = reads;
    CHECK(is(AA_TLS_DISCOVER_DISCOVERED) && reads == before); // final, and lets go of ssl
    CHECK(aa_tls_discover_cancel(&d) == AA_TLS_DISCOVER_DISCOVERED);
    CHECK(aa_tls_discover_timeout(&d) == AA_TLS_DISCOVER_DISCOVERED);
    CHECK(n.state == AA_DISCOVERED && !strcmp(n.receiver_name, name));
    CHECK(n.session == c->s.id && !memcmp(n.peer_key, c->s.peer_key, 32));
    aa_session now; // the connection is still usable for /Ask
    CHECK(aa_tls_session(c->l.client, PEER, HOST, &now) && now.id == c->s.id);
    CHECK(ask(&now));
    finish(c->l);
}

// Final failure: no name, no /Ask, nothing more read, connection unusable.
static void dead(conn *c, aa_tls_discover_status status) {
    int before = reads;
    CHECK(is(status) && reads == before);
    CHECK(aa_tls_discover_cancel(&d) == status && aa_tls_discover_timeout(&d) == status);
    CHECK(n.state == (status == AA_TLS_DISCOVER_REFUSED ? AA_REFUSED : AA_FAILED) && nameless());
    CHECK(refused(c->l.client, PEER, HOST) && !ask(&c->s));
    size_t sent = BIO_ctrl_pending(SSL_get_rbio(c->l.server));
    SSL_shutdown(c->l.client);
    CHECK(BIO_ctrl_pending(SSL_get_rbio(c->l.server)) == sent);
    aa_negotiation_init(&n); // nor for a second /Discover
    CHECK(!aa_tls_discover_start(&d, &n, c->l.client, PEER, HOST, NULL, NULL));
    CHECK(BIO_ctrl_pending(SSL_get_rbio(c->l.server)) == sent && reads == before);
    finish(c->l);
    ERR_clear_error();
}

static void replies(int version) {
    text surplus = found("iPhone", 0);
    surplus.p[surplus.size++] = 'x';
    text late = raw("HTTP/1.1 100 Continue\r\n\r\n"), ok = found("iPhone", 0);
    memcpy(late.p + late.size, ok.p, ok.size);
    late.size += ok.size;
    const struct { text t; aa_tls_discover_status status; } all[] = {
        {ok, AA_TLS_DISCOVER_DISCOVERED}, {found("iPhone", 1), AA_TLS_DISCOVER_DISCOVERED},
        {late, AA_TLS_DISCOVER_DISCOVERED}, {raw(NO), AA_TLS_DISCOVER_REFUSED},
        {surplus, AA_TLS_DISCOVER_BAD_REPLY}, {raw("junk\n"), AA_TLS_DISCOVER_BAD_REPLY},
        {found(NULL, 0), AA_TLS_DISCOVER_BAD_REPLY}, {found("", 0), AA_TLS_DISCOVER_BAD_REPLY},
        {raw("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), AA_TLS_DISCOVER_BAD_REPLY},
        {raw("HTTP/1.1 200 OK\r\n\r\n"), AA_TLS_DISCOVER_BAD_REPLY}};
    for (size_t i = 0; i < sizeof all / sizeof *all; ++i) {
        // One record, or one record per byte arriving while the caller waits.
        for (int split = 0; split < 2; ++split) {
            if (split && i == 4) continue; // complete before the surplus arrives
            conn c = opened(version);
            size_t at = 0;
            aa_tls_discover_status r = AA_TLS_DISCOVER_WANT_READ;
            CHECK(is(r) && is(r) && nameless());
            while (at < all[i].t.size && r == AA_TLS_DISCOVER_WANT_READ) {
                CHECK(n.state == AA_DISCOVERING && nameless());
                size_t size = split ? 1 : all[i].t.size;
                say(&c, all[i].t.p + at, size);
                at += size;
                r = settle();
            }
            CHECK(r == all[i].status);
            if (r == AA_TLS_DISCOVER_REFUSED) CHECK(n.http_status == 406);
            if (r == AA_TLS_DISCOVER_DISCOVERED) discovered(&c, "iPhone");
            else dead(&c, r);
        }
    }

    // A reply that ends at the end of the read buffer, and one byte behind it.
    for (int extra = 0; extra < 2; ++extra) {
        static char big[4097];
        const char *body = strstr(ok.p, "Content-Length");
        size_t tail = ok.size - (size_t)(body - ok.p), at = 17;
        memcpy(big, "HTTP/1.1 200 OK\r\n", at);
        while (at < 4096 - tail) {
            size_t line = 4096 - tail - at;
            if (line > 400) line = 200;
            else if (line > 200) line /= 2;
            memset(big + at, 'a', line);
            big[at + 1] = ':';
            memcpy(big + at + line - 2, "\r\n", 2);
            at += line;
        }
        memcpy(big + at, body, tail);
        big[4096] = 'x';
        conn c = opened(version);
        say(&c, big, 4096 + (size_t)extra);
        CHECK(is(extra ? AA_TLS_DISCOVER_BAD_REPLY : AA_TLS_DISCOVER_DISCOVERED));
        if (extra) dead(&c, AA_TLS_DISCOVER_BAD_REPLY);
        else discovered(&c, "iPhone");
    }
}

// Close or truncation after every proper prefix never discovers anything.
static void endings(int version) {
    for (int chunked = 0; chunked < 2; ++chunked) {
        text t = found("iPhone", chunked);
        for (size_t cut = 0; cut < t.size; ++cut) for (int notify = 0; notify < 2; ++notify) {
            conn c = opened(version);
            say(&c, t.p, cut);
            if (notify) SSL_shutdown(c.l.server);
            CHECK(BIO_shutdown_wr(SSL_get_wbio(c.l.server)));
            aa_tls_discover_status want = notify ? AA_TLS_DISCOVER_CLOSED :
                                                   AA_TLS_DISCOVER_TLS_ERROR;
            CHECK(settle() == want && (d.tls_error == 0) == notify && !d.system_error);
            dead(&c, want);
        }
    }
}

static int broken_read(BIO *b, char *p, int size) {
    (void)p; (void)size;
    BIO_clear_retry_flags(b);
    errno = ECONNRESET;
    return -1;
}

static long broken_ctrl(BIO *b, int cmd, long size, void *p) {
    (void)b; (void)cmd; (void)size; (void)p;
    return 0;
}

static void failures(int version) {
    text ok = found("iPhone", 0);
    conn c = opened(version); // record that fails authentication, after half a reply
    say(&c, ok.p, 20);
    CHECK(BIO_write(SSL_get_wbio(c.l.server), "\x17\x03\x03\x00\x20" "0123456789abcdef"
                    "0123456789abcdef", 37) == 37);
    CHECK(settle() == AA_TLS_DISCOVER_TLS_ERROR && d.tls_error);
    dead(&c, AA_TLS_DISCOVER_TLS_ERROR);

    c = opened(version);
    BIO_METHOD *method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "broken");
    CHECK(method && BIO_meth_set_read(method, broken_read) &&
          BIO_meth_set_ctrl(method, broken_ctrl));
    BIO *broken = BIO_new(method);
    CHECK(broken);
    BIO_set_init(broken, 1);
    SSL_set0_rbio(c.l.client, broken);
    CHECK(is(AA_TLS_DISCOVER_TRANSPORT) && d.system_error == ECONNRESET && !d.tls_error);
    dead(&c, AA_TLS_DISCOVER_TRANSPORT);
    BIO_meth_free(method);

    c = opened(version); // stale state from elsewhere does not end a healthy wait
    ERR_raise(ERR_LIB_SSL, SSL_R_UNEXPECTED_EOF_WHILE_READING);
    errno = ECONNRESET;
    CHECK(is(AA_TLS_DISCOVER_WANT_READ));
    say(&c, ok.p, ok.size);
    CHECK(settle() == AA_TLS_DISCOVER_DISCOVERED);
    discovered(&c, "iPhone");
}

// Giving up at any point, also when the whole reply has arrived but was not read.
static void given_up(int version) {
    text ok = found("iPhone", 0);
    for (size_t cut = 0; cut <= ok.size; ++cut) for (int late = 0; late < 2; ++late) {
        conn c = opened(version);
        size_t first = cut < ok.size ? cut : 0;
        say(&c, ok.p, first);
        if (cut < ok.size) CHECK(settle() == AA_TLS_DISCOVER_WANT_READ);
        say(&c, ok.p + first, ok.size - first);
        int before = reads;
        aa_tls_discover_status want = late ? AA_TLS_DISCOVER_TIMEOUT : AA_TLS_DISCOVER_CANCELLED;
        CHECK((late ? aa_tls_discover_timeout(&d) : aa_tls_discover_cancel(&d)) == want);
        CHECK(reads == before && BIO_ctrl_pending(SSL_get_rbio(c.l.client)));
        dead(&c, want); // so no later request can read the late reply
    }
    // A peer that always has more to say gives control back after every read.
    conn c = opened(version);
    say(&c, ok.p, 17);
    for (int i = 0; i < 50; ++i) say(&c, "a", 1);
    for (int i = 0; i < 20; ++i) CHECK(is(AA_TLS_DISCOVER_MORE));
    CHECK(aa_tls_discover_timeout(&d) == AA_TLS_DISCOVER_TIMEOUT);
    dead(&c, AA_TLS_DISCOVER_TIMEOUT);
}

static int zeroed(void) {
    static const aa_tls_discover zero;
    return !memcmp(&d, &zero, sizeof zero);
}

// start must fail, read nothing and leave n failed.
static void cannot_start(SSL *ssl, const char *peer, const char *host) {
    int before = reads;
    memset(&d, 0xff, sizeof d);
    CHECK(!aa_tls_discover_start(&d, &n, ssl, peer, host, NULL, NULL) && zeroed());
    CHECK(n.state == AA_FAILED && nameless() && !ERR_peek_error());
    CHECK(is(AA_TLS_DISCOVER_INVALID) && reads == before);
    CHECK(aa_tls_discover_cancel(&d) == AA_TLS_DISCOVER_INVALID);
    CHECK(aa_tls_discover_timeout(&d) == AA_TLS_DISCOVER_INVALID);
}

static void arguments(int version) {
    enum { NO_SSL, SERVER, NO_PEER, OTHER_PEER, NO_HOST, BAD_HOST, CLOSED, UNVERIFIED,
           NO_STATE, BUSY, UNREAD, CASES };
    for (int i = 0; i < CASES; ++i) {
        conn c = start(version, WIRE);
        SSL *ssl = c.l.client;
        aa_negotiation_init(&n);
        if (i == CLOSED) SSL_set_shutdown(ssl, SSL_RECEIVED_SHUTDOWN);
        if (i == UNVERIFIED) SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
        if (i == BUSY) n.state = AA_DISCOVERED;
        if (i == UNREAD) { // rest of an earlier reply
            char byte;
            say(&c, "xy", 2);
            CHECK(SSL_read(ssl, &byte, 1) == 1 && SSL_pending(ssl) == 1);
        }
        if (i == NO_STATE) {
            CHECK(!aa_tls_discover_start(NULL, &n, ssl, PEER, HOST, NULL, NULL) &&
                  n.state == AA_FAILED);
        } else {
            cannot_start(i == NO_SSL ? NULL : i == SERVER ? c.l.server : ssl,
                         i == NO_PEER ? NULL : i == OTHER_PEER ? "other.test" : PEER,
                         i == NO_HOST ? NULL : i == BAD_HOST ? "a\r\nb" : HOST);
        }
        CHECK(!BIO_ctrl_pending(SSL_get_rbio(c.l.server)));
        finish(c.l);
        ERR_clear_error();
    }
    conn c = start(version, WIRE);
    CHECK(!aa_tls_discover_start(&d, NULL, c.l.client, PEER, HOST, NULL, NULL) && zeroed());
    CHECK(!BIO_ctrl_pending(SSL_get_rbio(c.l.server)));
    CHECK(aa_tls_discover_read(NULL) == AA_TLS_DISCOVER_INVALID);
    CHECK(aa_tls_discover_cancel(NULL) == AA_TLS_DISCOVER_INVALID);
    CHECK(aa_tls_discover_timeout(NULL) == AA_TLS_DISCOVER_INVALID);
    finish(c.l);
}

// Two connections to the same certificate. Only the asked one can answer.
static void switched(int version) {
    text ok = found("iPhone", 0);
    enum { OTHER_SSL, OTHER_TRANSPORT, CASES };
    for (int i = 0; i < CASES; ++i) {
        conn a = opened(version), b = start(version, WIRE);
        CHECK(a.s.id != b.s.id && !memcmp(a.s.peer_key, b.s.peer_key, 32));
        say(&b, ok.p, ok.size);
        size_t waiting = BIO_ctrl_pending(SSL_get_rbio(b.l.client));
        CHECK(is(AA_TLS_DISCOVER_WANT_READ)); // what B says is not seen on A
        CHECK(aa_receive(&n, &a.s, NULL, 0) == AA_DISCOVERING);
        if (i == OTHER_SSL) {
            int before = reads;
            d.ssl = b.l.client;
            CHECK(is(AA_TLS_DISCOVER_MISMATCH) && reads == before);
            CHECK(BIO_ctrl_pending(SSL_get_rbio(b.l.client)) == waiting);
            dead(&b, AA_TLS_DISCOVER_MISMATCH);
            finish(a.l);
        } else { // B's records under A's SSL do not decrypt
            BIO *other = SSL_get_rbio(b.l.client);
            CHECK(BIO_up_ref(other));
            SSL_set0_rbio(a.l.client, other);
            CHECK(is(AA_TLS_DISCOVER_TLS_ERROR) && d.tls_error);
            dead(&a, AA_TLS_DISCOVER_TLS_ERROR);
            finish(b.l);
        }
    }
    // Both asked, each with its own state: the answers do not cross.
    conn a = opened(version);
    static aa_negotiation m;
    aa_tls_discover e;
    conn b = start(version, WIRE);
    aa_negotiation_init(&m);
    CHECK(aa_tls_discover_start(&e, &m, b.l.client, PEER, HOST, NULL, NULL));
    text bob = found("Bob", 0);
    say(&b, bob.p, bob.size);
    CHECK(is(AA_TLS_DISCOVER_WANT_READ));
    CHECK(aa_tls_discover_read(&e) == AA_TLS_DISCOVER_DISCOVERED && !strcmp(m.receiver_name, "Bob"));
    say(&a, ok.p, ok.size);
    CHECK(settle() == AA_TLS_DISCOVER_DISCOVERED);
    discovered(&a, "iPhone");
    finish(b.l);
}

// The connection changes during the wait, half way through the reply.
static void changed(int version) {
    text ok = found("iPhone", 0);
    enum { REPLACED, CLEARED, UNVERIFIED, SHUT, ABORTED, CASES };
    for (int i = 0; i < CASES; ++i) {
        conn c = opened(version);
        say(&c, ok.p, 20);
        CHECK(settle() == AA_TLS_DISCOVER_WANT_READ);
        if (i == REPLACED || i == CLEARED)
            CHECK(SSL_clear(c.l.client) && SSL_set_session(c.l.client, NULL));
        if (i == REPLACED) { // new valid handshake in the same SSL, same certificate
            uint64_t old = c.s.id;
            CHECK(SSL_clear(c.l.server) && SSL_set_session(c.l.server, NULL));
            CHECK(handshake(c.l));
            attach(&c, WIRE);
            CHECK(c.s.id != old);
        }
        if (i == UNVERIFIED) SSL_set_verify(c.l.client, SSL_VERIFY_NONE, NULL);
        if (i == SHUT) SSL_shutdown(c.l.client);
        if (i == ABORTED) aa_abort(&n);
        if (i != CLEARED) say(&c, ok.p + 20, ok.size - 20);
        int before = reads;
        CHECK(is(AA_TLS_DISCOVER_MISMATCH) && reads == before);
        dead(&c, AA_TLS_DISCOVER_MISMATCH);
    }
}

// A name proves nothing, whatever it says.
static void names(int version) {
    // Claiming the expected identity does not help a peer without its certificate.
    identity wrong = make(&ca, PEER, "DNS:other.test", "serverAuth", -3600, 3600);
    setup s = base(version);
    s.server = &wrong;
    conn c = {.l = establish(&s)};
    text claim = found(PEER, 0);
    say(&c, claim.p, claim.size);
    size_t waiting = BIO_ctrl_pending(SSL_get_rbio(c.l.client));
    aa_negotiation_init(&n);
    cannot_start(c.l.client, PEER, HOST);
    CHECK(waiting && BIO_ctrl_pending(SSL_get_rbio(c.l.client)) == waiting);
    finish(c.l);
    X509_free(wrong.cert);
    EVP_PKEY_free(wrong.key);

    // The verified peer may call itself anything. The identity stays the certificate's.
    static const char *const all[] = {PEER, "other.test", "Apple"};
    for (size_t i = 0; i < 3; ++i) {
        c = opened(version);
        text t = found(all[i], 0);
        say(&c, t.p, t.size);
        CHECK(settle() == AA_TLS_DISCOVER_DISCOVERED);
        CHECK(refused(c.l.client, "other.test", HOST) && refused(c.l.client, "Apple", HOST));
        // The same name under another key cannot take the next step.
        static aa_negotiation saved;
        saved = n;
        aa_session imposter = c.s;
        imposter.peer_key[0] ^= 1;
        CHECK(!ask(&imposter));
        n = saved;
        discovered(&c, all[i]);
    }
}

// Write waits on a transport with little room.
enum { DRAIN, GIVE_UP, CHANGE, REENTER };
typedef struct { conn *c; int what, calls; } waiting_;

static int wait_(void *ctx, int writable) {
    waiting_ *w = ctx;
    CHECK(writable);
    ++w->calls;
    receive(w->c->l.server);
    if (w->calls < 3 || w->what == DRAIN) return 0;
    if (w->what == CHANGE) SSL_set_verify(w->c->l.client, SSL_VERIFY_NONE, NULL);
    // Not open yet, so the caller's only way out is the return value.
    if (w->what == REENTER) CHECK(aa_tls_discover_read(&d) == AA_TLS_DISCOVER_INVALID &&
                                  aa_tls_discover_cancel(&d) == AA_TLS_DISCOVER_INVALID);
    return w->what == GIVE_UP;
}

static void writes(int version) {
    text ok = found("iPhone", 0);
    for (int what = DRAIN; what <= REENTER; ++what) {
        conn c = start(version, 32);
        waiting_ w = {&c, what, 0};
        aa_negotiation_init(&n);
        received = 0;
        int before = reads;
        int r = aa_tls_discover_start(&d, &n, c.l.client, PEER, HOST, wait_, &w);
        CHECK(reads == before && w.calls >= 3);
        if (what == DRAIN || what == REENTER) {
            CHECK(r);
            requested(&c); // whole, and only once
            say(&c, ok.p, ok.size);
            CHECK(settle() == AA_TLS_DISCOVER_DISCOVERED);
            discovered(&c, "iPhone");
        } else {
            CHECK(!r && zeroed() && !received);
            say(&c, ok.p, ok.size); // an answer to the partial request stays unread
            dead(&c, AA_TLS_DISCOVER_INVALID);
        }
    }
    conn c = start(version, 32); // no wait callback
    aa_negotiation_init(&n);
    cannot_start(c.l.client, PEER, HOST);
    dead(&c, AA_TLS_DISCOVER_INVALID);
}

// Writes the server's next records one byte at a time, with a read before each.
static void drip(conn *c, void (*speak)(const conn *)) {
    BIO *far = SSL_get_wbio(c->l.server), *wire = BIO_new(BIO_s_mem());
    CHECK(wire && BIO_up_ref(far) && BIO_up_ref(far));
    SSL_set0_wbio(c->l.server, wire); // drops one reference
    speak(c);
    char *bytes;
    long size = BIO_get_mem_data(wire, &bytes);
    CHECK(size > 0);
    for (long i = 0; i < size; ++i) {
        CHECK(is(AA_TLS_DISCOVER_WANT_READ));
        CHECK(BIO_write(far, bytes + i, 1) == 1);
    }
    SSL_set0_wbio(c->l.server, far);
}

static void answer(const conn *c) {
    text ok = found("iPhone", 0);
    say(c, ok.p, ok.size);
}

static void ticket_and_answer(const conn *c) {
    CHECK(SSL_new_session_ticket(c->l.server) && SSL_do_handshake(c->l.server) == 1);
    answer(c);
}

static void key_update_and_answer(const conn *c) {
    CHECK(SSL_key_update(c->l.server, SSL_KEY_UPDATE_REQUESTED));
    answer(c);
}

static void dripped(int version) {
    void (*const all[])(const conn *) = {answer, ticket_and_answer, key_update_and_answer};
    for (int i = 0; i < (version == TLS1_3_VERSION ? 3 : 1); ++i) {
        conn c = opened(version);
        drip(&c, all[i]);
        CHECK(settle() == AA_TLS_DISCOVER_DISCOVERED);
        discovered(&c, "iPhone");
    }
}

// A post-handshake certificate request must be answered inside SSL_read. With a full
// outgoing transport it cannot, and the connection is given up although a reply follows.
static void late_request(void) {
    for (int full = 0; full < 2; ++full) {
        answer_late_auth = 1;
        conn c = opened(TLS1_3_VERSION);
        answer_late_auth = 0;
        static char fill[WIRE];
        if (full) CHECK(BIO_write(SSL_get_wbio(c.l.client), fill, WIRE) == WIRE);
        SSL_set_verify(c.l.server, SSL_VERIFY_PEER, NULL);
        CHECK(SSL_verify_client_post_handshake(c.l.server) && SSL_do_handshake(c.l.server) == 1);
        answer(&c);
        if (full) {
            CHECK(is(AA_TLS_DISCOVER_TLS_ERROR) && !d.tls_error);
            dead(&c, AA_TLS_DISCOVER_TLS_ERROR);
        } else {
            CHECK(settle() == AA_TLS_DISCOVER_DISCOVERED);
            discovered(&c, "iPhone");
        }
        ERR_clear_error();
    }
}

int main(void) {
    // Ignore any openssl.cnf on the host.
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca = make(NULL, "AirAlpha test CA", NULL, NULL, -3600, 3600);
    good = make(&ca, "one", "DNS:" PEER, "serverAuth", -3600, 3600);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        puts(v == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
        replies(v);   puts("  whole and split replies, bad replies");
        writes(v);    puts("  request written in pieces, given up or changed during the write");
        dripped(v);   puts("  records arriving byte by byte, with TLS 1.3 tickets and key update");
        endings(v);   puts("  close_notify and truncation at every byte");
        failures(v);  puts("  transport and TLS errors");
        given_up(v);  puts("  timeout and cancel at every byte, late reply unusable");
        arguments(v); puts("  bad arguments and connections");
        switched(v);  puts("  other connection with the same certificate");
        changed(v);   puts("  connection changed during the wait");
        names(v);     puts("  names are never an identity");
    }
    late_request();
    puts("  late certificate request, given up when the transport is full");
    identity all[] = {ca, good};
    for (size_t i = 0; i < 2; ++i) { X509_free(all[i].cert); EVP_PKEY_free(all[i].key); }
    return 0;
}
