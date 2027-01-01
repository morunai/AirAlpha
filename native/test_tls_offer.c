// /Ask and its replies through aa_tls_offer and the real project modules, over OpenSSL
// connections on in-memory BIO pairs. No sockets, files or trust stores.
// Run by test_tls_offer.py.
// Certificates and handshakes come from test_tls_session.c, whose main is unused.
#define main tls_session_main
#include "test_tls_session.c"
#undef main
#include "tls_offer.h"
#include "tls_photo.h"
#include <errno.h>

#define YES "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
#define CHUNKED "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
#define NO "HTTP/1.1 406 No\r\nContent-Length: 2\r\n\r\nno"

enum { JPEG = 1000, WIRE = 65536 };
static uint8_t jpeg[JPEG], out[AA_ASK_MAX], got[WIRE];
static aa_photo_transfer t;
static aa_tls_offer o;
static aa_negotiation neg;
static size_t room = WIRE; // what a client can write before its peer must read
static const aa_snapshot none;
static aa_snapshot shot;
static const aa_offer plain_offer = {
    .sender_name = "A6700", .sender_model = "ILCE-6700",
    .bundle_id = "org.example.sender", .sender_id = "0123456789ab",
    .transfer_id = "01234567-89ab-4def-8123-456789ABCDEF"};
static int reads; // transport reads made by clients
static int answer_late_auth;

typedef struct { link_ l; aa_session s; aa_tls_writer w; } conn;

static long count(BIO *b, int op, const char *p, size_t n, int i, long l, int ret, size_t *done) {
    (void)b; (void)p; (void)n; (void)i; (void)l; (void)done;
    if (op == BIO_CB_READ) ++reads;
    return ret;
}

// Takes TLS 1.3 tickets, then gives both ends an empty pair.
static void attach(conn *c) {
    unsigned char byte;
    CHECK(SSL_read(c->l.client, &byte, 1) <= 0);
    ERR_clear_error();
    CHECK(!BIO_ctrl_pending(SSL_get_rbio(c->l.client)) &&
          !BIO_ctrl_pending(SSL_get_rbio(c->l.server)));
    BIO *a, *b;
    CHECK(BIO_new_bio_pair(&a, room, &b, WIRE));
    BIO_set_callback_ex(a, count);
    SSL_set_bio(c->l.client, a, a);
    SSL_set_bio(c->l.server, b, b);
    CHECK(aa_tls_session(c->l.client, PEER, HOST, &c->s));
    CHECK(aa_tls_writer_init(&c->w, c->l.client, PEER, &c->s));
}

static conn start(int version) {
    setup s = base(version);
    conn c = {.l = prepare(&s)};
    SSL_set_post_handshake_auth(c.l.client, answer_late_auth);
    CHECK(handshake(c.l));
    attach(&c);
    return c;
}

// Everything decrypted so far on one side, into got.
static size_t receive(SSL *ssl) {
    size_t total = 0, n;
    while (SSL_read_ex(ssl, got + total, sizeof got - total, &n) == 1) total += n;
    CHECK(SSL_get_error(ssl, 0) == SSL_ERROR_WANT_READ);
    ERR_clear_error();
    return total;
}

static void say(const conn *c, const char *p, size_t n) {
    if (n) CHECK(SSL_write(c->l.server, p, (int)n) == (int)n);
}

// Leaves neg discovered on c, t unused and both directions empty.
static void discovered(conn *c) {
    static const char found[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
        "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
        "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
        "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";
    aa_negotiation_init(&neg);
    size_t size = aa_discover(&neg, &c->s, out, sizeof out);
    CHECK(size && !aa_tls_write(&c->w, out, size) && receive(c->l.server) == size);
    say(c, found, sizeof found - 1);
    size = receive(c->l.client);
    CHECK(aa_receive(&neg, &c->s, got, size) == AA_DISCOVERED);

    shot = (aa_snapshot){jpeg, JPEG, aa_body_size("DSC01234.JPG", JPEG), "DSC01234.JPG"};
    memset(&t, 0, sizeof t);
}

// Leaves t waiting for the answer to an /Ask that the peer of c has received.
static void ask(conn *c) {
    discovered(c);
    size_t size = aa_photo_transfer_ask(&t, &neg, &c->s, &shot, &plain_offer, out, sizeof out);
    CHECK(size && !aa_tls_write(&c->w, out, size));
    CHECK(receive(c->l.server) == size && !memcmp(got, out, size));
}

static conn opened(int version) {
    conn c = start(version);
    ask(&c);
    CHECK(aa_tls_offer_open(&o, &t, c.l.client, PEER, HOST));
    return c;
}

static int is(aa_tls_offer_status status) {
    aa_tls_offer_status r = aa_tls_offer_read(&o);
    if (r == status && o.status == status && !ERR_peek_error()) return 1;
    fprintf(stderr, "status %d, expected %d\n", r, status);
    return 0;
}

static aa_tls_offer_status settle(void) {
    aa_tls_offer_status r;
    while ((r = aa_tls_offer_read(&o)) == AA_TLS_OFFER_MORE) {}
    return r;
}

static int silent(const conn *c) { return !BIO_ctrl_pending(SSL_get_rbio(c->l.server)); }

// Consent reached the send, and only once.
static void accepted(conn *c) {
    int before = reads;
    CHECK(is(AA_TLS_OFFER_ACCEPTED) && reads == before); // final, and lets go of ssl
    CHECK(aa_tls_offer_cancel(&o) == AA_TLS_OFFER_ACCEPTED);
    CHECK(aa_tls_photo_send(&t, &c->w, NULL, NULL) == AA_PB_OK);
    CHECK(receive(c->l.server) > JPEG && !memcmp(got, "POST /Upload ", 13));
    say(c, YES, strlen(YES));
    CHECK(aa_reply_receive(&t.reply, &c->s, got, receive(c->l.client)) ==
          AA_REPLY_ACKNOWLEDGED);
    CHECK(aa_tls_photo_send(&t, &c->w, NULL, NULL) == AA_PB_ARGUMENT && silent(c));
    finish(c->l);
}

// Final without consent: nothing sent, nothing more read, connection unusable.
static void dead(conn *c, aa_tls_offer_status status) {
    int before = reads;
    CHECK(is(status) && aa_tls_offer_cancel(&o) == status && reads == before);
    CHECK(!t.held.data && t.negotiation.state == AA_FAILED);
    CHECK(aa_photo_transfer_receive(&t, &c->s, (const uint8_t *)YES, strlen(YES)) == AA_FAILED);
    CHECK(aa_tls_photo_send(&t, &c->w, NULL, NULL) == AA_PB_ARGUMENT);
    CHECK(refused(c->l.client, PEER, HOST));
    size_t sent = BIO_ctrl_pending(SSL_get_rbio(c->l.server));
    SSL_shutdown(c->l.client);
    CHECK(aa_tls_write(&c->w, jpeg, 1) && BIO_ctrl_pending(SSL_get_rbio(c->l.server)) == sent);
    finish(c->l);
    ERR_clear_error();
}

static void replies(int version) {
    static const struct { const char *text; aa_tls_offer_status status; } all[] = {
        {YES, AA_TLS_OFFER_ACCEPTED}, {CHUNKED, AA_TLS_OFFER_ACCEPTED},
        {"HTTP/1.1 100 Continue\r\n\r\n" YES, AA_TLS_OFFER_ACCEPTED},
        {NO, AA_TLS_OFFER_REFUSED}, {YES "x", AA_TLS_OFFER_BAD_REPLY},
        {"junk\n", AA_TLS_OFFER_BAD_REPLY},
        {"HTTP/1.1 200 OK\r\n\r\n", AA_TLS_OFFER_BAD_REPLY}}; // ends only with the connection
    for (size_t i = 0; i < sizeof all / sizeof *all; ++i) {
        // One record, or one record per byte arriving while the caller waits.
        for (int split = 0; split < 2; ++split) {
            conn c = opened(version);
            size_t size = strlen(all[i].text), at = 0;
            aa_tls_offer_status r = AA_TLS_OFFER_WANT_READ;
            CHECK(is(AA_TLS_OFFER_WANT_READ) && is(AA_TLS_OFFER_WANT_READ));
            while (at < size && r == AA_TLS_OFFER_WANT_READ) {
                size_t n = split ? 1 : size;
                say(&c, all[i].text + at, n);
                at += n;
                r = settle();
            }
            if (split && i == 4) { // the accept is complete before the surplus arrives
                CHECK(r == AA_TLS_OFFER_ACCEPTED);
                finish(c.l);
                continue;
            }
            CHECK(r == all[i].status);
            if (i == 3) CHECK(t.negotiation.http_status == 406);
            if (r == AA_TLS_OFFER_ACCEPTED) accepted(&c);
            else dead(&c, r);
        }
    }

    // Reply that exactly fills the read buffer, with and without a surplus byte
    // behind it in the same record.
    for (int surplus = 0; surplus < 2; ++surplus) {
        static char big[4097];
        int head = snprintf(big, sizeof big, "HTTP/1.1 200 OK\r\n");
        while (head < 4096 - 300) {
            memcpy(big + head, "A: ", 3);
            memset(big + head + 3, 'a', 195);
            memcpy(big + head + 198, "\r\n", 2);
            head += 200;
        }
        const char end[] = "\r\nContent-Length: 0\r\n\r\nx";
        memcpy(big + head, "A: ", 3);
        memset(big + head + 3, 'a', (size_t)(4097 - 24 - head - 3));
        memcpy(big + 4097 - 24, end, 24);
        conn c = opened(version);
        say(&c, big, 4096 + (size_t)surplus);
        CHECK(is(surplus ? AA_TLS_OFFER_BAD_REPLY : AA_TLS_OFFER_ACCEPTED));
        if (surplus) dead(&c, AA_TLS_OFFER_BAD_REPLY);
        else accepted(&c);
    }
}

// Close or truncation after every proper prefix of an accept never gives consent.
static void endings(int version) {
    static const char *const all[] = {YES, CHUNKED};
    for (size_t i = 0; i < 2; ++i) for (size_t cut = 0; cut < strlen(all[i]); ++cut)
        for (int notify = 0; notify < 2; ++notify) {
            conn c = opened(version);
            say(&c, all[i], cut);
            if (notify) SSL_shutdown(c.l.server);
            CHECK(BIO_shutdown_wr(SSL_get_wbio(c.l.server)));
            aa_tls_offer_status want = notify ? AA_TLS_OFFER_CLOSED : AA_TLS_OFFER_TLS_ERROR;
            CHECK(settle() == want && (o.tls_error == 0) == notify && !o.system_error);
            dead(&c, want);
        }
}

static int broken_read(BIO *b, char *p, int n) {
    (void)p; (void)n;
    BIO_clear_retry_flags(b);
    errno = ECONNRESET;
    return -1;
}

static long broken_ctrl(BIO *b, int cmd, long n, void *p) {
    (void)b; (void)cmd; (void)n; (void)p;
    return 0;
}

static void failures(int version) {
    conn c = opened(version); // record that fails authentication, after half a reply
    say(&c, YES, 20);
    CHECK(BIO_write(SSL_get_wbio(c.l.server), "\x17\x03\x03\x00\x20" "0123456789abcdef"
                    "0123456789abcdef", 37) == 37);
    CHECK(settle() == AA_TLS_OFFER_TLS_ERROR && o.tls_error);
    dead(&c, AA_TLS_OFFER_TLS_ERROR);

    c = opened(version);
    BIO_METHOD *method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "broken");
    CHECK(method && BIO_meth_set_read(method, broken_read) &&
          BIO_meth_set_ctrl(method, broken_ctrl));
    BIO *broken = BIO_new(method);
    CHECK(broken);
    BIO_set_init(broken, 1);
    SSL_set0_rbio(c.l.client, broken);
    CHECK(is(AA_TLS_OFFER_TRANSPORT) && o.system_error == ECONNRESET && !o.tls_error);
    dead(&c, AA_TLS_OFFER_TRANSPORT);
    BIO_meth_free(method);

    c = opened(version); // stale state from elsewhere does not end a healthy wait
    ERR_raise(ERR_LIB_SSL, SSL_R_UNEXPECTED_EOF_WHILE_READING);
    errno = ECONNRESET;
    CHECK(is(AA_TLS_OFFER_WANT_READ));
    say(&c, YES, strlen(YES));
    CHECK(settle() == AA_TLS_OFFER_ACCEPTED);
    accepted(&c);
}

// Deadline at any point, also when the accept has arrived but was not read.
static void cancelled(int version) {
    size_t size = strlen(YES);
    for (size_t cut = 0; cut <= size; ++cut) {
        conn c = opened(version);
        if (cut < size) {
            say(&c, YES, cut);
            CHECK(settle() == AA_TLS_OFFER_WANT_READ);
        }
        say(&c, cut < size ? &YES[cut] : YES, cut < size ? size - cut : size);
        int before = reads;
        CHECK(aa_tls_offer_cancel(&o) == AA_TLS_OFFER_CANCELLED && reads == before);
        CHECK(BIO_ctrl_pending(SSL_get_rbio(c.l.client)));
        dead(&c, AA_TLS_OFFER_CANCELLED); // so no later ask can read the late accept
    }
    // A peer that always has more to say gives control back after every read.
    conn c = opened(version);
    say(&c, "HTTP/1.1 200 OK\r\n", 17);
    for (int i = 0; i < 50; ++i) say(&c, "a", 1);
    for (int i = 0; i < 20; ++i) CHECK(is(AA_TLS_OFFER_MORE));
    CHECK(aa_tls_offer_cancel(&o) == AA_TLS_OFFER_CANCELLED);
    dead(&c, AA_TLS_OFFER_CANCELLED);
}

static int zeroed(void) {
    static const aa_tls_offer zero;
    return !memcmp(&o, &zero, sizeof zero);
}

// open must fail, read nothing and use up t.
static void cannot_open(SSL *ssl, const char *peer, const char *host) {
    int before = reads;
    memset(&o, 0xff, sizeof o);
    CHECK(!aa_tls_offer_open(&o, &t, ssl, peer, host) && zeroed());
    CHECK(!t.held.data && t.negotiation.state == AA_FAILED);
    CHECK(is(AA_TLS_OFFER_INVALID) && aa_tls_offer_cancel(&o) == AA_TLS_OFFER_INVALID);
    CHECK(reads == before);
}

static void binding(int version) {
    // Same certificate, other connection, with an accept waiting on it.
    conn a = start(version), b = start(version);
    CHECK(a.s.id != b.s.id && !memcmp(a.s.peer_key, b.s.peer_key, 32));
    ask(&a);
    say(&b, YES, strlen(YES));
    cannot_open(b.l.client, PEER, HOST);
    say(&a, YES, strlen(YES));
    cannot_open(a.l.client, PEER, HOST); // the right connection comes too late
    CHECK(aa_tls_photo_send(&t, &a.w, NULL, NULL) == AA_PB_ARGUMENT);
    CHECK(aa_tls_photo_send(&t, &b.w, NULL, NULL) == AA_PB_ARGUMENT);
    CHECK(silent(&a) && silent(&b));
    CHECK(receive(b.l.client) == strlen(YES)); // b was left alone and still works
    ask(&b);
    CHECK(aa_tls_offer_open(&o, &t, b.l.client, PEER, HOST));
    say(&b, YES, strlen(YES));
    CHECK(settle() == AA_TLS_OFFER_ACCEPTED);
    accepted(&b);
    finish(a.l);

    // Consent from A is no use on B.
    a = opened(version);
    b = start(version);
    say(&a, YES, strlen(YES));
    CHECK(settle() == AA_TLS_OFFER_ACCEPTED);
    CHECK(aa_tls_photo_send(&t, &b.w, NULL, NULL) == AA_PB_CONSENT && silent(&a) && silent(&b));
    finish(a.l);
    finish(b.l);

    // Bad arguments and an unacceptable connection.
    enum { NO_SSL, SERVER, NO_PEER, OTHER_PEER, NO_HOST, CLOSED, UNVERIFIED, NO_OFFER, CASES };
    for (int i = 0; i < CASES; ++i) {
        a = start(version);
        ask(&a);
        SSL *ssl = a.l.client;
        if (i == CLOSED) SSL_shutdown(ssl);
        if (i == UNVERIFIED) SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
        if (i == NO_OFFER) {
            CHECK(!aa_tls_offer_open(NULL, &t, ssl, PEER, HOST) && !t.held.data);
        } else {
            cannot_open(i == NO_SSL ? NULL : i == SERVER ? a.l.server : ssl,
                        i == NO_PEER ? NULL : i == OTHER_PEER ? "other.test" : PEER,
                        i == NO_HOST ? NULL : HOST);
        }
        finish(a.l);
        ERR_clear_error();
    }
    CHECK(aa_tls_offer_read(NULL) == AA_TLS_OFFER_INVALID);
    CHECK(aa_tls_offer_cancel(NULL) == AA_TLS_OFFER_INVALID);
    a = start(version);
    CHECK(!aa_tls_offer_open(&o, NULL, a.l.client, PEER, HOST) && zeroed());
    memset(&t, 0, sizeof t); // never asked
    cannot_open(a.l.client, PEER, HOST);
    finish(a.l);
}

// The connection changes during the wait, half way through an accept.
static void changed(int version) {
    enum { REPLACED, CLEARED, UNVERIFIED, SHUT, ABORTED, CASES };
    for (int i = 0; i < CASES; ++i) {
        conn c = opened(version);
        say(&c, YES, 20);
        CHECK(settle() == AA_TLS_OFFER_WANT_READ);
        if (i == REPLACED || i == CLEARED) {
            CHECK(SSL_clear(c.l.client) && SSL_set_session(c.l.client, NULL));
        }
        if (i == REPLACED) { // new valid handshake in the same SSL, same certificate
            uint64_t old = c.s.id;
            CHECK(SSL_clear(c.l.server) && SSL_set_session(c.l.server, NULL));
            CHECK(handshake(c.l));
            attach(&c);
            CHECK(c.s.id != old);
        }
        if (i == UNVERIFIED) SSL_set_verify(c.l.client, SSL_VERIFY_NONE, NULL);
        if (i == SHUT) SSL_shutdown(c.l.client);
        if (i == ABORTED) aa_photo_transfer_abort(&t);
        if (i != CLEARED) say(&c, &YES[20], strlen(YES) - 20);
        int before = reads;
        CHECK(is(AA_TLS_OFFER_MISMATCH) && reads == before);
        dead(&c, AA_TLS_OFFER_MISMATCH);
    }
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
        CHECK(is(AA_TLS_OFFER_WANT_READ));
        CHECK(BIO_write(far, bytes + i, 1) == 1);
    }
    SSL_set0_wbio(c->l.server, far);
}

static void yes(const conn *c) { say(c, YES, strlen(YES)); }

static void ticket_and_yes(const conn *c) {
    CHECK(SSL_new_session_ticket(c->l.server) && SSL_do_handshake(c->l.server) == 1);
    yes(c);
}

static void key_update_and_yes(const conn *c) {
    CHECK(SSL_key_update(c->l.server, SSL_KEY_UPDATE_REQUESTED));
    yes(c);
}

static void late_auth(const conn *c) {
    SSL_set_verify(c->l.server, SSL_VERIFY_PEER, NULL);
    CHECK(SSL_verify_client_post_handshake(c->l.server) && SSL_do_handshake(c->l.server) == 1);
    yes(c);
}

static void dripped(int version) {
    void (*const all[])(const conn *) = {yes, ticket_and_yes, key_update_and_yes};
    for (int i = 0; i < (version == TLS1_3_VERSION ? 3 : 1); ++i) {
        conn c = opened(version);
        drip(&c, all[i]);
        CHECK(settle() == AA_TLS_OFFER_ACCEPTED);
        accepted(&c);
    }
}

// A post-handshake certificate request must be answered inside SSL_read. The client
// has no certificate and says so. With a full outgoing transport it cannot, and the
// connection is given up although an accept follows.
static void late_request(void) {
    for (int full = 0; full < 2; ++full) {
        answer_late_auth = 1;
        conn c = opened(TLS1_3_VERSION);
        answer_late_auth = 0;
        static char fill[WIRE];
        if (full) CHECK(BIO_write(SSL_get_wbio(c.l.client), fill, WIRE) == WIRE);
        late_auth(&c);
        if (full) {
            CHECK(is(AA_TLS_OFFER_TLS_ERROR) && !o.tls_error);
            dead(&c, AA_TLS_OFFER_TLS_ERROR);
        } else {
            CHECK(settle() == AA_TLS_OFFER_ACCEPTED);
            CHECK(aa_tls_photo_send(&t, &c.w, NULL, NULL) == AA_PB_OK);
            finish(c.l);
        }
        ERR_clear_error();
    }
}

// ---- aa_tls_offer_start ----

enum { ICON = 6000 };
static uint8_t icon[ICON] = {0,0,0,12,'j','P',' ',' ',13,10,0x87,10};
static uint8_t request[AA_ASK_MAX + ICON], expected[AA_ASK_MAX + ICON], seen[AA_ASK_MAX + ICON];
static size_t seen_size;
static int waits;

static aa_offer with_icon(void) {
    aa_offer offer = plain_offer;
    offer.icon = icon;
    offer.icon_size = ICON;
    return offer;
}

static int start_on(SSL *ssl, aa_tls_wait wait, void *ctx) {
    aa_offer offer = with_icon();
    return aa_tls_offer_start(&o, &t, &neg, &shot, &offer, request, sizeof request,
                              ssl, PEER, HOST, wait, ctx);
}

// The request that start must send for the current neg, composed without TLS.
static size_t compose(const conn *c) {
    static aa_photo_transfer other;
    static aa_negotiation copy;
    aa_offer offer = with_icon();
    copy = neg;
    memset(&other, 0, sizeof other);
    size_t size = aa_photo_transfer_ask(&other, &copy, &c->s, &shot, &offer,
                                        expected, sizeof expected);
    CHECK(size > ICON);
    return size;
}

// No ask is open, and a later answer cannot make one.
static void nothing_started(void) {
    CHECK(zeroed() && neg.state == AA_FAILED);
    CHECK(!memcmp(&t.held, &none, sizeof none) && t.negotiation.state == AA_FAILED);
    CHECK(aa_tls_offer_read(&o) == AA_TLS_OFFER_INVALID && !ERR_peek_error());
}

// wait: lets the peer read, and the write goes on.
static int drain(void *server, int writable) {
    size_t n;
    CHECK(writable && ++waits < 10000);
    while (SSL_read_ex(server, seen + seen_size, sizeof seen - seen_size, &n) == 1)
        seen_size += n;
    ERR_clear_error();
    return 0;
}

static int give_up(void *server, int writable) {
    return waits == 5 ? -1 : drain(server, writable);
}

static int abort_ask(void *server, int writable) {
    aa_photo_transfer_abort(&t); // what a cancel button does
    return drain(server, writable);
}

static SSL *wait_client;
static int lose_trust(void *server, int writable) {
    SSL_set_verify(wait_client, SSL_VERIFY_NONE, NULL);
    return drain(server, writable);
}

static void started(int version) {
    conn c = start(version);
    discovered(&c);
    size_t size = compose(&c);
    int before = reads;
    CHECK(start_on(c.l.client, NULL, NULL) && reads == before && neg.state == AA_FAILED);
    CHECK(receive(c.l.server) == size && !memcmp(got, expected, size));
    memset(request, 0, sizeof request); // was scratch space only
    CHECK(is(AA_TLS_OFFER_WANT_READ));
    // The open ask survives a second start, which sends nothing.
    aa_tls_offer second;
    aa_offer offer = with_icon();
    CHECK(!aa_tls_offer_start(&second, &t, &neg, &shot, &offer, request, sizeof request,
                              c.l.client, PEER, HOST, NULL, NULL));
    CHECK(silent(&c) && is(AA_TLS_OFFER_WANT_READ));
    say(&c, YES, strlen(YES));
    CHECK(settle() == AA_TLS_OFFER_ACCEPTED);
    accepted(&c);

    c = start(version);
    discovered(&c);
    CHECK(start_on(c.l.client, NULL, NULL));
    say(&c, NO, strlen(NO));
    CHECK(settle() == AA_TLS_OFFER_REFUSED);
    dead(&c, AA_TLS_OFFER_REFUSED);
}

// Same certificate, other connection: not one byte, and nothing even composed.
static void switched(int version) {
    conn a = start(version), b = start(version);
    CHECK(a.s.id != b.s.id && !memcmp(a.s.peer_key, b.s.peer_key, 32));
    for (int with_wait = 0; with_wait < 2; ++with_wait) {
        discovered(&a);
        memset(request, 0xa5, sizeof request);
        uint64_t sent_a = BIO_number_written(SSL_get_wbio(a.l.client));
        uint64_t sent_b = BIO_number_written(SSL_get_wbio(b.l.client));
        say(&b, YES, strlen(YES));
        int before = reads;
        waits = 0;
        CHECK(!start_on(b.l.client, with_wait ? drain : NULL, b.l.server));
        nothing_started();
        CHECK(reads == before && !waits && silent(&a) && silent(&b));
        CHECK(BIO_number_written(SSL_get_wbio(a.l.client)) == sent_a);
        CHECK(BIO_number_written(SSL_get_wbio(b.l.client)) == sent_b);
        for (size_t i = 0; i < sizeof request; ++i) CHECK(request[i] == 0xa5);
        memset(&t, 0, sizeof t); // the right connection comes too late
        CHECK(!start_on(a.l.client, NULL, NULL) && silent(&a));
        nothing_started();
        CHECK(receive(b.l.client) == strlen(YES)); // b was left alone
    }
    discovered(&b); // and still works for an ask of its own
    CHECK(start_on(b.l.client, NULL, NULL) && receive(b.l.server) > ICON);
    say(&b, YES, strlen(YES));
    CHECK(settle() == AA_TLS_OFFER_ACCEPTED);
    accepted(&b);
    finish(a.l);

    a = start(version); // new handshake in the same SSL
    discovered(&a);
    CHECK(SSL_clear(a.l.client) && SSL_set_session(a.l.client, NULL));
    CHECK(SSL_clear(a.l.server) && SSL_set_session(a.l.server, NULL));
    CHECK(handshake(a.l));
    attach(&a);
    CHECK(!start_on(a.l.client, NULL, NULL) && silent(&a));
    nothing_started();
    finish(a.l);
}

static void cannot_start(int version) {
    enum { NO_OFFER, NO_TRANSFER, NO_NEGOTIATION, NO_SHOT, NO_DETAILS, BAD_DETAILS, NO_OUT,
           SMALL_OUT, NO_SSL, SERVER, NO_PEER, OTHER_PEER, NO_HOST, CLOSED, UNVERIFIED,
           UNREAD, NOT_DISCOVERED, CASES };
    for (int i = 0; i < CASES; ++i) {
        conn c = start(version);
        discovered(&c);
        SSL *ssl = c.l.client;
        aa_offer offer = with_icon();
        if (i == BAD_DETAILS) offer.sender_id = "x";
        if (i == CLOSED) SSL_shutdown(ssl);
        if (i == UNVERIFIED) SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
        if (i == NOT_DISCOVERED) aa_negotiation_init(&neg);
        if (i == UNREAD) {
            say(&c, YES, strlen(YES));
            CHECK(SSL_read(ssl, got, 1) == 1 && SSL_pending(ssl));
        }
        uint64_t sent = BIO_number_written(SSL_get_wbio(ssl));
        memset(&o, 0xff, sizeof o);
        CHECK(!aa_tls_offer_start(i == NO_OFFER ? NULL : &o, i == NO_TRANSFER ? NULL : &t,
                                  i == NO_NEGOTIATION ? NULL : &neg, i == NO_SHOT ? NULL : &shot,
                                  i == NO_DETAILS ? NULL : &offer, i == NO_OUT ? NULL : request,
                                  i == SMALL_OUT ? ICON : sizeof request,
                                  i == NO_SSL ? NULL : i == SERVER ? c.l.server : ssl,
                                  i == NO_PEER ? NULL : i == OTHER_PEER ? "other.test" : PEER,
                                  i == NO_HOST ? NULL : HOST, NULL, NULL));
        CHECK(BIO_number_written(SSL_get_wbio(ssl)) == sent);
        CHECK(!t.held.data && t.negotiation.state == AA_FAILED);
        CHECK(i == NO_OFFER || zeroed());
        CHECK(i == NO_NEGOTIATION || neg.state == AA_FAILED);
        CHECK(i == CLOSED || !SSL_get_shutdown(ssl)); // not touched
        finish(c.l);
        ERR_clear_error();
    }
}

// A transport that takes only part of the request.
static void blocked(int version) {
    static const aa_tls_wait all[] = {drain, NULL, give_up, abort_ask, lose_trust};
    for (size_t i = 0; i < sizeof all / sizeof *all; ++i) {
        conn c = start(version);
        discovered(&c);
        size_t size = compose(&c);
        room = 200;
        attach(&c);
        room = WIRE;
        wait_client = c.l.client;
        seen_size = 0;
        waits = 0;
        int ok = start_on(c.l.client, all[i], c.l.server);
        if (!i) {
            CHECK(ok && waits > 10);
            drain(c.l.server, 1);
            CHECK(seen_size == size && !memcmp(seen, expected, size));
            CHECK(is(AA_TLS_OFFER_WANT_READ));
            say(&c, YES, strlen(YES));
            CHECK(settle() == AA_TLS_OFFER_ACCEPTED);
        } else {
            CHECK(!ok);
            nothing_started();
            CHECK(!all[i] == !waits);
            // Given up for good: a late accept is never read and nothing more is sent.
            CHECK(SSL_get_shutdown(c.l.client) == (SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN));
            CHECK(refused(c.l.client, PEER, HOST));
            uint64_t sent = BIO_number_written(SSL_get_wbio(c.l.client));
            SSL_shutdown(c.l.client);
            memset(&t, 0, sizeof t);
            CHECK(!start_on(c.l.client, drain, c.l.server));
            CHECK(BIO_number_written(SSL_get_wbio(c.l.client)) == sent);
        }
        finish(c.l);
        ERR_clear_error();
    }
}

int main(void) {
    // Ignore any openssl.cnf on the host.
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    for (size_t i = 0; i < JPEG; ++i) jpeg[i] = (uint8_t)(i * 31);
    jpeg[0] = 0xff; jpeg[1] = 0xd8;
    ca = make(NULL, "AirAlpha test CA", NULL, NULL, -3600, 3600);
    good = make(&ca, "one", "DNS:" PEER, "serverAuth", -3600, 3600);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        puts(v == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
        replies(v);   puts("  whole and split replies, upload only after accept");
        dripped(v);   puts("  records arriving byte by byte, with TLS 1.3 tickets and key update");
        endings(v);   puts("  close_notify and truncation at every byte");
        failures(v);  puts("  transport and TLS errors");
        cancelled(v); puts("  cancel at every byte, late accept unusable");
        binding(v);   puts("  other session with the same certificate, bad arguments");
        changed(v);   puts("  connection changed during the wait");
        started(v);   puts("  start sends the exact /Ask with preview, then reads the reply");
        switched(v);  puts("  start on a switched connection sends 0 bytes");
        cannot_start(v); puts("  start with bad arguments sends 0 bytes");
        blocked(v);   puts("  start waits for a full transport, cancels on failure");
    }
    late_request();
    puts("  late certificate request, given up when the transport is full");
    identity all[] = {ca, good};
    for (size_t i = 0; i < 2; ++i) { X509_free(all[i].cert); EVP_PKEY_free(all[i].key); }
    return 0;
}
