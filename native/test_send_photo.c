// aa_send_photo against a scripted receiver. Each connection is one in-memory BIO pair,
// and the receiver acts only inside the sender's wait callback, as in a single thread
// with a poll loop. No sockets or trust stores. The only files are the JPEGs in argv[1]
// and argv[3], the second a large one, and the accepted requests, written to the
// directory in argv[2].
// Run by test_send_photo.py, which decodes them.
// Certificates and contexts come from test_tls_session.c, whose main is unused.
#define main tls_session_main
#include "test_tls_session.c"
#undef main
#include "send_photo.h"
#include "verified_source.h"

#define OK200 "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
#define NO406 "HTTP/1.1 406 No\r\nContent-Length: 2\r\n\r\nno"
#define NO413 "HTTP/1.1 413 Large\r\nContent-Length: 0\r\n\r\n"
#define NO500 "HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n"

// The client can put only NARROW bytes in the pair before the peer must read.
// Or HUGE_PIPE: a whole large upload fits and the client never has to wait.
enum { NARROW = 200, WIDE = 32768, HUGE_PIPE = 20 << 20, CLOSE = 1, SILENT = 2 };
enum { DISCOVER, ASK, UPLOAD, REQUESTS };

static const char found[] =
    "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
    "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
    "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
    "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";

// The same with a ReceiverModelName.
static const char found_model[] =
    "HTTP/1.1 200 OK\r\nContent-Length: 111\r\n\r\n"
    "bplist00" "\xd2\x01\x02\x03\x04" "\x5f\x10\x14" "ReceiverComputerName"
    "\x5f\x10\x11" "ReceiverModelName" "\x56" "iPhone" "\x5a" "iPhone17,1"
    "\x08\x0d\x24\x38\x3f" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x05"
    "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x4a";

typedef struct { const char *p; size_t n; int then; } answer;
#define SAY(s) {s, sizeof s - 1, 0}

// What happens while the user is asked. Zero: aa_send_photo, which does not ask.
enum { YES = 1, NO, YES_TOO_LATE, YES_BUT_CLOSED, YES_BUT_EARLY_REPLY, YES_BUT_SWAPPED };

// What the receiver does, and when the sender's callbacks give up. Zero: never.
typedef struct {
    answer to[REQUESTS];
    answer early;            // said at the first wait of /Upload
    int fail_wait, fail_check; // number of the call that gives up
    int fail_upload_wait, fail_upload_check;
    answer last_word;        // said just before fail_upload_check gives up
    int cancel_accepted;     // check cancels as soon as consent is there
    int confirm;             // what test_confirm does
    int with;                // what the callback returns
} script;

typedef struct {
    const script *s;
    SSL *client, *server;
    aa_send_work *work;
    uint8_t *got[REQUESTS];
    size_t size[REQUESTS], room[REQUESTS];
    uint64_t upload_from, stopped_at; // bytes the client had written by then
    int request, part; // being received, and how much of its answer was said
    int waits, checks, upload_waits, upload_checks, given_up, early_said;
    int cancel; // the next check gives up
    int confirms;
    uint64_t confirmed_at; // bytes the client had written by then
    aa_send_request *q;    // for YES_BUT_SWAPPED
    SSL *other;
} receiver;

static uint8_t jpeg[4096], before[4096];
static aa_snapshot photo;
static aa_send_work work;
static receiver rx;
static uint8_t space[REQUESTS][WIDE];

static const script accepting = {.to = {SAY(found), SAY(OK200), SAY(OK200)}};
static const aa_offer details = {
    .sender_name = "A6700", .sender_model = "ILCE-6700",
    .bundle_id = "org.example.sender", .sender_id = "0123456789ab",
    .transfer_id = "01234567-89ab-4def-8123-456789ABCDEF"};

static int starts(const uint8_t *p, size_t n, const char *word) {
    return n >= strlen(word) && !memcmp(p, word, strlen(word));
}

static int contains(const uint8_t *p, size_t n, const void *q, size_t m) {
    for (size_t i = 0; i + m <= n; ++i) if (!memcmp(p + i, q, m)) return 1;
    return 0;
}

// Decrypts what has arrived. A client that stopped writing may leave half a record.
static void drain(receiver *r) {
    size_t n;
    uint8_t *to = r->got[r->request];
    while (SSL_read_ex(r->server, to + r->size[r->request],
                       r->room[r->request] - r->size[r->request], &n) == 1) r->size[r->request] += n;
    CHECK(r->size[r->request] < r->room[r->request] && SSL_get_error(r->server, 0) == SSL_ERROR_WANT_READ);
    ERR_clear_error();
}

static void say(receiver *r, const char *p, size_t n) {
    CHECK(!n || SSL_write(r->server, p, (int)n) == (int)n);
}

static uint64_t written(SSL *ssl) { return BIO_number_written(SSL_get_wbio(ssl)); }

static int give_up(receiver *r) {
    ++r->given_up;
    r->stopped_at = written(r->client);
    return r->s->with;
}

static int test_wait(void *ctx, int writable) {
    receiver *r = ctx;
    CHECK(!r->given_up && ++r->waits < 10000); // never called again after giving up
    if (r->waits == r->s->fail_wait) return give_up(r);
    if (writable) {
        drain(r);
        if (r->request == UPLOAD) {
            if (r->s->early.p && !r->early_said++) say(r, r->s->early.p, r->s->early.n);
            if (r->s->early.then == CLOSE) SSL_shutdown(r->server);
            if (++r->upload_waits == r->s->fail_upload_wait) return give_up(r);
        }
        return 0;
    }
    // The sender waits for an answer, so its request must be complete.
    CHECK(r->request < REQUESTS);
    drain(r);
    const answer *a = &r->s->to[r->request];
    size_t half = a->n / 2;
    if (!r->part++) say(r, a->p, half); // every answer comes in two records
    else if (r->part == 2 && a->then != SILENT) {
        say(r, a->p + half, a->n - half);
        if (a->then == CLOSE) SSL_shutdown(r->server);
        if (r->request < UPLOAD) {
            ++r->request;
            r->part = 0;
            if (r->request == UPLOAD) r->upload_from = written(r->client);
        }
    } else return give_up(r); // nothing more will come: the deadline passes
    return 0;
}

static int test_check(void *ctx) {
    receiver *r = ctx;
    CHECK(!r->given_up);
    if (++r->checks == r->s->fail_check || r->cancel ||
        (r->s->cancel_accepted && r->work->transfer.negotiation.state == AA_ACCEPTED))
        return give_up(r);
    if (r->request == UPLOAD && ++r->upload_checks == r->s->fail_upload_check) {
        say(r, r->s->last_word.p, r->s->last_word.n);
        return give_up(r);
    }
    return 0;
}

static int test_confirm(void *ctx, const aa_send_receiver_hint *hint) {
    receiver *r = ctx;
    CHECK(!r->given_up && !r->confirms++ && r->request == ASK);
    drain(r);
    CHECK(r->size[DISCOVER] && !r->size[ASK]);
    CHECK(!strcmp(hint->name, "iPhone"));
    CHECK(!strcmp(hint->model, r->s->to[DISCOVER].p == found_model ? "iPhone17,1" : ""));
    r->confirmed_at = written(r->client);
    switch (r->s->confirm) {
    case NO: return give_up(r);
    case YES_TOO_LATE: r->cancel = 1; break;
    case YES_BUT_CLOSED: SSL_shutdown(r->server); break;
    case YES_BUT_EARLY_REPLY: say(r, OK200, sizeof OK200 - 1); break;
    case YES_BUT_SWAPPED: r->q->ssl = r->other; break;
    }
    return AA_SEND_GO;
}

static link_ connect_pair(int version, size_t pipe) {
    setup s = base(version);
    link_ l = prepare(&s);
    BIO *a, *b;
    CHECK(BIO_new_bio_pair(&a, pipe, &b, WIDE));
    SSL_set_bio(l.client, a, a);
    SSL_set_bio(l.server, b, b);
    for (int i = 0; !SSL_is_init_finished(l.client) || !SSL_is_init_finished(l.server); ++i) {
        CHECK(i < 1000);
        int c = SSL_do_handshake(l.client), e = SSL_get_error(l.client, c);
        CHECK(c == 1 || e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE);
        c = SSL_do_handshake(l.server);
        CHECK(c == 1 || SSL_get_error(l.server, c) == SSL_ERROR_WANT_READ);
    }
    return l;
}

static aa_send_request request_for(link_ l) {
    return (aa_send_request){.ssl = l.client, .peer = PEER, .host = HOST, .snapshot = &photo,
                             .offer = &details, .wait = test_wait, .check = test_check,
                             .ctx = &rx};
}

static void prepare_receiver(const script *s, link_ l) {
    memset(&rx, 0, sizeof rx);
    rx.s = s;
    rx.client = l.client;
    rx.server = l.server;
    rx.work = &work;
    for (int i = 0; i < REQUESTS; ++i) {
        rx.got[i] = space[i];
        rx.room[i] = WIDE;
    }
    memset(&work, 0xa5, sizeof work); // needs no initialisation
}

// Runs one script and checks what must hold after every outcome.
static aa_send_result play(int version, const script *s) {
    link_ l = connect_pair(version, NARROW);
    prepare_receiver(s, l);
    aa_send_request q = request_for(l);
    uint64_t start = written(l.client);
    aa_send_result r = s->confirm ? aa_send_photo_confirmed(&q, &work, test_confirm) :
                                    aa_send_photo(&q, &work);

    // Not one byte more unless the user said yes in time to an unchanged connection.
    if (rx.confirms && s->confirm != YES) CHECK(written(l.client) == rx.confirmed_at);
    if (!(SSL_get_shutdown(l.server) & SSL_SENT_SHUTDOWN)) drain(&rx);
    CHECK(!ERR_peek_error());
    // The snapshot is unchanged and let go of.
    CHECK(!memcmp(jpeg, before, sizeof jpeg) && !work.transfer.held.data);
    // At most one of each request, in order.
    static const char *const verb[] = {"POST /Discover ", "POST /Ask ", "POST /Upload "};
    for (int i = 0; i < REQUESTS; ++i) {
        CHECK(!rx.size[i] || (i <= rx.request && starts(rx.got[i], rx.size[i], verb[i])));
        for (int k = 0; k < REQUESTS; ++k)
            CHECK(!contains(rx.got[i] + 1, rx.size[i] ? rx.size[i] - 1 : 0, verb[k], strlen(verb[k])));
    }
    CHECK((r.stage == AA_SEND_AT_START) == (written(l.client) == start));
    if (r.stage < AA_SEND_AT_UPLOAD) CHECK(!rx.size[UPLOAD]);
    // The stage says AT_UPLOAD or later exactly if a byte of /Upload was written.
    if (rx.request == UPLOAD)
        CHECK((r.stage >= AA_SEND_AT_UPLOAD) == (written(l.client) > rx.upload_from));
    else CHECK(r.stage < AA_SEND_AT_UPLOAD);
    int whole = contains(rx.got[UPLOAD], rx.size[UPLOAD], jpeg, photo.bytes) &&
                !memcmp(rx.got[UPLOAD] + rx.size[UPLOAD] - 5, "0\r\n\r\n", 5);
    CHECK(whole == (r.stage == AA_SEND_AT_REPLY));
    switch (r.outcome) {
    case AA_SEND_NOT_SENT: CHECK(r.stage <= AA_SEND_AT_ASK && r.stop); break;
    case AA_SEND_REFUSED: CHECK(r.stage == AA_SEND_AT_DISCOVER || r.stage == AA_SEND_AT_ASK);
                          CHECK(!r.stop); break;
    case AA_SEND_UNKNOWN: CHECK(r.stage >= AA_SEND_AT_UPLOAD && r.stop); break;
    case AA_SEND_REJECTED: CHECK(r.stage >= AA_SEND_AT_UPLOAD && !r.stop); break;
    case AA_SEND_ACKNOWLEDGED: CHECK(r.stage == AA_SEND_AT_REPLY && !r.stop);
                               CHECK(r.http_status == 200); break;
    }
    if (rx.given_up && r.stop)
        CHECK(r.stop == (s->with < 0 ? AA_SEND_WAIT_FAILED : (aa_send_stop)s->with));

    if (r.outcome == AA_SEND_ACKNOWLEDGED) {
        unsigned char byte;
        CHECK(!SSL_get_shutdown(l.client) && SSL_shutdown(l.client) == 0);
        int end = SSL_read(l.server, &byte, 1);
        CHECK(end <= 0 && SSL_get_error(l.server, end) == SSL_ERROR_ZERO_RETURN);
    } else if (r.stage != AA_SEND_AT_START) {
        // The same connection takes no second attempt and no close_notify.
        uint64_t wire = written(l.client);
        int given_up = rx.given_up;
        rx.given_up = 0;
        static const script quiet;
        rx.s = &quiet;
        static aa_send_work other;
        aa_send_result again = aa_send_photo(&q, &other);
        CHECK(again.outcome == AA_SEND_NOT_SENT && again.stage == AA_SEND_AT_START);
        CHECK(again.stop == AA_SEND_FAILED);
        rx.given_up = given_up;
        SSL_shutdown(l.client);
        CHECK(written(l.client) == wire);
    }
    ERR_clear_error();
    finish(l);
    return r;
}

static void expect(int version, const char *what, script s, aa_send_outcome outcome,
                   aa_send_stage stage, aa_send_stop stop, int http) {
    if (!s.with) s.with = AA_SEND_TIMEOUT;
    aa_send_result r = play(version, &s);
    if (r.outcome != outcome || r.stage != stage || r.stop != stop || r.http_status != http) {
        fprintf(stderr, "%s: outcome %d stage %d stop %d http %d tls %d\n", what, r.outcome,
                r.stage, r.stop, r.http_status, r.tls_status);
        exit(1);
    }
    printf("  %s\n", what);
}

static void save(const char *dir, int version, int i, const char *name) {
    char path[1024];
    int n = snprintf(path, sizeof path, "%s/%x-%s", dir, (unsigned)version, name);
    CHECK(n > 0 && (size_t)n < sizeof path);
    FILE *f = fopen(path, "wbx");
    CHECK(f && fwrite(rx.got[i], 1, rx.size[i], f) == rx.size[i] && !fclose(f));
}

static script with_answer(int request, answer a) {
    script s = accepting;
    s.to[request] = a;
    return s;
}

static void answers(int v) {
    script s;
    expect(v, "discover refused", with_answer(DISCOVER, (answer)SAY(NO406)),
           AA_SEND_REFUSED, AA_SEND_AT_DISCOVER, AA_SEND_GO, 406);
    expect(v, "discover malformed", with_answer(DISCOVER, (answer)SAY("nonsense\r\n\r\n")),
           AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_FAILED, 0);
    expect(v, "ask refused", with_answer(ASK, (answer)SAY(NO406)),
           AA_SEND_REFUSED, AA_SEND_AT_ASK, AA_SEND_GO, 406);
    expect(v, "ask never answered", with_answer(ASK, (answer){"", 0, SILENT}),
           AA_SEND_NOT_SENT, AA_SEND_AT_ASK, AA_SEND_TIMEOUT, 0);
    expect(v, "closed instead of an ask answer", with_answer(ASK, (answer){OK200, 20, CLOSE}),
           AA_SEND_NOT_SENT, AA_SEND_AT_ASK, AA_SEND_FAILED, 200);
    s = accepting;
    s.cancel_accepted = 1;
    s.with = AA_SEND_CANCELLED;
    expect(v, "cancelled between consent and upload", s,
           AA_SEND_NOT_SENT, AA_SEND_AT_ASK, AA_SEND_CANCELLED, 200);

    expect(v, "upload answered 500", with_answer(UPLOAD, (answer)SAY(NO500)),
           AA_SEND_REJECTED, AA_SEND_AT_REPLY, AA_SEND_GO, 500);
    expect(v, "upload never answered", with_answer(UPLOAD, (answer){"", 0, SILENT}),
           AA_SEND_UNKNOWN, AA_SEND_AT_REPLY, AA_SEND_TIMEOUT, 0);
    expect(v, "upload answer cut off by the deadline",
           with_answer(UPLOAD, (answer){OK200, sizeof OK200 - 1, SILENT}),
           AA_SEND_UNKNOWN, AA_SEND_AT_REPLY, AA_SEND_TIMEOUT, 200);
    expect(v, "closed without an upload answer", with_answer(UPLOAD, (answer){"", 0, CLOSE}),
           AA_SEND_UNKNOWN, AA_SEND_AT_REPLY, AA_SEND_FAILED, 0);
    expect(v, "surplus bytes after the 200", with_answer(UPLOAD, (answer)SAY(OK200 "x")),
           AA_SEND_UNKNOWN, AA_SEND_AT_REPLY, AA_SEND_FAILED, 200);

    s = accepting;
    s.early = (answer)SAY(NO413);
    expect(v, "rejected during the upload", s,
           AA_SEND_REJECTED, AA_SEND_AT_UPLOAD, AA_SEND_GO, 413);
    CHECK(rx.upload_waits == 1); // stopped at once
    s.fail_upload_wait = 1;
    expect(v, "rejected just as the deadline passed", s,
           AA_SEND_REJECTED, AA_SEND_AT_UPLOAD, AA_SEND_GO, 413);
    s = accepting;
    s.early = (answer)SAY(OK200);
    expect(v, "early 200, upload completed", s,
           AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 200);
    s.fail_upload_wait = 2;
    expect(v, "early 200, upload not completed", s,
           AA_SEND_UNKNOWN, AA_SEND_AT_UPLOAD, AA_SEND_TIMEOUT, 200);
    s = accepting;
    s.early = (answer){"", 0, CLOSE};
    expect(v, "closed during the upload", s,
           AA_SEND_UNKNOWN, AA_SEND_AT_UPLOAD, AA_SEND_FAILED, 0);
    s = accepting;
    s.fail_upload_wait = 1;
    s.with = AA_SEND_CANCELLED;
    expect(v, "cancelled during the upload", s,
           AA_SEND_UNKNOWN, AA_SEND_AT_UPLOAD, AA_SEND_CANCELLED, 0);
    s.with = -1;
    expect(v, "wait failed during the upload", s,
           AA_SEND_UNKNOWN, AA_SEND_AT_UPLOAD, AA_SEND_WAIT_FAILED, 0);
}

// aa_send_photo_confirmed.
static void confirmation(int v) {
    static uint8_t plain[REQUESTS][WIDE];
    size_t size[REQUESTS];
    script s = accepting;
    play(v, &s);
    CHECK(!rx.confirms);
    memcpy(size, rx.size, sizeof size);
    memcpy(plain, space, sizeof plain);
    s.confirm = YES;
    for (int i = 0; i < 2; ++i) {
        expect(v, i ? "confirmed, with model" : "confirmed", s,
               AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 200);
        CHECK(rx.confirms == 1);
        for (int k = 0; k < REQUESTS; ++k) // as without asking
            CHECK(rx.size[k] == size[k] && !memcmp(space[k], plain[k], size[k]));
        s.to[DISCOVER] = (answer)SAY(found_model);
    }

    s.to[DISCOVER] = (answer)SAY(NO406);
    expect(v, "discover refused, not asked", s,
           AA_SEND_REFUSED, AA_SEND_AT_DISCOVER, AA_SEND_GO, 406);
    CHECK(!rx.confirms);

    static const struct { const char *what; int confirm, with; aa_send_stop stop; } no[] = {
        {"user said no", NO, AA_SEND_CANCELLED, AA_SEND_CANCELLED},
        {"deadline passed while asking", NO, AA_SEND_TIMEOUT, AA_SEND_TIMEOUT},
        {"asking failed", NO, -1, AA_SEND_WAIT_FAILED},
        {"yes after the deadline", YES_TOO_LATE, AA_SEND_TIMEOUT, AA_SEND_TIMEOUT},
        {"yes, but cancelled elsewhere", YES_TOO_LATE, AA_SEND_CANCELLED, AA_SEND_CANCELLED},
        {"closed while asking", YES_BUT_CLOSED, AA_SEND_TIMEOUT, AA_SEND_FAILED},
        {"answered /Ask before it was sent", YES_BUT_EARLY_REPLY, AA_SEND_TIMEOUT, AA_SEND_FAILED}};
    for (size_t i = 0; i < sizeof no / sizeof *no; ++i) {
        s = accepting;
        s.confirm = no[i].confirm;
        s.with = no[i].with;
        expect(v, no[i].what, s, AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, no[i].stop, 200);
        CHECK(rx.confirms == 1 && !rx.size[ASK] && !rx.size[UPLOAD]);
    }

    // Another verified connection to a peer with the same certificate.
    link_ l = connect_pair(v, NARROW), m = connect_pair(v, NARROW);
    s.confirm = YES_BUT_SWAPPED;
    prepare_receiver(&s, l);
    aa_send_request q = request_for(l);
    rx.q = &q;
    rx.other = m.client;
    uint64_t other = written(m.client);
    aa_send_result r = aa_send_photo_confirmed(&q, &work, test_confirm);
    CHECK(r.outcome == AA_SEND_NOT_SENT && r.stage == AA_SEND_AT_DISCOVER);
    CHECK(r.stop == AA_SEND_FAILED && r.tls_status == AA_TLS_DISCOVER_MISMATCH);
    CHECK(rx.confirms == 1 && q.ssl == m.client);
    CHECK(written(l.client) == rx.confirmed_at && written(m.client) == other);
    finish(l);
    finish(m);

    // No way to ask is not a yes.
    l = connect_pair(v, NARROW);
    prepare_receiver(&s, l);
    q = request_for(l);
    other = written(l.client);
    r = aa_send_photo_confirmed(&q, &work, NULL);
    CHECK(r.outcome == AA_SEND_NOT_SENT && r.stop == AA_SEND_ARGUMENT && !r.stage);
    r = aa_send_photo_confirmed(NULL, &work, test_confirm);
    CHECK(r.outcome == AA_SEND_NOT_SENT && r.stop == AA_SEND_ARGUMENT && !r.stage);
    CHECK(!rx.checks && !rx.confirms && written(l.client) == other);
    finish(l);
    puts("  connection swapped while asking, no confirm callback");
}

// Gives up at every single callback call in turn, until none is left to fail.
static void sweep(int v, int checks) {
    int seen[AA_SEND_AT_REPLY + 1] = {0}, i;
    for (i = 1;; ++i) {
        CHECK(i < 1000);
        script s = accepting;
        s.with = i % 2 ? AA_SEND_TIMEOUT : AA_SEND_CANCELLED;
        *(checks ? &s.fail_check : &s.fail_wait) = i;
        aa_send_result r = play(v, &s);
        if (r.outcome == AA_SEND_ACKNOWLEDGED) {
            CHECK(!rx.given_up);
            break;
        }
        CHECK(rx.given_up == 1 && r.stop == (aa_send_stop)s.with);
        CHECK(r.outcome == (r.stage < AA_SEND_AT_UPLOAD ? AA_SEND_NOT_SENT : AA_SEND_UNKNOWN));
        ++seen[r.stage];
    }
    CHECK(checks == !!seen[AA_SEND_AT_START]);
    for (int k = AA_SEND_AT_DISCOVER; k <= AA_SEND_AT_REPLY; ++k) CHECK(seen[k]);
    printf("  gave up at each of %d %s\n", i - 1, checks ? "checks" : "waits");
}

// Nothing is written, and a connection that may be the wrong one is left alone.
static void refused_before_writing(int v) {
    script s = accepting;
    s.with = AA_SEND_TIMEOUT;
    link_ l = connect_pair(v, NARROW);
    prepare_receiver(&s, l);
    uint64_t start = written(l.client);
    aa_send_result r;
    static const aa_photo_source unused;
    for (int i = 0; i < 10; ++i) {
        aa_send_request q = request_for(l);
        switch (i) {
        case 0: q.ssl = NULL; break;
        case 1: q.peer = NULL; break;
        case 2: q.host = NULL; break;
        case 3: q.snapshot = NULL; break;
        case 4: q.offer = NULL; break;
        case 5: q.wait = NULL; break;
        case 6: q.check = NULL; break;
        case 9: q.source = &unused; break; // a snapshot as well
        }
        r = aa_send_photo(i == 7 ? NULL : &q, i == 8 ? NULL : &work);
        CHECK(r.outcome == AA_SEND_NOT_SENT && r.stop == AA_SEND_ARGUMENT && !r.stage);
    }
    CHECK(!rx.checks);
    aa_send_request q = request_for(l);
    q.peer = "other.test";
    r = aa_send_photo(&q, &work);
    CHECK(r.outcome == AA_SEND_NOT_SENT && r.stop == AA_SEND_FAILED && !r.stage);
    CHECK(!rx.waits && written(l.client) == start && !SSL_get_shutdown(l.client));
    finish(l);

    // An unusable snapshot is found at the ask: no metadata, no photo.
    l = connect_pair(v, NARROW);
    prepare_receiver(&s, l);
    aa_snapshot empty = {0};
    q = request_for(l);
    q.snapshot = &empty;
    r = aa_send_photo(&q, &work);
    drain(&rx);
    CHECK(r.outcome == AA_SEND_NOT_SENT && r.stop == AA_SEND_FAILED);
    CHECK(r.stage == AA_SEND_AT_ASK && rx.size[DISCOVER] && !rx.size[ASK]);
    finish(l);

    // So is a bad upload ID, after the consent: still no photo byte.
    l = connect_pair(v, NARROW);
    prepare_receiver(&s, l);
    q = request_for(l);
    q.pseudonym = "bad\r\nHeader: x";
    r = aa_send_photo(&q, &work);
    drain(&rx);
    CHECK(r.outcome == AA_SEND_NOT_SENT && r.stop == AA_SEND_FAILED);
    CHECK(r.stage == AA_SEND_AT_ASK && rx.size[ASK] && !rx.size[UPLOAD]);
    CHECK(!work.transfer.held.data && SSL_get_shutdown(l.client));
    finish(l);
    puts("  bad arguments, wrong peer, empty snapshot, bad upload ID");
}

// A photo of many dvzip blocks over a transport that always has room, so that the
// wait callback is never called during /Upload.
static aa_snapshot large;
static uint8_t *whole, *partial; // the accepted /Upload, and a later one
static size_t whole_size, room;

static aa_send_result play_large(int v, const script *s, size_t pipe, uint8_t *got) {
    link_ l = connect_pair(v, pipe);
    prepare_receiver(s, l);
    rx.got[UPLOAD] = got;
    rx.room[UPLOAD] = room;
    aa_send_request q = request_for(l);
    q.snapshot = &large;
    aa_send_result r = aa_send_photo(&q, &work);
    CHECK(!ERR_peek_error() && !work.transfer.held.data && rx.request == UPLOAD);
    if (r.outcome != AA_SEND_ACKNOWLEDGED) {
        // Nothing after the moment of giving up: not one more record, no close_notify,
        // and no second attempt.
        CHECK(rx.given_up == 1 && written(l.client) == rx.stopped_at);
        static const script quiet;
        rx.s = &quiet;
        rx.given_up = 0;
        static aa_send_work other;
        aa_send_result again = aa_send_photo(&q, &other);
        CHECK(again.outcome == AA_SEND_NOT_SENT && again.stage == AA_SEND_AT_START);
        SSL_shutdown(l.client);
        CHECK(written(l.client) == rx.stopped_at);
        drain(&rx);
        CHECK(!(SSL_get_shutdown(l.server) & SSL_RECEIVED_SHUTDOWN));
        rx.s = s;
    }
    ERR_clear_error();
    finish(l);
    return r;
}

static void large_photo(int v, const char *dir) {
    aa_send_result r = play_large(v, &accepting, HUGE_PIPE, whole);
    CHECK(r.outcome == AA_SEND_ACKNOWLEDGED && r.stage == AA_SEND_AT_REPLY && !r.stop);
    whole_size = rx.size[UPLOAD];
    CHECK(!rx.upload_waits && whole_size > large.body_bytes);
    int checks = rx.upload_checks;
    CHECK((uint64_t)checks > large.bytes / 4096);
    save(dir, v, ASK, "large-ask");
    save(dir, v, UPLOAD, "large-upload");
    printf("  %zu byte photo acknowledged, %d checks, no wait\n", (size_t)large.bytes, checks);

    // The same bytes when the writer has to resume many times.
    r = play_large(v, &accepting, 65536, partial);
    CHECK(r.outcome == AA_SEND_ACKNOWLEDGED && rx.upload_waits > 100);
    CHECK(rx.size[UPLOAD] == whole_size && !memcmp(partial, whole, whole_size));
    printf("  same bytes with %d waits\n", rx.upload_waits);

    for (int i = 0; i < 3; ++i) {
        script s = accepting;
        s.fail_upload_check = checks / 2;
        s.with = i == 1 ? AA_SEND_TIMEOUT : AA_SEND_CANCELLED;
        if (i == 2) s.last_word = (answer)SAY(NO413);
        r = play_large(v, &s, HUGE_PIPE, partial);
        CHECK(!rx.upload_waits && r.stage == AA_SEND_AT_UPLOAD);
        if (i == 2) CHECK(r.outcome == AA_SEND_REJECTED && !r.stop && r.http_status == 413);
        else CHECK(r.outcome == AA_SEND_UNKNOWN && r.stop == (aa_send_stop)s.with && !r.http_status);
        size_t n = rx.size[UPLOAD];
        CHECK(n > whole_size / 4 && n < whole_size / 4 * 3 && !memcmp(partial, whole, n));
        printf("  %s after %zu of %zu bytes, no wait\n", i == 2 ? "rejection found on cancel" :
               i ? "deadline" : "cancelled", n, whole_size);
    }
}

// The same large photo from a card in memory instead of RAM, through aa_verified_source.
enum { BLOCK = AA_VERIFIED_BLOCK };
static struct {
    uint8_t *data;
    size_t pos;
    int is_open, closes, reads, fail_read, cancel_read;
} card;
static uint8_t *digests;
static size_t digests_size;
static aa_verified_source verified;
static aa_photo_source source;

static uint32_t card_uid(void *c) { (void)c; return 1; }
static int card_lookup(void *c, uint32_t id, aa_record *r) {
    (void)c; (void)id;
    r->content_type = AA_STILL;
    strcpy(r->primary, "/mem/DSC01234.JPG");
    return 0;
}
static int card_open(void *c, const char *path, void **file, uint64_t *bytes) {
    (void)c; (void)path;
    card.is_open = 1;
    *file = card.data;
    *bytes = large.bytes;
    return 0;
}
static int card_read(void *c, void *file, uint8_t *dst, size_t n) {
    (void)c;
    CHECK(card.is_open && file == card.data && card.pos + n <= large.bytes);
    if (++card.reads == card.fail_read) return -1;
    if (card.reads == card.cancel_read) rx.cancel = 1;
    memcpy(dst, card.data + card.pos, n);
    card.pos += n;
    return 0;
}
static void card_close(void *c, void *file) {
    (void)c;
    CHECK(card.is_open && file == card.data);
    card.is_open = 0;
    ++card.closes;
}
static int card_rewind(void *c, void *file) {
    (void)c; (void)file;
    card.pos = 0;
    return 0;
}

// First pass over an intact card. Returns the number of blocks.
static int open_source(void) {
    static const aa_platform platform = {card_uid, card_lookup, card_open, card_read, card_close};
    uint8_t *data = card.data;
    memset(&card, 0, sizeof card);
    card.data = data;
    memcpy(data, large.data, (size_t)large.bytes);
    memset(&verified, 0, sizeof verified);
    aa_photo opened;
    CHECK(aa_photo_open(&platform, NULL, 1, &opened) == AA_PB_OK);
    CHECK(aa_verified_open(&verified, &opened, card_rewind, NULL, NULL, digests, digests_size) == AA_PB_OK);
    CHECK(aa_verified_as_source(&verified, &source) == AA_PB_OK);
    CHECK(!source.photo.data && source.photo.bytes == large.bytes);
    CHECK(source.photo.body_bytes == large.body_bytes && !strcmp(source.photo.name, large.name));
    return card.reads;
}

// Sends the source once. Whatever arrives must be a beginning of the snapshot's request.
static aa_send_result send_source(int v, size_t pipe) {
    script s = accepting;
    s.with = AA_SEND_CANCELLED;
    link_ l = connect_pair(v, pipe);
    prepare_receiver(&s, l);
    rx.got[UPLOAD] = partial;
    rx.room[UPLOAD] = room;
    aa_send_request q = request_for(l);
    q.snapshot = NULL;
    q.source = &source;
    aa_send_result r = aa_send_photo(&q, &work);
    drain(&rx);
    CHECK(!ERR_peek_error());
    CHECK(!work.transfer.held.data && !work.transfer.source.read && !work.transfer.source.ctx);
    size_t n = rx.size[UPLOAD];
    CHECK(n <= whole_size && !memcmp(partial, whole, n));
    CHECK((n == whole_size) == (r.outcome == AA_SEND_ACKNOWLEDGED));
    if (r.stage < AA_SEND_AT_UPLOAD && rx.request == UPLOAD)
        CHECK(!n && written(l.client) == rx.upload_from);
    if (r.outcome != AA_SEND_ACKNOWLEDGED) {
        uint64_t wire = written(l.client); // no close_notify either
        SSL_shutdown(l.client);
        CHECK(written(l.client) == wire);
    }
    ERR_clear_error();
    finish(l);
    aa_verified_close(&verified);
    CHECK(card.closes == 1);
    return r;
}

static void not_sent(aa_send_result r, aa_send_stop stop) {
    CHECK(r.outcome == AA_SEND_NOT_SENT && r.stage == AA_SEND_AT_ASK && r.stop == stop);
    CHECK(!rx.size[UPLOAD]);
}

static void verified_photo(int v, const uint8_t *ask, size_t ask_size) {
    for (int i = 0; i < 2; ++i) {
        int blocks = open_source();
        aa_send_result r = send_source(v, i ? 65536 : HUGE_PIPE);
        CHECK(r.outcome == AA_SEND_ACKNOWLEDGED && verified.status == AA_PB_OK);
        CHECK(card.reads == 2 * blocks && !!rx.upload_waits == i);
        CHECK(rx.size[ASK] == ask_size && !memcmp(rx.got[ASK], ask, ask_size));
    }
    // Used up: neither a new descriptor nor the old one sends it again.
    aa_photo_source again;
    CHECK(aa_verified_as_source(&verified, &again) == AA_PB_ARGUMENT && !again.read);
    not_sent(send_source(v, HUGE_PIPE), AA_SEND_FAILED);
    puts("  verified source: same /Ask and /Upload as the snapshot, once");

    int blocks = open_source();
    card.data[0] ^= 1;
    not_sent(send_source(v, HUGE_PIPE), AA_SEND_FAILED);
    CHECK(verified.status == AA_PB_MODIFIED && card.reads == blocks + 1);
    puts("  first block modified: no byte of /Upload");

    const size_t changed[] = {BLOCK, (size_t)large.bytes / 2, (size_t)large.bytes - 1};
    for (size_t i = 0; i < 3; ++i) {
        size_t good = changed[i] / BLOCK * BLOCK;
        open_source();
        card.data[changed[i]] ^= 1;
        aa_send_result r = send_source(v, i ? HUGE_PIPE : 65536);
        CHECK(r.outcome == AA_SEND_UNKNOWN && r.stage == AA_SEND_AT_UPLOAD);
        CHECK(r.stop == AA_SEND_FAILED && verified.status == AA_PB_MODIFIED);
        // All earlier blocks at most, plus framing, and never the final chunk.
        size_t n = rx.size[UPLOAD];
        CHECK(n + 8192 > good && n < good + 8192 && n < whole_size - 5);
        printf("  block %zu modified: stopped after %zu of %zu bytes\n", changed[i] / BLOCK, n, whole_size);
    }

    // A failed read counts as unsent only while it is.
    blocks = open_source();
    card.fail_read = blocks + 1;
    not_sent(send_source(v, HUGE_PIPE), AA_SEND_FAILED);
    CHECK(verified.status == AA_PB_TRANSFER);
    open_source();
    card.fail_read = blocks + 2;
    aa_send_result r = send_source(v, HUGE_PIPE);
    CHECK(r.outcome == AA_SEND_UNKNOWN && r.stage == AA_SEND_AT_UPLOAD);
    // Cancelled while the first block is read.
    open_source();
    card.cancel_read = blocks + 1;
    not_sent(send_source(v, HUGE_PIPE), AA_SEND_CANCELLED);
    CHECK(card.reads == blocks + 1);

    // A descriptor for another name or size than the opened photo.
    for (int i = 0; i < 2; ++i) {
        open_source();
        if (i) source.photo.name[7] = '5';
        else source.photo.bytes -= 1;
        source.photo.body_bytes = aa_body_size(source.photo.name, source.photo.bytes);
        not_sent(send_source(v, HUGE_PIPE), AA_SEND_FAILED);
        CHECK(card.reads == blocks && verified.status == AA_PB_OK);
    }
    // Unusable descriptors are found before /Ask.
    for (int i = 0; i < 4; ++i) {
        open_source();
        switch (i) {
        case 0: source.read = NULL; break;
        case 1: source.prime = NULL; break;
        case 2: source.photo.data = large.data; break; // no fallback to RAM
        case 3: source.photo.body_bytes += 1; break;
        }
        not_sent(send_source(v, HUGE_PIPE), AA_SEND_FAILED);
        CHECK(!rx.size[ASK] && card.reads == blocks);
    }
    puts("  verified source: read errors, cancel, wrong name or size, bad descriptors");
}

int main(int argc, char **argv) {
    CHECK(argc == 4);
    FILE *f = fopen(argv[1], "rb");
    CHECK(f);
    photo.bytes = fread(jpeg, 1, sizeof jpeg, f);
    CHECK(photo.bytes && photo.bytes < sizeof jpeg && !ferror(f) && !fclose(f));
    memcpy(before, jpeg, sizeof jpeg);
    photo.data = jpeg;
    strcpy(photo.name, "DSC01234.JPG");
    photo.body_bytes = aa_body_size(photo.name, photo.bytes);
    enum { LARGE_MAX = 14 << 20 };
    uint8_t *ram = malloc(LARGE_MAX);
    room = LARGE_MAX + (1 << 20);
    whole = malloc(room);
    partial = malloc(room);
    CHECK(ram && whole && partial && (f = fopen(argv[3], "rb")));
    large.bytes = fread(ram, 1, LARGE_MAX, f);
    CHECK(large.bytes > 12000000 && large.bytes < LARGE_MAX && !ferror(f) && !fclose(f));
    large.data = ram;
    strcpy(large.name, photo.name);
    large.body_bytes = aa_body_size(large.name, large.bytes);
    digests_size = aa_verified_work_size(large.bytes);
    digests = malloc(digests_size);
    card.data = malloc(LARGE_MAX);
    CHECK(digests && card.data);
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca = make(NULL, "AirAlpha test CA", NULL, NULL, -3600, 3600);
    good = make(&ca, "one", "DNS:" PEER, "serverAuth", -3600, 3600);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        printf("TLS 1.%d\n", v - TLS1_2_VERSION + 2);
        expect(v, "accepted and acknowledged", accepting,
               AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 200);
        CHECK(rx.upload_waits > 1); // the writer really had to resume
        save(argv[2], v, DISCOVER, "discover");
        save(argv[2], v, ASK, "ask");
        save(argv[2], v, UPLOAD, "upload");
        answers(v);
        confirmation(v);
        sweep(v, 0);
        sweep(v, 1);
        refused_before_writing(v);
        large_photo(v, argv[2]);
        static uint8_t asked[WIDE];
        size_t ask_size = rx.size[ASK]; // from a snapshot
        memcpy(asked, rx.got[ASK], ask_size);
        verified_photo(v, asked, ask_size);
    }
    free(ram);
    free(card.data);
    free(digests);
    free(whole);
    free(partial);
    identity *all[] = {&ca, &good};
    for (size_t i = 0; i < 2; ++i) { X509_free(all[i]->cert); EVP_PKEY_free(all[i]->key); }
    return 0;
}
