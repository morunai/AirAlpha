// aa_send_photo against a scripted receiver. Each connection is one in-memory BIO pair,
// and the receiver acts only inside the sender's wait callback, as in a single thread
// with a poll loop. No sockets or trust stores. The only files are the JPEG in argv[1]
// and the accepted requests, written to the directory in argv[2].
// Run by test_send_photo.py, which decodes them.
// Certificates and contexts come from test_tls_session.c, whose main is unused.
#define main tls_session_main
#include "test_tls_session.c"
#undef main
#include "send_photo.h"

#define OK200 "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
#define NO406 "HTTP/1.1 406 No\r\nContent-Length: 2\r\n\r\nno"
#define NO413 "HTTP/1.1 413 Large\r\nContent-Length: 0\r\n\r\n"
#define NO500 "HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n"

// The client can put only NARROW bytes in the pair before the peer must read.
enum { NARROW = 200, WIDE = 32768, CLOSE = 1, SILENT = 2 };
enum { DISCOVER, ASK, UPLOAD, REQUESTS };

static const char found[] =
    "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
    "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
    "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
    "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";

typedef struct { const char *p; size_t n; int then; } answer;
#define SAY(s) {s, sizeof s - 1, 0}

// What the receiver does, and when the sender's callbacks give up. Zero: never.
typedef struct {
    answer to[REQUESTS];
    answer early;            // said at the first wait of /Upload
    int fail_wait, fail_check; // number of the call that gives up
    int fail_upload_wait;
    int cancel_accepted;     // check cancels as soon as consent is there
    int with;                // what the callback returns
} script;

typedef struct {
    const script *s;
    SSL *client, *server;
    aa_send_work *work;
    uint8_t got[REQUESTS][WIDE];
    size_t size[REQUESTS];
    int request, part; // being received, and how much of its answer was said
    int waits, checks, upload_waits, given_up, early_said;
} receiver;

static uint8_t jpeg[4096], before[4096];
static aa_snapshot photo;
static aa_send_work work;
static receiver rx;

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
                       WIDE - r->size[r->request], &n) == 1) r->size[r->request] += n;
    CHECK(r->size[r->request] < WIDE && SSL_get_error(r->server, 0) == SSL_ERROR_WANT_READ);
    ERR_clear_error();
}

static void say(receiver *r, const char *p, size_t n) {
    CHECK(!n || SSL_write(r->server, p, (int)n) == (int)n);
}

static int give_up(receiver *r) {
    ++r->given_up;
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
        }
    } else return give_up(r); // nothing more will come: the deadline passes
    return 0;
}

static int test_check(void *ctx) {
    receiver *r = ctx;
    CHECK(!r->given_up);
    if (++r->checks == r->s->fail_check ||
        (r->s->cancel_accepted && r->work->transfer.negotiation.state == AA_ACCEPTED))
        return give_up(r);
    return 0;
}

static link_ connect_pair(int version) {
    setup s = base(version);
    link_ l = prepare(&s);
    BIO *a, *b;
    CHECK(BIO_new_bio_pair(&a, NARROW, &b, WIDE));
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

static uint64_t written(SSL *ssl) { return BIO_number_written(SSL_get_wbio(ssl)); }

static void prepare_receiver(const script *s, link_ l) {
    memset(&rx, 0, sizeof rx);
    rx.s = s;
    rx.client = l.client;
    rx.server = l.server;
    rx.work = &work;
    memset(&work, 0xa5, sizeof work); // needs no initialisation
}

// Runs one script and checks what must hold after every outcome.
static aa_send_result play(int version, const script *s) {
    link_ l = connect_pair(version);
    prepare_receiver(s, l);
    aa_send_request q = request_for(l);
    uint64_t start = written(l.client);
    aa_send_result r = aa_send_photo(&q, &work);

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
    link_ l = connect_pair(v);
    prepare_receiver(&s, l);
    uint64_t start = written(l.client);
    aa_send_result r;
    for (int i = 0; i < 9; ++i) {
        aa_send_request q = request_for(l);
        switch (i) {
        case 0: q.ssl = NULL; break;
        case 1: q.peer = NULL; break;
        case 2: q.host = NULL; break;
        case 3: q.snapshot = NULL; break;
        case 4: q.offer = NULL; break;
        case 5: q.wait = NULL; break;
        case 6: q.check = NULL; break;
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
    l = connect_pair(v);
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
    l = connect_pair(v);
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

int main(int argc, char **argv) {
    CHECK(argc == 3);
    FILE *f = fopen(argv[1], "rb");
    CHECK(f);
    photo.bytes = fread(jpeg, 1, sizeof jpeg, f);
    CHECK(photo.bytes && photo.bytes < sizeof jpeg && !ferror(f) && !fclose(f));
    memcpy(before, jpeg, sizeof jpeg);
    photo.data = jpeg;
    strcpy(photo.name, "DSC01234.JPG");
    photo.body_bytes = aa_body_size(photo.name, photo.bytes);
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
        sweep(v, 0);
        sweep(v, 1);
        refused_before_writing(v);
    }
    identity *all[] = {&ca, &good};
    for (size_t i = 0; i < 2; ++i) { X509_free(all[i]->cert); EVP_PKEY_free(all[i]->key); }
    return 0;
}
