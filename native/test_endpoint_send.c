// aa_endpoint_send on connections made by the real endpoint_tls.c, tls_client.c and
// OpenSSL, against a scripted receiver in the same process. Offline: every connection is
// an anonymous AF_UNIX socketpair. The fakes for connect, the counted close and free, the
// certificates and attempt() come from test_endpoint_tls_openssl.c, whose main is not run:
// test_endpoint_send.py links with endpoint_send_main as the entry point.
// argv[1] is the JPEG, argv[2] the directory for the accepted requests.
#include "test_endpoint_tls_openssl.c"

// NULL is ignored, as by the real one.
static void counted_free_any(SSL *ssl) { if (ssl) counted_free(ssl); }
#define close counted_close
#define aa_tls_client_free counted_free_any
#include "endpoint_send.c"
#undef close
#undef aa_tls_client_free

#define OK200 "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
#define NO406 "HTTP/1.1 406 No\r\nContent-Length: 2\r\n\r\nno"
#define NO500 "HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n"
#define SAY(s) {s, sizeof s - 1}

enum { DISCOVER, ASK, UPLOAD, REQUESTS, ROOM = 1 << 20 };
enum { YES, NO, LATE, TAMPER };        // what the user does
enum { READS = 0, STALLS, CLOSES };    // what the receiver does during /Upload

static const char found[] =
    "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
    "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
    "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
    "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";

typedef struct { const char *p; size_t n; } answer; // NULL: never answers
typedef struct { answer to[REQUESTS]; int user, upload; double seconds; } script;
static const script accepting = {.to = {SAY(found), SAY(OK200), SAY(OK200)}, .seconds = 10};

static struct {
    const script *s;
    SSL *server;
    int fd, request, confirms, upload_waits, gave_up;
    double deadline;
    size_t size[REQUESTS];
    aa_endpoint_tls_connection *c;
    aa_send_request *q;
} rx;
static uint8_t got[REQUESTS][ROOM], jpeg[ROOM / 2];
static aa_snapshot photo;
static aa_send_work work;
static const aa_offer details = {
    .sender_name = "A6700", .sender_model = "ILCE-6700",
    .bundle_id = "org.example.sender", .sender_id = "0123456789ab",
    .transfer_id = "01234567-89ab-4def-8123-456789ABCDEF"};

static void receive(void) {
    size_t n;
    int i = rx.request < REQUESTS ? rx.request : UPLOAD;
    while (SSL_read_ex(rx.server, got[i] + rx.size[i], ROOM - rx.size[i], &n) == 1)
        rx.size[i] += n;
    CHECK(rx.size[i] < ROOM);
    ERR_clear_error();
}

static int give_up(int why) { ++rx.gave_up; return why; }

static int test_check(void *ctx) {
    CHECK(ctx == &rx && !rx.gave_up);
    return now() < rx.deadline ? AA_SEND_GO : give_up(AA_SEND_TIMEOUT);
}

static int test_wait(void *ctx, int writable) {
    CHECK(ctx == &rx && !rx.gave_up && !os.frees && !os.closes);
    if (writable && rx.request == UPLOAD) {
        ++rx.upload_waits;
        if (rx.s->upload == CLOSES) SSL_shutdown(rx.server);
    }
    if (!(rx.request == UPLOAD && rx.s->upload == STALLS)) receive();
    if (!writable && rx.request < REQUESTS && rx.size[rx.request]) {
        answer a = rx.s->to[rx.request];
        if (a.p) {
            CHECK(SSL_write(rx.server, a.p, (int)a.n) == (int)a.n);
            ++rx.request;
        }
    }
    double left = rx.deadline - now();
    struct pollfd p = {rx.fd, writable ? POLLOUT : POLLIN, 0};
    int n = poll(&p, 1, left > 0 ? (int)(left * 1000) + 1 : 0);
    CHECK(n >= 0);
    return n ? AA_SEND_GO : give_up(AA_SEND_TIMEOUT);
}

static int test_confirm(void *ctx, const aa_send_receiver_hint *hint) {
    CHECK(ctx == &rx && !rx.confirms++ && !strcmp(hint->name, "iPhone"));
    receive();
    CHECK(rx.request == ASK && rx.size[DISCOVER] && !rx.size[ASK]);
    CHECK(!rx.c->ssl && rx.c->fd == -1); // already taken over
    switch (rx.s->user) {
    case NO: return give_up(AA_SEND_CANCELLED);
    case LATE: rx.deadline = 0; break;
    case TAMPER: // the request in use is a copy
        rx.q->peer = "other.test";
        rx.q->ssl = rx.server;
        rx.q->snapshot = NULL;
        break;
    }
    return AA_SEND_GO;
}

typedef struct { sockets s; SSL *server; aa_endpoint_tls_connection c; } verified_link;

static verified_link ready(int version, const char *trusted_peer) {
    verified_link l = {.s = open_pair()};
    nonblocking(l.s.far);
    l.server = serve(l.s.far, version);
    aa_endpoint_tls t = {0};
    int done, reason;
    CHECK(attempt(&t, l.server, l.s, trusted_peer, ca_pem, &l.c, &done, &reason) ==
          AA_ENDPOINT_TLS_READY);
    CHECK(done && l.c.ssl && l.c.fd == l.s.near);
    return l;
}

static aa_send_request prepare(const script *s, verified_link *l, aa_send_request *q) {
    memset(&rx, 0, sizeof rx);
    rx.s = s;
    rx.server = l->server;
    rx.fd = l->c.fd;
    rx.deadline = now() + s->seconds;
    rx.c = &l->c;
    rx.q = q;
    return (aa_send_request){.host = HOST, .snapshot = &photo, .offer = &details,
                             .wait = test_wait, .check = test_check, .ctx = &rx};
}

// Freed once and then closed once, checked by the counters, and the receiver sees the
// end of the stream without close_notify.
static void ended(verified_link *l) {
    CHECK(os.frees == 1 && os.closes == 1 && !l->c.ssl && l->c.fd == -1);
    CHECK(fcntl(l->s.near, F_GETFD) == -1 && errno == EBADF);
    receive();
    CHECK(!(SSL_get_shutdown(l->server) & SSL_RECEIVED_SHUTDOWN));
    char byte;
    CHECK(recv(l->s.far, &byte, 1, MSG_DONTWAIT) == 0);
    // What is gone cannot be sent on or released again.
    aa_send_request q = {.host = HOST};
    aa_send_result r = aa_endpoint_send(&l->c, &q, &work, test_confirm);
    CHECK(r.stop == AA_SEND_ARGUMENT && !r.outcome && !r.stage);
    CHECK(os.frees == 1 && os.closes == 1);
    SSL_free(l->server);
    CHECK(!close(l->s.far));
    ERR_clear_error();
}

static void expect(int v, const char *what, const char *trusted_peer, script s,
                   aa_send_outcome outcome, aa_send_stage stage, aa_send_stop stop, int http) {
    verified_link l = ready(v, trusted_peer);
    aa_send_request q;
    q = prepare(&s, &l, &q);
    aa_send_result r = aa_endpoint_send(&l.c, &q, &work, test_confirm);
    if (r.outcome != outcome || r.stage != stage || r.stop != stop || r.http_status != http) {
        fprintf(stderr, "%s: outcome %d stage %d stop %d http %d tls %d\n", what, r.outcome,
                r.stage, r.stop, r.http_status, r.tls_status);
        exit(1);
    }
    ended(&l);
    static const char *const verb[] = {"POST /Discover ", "POST /Ask ", "POST /Upload "};
    for (int i = 0; i < REQUESTS; ++i) {
        CHECK(!!rx.size[i] == ((int)stage > i));
        CHECK(!rx.size[i] || !memcmp(got[i], verb[i], strlen(verb[i])));
    }
    CHECK(rx.confirms == (stage > AA_SEND_AT_DISCOVER || http == 200));
    printf("  %s\n", what);
}

static void rejected_arguments(int v) {
    static const char *const what[] = {"request", "work", "confirm", "peer given", "same peer given",
                                       "ssl given", "host", "photo", "other socket"};
    for (int i = 0; i < 9; ++i) {
        verified_link l = ready(v, PEER);
        aa_send_request q;
        q = prepare(&accepting, &l, &q);
        sockets unrelated = {-1, -1};
        switch (i) {
        case 3: q.peer = "other.test"; break;
        case 4: q.peer = PEER; break;
        case 5: q.ssl = l.c.ssl; break;
        case 6: q.host = NULL; break;
        case 7: q.snapshot = NULL; break;
        case 8: // an fd that is not the one under the SSL. Both given things are released
            unrelated = open_pair();
            l.c.fd = os.fd = unrelated.near;
            break;
        }
        aa_send_result r = aa_endpoint_send(&l.c, i == 0 ? NULL : &q, i == 1 ? NULL : &work,
                                            i == 2 ? NULL : test_confirm);
        CHECK(r.outcome == AA_SEND_NOT_SENT && !r.stage && r.stop == AA_SEND_ARGUMENT);
        CHECK(!rx.confirms);
        if (i == 8) {
            CHECK(!close(l.s.near) && !close(unrelated.far));
        }
        ended(&l);
        CHECK(!rx.size[DISCOVER]);
        printf("  refused and released: %s\n", what[i]);
    }
    CHECK(aa_endpoint_send(NULL, NULL, NULL, NULL).stop == AA_SEND_ARGUMENT);

    // No expected name to read back: not replaced by a guess. Only reachable by misuse.
    verified_link l = ready(v, PEER);
    aa_send_request q;
    q = prepare(&accepting, &l, &q);
    CHECK(X509_VERIFY_PARAM_set1_host(SSL_get0_param(l.c.ssl), NULL, 0) == 1);
    aa_send_result r = aa_endpoint_send(&l.c, &q, &work, test_confirm);
    CHECK(r.outcome == AA_SEND_NOT_SENT && !r.stage && r.stop == AA_SEND_FAILED);
    ended(&l);
    CHECK(!rx.size[DISCOVER]);

    // The identity of the connection is checked against the certificate again.
    l = ready(v, PEER);
    q = prepare(&accepting, &l, &q);
    CHECK(X509_VERIFY_PARAM_set1_host(SSL_get0_param(l.c.ssl), "other.test", 0) == 1);
    r = aa_endpoint_send(&l.c, &q, &work, test_confirm);
    CHECK(r.outcome == AA_SEND_NOT_SENT && !r.stage && r.stop == AA_SEND_FAILED);
    ended(&l);
    CHECK(!rx.size[DISCOVER] && !rx.confirms);
    puts("  refused and released: no identity, identity not in the certificate");
}

static void save(const char *dir, int v, int i, const char *name) {
    char path[1024];
    int n = snprintf(path, sizeof path, "%s/%x-%s", dir, (unsigned)v, name);
    CHECK(n > 0 && (size_t)n < sizeof path);
    FILE *f = fopen(path, "wbx");
    CHECK(f && fwrite(got[i], 1, rx.size[i], f) == rx.size[i] && !fclose(f));
}

// The leaf of test_tls_fd.c with an IP address instead of the DNS name.
static identity address_leaf(void) {
    identity id = make(&ca, "address");
    int at = X509_get_ext_by_NID(id.cert, NID_subject_alt_name, -1);
    CHECK(at >= 0);
    X509_EXTENSION_free(X509_delete_ext(id.cert, at));
    extension(id.cert, ca.cert, NID_subject_alt_name, "IP:2001:db8::7");
    CHECK(X509_sign(id.cert, ca.key, EVP_sha256()));
    return id;
}

static void scenarios(int v, const char *dir) {
    script s = accepting;
    expect(v, "acknowledged", PEER, s, AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 200);
    CHECK(rx.upload_waits);
    save(dir, v, DISCOVER, "discover");
    save(dir, v, ASK, "ask");
    save(dir, v, UPLOAD, "upload");
    s.user = TAMPER;
    expect(v, "request changed while asking, without effect", PEER, s,
           AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 200);
    s.user = NO;
    expect(v, "user said no", PEER, s,
           AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_CANCELLED, 200);
    s.user = LATE;
    expect(v, "yes after the deadline", PEER, s,
           AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_TIMEOUT, 200);
    s = accepting;
    s.seconds = 0;
    expect(v, "deadline passed before the send", PEER, s,
           AA_SEND_NOT_SENT, AA_SEND_AT_START, AA_SEND_TIMEOUT, 0);
    s = accepting;
    s.to[DISCOVER] = (answer)SAY(NO406);
    expect(v, "discover refused", PEER, s,
           AA_SEND_REFUSED, AA_SEND_AT_DISCOVER, AA_SEND_GO, 406);
    s = accepting;
    s.to[ASK] = (answer)SAY(NO406);
    expect(v, "ask refused", PEER, s, AA_SEND_REFUSED, AA_SEND_AT_ASK, AA_SEND_GO, 406);
    s.to[ASK] = (answer){NULL, 0};
    s.seconds = 0.5;
    expect(v, "ask not answered in time", PEER, s,
           AA_SEND_NOT_SENT, AA_SEND_AT_ASK, AA_SEND_TIMEOUT, 0);
    s = accepting;
    s.to[UPLOAD] = (answer)SAY(NO500);
    expect(v, "upload rejected", PEER, s,
           AA_SEND_REJECTED, AA_SEND_AT_REPLY, AA_SEND_GO, 500);
    s.to[UPLOAD] = (answer){NULL, 0};
    s.seconds = 0.5;
    expect(v, "upload not answered in time, delivery unknown", PEER, s,
           AA_SEND_UNKNOWN, AA_SEND_AT_REPLY, AA_SEND_TIMEOUT, 0);
    s.upload = STALLS;
    expect(v, "upload stalled until the deadline, delivery unknown", PEER, s,
           AA_SEND_UNKNOWN, AA_SEND_AT_UPLOAD, AA_SEND_TIMEOUT, 0);
    s = accepting;
    s.upload = CLOSES;
    expect(v, "closed during the upload, delivery unknown", PEER, s,
           AA_SEND_UNKNOWN, AA_SEND_AT_UPLOAD, AA_SEND_FAILED, 0);

    identity named = leaf;
    leaf = address_leaf();
    expect(v, "trusted IP address literal", "2001:db8::7", accepting,
           AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 200);
    drop(leaf);
    leaf = named;
    rejected_arguments(v);
}

int endpoint_send_main(int argc, char **argv) {
    CHECK(argc == 3 && signal(SIGPIPE, SIG_IGN) != SIG_ERR);
    FILE *f = fopen(argv[1], "rb");
    CHECK(f);
    photo.bytes = fread(jpeg, 1, sizeof jpeg, f);
    CHECK(photo.bytes && photo.bytes < sizeof jpeg && !ferror(f) && !fclose(f));
    photo.data = jpeg;
    strcpy(photo.name, "DSC01234.JPG");
    photo.body_bytes = aa_body_size(photo.name, photo.bytes);
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)); // no openssl.cnf
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca = make(NULL, "AirAlpha test CA");
    leaf = make(&ca, "receiver");
    ca_pem = text(ca.cert);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        printf("TLS 1.%d\n", v - TLS1_2_VERSION + 2);
        scenarios(v, argv[2]);
    }
    drop(ca); drop(leaf);
    free(ca_pem);
    return fflush(stdout) ? 1 : 0;
}
