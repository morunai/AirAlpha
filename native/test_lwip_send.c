// aa_lwip_send against a scripted receiver on real lwIP and OpenSSL in another process. The
// network, the lockstep, the virtual clock and the certificates are those of
// test_lwip_stream.c, whose main, cases and peer are not run. Frames go over one anonymous
// socketpair. What the receiver has seen is in shared memory, which the lockstep makes safe.
// Run by test_lwip_send.py, one case for each process. argv[2] is the JPEG. The photo-*
// cases write the received requests to the working directory.
#define main stream_main
#include "test_lwip_stream.c"
#undef main
#include "lwip_send.h"
#include <openssl/rand.h>
#include <sys/mman.h>
#include <sys/socket.h>

enum { DISCOVER, ASK, UPLOAD, REQUESTS, ROOM = 4 << 20,
       SMALL = 150000 }; // more than lwIP buffers
#define OK200 "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
#define NO406 "HTTP/1.1 406 No\r\nContent-Length: 2\r\n\r\nno"
#define NO413 "HTTP/1.1 413 Large\r\nContent-Length: 0\r\n\r\n"
#define SAY(s) {s, sizeof s - 1}

static const char found[] =
    "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
    "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
    "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
    "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";

// ---- The receiver ----

#define BIT(x) (1 << (x))
enum { KNOWN, UNKNOWN, CHANGES, CHANGES_UNKNOWN }; // its certificate
typedef struct {
    struct { const char *p; size_t n; } reply[REQUESTS]; // NULL: none
    int key;
    int closes;         // ends the first connection after its reply, as far as it can
    int once;           // takes no second connection
    size_t early;       // answers /Upload after that many bytes, if set
    int stays;          // does not end after the sender has
    int bad, how;       // so many connections after the first go wrong in this way
} script;
enum { ACCEPTS = 1, STRANGER, CHANGED, STRANGER_CHANGED, CLOSES, REFUSES_DISCOVER, DECLINES,
       SILENT, REJECTS, ONCE, STAYS, MUTE, NO_REPLY, EARLY, TALKS,
       BAD }; // BAD + 4 * how + number
enum { HANGS, RESETS, ENDS, REFUSES };
#define ALL {SAY(found), SAY(OK200), SAY(OK200)}
static const script scripts[] = {
    [ACCEPTS] = {.reply = ALL}, [STRANGER] = {.reply = ALL, .key = UNKNOWN},
    [CHANGED] = {.reply = ALL, .key = CHANGES},
    [STRANGER_CHANGED] = {.reply = ALL, .key = CHANGES_UNKNOWN},
    [CLOSES] = {.reply = ALL, .closes = 1}, [REFUSES_DISCOVER] = {.reply = {SAY(NO406)}},
    [DECLINES] = {.reply = {SAY(found), SAY(NO406)}}, [SILENT] = {.reply = {SAY(found)}},
    [REJECTS] = {.reply = {SAY(found), SAY(OK200), SAY(NO413)}, .early = 20000},
    [ONCE] = {.reply = ALL, .once = 1}, [STAYS] = {.reply = ALL, .stays = 1},
    [MUTE] = {.reply = ALL, .bad = -1}, [NO_REPLY] = {.reply = {SAY(found), SAY(OK200)}},
    [EARLY] = {.reply = ALL, .early = SMALL - 10000}, [TALKS] = {.reply = ALL},
#define WAY(w) [BAD + 4 * w + 1] = {.reply = ALL, .bad = 1, .how = w}, \
    [BAD + 4 * w + 2] = {.reply = ALL, .bad = 2, .how = w}, \
    [BAD + 4 * w + 3] = {.reply = ALL, .bad = 3, .how = w}
    WAY(HANGS), WAY(RESETS), WAY(ENDS), WAY(REFUSES)};

typedef struct {
    int accepted, overlapped;     // connections, and those that came before the last had ended
    int secured;                  // completed handshakes
    int ended[4];                 // how each connection ended for the receiver: NOTIFY, FIN, RST
    unsigned certificate[4];      // hash of what the sender showed on each, or 0
    size_t size[REQUESTS];
    int done[REQUESTS], on[REQUESTS]; // complete, and on which connection
    uint8_t got[REQUESTS][ROOM];
} record;
static record *seen; // shared, written only by the receiver

static X509 *certs[4];
static EVP_PKEY *keys[4];

static struct {
    const script *s;
    struct tcp_pcb *listener, *pcb;
    SSL *ssl;
    int version, secured, request, closing, fin, mute;
    uint32_t ended;
} R;

static int accept_any(int ok, X509_STORE_CTX *ctx) { (void)ok; (void)ctx; return 1; }

static void rx_drop(void) {
    if (R.pcb) { tcp_err(R.pcb, NULL); tcp_abandon(R.pcb, 0); }
    SSL_free(R.ssl);
    R.pcb = NULL;
    R.ssl = NULL;
}

static err_t rx_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    (void)arg; (void)err;
    if (!p) {
        R.fin = 1;
        seen->ended[seen->accepted - 1] |= BIT(FIN);
        return ERR_OK;
    }
    for (struct pbuf *q = p; q && !R.mute; q = q->next)
        CHECK(BIO_write(SSL_get_rbio(R.ssl), q->payload, q->len) == q->len);
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static void rx_error(void *arg, err_t err) {
    (void)arg;
    R.pcb = NULL;
    if (err == ERR_RST) seen->ended[seen->accepted - 1] |= BIT(RST);
}

static err_t rx_accept(void *arg, struct tcp_pcb *pcb, err_t err) {
    (void)arg;
    CHECK(err == ERR_OK && seen->accepted < 4);
    seen->overlapped += R.pcb && !R.fin;
    rx_drop();
    int before = seen->accepted++, second = before > 0;
    R.mute = R.s->bad < 0 || (second && R.s->how != REFUSES && before <= R.s->bad);
    if (R.mute && R.s->how == RESETS) { tcp_abort(pcb); return ERR_ABRT; }
    int k = R.s->key == KNOWN ? 0 : R.s->key == UNKNOWN ? 2 :
        (R.s->key == CHANGES ? 0 : 2) + second;
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    CHECK(c && SSL_CTX_set_min_proto_version(c, R.version) &&
          SSL_CTX_set_max_proto_version(c, R.version) &&
          SSL_CTX_use_certificate(c, certs[k]) && SSL_CTX_use_PrivateKey(c, keys[k]));
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER, accept_any); // asks for one, takes any or none
    CHECK(SSL_CTX_set_session_id_context(c, (const unsigned char *)"x", 1));
    CHECK((R.ssl = SSL_new(c)));
    SSL_CTX_free(c);
    BIO *r = BIO_new(BIO_s_mem()), *w = BIO_new(BIO_s_mem());
    CHECK(r && w);
    SSL_set_bio(R.ssl, r, w);
    SSL_set_accept_state(R.ssl);
    R.pcb = pcb;
    R.secured = R.closing = R.fin = 0;
    tcp_recv(pcb, rx_recv);
    tcp_err(pcb, rx_error);
    if (R.mute && R.s->how == ENDS) CHECK(tcp_shutdown(pcb, 0, 1) == ERR_OK);
    return ERR_OK;
}

static int complete(int request) {
    const uint8_t *p = seen->got[request];
    size_t n = seen->size[request];
    if (request == UPLOAD) return n > 5 && !memcmp(p + n - 5, "0\r\n\r\n", 5);
    const char *end = memmem(p, n, "\r\n\r\n", 4), *length = memmem(p, n, "Content-Length: ", 16);
    return end && length && n == (size_t)(end + 4 - (const char *)p) + strtoul(length + 16, NULL, 10);
}

static void rx_work(void) {
    if (!R.pcb || R.mute) return;
    ERR_clear_error();
    if (!R.secured && SSL_do_handshake(R.ssl) == 1) {
        R.secured = 1;
        X509 *x = SSL_get0_peer_certificate(R.ssl);
        unsigned char digest[32];
        if (x) CHECK(X509_digest(x, EVP_sha256(), digest, NULL));
        if (x) memcpy(&seen->certificate[seen->accepted - 1], digest, sizeof(unsigned));
        ++seen->secured;
        if (R.s == &scripts[TALKS] && seen->accepted > 1) CHECK(SSL_write(R.ssl, OK200, 10) == 10);
    }
    size_t n;
    while (R.secured && R.request < REQUESTS) {
        int q = R.request;
        if (SSL_read_ex(R.ssl, seen->got[q] + seen->size[q], ROOM - seen->size[q], &n) != 1) break;
        CHECK(!seen->done[q]);
        seen->on[q] = seen->accepted;
        seen->size[q] += n;
        int early = q == UPLOAD && R.s->early && seen->size[q] >= R.s->early;
        if (!complete(q) && !early) continue;
        seen->done[q] = 1;
        if (!R.s->reply[q].p) continue;
        CHECK(SSL_write(R.ssl, R.s->reply[q].p, (int)R.s->reply[q].n) == (int)R.s->reply[q].n);
        ++R.request;
        if (q == DISCOVER && R.s->closes) { SSL_shutdown(R.ssl); R.closing = 1; }
    }
    unsigned char more;
    while (R.request == REQUESTS && SSL_read(R.ssl, &more, 1) > 0); // up to the end
    if (R.secured && SSL_get_shutdown(R.ssl) & SSL_RECEIVED_SHUTDOWN)
        seen->ended[seen->accepted - 1] |= BIT(NOTIFY);
    if (R.fin && !R.closing && !R.s->stays) { SSL_shutdown(R.ssl); R.closing = 1; }
    ERR_clear_error();
    char *bytes;
    long waiting;
    while ((waiting = BIO_get_mem_data(SSL_get_wbio(R.ssl), &bytes)) > 0 && tcp_sndbuf(R.pcb)) {
        uint8_t skip[1000];
        n = LWIP_MIN(LWIP_MIN((size_t)waiting, sizeof skip), tcp_sndbuf(R.pcb));
        if (tcp_write(R.pcb, bytes, (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
        CHECK(BIO_read(SSL_get_wbio(R.ssl), skip, (int)n) == (int)n);
    }
    if (R.closing == 1 && waiting <= 0 && tcp_shutdown(R.pcb, 0, 1) == ERR_OK) R.closing = 2;
    tcp_output(R.pcb);
}

static void rx_listen(int on) {
    if (on == (R.listener != NULL)) return;
    if (!on) {
        CHECK(tcp_close(R.listener) == ERR_OK);
        R.listener = NULL;
        return;
    }
    struct tcp_pcb *l = tcp_new_ip_type(IPADDR_TYPE_V6);
    CHECK(l && tcp_bind(l, IP6_ADDR_ANY, PORT) == ERR_OK && (R.listener = tcp_listen(l)));
    tcp_accept(R.listener, rx_accept);
}

// Takes the orders of test_lwip_stream.c, but only STEP and NEW: script and TLS version, or
// 0 to end everything.
static void receiver_main(int fd) {
    static report none;
    is_peer = 1;
    alarm(140);
    CHECK(!aa_lwip_init());
    net_start(&net, 2);
    for (order o; all(fd, &o, sizeof o, 0);) {
        CHECK(transfer(fd, &in, 0));
        now_ms = o.now;
        if (o.op == NEW) {
            rx_drop();
            size_t clean = offsetof(record, got);
            memset(seen, 0, clean);
            R.request = 0;
            R.s = &scripts[o.value >> 16];
            R.version = (int)(o.value & 0xffff);
            rx_listen(o.value != 0);
        }
        receive_frames();
        rx_work();
        if (R.s && R.s->once && seen->accepted) rx_listen(0);
        if (R.s && R.s->how == REFUSES && R.s->bad && seen->accepted == 1) { // for so many attempts
            if (R.pcb && !R.fin) R.ended = now_ms;
            rx_listen(now_ms - R.ended > (uint32_t)R.s->bad * 520 - 200);
        }
        sys_check_timeouts();
        CHECK(all(fd, &none, sizeof none, 1) && transfer(fd, &out, 1));
    }
    _exit(0);
}

// ---- The sender ----

enum { NO_EVENT, CANCEL, PUMP_CANCELS, DEADLINE, PUMP_FAILS, LINK_LOST, LINK_LOST_UNTOLD,
       WITHDRAWN, RESELECTED, MORE_TIME, GONE, GIVES_UP, LINK_LOST_SAID, EVENTS };

typedef struct {
    // To set:
    int script, version;
    int open;               // AA_TLS_ANYONE
    const char *peer, *pem; // instead of what open needs
    int event, at;          // happens in this pump, or
    int then;               // another event, 3 pumps later
    size_t at_bytes;        // once the receiver has that much of /Upload
    int at_question;        // or when confirm is called so often
    int asks, answer;       // confirm answers at that call. 0: at the third
    int at_reply;           // or so many pumps after the receiver has answered /Upload, from 1
    uint32_t ms;            // until the deadline. 0: ten minutes
    size_t bytes;           // of the JPEG. 0: SMALL
    int lossy;
    aa_lwip_send_limits limits;
    // Found:
    int pumps, asked, last_pump, answered, over, cancel, checks;
    int sent, out_of_reach;   // TCP frames sent at the event, and whether none may follow
    aa_endpoint e;
    aa_link_search search;
    uint64_t deadline;
    uint32_t happened, returned; // when
    int accepted, awake;         // calls of these
    uint32_t awake_ms;
} sending;

static uint8_t *jpeg, *original;
static size_t jpeg_size;
static char identity[AA_TLS_IDENTITY_MAX];
static long live; // allocations of OpenSSL

static void *counted_new(size_t n, const char *f, int l) {
    void *p = allocate(n, f, l);
    live += p != NULL;
    return p;
}
static void *counted_resize(void *p, size_t n, const char *f, int l) {
    void *q = reallocate(p, n, f, l);
    live += !p && q;
    return q;
}
static void counted_free(void *p, const char *f, int l) {
    live -= p != NULL;
    release(p, f, l);
}

static uint64_t test_now(void *ctx) { (void)ctx; return now_ms += creep; }

static int test_cancel(void *ctx) {
    sending *t = ctx;
    CHECK(t->over < 2); // once it has given up it is not asked again
    ++t->checks;
    if (!t->cancel) return AA_SEND_GO;
    ++t->over;
    return AA_SEND_CANCELLED;
}

// 0 to go on, else what the pump returns.
static int happen(sending *t) {
    int event = t->event;
    t->event = t->then;
    t->then = NO_EVENT;
    t->at = t->event ? t->pumps + 3 : 0;
    t->at_bytes = 0;
    t->sent = tcp_out;
    t->happened = now_ms;
    switch (event) {
    case CANCEL: t->cancel = 1; break;
    case PUMP_CANCELS: t->over = 2; return AA_SEND_CANCELLED;
    case PUMP_FAILS: t->over = 2; return 77;
    case DEADLINE: now_ms = (uint32_t)t->deadline; break;
    case GIVES_UP: t->over = 2; return AA_SEND_FAILED;
    case LINK_LOST: case LINK_LOST_UNTOLD: case LINK_LOST_SAID:
        netif_set_link_down(&net);
        netif_set_down(&net);
        if (event != LINK_LOST_UNTOLD)
            CHECK(aa_link_search_down(&t->search, netif_get_index(&net)) == AA_OK);
        t->out_of_reach = 1;
        if (event == LINK_LOST_SAID) { t->over = 2; return AA_SEND_FAILED; }
        break;
    case GONE: drop_in = drop_out = 1; break; // the peer, without a word
    case WITHDRAWN: t->search.peers.count = 0; break;
    case MORE_TIME:
        CHECK(aa_endpoint_select(&t->e, &t->search.peers, 0, t->search.link, now_ms,
                                 t->deadline + 1000) == AA_ENDPOINT_OK);
        break;
    case RESELECTED:
        t->search.peers.peer[1] = t->search.peers.peer[0];
        memcpy(t->search.peers.peer[1].instance, "\5Other", 6);
        t->search.peers.count = 2;
        CHECK(aa_endpoint_select(&t->e, &t->search.peers, 1, t->search.link, now_ms,
                                 t->deadline) == AA_ENDPOINT_OK);
        break;
    }
    return AA_SEND_GO;
}

static int test_pump(void *ctx, uint64_t deadline) {
    sending *t = ctx;
    CHECK(!t->over && !t->out_of_reach && deadline == t->deadline && now_ms < deadline);
    CHECK(++t->pumps < 200000);
    turn();
    if (t->event && ((t->at && t->pumps == t->at) || (t->at_reply && seen->done[UPLOAD] && !--t->at_reply) ||
                     (t->at_bytes && seen->size[UPLOAD] >= t->at_bytes))) return happen(t);
    return AA_SEND_GO;
}

static int test_confirm(void *ctx, const aa_send_receiver_hint *hint) {
    sending *t = ctx;
    CHECK(!t->over && !t->out_of_reach && !t->answered && !strcmp(hint->name, "iPhone"));
    CHECK(now_ms < t->deadline && seen->done[DISCOVER] && seen->accepted == 1);
    // lwIP went on between two questions.
    CHECK(!t->asked++ || t->pumps == t->last_pump + 1);
    t->last_pump = t->pumps;
    if (t->event && t->asked == t->at_question) CHECK(!happen(t));
    if (t->asked < (t->asks ? t->asks : 3)) return AA_LWIP_SEND_ASKING;
    t->answered = 1;
    return t->answer;
}

// Once, after the receiver's yes and before the first byte of /Upload.
static void test_accepted(void *ctx) {
    sending *t = ctx;
    CHECK(!t->accepted++ && seen->done[ASK] && !seen->size[UPLOAD] && t->awake);
}
static uint32_t test_there(void *ctx, const uint8_t ipv6[16], uint32_t ms) {
    CHECK(ipv6[0] == 0xfe && ipv6[15] == 2 && ((sending *)ctx)->search.generation);
    return ms;
}
static void test_awake(void *ctx, const uint8_t ipv6[16], uint32_t ms) {
    sending *t = ctx;
    CHECK(ipv6[15] == 2 && (!ms || !t->over));
    ++t->awake;
    t->awake_ms = ms;
}

static int pass_wait(void *ctx, int writable) { (void)ctx; (void)writable; return 0; }

static const aa_offer details = {
    .sender_name = "A6700", .sender_model = "ILCE-6700",
    .bundle_id = "org.example.sender", .sender_id = "0123456789ab",
    .transfer_id = "01234567-89ab-4def-8123-456789ABCDEF"};

static aa_lwip_send_request request(sending *t, aa_snapshot *photo) {
    *photo = (aa_snapshot){.data = jpeg, .bytes = t->bytes ? t->bytes : SMALL, .name = "DSC01234.JPG"};
    photo->body_bytes = aa_body_size(photo->name, photo->bytes);
    memset(&t->search, 0, sizeof t->search);
    CHECK(aa_link_search_up(&t->search, netif_get_index(&net), now_ms, now_ms + 10000000) == AA_OK);
    aa_peer *p = &t->search.peers.peer[0];
    *p = (aa_peer){.port = PORT, .has_ipv6 = 1, .ipv6 = {0xfe, 0x80, [15] = 2}};
    memcpy(p->instance, "\5Phone", 6);
    memcpy(p->host, "\5phone\5local", 13);
    t->search.peers.count = 1;
    t->deadline = now_ms + (t->ms ? t->ms : 600000);
    CHECK(aa_endpoint_select(&t->e, &t->search.peers, 0, t->search.link, now_ms, t->deadline) == AA_ENDPOINT_OK);
    const char *pem = t->pem ? t->pem : t->open ? identity : ca_pem;
    return (aa_lwip_send_request){
        .endpoint = &t->e, .search = &t->search, .netif = &net, .pem = pem[0] ? pem : NULL,
        .pem_size = strlen(pem), .now = test_now, .pump = test_pump, .confirm = test_confirm,
        .req = {.peer = t->peer ? t->peer : t->open ? AA_TLS_ANYONE : NAME, .host = "[fe80::2]:8770",
                .snapshot = photo, .offer = &details, .check = test_cancel, .ctx = t},
        .limits = t->limits, .accepted = test_accepted,
        .air = {.ctx = t, .present = test_there, .keep_awake = test_awake}};
}

static int contains(const void *p, size_t n, const void *q, size_t m) {
    return memmem(p, n, q, m) != NULL;
}

// Runs one script and checks what holds after every outcome.
static aa_lwip_send_result play(sending *t) {
    aa_snapshot photo;
    drop_in = drop_out = lossy = 0;
    settle(500);
    tell(NEW, (uint32_t)t->script << 16 | (uint32_t)(t->version ? t->version : TLS1_3_VERSION));
    aa_lwip_send_request s = request(t, &photo);
    aa_lwip_send_work *work = malloc(sizeof *work);
    CHECK(work);
    memset(work, 0xa5, sizeof *work); // needs no initialisation
    lossy = t->lossy;
    aa_lwip_send_result r = aa_lwip_send(&s, work);
    lossy = 0;
    t->returned = now_ms;

    // Everything was released: memory, connections, and nothing more is sent or called.
    CHECK(!tcp_active_pcbs && !tcp_bound_pcbs && !tcp_tw_pcbs && !ERR_peek_error());
    if (t->out_of_reach) CHECK(tcp_out == t->sent);
    netif_set_up(&net);
    netif_set_link_up(&net);
    memset(work, 0xa5, sizeof *work);
    free(work);
    int checks = t->checks, sent = tcp_out;
    t->over = 2;
    drop_in = 1; // lwIP would answer late frames of the peer, which is not this connection
    settle(3000);
    drop_in = 0;
    CHECK(t->checks == checks && tcp_out == sent);
    CHECK(!memcmp(jpeg, original, jpeg_size));

    // Several connections, one after the other, with one request at most of each kind, and
    // the last two on the last one.
    CHECK(r.attempts <= AA_LWIP_SEND_ATTEMPTS && (t->script != ONCE || !r.send.stop || r.attempts == 3));
    CHECK(seen->accepted <= 1 + r.attempts && (t->lossy || !seen->overlapped));
    static const char *const verb[] = {"POST /Discover ", "POST /Ask ", "POST /Upload "};
    for (int i = 0; i < REQUESTS; ++i) if (seen->size[i]) {
        size_t n = strlen(verb[i]);
        CHECK(seen->on[i] == (i == DISCOVER ? 1 : seen->accepted));
        CHECK(seen->size[i] < n || !memcmp(seen->got[i], verb[i], n));
    }
    // The user's yes comes before anything else, and the outcome never claims too little.
    if (!t->answered || t->answer) CHECK(seen->accepted <= 1 && !seen->size[ASK]);
    if (r.send.outcome <= AA_SEND_REFUSED) CHECK(!seen->size[UPLOAD]);
    if (seen->size[UPLOAD]) CHECK(r.send.stage >= AA_SEND_AT_UPLOAD);
    CHECK(!t->accepted == (r.send.stage < AA_SEND_AT_UPLOAD) || r.send.outcome == AA_SEND_NOT_SENT);
    CHECK(!t->awake_ms && !t->pumps == !t->awake);
    int whole = seen->done[UPLOAD] && contains(seen->got[UPLOAD], seen->size[UPLOAD], "TRAILER!!!", 10);
    if (r.send.outcome == AA_SEND_ACKNOWLEDGED) CHECK((whole || t->script == EARLY) && !r.send.stop && r.send.http_status == 200);
    CHECK(r.send.stop ? 1 : !r.status && !r.error);
    CHECK((r.send.outcome == AA_SEND_NOT_SENT || r.send.outcome == AA_SEND_UNKNOWN) == (r.send.stop != 0));
    return r;
}

static void expect(const aa_lwip_send_result *r, aa_send_outcome outcome, aa_send_stage stage,
                   aa_send_stop stop, int status) {
    if (r->send.outcome != outcome || r->send.stage != stage || r->send.stop != stop || r->status != status)
        fprintf(stderr, "outcome %d stage %d stop %d status %d error %d tls %d http %d, not %d %d %d %d\n",
                r->send.outcome, r->send.stage, r->send.stop, r->status, r->error, r->send.tls_status,
                r->send.http_status, outcome, stage, stop, status);
    CHECK(r->send.outcome == outcome && r->send.stage == stage && r->send.stop == stop && r->status == status);
}
#define EXPECT(r, ...) do { const aa_lwip_send_result x = r; expect(&x, __VA_ARGS__); } while (0)

// ---- Cases ----

static void save(const char *name, int request) {
    FILE *f = fopen(name, "wb");
    CHECK(f && fwrite(seen->got[request], 1, seen->size[request], f) == seen->size[request] && !fclose(f));
}

enum { POLITE = BIT(NOTIFY) | BIT(FIN) }; // and no RST

static void photo(int version, int open, int bad_network) {
    sending t = {.script = open ? STRANGER : ACCEPTS, .version = version, .open = open,
                 .bytes = jpeg_size, .lossy = bad_network, .asks = 100};
    EXPECT(play(&t), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
    CHECK(t.asked == 100 && seen->secured == 2);
    if (!bad_network) CHECK(seen->ended[0] == POLITE && seen->ended[1] == POLITE);
    // The same identity both times, and none for a receiver that is verified.
    CHECK(seen->certificate[0] == seen->certificate[1] && !seen->certificate[0] == !open);
    save("discover", DISCOVER);
    save("ask", ASK);
    save("upload", UPLOAD);
}

static void case_strict12(void) { photo(TLS1_2_VERSION, 0, 0); }
static void case_strict13(void) { photo(TLS1_3_VERSION, 0, 0); }
static void case_open12(void) { photo(TLS1_2_VERSION, 1, 0); }
static void case_open13(void) { photo(TLS1_3_VERSION, 1, 0); }
static void case_lossy_photo(void) { photo(TLS1_3_VERSION, 0, 1); }

static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};

// Who the receiver is, for both kinds of trust.
static void case_trust(void) {
    for (int v = 0; v < 2; ++v) {
        // A key that changes is refused before /Ask, also with a certificate that is valid.
        sending a = {.script = CHANGED, .version = versions[v]};
        EXPECT(play(&a), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_FAILED, AA_LWIP_SEND_NEW_KEY);
        CHECK(seen->accepted == 2 && seen->secured >= 1 && !seen->size[ASK]);
        sending b = {.script = STRANGER_CHANGED, .version = versions[v], .open = 1};
        EXPECT(play(&b), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_FAILED, AA_LWIP_SEND_NEW_KEY);
        CHECK(seen->accepted == 2 && !seen->size[ASK]);

        // Not verified: one connection, no /Discover, no question, no other kind of trust.
        sending c = {.script = STRANGER, .version = versions[v]};
        EXPECT(play(&c), AA_SEND_NOT_SENT, AA_SEND_AT_START, AA_SEND_FAILED, AA_LWIP_SEND_TLS_FAILED);
        CHECK(seen->accepted == 1 && !seen->size[DISCOVER] && !c.asked);
        sending d = {.script = ACCEPTS, .version = versions[v], .peer = "other.test"};
        EXPECT(play(&d), AA_SEND_NOT_SENT, AA_SEND_AT_START, AA_SEND_FAILED, AA_LWIP_SEND_TLS_FAILED);
        CHECK(seen->accepted == 1 && !seen->size[DISCOVER] && !d.asked);
    }
    // An identity is no anchor, and the other way round.
    sending e = {.script = ACCEPTS, .pem = identity};
    EXPECT(play(&e), AA_SEND_NOT_SENT, AA_SEND_AT_START, AA_SEND_FAILED, AA_LWIP_SEND_TLS_SETUP);
    sending f = {.script = STRANGER, .pem = ca_pem, .open = 1};
    EXPECT(play(&f), AA_SEND_NOT_SENT, AA_SEND_AT_START, AA_SEND_FAILED, AA_LWIP_SEND_TLS_SETUP);
}

// No client certificate, which is possible only for AA_TLS_ANYONE.
static void case_no_identity(void) {
    for (int v = 0; v < 2; ++v) {
        sending t = {.script = STRANGER, .version = versions[v], .open = 1, .pem = ""};
        EXPECT(play(&t), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
        CHECK(seen->secured == 2 && !seen->certificate[0] && !seen->certificate[1]);
    }
    sending t = {.script = ACCEPTS, .pem = ""};
    EXPECT(play(&t), AA_SEND_NOT_SENT, AA_SEND_AT_START, AA_SEND_ARGUMENT, 0);
    CHECK(!seen->accepted);
}

static void case_answers(void) {
    for (int v = 0; v < 2; ++v) {
        sending no = {.script = ACCEPTS, .version = versions[v], .answer = AA_SEND_CANCELLED};
        EXPECT(play(&no), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_CANCELLED, 0);
        CHECK(seen->accepted == 1);
        sending odd = {.script = ACCEPTS, .version = versions[v], .answer = -1};
        EXPECT(play(&odd), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_WAIT_FAILED, 0);
        // The user never answers.
        sending never = {.script = ACCEPTS, .version = versions[v], .asks = 1 << 30, .ms = 30000};
        EXPECT(play(&never), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_TIMEOUT, AA_LWIP_STREAM_TIMEOUT);
        CHECK(never.asked > 100 && seen->accepted == 1);

        sending refused = {.script = REFUSES_DISCOVER, .version = versions[v]};
        EXPECT(play(&refused), AA_SEND_REFUSED, AA_SEND_AT_DISCOVER, AA_SEND_GO, 0);
        CHECK(!refused.asked);
        sending declined = {.script = DECLINES, .version = versions[v]};
        EXPECT(play(&declined), AA_SEND_REFUSED, AA_SEND_AT_ASK, AA_SEND_GO, 0);
        CHECK(seen->done[ASK]);
        sending silent = {.script = SILENT, .version = versions[v], .ms = 20000};
        EXPECT(play(&silent), AA_SEND_NOT_SENT, AA_SEND_AT_ASK, AA_SEND_TIMEOUT, AA_LWIP_STREAM_TIMEOUT);
        sending large = {.script = REJECTS, .version = versions[v], .bytes = 1000000};
        EXPECT(play(&large), AA_SEND_REJECTED, AA_SEND_AT_UPLOAD, AA_SEND_GO, 0);
        CHECK(seen->size[UPLOAD] < 500000);
        // The receiver may close after /Discover, but not refuse the second connection.
        sending closes = {.script = CLOSES, .version = versions[v], .asks = 50};
        EXPECT(play(&closes), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
        sending once = {.script = ONCE, .version = versions[v]};
        EXPECT(play(&once), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_FAILED, AA_LWIP_STREAM_RESET);
        CHECK(seen->accepted == 1);
    }
}

// How both connections end, whatever the receiver does with it.
static void case_endings(void) {
    for (int v = 0; v < 2; ++v) {
        uint32_t took[2];
        for (int i = 0; i < 2; ++i) {
            sending t = {.script = i ? STAYS : ACCEPTS, .version = versions[v]};
            uint32_t start = now_ms;
            EXPECT(play(&t), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
            took[i] = t.returned - start;
            CHECK(seen->ended[0] == POLITE && seen->ended[1] == POLITE);
        }
        // A receiver that has acknowledged but keeps its side open is not waited for long.
        CHECK(took[1] >= took[0] + 900 && took[1] <= took[0] + 1600);

        // It vanishes after its last reply, which still counts.
        sending gone = {.script = ACCEPTS, .version = versions[v], .event = GONE, .at_reply = 1};
        EXPECT(play(&gone), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
        CHECK(gone.returned - gone.happened >= 1900 && gone.returned - gone.happened <= 2300);
        // Or after the yes, before the first connection has ended.
        gone = (sending){.script = ACCEPTS, .version = versions[v], .event = GONE, .at_question = 3, .ms = 60000};
        CHECK(play(&gone).send.outcome == AA_SEND_NOT_SENT && seen->accepted == 1);

        // What ends the wait early does not change the success, and aborts.
        for (int event = CANCEL; event <= LINK_LOST_UNTOLD; ++event) {
            sending t = {.script = STAYS, .version = versions[v], .event = event, .at_reply = 2};
            EXPECT(play(&t), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
            CHECK(!t.event && (event == DEADLINE || t.returned - t.happened <= 60));
            if (event >= LINK_LOST) CHECK(!(seen->ended[1] & BIT(RST)));
        }
        // Aborts are still aborts.
        sending no = {.script = ACCEPTS, .version = versions[v], .answer = AA_SEND_CANCELLED};
        play(&no);
        CHECK(seen->ended[0] == BIT(RST));
        sending declined = {.script = DECLINES, .version = versions[v]};
        play(&declined);
        CHECK(seen->ended[0] == POLITE && seen->ended[1] == BIT(RST));
    }
}

// The selection changes while the user thinks.
static void case_selection(void) {
    sending a = {.script = ACCEPTS, .event = WITHDRAWN, .at_question = 2};
    EXPECT(play(&a), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_FAILED, AA_ENDPOINT_GONE);
    CHECK(!a.answered && seen->accepted == 1);
    // A receiver may stop advertising once it has accepted.
    sending w = {.script = ACCEPTS, .event = WITHDRAWN, .at_bytes = 50000};
    EXPECT(play(&w), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
    CHECK(!w.event);
    // The same address and deadline, but another peer.
    sending b = {.script = ACCEPTS, .event = RESELECTED, .at_question = 2};
    EXPECT(play(&b), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_FAILED, AA_ENDPOINT_CHANGED);
    CHECK(!b.answered && seen->accepted == 1);
    // There is no more time for the second connection.
    sending c = {.script = ACCEPTS, .event = MORE_TIME, .at_question = 2};
    EXPECT(play(&c), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_FAILED, AA_ENDPOINT_CHANGED);
    CHECK(!c.answered && seen->accepted == 1);
}

static const aa_send_stop after[EVENTS] = {
    [CANCEL] = AA_SEND_CANCELLED, [PUMP_CANCELS] = AA_SEND_CANCELLED,
    [DEADLINE] = AA_SEND_TIMEOUT, [PUMP_FAILS] = AA_SEND_WAIT_FAILED,
    [LINK_LOST] = AA_SEND_FAILED, [LINK_LOST_UNTOLD] = AA_SEND_FAILED,
    [GIVES_UP] = AA_SEND_FAILED, [LINK_LOST_SAID] = AA_SEND_FAILED};

static void case_mid_upload(void) {
    for (int event = CANCEL; event <= LINK_LOST_UNTOLD; ++event) {
        sending t = {.script = ACCEPTS, .event = event, .at_bytes = 1000000, .bytes = jpeg_size};
        aa_lwip_send_result r = play(&t);
        CHECK(!t.event && r.send.outcome == AA_SEND_UNKNOWN && r.send.stage == AA_SEND_AT_UPLOAD);
        CHECK(r.send.stop == after[event] && !seen->done[UPLOAD]);
        CHECK(seen->size[UPLOAD] >= 1000000 && seen->size[UPLOAD] < 1200000);
        if (event >= LINK_LOST) CHECK(r.status == AA_LWIP_STREAM_LINK);
    }
    // The deadline passes by itself while a bad network is still repeating frames.
    sending t = {.script = ACCEPTS, .lossy = 1, .ms = 3000, .bytes = jpeg_size};
    CHECK(play(&t).send.stop == AA_SEND_TIMEOUT);
}

// The second connection goes wrong a few times, before anything of /Ask.
static void case_attempts(void) {
    static const int last[] = {[HANGS] = AA_LWIP_SEND_NO_SETUP, [RESETS] = AA_LWIP_STREAM_RESET,
                               [ENDS] = AA_LWIP_SEND_CLOSED, [REFUSES] = AA_LWIP_STREAM_RESET};
    for (int v = 0; v < 2; ++v) for (int how = HANGS; how <= REFUSES; ++how) for (int bad = 1; bad <= 3; ++bad) {
        sending t = {.script = BAD + 4 * how + bad, .version = versions[v], .limits.setup = 2000};
        aa_lwip_send_result r = play(&t);
        if (bad < 3) EXPECT(r, AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
        else EXPECT(r, AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, how == HANGS ? AA_SEND_TIMEOUT : AA_SEND_FAILED, last[how]);
        CHECK(r.attempts == (bad < 3 ? bad + 1 : 3) && t.accepted == (bad < 3));
        CHECK(seen->accepted == (how == REFUSES ? 1 + (bad < 3) : 1 + r.attempts));
        // What is no accident is not tried again, and nothing after a cancel.
        sending c = {.script = BAD + 4 * how + 3, .version = versions[v], .limits.setup = 2000};
        play(&c);
        for (int event = CANCEL; event <= LINK_LOST_UNTOLD; ++event) {
            sending e = {.script = BAD + 4 * how + 3, .version = versions[v], .limits.setup = 2000,
                         .event = event, .at = c.pumps - 2 * bad};
            r = play(&e);
            CHECK(!e.event && r.send.outcome == AA_SEND_NOT_SENT && r.send.stage == AA_SEND_AT_DISCOVER);
            CHECK(r.send.stop == after[event] && !seen->size[ASK]);
        }
    }
    sending talks = {.script = TALKS, .version = TLS1_2_VERSION};
    EXPECT(play(&talks), AA_SEND_NOT_SENT, AA_SEND_AT_DISCOVER, AA_SEND_FAILED, AA_LWIP_SEND_EARLY_DATA);
    CHECK(seen->accepted == 2 && !seen->size[ASK]);
}

// Each limit, with its default and with another value. None holds up a transfer that goes on.
static void case_limits(void) {
    for (int own = 0; own < 2; ++own) {
        const aa_lwip_send_limits l = own ? (aa_lwip_send_limits){3000, 7000, 5000, 9000} : (aa_lwip_send_limits){0};
        const struct { int script, event; size_t at_bytes; aa_send_outcome outcome; aa_send_stage stage; int status; uint32_t ms; } hangs[] = {
            {MUTE, 0, 0, AA_SEND_NOT_SENT, AA_SEND_AT_START, AA_LWIP_SEND_NO_SETUP, own ? 3000 : AA_LWIP_SEND_SETUP_MS},
            {SILENT, 0, 0, AA_SEND_NOT_SENT, AA_SEND_AT_ASK, AA_LWIP_SEND_NO_ANSWER, own ? 7000 : AA_LWIP_SEND_ANSWER_MS},
            {ACCEPTS, GONE, 50000, AA_SEND_UNKNOWN, AA_SEND_AT_UPLOAD, AA_LWIP_SEND_NO_PROGRESS, own ? 5000 : AA_LWIP_SEND_PROGRESS_MS},
            {ACCEPTS, GONE, SMALL - 15000, AA_SEND_UNKNOWN, AA_SEND_AT_REPLY, AA_LWIP_SEND_NO_PROGRESS, own ? 5000 : AA_LWIP_SEND_PROGRESS_MS},
            {NO_REPLY, 0, 0, AA_SEND_UNKNOWN, AA_SEND_AT_REPLY, AA_LWIP_SEND_NO_REPLY, own ? 9000 : AA_LWIP_SEND_REPLY_MS}};
        for (size_t i = 0; i < sizeof hangs / sizeof *hangs; ++i) {
            sending t = {.script = hangs[i].script, .event = hangs[i].event, .at_bytes = hangs[i].at_bytes,
                         .ms = 3600000, .limits = l};
            uint32_t start = now_ms;
            EXPECT(play(&t), hangs[i].outcome, hangs[i].stage, AA_SEND_TIMEOUT, hangs[i].status);
            uint32_t took = t.returned - (t.happened ? t.happened : start);
            CHECK(took >= hangs[i].ms && took <= hangs[i].ms + 4000);
        }
        // The user may take longer than all of them.
        sending slow = {.script = ACCEPTS, .ms = 3600000, .limits = l, .asks = 20000};
        uint32_t start = now_ms;
        EXPECT(play(&slow), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
        CHECK(slow.returned - start > 200000);
    }
    // Shorter than the whole upload, but not than any pause in it.
    sending p = {.script = ACCEPTS, .bytes = jpeg_size, .limits.progress = 110};
    EXPECT(play(&p), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
    // The end of everything still comes first.
    sending t = {.script = SILENT, .ms = 5000};
    EXPECT(play(&t), AA_SEND_NOT_SENT, AA_SEND_AT_ASK, AA_SEND_TIMEOUT, AA_LWIP_STREAM_TIMEOUT);
}

// 200 while some bytes of /Upload are still on their way.
static void case_early_reply(void) {
    for (int v = 0; v < 2; ++v) {
        sending all = {.script = EARLY, .version = versions[v]};
        EXPECT(play(&all), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
        for (int then = NO_EVENT; then <= LINK_LOST_UNTOLD; ++then) {
            sending t = {.script = EARLY, .version = versions[v], .event = GONE, .at_reply = 1, .then = then};
            aa_lwip_send_result r = play(&t);
            EXPECT(r, AA_SEND_UNKNOWN, AA_SEND_AT_REPLY, then ? after[then] : AA_SEND_FAILED, AA_LWIP_SEND_EARLY_REPLY);
            CHECK(!t.event && r.send.http_status == 200 && r.stream.unacked);
            // The same after everything had arrived.
            sending late = {.script = STAYS, .version = versions[v], .event = GONE, .at_reply = 2, .then = then};
            EXPECT(play(&late), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
            CHECK(!late.event);
        }
    }
}

// The pump says AA_SEND_FAILED.
static void case_given_up(void) {
    const int pumps[] = {2, 10, 0};
    for (int i = 0; i < 3; ++i) for (int event = GIVES_UP; event <= LINK_LOST_SAID; ++event) {
        sending t = {.script = ACCEPTS, .event = event, .at = pumps[i], .at_bytes = pumps[i] ? 0 : 70000};
        aa_lwip_send_result r = play(&t);
        CHECK(!t.event && r.send.stop == AA_SEND_FAILED);
        CHECK(r.status == (event == GIVES_UP ? AA_LWIP_SEND_GIVEN_UP : AA_LINK_DOWN));
        CHECK((r.send.outcome == AA_SEND_UNKNOWN) == !pumps[i]);
    }
}

// A clock that advances each time it is read, as a real one does.
static void case_ticking(void) {
    for (creep = 1; creep < 4; ++creep) for (int v = 0; v < 2; ++v) {
        sending t = {.script = ACCEPTS, .version = versions[v], .open = 0, .ms = 3600000};
        EXPECT(play(&t), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
        sending b = {.script = BAD + 4 * RESETS + 2, .version = versions[v], .ms = 3600000};
        EXPECT(play(&b), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
        sending s = {.script = SILENT, .version = versions[v], .ms = 3600000};
        EXPECT(play(&s), AA_SEND_NOT_SENT, AA_SEND_AT_ASK, AA_SEND_TIMEOUT, AA_LWIP_SEND_NO_ANSWER);
        sending d = {.script = SILENT, .version = versions[v], .ms = 900};
        CHECK(play(&d).send.stop == AA_SEND_TIMEOUT);
    }
    creep = 0;
}

// What OpenSSL allocates only once.
static long warm_up(int version, int open) {
    for (int i = 0; i < 3; ++i) {
        sending t = {.script = open ? STRANGER : ACCEPTS, .version = version, .open = open};
        EXPECT(play(&t), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
    }
    return live;
}

// Each event at each pump, until the transfer is complete before it.
static void sweep(int event, int version, int open) {
    int seen_stage[5] = {0}, n = 0;
    const long before = warm_up(version, open);
    for (int at = 1;; ++at) {
        sending t = {.script = open ? STRANGER : ACCEPTS, .version = version, .open = open,
                     .event = event, .at = at};
        aa_lwip_send_result r = play(&t);
        CHECK(at < 5000);
        CHECK(live == before);
        if (t.event) { // it was over first
            CHECK(r.send.outcome == AA_SEND_ACKNOWLEDGED);
            break;
        }
        if (r.send.stop != after[event]) fprintf(stderr, "event %d at %d\n", event, at);
        // What had arrived with the event may have completed it.
        if (!r.send.stop) { CHECK(r.send.outcome == AA_SEND_ACKNOWLEDGED); continue; }
        CHECK(r.send.stop == after[event]);
        CHECK((r.send.outcome == AA_SEND_UNKNOWN) == (r.send.stage >= AA_SEND_AT_UPLOAD));
        if (event == LINK_LOST) CHECK(r.status == AA_LINK_DOWN || r.status == AA_LWIP_STREAM_LINK);
        if (event == LINK_LOST_UNTOLD) CHECK(r.status == AA_LWIP_STREAM_LINK);
        ++seen_stage[r.send.stage];
        ++n;
    }
    for (int i = 0; i < 5; ++i) CHECK(seen_stage[i]);
    CHECK(n > 20);
}

static void case_cancel(void) { sweep(CANCEL, TLS1_3_VERSION, 0); }
static void case_pump_cancels(void) { sweep(PUMP_CANCELS, TLS1_2_VERSION, 1); }
static void case_deadlines(void) { sweep(DEADLINE, TLS1_3_VERSION, 1); }
static void case_pump_fails(void) { sweep(PUMP_FAILS, TLS1_2_VERSION, 0); }
static void case_link_lost(void) { sweep(LINK_LOST, TLS1_3_VERSION, 0); }
static void case_link_untold(void) { sweep(LINK_LOST_UNTOLD, TLS1_2_VERSION, 1); }

static void case_lossy_sweep(void) {
    for (int i = 0; i < 20; ++i) {
        sending t = {.script = ACCEPTS, .version = versions[i & 1], .lossy = 1};
        EXPECT(play(&t), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
    }
}

// Without what the thread keeps, e.g. the texts of past errors.
static long settled(void) {
    unsigned char byte;
    OPENSSL_thread_stop();
    long now = live;
    // The random numbers of lwIP. Without memory for them the port aborts, as its README says.
    CHECK(RAND_bytes(&byte, 1) == 1);
    return now;
}

// One allocation of OpenSSL fails, at many points of a whole transfer.
static void case_openssl_memory(void) {
    enum { PLENTY = 1 << 30 };
    sending t = {.script = ACCEPTS};
    warm_up(TLS1_3_VERSION, 0);
    const long before = settled();
    countdown = PLENTY;
    play(&t);
    long total = PLENTY - countdown;
    int stages[5] = {0}, failed = 0, leaks = 0;
    for (long i = 0; i < total; i += total / 400 + 1) {
        t = (sending){.script = ACCEPTS};
        countdown = i;
        aa_lwip_send_result r = play(&t);
        countdown = -1;
        failed += r.send.stop != 0;
        ++stages[r.send.stage];
        if (r.send.stop) CHECK(r.send.stop == AA_SEND_FAILED);
        leaks += settled() != before;
    }
    CHECK(total > 1000 && failed > 20 && stages[0] && stages[1]);
    if (leaks) fprintf(stderr, "%d of these left memory behind\n", leaks);
    CHECK(!leaks);
}

static void case_lwip_memory(void) {
    sending t = {.script = ACCEPTS};
    struct tcp_pcb *held[MEMP_NUM_TCP_PCB];
    for (int i = 0; i < MEMP_NUM_TCP_PCB; ++i) CHECK((held[i] = memp_malloc(MEMP_TCP_PCB)));
    EXPECT(play(&t), AA_SEND_NOT_SENT, AA_SEND_AT_START, AA_SEND_FAILED, AA_LWIP_CONNECT_MEMORY);
    // One is enough for both connections, as the first has ended before the second.
    memp_free(MEMP_TCP_PCB, held[0]);
    t = (sending){.script = ACCEPTS};
    EXPECT(play(&t), AA_SEND_ACKNOWLEDGED, AA_SEND_AT_REPLY, AA_SEND_GO, 0);
    for (int i = 1; i < MEMP_NUM_TCP_PCB; ++i) memp_free(MEMP_TCP_PCB, held[i]);
}

static void case_arguments(void) {
    static aa_lwip_send_work work;
    static aa_photo_source source;
    aa_snapshot photo;
    for (int i = 0; i < 20; ++i) {
        sending t = {.script = ACCEPTS};
        t.open = i == 19;
        aa_lwip_send_request s = request(&t, &photo);
        switch (i) {
        case 0: s.endpoint = NULL; break;
        case 1: s.search = NULL; break;
        case 2: s.netif = NULL; break;
        case 3: s.pem = NULL; break;
        case 4: s.pem_size = 0; break;
        case 5: s.now = NULL; break;
        case 6: s.pump = NULL; break;
        case 7: s.confirm = NULL; break;
        case 8: s.req.ssl = (SSL *)&work; break;
        case 9: s.req.wait = pass_wait; break;
        case 10: s.req.check = NULL; break;
        case 11: s.req.peer = NULL; break;
        case 12: s.req.peer = ""; break;
        case 13: s.req.host = NULL; break;
        case 14: s.req.offer = NULL; break;
        case 15: s.req.snapshot = NULL; break;
        case 16: s.req.source = &source; break;
        case 19: s.pem = NULL; break; // but not the size
        }
        EXPECT(aa_lwip_send(i == 17 ? NULL : &s, i == 18 ? NULL : &work),
               AA_SEND_NOT_SENT, AA_SEND_AT_START, AA_SEND_ARGUMENT, 0);
        CHECK(!t.pumps && !t.checks && !t.e.status);
    }
    // Refused by what is joined here, before any frame.
    for (int i = 0; i < 4; ++i) {
        sending t = {.script = ACCEPTS};
        aa_lwip_send_request s = request(&t, &photo);
        int sent = tcp_out, status = 0;
        if (i == 0) { memset(&t.e, 0, sizeof t.e); status = AA_ENDPOINT_ARGUMENT; }
        if (i == 1) { s.netif = &other; status = AA_LWIP_CONNECT_SCOPE; }
        if (i == 2) { aa_link_search_down(&t.search, netif_get_index(&net)); status = AA_LINK_DOWN; }
        if (i == 3) { now_ms = (uint32_t)t.deadline; status = AA_ENDPOINT_EXPIRED; }
        EXPECT(aa_lwip_send(&s, &work), AA_SEND_NOT_SENT, AA_SEND_AT_START,
               i == 3 ? AA_SEND_TIMEOUT : AA_SEND_FAILED, status);
        CHECK(!t.pumps && tcp_out == sent && !tcp_active_pcbs && !tcp_bound_pcbs);
    }
}

static const struct { const char *name; void (*run)(void); } send_cases[] = {
    {"photo-strict12", case_strict12}, {"photo-strict13", case_strict13},
    {"photo-open12", case_open12}, {"photo-open13", case_open13}, {"photo-lossy", case_lossy_photo},
    {"trust", case_trust}, {"no-identity", case_no_identity}, {"answers", case_answers},
    {"endings", case_endings}, {"attempts", case_attempts}, {"limits", case_limits},
    {"early-reply", case_early_reply}, {"given-up", case_given_up}, {"ticking", case_ticking},
    {"selection", case_selection}, {"mid-upload", case_mid_upload}, {"cancel", case_cancel},
    {"pump-cancels", case_pump_cancels}, {"deadlines", case_deadlines},
    {"pump-fails", case_pump_fails}, {"link-lost", case_link_lost},
    {"link-untold", case_link_untold}, {"lossy-sweep", case_lossy_sweep},
    {"openssl-memory", case_openssl_memory}, {"lwip-memory", case_lwip_memory},
    {"arguments", case_arguments}};

static void make_receivers(void) {
    certificates();
    certs[0] = cert; keys[0] = key;
    for (int i = 1; i < 4; ++i) CHECK((keys[i] = EVP_EC_gen("P-256")));
    certs[1] = issue(keys[1], ca_cert, ca_key, "receiver", "DNS:" NAME);
    certs[2] = issue(keys[2], NULL, keys[2], "receiver", "DNS:" NAME);
    certs[3] = issue(keys[3], NULL, keys[3], "receiver", "DNS:" NAME);
    CHECK(aa_tls_identity_new(identity));
}

int main(int argc, char **argv) {
    size_t i = 0, n = sizeof send_cases / sizeof *send_cases;
    if (argc < 3) {
        for (; i < n; ++i) puts(send_cases[i].name);
        return 0;
    }
    while (i < n && strcmp(argv[1], send_cases[i].name)) ++i;
    CHECK(i < n);
    alarm(140);
    signal(SIGPIPE, SIG_IGN);
    CHECK(CRYPTO_set_mem_functions(counted_new, counted_resize, counted_free));
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    make_receivers();
    FILE *f = fopen(argv[2], "rb");
    CHECK(f && (jpeg = malloc(ROOM)) && (original = malloc(ROOM)));
    jpeg_size = fread(jpeg, 1, ROOM, f);
    CHECK(jpeg_size > 2000000 && jpeg_size < ROOM && !fclose(f));
    memcpy(original, jpeg, jpeg_size);

    int pair[2], result;
    seen = mmap(NULL, sizeof *seen, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    CHECK(seen != MAP_FAILED);
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair) && (peer_pid = fork()) >= 0);
    if (!peer_pid) {
        close(pair[0]);
        receiver_main(pair[1]);
    }
    close(pair[1]);
    to_peer = from_peer = pair[0];
    CHECK(!aa_lwip_init());
    net_start(&other, 1);
    net_start(&net, 1);
    settle(5000);
    resources before = measure();

    send_cases[i].run();
    drop_in = drop_out = lossy = 0;
    tell(NEW, 0);
    settle(20000);
    CHECK(!tcp_active_pcbs && !tcp_bound_pcbs && !tcp_tw_pcbs && !other_out);
    resources left = measure();
    CHECK(left.pcbs == before.pcbs && left.segments == before.segments);
    CHECK(left.pbufs == before.pbufs && left.pool == before.pool && left.heap == before.heap);
    close(to_peer);
    CHECK(waitpid(peer_pid, &result, 0) == peer_pid && WIFEXITED(result) && !WEXITSTATUS(result));
    return 0;
}
