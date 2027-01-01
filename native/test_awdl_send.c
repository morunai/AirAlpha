// aa_lwip_send of a whole photo over awdl_netif.c and two simulated AWDL nodes to a scripted
// receiver on real lwIP and OpenSSL. The nodes, their clocks and the air are those of
// test_awdl_netif.c, whose cases are not run. The parent is the camera and the air, the child
// the phone. What the phone has got is in shared memory, which the lockstep makes safe.
// Computing takes no virtual time, so a time here is only that of the air and of waiting.
// Run by test_awdl_send.py: CASE exclusive|retry|shared LOSS-PERMILLE SLOTS-OF-THE-PHONE [SEED] JPEG
#define OPENSSL_SUPPRESS_DEPRECATED // RAND_set_rand_method
#define main netif_main
#include "test_awdl_netif.c"
#undef main
#include "lwip_send.h"
#include "lwip/priv/tcp_priv.h"
#include "tls_client.h"
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <sys/mman.h>

enum { DISCOVER, ASK, UPLOAD, REQUESTS, ROOM = 12 << 20, LARGE = 10000000, NOTIFY = 1, FIN = 2, RST = 4 };
typedef struct {
    int declines, accepted, overlapped;
    int ended[2];       // how each connection ended for the phone
    int answered;       // requests
    size_t size[REQUESTS];
    uint8_t got[REQUESTS][ROOM];
} record;
static record *seen;

// OpenSSL's random numbers, so that every run is the same. The seed differs in the child.
static int random_bytes(unsigned char *p, int n) {
    static uint64_t x = 88172645463325252u;
    if (child) x |= 1u << 20;
    for (int i = 0; i < n; ++i) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        p[i] = (unsigned char)(x >> 32);
    }
    return 1;
}
static int random_ready(void) { return 1; }
static const RAND_METHOD same_every_time = {.bytes = random_bytes, .pseudorand = random_bytes,
                                            .status = random_ready};

// ---- The phone ----

static const char found_reply[] =
    "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
    "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
    "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
    "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";
static const char yes[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
static const char no[] = "HTTP/1.1 401 No\r\nContent-Length: 0\r\n\r\n";

static SSL_CTX *tls;
static struct { struct tcp_pcb *pcb; SSL *ssl; int fin, closing; } R;
#define ENDED seen->ended[seen->accepted - 1]

static int anyone(int ok, X509_STORE_CTX *ctx) { (void)ok; (void)ctx; return 1; }
// As tcp_recved, but with a window of 64 KiB, as a phone has, and not that of lwipopts.h.
static void wide_recved(struct tcp_pcb *pcb) {
    pcb->rcv_wnd = 0xffff;
    tcp_update_rcv_ann_wnd(pcb);
}
static err_t rx_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    (void)arg; (void)err;
    if (!p) { R.fin = 1; ENDED |= FIN; return ERR_OK; }
    for (struct pbuf *q = p; q; q = q->next)
        CHECK(BIO_write(SSL_get_rbio(R.ssl), q->payload, q->len) == q->len);
    wide_recved(pcb);
    pbuf_free(p);
    return ERR_OK;
}
static void rx_error(void *arg, err_t err) {
    (void)arg;
    R.pcb = NULL;
    // If only our last ACK was lost the phone repeats its FIN, and a RST ends what is over.
    if (err == ERR_RST && R.closing != 2) ENDED |= RST;
}
static err_t rx_accept(void *arg, struct tcp_pcb *pcb, err_t err) {
    (void)arg;
    CHECK(err == ERR_OK && seen->accepted < 2);
    seen->overlapped += R.pcb && !R.fin;
    if (R.pcb) { tcp_err(R.pcb, NULL); tcp_abandon(R.pcb, 0); }
    SSL_free(R.ssl);
    memset(&R, 0, sizeof R);
    ++seen->accepted;
    CHECK((R.ssl = SSL_new(tls)));
    BIO *r = BIO_new(BIO_s_mem()), *w = BIO_new(BIO_s_mem());
    CHECK(r && w);
    SSL_set_bio(R.ssl, r, w);
    SSL_set_accept_state(R.ssl);
    R.pcb = pcb;
    wide_recved(pcb);
    tcp_recv(pcb, rx_recv);
    tcp_err(pcb, rx_error);
    return ERR_OK;
}
static int complete(int q) {
    const uint8_t *p = seen->got[q];
    size_t n = seen->size[q];
    if (q == UPLOAD) return n > 5 && !memcmp(p + n - 5, "0\r\n\r\n", 5);
    const char *end = memmem(p, n, "\r\n\r\n", 4), *length = memmem(p, n, "Content-Length: ", 16);
    return end && length && n == (size_t)(end + 4 - (const char *)p) + strtoul(length + 16, NULL, 10);
}
static void phone_app(void) {
    if (!R.pcb) return;
    ERR_clear_error();
    for (size_t n; seen->answered < REQUESTS;) {
        int q = seen->answered;
        if (SSL_read_ex(R.ssl, seen->got[q] + seen->size[q], ROOM - seen->size[q], &n) != 1) break;
        CHECK(seen->accepted == (q == DISCOVER ? 1 : 2));
        seen->size[q] += n;
        if (!complete(q)) continue;
        const char *say = q == DISCOVER ? found_reply : q == ASK && seen->declines ? no : yes;
        int size = q == DISCOVER ? (int)sizeof found_reply - 1 : (int)strlen(say);
        CHECK(SSL_write(R.ssl, say, size) == size);
        ++seen->answered;
    }
    unsigned char more;
    while (seen->answered == REQUESTS && SSL_read(R.ssl, &more, 1) > 0);
    ERR_clear_error();
    if (SSL_get_shutdown(R.ssl) & SSL_RECEIVED_SHUTDOWN) ENDED |= NOTIFY;
    if (R.fin && !R.closing) { SSL_shutdown(R.ssl); R.closing = 1; }
    char *bytes;
    long waiting;
    while ((waiting = BIO_get_mem_data(SSL_get_wbio(R.ssl), &bytes)) > 0 && tcp_sndbuf(R.pcb)) {
        uint8_t skip[1000];
        size_t n = LWIP_MIN(LWIP_MIN((size_t)waiting, sizeof skip), tcp_sndbuf(R.pcb));
        if (tcp_write(R.pcb, bytes, (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
        CHECK(BIO_read(SSL_get_wbio(R.ssl), skip, (int)n) == (int)n);
    }
    if (R.closing == 1 && waiting <= 0 && tcp_shutdown(R.pcb, 0, 1) == ERR_OK) R.closing = 2;
    tcp_output(R.pcb);
}
static void phone_tls(void) {
    char pem[AA_TLS_IDENTITY_MAX];
    size_t n = aa_tls_identity_new(pem);
    BIO *b = BIO_new_mem_buf(pem, (int)n), *k = BIO_new_mem_buf(pem, (int)n);
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
    EVP_PKEY *key = PEM_read_bio_PrivateKey(k, NULL, NULL, NULL);
    CHECK(x && key && (tls = SSL_CTX_new(TLS_server_method())));
    CHECK(SSL_CTX_use_certificate(tls, x) && SSL_CTX_use_PrivateKey(tls, key));
    SSL_CTX_set_verify(tls, SSL_VERIFY_PEER, anyone);
    CHECK(SSL_CTX_set_session_id_context(tls, (const unsigned char *)"x", 1));
    BIO_free(b);
    BIO_free(k);
    X509_free(x);
    EVP_PKEY_free(key);
}
_Noreturn static void phone_main(void) {
    static request q;
    static reply r;
    child = 1;
    phone_tls();
    start_side();
    CHECK(aa_awdl_netif_link_up(&nif) == AA_AWDL_OK);
    phone_start(rx_accept);
    app = phone_app;
    while (all(0, &q, sizeof q)) {
        step(&q, &r);
        if (!all(1, &r, sizeof r)) break;
    }
    exit(0);
}

// ---- The camera ----

static enum { NOTHING, PEER_LOST, PEER_BACK, PEER_BACK_EARLY, LINK_LOST } incident;
static int over, asked, accepted;
static unsigned known_downs, known_ups = 1; // of which the search has been told
static uint64_t happened, sent_then, deadline, upload_from, upload_to;

static unsigned woken;
static int woke(void) { return camera_woke != woken; }
static int user(void *ctx) { (void)ctx; CHECK(!over || incident == LINK_LOST); return AA_SEND_GO; }

static int pump(void *ctx, uint64_t until) {
    (void)ctx;
    CHECK(!over && until == deadline);
    offer(0, t_air, NULL, 0, 0); // what was sent since, and its timers
    woken = camera_woke;
    run(SECOND, woke);
    CHECK(t_air < 3000 * (uint64_t)SECOND);
    if (!upload_from && seen->size[UPLOAD]) upload_from = t_air;
    if (!upload_to && seen->answered == REQUESTS) upload_to = t_air;
    // As lwip_discover.c does it.
    if (downs > known_downs) { ++known_downs; aa_link_search_forget(&search, search.link, PHONE.mac, 1); }
    if (ups > known_ups) { ++known_ups; aa_link_search_back(&search, search.link, PHONE.mac); }
    if (phone_gone && incident != PEER_LOST && t_air > happened + 7 * SECOND) {
        phone_gone = 0;
        wants[1] = 1;
        last[1].deadline = t_air;
    }
    if (incident && !happened && (incident == PEER_BACK_EARLY ? asked == 20 : seen->size[UPLOAD] > 1000000)) {
        happened = t_air;
        if (incident != LINK_LOST) phone_gone = 1;
        else {
            CHECK(aa_awdl_netif_link_down(&nif) == AA_AWDL_OK);
            CHECK(aa_link_search_down(&search, netif_get_index(&nif.netif)) == AA_OK);
            sent_then = frames[0];
            over = 1;
        }
    }
    return AA_SEND_GO;
}
static int confirm(void *ctx, const aa_send_receiver_hint *hint) {
    (void)ctx;
    CHECK(!strcmp(hint->name, "iPhone") && seen->answered == 1);
    return ++asked < 20 ? AA_LWIP_SEND_ASKING : AA_SEND_GO;
}

static void on_accepted(void *ctx) {
    (void)ctx;
    CHECK(!accepted++ && seen->answered == UPLOAD && !seen->size[UPLOAD]);
}

static const aa_offer details = {
    .sender_name = "A6700", .sender_model = "ILCE-6700",
    .bundle_id = "org.example.sender", .sender_id = "0123456789ab",
    .transfer_id = "01234567-89ab-4def-8123-456789ABCDEF"};
static uint8_t jpeg[ROOM];
static size_t jpeg_size;

static aa_lwip_send_result send_photo(void) {
    static aa_lwip_send_work work;
    char identity[AA_TLS_IDENTITY_MAX];
    size_t pem_size = aa_tls_identity_new(identity);
    aa_snapshot photo = {.data = jpeg, .bytes = jpeg_size, .name = "DSC01234.JPG"};
    photo.body_bytes = aa_body_size(photo.name, photo.bytes);
    aa_endpoint e = {0};
    deadline = now(NULL) + 2000 * (uint64_t)SECOND;
    CHECK(aa_endpoint_select(&e, &search.peers, 0, search.link, now(NULL), deadline) == AA_ENDPOINT_OK);
    CHECK(aa_link_search_keep(&search, &e, 10 * SECOND) == AA_OK);
    aa_lwip_send_request s = {
        .endpoint = &e, .search = &search, .netif = &nif.netif, .pem = identity, .pem_size = pem_size,
        .now = now, .pump = pump, .confirm = confirm,
        .req = {.peer = AA_TLS_ANYONE, .host = "[fe80::77:ff:fe00:9]:8770", .snapshot = &photo,
                .offer = &details, .check = user},
        .air = {&nif, aa_awdl_netif_present, aa_awdl_netif_keep_awake}, .accepted = on_accepted};
    aa_lwip_send_result r = aa_lwip_send(&s, &work);
    CHECK(!tcp_active_pcbs && !tcp_tw_pcbs && !tcp_bound_pcbs);
    CHECK(seen->accepted >= 2 && (seen->accepted == 2 || incident == PEER_BACK_EARLY) && asked == 20);
    CHECK(accepted == !seen->declines && (!seen->overlapped || incident == PEER_BACK_EARLY));
    return r;
}

// Whether /Upload holds exactly the photo: the chunks without their 4 byte headers.
static int identical(void) {
    static uint8_t body[ROOM];
    const uint8_t *p = seen->got[UPLOAD], *end = p + seen->size[UPLOAD];
    size_t n = 0;
    CHECK((p = memmem(p, seen->size[UPLOAD], "\r\n\r\n", 4)));
    for (p += 4;;) {
        size_t size = strtoul((const char *)p, NULL, 16);
        CHECK((p = memmem(p, (size_t)(end - p), "\r\n", 2)));
        p += 2;
        if (!size) break;
        CHECK(size > 4 && size + 2 <= (size_t)(end - p) && n + size <= sizeof body);
        memcpy(body + n, p + 4, size - 4);
        n += size - 4;
        p += size + 2;
    }
    return p + 2 == end && memmem(body, n, jpeg, jpeg_size) && n < jpeg_size + 1000;
}
static void save(const char *name, int q) {
    FILE *f = fopen(name, "wb");
    CHECK(f && fwrite(seen->got[q], 1, seen->size[q], f) == seen->size[q] && !fclose(f));
}

int main(int argc, char **argv) {
    if (argc != 6 && argc != 7) return 2;
    if (argc == 7) random_state = (uint32_t)atoi(argv[5]);
    setvbuf(stdout, NULL, _IONBF, 0);
    CAMERA.shared = !strcmp(argv[2], "shared") ? 1 : !strcmp(argv[2], "retry") ? 2 : 0;
    loss = (uint32_t)atoi(argv[3]);
    off_from = atoi(argv[4]);
    incident = !strcmp(argv[1], "peerlost") ? PEER_LOST : !strcmp(argv[1], "peerback") ? PEER_BACK :
               !strcmp(argv[1], "peerback-early") ? PEER_BACK_EARLY : !strcmp(argv[1], "linklost") ? LINK_LOST : NOTHING;
    FILE *f = fopen(argv[argc - 1], "rb");
    CHECK(f && (jpeg_size = fread(jpeg, 1, sizeof jpeg, f)) > 2000000 && !fclose(f));
    if (!strcmp(argv[1], "large")) for (; jpeg_size < LARGE; ++jpeg_size) jpeg[jpeg_size] = (uint8_t)(rnd() >> 24);
    seen = mmap(NULL, sizeof *seen, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    CHECK(seen != MAP_FAILED && RAND_set_rand_method(&same_every_time));
    seen->declines = !strcmp(argv[1], "decline");

    int fd[2], status;
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    pid_t pid = fork();
    CHECK(pid >= 0);
    link_fd = fd[!pid];
    close(fd[!!pid]);
    if (!pid) phone_main();
    start_side();
    app = camera_app;
    begin();
    aa_lwip_mdns_stop(&mdns);
    aa_lwip_send_result r = send_photo();
    uint64_t end = t_air;

    if (incident == PEER_LOST) {
        // 5 s until it counts as lost, and 10 s in which it may come back.
        CHECK(happened && end - happened > 14 * (uint64_t)SECOND && end - happened < 18 * (uint64_t)SECOND);
        CHECK(r.send.outcome == AA_SEND_UNKNOWN && r.send.stage == AA_SEND_AT_UPLOAD);
        CHECK(r.send.stop == AA_SEND_FAILED && r.status == AA_ENDPOINT_GONE && seen->answered == UPLOAD);
    } else if (incident == LINK_LOST) {
        CHECK(r.send.outcome == AA_SEND_UNKNOWN && r.send.stage == AA_SEND_AT_UPLOAD);
        CHECK(r.send.stop == AA_SEND_FAILED && r.status == AA_LWIP_STREAM_LINK && end == happened);
        run(3 * SECOND, NULL);
        CHECK(frames[0] == sent_then && seen->answered == UPLOAD);
        // Up again: a new node, and nothing of the old connection.
        int ended = seen->ended[1];
        camera_link_up();
        offer(0, t_air, NULL, 0, 0);
        run(3 * SECOND, NULL);
        CHECK(frames[0] > sent_then && seen->ended[1] == ended);
        aa_lwip_mdns_stop(&mdns);
    } else {
        run(3 * SECOND, NULL); // the last ACK
        // The polite end is bounded, so at a high loss it may fail.
        CHECK(loss > 30 || incident || seen->ended[0] == (NOTIFY | FIN));
        if (seen->declines) {
            CHECK(r.send.outcome == AA_SEND_REFUSED && r.send.stage == AA_SEND_AT_ASK);
            CHECK(r.send.http_status == 401 && !seen->size[UPLOAD]);
        } else {
            CHECK(r.send.outcome == AA_SEND_ACKNOWLEDGED && !r.send.stop && !r.status);
            CHECK((loss > 30 || incident || seen->ended[1] == (NOTIFY | FIN)) && upload_to > upload_from);
            double t = (double)(upload_to - upload_from) / SECOND;
            printf("%.1f s, %.2f MB/s, end %.2f s, sent %llu, lost %llu, again %llu", t,
                   (double)jpeg_size / 1e6 / t, (double)(end - upload_to) / SECOND,
                   (unsigned long long)frames[0], (unsigned long long)lost, (unsigned long long)repeated);
            // 1.05 MB/s is the most with 12 Mbit/s and the phone always there.
            if (incident) CHECK(downs == 1 && ups == 2);
            if (loss <= 30 && !incident) CHECK((double)jpeg_size / 1e6 / t > 0.6 * off_from / 16);
            CHECK(identical());
            if (loss == 20 && off_from == 15) { // for the decoder in Python
                save("discover", DISCOVER);
                save("ask", ASK);
                save("upload", UPLOAD);
            }
        }
    }
    // Unicast only when the phone is there, but a radio repeats up to the edge of the slot.
    CHECK(last[1].missed <= (repeated ? repeated / 20 + 2 : 0));
    close(link_fd);
    CHECK(waitpid(pid, &status, 0) == pid && !status);
    return 0;
}
