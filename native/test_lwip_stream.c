// aa_lwip_stream over real lwIP TCP. Two processes, as lwIP is global: this one is the
// client, a forked one is the peer. They exchange Ethernet frames as bytes over two
// anonymous pipes, in lockstep: the peer runs only while the client waits for its reply.
// No sockets, interfaces or files. The clock is virtual, so every run is the same except
// for random numbers inside lwIP and OpenSSL.
// Run by test_lwip_stream.py, one case for each process.
#include "lwip_stream.h"
#include "port.h"
#include "tls_client.h"
#include "lwip/ethip6.h"
#include "lwip/mem.h"
#include "lwip/memp.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/nd6_priv.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "netif/ethernet.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s line %d: %s\n", \
    is_peer ? "peer" : "client", __LINE__, #x); ERR_print_errors_fp(stderr); _exit(1); } } while (0)
#define NAME "receiver.test"
enum { PORT = 8770, FRAME = 1514, QUEUE = 512 };

static int is_peer;
static uint32_t now_ms = 1000;
static uint32_t creep; // by so much the clock advances each time it is read

// port.c calls this one. OpenSSL is a separate library and keeps the real clock.
int clock_gettime(clockid_t id, struct timespec *t) {
    (void)id;
    now_ms += creep;
    t->tv_sec = now_ms / 1000;
    t->tv_nsec = (long)(now_ms % 1000) * 1000000;
    return 0;
}

// Different in each direction, and no shift or swap within a stream looks the same.
static uint8_t pattern(int from_peer, size_t i) {
    uint32_t x = (uint32_t)i * 2654435761u + (from_peer ? 0x9e3779b9u : 0);
    x ^= x >> 15;
    x *= 2246822519u;
    return (uint8_t)(x >> 24);
}

static uint32_t dice(void) {
    static uint32_t x = 1;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return x;
}

// ---- Frames ----

typedef struct { uint16_t size; uint8_t data[FRAME]; } frame;
typedef struct { uint32_t count; frame at[QUEUE]; } queue;
static queue out, in; // of this process

static void put(queue *q, const uint8_t *data, size_t size) {
    CHECK(q->count < QUEUE && size && size <= FRAME);
    q->at[q->count].size = (uint16_t)size;
    memcpy(q->at[q->count++].data, data, size);
}

static int is_tcp(const frame *f) {
    return f->size >= 74 && f->data[12] == 0x86 && f->data[13] == 0xdd && f->data[20] == 6;
}

static struct netif net, other;
static int tcp_out, rst_out;       // TCP frames that the client put on the wire
static int data_out;               // bytes of data in them
static int other_out;              // TCP frames sent on the wrong interface
static void (*during_output)(void);

// Every byte of the client's connection as it was first sent, by sequence number. No byte may
// ever change, and nothing may follow the FIN.
static struct { uint32_t start, end, fin; int ended; uint8_t byte[1 << 20]; } tape;
static uint32_t read32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static void record_frame(const frame *f) {
    const uint8_t *tcp = f->data + 54;
    uint32_t seq = read32(tcp + 4), size = f->size - 54u - (tcp[12] >> 4) * 4u;
    if (tcp[13] & TCP_RST) return;
    if (tcp[13] & TCP_SYN) { tape.start = tape.end = seq + 1; tape.ended = 0; return; }
    for (uint32_t i = 0; i < size; ++i, ++seq) {
        uint8_t byte = f->data[f->size - size + i], *kept = &tape.byte[seq % sizeof tape.byte];
        CHECK(!tape.ended || TCP_SEQ_LT(seq, tape.fin));
        if (TCP_SEQ_LT(seq, tape.end)) {
            if (tape.end - seq <= sizeof tape.byte) CHECK(*kept == byte);
        } else {
            CHECK(seq == tape.end++);
            *kept = byte;
        }
    }
    if (!(tcp[13] & TCP_FIN)) return;
    CHECK(seq == tape.end && (!tape.ended || tape.fin == seq));
    tape.ended = 1;
    tape.fin = seq;
}

static err_t link_output(struct netif *n, struct pbuf *p) {
    frame f = {.size = p->tot_len};
    CHECK(p->tot_len <= FRAME && pbuf_copy_partial(p, f.data, p->tot_len, 0) == p->tot_len);
    if (n == &other) {
        other_out += is_tcp(&f);
        return ERR_OK;
    }
    // As the header asks: nothing gets out while the link is down, whoever sent it.
    if (!netif_is_up(n) || !netif_is_link_up(n)) return ERR_IF;
    put(&out, f.data, f.size);
    if (is_tcp(&f)) {
        if (!is_peer) record_frame(&f);
        ++tcp_out;
        rst_out += (f.data[67] & TCP_RST) != 0;
        data_out += f.size - 54 - (f.data[66] >> 4) * 4;
        if (during_output) during_output();
    }
    return ERR_OK;
}

static err_t net_init(struct netif *n) {
    static uint8_t last;
    n->name[0] = 'a'; n->name[1] = 'a';
    n->mtu = 1500;
    n->hwaddr_len = 6;
    memcpy(n->hwaddr, "\x02\0\0\0\0", 5);
    n->hwaddr[5] = (uint8_t)((is_peer ? 0x20 : 0x10) + last++);
    n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHERNET | NETIF_FLAG_MLD6;
    n->output_ip6 = ethip6_output;
    n->linkoutput = link_output;
    return ERR_OK;
}

static void address(ip6_addr_t *a, uint8_t last, struct netif *n) {
    uint8_t bytes[16] = {0xfe, 0x80, [15] = last};
    ip6_addr_set_zero(a);
    memcpy(a->addr, bytes, 16);
    if (n) ip6_addr_assign_zone(a, IP6_UNICAST, n);
}

static void net_start(struct netif *n, uint8_t last) {
    ip6_addr_t a;
    CHECK(netif_add(n, NULL, net_init, ethernet_input));
    address(&a, last, n);
    netif_ip6_addr_set(n, 0, &a);
    netif_ip6_addr_set_state(n, 0, IP6_ADDR_PREFERRED);
    netif_set_up(n);
    netif_set_link_up(n);
}

static void receive_frames(void) {
    for (uint32_t i = 0; i < in.count; ++i) {
        struct pbuf *p = pbuf_alloc(PBUF_RAW, in.at[i].size, PBUF_POOL);
        if (!p) continue; // as on a real interface, TCP repeats it
        CHECK(pbuf_take(p, in.at[i].data, in.at[i].size) == ERR_OK);
        if (net.input(p, &net) != ERR_OK) pbuf_free(p);
    }
    in.count = 0;
}

static int all(int fd, void *data, size_t size, int writing) {
    for (uint8_t *p = data; size;) {
        ssize_t n = writing ? write(fd, p, size) : read(fd, p, size);
        if (n <= 0) return 0;
        p += n;
        size -= (size_t)n;
    }
    return 1;
}

static int transfer(int fd, queue *q, int writing) {
    if (!all(fd, &q->count, sizeof q->count, writing) || q->count > QUEUE) return 0;
    for (uint32_t i = 0; i < q->count; ++i)
        if (!all(fd, &q->at[i].size, sizeof q->at[i].size, writing) ||
            q->at[i].size > FRAME || !all(fd, q->at[i].data, q->at[i].size, writing)) return 0;
    if (writing) q->count = 0;
    return 1;
}

// ---- The peer process ----

enum { STEP, NEW, SEND, HOLD, FIN, NOTIFY, RST, WIDE };
typedef struct { uint32_t op, value, now; } order;
typedef struct {
    int32_t accepted, live, eof, error; // error is the lwIP err_t that ended it
    int32_t ready, notified;            // TLS handshake done, close_notify received
    uint32_t received, sent;            // application bytes, all received ones were checked
} report;

static X509 *ca_cert, *cert;
static EVP_PKEY *ca_key, *key;
static char *ca_pem;

static struct {
    report r;
    struct tcp_pcb *pcb;
    SSL *ssl;
    uint32_t to_send, credit;
    int hold, fin, notify, wide;
} P;

static void peer_take(const uint8_t *data, size_t size) {
    for (size_t i = 0; i < size; ++i) CHECK(data[i] == pattern(0, P.r.received + i));
    P.r.received += (uint32_t)size;
}

// As tcp_recved, but with a window of 64 KiB, as a phone has, and not that of lwipopts.h.
static void wide_recved(struct tcp_pcb *pcb) {
    pcb->rcv_wnd = 0xffff;
    tcp_update_rcv_ann_wnd(pcb);
}

static err_t peer_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    (void)arg; (void)err;
    if (!p) { P.r.eof = 1; return ERR_OK; }
    for (struct pbuf *q = p; q; q = q->next) {
        if (P.ssl) CHECK(BIO_write(SSL_get_rbio(P.ssl), q->payload, q->len) == q->len);
        else peer_take(q->payload, q->len);
    }
    if (P.hold) P.credit += p->tot_len;
    else if (P.wide) wide_recved(pcb);
    else tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static void peer_error(void *arg, err_t err) {
    (void)arg;
    P.pcb = NULL;
    P.r.live = 0;
    P.r.error = err;
}

static err_t peer_accept(void *arg, struct tcp_pcb *pcb, err_t err) {
    (void)arg;
    CHECK(err == ERR_OK && !P.pcb && !P.r.accepted);
    P.pcb = pcb;
    P.r.accepted = P.r.live = 1;
    tcp_recv(pcb, peer_recv);
    tcp_err(pcb, peer_error);
    return ERR_OK;
}

static void peer_work(void) {
    uint8_t data[4000];
    if (!P.pcb) return;
    if (P.ssl) {
        ERR_clear_error();
        if (!P.r.ready) P.r.ready = SSL_do_handshake(P.ssl) == 1;
        if (P.r.ready && !P.hold) {
            int n;
            while ((n = SSL_read(P.ssl, data, sizeof data)) > 0) peer_take(data, (size_t)n);
            if (SSL_get_error(P.ssl, n) == SSL_ERROR_ZERO_RETURN) P.r.notified = 1;
        }
        while (P.r.ready && P.r.sent < P.to_send && BIO_pending(SSL_get_wbio(P.ssl)) < 30000) {
            size_t n = LWIP_MIN(sizeof data, P.to_send - P.r.sent);
            for (size_t i = 0; i < n; ++i) data[i] = pattern(1, P.r.sent + i);
            CHECK(SSL_write(P.ssl, data, (int)n) == (int)n);
            P.r.sent += (uint32_t)n;
        }
        if (P.notify && P.r.sent == P.to_send) {
            CHECK(SSL_shutdown(P.ssl) >= 0);
            P.notify = 0;
        }
        char *bytes;
        long waiting;
        while ((waiting = BIO_get_mem_data(SSL_get_wbio(P.ssl), &bytes)) > 0 && tcp_sndbuf(P.pcb)) {
            size_t n = LWIP_MIN(LWIP_MIN((size_t)waiting, sizeof data), tcp_sndbuf(P.pcb));
            if (tcp_write(P.pcb, bytes, (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
            CHECK(BIO_read(SSL_get_wbio(P.ssl), data, (int)n) == (int)n);
        }
        if (waiting > 0) goto send;
    } else {
        while (P.r.sent < P.to_send && tcp_sndbuf(P.pcb)) {
            size_t n = LWIP_MIN(LWIP_MIN(sizeof data, P.to_send - P.r.sent), tcp_sndbuf(P.pcb));
            for (size_t i = 0; i < n; ++i) data[i] = pattern(1, P.r.sent + i);
            if (tcp_write(P.pcb, data, (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
            P.r.sent += (uint32_t)n;
        }
    }
    if (P.fin && P.r.sent == P.to_send && tcp_shutdown(P.pcb, 0, 1) == ERR_OK) P.fin = 0;
send:
    if (P.pcb) tcp_output(P.pcb);
}

static void peer_end(int reset) {
    if (!P.pcb) return;
    tcp_err(P.pcb, NULL);
    tcp_abandon(P.pcb, reset);
    P.pcb = NULL;
    P.r.live = 0;
}

static void peer_order(order o) {
    switch (o.op) {
    case NEW:
        peer_end(0);
        SSL_free(P.ssl);
        memset(&P, 0, sizeof P);
        if (o.value) {
            SSL_CTX *c = SSL_CTX_new(TLS_server_method());
            CHECK(c && SSL_CTX_set_min_proto_version(c, (int)o.value) &&
                  SSL_CTX_set_max_proto_version(c, (int)o.value) &&
                  SSL_CTX_use_certificate(c, cert) && SSL_CTX_use_PrivateKey(c, key));
            CHECK((P.ssl = SSL_new(c)));
            BIO *r = BIO_new(BIO_s_mem()), *w = BIO_new(BIO_s_mem());
            CHECK(r && w);
            SSL_set_bio(P.ssl, r, w);
            SSL_set_accept_state(P.ssl);
            SSL_CTX_free(c);
        }
        break;
    case SEND: P.to_send += o.value; break;
    case HOLD:
        P.hold = (int)o.value;
        while (!P.hold && P.credit && P.pcb) {
            u16_t n = (u16_t)LWIP_MIN(P.credit, 0xffff);
            tcp_recved(P.pcb, n);
            P.credit -= n;
        }
        break;
    case WIDE: P.wide = 1; wide_recved(P.pcb); tcp_ack_now(P.pcb); break;
    case NOTIFY: P.notify = P.fin = 1; break;
    case FIN: P.fin = 1; break;
    case RST: peer_end(1); break;
    }
}

static void peer_main(int from, int to) {
    is_peer = 1;
    alarm(100);
    CHECK(!aa_lwip_init());
    net_start(&net, 2);
    struct tcp_pcb *l = tcp_new_ip_type(IPADDR_TYPE_V6);
    CHECK(l && tcp_bind(l, IP6_ADDR_ANY, PORT) == ERR_OK && (l = tcp_listen(l)));
    tcp_accept(l, peer_accept);
    for (order o; all(from, &o, sizeof o, 0);) {
        CHECK(transfer(from, &in, 0));
        now_ms = o.now;
        receive_frames();
        peer_order(o);
        peer_work();
        sys_check_timeouts();
        CHECK(all(to, &P.r, sizeof P.r, 1) && transfer(to, &out, 1));
    }
    _exit(0);
}

// ---- The network between them, as seen by the client ----

static int to_peer, from_peer;
static pid_t peer_pid;
static report peer;
static int lossy, drop_out, drop_in; // drop_*: everything in that direction is lost
static uint32_t rounds;
static uint32_t lose;                // bit n: the frame with data from now on, by number

// Loses, repeats, swaps and damages frames.
static void spoil(queue *q, int drop) {
    static queue old;
    for (uint32_t i = 0; lose && q == &out && i < q->count; ++i) {
        frame *f = &q->at[i];
        if (!is_tcp(f) || f->size == 54 + (f->data[66] >> 4) * 4) continue;
        if (lose & 1) f->data[70] ^= 1; // the checksum
        lose >>= 1;
    }
    if (drop) q->count = 0;
    if (!lossy || !q->count) return;
    memcpy(&old, q, sizeof old);
    q->count = 0;
    for (uint32_t i = 0; i < old.count; ++i) {
        uint32_t d = dice() % 100;
        frame *f = &old.at[i];
        if (d < 4) continue;
        if (d < 7) f->data[14 + dice() % (f->size - 14u)] ^= (uint8_t)(1u << dice() % 8);
        put(q, f->data, f->size);
        if (d >= 7 && d < 10) put(q, f->data, f->size);
        if (d >= 10 && d < 20 && q->count > 1) {
            frame t = q->at[q->count - 1];
            q->at[q->count - 1] = q->at[q->count - 2];
            q->at[q->count - 2] = t;
        }
    }
}

// What a hostile or odd peer may say. Changes its TCP frames on their way to the client.
static int claim_window = -1, claim_mss; // MSS in every frame, also after the handshake
static void sum_tcp(frame *f) {
    size_t n = f->size - 54u;
    f->data[18] = (uint8_t)(n >> 8); f->data[19] = (uint8_t)n;
    f->data[70] = f->data[71] = 0;
    uint32_t sum = (uint32_t)n + 6;
    for (size_t i = 22; i < f->size; i += 2)
        sum += (uint32_t)f->data[i] << 8 | (i + 1 < f->size ? f->data[i + 1] : 0);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    f->data[70] = (uint8_t)(~sum >> 8); f->data[71] = (uint8_t)~sum;
}
static void claim(queue *q) {
    for (uint32_t i = 0; i < q->count; ++i) {
        frame *f = &q->at[i];
        if (!is_tcp(f) || f->data[67] & TCP_RST) continue;
        if (claim_window >= 0) {
            f->data[68] = (uint8_t)(claim_window >> 8);
            f->data[69] = (uint8_t)claim_window;
        }
        if (claim_mss && !(f->data[67] & TCP_SYN) && f->size + 4 <= FRAME) {
            memmove(f->data + 78, f->data + 74, f->size - 74u);
            f->size += 4;
            f->data[66] += 0x10;
            memcpy(f->data + 74, (uint8_t[]){2, 4, (uint8_t)(claim_mss >> 8), (uint8_t)claim_mss}, 4);
        }
        sum_tcp(f);
    }
}

static void tell(uint32_t op, uint32_t value) {
    order o = {op, value, now_ms};
    CHECK(++rounds < 400000);
    spoil(&out, drop_out);
    CHECK(all(to_peer, &o, sizeof o, 1) && transfer(to_peer, &out, 1));
    CHECK(all(from_peer, &peer, sizeof peer, 0) && transfer(from_peer, &in, 0));
    if (claim_window >= 0 || claim_mss) claim(&in);
    spoil(&in, drop_in || !netif_is_link_up(&net) || !netif_is_up(&net));
    receive_frames();
}

// One round of the wait that lwip_stream.h describes.
static void turn(void) {
    now_ms += out.count ? 2 : 50;
    sys_check_timeouts();
    tell(STEP, 0);
}

static void settle(uint32_t ms) {
    for (uint32_t end = now_ms + ms; (int32_t)(end - now_ms) > 0;) turn();
}

// ---- The client ----

typedef struct conn {
    aa_lwip_stream *s;
    BIO *bio;
    struct tcp_pcb *pcb;
    int attached;
    // For check:
    aa_link link;
    int answer, calls;
    uint32_t deadline;
    int close_inside, close_result;
} conn;

static int check(void *ctx, aa_link *current) {
    conn *c = ctx;
    ++c->calls;
    CHECK(!current->scope_id && !current->generation);
    *current = c->link;
    if (c->close_inside) c->close_result = aa_lwip_stream_close(c->s);
    if (c->deadline && (int32_t)(now_ms - c->deadline) >= 0) return AA_LWIP_STREAM_TIMEOUT;
    return c->answer;
}

static aa_link selected(void) { return (aa_link){netif_get_index(&net), 7}; }

static aa_endpoint_address target(void) {
    aa_endpoint_address a = {.scope_id = netif_get_index(&net), .port = PORT};
    a.ipv6[0] = 0xfe; a.ipv6[1] = 0x80; a.ipv6[15] = 2;
    return a;
}

static int attach(conn *c) {
    aa_endpoint_address a = target();
    c->link = selected();
    return aa_lwip_stream_attach(c->s, c->pcb, &a, c->link, check, c, &c->bio);
}

static err_t connected(void *arg, struct tcp_pcb *pcb, err_t err) {
    conn *c = arg;
    CHECK(err == ERR_OK && pcb == c->pcb);
    if (c->attached < 0) CHECK((c->attached = attach(c)) == AA_LWIP_STREAM_OPEN);
    return ERR_OK;
}

static void dial(conn *c, int tls, int in_callback) {
    ip_addr_t a = {0};
    memset(c, 0, sizeof *c);
    CHECK((c->s = calloc(1, sizeof *c->s)));
    c->attached = in_callback ? -1 : 0;
    tell(NEW, (uint32_t)tls);
    CHECK((c->pcb = tcp_new_ip_type(IPADDR_TYPE_V6)));
    tcp_bind_netif(c->pcb, &net);
    tcp_arg(c->pcb, c);
    IP_SET_TYPE(&a, IPADDR_TYPE_V6);
    address(ip_2_ip6(&a), 2, &net);
    CHECK(tcp_connect(c->pcb, &a, PORT, connected) == ERR_OK);
    while (c->pcb->state != ESTABLISHED || !peer.accepted) turn();
}

static void begin(conn *c, int tls) {
    static int in_callback;
    dial(c, tls, in_callback ^= 1);
    if (!c->attached) CHECK((c->attached = attach(c)) == AA_LWIP_STREAM_OPEN);
    CHECK(c->attached == AA_LWIP_STREAM_OPEN && c->s->status == AA_LWIP_STREAM_OPEN);
    CHECK(c->bio && c->s->bio == c->bio && c->s->pcb == c->pcb && c->calls == 1);
    CHECK(c->pcb->netif_idx == NETIF_NO_INDEX);
}

static int put_bytes(conn *c, size_t at, size_t size) {
    uint8_t *data = malloc(size); // exact size, and gone right after
    CHECK(data);
    for (size_t i = 0; i < size; ++i) data[i] = pattern(0, at + i);
    int calls = c->calls, n = BIO_write(c->bio, data, (int)size);
    CHECK(c->calls - calls <= 1);
    memset(data, 0xa5, size);
    free(data);
    CHECK(n <= (int)size && (n > 0 ? !BIO_should_retry(c->bio) : n == -1));
    return n;
}

static int get_bytes(conn *c, size_t at, size_t size) {
    uint8_t *data = malloc(size);
    CHECK(data);
    int calls = c->calls, n = BIO_read(c->bio, data, (int)size);
    CHECK(c->calls - calls <= 1 && n <= (int)size);
    for (int i = 0; i < n; ++i) CHECK(data[i] == pattern(1, at + (size_t)i));
    CHECK(n > 0 ? !BIO_should_retry(c->bio) : n >= -1);
    free(data);
    return n;
}

static int wants_read(conn *c) { return BIO_should_retry(c->bio) && BIO_should_read(c->bio); }
static int wants_write(conn *c) { return BIO_should_retry(c->bio) && BIO_should_write(c->bio); }

// All I/O fails for good, sends nothing, and never asks to wait.
static void dead(conn *c, int status) {
    int before = tcp_out;
    char b[8];
    CHECK(c->s->status == status && !c->s->pcb);
    CHECK(BIO_read(c->bio, b, 8) == -1 && !BIO_should_retry(c->bio));
    CHECK(BIO_write(c->bio, "x", 1) == -1 && !BIO_should_retry(c->bio));
    CHECK(BIO_flush(c->bio) <= 0 && !BIO_should_retry(c->bio));
    CHECK(aa_lwip_stream_ready(c->s, 0) == 1 && aa_lwip_stream_ready(c->s, 1) == 1);
    CHECK(!BIO_pending(c->bio));
    CHECK(c->s->status == status && tcp_out == before);
}

// Closes, then frees the stream at once: nothing may use it afterwards.
static void end(conn *c, int status) {
    CHECK(aa_lwip_stream_close(c->s) == 0 && c->s->status == status);
    CHECK(!c->s->pcb && !c->s->bio && aa_lwip_stream_close(c->s) == 0);
    CHECK(c->s->status == status);
    int before = tcp_out, calls = c->calls;
    memset(c->s, 0xa5, sizeof *c->s);
    free(c->s);
    if (c->bio) {
        char b[8];
        CHECK(BIO_read(c->bio, b, 8) == -1 && !BIO_should_retry(c->bio));
        CHECK(BIO_write(c->bio, "x", 1) == -1 && !BIO_should_retry(c->bio));
        CHECK(BIO_flush(c->bio) <= 0 && !BIO_pending(c->bio));
        CHECK(BIO_free(c->bio) == 1);
    }
    CHECK(tcp_out == before && c->calls == calls);
    drop_in = 1; // lwIP would answer late frames of the peer, which is not this connection
    settle(10000);
    drop_in = 0;
    CHECK(tcp_out == before && !tcp_active_pcbs);
}

static void wait_ready(conn *c, int writable) {
    while (!aa_lwip_stream_ready(c->s, writable)) turn();
}

// ---- What lwIP has left. Leaks of any case show here ----

typedef struct { unsigned pcbs, segments, pbufs, pool; size_t heap; } resources;

static unsigned count(memp_t type) {
    void *held[1024];
    unsigned n = 0;
    while (n < 1024 && (held[n] = memp_malloc(type))) ++n;
    for (unsigned i = n; i--;) memp_free(type, held[i]);
    return n;
}

static resources measure(void) {
    resources r = {count(MEMP_TCP_PCB), count(MEMP_TCP_SEG), count(MEMP_PBUF), count(MEMP_PBUF_POOL), 0};
    for (size_t step = MEM_SIZE; step; step /= 2) {
        void *p = mem_malloc((mem_size_t)(r.heap + step));
        if (!p) continue;
        mem_free(p);
        r.heap += step;
    }
    return r;
}

// ---- Cases ----

static void exchange(size_t total) {
    conn c;
    size_t sent = 0, got = 0;
    int waits = 0;
    begin(&c, 0);
    lossy = total & 1;
    tell(SEND, (uint32_t)total);
    while (sent < total || got < total || peer.received < total) {
        if (sent < total) {
            int ready = aa_lwip_stream_ready(c.s, 1);
            // LWIP_MIN would roll twice. Losses are repaired soon, so waiting needs more data.
            size_t size = 1 + dice() % (total & 1 ? 30000 : 9000);
            int n = put_bytes(&c, sent, LWIP_MIN(total - sent, size));
            CHECK(n > 0 || (wants_write(&c) && ++waits));
            CHECK(ready == (n > 0));
            if (n > 0) sent += (size_t)n;
        }
        if (dice() % 3) {
            int ready = aa_lwip_stream_ready(c.s, 0);
            long pending = BIO_pending(c.bio);
            int n = get_bytes(&c, got, 1 + dice() % 9000);
            CHECK(ready == (n > 0) && (pending > 0) == (n > 0));
            if (n > 0) got += (size_t)n;
            else CHECK(wants_read(&c));
        }
        turn();
    }
    // A clean network is faster than these writes, so only the other one must have waited.
    CHECK((waits || !(total & 1)) && sent == total && got == total);
    CHECK(peer.received == total && peer.sent == total);
    CHECK(c.s->status == AA_LWIP_STREAM_OPEN && !other_out);
    settle(5000);
    CHECK(get_bytes(&c, got, 100) == -1 && wants_read(&c) && peer.received == total);
    lossy = 0;
    settle(5000);
    end(&c, AA_LWIP_STREAM_CLOSED);
    settle(100);
    CHECK(!peer.live && peer.error == ERR_RST);
}

static void case_bytes(void) { exchange(400000); }
static void case_lossy(void) { exchange(300001); }

// The peer stops reading, then the update that opens its window is lost.
static void case_write_wait(void) {
    conn c;
    size_t sent = 0;
    begin(&c, 0);
    tell(HOLD, 1);
    for (int idle = 0; idle < 50;) {
        int n = put_bytes(&c, sent, 5000);
        if (n > 0) { sent += (size_t)n; idle = 0; }
        else { CHECK(wants_write(&c) && !aa_lwip_stream_ready(c.s, 1)); ++idle; }
        turn();
    }
    CHECK(sent == TCP_SND_BUF + TCP_WND && peer.received == TCP_WND);
    settle(60000);
    CHECK(peer.received == TCP_WND && !aa_lwip_stream_ready(c.s, 1));
    CHECK(BIO_flush(c.bio) == 1);
    drop_in = 1;
    tell(HOLD, 0);
    settle(500);
    CHECK(!aa_lwip_stream_ready(c.s, 1));
    drop_in = 0;
    wait_ready(&c, 1);
    int n = put_bytes(&c, sent, 5000);
    CHECK(n > 0);
    sent += (size_t)n;
    settle(60000);
    CHECK(peer.received == sent && c.s->status == AA_LWIP_STREAM_OPEN);

    // Freeing the BIO does not close: what it took still arrives.
    while (peer.received < sent + 20000) {
        if (c.bio) {
            CHECK(put_bytes(&c, sent, 20000) == 20000);
            CHECK(BIO_free(c.bio) == 1 && !c.s->bio && c.s->pcb);
            c.bio = NULL;
        }
        turn();
    }
    end(&c, AA_LWIP_STREAM_CLOSED);
}

static void case_read_wait(void) {
    conn c;
    size_t got = 0;
    enum { TOTAL = 3 * AA_LWIP_STREAM_RX + 77 };
    begin(&c, 0);
    tell(SEND, TOTAL);
    settle(60000);
    CHECK(c.s->used == AA_LWIP_STREAM_RX && BIO_pending(c.bio) == AA_LWIP_STREAM_RX);
    CHECK(aa_lwip_stream_ready(c.s, 0) == 1 && !BIO_eof(c.bio));
    // One byte at a time first: the window must still open in the end.
    for (; got < 2000; ++got) CHECK(get_bytes(&c, got, 1) == 1);
    while (got < TOTAL) {
        wait_ready(&c, 0);
        int n = get_bytes(&c, got, 7001);
        CHECK(n > 0);
        got += (size_t)n;
    }
    CHECK(get_bytes(&c, got, 1) == -1 && wants_read(&c));
    end(&c, AA_LWIP_STREAM_CLOSED);
}

// lwIP has no memory, and nothing of this connection is on its way that would free some.
static void case_no_memory(void) {
    conn c;
    void *held[2048];
    size_t n = 0;
    begin(&c, 0);
    settle(1000);
    for (size_t size = 4096; size >= 16; size /= 2)
        while (n < 2048 && (held[n] = mem_malloc((mem_size_t)size))) ++n;
    CHECK(n < 2048 && put_bytes(&c, 0, 3000) == -1 && wants_write(&c));
    CHECK(!aa_lwip_stream_ready(c.s, 1) && c.s->status == AA_LWIP_STREAM_OPEN);
    while (n) mem_free(held[--n]);
    uint32_t start = now_ms;
    wait_ready(&c, 1);
    CHECK(now_ms - start <= 2000);
    CHECK(put_bytes(&c, 0, 3000) == 3000);
    settle(2000);
    CHECK(peer.received == 3000);
    end(&c, AA_LWIP_STREAM_CLOSED);
}

static void case_fin(void) {
    conn c;
    begin(&c, 0);
    tell(SEND, 5000);
    tell(FIN, 0);
    settle(2000);
    CHECK(c.s->eof && !BIO_eof(c.bio) && aa_lwip_stream_ready(c.s, 0) == 1);
    CHECK(get_bytes(&c, 0, 3000) == 3000 && get_bytes(&c, 3000, 3000) == 2000);
    for (int i = 0; i < 2; ++i) {
        CHECK(aa_lwip_stream_ready(c.s, 0) == 1 && BIO_eof(c.bio) == 1);
        CHECK(get_bytes(&c, 5000, 10) == 0 && !BIO_should_retry(c.bio));
    }
    // Only that direction has ended.
    CHECK(c.s->status == AA_LWIP_STREAM_OPEN && put_bytes(&c, 0, 4000) == 4000);
    settle(2000);
    CHECK(peer.received == 4000);
    end(&c, AA_LWIP_STREAM_CLOSED);
}

static void case_reset(void) {
    conn c;
    for (int i = 0; i < 3; ++i) {
        begin(&c, 0);
        tell(SEND, 5000);
        settle(2000);
        tell(RST, 0);
        turn();
        CHECK(c.s->status == AA_LWIP_STREAM_RESET && c.s->error == ERR_RST && !c.s->pcb);
        CHECK(aa_lwip_stream_ready(c.s, 1) == 1 && aa_lwip_stream_ready(c.s, 0) == 1);
        CHECK(put_bytes(&c, 0, 10) == -1 && !BIO_should_retry(c.bio) && BIO_flush(c.bio) <= 0);
        if (i == 0) { // what came before is still readable
            CHECK(BIO_pending(c.bio) == 5000 && !BIO_eof(c.bio));
            CHECK(get_bytes(&c, 0, 4000) == 4000 && get_bytes(&c, 4000, 4000) == 1000);
            dead(&c, AA_LWIP_STREAM_RESET);
            CHECK(c.s->error == ERR_RST);
            end(&c, AA_LWIP_STREAM_RESET);
        } else if (i == 1) { // but not after a cancel
            c.answer = AA_LWIP_STREAM_CANCELLED;
            CHECK(get_bytes(&c, 0, 4000) == -1);
            dead(&c, AA_LWIP_STREAM_CANCELLED);
            end(&c, AA_LWIP_STREAM_CANCELLED);
        } else {
            end(&c, AA_LWIP_STREAM_RESET);
        }
    }

    // The peer vanishes: lwIP gives up by itself and the wait ends.
    begin(&c, 0);
    drop_out = drop_in = 1;
    CHECK(put_bytes(&c, 0, 3000) == 3000);
    wait_ready(&c, 0);
    CHECK(c.s->status == AA_LWIP_STREAM_RESET && c.s->error == ERR_ABRT);
    dead(&c, AA_LWIP_STREAM_RESET);
    drop_out = drop_in = 0;
    end(&c, AA_LWIP_STREAM_RESET);
}

static const struct { const char *what; int answer, scope, generation, status, rst; } gates[] = {
    {"deadline", AA_LWIP_STREAM_TIMEOUT, 0, 0, AA_LWIP_STREAM_TIMEOUT, 1},
    {"cancel", AA_LWIP_STREAM_CANCELLED, 0, 0, AA_LWIP_STREAM_CANCELLED, 1},
    {"other answer", 5, 0, 0, AA_LWIP_STREAM_CHECK, 1},
    {"positive status", AA_LWIP_STREAM_OPEN, 0, 0, AA_LWIP_STREAM_CHECK, 1},
    {"scope", 0, 1, 0, AA_LWIP_STREAM_LINK, 0},
    {"generation", 0, 0, 1, AA_LWIP_STREAM_LINK, 0},
    {"cancel, new generation", AA_LWIP_STREAM_CANCELLED, 0, 1, AA_LWIP_STREAM_CANCELLED, 0},
    {"deadline, new scope", AA_LWIP_STREAM_TIMEOUT, 1, 0, AA_LWIP_STREAM_TIMEOUT, 0},
    {"link down", 0, 0, 0, AA_LWIP_STREAM_LINK, 0},
    {"interface down", 0, 0, 0, AA_LWIP_STREAM_LINK, 0},
};

// Each reason, found by each call, with unread and unsent data that must go nowhere.
static void case_gate(void) {
    for (size_t g = 0; g < sizeof gates / sizeof *gates; ++g) for (int op = 0; op < 5; ++op) {
        conn c;
        char b[100];
        begin(&c, 0);
        tell(SEND, 3000);
        settle(2000);
        CHECK(BIO_pending(c.bio) == 3000);
        CHECK(put_bytes(&c, 0, 40000) == 40000);
        turn();
        uint32_t received = peer.received;
        drop_in = !gates[g].rst;
        if (gates[g].answer) c.answer = gates[g].answer;
        c.link.scope_id += (uint32_t)gates[g].scope;
        c.link.generation += (uint64_t)gates[g].generation;
        if (g == 8) netif_set_link_down(&net);
        if (g == 9) netif_set_down(&net);
        int sent = tcp_out, resets = rst_out, calls = c.calls;
        out.count = 0; // what was on its way before
        if (op == 0) CHECK(BIO_read(c.bio, b, sizeof b) == -1 && !BIO_should_retry(c.bio));
        if (op == 1) CHECK(BIO_write(c.bio, b, 10) == -1 && !BIO_should_retry(c.bio));
        if (op == 2) CHECK(BIO_flush(c.bio) <= 0 && !BIO_should_retry(c.bio));
        if (op == 3) CHECK(aa_lwip_stream_ready(c.s, 0) == 1);
        if (op == 4) CHECK(aa_lwip_stream_close(c.s) == 0);
        int status = op == 4 ? AA_LWIP_STREAM_CLOSED : gates[g].status;
        CHECK(c.calls == calls + 1);
        CHECK(tcp_out - sent == gates[g].rst && rst_out - resets == gates[g].rst);
        if (op < 4) dead(&c, status);
        if (g == 8) netif_set_link_up(&net);
        if (g == 9) netif_set_up(&net);
        turn();
        turn();
        CHECK(peer.live == !gates[g].rst && peer.received == received);
        if (gates[g].rst) CHECK(peer.error == ERR_RST);
        sent = tcp_out;
        end(&c, status);
        CHECK(tcp_out == sent);
    }
}

// The order that the header asks for on link loss, with lwIP's timers running in between.
static void case_link_loss(void) {
    conn c;
    begin(&c, 0);
    CHECK(put_bytes(&c, 0, 50000) == 50000);
    turn();
    netif_set_link_down(&net);
    netif_set_down(&net);
    int before = tcp_out;
    settle(20000);
    CHECK(tcp_out == before);
    CHECK(aa_lwip_stream_close(c.s) == 0);
    netif_set_up(&net);
    netif_set_link_up(&net);
    CHECK(tcp_out == before);
    end(&c, AA_LWIP_STREAM_CLOSED);
    CHECK(tcp_out == before);

    // The next connection over the new link is not disturbed.
    exchange(50000);
}

// The same, while lwIP holds packets of the connection because it looks for the MAC address
// of the peer. That answer comes over the new link.
static struct nd6_neighbor_cache_entry *held_packets(void) {
    for (int i = 0; i < LWIP_ND6_NUM_NEIGHBORS; ++i)
        if (neighbor_cache[i].state == ND6_INCOMPLETE && neighbor_cache[i].q) return &neighbor_cache[i];
    return NULL;
}

static void case_held_packets(void) {
    conn c;
    begin(&c, 0);
    drop_out = drop_in = 1;
    CHECK(put_bytes(&c, 0, 3000) == 3000);
    while (!held_packets()) turn();
    CHECK(c.s->status == AA_LWIP_STREAM_OPEN);
    netif_set_link_down(&net);
    netif_set_down(&net); // link_down alone keeps those packets
    CHECK(aa_lwip_stream_close(c.s) == 0);
    int before = tcp_out, data = data_out;
    netif_set_up(&net);
    netif_set_link_up(&net);
    drop_out = drop_in = 0;
    settle(5000);
    if (tcp_out != before)
        fprintf(stderr, "%d TCP frames with %d bytes of data of the closed connection "
                "were sent over the new link\n", tcp_out - before, data_out - data);
    CHECK(tcp_out == before);
    end(&c, AA_LWIP_STREAM_CLOSED);
}

static void case_close(void) {
    conn c;
    CHECK(aa_lwip_stream_close(NULL) == 0);
    aa_lwip_stream *idle = calloc(1, sizeof *idle);
    CHECK(idle && aa_lwip_stream_close(idle) == 0 && idle->status == AA_LWIP_STREAM_IDLE);
    CHECK(aa_lwip_stream_ready(idle, 0) == 1);
    free(idle);

    for (int bio_first = 0; bio_first < 2; ++bio_first) for (int data = 0; data < 2; ++data) {
        begin(&c, 0);
        if (data) {
            CHECK(put_bytes(&c, 0, 50000) == 50000);
            tell(SEND, 9000);
            turn();
        }
        if (bio_first) {
            int before = tcp_out;
            CHECK(BIO_free(c.bio) == 1 && !c.s->bio && tcp_out == before);
            CHECK(c.s->status == AA_LWIP_STREAM_OPEN);
            c.bio = NULL;
        }
        int resets = rst_out;
        CHECK(aa_lwip_stream_close(c.s) == 0 && rst_out == resets + 1);
        turn();
        CHECK(!peer.live && peer.error == ERR_RST);
        end(&c, AA_LWIP_STREAM_CLOSED);
    }

    // BIO details.
    begin(&c, 0);
    BIO *copy = BIO_dup_chain(c.bio);
    CHECK(!copy);
    ERR_clear_error();
    CHECK(BIO_get_close(c.bio) == BIO_NOCLOSE);
    CHECK(BIO_set_close(c.bio, BIO_CLOSE) == 1 && BIO_get_close(c.bio) == BIO_CLOSE);
    CHECK(BIO_free(c.bio) == 1 && c.s->status == AA_LWIP_STREAM_OPEN && c.s->pcb);
    c.bio = NULL;
    end(&c, AA_LWIP_STREAM_CLOSED);
}

// Lost segments are repeated long before the timeout of lwIP, which is at least 300 ms.
static void case_repeat(void) {
    static const struct { uint32_t lose, most; } ways[] = {
        {0, 60}, {1 << 9, 60}, {1 << 4 | 1 << 7 | 1 << 11 | 1 << 15, 160}, {1 << 20, 160}, {3 << 19, 400}};
    for (size_t i = 0; i < sizeof ways / sizeof *ways; ++i) {
        conn c;
        enum { FIRST = 60 * TCP_MSS, NEXT = 21 * TCP_MSS }; // the first opens the window
        begin(&c, 0);
        for (size_t sent = 0; sent < FIRST; turn()) {
            wait_ready(&c, 1);
            sent += (size_t)put_bytes(&c, sent, LWIP_MIN(FIRST - sent, 20000));
        }
        settle(1000);
        CHECK(peer.received == FIRST && c.pcb->cwnd >= NEXT);
        lose = ways[i].lose;
        uint32_t start = now_ms;
        CHECK(put_bytes(&c, FIRST, NEXT) == NEXT);
        while (c.pcb->unacked || c.pcb->unsent) { turn(); CHECK(aa_lwip_stream_ready(c.s, 0) == 0); }
        CHECK(peer.received == FIRST + NEXT && !lose);
        if (now_ms - start > ways[i].most) fprintf(stderr, "way %zu took %u ms\n", i, now_ms - start);
        CHECK(now_ms - start <= ways[i].most);
        end(&c, AA_LWIP_STREAM_CLOSED);
    }
    // Silence: a few repeats of one segment, which are not attempts of lwIP.
    conn c;
    begin(&c, 0);
    drop_out = drop_in = 1;
    CHECK(put_bytes(&c, 0, 100) == 100);
    int before = tcp_out;
    settle(250);
    CHECK(tcp_out > before && !c.pcb->nrtx);
    settle(20000);
    CHECK(c.pcb->nrtx && tcp_out - before <= 30 + c.pcb->nrtx); // 10 fast, then one each second
    drop_out = drop_in = 0;
    end(&c, AA_LWIP_STREAM_CLOSED);
}

// The peer is back after a while: the upload goes on soon, whatever lwIP's own timeout is by then.
static void case_back(void) {
    for (uint32_t gone = 2000; gone <= 10000; gone += 2000) {
        conn c;
        begin(&c, 0);
        CHECK(put_bytes(&c, 0, 50000) == 50000);
        drop_out = drop_in = 1;
        uint32_t start = now_ms;
        while (now_ms - start < gone) { turn(); aa_lwip_stream_ready(c.s, 0); }
        drop_out = drop_in = 0;
        start = now_ms;
        while (c.pcb->unacked || c.pcb->unsent) { turn(); aa_lwip_stream_ready(c.s, 0); }
        if (now_ms - start > 2000) fprintf(stderr, "%u ms after %u ms\n", now_ms - start, gone);
        CHECK(peer.received == 50000 && now_ms - start <= 2000);
        end(&c, AA_LWIP_STREAM_CLOSED);
    }
}

// The owner was busy, e.g. with the card, while ACKs came in: nothing was lost.
static void case_busy(void) {
    enum { TOTAL = 1000000 };
    conn c;
    size_t sent = 0;
    begin(&c, 0);
    tell(WIDE, 0);
    for (int i = 0; sent < TOTAL; ++i) {
        wait_ready(&c, 1);
        sent += (size_t)put_bytes(&c, sent, LWIP_MIN(TOTAL - sent, 16384));
        if (i % 4 == 3) { now_ms += 150; aa_lwip_stream_ready(c.s, 1); }
    }
    settle(2000);
    const aa_lwip_stream_stats s = aa_lwip_stream_get_stats(c.s);
    if (s.repeats > 3) fprintf(stderr, "%u repeats\n", s.repeats);
    CHECK(peer.received == TOTAL && s.repeats <= 3);
    end(&c, AA_LWIP_STREAM_CLOSED);
}

// The window has no room for a segment that is to be repeated, and then it is acknowledged after
// all. lwIP would assert on its next tick.
static void case_persist(void) {
    conn c;
    begin(&c, 0);
    CHECK(put_bytes(&c, 0, 30000) == 30000);
    settle(1000);
    drop_in = 1;
    CHECK(put_bytes(&c, 30000, 1000) == 1000);
    turn();
    CHECK(c.pcb->unacked && !c.pcb->unsent && tcp_rexmit(c.pcb) == ERR_OK);
    c.pcb->snd_wnd = 100;
    CHECK(tcp_output(c.pcb) == ERR_OK && c.pcb->persist_backoff && c.pcb->unsent);
    drop_in = 0;
    tell(SEND, 10); // comes with the ACK
    settle(2000);
    CHECK(peer.received == 31000 && !c.pcb->unsent && !c.pcb->persist_backoff);
    CHECK(put_bytes(&c, 31000, 5000) == 5000);
    settle(1000);
    CHECK(peer.received == 36000);
    end(&c, AA_LWIP_STREAM_CLOSED);
}

// Whether the segments that wait in lwIP follow each other without a gap or an overlap.
static void sound(const conn *c) {
    for (const struct tcp_seg *s = c->pcb->unsent; s && s->next; s = s->next)
        CHECK(TCP_SEQ_LEQ(lwip_ntohl(s->tcphdr->seqno) + s->len, lwip_ntohl(s->next->tcphdr->seqno)));
}

// Nothing is added to a segment that was sent before, whoever put it back into the queue.
static void case_append(void) {
    enum { REPEATED, FAST, TIMED_OUT, WAYS };
    for (int way = 0; way < WAYS; ++way) for (int ending = 0; ending < 2; ++ending) {
        conn c;
        size_t sent = 0;
        begin(&c, 0);
        // A short one is the first, so Nagle would hold it, and others follow.
        CHECK(put_bytes(&c, 0, 30000) == 30000);
        sent = 30000;
        settle(1000);
        drop_out = 1;
        CHECK(put_bytes(&c, sent, 300) == 300 && !c.pcb->unsent);
        sent += 300;
        for (int i = 0; i < 3; ++i) {
            CHECK(put_bytes(&c, sent, 200) == 200);
            sent += 200;
            tcp_nagle_disable(c.pcb); // to have it sent
            CHECK(tcp_output(c.pcb) == ERR_OK);
            tcp_nagle_enable(c.pcb);
        }
        CHECK(c.pcb->unacked && c.pcb->unacked->next);
        const u32_t una = lwip_ntohl(c.pcb->unacked->tcphdr->seqno);
        if (way == REPEATED) CHECK(tcp_rexmit(c.pcb) == ERR_OK); // what the stream and lwIP use
        if (way == FAST) { tcp_rexmit_fast(c.pcb); tcp_clear_flags(c.pcb, TF_INFR); }
        if (way == TIMED_OUT) {
            CHECK(tcp_rexmit_rto_prepare(c.pcb) == ERR_OK);
            c.pcb->cwnd = 1; // so that it cannot go out
        }
        const struct tcp_seg *old = c.pcb->unsent;
        CHECK(lwip_ntohl(old->tcphdr->seqno) == una && old->len == 300);
        if (way != TIMED_OUT) c.pcb->cwnd = 1;
        CHECK(!aa_lwip_stream_ready(c.s, 1));
        CHECK(put_bytes(&c, sent, 100) == -1 && wants_write(&c));
        if (ending) CHECK(aa_lwip_stream_finish(c.s) == AA_LWIP_STREAM_FINISHING);
        CHECK(c.pcb->unsent == old && old->len == 300 && !(TCPH_FLAGS(old->tcphdr) & TCP_FIN));
        CHECK(c.pcb->state == ESTABLISHED);
        c.pcb->cwnd = 10 * TCP_MSS;
        drop_out = 0;
        if (ending) {
            for (int i = 0; i < 200 && aa_lwip_stream_finish(c.s) == AA_LWIP_STREAM_FINISHING; ++i) turn();
            CHECK(peer.received == sent && peer.eof);
        } else {
            wait_ready(&c, 1);
            CHECK(put_bytes(&c, sent, 5000) == 5000);
            settle(3000);
            CHECK(peer.received == sent + 5000);
        }
        end(&c, AA_LWIP_STREAM_CLOSED);
    }
}

// Uploads to a peer with a large window, in writes of any size, with and without losses. The
// peer checks each byte, and so does record_frame.
static void case_wide(void) {
    for (int round = 0; round < 60; ++round) {
        enum { TOTAL = 700000 };
        conn c;
        size_t sent = 0;
        begin(&c, 0);
        tell(WIDE, 0);
        lossy = round & 1;
        creep = round % 7 == 3; // also a clock that never stands still
        while (sent < TOTAL || peer.received < TOTAL) {
            while (sent < TOTAL && aa_lwip_stream_ready(c.s, 1)) {
                size_t size = 1 + dice() % (round % 3 ? 4200 : 400);
                int n = put_bytes(&c, sent, LWIP_MIN(TOTAL - sent, size));
                CHECK(n > 0 || wants_write(&c)); // lwIP may have room for bytes but not for a pbuf
                if (n > 0) sent += (size_t)n;
                sound(&c);
            }
            if (round % 5 == 4 && !(dice() % 40)) { drop_in = 1; settle(150); drop_in = 0; }
            turn();
        }
        lossy = creep = 0;
        const aa_lwip_stream_stats s = aa_lwip_stream_get_stats(c.s);
        CHECK(s.unacked <= TOTAL && s.acked + s.unacked == TOTAL);
        if (round % 5 != 4 && !(round & 1)) CHECK(s.repeats <= (round % 7 == 3 ? 4 : 0) && !s.lwip_repeats);
        end(&c, AA_LWIP_STREAM_CLOSED);
    }
}

// Windows and segment sizes that lwIP asserts on, or that would leave it without progress.
static void case_claims(void) {
    for (int way = 0; way < 6; ++way) {
        conn c;
        size_t sent = 0;
        claim_window = way == 5 ? 0 : 1;
        begin(&c, 0);
        CHECK(c.pcb->snd_wnd == (tcpwnd_size_t)claim_window);
        CHECK(put_bytes(&c, 0, 5000) > 0);
        sent = (size_t)aa_lwip_stream_get_stats(c.s).unacked;
        settle(700);
        static const int windows[] = {100, 300, 2, 100, 100, 0};
        claim_window = windows[way];
        if (way >= 3) claim_mss = way == 3 ? 64 : 1;
        for (int i = 0; i < 100; ++i) {
            turn();
            if (!aa_lwip_stream_ready(c.s, 1)) continue;
            int n = put_bytes(&c, sent, 1 + dice() % 3000);
            if (n > 0) sent += (size_t)n;
        }
        CHECK(c.pcb->mss == TCP_MSS);
        claim_window = -1;
        claim_mss = 0;
        for (int i = 0; i < 4000 && peer.received < sent; ++i) { turn(); aa_lwip_stream_ready(c.s, 1); }
        CHECK(peer.received == sent && c.s->status == AA_LWIP_STREAM_OPEN);
        end(&c, AA_LWIP_STREAM_CLOSED);
    }
}

// Time in which the peer is away does not count.
static uint32_t away_from, away_to;
static uint32_t test_present(void *ctx, uint32_t ms) {
    (void)ctx;
    uint32_t from = now_ms - ms, a = LWIP_MAX(from, away_from), b = LWIP_MIN(now_ms, away_to);
    return b > a ? ms - (b - a) : ms;
}
static void case_away(void) {
    for (int told = 0; told < 2; ++told) {
        conn c;
        begin(&c, 0);
        if (told) aa_lwip_stream_set_present(c.s, test_present);
        CHECK(put_bytes(&c, 0, 20000) == 20000);
        settle(1000);
        int before = tcp_out;
        away_from = now_ms;
        away_to = now_ms + 3000; // longer than lwIP's timeout
        drop_out = drop_in = 1;
        CHECK(put_bytes(&c, 20000, 20000) == 20000);
        int first = tcp_out - before;
        while ((int32_t)(now_ms - away_to) < 0) { turn(); aa_lwip_stream_ready(c.s, 0); }
        const aa_lwip_stream_stats s = aa_lwip_stream_get_stats(c.s);
        CHECK(told ? !s.repeats && !s.lwip_repeats && tcp_out - before == first :
                     s.repeats && tcp_out - before > first);
        CHECK(s.waiting_ms >= 3000 && s.longest_ms >= s.waiting_ms && s.unacked == 20000);
        drop_out = drop_in = 0;
        settle(1500);
        CHECK(peer.received == 40000 && !aa_lwip_stream_get_stats(c.s).unacked);
        end(&c, AA_LWIP_STREAM_CLOSED);
    }
}

// The polite end: everything arrives, then FIN, and no RST once the peer has all of it.
static void case_finish(void) {
    enum { NORMAL, PEER_FIRST, PEER_SENDS, PEER_STAYS, FORGOTTEN, HELD, CANCELLED, LINK, GOT_RST, WAYS };
    for (int way = 0; way < WAYS; ++way) {
        conn c;
        int state = -1, status = AA_LWIP_STREAM_CLOSED;
        begin(&c, 0);
        if (way == PEER_FIRST) { tell(FIN, 0); settle(500); }
        if (way == PEER_SENDS) { tell(SEND, 4 * AA_LWIP_STREAM_RX); settle(2000); } // unread
        if (way == HELD || way == CANCELLED || way == LINK) tell(HOLD, 1);
        CHECK(put_bytes(&c, 0, 50000) == 50000);
        int resets = rst_out;
        uint32_t start = now_ms;
        CHECK(aa_lwip_stream_finish(c.s) == AA_LWIP_STREAM_FINISHING && !c.s->used);
        CHECK(put_bytes(&c, 0, 10) == -1 && !wants_write(&c) && get_bytes(&c, 0, 10) == -1);
        CHECK(aa_lwip_stream_ready(c.s, 0) == 1 && aa_lwip_stream_ready(c.s, 1) == 1);
        while (now_ms - start < 20000 && (state = aa_lwip_stream_finish(c.s)) != AA_LWIP_STREAM_FINISHED) {
            turn();
            if (peer.eof && (way == NORMAL || way == PEER_SENDS || way == FORGOTTEN)) tell(FIN, 0);
            if (way == FORGOTTEN && c.pcb->state == TIME_WAIT) break;
            if (now_ms - start < 5000) continue;
            if (way == CANCELLED) c.answer = status = AA_LWIP_STREAM_CANCELLED;
            if (way == LINK) { ++c.link.generation; status = AA_LWIP_STREAM_LINK; }
            if (way == GOT_RST) { tell(RST, 0); status = AA_LWIP_STREAM_RESET; }
        }
        int whole = way != HELD && way != CANCELLED && way != LINK;
        CHECK(whole == (peer.received == 50000) && whole == peer.eof);
        if (way == FORGOTTEN) { // lwIP frees the pcb meanwhile, and another one takes its place
            CHECK(tcp_tw_pcbs == c.pcb);
            settle(3 * 60000);
            CHECK(!tcp_tw_pcbs);
            struct tcp_pcb *held[MEMP_NUM_TCP_PCB];
            for (int i = 0; i < MEMP_NUM_TCP_PCB; ++i) CHECK((held[i] = tcp_new_ip_type(IPADDR_TYPE_V6)));
            CHECK(aa_lwip_stream_finish(c.s) == AA_LWIP_STREAM_FINISHED && !c.s->pcb);
            for (int i = 0; i < MEMP_NUM_TCP_PCB; ++i) tcp_abort(held[i]);
        } else {
            CHECK(state == (way == HELD ? AA_LWIP_STREAM_FINISHING : way == PEER_STAYS ?
                            AA_LWIP_STREAM_ACKNOWLEDGED : AA_LWIP_STREAM_FINISHED));
        }
        if (way == PEER_SENDS) CHECK(peer.sent == 4 * AA_LWIP_STREAM_RX);
        CHECK(c.s->status == (status == AA_LWIP_STREAM_CLOSED ? AA_LWIP_STREAM_OPEN : status));
        CHECK(aa_lwip_stream_close(c.s) == 0 && !tcp_tw_pcbs && !tcp_active_pcbs);
        CHECK(rst_out - resets == (way == HELD || way == CANCELLED));
        end(&c, status);
    }
    CHECK(aa_lwip_stream_finish(NULL) == AA_LWIP_STREAM_FINISHED);
}

static conn *active;
static int refused;
static void close_during_output(void) {
    CHECK(aa_lwip_stream_close(active->s) == -1);
    ++refused;
}

static tcp_recv_fn stream_recv;
static err_t close_during_input(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    err_t r = stream_recv(arg, pcb, p, err);
    close_during_output();
    return r;
}

// Close where an abort is not safe: refused, no more I/O, and done by the next call.
static void case_close_inside(void) {
    for (int where = 0; where < 4; ++where) {
        conn c;
        begin(&c, 0);
        active = &c;
        refused = 0;
        if (where == 0) { // check
            c.close_inside = 1;
            CHECK(put_bytes(&c, 0, 100) == -1 && !BIO_should_retry(c.bio) && c.close_result == -1);
            c.close_inside = 0;
            dead(&c, AA_LWIP_STREAM_CANCELLED);
        } else if (where == 1) { // output function, during a write
            during_output = close_during_output;
            put_bytes(&c, 0, 100);
            during_output = NULL;
        } else if (where == 2) { // while lwIP handles input
            stream_recv = c.pcb->recv;
            tcp_recv(c.pcb, close_during_input);
            tell(SEND, 100);
            while (!refused) turn();
        } else { // from the check and the output function of close itself
            c.close_inside = 1;
            during_output = close_during_output;
            CHECK(aa_lwip_stream_close(c.s) == 0 && c.close_result == -1);
            during_output = NULL;
            c.close_inside = 0;
        }
        CHECK(where == 0 || refused);
        CHECK(c.s->status == AA_LWIP_STREAM_CANCELLED);
        if (where == 1 || where == 2) {
            char b[8];
            CHECK(c.s->pcb == c.pcb);
            CHECK(BIO_read(c.bio, b, 8) == -1 && !BIO_should_retry(c.bio));
            CHECK(BIO_write(c.bio, b, 8) == -1 && !BIO_should_retry(c.bio));
            CHECK(aa_lwip_stream_ready(c.s, 0) == 1);
        }
        end(&c, AA_LWIP_STREAM_CANCELLED);
        turn();
        CHECK(!peer.live && peer.error == ERR_RST);
    }
}

// The header promises no more I/O after a refused close. attach also runs check.
static void case_close_in_attach(void) {
    conn c;
    dial(&c, 0, 0);
    c.close_inside = 1;
    int r = attach(&c);
    c.close_inside = 0;
    CHECK(c.close_result == -1);
    if (r == AA_LWIP_STREAM_OPEN) {
        int n = put_bytes(&c, 0, 100);
        if (n != -1) fprintf(stderr, "%d bytes were written after close returned -1\n", n);
        CHECK(n == -1);
        end(&c, AA_LWIP_STREAM_CANCELLED);
    } else {
        tcp_abort(c.pcb);
        free(c.s);
    }
}

static err_t keep_unread(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    (void)arg; (void)pcb; (void)err;
    if (p) pbuf_free(p); // and no tcp_recved
    return ERR_OK;
}

// A refused attach leaves the pcb as it was, and the caller keeps it.
static void refuse(conn *c, struct tcp_pcb *pcb, const aa_endpoint_address *a, aa_link link,
                   aa_lwip_stream_check f, int status) {
    struct tcp_pcb before = {0};
    if (pcb) memcpy(&before, pcb, sizeof before);
    BIO *bio = (BIO *)c;
    int sent = tcp_out;
    memset(c->s, 0, sizeof *c->s);
    CHECK(aa_lwip_stream_attach(c->s, pcb, a, link, f, c, &bio) == status);
    CHECK(!bio && c->s->status == status && !c->s->pcb && !c->s->bio && tcp_out == sent);
    CHECK(!pcb || !memcmp(&before, pcb, sizeof before));
    // Used once, so not again, and its reason stays.
    bio = (BIO *)c;
    CHECK(aa_lwip_stream_attach(c->s, pcb, a, link, f, c, &bio) == AA_LWIP_STREAM_ARGUMENT);
    CHECK(!bio && c->s->status == status && aa_lwip_stream_close(c->s) == 0);
    CHECK(c->s->status == status && (!pcb || !memcmp(&before, pcb, sizeof before)));
}

static void case_attach(void) {
    enum { ARGUMENT = AA_LWIP_STREAM_ARGUMENT, MISMATCH = AA_LWIP_STREAM_MISMATCH };
    conn c;
    BIO *bio;
    dial(&c, 0, 0);
    const aa_endpoint_address good = target();
    const aa_link link = c.link = selected();
    aa_endpoint_address a;
    aa_link l;
    CHECK(link.scope_id == 2); // not the first interface, which has the same prefix

    refuse(&c, NULL, &good, link, check, ARGUMENT);
    refuse(&c, c.pcb, NULL, link, check, ARGUMENT);
    refuse(&c, c.pcb, &good, link, NULL, ARGUMENT);
    a = good; a.port = 0;               refuse(&c, c.pcb, &a, link, check, ARGUMENT);
    a = good; a.scope_id = 1;           refuse(&c, c.pcb, &a, link, check, ARGUMENT);
    l = link; l.generation = 0;         refuse(&c, c.pcb, &good, l, check, ARGUMENT);
    a = good; a.scope_id = l.scope_id = 0;
    l.generation = 7;                   refuse(&c, c.pcb, &a, l, check, ARGUMENT);
    memset(c.s, 0, sizeof *c.s);
    CHECK(aa_lwip_stream_attach(c.s, c.pcb, &good, link, check, &c, NULL) == ARGUMENT);
    bio = (BIO *)&c;
    CHECK(aa_lwip_stream_attach(NULL, c.pcb, &good, link, check, &c, &bio) == ARGUMENT && !bio);
    CHECK(!c.calls);

    a = good; a.port ^= 1;              refuse(&c, c.pcb, &a, link, check, MISMATCH);
    a = good; a.port = (uint16_t)(PORT << 8 | PORT >> 8);
                                        refuse(&c, c.pcb, &a, link, check, MISMATCH);
    a = good; a.ipv6[15] = 3;           refuse(&c, c.pcb, &a, link, check, MISMATCH);
    a = good; a.ipv6[7] = 1;            refuse(&c, c.pcb, &a, link, check, MISMATCH);
    a = good; a.scope_id = l.scope_id = 1; refuse(&c, c.pcb, &a, l, check, MISMATCH);
    a = good; a.scope_id = l.scope_id = 258; // equal in 8 bits
                                        refuse(&c, c.pcb, &a, l, check, MISMATCH);
    tcp_bind_netif(c.pcb, &other);      refuse(&c, c.pcb, &good, link, check, MISMATCH);
    tcp_bind_netif(c.pcb, &net);
    struct tcp_pcb *fresh = tcp_new_ip_type(IPADDR_TYPE_V6);
    CHECK(fresh);
    refuse(&c, fresh, &good, link, check, MISMATCH);
    tcp_abort(fresh);
    CHECK(!c.calls);

    c.answer = AA_LWIP_STREAM_TIMEOUT;   refuse(&c, c.pcb, &good, link, check, c.answer);
    c.answer = AA_LWIP_STREAM_CANCELLED; refuse(&c, c.pcb, &good, link, check, c.answer);
    c.answer = 9;                        refuse(&c, c.pcb, &good, link, check, AA_LWIP_STREAM_CHECK);
    c.answer = 0;
    c.link.generation = 8;               refuse(&c, c.pcb, &good, link, check, AA_LWIP_STREAM_LINK);
    c.link = (aa_link){1, 7};            refuse(&c, c.pcb, &good, link, check, AA_LWIP_STREAM_LINK);
    c.link = link;
    netif_set_link_down(&net);           refuse(&c, c.pcb, &good, link, check, AA_LWIP_STREAM_LINK);
    netif_set_link_up(&net);

    // After all that the same pcb still works.
    memset(c.s, 0, sizeof *c.s);
    c.calls = 0;
    CHECK(attach(&c) == AA_LWIP_STREAM_OPEN && c.calls == 1);
    bio = (BIO *)&c; // a second attach changes nothing
    CHECK(aa_lwip_stream_attach(c.s, c.pcb, &good, link, check, &c, &bio) == ARGUMENT && !bio);
    CHECK(c.s->status == AA_LWIP_STREAM_OPEN && c.s->pcb == c.pcb);
    CHECK(put_bytes(&c, 0, 500) == 500);
    settle(1000);
    CHECK(peer.received == 500);
    end(&c, AA_LWIP_STREAM_CLOSED);

    // Not fresh: queued, received, half closed.
    for (int i = 0; i < 3; ++i) {
        dial(&c, 0, 0);
        tcp_recv(c.pcb, keep_unread);
        if (i == 0) CHECK(tcp_write(c.pcb, "x", 1, TCP_WRITE_FLAG_COPY) == ERR_OK);
        if (i == 1) tell(SEND, 10);
        if (i == 2) tell(FIN, 0);
        if (i) settle(1000);
        refuse(&c, c.pcb, &good, link, check, MISMATCH);
        tcp_abort(c.pcb);
        free(c.s);
    }
}

// Allocations of OpenSSL until one fails. Negative: none fails.
static long countdown = -1;
static int fails(void) { return countdown >= 0 && !countdown--; }
static void *allocate(size_t n, const char *f, int l) { (void)f; (void)l; return fails() ? NULL : malloc(n); }
static void *reallocate(void *p, size_t n, const char *f, int l) {
    (void)f; (void)l;
    return fails() ? NULL : realloc(p, n);
}
static void release(void *p, const char *f, int l) { (void)f; (void)l; free(p); }

static void case_bio_memory(void) {
    conn c;
    int failures = 0;
    dial(&c, 0, 0);
    for (long i = 0;; ++i) {
        struct tcp_pcb before;
        memcpy(&before, c.pcb, sizeof before);
        memset(c.s, 0, sizeof *c.s);
        c.bio = (BIO *)&c;
        countdown = i;
        int r = attach(&c);
        int unused = countdown >= 0;
        countdown = -1;
        ERR_clear_error();
        if (r == AA_LWIP_STREAM_OPEN) {
            if (unused) break;
            CHECK(!"an allocation failed and attach did not notice");
        }
        CHECK(r == AA_LWIP_STREAM_MEMORY && c.s->status == r && !c.bio && !c.s->pcb);
        CHECK(!memcmp(&before, c.pcb, sizeof before));
        ++failures;
    }
    CHECK(failures);
    CHECK(put_bytes(&c, 0, 10) == 10);
    end(&c, AA_LWIP_STREAM_CLOSED);
}

// ---- TLS on top ----

static SSL *client(conn *c, int version) {
    begin(c, version);
    SSL *ssl = aa_tls_client_new_bio(c->bio, NAME, ca_pem, strlen(ca_pem));
    CHECK(ssl);
    return ssl;
}

static void handshake(conn *c, SSL *ssl) {
    aa_tls_client_status r;
    while ((r = aa_tls_client_handshake(ssl)) != AA_TLS_CLIENT_READY) {
        CHECK(r == AA_TLS_CLIENT_WANT_READ || r == AA_TLS_CLIENT_WANT_WRITE);
        wait_ready(c, r == AA_TLS_CLIENT_WANT_WRITE);
    }
}

static void tls_exchange(int version, int bad_network, int ending) {
    enum { TOTAL = 200000, CHUNK = 16000 };
    static uint8_t data[CHUNK], got[5000];
    conn c;
    size_t sent = 0, received = 0;
    int held = 0;
    SSL *ssl = client(&c, version);
    lossy = bad_network;
    handshake(&c, ssl);
    CHECK(SSL_version(ssl) == version && SSL_get_verify_result(ssl) == X509_V_OK);
    tell(HOLD, 1);
    tell(SEND, TOTAL);
    uint32_t start = now_ms;
    while (sent < TOTAL || received < TOTAL || peer.received < TOTAL) {
        int n;
        if (now_ms - start > 5000 && !held++) tell(HOLD, 0);
        if (sent < TOTAL) {
            size_t size = LWIP_MIN(CHUNK, TOTAL - sent);
            for (size_t i = 0; i < size; ++i) data[i] = pattern(0, sent + i);
            ERR_clear_error();
            n = SSL_write(ssl, data, (int)size);
            if (n > 0) sent += (size_t)n;
            else CHECK(SSL_get_error(ssl, n) == SSL_ERROR_WANT_WRITE);
        }
        ERR_clear_error();
        n = SSL_read(ssl, got, sizeof got);
        if (n <= 0) CHECK(SSL_get_error(ssl, n) == SSL_ERROR_WANT_READ);
        for (int i = 0; i < n; ++i) CHECK(got[i] == pattern(1, received + (size_t)i));
        if (n > 0) received += (size_t)n;
        turn();
    }
    CHECK(received == TOTAL && peer.received == TOTAL && held);
    lossy = 0;
    settle(5000);

    // How it ends must be told apart.
    static const int status[] = {AA_LWIP_STREAM_CLOSED, AA_LWIP_STREAM_CLOSED,
                                 AA_LWIP_STREAM_RESET, AA_LWIP_STREAM_CANCELLED};
    if (ending == 0) {
        tell(NOTIFY, 0);
    } else if (ending == 1) {
        tell(FIN, 0);
    } else if (ending == 2) {
        tell(RST, 0);
    } else {
        c.answer = AA_LWIP_STREAM_CANCELLED;
    }
    settle(1000);
    wait_ready(&c, 0);
    ERR_clear_error();
    int n = SSL_read(ssl, got, sizeof got), error = SSL_get_error(ssl, n);
    CHECK(n <= 0);
    if (ending == 0) CHECK(error == SSL_ERROR_ZERO_RETURN);
    if (ending == 1) CHECK(error == SSL_ERROR_SSL &&
        ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING);
    // Which of the two errors it is has its own case, tls-error.
    if (ending > 1) CHECK((error == SSL_ERROR_SYSCALL || error == SSL_ERROR_SSL) &&
                          c.s->status == status[ending]);
    ERR_clear_error();

    int before = tcp_out;
    if (ending & 1) { // SSL first
        aa_tls_client_free(ssl);
        CHECK(!c.s->bio && tcp_out == before);
    } else {
        CHECK(aa_lwip_stream_close(c.s) == 0);
        before = tcp_out;
        aa_tls_client_free(ssl);
        CHECK(tcp_out == before);
    }
    c.bio = NULL;
    end(&c, status[ending]);
}

static void case_tls12(void) { for (int i = 0; i < 4; ++i) tls_exchange(TLS1_2_VERSION, i & 1, i); }
static void case_tls13(void) { for (int i = 0; i < 4; ++i) tls_exchange(TLS1_3_VERSION, i & 1, i); }

// The header promises SSL_ERROR_SYSCALL for every final -1, in both directions.
static void case_tls_error(void) {
    int wrong = 0;
    for (int writing = 1; writing >= 0; --writing) {
        conn c;
        char b[8] = {0};
        SSL *ssl = client(&c, TLS1_3_VERSION);
        handshake(&c, ssl);
        settle(1000);
        c.answer = AA_LWIP_STREAM_CANCELLED;
        ERR_clear_error();
        int n = writing ? SSL_write(ssl, b, 8) : SSL_read(ssl, b, 8);
        int error = SSL_get_error(ssl, n);
        CHECK(n <= 0 && c.s->status == AA_LWIP_STREAM_CANCELLED);
        if (error != SSL_ERROR_SYSCALL) {
            fprintf(stderr, "%s after a cancel: SSL_get_error is %d (%s), not SSL_ERROR_SYSCALL\n",
                    writing ? "SSL_write" : "SSL_read", error,
                    ERR_reason_error_string(ERR_peek_error()));
            ++wrong;
        }
        ERR_clear_error();
        aa_tls_client_free(ssl);
        c.bio = NULL;
        end(&c, AA_LWIP_STREAM_CANCELLED);
    }
    CHECK(!wrong);
}

// A handshake that the peer never answers, or that the caller ends.
static void case_tls_deadline(void) {
    for (int version = TLS1_2_VERSION; version <= TLS1_3_VERSION; ++version) for (int how = 0; how < 3; ++how) {
        static const int status[] = {AA_LWIP_STREAM_TIMEOUT, AA_LWIP_STREAM_CANCELLED, AA_LWIP_STREAM_LINK};
        conn c;
        SSL *ssl = client(&c, version);
        drop_out = drop_in = 1;
        CHECK(aa_tls_client_handshake(ssl) == AA_TLS_CLIENT_WANT_READ);
        if (how == 0) c.deadline = now_ms + 10000;
        else settle(1000);
        if (how == 1) c.answer = AA_LWIP_STREAM_CANCELLED;
        if (how == 2) ++c.link.generation;
        int before = tcp_out;
        if (how == 0) {
            wait_ready(&c, 0);
            CHECK(now_ms - c.deadline < 50);
        }
        CHECK(aa_tls_client_handshake(ssl) == AA_TLS_CLIENT_FAILED);
        CHECK(how == 0 || tcp_out - before == (how == 1));
        dead(&c, status[how]);
        ERR_clear_error();
        aa_tls_client_free(ssl);
        c.bio = NULL;
        drop_out = drop_in = 0;
        end(&c, status[how]);
    }
}

// ---- Certificates, made in memory before the fork ----

static X509 *issue(EVP_PKEY *k, X509 *issuer, EVP_PKEY *by, const char *cn, const char *san) {
    X509 *x = X509_new();
    X509_NAME *name = X509_NAME_new();
    CHECK(x && name && X509_set_version(x, X509_VERSION_3));
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(x), issuer ? 2 : 1));
    CHECK(X509_gmtime_adj(X509_getm_notBefore(x), -3600) && X509_gmtime_adj(X509_getm_notAfter(x), 3600));
    CHECK(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0));
    CHECK(X509_set_subject_name(x, name) && X509_set_pubkey(x, k));
    CHECK(X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer) : name));
    X509_NAME_free(name);
    X509V3_CTX v;
    X509V3_set_ctx(&v, issuer ? issuer : x, x, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, NID_basic_constraints,
                                            issuer ? "critical,CA:FALSE" : "critical,CA:TRUE");
    CHECK(e && X509_add_ext(x, e, -1));
    X509_EXTENSION_free(e);
    if (san) {
        CHECK((e = X509V3_EXT_conf_nid(NULL, &v, NID_subject_alt_name, san)) && X509_add_ext(x, e, -1));
        X509_EXTENSION_free(e);
    }
    CHECK(X509_sign(x, by, EVP_sha256()));
    return x;
}

static void certificates(void) {
    CHECK((ca_key = EVP_EC_gen("P-256")) && (key = EVP_EC_gen("P-256")));
    ca_cert = issue(ca_key, NULL, ca_key, "AirAlpha test CA", NULL);
    cert = issue(key, ca_cert, ca_key, "receiver", "DNS:" NAME);
    BIO *b = BIO_new(BIO_s_mem());
    char *data;
    CHECK(b && PEM_write_bio_X509(b, ca_cert));
    long n = BIO_get_mem_data(b, &data);
    CHECK(n > 0 && (ca_pem = calloc(1, (size_t)n + 1)));
    memcpy(ca_pem, data, (size_t)n);
    BIO_free(b);
}

static const struct { const char *name; void (*run)(void); } cases[] = {
    {"attach", case_attach}, {"bio-memory", case_bio_memory},
    {"bytes", case_bytes}, {"lossy", case_lossy},
    {"write-wait", case_write_wait}, {"read-wait", case_read_wait}, {"no-memory", case_no_memory},
    {"fin", case_fin}, {"reset", case_reset}, {"gate", case_gate},
    {"link-loss", case_link_loss}, {"held-packets", case_held_packets},
    {"repeat", case_repeat}, {"back", case_back}, {"busy", case_busy}, {"persist", case_persist},
    {"append", case_append}, {"wide", case_wide}, {"claims", case_claims},
    {"away", case_away}, {"finish", case_finish}, {"close", case_close}, {"close-inside", case_close_inside},
    {"close-in-attach", case_close_in_attach},
    {"tls12", case_tls12}, {"tls13", case_tls13}, {"tls-deadline", case_tls_deadline},
    {"tls-error", case_tls_error},
};

// Without an argument, the names of the cases.
int main(int argc, char **argv) {
    size_t i = 0, n = sizeof cases / sizeof *cases;
    if (argc < 2) {
        for (; i < n; ++i) puts(cases[i].name);
        return 0;
    }
    while (i < n && strcmp(argv[1], cases[i].name)) ++i;
    CHECK(i < n);
    alarm(100);
    signal(SIGPIPE, SIG_IGN);
    CHECK(CRYPTO_set_mem_functions(allocate, reallocate, release));
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    certificates();

    int down[2], up[2], result;
    CHECK(!pipe(down) && !pipe(up) && (peer_pid = fork()) >= 0);
    if (!peer_pid) {
        close(down[1]);
        close(up[0]);
        peer_main(down[0], up[1]);
    }
    close(down[0]);
    close(up[1]);
    to_peer = down[1];
    from_peer = up[0];
    CHECK(!aa_lwip_init());
    net_start(&other, 1); // same address and prefix, so that only the zone tells them apart
    net_start(&net, 1);
    settle(5000);
    resources before = measure();
    CHECK(before.pcbs == MEMP_NUM_TCP_PCB && before.segments == MEMP_NUM_TCP_SEG);

    cases[i].run();
    tell(NEW, 0);
    settle(20000);
    CHECK(!tcp_active_pcbs && !tcp_bound_pcbs && !tcp_tw_pcbs && !other_out);
    resources after = measure();
    CHECK(after.pcbs == before.pcbs && after.segments == before.segments);
    CHECK(after.pbufs == before.pbufs && after.pool == before.pool && after.heap == before.heap);
    close(to_peer);
    CHECK(waitpid(peer_pid, &result, 0) == peer_pid && WIFEXITED(result) && !WEXITSTATUS(result));
    return 0;
}
