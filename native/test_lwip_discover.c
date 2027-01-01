// Offline test of lwip_discover.c, run by test_lwip_discover.py, one case for each process.
// Two processes, as lwIP has global state, and a virtual clock, like test_awdl_netif.c. The
// parent is the camera and the air, which loses 3 % of all frames. The child is up to 16
// stand-ins for phones, each with its own Owly node, on one lwIP. Their scripts and what they
// have seen are in shared memory. This cannot show what a real phone does.
#include "lwip_discover.h"
#include "lwip_send.h"
#include "lwip/init.h"
#include "lwip/ip6.h"
#include "lwip/mld6.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %s line %d at %.3f s: %s\n", \
    child ? "phones" : "camera", __LINE__, (double)t_air / SECOND, #x); _exit(1); } } while (0)
enum { SECOND = 1000000, PORT = 8770, PHONES = 16,
        WITH_MDNS = 2, // what lwIP's MLD groups allow
        NODES = 1 + PHONES, TRIES = 400, CALLS = AA_LWIP_DISCOVER_CALLS };

static aa_awdl_config CONFIG[NODES] = {
    {{2, 0, 0, 0, 0, 1}, 44, 0, 0, 0, "node"}, {{2, 0x77, 0, 0, 0, 0xa1}, 44, 0, 0, 0, "x"},
    {{2, 0x77, 0, 0, 0, 0xb2}, 44, 0, 0, 0, "y"}}; // main makes the others
static const char *const HOST[3] = {"", "[fe80::77:ff:fe00:a1]:8770", "[fe80::77:ff:fe00:b2]:8770"};

enum { NO_MDNS, MDNS, MDNS_PARTS /* only what was asked for */ };
enum { ANSWERS, DEAF, RESETS, MUTE /* TCP but no TLS */, GARBAGE, NO_REPLY, TRICKLES, REFUSES,
       NAMELESS, ENDLESS, CLOSES, KINDS };
typedef struct {
    // Set by the parent before the phone appears:
    int mdns, kind;
    unsigned port;              // in its DNS-SD records
    int wakes;                  // ignores so many connections first
    uint64_t silent, opens;     // ignores and then refuses all connections until these times
    uint64_t slow;              // needs so long for the answer
    // Found:
    unsigned queries, tries, discovers, asks;
    uint16_t source[TRIES];
    uint64_t tried[TRIES];
} phone;
static phone *phones;           // [NODES], shared. The lockstep makes that safe

static int child;
static uint64_t t_air = 5 * SECOND;
static uint32_t random_state = 1;
static uint32_t rnd(void) {
    random_state ^= random_state << 13; random_state ^= random_state >> 17;
    return random_state ^= random_state << 5;
}
// For the camera it never gives the same time twice, like a real one.
static uint64_t now(void *ctx) { (void)ctx; return child ? t_air : ++t_air; }
_Noreturn void aa_lwip_fail(void) { fputs("FAIL lwIP assertion\n", stderr); _exit(1); }
void aa_lwip_check_owner(void) {}
uint32_t aa_lwip_random(void) { return rnd(); }
u32_t sys_now(void) { return (u32_t)(t_air / 1000); }

static ip_addr_t mdns_group(struct netif *n) {
    ip_addr_t a = {0};
    IP6_ADDR(ip_2_ip6(&a), PP_HTONL(0xff020000UL), 0, 0, PP_HTONL(0xfbUL));
    ip6_addr_assign_zone(ip_2_ip6(&a), IP6_MULTICAST, n);
    return a;
}

// ---- The phones ----

static aa_awdl_netif nets[NODES]; // the camera uses [0]
static struct { struct tcp_pcb *pcb; SSL *ssl; size_t size; int answered; uint64_t next, late; size_t at;
                char got[4096]; } conn[NODES];
static SSL_CTX *server;

#define OK_HEAD(n) "HTTP/1.1 200 OK\r\nContent-Length: " #n "\r\n\r\n"
static const char FOUND[] = OK_HEAD(76)
    "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
    "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03" "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";
static const char NO_NAME[] = OK_HEAD(42) "bplist00" "\xd0" "\x08" "\0\0\0\0\0\0\x01\x01"
    "\0\0\0\0\0\0\0\x01" "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x09";
static const char NO406[] = "HTTP/1.1 406 No\r\nContent-Length: 0\r\n\r\n";

static int node_of(const struct netif *n) {
    int i = 1;
    while (i < NODES && &nets[i].netif != n) ++i;
    CHECK(i < NODES);
    return i;
}

static void answer(struct udp_pcb *pcb, int i, const uint8_t *data, size_t n) {
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)n, PBUF_RAM);
    CHECK(p && pbuf_take(p, data, (u16_t)n) == ERR_OK);
    ip_addr_t to = mdns_group(&nets[i].netif);
    CHECK(udp_sendto_if(pcb, p, &to, 5353, &nets[i].netif) == ERR_OK);
    pbuf_free(p);
}
static void on_query(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *from, u16_t port) {
    (void)arg;
    const int i = node_of(ip_current_input_netif());
    phone *me = &phones[i];
    uint8_t q[AA_MAX_QUERY], want[AA_MAX_QUERY];
    size_t n = p->tot_len;
    CHECK(port == 5353 && ip6_addr_islinklocal(ip_2_ip6(from)) && n <= sizeof q);
    pbuf_copy_partial(p, q, sizeof q, 0);
    pbuf_free(p);
    if (q[2] & 0x80) return; // another phone's answer
    // One question, and nothing else in it.
    aa_peer self = {.instance = {1, (uint8_t)('a' + i)}};
    int browse = n == aa_query_browse(want, sizeof want, 0) && !memcmp(q, want, n);
    int service = n == aa_query_resolve(want, sizeof want, &self, 0) && !memcmp(q, want, n);
    memcpy(self.host, (uint8_t[]){2, 'h', (uint8_t)('a' + i), 5, 'l', 'o', 'c', 'a', 'l', 0}, 10);
    self.port = 1;
    int address = n == aa_query_resolve(want, sizeof want, &self, 0) && !memcmp(q, want, n);
    me->queries += browse;
    if (me->mdns == NO_MDNS) return;
    uint8_t a[] = {
        0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 2,
        8, '_', 'a', 'i', 'r', 'd', 'r', 'o', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0,
        0, 12, 0, 1, 0, 0, 0, 120, 0, 4, 1, (uint8_t)('a' + i), 0xc0, 12,
        0xc0, 43, 0, 33, 0x80, 1, 0, 0, 0, 120, 0, 11, 0, 0, 0, 0, (uint8_t)(me->port >> 8),
        (uint8_t)me->port, 2, 'h', (uint8_t)('a' + i), 0xc0, 26,
        0xc0, 65, 0, 28, 0x80, 1, 0, 0, 0, 120, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    memcpy(a + sizeof a - 16, netif_ip6_addr(&nets[i].netif, 0)->addr, 16);
    if (me->mdns == MDNS) { if (browse) answer(pcb, i, a, sizeof a); return; }
    if (browse) { a[11] = 0; answer(pcb, i, a, 47); }
    else if (service) { a[11] = 1; answer(pcb, i, a, sizeof a - 28); }
    else if (address) {
        // The record alone: a header and the whole name.
        uint8_t b[12 + 10 + 26] = {0, 0, 0x84, 0, 0, 0, 0, 1};
        memcpy(b + 12, self.host, 10);
        memcpy(b + 22, a + sizeof a - 26, 26);
        answer(pcb, i, b, sizeof b);
    }
}

// Sees every packet for a phone first. Notes connections, and ignores some.
static err_t phone_input(struct pbuf *p, struct netif *n) {
    const int i = node_of(n);
    phone *me = &phones[i];
    const uint8_t *b = p->payload;
    CHECK(p->len >= 40);
    if (b[6] != 6) return ip6_input(p, n);
    uint16_t source = (uint16_t)(b[40] << 8 | b[41]);
    unsigned k = 0;
    CHECK(p->len >= 60);
    if ((b[42] << 8 | b[43]) != PORT) return ip6_input(p, n); // lwIP refuses it
    while (k < me->tries && me->source[k] != source) ++k;
    if (k == me->tries && (b[53] & (TCP_SYN | TCP_ACK)) == TCP_SYN) {
        CHECK(k < TRIES);
        me->source[k] = source;
        me->tried[k] = t_air;
        ++me->tries;
    }
    if (me->kind != DEAF && k >= (unsigned)me->wakes && t_air >= me->silent) {
        if (t_air >= me->opens) return ip6_input(p, n);
        if (b[53] & TCP_SYN) {
            ip_addr_t from = {0}, to = {0};
            memcpy(ip_2_ip6(&from)->addr, b + 8, 16);
            memcpy(ip_2_ip6(&to)->addr, b + 24, 16);
            ip6_addr_set_zone(ip_2_ip6(&from), netif_get_index(n));
            ip6_addr_set_zone(ip_2_ip6(&to), netif_get_index(n));
            uint32_t number = (uint32_t)b[44] << 24 | (uint32_t)b[45] << 16 | (uint32_t)b[46] << 8 | b[47];
            tcp_rst_netif(n, 0, number + 1, &to, &from, PORT, source);
        }
    }
    pbuf_free(p);
    return ERR_OK;
}

static void hang_up(int i) {
    if (conn[i].pcb) { tcp_err(conn[i].pcb, NULL); tcp_abandon(conn[i].pcb, 0); }
    SSL_free(conn[i].ssl);
    memset(&conn[i], 0, sizeof conn[i]);
}
static err_t on_data(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    const int i = (int)(intptr_t)arg;
    CHECK(err == ERR_OK);
    if (!p) return ERR_OK;
    for (struct pbuf *q = p; q && conn[i].ssl; q = q->next)
        CHECK(BIO_write(SSL_get_rbio(conn[i].ssl), q->payload, q->len) == q->len);
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}
static void on_gone(void *arg, err_t err) { (void)err; conn[(intptr_t)arg].pcb = NULL; }
static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err) {
    (void)arg;
    if (err != ERR_OK || !pcb) return ERR_VAL; // all phones share the few of one lwIP
    const int i = node_of(netif_get_by_index(ip6_addr_zone(ip_2_ip6(&pcb->local_ip))));
    hang_up(i); // the camera's RST may have been lost
    if (phones[i].kind == RESETS) { tcp_abort(pcb); return ERR_ABRT; }
    conn[i].pcb = pcb;
    tcp_arg(pcb, (void *)(intptr_t)i);
    tcp_recv(pcb, on_data);
    tcp_err(pcb, on_gone);
    if (phones[i].kind == MUTE) return ERR_OK;
    if (phones[i].kind == GARBAGE) return tcp_write(pcb, "220 mail\r\n", 10, 0);
    CHECK((conn[i].ssl = SSL_new(server)));
    SSL_set_bio(conn[i].ssl, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    SSL_set_accept_state(conn[i].ssl);
    return ERR_OK;
}
static void say(int i, const char *p, size_t n) { CHECK(SSL_write(conn[i].ssl, p, (int)n) == (int)n); }

static void phone_work(int i) {
    phone *me = &phones[i];
    SSL *ssl = conn[i].ssl;
    if (!conn[i].pcb || !ssl) return;
    char *got = conn[i].got;
    ERR_clear_error();
    int n = SSL_read(ssl, got + conn[i].size, (int)(sizeof conn[i].got - 1 - conn[i].size));
    if (n > 0) conn[i].size += (size_t)n;
    const char *end = strstr(got, "\r\n\r\n"), *length = strstr(got, "Content-Length: ");
    if (!conn[i].answered && end && length &&
        conn[i].size == (size_t)(end + 4 - got) + strtoul(length + 16, NULL, 10)) {
        // Nothing that could identify the sender: no certificate, no name of any kind.
        int ask = !strncmp(got, "POST /Ask ", 10);
        conn[i].answered = 1;
        CHECK(ask || (!strncmp(got, "POST /Discover ", 15) && !SSL_get0_peer_certificate(ssl)));
        CHECK(!SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) && !memcmp(end + 4, "bplist00", 8));
        CHECK(ask || (conn[i].size - (size_t)(end + 4 - got) == 45 && end[12] == '\xd0')); // empty
        CHECK(i > 2 || strstr(got, HOST[i]));
        ++*(ask ? &me->asks : &me->discovers);
        if (ask || me->kind == REFUSES) say(i, NO406, sizeof NO406 - 1);
        else if (me->kind == ANSWERS && me->slow) conn[i].late = t_air + me->slow;
        else if (me->kind == ANSWERS) say(i, FOUND, sizeof FOUND - 1);
        else if (me->kind == NAMELESS) say(i, NO_NAME, sizeof NO_NAME - 1);
        else if (me->kind == CLOSES) SSL_shutdown(ssl);
    }
    if (conn[i].late && t_air >= conn[i].late) { conn[i].late = 0; say(i, FOUND, sizeof FOUND - 1); }
    if (conn[i].answered && (me->kind == TRICKLES || me->kind == ENDLESS) && t_air >= conn[i].next) {
        static const char head[] = "HTTP/1.1 200 OK\r\nContent-Length: 16000\r\n\r\n";
        static char filler[4000];
        conn[i].next = t_air + SECOND / 10;
        if (conn[i].at < sizeof head - 1) say(i, head + conn[i].at++, 1);
        else if (me->kind == TRICKLES) say(i, "x", 1);
        if (me->kind == ENDLESS && BIO_pending(SSL_get_wbio(ssl)) < 20000) say(i, filler, sizeof filler);
    }
    ERR_clear_error();
    char *out;
    long waiting;
    while ((waiting = BIO_get_mem_data(SSL_get_wbio(ssl), &out)) > 0 && tcp_sndbuf(conn[i].pcb)) {
        uint8_t skip[1000];
        u16_t k = (u16_t)LWIP_MIN(LWIP_MIN((size_t)waiting, sizeof skip), tcp_sndbuf(conn[i].pcb));
        if (tcp_write(conn[i].pcb, out, k, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
        CHECK(BIO_read(SSL_get_wbio(ssl), skip, k) == k);
    }
    tcp_output(conn[i].pcb);
}

static int accept_any(int ok, X509_STORE_CTX *ctx) { (void)ok; (void)ctx; return 1; }

static void phones_start(void) {
    EVP_PKEY *key = EVP_EC_gen("P-256");
    X509 *x = X509_new();
    CHECK(key && x && X509_set_version(x, X509_VERSION_3) && X509_set_pubkey(x, key) &&
          X509_gmtime_adj(X509_getm_notBefore(x), -3600) && X509_gmtime_adj(X509_getm_notAfter(x), 3600) &&
          X509_sign(x, key, EVP_sha256()) && (server = SSL_CTX_new(TLS_server_method())) &&
          SSL_CTX_use_certificate(server, x) && SSL_CTX_use_PrivateKey(server, key));
    static uint8_t junk = 1;
    SSL_CTX_set_verify(server, SSL_VERIFY_PEER, accept_any); // asks for one, takes none
    CHECK(SSL_CTX_set_session_id_context(server, &junk, 1));
    lwip_init();
    struct udp_pcb *responder = udp_new();
    CHECK(responder && udp_bind(responder, IP6_ADDR_ANY, 5353) == ERR_OK);
    udp_recv(responder, on_query, NULL);
    for (int i = 1; i < NODES; ++i) {
        CHECK(aa_awdl_netif_add(&nets[i], &CONFIG[i], now, NULL, NULL) == AA_AWDL_OK);
        nets[i].netif.input = phone_input;
        ip_addr_t group = mdns_group(&nets[i].netif);
        if (i <= WITH_MDNS) CHECK(mld6_joingroup_netif(&nets[i].netif, ip_2_ip6(&group)) == ERR_OK);
    }
    struct tcp_pcb *l = tcp_new_ip_type(IPADDR_TYPE_V6);
    CHECK(l && tcp_bind(l, IP6_ADDR_ANY, PORT) == ERR_OK && (l = tcp_listen(l)));
    tcp_accept(l, on_accept);
}

// ---- The camera ----

static aa_link_search search;
static aa_lwip_discover d;
static aa_lwip_discover_config config;
static unsigned udp_out, tcp_out, downs;
static int other_port;
static int quiet;               // neither UDP nor TCP may be sent any more
static netif_output_ip6_fn awdl_output;

static err_t camera_output(struct netif *n, struct pbuf *p, const ip6_addr_t *to) {
    uint8_t b[60] = {0};
    pbuf_copy_partial(p, b, sizeof b, 0);
    if (b[6] == 17) {
        ip_addr_t group = mdns_group(n);
        CHECK(!quiet && netif_is_link_up(n) && b[7] == 255 && !memcmp(b + 24, ip_2_ip6(&group)->addr, 16));
        CHECK((b[40] << 8 | b[41]) == 5353 && (b[42] << 8 | b[43]) == 5353);
        ++udp_out;
    } else if (b[6] == 6) {
        CHECK(!quiet && ((b[42] << 8 | b[43]) == PORT || (b[42] << 8 | b[43]) == other_port));
        ++tcp_out;
    }
    return awdl_output(n, p, to);
}
static void on_peer(void *ctx, int kind, const uint8_t mac[6], const uint8_t *name, size_t length) {
    (void)name; (void)length;
    downs += kind == AA_AWDL_PEER_DOWN;
    aa_lwip_discover_peer(ctx, kind, mac);
}
static unsigned connections(void) {
    unsigned n = 0;
    for (struct tcp_pcb *p = tcp_active_pcbs; p; p = p->next) ++n;
    return n;
}
static int listed(void) {
    aa_lwip_receiver r;
    int n = 0;
    while (aa_lwip_discover_entry(&d, (size_t)n, &r)) ++n;
    return n;
}
// The entry for phone i, or 0.
static int entry(int i, aa_lwip_receiver *r) {
    for (size_t k = 0; aa_lwip_discover_entry(&d, k, r); ++k) if (!strcmp(r->host, HOST[i])) return 1;
    return 0;
}

// ---- One step of either side, and the air ----

enum { STEP, APPEAR, VANISH };
typedef struct { uint64_t t; int op, node; uint16_t length; uint8_t may_send; uint8_t frame[AA_AWDL_FRAME_MAX]; } request;
typedef struct { uint64_t deadline; uint32_t airtime; uint16_t length; uint8_t frame[AA_AWDL_FRAME_MAX]; } reply;

static void step(const request *q, reply *r) {
    aa_awdl_netif *n = &nets[q->node];
    t_air = q->t;
    memset(r, 0, offsetof(reply, frame));
    if (q->op == APPEAR) CHECK(aa_awdl_netif_link_up(n) == AA_AWDL_OK);
    if (q->op == VANISH) { CHECK(aa_awdl_netif_link_down(n) == AA_AWDL_OK); hang_up(q->node); }
    if (q->length && n->awdl)
        CHECK(aa_awdl_netif_receive(n, q->frame, q->length, t_air, -40) == AA_AWDL_OK);
    if (n->awdl && t_air >= aa_awdl_netif_deadline(n)) CHECK(aa_awdl_netif_tick(n) == AA_AWDL_OK);
    sys_check_timeouts();
    uint64_t app = UINT64_MAX;
    if (child) {
        phone_work(q->node);
        if (conn[q->node].next > t_air) app = conn[q->node].next;
        if (conn[q->node].late) app = LWIP_MIN(app, conn[q->node].late);
    } else {
        int before = d.status, status = aa_lwip_discover_step(&d);
        CHECK(status == d.status && (before > 0 || status == before));
        app = aa_lwip_discover_deadline(&d);
        CHECK(connections() <= CALLS);
    }
    aa_awdl_frame f;
    if (q->may_send && aa_awdl_netif_take_frame(n, &f)) {
        r->airtime = 100 + (uint32_t)f.length * 16 / f.rate;
        if (t_air + r->airtime > f.until) r->airtime = 1; // too late, so the radio dropped it
        else memcpy(r->frame, f.data, r->length = (uint16_t)f.length);
    }
    u32_t sleep = sys_timeouts_sleeptime();
    uint64_t timers = sleep == SYS_TIMEOUTS_SLEEPTIME_INFINITE ? UINT64_MAX : (t_air / 1000 + sleep) * 1000;
    r->deadline = LWIP_MIN(LWIP_MIN(timers, app), aa_awdl_netif_deadline(n));
}

static int link_fd;
static int all(int writing, void *data, size_t n) {
    for (uint8_t *p = data; n;) {
        ssize_t k = writing ? write(link_fd, p, n) : read(link_fd, p, n);
        if (k <= 0) return 0;
        p += k; n -= (size_t)k;
    }
    return 1;
}

static struct { int present, wants; uint64_t deadline; } node[NODES] = {{1, 1, 0}};
static uint64_t in_air;         // when the frame on the air ends. 0 if none
static int sender, turn;
static reply flying, latest;
static uint32_t loss = 30;      // of 1000 frames

static void offer(int i, int op, uint64_t t, const reply *frame, int may_send) {
    static request q;
    q = (request){.t = t, .op = op, .node = i, .may_send = (uint8_t)may_send};
    if (frame) memcpy(q.frame, frame->frame, q.length = frame->length);
    if (i) CHECK(all(1, &q, sizeof q) && all(0, &latest, sizeof latest));
    else step(&q, &latest);
    node[i].deadline = latest.deadline;
    node[i].wants = !may_send || latest.airtime;
    if (!latest.length) return;
    flying = latest;
    in_air = t + latest.airtime;
    sender = i;
    turn = i + 1;
}
static void air(void) { // one event
    int wanted = 0;
    for (int k = 0; k < NODES && !in_air; ++k) {
        int i = (turn + k) % NODES;
        if (node[i].present && node[i].wants) offer(i, STEP, t_air, NULL, 1);
        wanted |= node[i].present && node[i].wants;
    }
    if (!in_air && wanted) { ++t_air; return; }
    int next = 0;
    for (int i = 1; i < NODES; ++i) if (node[i].present && node[i].deadline < node[next].deadline) next = i;
    uint64_t due = LWIP_MAX(node[next].deadline, t_air + 1) + rnd() % 200; // timers are late
    if (!in_air || due < in_air) { offer(next, STEP, t_air = due, NULL, 0); return; }
    t_air = LWIP_MAX(in_air, t_air);
    in_air = 0;
    for (int i = 0; i < NODES; ++i)
        if (i != sender && node[i].present && rnd() % 1000 >= loss) offer(i, STEP, t_air, &flying, 0);
}
// Until done() or for so long. Whether done.
static int run(double seconds, int (*done)(void)) {
    uint64_t end = t_air + (uint64_t)(seconds * SECOND);
    while (!done || !done()) {
        if (t_air >= end) return 0;
        air();
    }
    return 1;
}
static void appear(int i, int mdns, int kind) {
    if (!phones[i].port) phones[i].port = PORT;
    phones[i].mdns = mdns;
    phones[i].kind = kind;
    offer(i, APPEAR, ++t_air, NULL, 0);
    node[i].present = 1;
}
static void vanish(int i) { offer(i, VANISH, ++t_air, NULL, 0); node[i].present = 0; }

static void start(double until, double end) {
    CHECK(aa_link_search_up(&search, netif_get_index(&nets[0].netif), t_air, t_air + (uint64_t)(end * SECOND)) == AA_OK);
    config.until = t_air + (uint64_t)(until * SECOND);
    CHECK(aa_lwip_discover_start(&d, &config) == AA_LWIP_DISCOVER_LOOKING && udp_out);
    node[0].wants = 1;
}
static void link_up(const char *peer) {
    config = (aa_lwip_discover_config){.netif = &nets[0].netif, .search = &search, .second = SECOND,
                                       .peer = peer, .now = now};
    CHECK(aa_awdl_netif_link_up(&nets[0]) == AA_AWDL_OK);
}
static void begin(const char *peer) { link_up(peer); start(60, 600); }
static int use(aa_endpoint *e, aa_endpoint_address *to) {
    const aa_peers *peers;
    aa_link link;
    aa_link_search_current(&search, t_air, &peers, &link);
    return aa_endpoint_use(e, peers, link, t_air, to);
}
static void silent(double seconds) {
    quiet = 1;
    run(seconds, NULL);
    quiet = 0;
}
static int calls(void) {
    int n = 0;
    for (int i = 0; i < CALLS; ++i) { n += d.call[i].slot != NULL; CHECK(d.call[i].slot || !d.call[i].ssl); }
    return n;
}
// After a stop, a failure or an attempt: nothing of it is left in lwIP.
static void released(void) { CHECK(!connections() && !tcp_bound_pcbs && !calls()); }
static void ended(void) { released(); CHECK(!udp_pcbs && !listed() && aa_lwip_discover_deadline(&d) == UINT64_MAX); }

static int one(void) { return listed() == 1; }
static int two(void) { return listed() == 2; }
static int none(void) { return !listed(); }
static int attempting(void) { return calls() > 0; }
static int in_tls(void) {
    for (int i = 0; i < CALLS; ++i) if (d.call[i].ssl) return 1;
    return 0;
}
static int noticed(void) { return downs > 0; }

// ---- Cases ----

static int named(void) { aa_lwip_receiver r; return aa_lwip_discover_entry(&d, 0, &r) && r.name[0]; }
static void found_by_mdns(int parts) {
    aa_lwip_receiver r;
    aa_endpoint e;
    aa_endpoint_address to;
    begin(parts ? NULL : AA_TLS_ANYONE); // the direct way could be faster than several answers
    appear(1, parts ? MDNS_PARTS : MDNS, ANSWERS);
    CHECK(run(20, one) && entry(1, &r) && !r.same_name);
    if (parts) {
        CHECK(!aa_endpoint_is_direct(&r.peer) && r.peer.instance[1] == 'b' && !r.name[0]);
        phones[1].mdns = NO_MDNS;
        CHECK(!d.attempts);
    } else { // and its name
        CHECK(run(20, named) && entry(1, &r) && !aa_endpoint_is_direct(&r.peer));
        CHECK(!strcmp(r.name, "iPhone") && r.peer.instance[1] == 'b' && !calls());
        unsigned tries = d.attempts;
        run(15, NULL);
        CHECK(d.attempts == tries && one() && phones[1].queries > 3 && phones[1].queries < 9);
    }
    CHECK(aa_lwip_discover_select(&d, &r, &e, search.deadline) == AA_ENDPOINT_OK);
    CHECK(d.status == AA_LWIP_DISCOVER_LISTENING && use(&e, &to) == AA_ENDPOINT_OK && to.port == PORT);
    vanish(1);
    CHECK(run(10, noticed) && one() && use(&e, &to) == AA_ENDPOINT_OK);
    run(AA_LWIP_DISCOVER_RETURN + 1, NULL);
    CHECK(none() && use(&e, &to) == AA_ENDPOINT_GONE);
}
static void case_mdns(void) { found_by_mdns(0); }
static void case_mdns_parts(void) { found_by_mdns(1); }

// The advertised port is asked first, but a wrong one does not hide the peer.
static void case_wrong_port(void) {
    aa_lwip_receiver r;
    other_port = phones[1].port = 9;
    begin(AA_TLS_ANYONE);
    appear(1, MDNS, ANSWERS);
    CHECK(run(40, two) && entry(1, &r) && aa_endpoint_is_direct(&r.peer) && !strcmp(r.name, "iPhone"));
    CHECK(aa_lwip_discover_entry(&d, 0, &r) && r.peer.port == 9 && !r.name[0]);
    unsigned tries = d.attempts;
    run(15, NULL);
    CHECK(two() && d.attempts == tries);
}

static void case_direct(void) {
    aa_lwip_receiver r;
    aa_endpoint e;
    aa_endpoint_address to;
    begin(AA_TLS_ANYONE);
    appear(1, NO_MDNS, ANSWERS);
    uint64_t t = t_air;
    CHECK(run(25, one) && entry(1, &r));
    printf("found after %.1f virtual s, %u attempt(s)\n", (double)(t_air - t) / SECOND, d.attempts);
    CHECK(aa_endpoint_is_direct(&r.peer) && !strcmp(r.name, "iPhone") && !r.model[0]);
    released();
    unsigned tries = phones[1].tries;
    run(15, NULL);
    CHECK(one() && phones[1].tries == tries && phones[1].discovers <= tries); // no more attempts
    // It says it by DNS-SD too: still one entry, and the old one can still be chosen.
    phones[1].mdns = MDNS;
    aa_lwip_receiver other;
    while (!aa_lwip_discover_entry(&d, 0, &other) || aa_endpoint_is_direct(&other.peer))
        CHECK(!run(1, two) && t_air < t + 100 * (uint64_t)SECOND);
    CHECK(one());
    CHECK(aa_lwip_discover_select(&d, &r, &e, search.deadline) == AA_ENDPOINT_OK);
    CHECK(aa_endpoint_is_direct(&e.peer) && use(&e, &to) == AA_ENDPOINT_OK && to.port == PORT);
    CHECK(!memcmp(to.ipv6, r.peer.ipv6, 16) && to.scope_id == search.link.scope_id);
    silent(10); // the next connection is the caller's
    // Lost, and back in time.
    vanish(1);
    CHECK(run(10, noticed) && aa_link_search_away(&search, &e) && use(&e, &to) == AA_ENDPOINT_OK);
    appear(1, NO_MDNS, ANSWERS);
    run(5, NULL);
    CHECK(!aa_link_search_away(&search, &e) && use(&e, &to) == AA_ENDPOINT_OK);
    run(20, NULL);
    CHECK(use(&e, &to) == AA_ENDPOINT_OK && to.port == PORT && one());
    // For too long. Another peer does not help, and coming back later neither.
    vanish(1);
    downs = 0;
    CHECK(run(10, noticed));
    appear(2, NO_MDNS, ANSWERS);
    run(AA_LWIP_DISCOVER_RETURN + 1, NULL);
    CHECK(none() && !aa_link_search_away(&search, &e));
    appear(1, NO_MDNS, ANSWERS);
    run(3, NULL);
    CHECK(use(&e, &to) == AA_ENDPOINT_GONE);
}

// The whole way to the receiver's prompt, where it declines.
static int questions;
static uint64_t returns; // when phone 1 is back
static int pump(void *ctx, uint64_t deadline) { (void)ctx; CHECK(t_air < deadline); node[0].wants = 1;
    if (returns && t_air >= returns) { returns = 0; appear(1, NO_MDNS, ANSWERS); }
    air(); return 0; }
static int go(void *ctx) { (void)ctx; return 0; }
static int confirm(void *ctx, const aa_send_receiver_hint *hint) {
    (void)ctx;
    CHECK(!strcmp(hint->name, "iPhone"));
    return questions++ < 20 ? AA_LWIP_SEND_ASKING : AA_SEND_GO;
}
static void send_to(aa_endpoint *e, int i, aa_lwip_send_result *out) {
    static aa_lwip_send_work work;
    static const uint8_t jpeg[] = {0xff, 0xd8, 0, 0, 0xff, 0xd9};
    aa_snapshot photo = {.data = jpeg, .bytes = sizeof jpeg, .name = "DSC01234.JPG"};
    photo.body_bytes = aa_body_size(photo.name, photo.bytes);
    const aa_offer offer = {.sender_name = "A6700", .sender_model = "ILCE-6700",
        .bundle_id = "org.example.sender", .sender_id = "0123456789ab",
        .transfer_id = "01234567-89ab-4def-8123-456789ABCDEF"};
    const aa_lwip_send_request s = {.endpoint = e, .search = &search, .netif = &nets[0].netif,
        .now = now, .pump = pump, .confirm = confirm, .req = {.peer = AA_TLS_ANYONE, .host = HOST[i],
        .snapshot = &photo, .offer = &offer, .check = go}};
    *out = aa_lwip_send(&s, &work);
}
static void case_send(void) {
    aa_lwip_receiver r;
    aa_lwip_send_result out;
    aa_endpoint e;
    loss = 0;
    begin(AA_TLS_ANYONE);
    appear(1, NO_MDNS, ANSWERS);
    CHECK(run(25, one) && entry(1, &r));
    CHECK(aa_lwip_discover_select(&d, &r, &e, search.deadline) == AA_ENDPOINT_OK);
    send_to(&e, 1, &out);
    CHECK(out.send.outcome == AA_SEND_REFUSED && out.send.stage == AA_SEND_AT_ASK && phones[1].asks == 1);
    // The peer is lost while the user thinks.
    questions = -1000000;
    vanish(1);
    downs = 0;
    appear(1, NO_MDNS, ANSWERS); // another node with the same address keeps it alive
    CHECK(aa_lwip_discover_select(&d, &r, &e, search.deadline) == AA_ENDPOINT_OK);
    phones[1].kind = DEAF;
    vanish(1);
    send_to(&e, 1, &out);
    CHECK(out.send.outcome == AA_SEND_NOT_SENT && out.send.stop == AA_SEND_FAILED);
    CHECK(out.status == AA_ENDPOINT_GONE && downs == 1);
}
// The same endpoint for another connection, started while the peer is away for a moment.
static void case_send_again(void) {
    aa_lwip_receiver r;
    aa_lwip_send_result out;
    aa_endpoint e;
    loss = 0;
    begin(AA_TLS_ANYONE);
    appear(1, NO_MDNS, ANSWERS);
    CHECK(run(25, one) && entry(1, &r));
    CHECK(aa_lwip_discover_select(&d, &r, &e, search.deadline) == AA_ENDPOINT_OK);
    send_to(&e, 1, &out);
    CHECK(phones[1].asks == 1);
    vanish(1);
    CHECK(run(10, noticed) && aa_link_search_away(&search, &e));
    returns = t_air + 4 * (uint64_t)SECOND;
    send_to(&e, 1, &out);
    CHECK(out.send.outcome == AA_SEND_REFUSED && out.send.stage == AA_SEND_AT_ASK && phones[1].asks == 2);
}

static void case_no_opt_in(void) {
    static const char *const peers[] = {NULL, "receiver.test", ""};
    for (int i = 0; i < 3; ++i) {
        begin(peers[i]);
        if (!i) { appear(1, NO_MDNS, ANSWERS); appear(2, MDNS, ANSWERS); }
        CHECK(run(20, one));
        run(10, NULL);
        CHECK(one() && !tcp_out && !phones[1].tries && !phones[2].tries && !d.attempts);
        CHECK(aa_awdl_netif_link_down(&nets[0]) == AA_AWDL_OK && aa_link_search_down(&search, d.link.scope_id) == AA_OK);
        aa_lwip_discover_link_down(&d);
        ended();
    }
}

static void spaced(const phone *p) {
    for (unsigned k = 1; k < p->tries; ++k) CHECK(p->tried[k] - p->tried[k - 1] >= SECOND);
}
static void case_neither(void) {
    begin(AA_TLS_ANYONE);
    run(5, NULL);
    CHECK(!tcp_out && none());
    appear(1, NO_MDNS, DEAF);
    run(54, NULL);
    spaced(&phones[1]);
    // 15 s each, with growing pauses.
    CHECK(d.attempts == 3 && phones[1].tries == 3 && none());
    aa_lwip_discover_record r;
    CHECK(aa_lwip_discover_log(&d, 0, &r) && !aa_lwip_discover_log(&d, 1, &r));
    CHECK(r.peer == 1 && r.times >= 2 && r.port == PORT && r.phase == AA_LWIP_DISCOVER_CONNECTING);
    CHECK(r.reason == AA_LWIP_STREAM_TIMEOUT && r.longest >= 15 * SECOND && r.longest < 15.1 * SECOND);
    CHECK(d.status == AA_LWIP_DISCOVER_LOOKING);
    run(3, NULL);
    CHECK(d.status == AA_LWIP_DISCOVER_LISTENING);
    released();
}
static void case_waking(void) {
    aa_lwip_receiver r;
    loss = 0;
    phones[1].wakes = 2;
    begin(AA_TLS_ANYONE);
    appear(1, NO_MDNS, ANSWERS);
    CHECK(run(55, one) && entry(1, &r) && phones[1].tries == 3 && d.attempts == 3);
    spaced(&phones[1]);
}

// How long until the wanted phone is listed, among others that are there first. It does not
// answer for the first part of its waking, then refuses, and then opens its port.
static const struct { const char *name; double silent, opens, slow, limit; } WANTED[] = {
    {"awake", 0, 0, 0, 30}, {"refuses 15 s", 0, 15, 0, 45}, {"silent 15 s", 15, 15, 0, 60},
    {"silent 10 s, refuses to 44 s", 10, 44, 0, 75}, {"silent 44 s", 44, 44, 0, 75},
    {"answers after 11.5 s", 0, 0, 11.5, 75}};
static const struct { int others, loud; } CROWD[] = {{0, 0}, {4, 0}, {15, 0}, {15, 1}};
enum { WANTEDS = sizeof WANTED / sizeof *WANTED, CROWDS = sizeof CROWD / sizeof *CROWD };
static void crowd(int others, int loud, int k) {
    aa_lwip_receiver r;
    begin(AA_TLS_ANYONE);
    config.until = d.config.until = t_air + 120 * (uint64_t)SECOND;
    for (int i = 0; i < others; ++i) {
        int node = i ? i + 2 : 2;
        // Some refuse for ever, as a Mac that receives from nobody.
        phones[node].opens = i % 4 == 3 ? UINT64_MAX : 0;
        appear(node, NO_MDNS, loud ? (i % 2 ? MUTE : NO_REPLY) : i % 4 == 3 ? ANSWERS : DEAF);
    }
    run(5, NULL);
    uint64_t t = t_air;
    phones[1].silent = t + (uint64_t)(WANTED[k].silent * SECOND);
    phones[1].opens = t + (uint64_t)(WANTED[k].opens * SECOND);
    phones[1].slow = (uint64_t)(WANTED[k].slow * SECOND);
    appear(1, NO_MDNS, ANSWERS);
    int found = run(110, one);
    printf("%d %s others, %s: %.1f virtual s, %u tries of %u\n", others, loud ? "loud" : "silent",
           WANTED[k].name, found ? (double)(t_air - t) / SECOND : -1, phones[1].tries, d.attempts);
    if (getenv("MEASURE")) return;
    if (!others && k == 1) CHECK(phones[1].tries >= 12); // about every second
    CHECK(found && entry(1, &r) && (loud || t_air - t < (uint64_t)(WANTED[k].limit * SECOND)));
    for (int i = 1; i < NODES; ++i) spaced(&phones[i]);
}

static void case_hostile(void) {
    for (int kind = DEAF; kind < KINDS; ++kind) {
        aa_lwip_receiver r;
        memset(phones, 0, NODES * sizeof *phones);
        link_up(AA_TLS_ANYONE);
        start(60, 600);
        appear(2, NO_MDNS, kind);
        CHECK(run(10, attempting)); // the bad one is first
        appear(1, NO_MDNS, ANSWERS);
        uint64_t t = t_air;
        CHECK(run(25, one) && entry(1, &r));
        double took = (double)(t_air - t) / SECOND;
        run(20, NULL);
        printf("kind %d: the other one after %.1f virtual s\n", kind, took);
        CHECK(one() && !entry(2, &r) && phones[2].tries >= 1);
        spaced(&phones[1]);
        spaced(&phones[2]);
        vanish(1);
        vanish(2);
        CHECK(aa_awdl_netif_link_down(&nets[0]) == AA_AWDL_OK && aa_link_search_down(&search, d.link.scope_id) == AA_OK);
        aa_lwip_discover_link_down(&d);
        ended();
    }
}

static void case_same_name(void) {
    aa_lwip_receiver a, b, gone;
    aa_endpoint ea, eb;
    aa_endpoint_address to;
    begin(AA_TLS_ANYONE);
    appear(1, NO_MDNS, ANSWERS);
    appear(2, NO_MDNS, ANSWERS);
    CHECK(run(50, two) && entry(1, &a) && entry(2, &b));
    CHECK(!strcmp(a.name, b.name) && strcmp(a.host, b.host) && a.same_name && b.same_name);
    CHECK(aa_lwip_discover_select(&d, &b, &eb, search.deadline) == AA_ENDPOINT_OK);
    CHECK(aa_lwip_discover_select(&d, &a, &ea, search.deadline) == AA_ENDPOINT_OK);
    CHECK(use(&eb, &to) == AA_ENDPOINT_OK && to.ipv6[15] == 0xb2 && use(&ea, &to) == AA_ENDPOINT_OK && to.ipv6[15] == 0xa1);
    vanish(1); // the one selected last
    CHECK(run(10, noticed) && two());
    run(AA_LWIP_DISCOVER_RETURN + 1, NULL);
    CHECK(one() && !entry(1, &gone) && entry(2, &gone) && !gone.same_name);
    CHECK(use(&ea, &to) == AA_ENDPOINT_GONE && use(&eb, &to) == AA_ENDPOINT_OK);
    CHECK(aa_lwip_discover_select(&d, &a, &ea, search.deadline) == AA_ENDPOINT_GONE && use(&ea, &to) == AA_ENDPOINT_GONE);
}

static void case_peer_lost(void) {
    begin(AA_TLS_ANYONE);
    appear(1, NO_MDNS, NO_REPLY);
    CHECK(run(30, in_tls));
    // Reported in the middle of an attempt. The air is too slow for that within its limit.
    unsigned ignored = d.ignored;
    aa_lwip_discover_peer(&d, AA_AWDL_PEER_DOWN, CONFIG[1].mac);
    CHECK(attempting() && !aa_lwip_discover_deadline(&d) && !search.peers.count);
    CHECK(aa_lwip_discover_step(&d) == AA_LWIP_DISCOVER_LOOKING);
    released();
    run(9, NULL);
    CHECK(!attempting() && none());
    aa_lwip_discover_record r;
    CHECK(aa_lwip_discover_log(&d, d.records - 1, &r) && r.reason == AA_LWIP_DISCOVER_LOST);
    CHECK(r.phase != AA_LWIP_DISCOVER_CONNECTING);
    // Back: asked again, and the same number in the log.
    phones[1].kind = ANSWERS;
    aa_lwip_discover_peer(&d, AA_AWDL_PEER_UP, CONFIG[1].mac);
    CHECK(run(30, one) && d.ignored == ignored);
    CHECK(aa_lwip_discover_log(&d, d.records - 1, &r) && !r.reason && r.peer == 1);
    CHECK(r.phase == AA_LWIP_DISCOVER_READING && r.times == 1);
}
// Leaves the list, and is only listed again after another answer.
static void case_listed_lost(void) {
    aa_lwip_receiver r;
    begin(AA_TLS_ANYONE);
    appear(2, NO_MDNS, ANSWERS);
    CHECK(run(25, one));
    vanish(2);
    CHECK(run(10, none) && downs == 1);
    unsigned before = phones[2].discovers;
    appear(2, NO_MDNS, ANSWERS);
    CHECK(run(30, one) && entry(2, &r) && phones[2].discovers > before);
    spaced(&phones[2]);
    // By DNS-SD it comes back at once, but without the name.
    vanish(2);
    CHECK(run(10, none) && !d.slot[0].found);
    appear(2, MDNS, DEAF);
    CHECK(run(30, one) && entry(2, &r) && !r.name[0] && !aa_endpoint_is_direct(&r.peer));
}

static void lose_link(void) {
    quiet = 1;
    CHECK(aa_awdl_netif_link_down(&nets[0]) == AA_AWDL_OK);
    run(2, NULL); // lwIP's timers, before the search is told
    CHECK(d.status == AA_LINK_DOWN);
    CHECK(aa_link_search_down(&search, netif_get_index(&nets[0].netif)) == AA_OK);
    aa_lwip_discover_link_down(&d);
    CHECK(d.status == AA_LWIP_DISCOVER_IDLE);
    ended();
    run(8, NULL);
    quiet = 0;
}
static void case_link_lost(void) {
    aa_lwip_receiver r;
    aa_endpoint e;
    aa_endpoint_address to;
    begin(AA_TLS_ANYONE);
    appear(1, NO_MDNS, NO_REPLY);
    CHECK(run(30, in_tls));
    lose_link();
    phones[1].kind = ANSWERS;
    begin(AA_TLS_ANYONE);
    CHECK(run(25, one) && entry(1, &r));
    CHECK(aa_lwip_discover_select(&d, &r, &e, search.deadline) == AA_ENDPOINT_OK);
    lose_link();
    CHECK(use(&e, &to) == AA_ENDPOINT_LINK);
    begin(AA_TLS_ANYONE);
    CHECK(aa_lwip_discover_select(&d, &r, &e, search.deadline) == AA_ENDPOINT_GONE);
    CHECK(run(25, one) && entry(1, &r));
    CHECK(aa_lwip_discover_select(&d, &r, &e, search.deadline) == AA_ENDPOINT_OK);
    // The search alone moves on, also when nothing is asked any more.
    CHECK(aa_link_search_rejoin(&search, d.link.scope_id, t_air, t_air + 100 * (uint64_t)SECOND) == AA_OK);
    CHECK(aa_lwip_discover_step(&d) == AA_LINK_STALE && !search.peers.count);
    ended();
}

static void case_cancel(void) {
    begin(AA_TLS_ANYONE);
    appear(1, NO_MDNS, NO_REPLY);
    CHECK(run(30, in_tls));
    aa_lwip_discover_stop(&d);
    CHECK(d.status == AA_LWIP_DISCOVER_IDLE && !search.peers.count);
    ended();
    aa_lwip_discover_stop(&d);
    loss = 0;
    run(1, NULL); // the RST
    silent(10);
    // Again on the same link, which reports no peer a second time.
    phones[1].kind = ANSWERS;
    CHECK(aa_link_search_rejoin(&search, netif_get_index(&nets[0].netif), t_air, t_air + 100 * (uint64_t)SECOND) == AA_OK);
    config.until = t_air + 50 * (uint64_t)SECOND;
    CHECK(aa_lwip_discover_start(&d, &config) == AA_LWIP_DISCOVER_LOOKING && !d.attempts);
    CHECK(aa_lwip_discover_start(&d, &config) == AA_LWIP_DISCOVER_ARGUMENT && d.status == AA_LWIP_DISCOVER_LOOKING);
    aa_lwip_receiver r;
    aa_endpoint e;
    aa_endpoint_address to;
    CHECK(run(25, one) && entry(1, &r));
    CHECK(aa_lwip_discover_select(&d, &r, &e, search.deadline) == AA_ENDPOINT_OK);
    aa_lwip_discover_stop(&d);
    ended();
    CHECK(!search.peers.count && use(&e, &to) == AA_ENDPOINT_GONE);
}

static void case_deadline(void) {
    aa_lwip_receiver r;
    aa_endpoint e;
    loss = 0;
    link_up(AA_TLS_ANYONE);
    start(9, 30);
    uint64_t t = t_air;
    appear(1, NO_MDNS, ANSWERS);
    appear(2, NO_MDNS, NO_REPLY);
    CHECK(run(8, one));
    while (d.status == AA_LWIP_DISCOVER_LOOKING) air();
    CHECK(t_air >= t + 9 * SECOND && t_air < t + 9 * SECOND + 1000 && d.status == AA_LWIP_DISCOVER_LISTENING);
    released();
    silent(5);
    CHECK(one() && entry(1, &r)); // still to be chosen
    CHECK(aa_lwip_discover_select(&d, &r, &e, t_air) == AA_ENDPOINT_EXPIRED);
    CHECK(aa_lwip_discover_select(&d, &r, &e, t_air + SECOND) == AA_ENDPOINT_OK);
    while (d.status > 0) air();
    CHECK(d.status == AA_LINK_EXPIRED && t_air >= t + 30 * SECOND && t_air < t + 30 * SECOND + 1000);
    ended();
    CHECK(aa_lwip_discover_select(&d, &r, &e, UINT64_MAX) == AA_LINK_EXPIRED);
    silent(5);
}

// Without the air: nobody is there, so every attempt is lost.
static void case_edges(void) {
    static uint8_t mac[6] = {2, 9};
    aa_lwip_receiver r = {0};
    aa_endpoint e;
    aa_lwip_discover_config bad;
    link_up(AA_TLS_ANYONE);
    CHECK(aa_lwip_discover_step(&d) == AA_LWIP_DISCOVER_IDLE && aa_lwip_discover_step(NULL) == AA_LWIP_DISCOVER_ARGUMENT);
    config.until = t_air + 100 * (uint64_t)SECOND;
    CHECK(aa_lwip_discover_start(&d, &config) == AA_LINK_DOWN);
    CHECK(aa_lwip_discover_start(NULL, &config) == AA_LWIP_DISCOVER_ARGUMENT);
    CHECK(aa_lwip_discover_start(&d, NULL) == AA_LWIP_DISCOVER_ARGUMENT);
    CHECK(aa_link_search_up(&search, 77, t_air, UINT64_MAX) == AA_OK);
    CHECK(aa_lwip_discover_start(&d, &config) == AA_LWIP_MDNS_SCOPE);
    CHECK(aa_link_search_down(&search, 77) == AA_OK);
    bad = config; bad.second = 0; CHECK(aa_lwip_discover_start(&d, &bad) == AA_LWIP_DISCOVER_ARGUMENT);
    bad = config; bad.until = t_air; CHECK(aa_lwip_discover_start(&d, &bad) == AA_LWIP_DISCOVER_ARGUMENT);
    ended();

    // More peers than fit, before the start. One that left without being tried makes room.
    for (mac[5] = 0; mac[5] < AA_MAX_PEERS + 2; ++mac[5]) aa_lwip_discover_peer(&d, AA_AWDL_PEER_UP, mac);
    CHECK(d.ignored == 2);
    mac[5] = 3; aa_lwip_discover_peer(&d, AA_AWDL_PEER_DOWN, mac);
    mac[5] = 99; aa_lwip_discover_peer(&d, AA_AWDL_PEER_UP, mac);
    CHECK(d.ignored == 2 && d.slot[3].mac[5] == 99);
    // The place of the one that left first.
    for (int i = 0; i < 3; ++i) { mac[5] = (uint8_t[]){7, 2, 9}[i]; aa_lwip_discover_peer(&d, AA_AWDL_PEER_DOWN, mac); }
    mac[5] = 7; aa_lwip_discover_peer(&d, AA_AWDL_PEER_UP, mac);
    mac[5] = 98; aa_lwip_discover_peer(&d, AA_AWDL_PEER_UP, mac);
    CHECK(d.ignored == 2 && d.slot[2].mac[5] == 98 && d.slot[7].mac[5] == 7 && !d.slot[9].up);
    mac[5] = 9; aa_lwip_discover_peer(&d, AA_AWDL_PEER_UP, mac);

    // A full table: an attempt has no place, and waits without being counted or spinning.
    CHECK(aa_link_search_up(&search, netif_get_index(&nets[0].netif), t_air, UINT64_MAX) == AA_OK);
    config.until = t_air + 1000 * (uint64_t)SECOND;
    CHECK(aa_lwip_discover_start(&d, &config) == AA_LWIP_DISCOVER_LOOKING);
    search.peers.count = AA_MAX_PEERS;
    for (int i = 0; i < AA_MAX_PEERS; ++i)
        search.peers.peer[i] = (aa_peer){.instance = {1, (uint8_t)('a' + i)}, .host = {1, 'h'}, .port = 9,
                                         .has_ipv6 = 1, .ipv6 = {0xfe, 0x80, 0, 1, [15] = (uint8_t)i}};
    int steps = 0;
    for (uint64_t end = t_air + 20 * (uint64_t)SECOND; t_air < end; ++steps) {
        t_air = LWIP_MAX(t_air + 1, aa_lwip_discover_deadline(&d));
        CHECK(aa_lwip_discover_step(&d) == AA_LWIP_DISCOVER_LOOKING);
    }
    CHECK(!d.attempts && steps < 400 && listed() == AA_MAX_PEERS && !tcp_out);
    CHECK(aa_lwip_discover_entry(&d, 15, &r) && !strcmp(r.host, "[fe80:1:0:0:0:0:0:f]:9"));
    CHECK(aa_lwip_discover_select(&d, &r, &e, UINT64_MAX) == AA_ENDPOINT_OK);
    search.peers.peer[15].port = 10; // not what the user saw
    CHECK(aa_lwip_discover_select(&d, &r, &e, UINT64_MAX) == AA_ENDPOINT_CHANGED);
    aa_lwip_discover_stop(&d);
    CHECK(aa_lwip_discover_select(&d, &r, &e, UINT64_MAX) == AA_ENDPOINT_ARGUMENT);

    // All are asked again and again, none much less than others. A direct row never stays, and
    // cannot be chosen before it answered.
    search.peers = (aa_peers){0};
    CHECK(aa_lwip_discover_start(&d, &config) == AA_LWIP_DISCOVER_LOOKING);
    steps = 0;
    for (uint64_t end = t_air + 900 * (uint64_t)SECOND; t_air < end; ++steps) {
        t_air = LWIP_MAX(t_air + 1, LWIP_MIN(aa_lwip_discover_deadline(&d), t_air + SECOND / 4));
        sys_check_timeouts();
        CHECK(aa_lwip_discover_step(&d) == AA_LWIP_DISCOVER_LOOKING && connections() <= CALLS && none());
        CHECK(search.peers.count == (size_t)calls());
        if (!attempting()) continue;
        r.peer = search.peers.peer[0];
        CHECK(aa_endpoint_is_direct(&r.peer));
        CHECK(aa_lwip_discover_select(&d, &r, &e, UINT64_MAX) == AA_ENDPOINT_GONE && attempting());
    }
    CHECK(steps < 5000);
    for (int i = 0; i < AA_MAX_PEERS; ++i)
        CHECK(d.slot[i].tries >= 9 && d.slot[i].tries <= 15);
    aa_lwip_discover_record log;
    size_t n = 0;
    while (aa_lwip_discover_log(&d, n, &log)) { ++n; CHECK(log.times && log.peer && log.reason); }
    CHECK(n >= AA_MAX_PEERS && n <= AA_LWIP_DISCOVER_RECORDS);
    // Full of peers that never answered: a new one takes the place of one, but not that of the
    // three being asked.
    unsigned ignored = d.ignored;
    mac[5] = 77; aa_lwip_discover_peer(&d, AA_AWDL_PEER_UP, mac);
    int at = 0;
    while (at < AA_MAX_PEERS && d.slot[at].mac[5] != 77) ++at;
    CHECK(at < AA_MAX_PEERS && !d.slot[at].busy && d.ignored == ignored + 1 && calls() == CALLS);
    for (int i = 0; i < 120; ++i) {
        mac[5] = (uint8_t)(i % 20);
        aa_lwip_discover_peer(&d, i / 20 % 2 ? AA_AWDL_PEER_UP : AA_AWDL_PEER_DOWN, mac);
        t_air += SECOND / 10;
        sys_check_timeouts();
        CHECK(aa_lwip_discover_step(&d) == AA_LWIP_DISCOVER_LOOKING && connections() <= CALLS);
    }
    aa_lwip_discover_link_down(&d);
    ended();
    CHECK(aa_awdl_netif_remove(&nets[0]) == AA_AWDL_OK && !netif_list);
}

static const struct { const char *name; void (*run)(void); } cases[] = {
    {"mdns", case_mdns}, {"mdns-parts", case_mdns_parts}, {"wrong-port", case_wrong_port},
    {"send-again", case_send_again},  {"direct", case_direct}, {"send", case_send},
    {"no-opt-in", case_no_opt_in}, {"neither", case_neither}, {"waking", case_waking},
    {"hostile", case_hostile}, {"same-name", case_same_name}, {"peer-lost", case_peer_lost},
    {"listed-lost", case_listed_lost}, {"link-lost", case_link_lost}, {"cancel", case_cancel},
    {"deadline", case_deadline}, {"edges", case_edges}};

// Without an argument, the names of the cases.
int main(int argc, char **argv) {
    size_t i = 0, n = sizeof cases / sizeof *cases;
    if (argc < 2) {
        for (; i < n; ++i) puts(cases[i].name);
        for (int k = 0; k < CROWDS * WANTEDS; ++k) printf("crowd-%d\n", k); // each by itself, as they are slow
        return 0;
    }
    while (i < n && strcmp(argv[1], cases[i].name)) ++i;
    int k = i == n && !strncmp(argv[1], "crowd-", 6) ? atoi(argv[1] + 6) : -1;
    CHECK((i < n || (k >= 0 && k < CROWDS * WANTEDS)) && OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    alarm(140);
    for (int k = 3; k < NODES; ++k)
        CONFIG[k] = (aa_awdl_config){{2, 0x77, 0, 0, 1, (uint8_t)k}, 44, 0, 0, 0, "z"};
    phones = mmap(NULL, NODES * sizeof *phones, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);
    CHECK(phones != MAP_FAILED);
    int fd[2], status;
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    pid_t pid = fork();
    CHECK(pid >= 0);
    link_fd = fd[!pid];
    close(fd[!!pid]);
    if (!pid) {
        static request q;
        static reply r;
        child = 1;
        random_state = 77;
        alarm(140);
        phones_start();
        while (all(0, &q, sizeof q)) { step(&q, &r); if (!all(1, &r, sizeof r)) break; }
        _exit(0);
    }
    if (getenv("SEED")) random_state = (uint32_t)atoi(getenv("SEED")); // to measure
    lwip_init();
    CHECK(aa_awdl_netif_add(&nets[0], &CONFIG[0], now, on_peer, &d) == AA_AWDL_OK);
    awdl_output = nets[0].netif.output_ip6;
    nets[0].netif.output_ip6 = camera_output;
    if (k < 0) cases[i].run();
    else crowd(CROWD[k / WANTEDS].others, CROWD[k / WANTEDS].loud, k % WANTEDS);
    close(link_fd);
    CHECK(waitpid(pid, &status, 0) == pid && !status);
    return 0;
}
