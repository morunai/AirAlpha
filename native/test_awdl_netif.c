// Offline test of awdl_netif.c and the awdl crate, run by test_awdl_netif.py.
// Two processes, as lwIP has global state, and a virtual clock: nothing waits. The parent is
// the camera and also the air. The child is a stand-in for a phone: another Owly node and
// lwIP, so this cannot show that a real phone accepts any of it. The two have different
// clocks that drift by 20 ppm, the air is shared and loses 5 % of all frames, each by itself
// and not in bursts, and the child announces and uses only slots 0 to 7.
// test_awdl_send.c includes this file for the two nodes and the air.
#include "awdl_netif.h"
#include "link_search.h"
#include "lwip_mdns.h"
#include "lwip/init.h"
#include "lwip/mld6.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %s line %d at %llu us: %s\n", \
    child ? "child" : "parent", __LINE__, (unsigned long long)t_air, #x); exit(1); } } while (0)
enum { SECOND = 1000000, TU = 1024, SLOT = 64 * TU, PORT = 8770,
       ACTION = 0xd0, DATA = 0x08, MAC = 24, AWDL = 16 };

static aa_awdl_config CAMERA = {{2, 0, 0, 0, 0, 1}, 44, 0, 0, 0, "camera"};
static const aa_awdl_config PHONE = {{2, 0x77, 0, 0, 0, 9}, 44, 0, 0, 0, "phone"};

static int child;
static int off_from = 8;         // the first slot in which the phone is away
static uint64_t t_air;           // the time of the simulation
static aa_awdl_netif nif;
static unsigned ups, downs;      // peer callbacks
static uint64_t missed;          // child: unicast that came while it was on no channel

static uint32_t random_state = 1;
static uint32_t rnd(void) {
    random_state ^= random_state << 13; random_state ^= random_state >> 17;
    return random_state ^= random_state << 5;
}

// The local clock of each process.
static uint64_t local_at(uint64_t t) { return child ? 777000123 + t + t / 50000 : 5000000 + t; }
static uint64_t now(void *ctx) { (void)ctx; return local_at(t_air); }
static uint64_t air_at(uint64_t local) {
    if (local == UINT64_MAX) return local;
    if (local <= local_at(0)) return 0;
    if (!child) return local - 5000000;
    uint64_t t = (local - 777000123) / 50001 * 50000;
    while (local_at(t) < local) ++t;
    return t;
}

_Noreturn void aa_lwip_fail(void) { fputs("FAIL lwIP assertion\n", stderr); exit(1); }
void aa_lwip_check_owner(void) {}
uint32_t aa_lwip_random(void) { return rnd(); }
u32_t sys_now(void) { return (u32_t)(now(NULL) / 1000); }

static void on_peer(void *ctx, int kind, const uint8_t mac[6], const uint8_t *name, size_t length) {
    const aa_awdl_config *other = child ? &CAMERA : &PHONE;
    CHECK(ctx == &nif && !memcmp(mac, other->mac, 6));
    CHECK(aa_awdl_netif_link_down(&nif) == AA_AWDL_NETIF_STATE); // refused in here
    if (kind == AA_AWDL_PEER_DOWN) { ++downs; return; }
    CHECK(kind == AA_AWDL_PEER_UP);
    CHECK(length == strlen(other->name) && !memcmp(name, other->name, length));
    ++ups;
}

static uint8_t pattern(uint32_t i) { return (uint8_t)(i * 31 + (i >> 8) * 7 + (i >> 16)); }

static ip_addr_t mdns_group(void) {
    ip_addr_t a = {0};
    IP6_ADDR(ip_2_ip6(&a), PP_HTONL(0xff020000UL), 0, 0, PP_HTONL(0xfbUL));
    ip6_addr_assign_zone(ip_2_ip6(&a), IP6_MULTICAST, &nif.netif);
    return a;
}

// The phone: answers mDNS and receives on TCP.

static struct udp_pcb *responder;
static uint32_t got;      // bytes in this connection
static unsigned queries;
static uint8_t ANSWER[] = {
    0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 3,
    8, '_', 'a', 'i', 'r', 'd', 'r', 'o', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0,
    0, 12, 0, 1, 0, 0, 0, 120, 0, 4, 1, 'a', 0xc0, 12,
    0xc0, 43, 0, 33, 0x80, 1, 0, 0, 0, 120, 0, 13, 0, 0, 0, 0, 0x22, 0x42, 4, 'p', 'e', 'e', 'r', 0xc0, 26,
    0xc0, 43, 0, 16, 0x80, 1, 0, 0, 0, 120, 0, 10, 9, 'f', 'l', 'a', 'g', 's', '=', '5', '0', '7',
    0xc0, 65, 0, 28, 0x80, 1, 0, 0, 0, 120, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

static void on_query(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *from, u16_t port) {
    uint8_t want[AA_MAX_QUERY], have[AA_MAX_QUERY];
    size_t n = aa_query_browse(want, sizeof want, 0);
    (void)arg;
    CHECK(port == 5353 && ip6_addr_islinklocal(ip_2_ip6(from)));
    CHECK(p->tot_len == n && pbuf_copy_partial(p, have, sizeof have, 0) == n && !memcmp(want, have, n));
    pbuf_free(p);
    ++queries;
    memcpy(ANSWER + sizeof ANSWER - 16, netif_ip6_addr(&nif.netif, 0)->addr, 16);
    p = pbuf_alloc(PBUF_TRANSPORT, sizeof ANSWER, PBUF_RAM);
    CHECK(p && pbuf_take(p, ANSWER, sizeof ANSWER) == ERR_OK);
    ip_addr_t to = mdns_group();
    CHECK(udp_sendto(pcb, p, &to, 5353) == ERR_OK);
    pbuf_free(p);
}
static err_t on_upload(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    (void)arg;
    CHECK(err == ERR_OK);
    if (!p) { // all of it: say how much
        CHECK(tcp_write(pcb, &got, sizeof got, TCP_WRITE_FLAG_COPY) == ERR_OK);
        CHECK(tcp_close(pcb) == ERR_OK);
        return ERR_OK;
    }
    for (struct pbuf *q = p; q; q = q->next)
        for (u16_t i = 0; i < q->len; ++i) CHECK(((uint8_t *)q->payload)[i] == pattern(got++));
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}
static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err) {
    (void)arg;
    CHECK(err == ERR_OK && pcb);
    got = 0;
    tcp_recv(pcb, on_upload);
    return ERR_OK;
}
static void phone_start(tcp_accept_fn accept) {
    responder = udp_new();
    CHECK(responder && udp_bind(responder, IP6_ADDR_ANY, 5353) == ERR_OK);
    udp_recv(responder, on_query, NULL);
    udp_bind_netif(responder, &nif.netif);
    ip_addr_t group = mdns_group();
    CHECK(mld6_joingroup_netif(&nif.netif, ip_2_ip6(&group)) == ERR_OK);
    struct tcp_pcb *l = tcp_new_ip_type(IPADDR_TYPE_V6);
    CHECK(l && tcp_bind(l, IP6_ADDR_ANY, PORT) == ERR_OK && (l = tcp_listen(l)));
    tcp_accept(l, accept);
}

// The camera: finds the phone and sends to it.

static aa_link_search search;
static aa_lwip_mdns mdns;
static struct tcp_pcb *upload;
static uint64_t next_query;
static uint32_t size, queued, acked, confirmed;
static int finished;

static void camera_link_up(void) {
    CHECK(aa_awdl_netif_link_up(&nif) == AA_AWDL_OK);
    CHECK(aa_awdl_netif_link_up(&nif) == AA_AWDL_NETIF_STATE);
    CHECK(aa_link_search_up(&search, netif_get_index(&nif.netif), now(NULL), UINT64_MAX) == AA_OK);
    CHECK(aa_lwip_mdns_start(&mdns, &nif.netif, &search, now, NULL) == AA_OK);
    next_query = 0;
}
static void feed(void) {
    uint8_t b[1000];
    while (queued < size) {
        uint32_t n = LWIP_MIN(LWIP_MIN(size - queued, sizeof b), tcp_sndbuf(upload));
        if (!n || tcp_sndqueuelen(upload) > TCP_SND_QUEUELEN - 4) break;
        for (uint32_t i = 0; i < n; ++i) b[i] = pattern(queued + i);
        if (tcp_write(upload, b, (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
        queued += n;
        if (queued == size) CHECK(tcp_shutdown(upload, 0, 1) == ERR_OK);
    }
    tcp_output(upload);
}
static err_t on_sent(void *arg, struct tcp_pcb *pcb, u16_t n) {
    (void)arg; (void)pcb;
    acked += n;
    if (queued < size) feed();
    return ERR_OK;
}
static err_t on_connected(void *arg, struct tcp_pcb *pcb, err_t err) {
    (void)arg;
    CHECK(err == ERR_OK && pcb == upload && tcp_mss(pcb) == AA_AWDL_NETIF_MTU - 60);
    feed();
    return ERR_OK;
}
static err_t on_reply(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    (void)arg;
    CHECK(err == ERR_OK);
    if (!p) {
        CHECK(tcp_close(pcb) == ERR_OK);
        finished = 1;
        return ERR_OK;
    }
    CHECK(p->tot_len == sizeof confirmed);
    pbuf_copy_partial(p, &confirmed, sizeof confirmed, 0);
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}
static void on_error(void *arg, err_t err) { (void)arg; (void)err; CHECK(!"connection lost"); }

static void camera_connect(uint32_t bytes) {
    CHECK(search.peers.count == 1 && search.peers.peer[0].port == PORT);
    size = bytes;
    queued = acked = confirmed = 0;
    finished = 0;
    upload = tcp_new_ip_type(IPADDR_TYPE_V6);
    CHECK(upload);
    tcp_err(upload, on_error);
    tcp_recv(upload, on_reply);
    tcp_sent(upload, on_sent);
    ip_addr_t to = {0};
    memcpy(ip_2_ip6(&to)->addr, search.peers.peer[0].ipv6, 16);
    ip6_addr_set_zone(ip_2_ip6(&to), (u8_t)search.link.scope_id);
    CHECK(tcp_connect(upload, &to, PORT, on_connected) == ERR_OK);
}
static void (*app)(void); // runs in each step
static int found(void) { return search.peers.count == 1 && search.peers.peer[0].has_ipv6; }
static void camera_app(void) {
    if (!mdns.pcb || found() || now(NULL) < next_query) return;
    uint8_t b[AA_MAX_QUERY];
    size_t n = aa_query_browse(b, sizeof b, 0);
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)n, PBUF_RAM);
    CHECK(n && p && pbuf_take(p, b, (u16_t)n) == ERR_OK);
    ip_addr_t to = mdns_group();
    CHECK(udp_sendto(mdns.pcb, p, &to, 5353) == ERR_OK);
    pbuf_free(p);
    next_query = now(NULL) + SECOND;
}

// One step of either side. Stands in for a radio backend.

typedef struct { uint64_t t; uint16_t length; uint8_t may_send; uint8_t frame[AA_AWDL_FRAME_MAX]; } request;
typedef struct {
    uint64_t deadline, missed;
    aa_awdl_status status;
    uint32_t got, airtime;
    unsigned ups, downs, queries;
    uint16_t length;
    uint8_t no_ack;
    uint64_t until;       // for the radio, in the time of the air
    uint8_t frame[AA_AWDL_FRAME_MAX];
} reply;

static void start_side(void) {
    lwip_init();
    CHECK(aa_awdl_netif_add(&nif, child ? &PHONE : &CAMERA, now, on_peer, &nif) == AA_AWDL_OK);
    CHECK(aa_awdl_netif_add(&nif, &CAMERA, now, on_peer, &nif) == AA_AWDL_NETIF_STATE);
    CHECK(netif_is_up(&nif.netif) && !netif_is_link_up(&nif.netif));
    const uint8_t *m = nif.config.mac;
    const uint8_t ip[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]};
    CHECK(!memcmp(netif_ip6_addr(&nif.netif, 0)->addr, ip, 16));
    CHECK(ip6_addr_zone(netif_ip6_addr(&nif.netif, 0)) == netif_get_index(&nif.netif));
}

static int off_channel(void) {
    aa_awdl_status s;
    aa_awdl_get_status(nif.awdl, now(NULL), &s);
    return child && s.slot >= off_from;
}
// Blanks the slots that the phone does not serve in the channel sequence it announces.
static void hide_slots(uint8_t *f, size_t length) {
    for (size_t i = MAC + AWDL; i + 3 <= length; i += 3u + f[i + 1] + 256u * f[i + 2])
        if (f[i] == 18) {
            CHECK(f[i + 4] == 3 && f[i + 1] >= 38);
            memset(f + i + 9 + 2 * off_from, 0, 2 * (16 - off_from));
            return;
        }
    CHECK(f[MAC + 6] == 0); // only PSFs may leave it out
}

static void step(const request *q, reply *r) {
    t_air = q->t;
    memset(r, 0, sizeof *r);
    if (q->length && nif.awdl) {
        if (off_channel()) missed += !(q->frame[4] & 1);
        else CHECK(aa_awdl_netif_receive(&nif, q->frame, q->length, now(NULL), -40) == AA_AWDL_OK);
    }
    if (nif.awdl && now(NULL) >= aa_awdl_netif_deadline(&nif))
        CHECK(aa_awdl_netif_tick(&nif) == AA_AWDL_OK);
    sys_check_timeouts();
    if (app) app();

    aa_awdl_frame f;
    if (q->may_send && aa_awdl_netif_take_frame(&nif, &f)) {
        static const uint8_t bssid[6] = {0, 0x25, 0, 0xff, 0x94, 0x73};
        CHECK(f.length > MAC + AWDL && f.length <= sizeof r->frame && f.channel == 44 && f.rate == 24);
        CHECK(!memcmp(f.data + 4, f.to, 6) && !memcmp(f.data + 10, nif.config.mac, 6));
        CHECK(!memcmp(f.data + 16, bssid, 6) && (f.data[0] == ACTION || f.data[0] == DATA));
        CHECK(f.at <= now(NULL) && f.until > now(NULL) && f.no_ack == (!nif.config.shared && !(f.to[0] & 1)));
        CHECK(f.data[0] == ACTION || f.until >= now(NULL) + 3 * TU);
        uint32_t airtime = 100 + (uint32_t)f.length * 16 / f.rate;
        if (now(NULL) + airtime <= f.until) {
            r->length = (uint16_t)f.length;
            r->airtime = airtime;
            r->no_ack = f.no_ack || (f.to[0] & 1);
            r->until = air_at(f.until);
            memcpy(r->frame, f.data, f.length);
            if (child && f.data[0] == ACTION) hide_slots(r->frame, f.length);
        } else r->airtime = 1; // too late, so the radio dropped it
    }
    u32_t sleep = sys_timeouts_sleeptime();
    uint64_t timers = sleep == SYS_TIMEOUTS_SLEEPTIME_INFINITE ? UINT64_MAX :
                      (now(NULL) / 1000 + sleep) * 1000;
    r->deadline = air_at(LWIP_MIN(timers, aa_awdl_netif_deadline(&nif)));
    if (!child && mdns.pcb && !found()) r->deadline = LWIP_MIN(r->deadline, air_at(next_query));
    if (nif.awdl) aa_awdl_get_status(nif.awdl, now(NULL), &r->status);
    r->missed = missed; r->got = got; r->ups = ups; r->downs = downs; r->queries = queries;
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
_Noreturn static void child_main(void) {
    static request q;
    static reply r;
    child = 1;
    start_side();
    CHECK(aa_awdl_netif_link_up(&nif) == AA_AWDL_OK);
    phone_start(on_accept);
    while (all(0, &q, sizeof q)) {
        step(&q, &r);
        if (!all(1, &r, sizeof r)) break;
    }
    exit(0);
}

// The air.

static reply last[2];            // [1] is the child
static int phone_gone;           // silent and deaf
static int wants[2] = {1, 1}, turn;
static unsigned camera_woke;     // by a timer or a frame
static uint32_t loss = 50;        // of 1000 frames
static int retries = 7;          // of the radio, for a frame that wants an ACK
static uint64_t repeated;
static uint64_t frames[2], lost, in_air; // in_air: when the frame on the air ends. 0 if none
static uint64_t old_port_frames, off_slot;
static uint16_t old_port;
static uint8_t flying[AA_AWDL_FRAME_MAX];
static uint16_t flying_length;
static uint32_t flying_time;
static uint64_t flying_until;
static int flying_to;
static int tries;                // left for that frame
static uint32_t worst_phase;     // microseconds, once in sync

static uint32_t phase_error(void) {
    uint32_t p[2];
    for (int i = 0; i < 2; ++i) p[i] = (last[i].status.slot + 1u) * SLOT - last[i].status.slot_left;
    uint32_t d = (p[0] - p[1]) & (16 * SLOT - 1);
    return LWIP_MIN(d, 16 * SLOT - d);
}
static void offer(int side, uint64_t t, const uint8_t *frame, uint16_t length, int may_send) {
    static request q;
    q.t = t; q.length = length; q.may_send = (uint8_t)may_send;
    if (length) memcpy(q.frame, frame, length);
    camera_woke += !side && !may_send;
    if (side && phone_gone) {
        last[1].deadline = UINT64_MAX;
        wants[1] = 0;
        return;
    }
    if (side) CHECK(all(1, &q, sizeof q) && all(0, &last[1], sizeof last[1]));
    else step(&q, &last[0]);
    const reply *r = &last[side];
    wants[side] = !may_send || r->airtime;
    if (!r->length) return;
    CHECK(!in_air);
    memcpy(flying, r->frame, flying_length = r->length);
    in_air = t + (flying_time = r->airtime);
    flying_until = r->until;
    tries = r->no_ack ? 0 : retries;
    turn = flying_to = !side;
    ++frames[side];
    if (!side && flying[0] == DATA && flying[MAC + AWDL + 6] == 6) {
        const uint8_t *tcp = flying + MAC + AWDL + 40;
        old_port_frames += old_port && (tcp[0] << 8 | tcp[1]) == old_port;
    }
}
// Until done() or for so long. Whether done.
static int run(uint64_t duration, int (*done)(void)) {
    uint64_t t = t_air, end = t + duration;
    while (t < end) {
        if (done && done()) return 1;
        for (int i = 0; i < 2 && !in_air; ++i) if (wants[turn ^ i]) offer(turn ^ i, t, NULL, 0, 1);
        if (!in_air && (wants[0] || wants[1])) { ++t; continue; }
        int side = last[1].deadline < last[0].deadline;
        uint64_t due = LWIP_MAX(last[side].deadline, t + 1) + rnd() % 200; // timers are late
        if (!in_air || due < in_air) {
            t = due;
            offer(side, t, NULL, 0, 0);
        } else {
            t = LWIP_MAX(in_air, t);
            int to = flying_to;
            in_air = 0;
            if (rnd() % 1000 < loss) {
                ++lost;
                uint64_t again = t + 50 + rnd() % 150 + flying_time; // no ACK, then backoff
                if (tries-- > 0 && again <= flying_until) {
                    in_air = again;
                    ++repeated;
                }
            } else offer(to, t, flying, flying_length, 0);
        }
    }
    t_air = t;
    return done && done();
}

static int synchronised(void) {
    const aa_awdl_status *a = &last[0].status, *b = &last[1].status;
    return a->peers == 1 && b->peers == 1 && !memcmp(a->master, b->master, 6) &&
           !memcmp(a->master, PHONE.mac, 6);
}
static int transferred(void) { return finished; }
static int half_way(void) { return acked > 200000; }

static void sample_phase(void) {
    // Both at the same time.
    uint64_t t = t_air + 1;
    offer(0, t, NULL, 0, 0);
    offer(1, t, NULL, 0, 0);
    uint32_t e = phase_error();
    worst_phase = LWIP_MAX(worst_phase, e);
    CHECK(e <= 3 * TU); // the guard at the slot edges
}
static void discover(void) {
    CHECK(run(10 * SECOND, synchronised));
    run(SECOND, NULL);
    sample_phase();
    CHECK(run(30 * SECOND, found));
    const uint8_t ip[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x77, 0, 0xff, 0xfe, 0, 0, 9};
    CHECK(!memcmp(search.peers.peer[0].ipv6, ip, 16));
    CHECK(last[1].queries);
}
static void begin(void) {
    CHECK(!run(317 * 1000, NULL)); // the phone is there first, at another phase
    camera_link_up();
    offer(0, t_air + 1, NULL, 0, 0);
    offer(1, t_air, NULL, 0, 0);
    CHECK(phase_error() > 3 * TU); // so agreeing later means something
    discover();
}
static void send_all(uint32_t bytes) {
    uint64_t start = t_air, off = last[1].missed;
    camera_connect(bytes);
    offer(0, t_air, NULL, 0, 0);
    while (!run(SECOND, transferred)) {
        CHECK(t_air < start + 600 * (uint64_t)SECOND);
        sample_phase();
    }
    CHECK(confirmed == bytes && last[1].got == bytes && acked >= bytes);
    off_slot += last[1].missed - off;
    CHECK(!off_slot); // unicast only when the phone is there
    printf("  %u bytes in %.1f virtual s, worst phase error %u us\n", bytes,
           (double)(t_air - start) / SECOND, worst_phase);
}

static void case_transfer(void) {
    begin();
    send_all(1200000);
    CHECK(last[0].ups == 1 && last[1].ups == 1 && !last[0].downs && !last[1].downs);
    CHECK(lost >= frames[0] * loss / 1000);
    printf("  frames %llu and %llu, lost %llu\n", (unsigned long long)frames[0],
           (unsigned long long)frames[1], (unsigned long long)lost);
}

static void case_linkloss(void) {
    begin();
    uint32_t index = netif_get_index(&nif.netif);
    camera_connect(1200000);
    offer(0, t_air, NULL, 0, 0);
    CHECK(run(200 * (uint64_t)SECOND, half_way) && queued < size);
    // 1. The link, with the connection still there and lwIP's timers running.
    old_port = upload->local_port;
    CHECK(aa_awdl_netif_link_down(&nif) == AA_AWDL_OK && aa_awdl_netif_link_down(&nif) == AA_AWDL_OK);
    CHECK(!netif_is_link_up(&nif.netif) && aa_awdl_netif_tick(&nif) == AA_AWDL_NETIF_STATE);
    CHECK(aa_awdl_netif_receive(&nif, flying, flying_length, now(NULL), 0) == AA_AWDL_NETIF_STATE);
    CHECK(aa_awdl_netif_deadline(&nif) == UINT64_MAX);
    // Not every output of lwIP checks the link, so the netif must.
    struct pbuf *p = pbuf_alloc(PBUF_RAW, 40, PBUF_RAM);
    CHECK(p);
    memset(p->payload, 0x60, 40);
    CHECK(nif.netif.output_ip6(&nif.netif, p, ip_2_ip6(&upload->remote_ip)) == ERR_IF);
    pbuf_free(p);
    uint64_t sent = frames[0];
    run(3 * SECOND, NULL);
    CHECK(frames[0] == sent && upload->nrtx);
    // 2. and 3.
    CHECK(aa_link_search_down(&search, index) == AA_OK);
    tcp_err(upload, NULL);
    tcp_abort(upload);
    aa_lwip_mdns_stop(&mdns);
    run(6 * SECOND, NULL);
    CHECK(frames[0] == sent && last[1].downs == 1); // the phone noticed
    // 4. Up again: everything anew.
    camera_link_up();
    offer(0, t_air, NULL, 0, 0);
    CHECK(!last[0].status.peers && !search.peers.count);
    discover();
    send_all(150000);
    CHECK(!old_port_frames && last[0].ups == 2 && last[1].ups == 2);
    CHECK(aa_link_search_down(&search, index) == AA_OK);
    aa_lwip_mdns_stop(&mdns);
    CHECK(aa_awdl_netif_remove(&nif) == AA_AWDL_OK && !netif_list && !nif.now);
}

// The C interface and the netif without the air.

static int event(aa_awdl *a, int kind) {
    aa_awdl_event e;
    int n = 0;
    while (aa_awdl_take_event(a, &e)) n += e.kind == kind;
    return n;
}
static void case_edges(void) {
    aa_awdl_config c = CAMERA;
    CHECK(!aa_awdl_create(NULL, 0) && !aa_awdl_create(&c, UINT64_MAX));
    c.mac[0] = 3; CHECK(!aa_awdl_create(&c, 0)); c = CAMERA;
    c.channel = 36; CHECK(!aa_awdl_create(&c, 0)); c = CAMERA;
    c.shared = 3; CHECK(!aa_awdl_create(&c, 0)); c = CAMERA;
    c.name[0] = (char)0xff; CHECK(!aa_awdl_create(&c, 0));
    memset(c.name, 'x', sizeof c.name); CHECK(!aa_awdl_create(&c, 0));
    aa_awdl_destroy(NULL);

    // Clock.
    uint64_t t = 10 * SECOND;
    aa_awdl *a = aa_awdl_create(&CAMERA, t), *b = aa_awdl_create(&PHONE, t);
    uint8_t packet[AA_AWDL_PACKET_MAX + 1] = {0x60}, junk[40] = {0};
    CHECK(a && b && aa_awdl_tick(a, t - 1) == AA_AWDL_CLOCK);
    CHECK(aa_awdl_receive(a, junk, sizeof junk, t - 100000, AA_AWDL_NO_RSSI) == AA_AWDL_OK);
    CHECK(aa_awdl_receive(a, junk, sizeof junk, t - 100001, AA_AWDL_NO_RSSI) == AA_AWDL_CLOCK);
    CHECK(aa_awdl_tick(a, t + 3601 * (uint64_t)SECOND) == AA_AWDL_CLOCK && aa_awdl_tick(a, t) == AA_AWDL_OK);
    CHECK(aa_awdl_receive(a, junk, sizeof junk, t, 200) == AA_AWDL_ARGUMENT);

    // Sending.
    static const uint8_t all_nodes[6] = {0x33, 0x33, 0, 0, 0, 1}, broadcast[6] = {255, 255, 255, 255, 255, 255};
    CHECK(aa_awdl_send(a, PHONE.mac, packet, 40, t) == AA_AWDL_NO_PEER);
    CHECK(aa_awdl_send(a, CAMERA.mac, packet, 40, t) == AA_AWDL_ARGUMENT);
    CHECK(aa_awdl_send(a, broadcast, packet, 40, t) == AA_AWDL_ARGUMENT);
    CHECK(aa_awdl_send(a, all_nodes, packet, 39, t) == AA_AWDL_ARGUMENT);
    CHECK(aa_awdl_send(a, all_nodes, packet, sizeof packet, t) == AA_AWDL_ARGUMENT);
    CHECK(aa_awdl_send(a, all_nodes, junk, sizeof junk, t) == AA_AWDL_ARGUMENT); // not IPv6

    // A peer comes up. Keep one MIF and one data frame for later.
    uint8_t seen[2][AA_AWDL_FRAME_MAX];
    size_t lengths[2] = {0};
    aa_awdl_frame f;
    int up = 0;
    for (uint64_t end = t + 5 * SECOND; t < end; t += 500) {
        aa_awdl *node[2] = {a, b};
        for (int i = 0; i < 2; ++i) {
            CHECK(aa_awdl_tick(node[i], t) == AA_AWDL_OK);
            while (aa_awdl_take_frame(node[i], t, &f)) {
                if (i) {
                    int data = f.data[0] == DATA;
                    memcpy(seen[data], f.data, lengths[data] = f.length);
                }
                CHECK(aa_awdl_receive(node[!i], f.data, f.length, t, AA_AWDL_NO_RSSI) == AA_AWDL_OK);
            }
        }
        up += event(a, AA_AWDL_PEER_UP);
        event(b, 0);
        if (up && lengths[1]) break;
    }
    CHECK(up == 1 && lengths[0] && lengths[1]); // the data is Owly's echo request

    // Events must be taken: then nothing more is accepted, and nothing is lost.
    int accepted = 0;
    while (aa_awdl_receive(a, seen[1], lengths[1], t, 0) == AA_AWDL_OK) CHECK(++accepted < 1000);
    CHECK(aa_awdl_receive(a, seen[1], lengths[1], t, 0) == AA_AWDL_FULL && accepted == 256);
    CHECK(event(a, AA_AWDL_PACKET) == 256);

    // A full queue is refused. What the radio could not take is sent in order, or dropped
    // after 2 s, and never at the edge of a slot.
    aa_awdl_status s;
    int queued_packets = 0, taken = 0;
    for (;; ++queued_packets) {
        memcpy(packet + 4, &queued_packets, 4);
        int r = aa_awdl_send(a, PHONE.mac, packet, 100, t);
        if (r == AA_AWDL_FULL) break;
        CHECK(r == AA_AWDL_OK && queued_packets < 1000);
    }
    CHECK(queued_packets >= 100 && queued_packets <= 128);
    for (uint64_t end = t + SECOND; t < end && taken < 50; t += 500) {
        CHECK(aa_awdl_tick(a, t) == AA_AWDL_OK);
        if (!aa_awdl_take_frame(a, t, &f) || f.data[0] != DATA || f.length != MAC + AWDL + 100) continue;
        CHECK(!memcmp(f.data + MAC + AWDL + 4, &taken, 4));
        aa_awdl_get_status(a, t, &s);
        CHECK(f.until == t + s.slot_left + SLOT); // the peer is there in every slot
        ++taken;
    }
    CHECK(taken == 50);
    for (uint64_t end = t + 2100000; t < end; t += 100000) CHECK(aa_awdl_tick(a, t) == AA_AWDL_OK);
    while (aa_awdl_take_frame(a, t, &f)) CHECK(f.length != MAC + AWDL + 100);
    aa_awdl_get_status(a, t, &s);
    CHECK(s.dropped >= 50);

    // Silence.
    int down = event(a, AA_AWDL_PEER_DOWN);
    for (uint64_t end = t + 7 * SECOND; t < end; t += 100000) {
        CHECK(aa_awdl_tick(a, t) == AA_AWDL_OK);
        down += event(a, AA_AWDL_PEER_DOWN);
    }
    CHECK(down == 1);

    // Damaged frames.
    for (int i = 0; i < 300000; ++i) {
        uint8_t bad[AA_AWDL_FRAME_MAX];
        size_t n = lengths[i & 1];
        memcpy(bad, seen[i & 1], n);
        for (uint32_t k = rnd() % 6; k; --k) bad[(rnd() & 1 ? 0 : MAC) + rnd() % (n - MAC)] = (uint8_t)rnd();
        if (!(rnd() % 4)) n = rnd() % (n + 1);
        CHECK(aa_awdl_receive(a, bad, n, t += 50, (int)(rnd() % 100) - 100) == AA_AWDL_OK);
        event(a, 0);
        while (aa_awdl_take_frame(a, t, &f)) CHECK(f.length <= AA_AWDL_FRAME_MAX);
    }
    aa_awdl_get_status(a, t, &s);
    CHECK(s.malformed > 1000 && s.received > 1000);
    aa_awdl_destroy(a);
    aa_awdl_destroy(b);

    // Addresses and sizes that the netif refuses.
    start_side();
    CHECK(aa_awdl_netif_link_up(&nif) == AA_AWDL_OK);
    struct pbuf *p = pbuf_alloc(PBUF_RAW, AA_AWDL_NETIF_MTU + 1, PBUF_RAM);
    ip6_addr_t to;
    CHECK(p);
    memset(p->payload, 0x60, p->len);
    IP6_ADDR(&to, PP_HTONL(0xfe800000UL), 0, 0, PP_HTONL(1));
    ip6_addr_assign_zone(&to, IP6_UNICAST, &nif.netif);
    CHECK(nif.netif.output_ip6(&nif.netif, p, &to) == ERR_VAL);
    pbuf_realloc(p, 40);
    CHECK(nif.netif.output_ip6(&nif.netif, p, &to) == ERR_RTE && !nif.lost_out);
    to.addr[2] = PP_HTONL(0x020000ffUL); to.addr[3] = PP_HTONL(0xfe000001UL);
    CHECK(nif.netif.output_ip6(&nif.netif, p, &to) == ERR_OK && nif.lost_out == 1); // no such peer
    pbuf_free(p);
    CHECK(aa_awdl_netif_remove(&nif) == AA_AWDL_OK);
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 2; // CASE [LOSS]
    if (argc == 3) loss = (uint32_t)atoi(argv[2]);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(argv[1], "edges")) { case_edges(); return 0; }
    CAMERA.shared = !strcmp(argv[1], "shared"); // the other way for a radio to be present
    int fd[2], status;
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
    pid_t pid = fork();
    CHECK(pid >= 0);
    link_fd = fd[!pid];
    close(fd[!!pid]);
    if (!pid) child_main();
    start_side();
    app = camera_app;
    if (!strcmp(argv[1], "transfer") || CAMERA.shared) case_transfer();
    else if (!strcmp(argv[1], "linkloss")) case_linkloss();
    else return 2;
    close(link_fd);
    CHECK(waitpid(pid, &status, 0) == pid && !status);
    return 0;
}
