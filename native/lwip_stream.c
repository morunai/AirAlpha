#include "lwip_stream.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h" // tcp_abandon without RST, and tcp_input_pcb
#include "lwip/sys.h"
#include "lwip/tcp.h"
#include <string.h>

#if LWIP_IPV4 || !LWIP_IPV6_SCOPES || IPV6_CUSTOM_SCOPES || !LWIP_CALLBACK_API || !NO_SYS
#error "needs the single-threaded, IPv6-only, scoped lwIP of lwip_port/lwipopts.h"
#endif
#if LWIP_WND_SCALE || TCP_SND_BUF > 0xffff
#error "TCP windows must fit 16 bits"
#endif
_Static_assert(AA_LWIP_STREAM_RX == TCP_WND, "the ring must hold one receive window");
_Static_assert(TCP_SLOW_INTERVAL == 100, "on_poll");

// Milliseconds without an ACK beyond the usual before a repeat, and more for a lone segment,
// whose ACK may be delayed. The next repeats wait twice, three times as long and so on. After
// REPEATS of them they go on at a slow pace, as the peer may be back at any time, and lwIP's own
// timeout has become long by then.
enum { LATE = 30, LATE_LONE = 100, REPEATS = 10, SLOW = 1000 };

// The zone is the netif index, so the index must still lead to the same netif. A removed
// netif is only compared here, never read.
static int link_up(const struct netif *netif, uint32_t scope_id) {
    return scope_id && scope_id <= 0xff && netif_get_by_index((u8_t)scope_id) == netif &&
           netif && netif_is_up(netif) && netif_is_link_up(netif);
}

// After our FIN lwIP may free the pcb without a callback, in TIME_WAIT.
static void forget_freed(aa_lwip_stream *s) {
    if (!s->finishing || !s->pcb) return;
    struct tcp_pcb *const lists[] = {tcp_active_pcbs, tcp_tw_pcbs};
    for (int i = 0; i < 2; ++i) for (struct tcp_pcb *p = lists[i]; p; p = p->next)
        if (p == s->pcb && p->callback_arg == s) return;
    s->pcb = NULL;
}

// Whether anything still needs an ACK.
static int waiting(const aa_lwip_stream *s) {
    return s->pcb && (s->pcb->unacked || s->pcb->unsent);
}

static uint32_t silence(const aa_lwip_stream *s) { return waiting(s) ? sys_now() - s->heard : 0; }

// Of the last ms, how many the peer could hear us.
static uint32_t on_air(const aa_lwip_stream *s, uint32_t ms) {
    return ms && s->present ? s->present(s->ctx, ms) : ms;
}

static void note_gap(aa_lwip_stream *s) { s->longest = LWIP_MAX(s->longest, silence(s)); }

// Ends the connection and forgets unread data. Never from inside a callback for pcb.
static void drop(aa_lwip_stream *s, int reset) {
    struct tcp_pcb *pcb = s->pcb;
    note_gap(s);
    s->pcb = NULL;
    s->head = s->used = 0;
    if (!pcb) return;
    if (pcb->state == FIN_WAIT_2) reset = 0; // the peer has acknowledged our FIN
    tcp_arg(pcb, NULL);
    tcp_recv(pcb, NULL);
    tcp_sent(pcb, NULL);
    tcp_err(pcb, NULL); // or tcp_abandon would report its own abort
    tcp_poll(pcb, NULL, 0);
    s->busy = 1; // the RST runs the output function of the netif
    tcp_abandon(pcb, reset);
    s->busy = 0;
}

// Runs check. Returns the status that follows from it, and in *same whether the link is
// still the selected one, which decides alone whether anything may be sent.
static int ask(aa_lwip_stream *s, int *same) {
    aa_link current = {0};
    s->busy = 1;
    int answer = s->check(s->ctx, &current);
    s->busy = 0;
    *same = current.scope_id == s->link.scope_id &&
            current.generation == s->link.generation && link_up(s->netif, s->link.scope_id);
    if (answer == AA_LWIP_STREAM_TIMEOUT || answer == AA_LWIP_STREAM_CANCELLED) return answer;
    if (answer) return AA_LWIP_STREAM_CHECK;
    return *same ? AA_LWIP_STREAM_OPEN : AA_LWIP_STREAM_LINK;
}

static int inside(const aa_lwip_stream *s) {
    return s->busy || (s->pcb && s->pcb == tcp_input_pcb);
}

// The gate before anything is sent. After 0 nothing may be.
static int allowed(aa_lwip_stream *s) {
    if (!s || inside(s)) return 0;
    forget_freed(s);
    if (s->status != AA_LWIP_STREAM_OPEN && s->status != AA_LWIP_STREAM_RESET) return 0;
    int same, status = ask(s, &same);
    if (s->status == AA_LWIP_STREAM_CANCELLED) status = s->status; // check tried to close
    if (status == AA_LWIP_STREAM_OPEN) return 1;
    s->status = status;
    drop(s, same);
    return 0;
}

// The same for all I/O of the caller.
static int usable(aa_lwip_stream *s) { return s && !s->finishing && allowed(s); }

// Whether lwIP may add to its queue. tcp_write and tcp_send_fin extend the last unsent
// segment, which must not have been sent before. Nothing from snd_nxt on ever was.
static int may_append(const struct tcp_pcb *pcb) {
    const struct tcp_seg *last = pcb->unsent;
    while (last && last->next) last = last->next;
    return !last || TCP_SEQ_GEQ(lwip_ntohl(last->tcphdr->seqno), pcb->snd_nxt);
}

// Nagle keeps the segments of an upload full, but must not hold one that is sent again.
// Called before each output of lwIP that follows a call from here or a callback.
static void set_nagle(struct tcp_pcb *pcb) {
    if (may_append(pcb)) tcp_nagle_enable(pcb);
    else tcp_nagle_disable(pcb);
}

// Errors stay queued in lwIP, which tries again from its timers. If the route is gone, the
// next check ends the connection.
static void output(aa_lwip_stream *s) {
    s->busy = 1;
    set_nagle(s->pcb);
    tcp_output(s->pcb);
    s->busy = 0;
}

static int has_room(const aa_lwip_stream *s) {
    return !s->stalled && may_append(s->pcb) && tcp_sndbuf(s->pcb) &&
           tcp_sndqueuelen(s->pcb) < TCP_SND_QUEUELEN;
}

// lwIP callbacks. They only note what happened: no lwIP call that could free the pcb, and
// nothing of the caller.

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    (void)err; // always ERR_OK
    aa_lwip_stream *s = arg;
    if (!p) {
        s->eof = 1;
        return ERR_OK;
    }
    if (s->finishing) {
        tcp_recved(pcb, p->tot_len); // or the peer's FIN could be stuck behind a full window
        pbuf_free(p);
        return ERR_OK;
    }
    // Cannot happen, as the window is only opened by reading. lwIP then keeps p, one at
    // most, and offers it again.
    if (p->tot_len > sizeof s->rx - s->used) return ERR_MEM;
    size_t at = (s->head + s->used) % sizeof s->rx;
    u16_t first = (u16_t)LWIP_MIN(p->tot_len, sizeof s->rx - at);
    pbuf_copy_partial(p, s->rx + at, first, 0);
    if (first < p->tot_len) pbuf_copy_partial(p, s->rx, (u16_t)(p->tot_len - first), first);
    s->used += p->tot_len;
    pbuf_free(p);
    return ERR_OK;
}

// Queues the first segment without an ACK again, for the output that must follow. Does not
// count as one of lwIP's own attempts, which would make its timeout longer.
static void repeat(aa_lwip_stream *s, struct tcp_pcb *pcb) {
    u8_t attempts = pcb->nrtx;
    s->repeats += tcp_rexmit(pcb) == ERR_OK;
    pcb->nrtx = attempts;
}

// Whether lwIP has repeated something by itself since the last call.
static int lwip_repeated(aa_lwip_stream *s, const struct tcp_pcb *pcb) {
    int more = pcb->nrtx > s->tries;
    s->tries = pcb->nrtx;
    s->lwip_repeats += (uint32_t)more;
    return more;
}

// Queues a repeat if it is time for one. What follows is then often lost too.
static int repeat_late(aa_lwip_stream *s) {
    const struct tcp_seg *first = s->pcb->unacked;
    // Only silence that the owner was there for: after a pause ACKs may still wait to be read.
    uint32_t now = sys_now(), since = now - s->looked;
    s->looked = now;
    s->watched += LWIP_MIN(since, TCP_TMR_INTERVAL); // the owner wakes up at least as often
    if (lwip_repeated(s, s->pcb) || !first) return 0;
    if (s->quiet < REPEATS) {
        uint32_t late = (s->usual + (first->next ? LATE : LATE_LONE)) * (s->quiet + 1u);
        uint32_t time = LWIP_MIN(silence(s), s->watched);
        if (time < late || on_air(s, time) < late) return 0;
        ++s->quiet;
    } else {
        since = now - s->repeated;
        if (since < SLOW || on_air(s, since) < SLOW / 2) return 0;
    }
    s->repeated = sys_now();
    if (!s->holes) {
        s->holes = 1;
        s->recover = s->pcb->snd_nxt;
    }
    repeat(s, s->pcb);
    return 1;
}

// Silence starts now.
static void hear(aa_lwip_stream *s, uint32_t now) {
    s->heard = s->looked = now;
    s->watched = 0;
}

// Learns from an ACK how long silence usually lasts: round trip, delayed ACKs and all.
static void learn(aa_lwip_stream *s, uint32_t now) {
    uint32_t gap = now - s->heard;
    s->longest = LWIP_MAX(s->longest, gap);
    if (gap > LATE / 5) gap = on_air(s, gap);
    int clean = !s->quiet && !s->tries;
    if (clean && s->alone && (!s->least || gap < s->least)) s->least = gap;
    // An ACK this soon after a repeat is not for the repeat, so nothing was lost.
    int early = s->quiet && (!s->least || now - s->repeated < s->least * 3 / 4);
    if (early) s->holes = 0;
    if (early || (clean && !s->holes)) s->usual = LWIP_MAX(gap, s->usual - s->usual / 32);
    s->alone = 0;
    hear(s, now);
}

static err_t on_sent(void *arg, struct tcp_pcb *pcb, u16_t length) {
    aa_lwip_stream *s = arg;
    learn(s, sys_now());
    s->acked += length;
    s->stalled = s->quiet = s->tries = 0;
    // lwIP starts this timer for a repeat that the peer's window has no room for, does not stop
    // it when that is acknowledged after all, and then asserts.
    if (!pcb->unsent) pcb->persist_backoff = 0;
    // As in RFC 6582: an ACK for only a part of what was sent before the loss.
    if (s->holes && TCP_SEQ_LT(pcb->lastack, s->recover)) repeat(s, pcb);
    else s->holes = 0;
    set_nagle(pcb);
    return ERR_OK;
}

// Every 100 ms, also if nobody calls ready.
static err_t on_poll(void *arg, struct tcp_pcb *pcb) {
    aa_lwip_stream *s = arg;
    s->stalled = 0; // for memory that something else than this connection has freed
    repeat_late(s);
    // Hold lwIP's timeout while the peer is away.
    if (pcb->rtime > 0 && s->present &&
        s->present(s->ctx, TCP_SLOW_INTERVAL) < TCP_SLOW_INTERVAL / 2) --pcb->rtime;
    set_nagle(pcb);
    return ERR_OK;
}

// lwIP frees the pcb itself. Unread data stays readable.
static void on_error(void *arg, err_t err) {
    aa_lwip_stream *s = arg;
    s->pcb = NULL; // which lwIP has already freed
    if (err == ERR_ABRT) s->longest = LWIP_MAX(s->longest, sys_now() - s->heard); // gave up
    if (s->finishing && err == ERR_CLSD) return; // both ends are done
    if (s->status != AA_LWIP_STREAM_OPEN) return;
    s->status = AA_LWIP_STREAM_RESET;
    s->error = err;
}

// The BIO. Its data is the stream, or NULL once that was closed.

static int bio_read(BIO *bio, char *out, int size) {
    aa_lwip_stream *s = BIO_get_data(bio);
    BIO_clear_retry_flags(bio);
    if (!out || size <= 0) return 0;
    if (!usable(s)) return -1;
    if (!s->used) {
        if (s->status != AA_LWIP_STREAM_OPEN) return -1;
        if (s->eof) return 0;
        BIO_set_retry_read(bio);
        return -1;
    }
    size_t n = LWIP_MIN((size_t)size, s->used);
    size_t first = LWIP_MIN(n, sizeof s->rx - s->head);
    memcpy(out, s->rx + s->head, first);
    memcpy(out + first, s->rx, n - first);
    s->head = (s->head + n) % sizeof s->rx;
    s->used -= n;
    if (s->pcb) {
        s->busy = 1; // may send a window update
        tcp_recved(s->pcb, (u16_t)n);
        s->busy = 0;
    }
    return (int)n;
}

static int bio_write(BIO *bio, const char *in, int size) {
    aa_lwip_stream *s = BIO_get_data(bio);
    BIO_clear_retry_flags(bio);
    if (!in || size <= 0) return 0;
    if (!usable(s) || !s->pcb) return -1;
    // tcp_write takes all or nothing, so one segment at a time uses what memory there is.
    size_t done = 0;
    err_t err = ERR_OK;
    if (!waiting(s)) {
        hear(s, sys_now());
        s->alone = 1;
    }
    while (done < (size_t)size && has_room(s)) {
        size_t n = LWIP_MIN((size_t)size - done, tcp_sndbuf(s->pcb));
        n = LWIP_MIN(n, tcp_mss(s->pcb));
        err = tcp_write(s->pcb, in + done, (u16_t)n, TCP_WRITE_FLAG_COPY);
        if (err != ERR_OK) break;
        done += n;
        s->written += n;
    }
    if (err != ERR_OK && err != ERR_MEM) {
        s->status = AA_LWIP_STREAM_RESET;
        s->error = err;
        drop(s, 1);
        return -1;
    }
    if (done < (size_t)size) s->stalled = 1;
    output(s);
    if (done) return (int)done;
    BIO_set_retry_write(bio);
    return -1;
}

static long bio_ctrl(BIO *bio, int command, long number, void *pointer) {
    (void)pointer;
    aa_lwip_stream *s = BIO_get_data(bio);
    switch (command) {
    case BIO_CTRL_FLUSH:
        BIO_clear_retry_flags(bio);
        if (!usable(s) || !s->pcb) return 0;
        output(s);
        return 1;
    case BIO_CTRL_PENDING:
        return s ? (long)s->used : 0;
    case BIO_CTRL_EOF:
        // Only the peer's FIN. OpenSSL would report a failure as the end of the stream.
        return s && !s->used && s->eof && s->status == AA_LWIP_STREAM_OPEN;
    case BIO_CTRL_GET_CLOSE:
        return BIO_get_shutdown(bio);
    case BIO_CTRL_SET_CLOSE:
        BIO_set_shutdown(bio, (int)number);
        return 1;
    default:
        return 0; // also BIO_CTRL_DUP: there is only one connection
    }
}

static int bio_destroy(BIO *bio) {
    if (!bio) return 0;
    aa_lwip_stream *s = BIO_get_data(bio);
    if (s) s->bio = NULL;
    BIO_set_data(bio, NULL);
    return 1;
}

// Made once and kept, as a BIO may outlive its stream. Only the owner thread comes here.
static const BIO_METHOD *bio_method(void) {
    static BIO_METHOD *method;
    if (method) return method;
    int type = BIO_get_new_index();
    if (type == -1) return NULL;
    BIO_METHOD *m = BIO_meth_new(type | BIO_TYPE_SOURCE_SINK, "lwIP TCP");
    if (!m) return NULL;
    if (!BIO_meth_set_read(m, bio_read) || !BIO_meth_set_write(m, bio_write) ||
        !BIO_meth_set_ctrl(m, bio_ctrl) || !BIO_meth_set_destroy(m, bio_destroy)) {
        BIO_meth_free(m);
        return NULL;
    }
    return method = m;
}

static int matches(const struct tcp_pcb *pcb, const aa_endpoint_address *want) {
    const ip6_addr_t *remote = ip_2_ip6(&pcb->remote_ip), *local = ip_2_ip6(&pcb->local_ip);
    _Static_assert(sizeof remote->addr == sizeof want->ipv6, "IPv6 address size");
    return pcb->state == ESTABLISHED && pcb->remote_port == want->port &&
           !memcmp(remote->addr, want->ipv6, sizeof want->ipv6) && // both in network order
           ip6_addr_islinklocal(remote) && ip6_addr_zone(remote) == want->scope_id &&
           ip6_addr_islinklocal(local) && ip6_addr_zone(local) == want->scope_id &&
           (pcb->netif_idx == NETIF_NO_INDEX || pcb->netif_idx == want->scope_id) &&
           // Unused, as far as can be seen: nothing unread and nothing queued.
           !pcb->refused_data && pcb->rcv_wnd == TCP_WND && !pcb->snd_queuelen &&
           !(pcb->flags & (TF_RXCLOSED | TF_FIN | TF_CLOSEPEND));
}

int aa_lwip_stream_attach(aa_lwip_stream *s, struct tcp_pcb *pcb,
                          const aa_endpoint_address *address, aa_link link,
                          aa_lwip_stream_check check, void *ctx, BIO **bio) {
    LWIP_ASSERT_CORE_LOCKED();
    if (bio) *bio = NULL;
    if (!s || s->status != AA_LWIP_STREAM_IDLE || s->busy) return AA_LWIP_STREAM_ARGUMENT;
    if (!pcb || !address || !check || !bio || !address->port || !link.scope_id ||
        !link.generation || link.scope_id != address->scope_id)
        return s->status = AA_LWIP_STREAM_ARGUMENT;
    if (!matches(pcb, address)) return s->status = AA_LWIP_STREAM_MISMATCH;

    s->netif = netif_get_by_index((u8_t)link.scope_id); // equals a zone, so it fits
    s->link = link;
    s->check = check;
    s->ctx = ctx;
    int same, status = ask(s, &same);
    if (s->status == AA_LWIP_STREAM_CANCELLED) return s->status; // check tried to close
    if (status != AA_LWIP_STREAM_OPEN) return s->status = status;
    const BIO_METHOD *method = bio_method();
    BIO *b = method ? BIO_new(method) : NULL;
    if (!b) return s->status = AA_LWIP_STREAM_MEMORY;

    BIO_set_data(b, s);
    BIO_set_shutdown(b, BIO_NOCLOSE);
    BIO_set_init(b, 1);
    s->bio = b;
    s->pcb = pcb;
    s->error = 0;
    s->stalled = s->eof = s->finishing = s->quiet = s->tries = s->holes = 0;
    hear(s, sys_now());
    s->present = NULL;
    // The largest window the peer has ever announced, which tcp_write takes half of for the
    // size of a segment. It asserts if that is less than what an earlier, smaller window made
    // it queue. So always the full size. A segment that does not fit is split by lwIP.
    pcb->snd_wnd_max = LWIP_MAX(pcb->snd_wnd_max, (tcpwnd_size_t)(2 * tcp_mss(pcb)));
    s->head = s->used = 0;
    tcp_bind_netif(pcb, NULL);
    tcp_arg(pcb, s);
    tcp_recv(pcb, on_recv);
    tcp_sent(pcb, on_sent);
    tcp_err(pcb, on_error);
    tcp_poll(pcb, on_poll, 1);
    *bio = b;
    return s->status = AA_LWIP_STREAM_OPEN;
}

void aa_lwip_stream_set_present(aa_lwip_stream *s, uint32_t (*present)(void *ctx, uint32_t ms)) {
    if (s) s->present = present;
}

aa_lwip_stream_stats aa_lwip_stream_get_stats(const aa_lwip_stream *s) {
    if (!s) return (aa_lwip_stream_stats){0};
    uint32_t now = silence(s);
    return (aa_lwip_stream_stats){
        .acked = s->acked, .unacked = (uint32_t)(s->written - s->acked),
        .waiting_ms = now, .longest_ms = LWIP_MAX(now, s->longest), .repeats = s->repeats,
        .lwip_repeats = s->lwip_repeats};
}

int aa_lwip_stream_ready(aa_lwip_stream *s, int writable) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!usable(s) || !s->pcb) return 1;
    if (repeat_late(s)) output(s);
    if (!s->holes && s->pcb->flags & TF_INFR) { // lwIP has just seen a loss
        s->holes = 1;
        s->recover = s->pcb->snd_nxt;
    }
    return writable ? has_room(s) : s->used || s->eof;
}

int aa_lwip_stream_finish(aa_lwip_stream *s) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!allowed(s) || !s->pcb) return AA_LWIP_STREAM_FINISHED;
    if (!s->finishing) {
        s->finishing = 1;
        s->busy = 1;
        if (s->used) tcp_recved(s->pcb, (u16_t)s->used);
        s->busy = 0;
        s->head = s->used = 0;
    }
    // Without memory lwIP would send the FIN later by itself, and not ask may_append.
    if ((s->pcb->state == ESTABLISHED || s->pcb->state == CLOSE_WAIT) && may_append(s->pcb)) {
        if (!waiting(s)) hear(s, sys_now());
        s->busy = 1;
        tcp_shutdown(s->pcb, 0, 1);
        s->busy = 0;
        tcp_clear_flags(s->pcb, TF_CLOSEPEND); // the next call tries again
    }
    switch (s->pcb->state) {
    case TIME_WAIT: return AA_LWIP_STREAM_FINISHED;
    case FIN_WAIT_2: return AA_LWIP_STREAM_ACKNOWLEDGED;
    default: return AA_LWIP_STREAM_FINISHING;
    }
}

int aa_lwip_stream_close(aa_lwip_stream *s) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!s) return 0;
    if (inside(s)) {
        // IDLE is during attach.
        if (s->status >= AA_LWIP_STREAM_IDLE || s->status == AA_LWIP_STREAM_RESET)
            s->status = AA_LWIP_STREAM_CANCELLED;
        return -1;
    }
    int same = 0;
    forget_freed(s);
    if (s->pcb) ask(s, &same); // only whether a RST may be sent
    drop(s, same);
    if (s->bio) BIO_set_data(s->bio, NULL);
    s->bio = NULL;
    if (s->status == AA_LWIP_STREAM_OPEN) s->status = AA_LWIP_STREAM_CLOSED;
    return 0;
}
