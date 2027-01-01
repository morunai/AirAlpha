#include "lwip_discover.h"
#include "tls_client.h"
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

enum { CONNECTING = AA_LWIP_DISCOVER_CONNECTING, HANDSHAKE = AA_LWIP_DISCOVER_HANDSHAKE,
       READING = AA_LWIP_DISCOVER_READING };
enum { NOTHING, READABLE, WRITABLE };        // wait
enum { NAMED = 0, GOING = AA_TLS_DISCOVER_WANT_READ }; // instead of a reason to end

// Read it anew wherever a time is given to the search, which refuses one older than the latest it
// was given. Nearly everything called here gives it one.
static uint64_t clock_now(const aa_lwip_discover *d) { return d->config.now(d->config.ctx); }
static uint64_t call_now(void *ctx) { return clock_now(((aa_lwip_discover_call *)ctx)->owner); }

// aa_lwip_stream_check of an attempt.
static int check(void *ctx, aa_link *current) {
    const aa_lwip_discover_call *c = ctx;
    const aa_peers *peers;
    uint64_t now = call_now(ctx);
    aa_link_search_current(c->owner->config.search, now, &peers, current);
    if (c->lost) return AA_LWIP_STREAM_CANCELLED;
    return now >= c->deadline ? AA_LWIP_STREAM_TIMEOUT : 0;
}

static int anyone(const aa_lwip_discover *d) {
    return d->config.peer && !strcmp(d->config.peer, AA_TLS_ANYONE);
}

static unsigned port_of(const aa_peer *p) {
    return aa_endpoint_is_direct(p) ? AA_ENDPOINT_DIRECT_PORT : p->port;
}
static int usable(const aa_peer *p) { return port_of(p) && p->has_ipv6; }

// The first row at this address and port, or NULL.
static const aa_peer *row_at(const aa_peers *peers, const uint8_t ipv6[16], unsigned port) {
    for (size_t i = 0; i < peers->count; ++i) {
        const aa_peer *p = &peers->peer[i];
        if (usable(p) && port_of(p) == port && !memcmp(p->ipv6, ipv6, 16)) return p;
    }
    return NULL;
}

// Whether the peer should be asked: it is there, and no row has its name.
static int waiting(const aa_lwip_discover *d, const aa_lwip_discover_slot *s) {
    uint8_t ipv6[16];
    aa_link_address(ipv6, s->mac);
    return s->up && !s->busy &&
           !(s->found && row_at(&d->config.search->peers, ipv6, s->port));
}

// The slot of a peer that has answered at this address and port, or NULL.
static const aa_lwip_discover_slot *answered(const aa_lwip_discover *d, const aa_peer *p) {
    for (size_t i = 0; i < AA_MAX_PEERS; ++i) {
        uint8_t ipv6[16];
        aa_link_address(ipv6, d->slot[i].mac);
        if (d->slot[i].found && d->slot[i].port == port_of(p) && !memcmp(p->ipv6, ipv6, 16))
            return &d->slot[i];
    }
    return NULL;
}

static void host_text(char out[64], const aa_peer *p) {
    unsigned g[8];
    for (int i = 0; i < 8; ++i) g[i] = (unsigned)p->ipv6[2 * i] << 8 | p->ipv6[2 * i + 1];
    if (g[1] | g[2] | g[3])
        snprintf(out, 64, "[%x:%x:%x:%x:%x:%x:%x:%x]:%u", g[0], g[1], g[2], g[3], g[4], g[5],
                 g[6], g[7], port_of(p));
    else snprintf(out, 64, "[%x::%x:%x:%x:%x]:%u", g[0], g[4], g[5], g[6], g[7], port_of(p));
}

static void note(aa_lwip_discover *d, const aa_lwip_discover_call *c, int reason, int detail,
                 uint64_t now) {
    enum { N = AA_LWIP_DISCOVER_RECORDS };
    aa_lwip_discover_record *r = NULL;
    for (size_t k = 1; k <= N && k <= d->records && !r; ++k)
        if (d->record[(d->records - k) % N].peer == c->slot->number)
            r = &d->record[(d->records - k) % N];
    if (!r || r->reason != reason || r->phase != c->phase || r->port != c->port ||
        r->detail != detail) {
        r = &d->record[d->records++ % N];
        *r = (aa_lwip_discover_record){.peer = c->slot->number, .port = c->port,
            .phase = (uint8_t)c->phase, .reason = reason, .detail = detail,
            .first = c->started - d->started};
    }
    ++r->times;
    r->last = now - d->started;
    r->longest = LWIP_MAX(r->longest, now - c->started);
}

// How long an attempt may make no progress while others wait. Twice that if it has connected.
static uint64_t turn(const aa_lwip_discover *d, const aa_lwip_discover_slot *s, int connected) {
    return d->config.second * LWIP_MIN(AA_LWIP_DISCOVER_TURN * (1 + s->misses) << connected,
                                       AA_LWIP_DISCOVER_ATTEMPT);
}
static uint64_t turn_ends(const aa_lwip_discover_call *c) {
    return c->moved + turn(c->owner, c->slot, c->phase != CONNECTING);
}

// Releases the connection. A direct row stays only if the peer has answered.
static void end_call(aa_lwip_discover *d, aa_lwip_discover_call *c, int reason, int detail) {
    aa_lwip_discover_slot *s = c->slot;
    if (!s) return;
    uint64_t now = clock_now(d);
    note(d, c, reason, detail, now);
    aa_lwip_connect_cancel(&c->tcp);
    aa_tls_client_free(c->ssl); // and its BIO
    c->ssl = NULL;
    aa_lwip_stream_close(&c->stream);
    unsigned pause = AA_LWIP_DISCOVER_PAUSE;
    if (reason == NAMED || (reason == AA_LWIP_STREAM_RESET && detail == ERR_RST &&
                            c->phase == CONNECTING)) s->misses = 0;
    else if (reason != AA_LWIP_DISCOVER_LOST) {
        pause = s->misses < 2 ? 2u << s->misses : AA_LWIP_DISCOVER_PAUSE_MAX;
        if (s->misses < UINT8_MAX) ++s->misses;
    }
    if (s->due) s->due = now + pause * d->config.second; // else it is new again
    if (c->direct && reason != NAMED)
        aa_link_search_forget(d->config.search, d->link, s->mac, 0);
    s->busy = 0;
    c->slot = NULL;
    c->lost = 0;
    ERR_clear_error();
}

static void end_calls(aa_lwip_discover *d) {
    for (int i = 0; i < AA_LWIP_DISCOVER_CALLS; ++i)
        end_call(d, &d->call[i], AA_LWIP_DISCOVER_ENDED, 0);
}

static int finish(aa_lwip_discover *d, int status) {
    end_calls(d);
    aa_lwip_mdns_stop(&d->mdns);
    for (size_t i = 0; i < AA_MAX_PEERS; ++i)
        if (d->slot[i].found) aa_link_search_forget(d->config.search, d->link, d->slot[i].mac, 0);
    return d->status = status;
}

// Which port to ask next: each advertised one in turn, and then the usual one, so that a wrong
// record for its address cannot hide a peer. Returns the row, or NULL for a direct one.
static const aa_peer *choose(const aa_peers *peers, const uint8_t ipv6[16], unsigned tries) {
    const aa_peer *found[AA_MAX_PEERS];
    unsigned n = 0;
    for (size_t i = 0; i < peers->count; ++i) {
        const aa_peer *p = &peers->peer[i];
        if (usable(p) && !memcmp(p->ipv6, ipv6, 16) && row_at(peers, ipv6, port_of(p)) == p)
            found[n++] = p;
    }
    unsigned k = tries % (n + !row_at(peers, ipv6, AA_ENDPOINT_DIRECT_PORT));
    return k < n ? found[k] : NULL;
}

static void begin_call(aa_lwip_discover *d, aa_lwip_discover_call *c, aa_lwip_discover_slot *s) {
    aa_link_search *search = d->config.search;
    uint64_t now = clock_now(d); // what came before may have given the search a later time
    uint8_t ipv6[16];
    aa_link_address(ipv6, s->mac);
    s->found = 0;
    const aa_peer *row = choose(&search->peers, ipv6, s->tries);
    const int direct = !row || aa_endpoint_is_direct(row);
    if (!row) {
        if (aa_link_search_direct(search, d->link, now, s->mac) != AA_OK) {
            s->due = now + d->config.second; // full
            return;
        }
        row = &search->peers.peer[search->peers.count - 1];
    }
    ++s->tries;
    ++d->attempts;
    s->busy = 1;
    c->owner = d;
    c->slot = s;
    c->lost = 0;
    c->direct = (uint8_t)direct;
    c->port = (uint16_t)port_of(row);
    c->phase = CONNECTING;
    c->started = c->moved = now;
    c->deadline = LWIP_MIN(now + AA_LWIP_DISCOVER_ATTEMPT * d->config.second, d->config.until);
    host_text(c->host, row);
    memset(&c->tcp, 0, sizeof c->tcp);
    memset(&c->stream, 0, sizeof c->stream);
    int status = aa_endpoint_select(&c->endpoint, &search->peers,
                                    (size_t)(row - search->peers.peer), d->link, now, c->deadline);
    if (!status) status = aa_lwip_connect_start(&c->tcp, &c->endpoint, search, d->config.netif,
                                                call_now, check, c, &c->stream);
    if (status != AA_LWIP_CONNECT_PENDING) end_call(d, c, status, c->tcp.error);
}

// Starts what is due and has room. Who costs less time is first, but waiting counts as much.
static void begin_calls(aa_lwip_discover *d) {
    for (;;) {
        uint64_t now = clock_now(d);
        aa_lwip_discover_slot *s = NULL;
        for (size_t i = 0; i < AA_MAX_PEERS; ++i) {
            aa_lwip_discover_slot *t = &d->slot[i];
            if (waiting(d, t) && t->due <= now &&
                (!s || t->due + turn(d, t, 0) < s->due + turn(d, s, 0))) s = t;
        }
        if (!s) return;
        aa_lwip_discover_call *c = NULL;
        for (int i = 0; i < AA_LWIP_DISCOVER_CALLS; ++i) {
            aa_lwip_discover_call *k = &d->call[i];
            if (!k->slot) { c = k; break; }
            if (now >= turn_ends(k) && (!c || k->moved < c->moved)) c = k;
        }
        if (!c) return;
        end_call(d, c, AA_LWIP_DISCOVER_YIELDED, 0);
        begin_call(d, c, s);
    }
}

static void move(aa_lwip_discover_call *c, int phase, int wait) {
    c->phase = phase;
    c->wait = wait;
    c->moved = call_now(c);
}

// At most one I/O operation. GOING, or why the attempt is over.
static int go_on(aa_lwip_discover_call *c) {
    BIO *bio;
    if (c->phase == CONNECTING) {
        int status = aa_lwip_connect_step(&c->tcp, &bio);
        if (status == AA_LWIP_CONNECT_PENDING) return GOING;
        if (status != AA_LWIP_CONNECT_CONNECTED) return status;
        // No certificate of ours: it could be used to recognise the sender.
        c->ssl = aa_tls_client_new_bio(bio, AA_TLS_ANYONE, NULL, 0);
        move(c, HANDSHAKE, NOTHING);
        return c->ssl ? GOING : AA_LWIP_DISCOVER_TLS;
    }
    if (c->wait != NOTHING && !aa_lwip_stream_ready(&c->stream, c->wait == WRITABLE)) return GOING;
    if (c->phase == HANDSHAKE) switch (aa_tls_client_handshake(c->ssl)) {
    case AA_TLS_CLIENT_WANT_READ: c->wait = READABLE; return GOING;
    case AA_TLS_CLIENT_WANT_WRITE: c->wait = WRITABLE; return GOING;
    case AA_TLS_CLIENT_READY:
        // Without a wait callback, as the request fits the empty send buffer.
        aa_negotiation_init(&c->negotiation);
        move(c, READING, READABLE);
        return aa_tls_discover_start(&c->discover, &c->negotiation, c->ssl, AA_TLS_ANYONE, c->host,
                                     NULL, NULL) ? GOING : AA_LWIP_DISCOVER_TLS;
    default: return AA_LWIP_DISCOVER_TLS;
    }
    aa_tls_discover_status status = aa_tls_discover_read(&c->discover);
    switch (status) {
    case AA_TLS_DISCOVER_WANT_READ: c->wait = READABLE; return GOING;
    case AA_TLS_DISCOVER_WANT_WRITE: c->wait = WRITABLE; return GOING;
    case AA_TLS_DISCOVER_MORE: c->wait = NOTHING; return GOING;
    case AA_TLS_DISCOVER_DISCOVERED:
        memcpy(c->slot->name, c->negotiation.receiver_name, sizeof c->slot->name);
        memcpy(c->slot->model, c->negotiation.receiver_model, sizeof c->slot->model);
        c->slot->port = c->port;
        c->slot->found = 1;
        return NAMED;
    default: return (int)status;
    }
}

static void go_on_or_end(aa_lwip_discover *d, aa_lwip_discover_call *c) {
    int reason = go_on(c), detail = 0;
    if (reason == GOING) return;
    if (c->phase == CONNECTING) detail = c->tcp.error;
    else if (reason == AA_TLS_DISCOVER_REFUSED) detail = c->negotiation.http_status;
    else if (reason == AA_LWIP_DISCOVER_TLS || reason == AA_TLS_DISCOVER_TRANSPORT) {
        if (c->stream.status < 0) { // a broken connection has its own reason
            reason = c->stream.status;
            detail = c->stream.error;
        }
    }
    end_call(d, c, reason, detail);
}

int aa_lwip_discover_step(aa_lwip_discover *d) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!d) return AA_LWIP_DISCOVER_ARGUMENT;
    if (d->status <= 0) return d->status;
    const aa_peers *peers;
    aa_link link;
    uint64_t now = clock_now(d);
    int status = aa_link_search_current(d->config.search, now, &peers, &link);
    if (status != AA_OK) return finish(d, status);
    if (link.scope_id != d->link.scope_id || link.generation != d->link.generation)
        return finish(d, AA_LINK_STALE);
    if (netif_get_by_index((u8_t)link.scope_id) != d->config.netif ||
        !netif_is_up(d->config.netif) || !netif_is_link_up(d->config.netif))
        return finish(d, AA_LINK_DOWN);

    for (int i = 0; i < AA_LWIP_DISCOVER_CALLS; ++i) {
        aa_lwip_discover_call *c = &d->call[i];
        if (c->lost) end_call(d, c, AA_LWIP_DISCOVER_LOST, 0);
        else if (now >= c->deadline)
            end_call(d, c, now >= d->config.until ? AA_LWIP_DISCOVER_ENDED :
                                                    AA_LWIP_STREAM_TIMEOUT, 0);
    }
    if (now >= d->config.until) d->status = AA_LWIP_DISCOVER_LISTENING;
    if (d->status != AA_LWIP_DISCOVER_LOOKING) return d->status;
    for (size_t i = 0; i < AA_MAX_PEERS; ++i)
        if (d->slot[i].up && !d->slot[i].due)
            d->slot[i].due = now + AA_LWIP_DISCOVER_GRACE * d->config.second;
    status = aa_lwip_mdns_query(&d->mdns, d->config.second, d->fresh);
    d->fresh = 0;
    if (status != AA_OK && status != AA_LWIP_MDNS_MEMORY) return finish(d, status);
    if (!anyone(d)) return d->status;
    for (int i = 0; i < AA_LWIP_DISCOVER_CALLS; ++i)
        if (d->call[i].slot) go_on_or_end(d, &d->call[i]);
    begin_calls(d);
    return d->status;
}

int aa_lwip_discover_start(aa_lwip_discover *d, const aa_lwip_discover_config *config) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!d || d->status > 0) return AA_LWIP_DISCOVER_ARGUMENT;
    if (!config || !config->netif || !config->search || !config->now || !config->second ||
        config->now(config->ctx) >= config->until) return d->status = AA_LWIP_DISCOVER_ARGUMENT;
    d->config = *config;
    d->attempts = 0;
    d->fresh = 0;
    d->records = 0;
    d->started = config->now(config->ctx);
    for (size_t i = 0; i < AA_MAX_PEERS; ++i) {
        aa_lwip_discover_slot s = {.up = d->slot[i].up, .used = d->slot[i].up,
                                   .number = d->slot[i].number};
        memcpy(s.mac, d->slot[i].mac, sizeof s.mac);
        d->slot[i] = s;
    }
    int status = aa_lwip_mdns_start(&d->mdns, config->netif, config->search, config->now, config->ctx);
    if (status != AA_OK) return d->status = status;
    d->link = d->mdns.link;
    d->status = AA_LWIP_DISCOVER_LOOKING;
    return aa_lwip_discover_step(d);
}

// A slot for a new peer, or NULL.
static aa_lwip_discover_slot *room(aa_lwip_discover *d) {
    aa_lwip_discover_slot *gone = NULL, *silent = NULL;
    for (size_t i = 0; i < AA_MAX_PEERS; ++i) {
        aa_lwip_discover_slot *s = &d->slot[i];
        if (!s->used) return s;
        if (s->busy) continue;
        if (!s->up) gone = !gone || s->left < gone->left ? s : gone;
        else if (!s->found && s->misses >= 3 && (!silent || s->misses > silent->misses)) silent = s;
    }
    if (!gone) ++d->ignored; // somebody
    return gone ? gone : silent;
}

void aa_lwip_discover_peer(aa_lwip_discover *d, int kind, const uint8_t mac[6]) {
    if (!d || !mac || (kind != AA_AWDL_PEER_UP && kind != AA_AWDL_PEER_DOWN)) return;
    aa_lwip_discover_slot *s = NULL;
    for (size_t i = 0; i < AA_MAX_PEERS; ++i)
        if (d->slot[i].used && !memcmp(d->slot[i].mac, mac, sizeof d->slot[i].mac)) s = &d->slot[i];
    if (kind == AA_AWDL_PEER_DOWN) {
        int kept = d->status > 0 && aa_link_search_forget(d->config.search, d->link, mac, 1);
        if (!s) return;
        s->up = 0;
        s->found = s->found && kept;
        s->left = ++d->losses;
        for (int i = 0; i < AA_LWIP_DISCOVER_CALLS; ++i)
            if (d->call[i].slot == s) d->call[i].lost = 1;
        return;
    }
    if (d->status > 0) aa_link_search_back(d->config.search, d->link, mac);
    d->fresh = 1;
    if (!s) {
        s = room(d);
        if (!s) return;
        *s = (aa_lwip_discover_slot){.used = 1, .number = ++d->numbers};
        memcpy(s->mac, mac, sizeof s->mac);
    }
    if (!s->up) s->due = s->misses = 0;
    s->up = 1;
}

uint64_t aa_lwip_discover_deadline(const aa_lwip_discover *d) {
    if (!d || d->status <= 0) return UINT64_MAX;
    if (d->status != AA_LWIP_DISCOVER_LOOKING) return d->config.search->deadline;
    if (d->fresh) return 0;
    uint64_t at = LWIP_MIN(d->config.until, d->config.search->deadline);
    at = LWIP_MIN(at, d->mdns.next_query);
    uint64_t room = UINT64_MAX; // when a call is free for somebody who waits
    for (int i = 0; i < AA_LWIP_DISCOVER_CALLS; ++i) {
        const aa_lwip_discover_call *c = &d->call[i];
        if (!c->slot) { room = 0; continue; }
        if (c->lost || (c->phase != CONNECTING && c->wait == NOTHING)) return 0;
        at = LWIP_MIN(at, c->deadline);
        room = LWIP_MIN(room, turn_ends(c));
    }
    for (size_t i = 0; i < AA_MAX_PEERS && anyone(d); ++i)
        if (waiting(d, &d->slot[i])) at = LWIP_MIN(at, LWIP_MAX(room, d->slot[i].due));
    return at;
}

// Whether row i is listed. *s has its name, or is NULL.
static int listed(const aa_lwip_discover *d, size_t i, const aa_lwip_discover_slot **s) {
    const aa_peers *peers = &d->config.search->peers;
    const aa_peer *p = &peers->peer[i];
    if (!usable(p)) return 0;
    *s = answered(d, p);
    if (aa_endpoint_is_direct(p) && !*s) return 0;
    // The same address and port only once, and rather by DNS-SD.
    for (size_t k = 0; k < peers->count; ++k) {
        const aa_peer *q = &peers->peer[k];
        if (k == i || !usable(q) || port_of(q) != port_of(p) ||
            memcmp(q->ipv6, p->ipv6, 16)) continue;
        if (aa_endpoint_is_direct(p) || (k < i && !aa_endpoint_is_direct(q))) return 0;
    }
    return 1;
}

int aa_lwip_discover_entry(const aa_lwip_discover *d, size_t index, aa_lwip_receiver *entry) {
    if (!d || !entry || d->status <= 0) return 0;
    const aa_peers *peers = &d->config.search->peers;
    const aa_lwip_discover_slot *s, *other;
    size_t i = 0;
    while (i < peers->count && (!listed(d, i, &s) || index--)) ++i;
    if (i >= peers->count) return 0;
    *entry = (aa_lwip_receiver){.peer = peers->peer[i]};
    host_text(entry->host, &entry->peer);
    if (s) {
        memcpy(entry->name, s->name, sizeof entry->name);
        memcpy(entry->model, s->model, sizeof entry->model);
    }
    for (size_t k = 0; k < peers->count; ++k)
        if (k != i && listed(d, k, &other) && !strcmp(entry->name, other ? other->name : ""))
            entry->same_name = 1;
    return 1;
}

int aa_lwip_discover_log(const aa_lwip_discover *d, size_t index, aa_lwip_discover_record *record) {
    enum { N = AA_LWIP_DISCOVER_RECORDS };
    if (!d || !record) return 0;
    size_t first = d->records > N ? d->records - N : 0;
    if (index >= d->records - first) return 0;
    *record = d->record[(first + index) % N];
    return 1;
}

int aa_lwip_discover_select(aa_lwip_discover *d, const aa_lwip_receiver *entry,
                            aa_endpoint *e, uint64_t deadline) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!e) return AA_ENDPOINT_ARGUMENT;
    *e = (aa_endpoint){.status = AA_ENDPOINT_ARGUMENT};
    if (!d || !entry || !d->status) return AA_ENDPOINT_ARGUMENT;
    if (d->status < 0) return d->status;
    const aa_peers *peers;
    aa_link link;
    aa_endpoint_address to;
    uint64_t now = clock_now(d);
    int status = aa_link_search_current(d->config.search, now, &peers, &link);
    if (status != AA_OK) return status;
    if (aa_endpoint_is_direct(&entry->peer) && !answered(d, &entry->peer))
        return e->status = AA_ENDPOINT_GONE;
    // What was shown, then whether the table still says so.
    const aa_peers shown = {.peer = {entry->peer}, .count = 1};
    status = aa_endpoint_select(e, &shown, 0, d->link, now, deadline);
    if (!status) status = aa_endpoint_use(e, peers, link, now, &to);
    if (status) return status;
    end_calls(d);
    aa_link_search_keep(d->config.search, e, AA_LWIP_DISCOVER_RETURN * d->config.second);
    d->status = AA_LWIP_DISCOVER_LISTENING;
    return AA_ENDPOINT_OK;
}

void aa_lwip_discover_stop(aa_lwip_discover *d) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!d) return;
    if (d->status > 0) finish(d, AA_LWIP_DISCOVER_IDLE);
    d->status = AA_LWIP_DISCOVER_IDLE;
}

void aa_lwip_discover_link_down(aa_lwip_discover *d) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!d) return;
    aa_lwip_discover_stop(d);
    memset(d->slot, 0, sizeof d->slot);
    d->ignored = 0;
    d->fresh = 0;
}
