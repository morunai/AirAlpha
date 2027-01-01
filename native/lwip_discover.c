#include "lwip_discover.h"
#include "tls_client.h"
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

enum { CONNECTING, HANDSHAKE, READING };     // phase
enum { NOTHING, READABLE, WRITABLE };        // wait

static uint64_t clock_now(void *ctx) {
    const aa_lwip_discover *d = ctx;
    return d->config.now(d->config.ctx);
}

// aa_lwip_stream_check of the attempt.
static int check(void *ctx, aa_link *current) {
    const aa_lwip_discover *d = ctx;
    const aa_peers *peers;
    uint64_t now = clock_now(ctx);
    aa_link_search_current(d->config.search, now, &peers, current);
    if (d->lost) return AA_LWIP_STREAM_CANCELLED;
    return now >= d->deadline ? AA_LWIP_STREAM_TIMEOUT : 0;
}

static int anyone(const aa_lwip_discover *d) {
    return d->config.peer && !strcmp(d->config.peer, AA_TLS_ANYONE);
}

static int usable(const aa_peer *p) { return p->port && p->has_ipv6; }

// Whether DNS-SD has a receiver at this address, on any port if port is 0.
static int advertised(const aa_lwip_discover *d, const uint8_t ipv6[16], unsigned port) {
    const aa_peers *peers = &d->config.search->peers;
    for (size_t i = 0; i < peers->count; ++i) {
        const aa_peer *p = &peers->peer[i];
        if (usable(p) && !memcmp(p->ipv6, ipv6, 16) && (!port || p->port == port)) return 1;
    }
    return 0;
}

static int waiting(const aa_lwip_discover *d, const aa_lwip_discover_slot *s) {
    uint8_t ipv6[16];
    aa_link_address(ipv6, s->mac);
    return s->up && !s->found && s->tries < AA_LWIP_DISCOVER_TRIES &&
           !advertised(d, ipv6, 0);
}

// The slot of a direct peer that has answered, or NULL.
static const aa_lwip_discover_slot *answered(const aa_lwip_discover *d, const aa_peer *p) {
    for (size_t i = 0; i < AA_MAX_PEERS; ++i) {
        uint8_t ipv6[16];
        aa_link_address(ipv6, d->slot[i].mac);
        if (d->slot[i].found && !memcmp(p->ipv6, ipv6, 16)) return &d->slot[i];
    }
    return NULL;
}

static void host_text(char out[64], const aa_peer *p) {
    unsigned g[8];
    for (int i = 0; i < 8; ++i) g[i] = (unsigned)p->ipv6[2 * i] << 8 | p->ipv6[2 * i + 1];
    unsigned port = aa_endpoint_is_direct(p) ? AA_ENDPOINT_DIRECT_PORT : p->port;
    if (g[1] | g[2] | g[3])
        snprintf(out, 64, "[%x:%x:%x:%x:%x:%x:%x:%x]:%u", g[0], g[1], g[2], g[3], g[4], g[5],
                 g[6], g[7], port);
    else snprintf(out, 64, "[%x::%x:%x:%x:%x]:%u", g[0], g[4], g[5], g[6], g[7], port);
}

// Releases the connection. The row stays only if the peer has answered.
static void end_attempt(aa_lwip_discover *d) {
    if (!d->active) return;
    d->active->due = clock_now(d) + AA_LWIP_DISCOVER_PAUSE * d->config.second;
    aa_lwip_connect_cancel(&d->tcp);
    aa_tls_client_free(d->ssl); // and its BIO
    d->ssl = NULL;
    aa_lwip_stream_close(&d->stream);
    if (!d->active->found)
        aa_link_search_forget(d->config.search, d->link, d->active->mac, 0);
    d->active = NULL;
    d->lost = 0;
    ERR_clear_error();
}

static int finish(aa_lwip_discover *d, int status) {
    end_attempt(d);
    aa_lwip_mdns_stop(&d->mdns);
    for (size_t i = 0; i < AA_MAX_PEERS; ++i)
        if (d->slot[i].found) aa_link_search_forget(d->config.search, d->link, d->slot[i].mac, 0);
    return d->status = status;
}

static void begin_attempt(aa_lwip_discover *d, uint64_t now) {
    aa_lwip_discover_slot *s = NULL;
    for (size_t i = 0; i < AA_MAX_PEERS; ++i) {
        aa_lwip_discover_slot *t = &d->slot[i];
        if (waiting(d, t) && t->due <= now && (!s || t->due < s->due)) s = t;
    }
    if (!s) return;
    aa_link_search *search = d->config.search;
    if (aa_link_search_direct(search, d->link, now, s->mac) != AA_OK) {
        s->due = now + d->config.second; // full
        return;
    }
    d->active = s;
    d->lost = 0;
    ++s->tries;
    ++d->attempts;
    d->phase = CONNECTING;
    d->deadline = LWIP_MIN(now + AA_LWIP_DISCOVER_ATTEMPT * d->config.second, d->config.until);
    const size_t row = search->peers.count - 1;
    host_text(d->host, &search->peers.peer[row]);
    memset(&d->tcp, 0, sizeof d->tcp);
    memset(&d->stream, 0, sizeof d->stream);
    if (aa_endpoint_select(&d->endpoint, &search->peers, row, d->link, now, d->deadline) ||
        aa_lwip_connect_start(&d->tcp, &d->endpoint, search, d->config.netif, clock_now, check, d,
                              &d->stream) != AA_LWIP_CONNECT_PENDING) end_attempt(d);
}

// At most one I/O operation. 0 if the attempt is over.
static int go_on(aa_lwip_discover *d) {
    BIO *bio;
    if (d->phase == CONNECTING) {
        int status = aa_lwip_connect_step(&d->tcp, &bio);
        if (status != AA_LWIP_CONNECT_CONNECTED) return status == AA_LWIP_CONNECT_PENDING;
        // No certificate of ours: it could be used to recognise the sender.
        d->ssl = aa_tls_client_new_bio(bio, AA_TLS_ANYONE, NULL, 0);
        d->phase = HANDSHAKE;
        d->wait = NOTHING;
        return d->ssl != NULL;
    }
    if (d->wait != NOTHING && !aa_lwip_stream_ready(&d->stream, d->wait == WRITABLE)) return 1;
    if (d->phase == HANDSHAKE) switch (aa_tls_client_handshake(d->ssl)) {
    case AA_TLS_CLIENT_WANT_READ: d->wait = READABLE; return 1;
    case AA_TLS_CLIENT_WANT_WRITE: d->wait = WRITABLE; return 1;
    case AA_TLS_CLIENT_READY:
        // Without a wait callback, as the request fits the empty send buffer.
        aa_negotiation_init(&d->negotiation);
        d->phase = READING;
        d->wait = READABLE;
        return aa_tls_discover_start(&d->discover, &d->negotiation, d->ssl, AA_TLS_ANYONE, d->host,
                                     NULL, NULL);
    default: return 0;
    }
    switch (aa_tls_discover_read(&d->discover)) {
    case AA_TLS_DISCOVER_WANT_READ: d->wait = READABLE; return 1;
    case AA_TLS_DISCOVER_WANT_WRITE: d->wait = WRITABLE; return 1;
    case AA_TLS_DISCOVER_MORE: d->wait = NOTHING; return 1;
    case AA_TLS_DISCOVER_DISCOVERED:
        memcpy(d->active->name, d->negotiation.receiver_name, sizeof d->active->name);
        memcpy(d->active->model, d->negotiation.receiver_model, sizeof d->active->model);
        d->active->found = 1;
        return 0;
    default: return 0;
    }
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

    if (d->active && (d->lost || now >= d->deadline)) end_attempt(d);
    if (now >= d->config.until) d->status = AA_LWIP_DISCOVER_LISTENING;
    if (d->status != AA_LWIP_DISCOVER_LOOKING) return d->status;
    for (size_t i = 0; i < AA_MAX_PEERS; ++i)
        if (d->slot[i].up && !d->slot[i].due)
            d->slot[i].due = now + AA_LWIP_DISCOVER_GRACE * d->config.second;
    status = aa_lwip_mdns_query(&d->mdns, d->config.second, d->fresh);
    d->fresh = 0;
    if (status != AA_OK && status != AA_LWIP_MDNS_MEMORY) return finish(d, status);
    if (!anyone(d)) return d->status;
    if (!d->active) begin_attempt(d, now);
    else if (!go_on(d)) end_attempt(d);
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
    for (size_t i = 0; i < AA_MAX_PEERS; ++i) {
        aa_lwip_discover_slot s = {.up = d->slot[i].up, .used = d->slot[i].up};
        memcpy(s.mac, d->slot[i].mac, sizeof s.mac);
        d->slot[i] = s;
    }
    int status = aa_lwip_mdns_start(&d->mdns, config->netif, config->search, config->now, config->ctx);
    if (status != AA_OK) return d->status = status;
    d->link = d->mdns.link;
    d->status = AA_LWIP_DISCOVER_LOOKING;
    return aa_lwip_discover_step(d);
}

void aa_lwip_discover_peer(aa_lwip_discover *d, int kind, const uint8_t mac[6]) {
    if (!d || !mac || (kind != AA_AWDL_PEER_UP && kind != AA_AWDL_PEER_DOWN)) return;
    aa_lwip_discover_slot *s = NULL, *room = NULL;
    for (size_t i = 0; i < AA_MAX_PEERS; ++i) {
        aa_lwip_discover_slot *t = &d->slot[i];
        if (t->used && !memcmp(t->mac, mac, sizeof t->mac)) s = t;
        // One that was tried stays, so that coming back gives no further attempts.
        if (!t->used || (!t->up && !t->tries)) room = t;
    }
    if (kind == AA_AWDL_PEER_DOWN) {
        if (s) s->up = s->found = 0;
        if (s && s == d->active) d->lost = 1;
        if (d->status > 0) aa_link_search_forget(d->config.search, d->link, mac, 1);
        return;
    }
    d->fresh = 1;
    if (!s) {
        if (!room) {
            ++d->ignored;
            return;
        }
        s = room;
        *s = (aa_lwip_discover_slot){.used = 1};
        memcpy(s->mac, mac, sizeof s->mac);
    }
    s->up = 1;
    if (!s->tries) s->due = 0;
}

uint64_t aa_lwip_discover_deadline(const aa_lwip_discover *d) {
    if (!d || d->status <= 0) return UINT64_MAX;
    if (d->status != AA_LWIP_DISCOVER_LOOKING) return d->config.search->deadline;
    if (d->fresh || d->lost || (d->active && d->phase != CONNECTING && d->wait == NOTHING)) return 0;
    uint64_t at = LWIP_MIN(d->config.until, d->config.search->deadline);
    at = LWIP_MIN(at, d->mdns.next_query);
    if (d->active) return LWIP_MIN(at, d->deadline);
    for (size_t i = 0; i < AA_MAX_PEERS && anyone(d); ++i)
        if (waiting(d, &d->slot[i])) at = LWIP_MIN(at, d->slot[i].due);
    return at;
}

int aa_lwip_discover_entry(const aa_lwip_discover *d, size_t index, aa_lwip_receiver *entry) {
    if (!d || !entry || d->status <= 0) return 0;
    const aa_peers *peers = &d->config.search->peers;
    for (size_t i = 0; i < peers->count; ++i) {
        const aa_peer *p = &peers->peer[i];
        const aa_lwip_discover_slot *s = NULL;
        if (aa_endpoint_is_direct(p)) {
            s = answered(d, p);
            if (!s || advertised(d, p->ipv6, AA_ENDPOINT_DIRECT_PORT)) continue;
        } else if (!usable(p)) continue;
        if (index--) continue;
        *entry = (aa_lwip_receiver){.peer = *p};
        host_text(entry->host, p);
        if (s) {
            memcpy(entry->name, s->name, sizeof entry->name);
            memcpy(entry->model, s->model, sizeof entry->model);
        }
        return 1;
    }
    return 0;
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
    end_attempt(d);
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
