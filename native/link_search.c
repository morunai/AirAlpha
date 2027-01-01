#include "link_search.h"

// Forgets everything except the last generation and time.
static int end(aa_link_search *s, int status) {
    s->peers = (aa_peers){0};
    s->link = (aa_link){0};
    s->deadline = 0;
    s->kept.used = s->kept.away = 0;
    s->status = status;
    return status;
}

static int start(aa_link_search *s, uint32_t scope_id, uint64_t now, uint64_t deadline) {
    end(s, AA_LINK_DOWN); // whatever follows, the old link is gone
    if (s->generation == UINT64_MAX) return end(s, AA_LINK_EXHAUSTED);
    if (!scope_id) return end(s, AA_LINK_ARGUMENT);
    if (now < s->seen) return end(s, AA_LINK_CLOCK);
    s->seen = now;
    if (now >= deadline) return end(s, AA_LINK_EXPIRED);
    s->link = (aa_link){.scope_id = scope_id, .generation = ++s->generation};
    s->deadline = deadline;
    s->status = AA_OK;
    return AA_OK;
}

static int same_address(const uint8_t *a, const uint8_t *b) {
    size_t n = 0;
    while (n < 16 && a[n] == b[n]) ++n;
    return n == 16;
}

// Removes the rows at this address, or only the direct one.
static void drop(aa_link_search *s, const uint8_t ipv6[16], int all) {
    size_t kept = 0;
    for (size_t i = 0; i < s->peers.count; ++i) {
        const aa_peer *p = &s->peers.peer[i];
        if (p->has_ipv6 && same_address(p->ipv6, ipv6) && (all || aa_endpoint_is_direct(p)))
            continue;
        if (kept != i) s->peers.peer[kept] = *p;
        ++kept;
    }
    for (size_t i = kept; i < s->peers.count; ++i) s->peers.peer[i] = (aa_peer){0};
    s->peers.count = kept;
}

static void release(aa_link_search *s) {
    if (s->kept.used && s->kept.away) drop(s, s->kept.ipv6, 1);
    s->kept.used = s->kept.away = 0;
}

// AA_OK if the search is still running at now.
static int running(aa_link_search *s, uint64_t now) {
    if (!s->link.scope_id) return s->status ? s->status : AA_LINK_DOWN;
    if (now < s->seen) return end(s, AA_LINK_CLOCK);
    s->seen = now;
    if (now >= s->deadline) return end(s, AA_LINK_EXPIRED);
    if (s->kept.away == 1) { // since the previous call
        s->kept.away = 2;
        s->kept.until = s->kept.grace < UINT64_MAX - now ? now + s->kept.grace : UINT64_MAX;
    }
    if (s->kept.away && now >= s->kept.until) release(s);
    return AA_OK;
}

int aa_link_search_up(aa_link_search *s, uint32_t scope_id, uint64_t now, uint64_t deadline) {
    if (!s) return AA_LINK_ARGUMENT;
    // A search past its deadline is over, even if nobody has asked since.
    if (running(s, now) == AA_OK) return end(s, AA_LINK_ARGUMENT);
    return start(s, scope_id, now, deadline);
}

int aa_link_search_rejoin(aa_link_search *s, uint32_t scope_id, uint64_t now, uint64_t deadline) {
    return s ? start(s, scope_id, now, deadline) : AA_LINK_ARGUMENT;
}

int aa_link_search_down(aa_link_search *s, uint32_t scope_id) {
    if (!s || !scope_id) return AA_LINK_ARGUMENT;
    if (scope_id != s->link.scope_id) return AA_LINK_STALE;
    end(s, AA_LINK_DOWN);
    return AA_OK;
}

static int same_link(const aa_link_search *s, aa_link from) {
    return from.scope_id == s->link.scope_id && from.generation == s->link.generation;
}

int aa_link_search_response(aa_link_search *s, aa_link from, uint64_t now,
                            const uint8_t *packet, size_t length) {
    if (!s) return AA_LINK_ARGUMENT;
    int status = running(s, now);
    if (status) return status;
    if (!same_link(s, from)) return AA_LINK_STALE;
    return aa_response(&s->peers, packet, length);
}

int aa_link_search_direct(aa_link_search *s, aa_link from, uint64_t now, const uint8_t mac[6]) {
    if (!s || !mac || mac[0] & 1) return AA_LINK_ARGUMENT;
    int status = running(s, now);
    if (status) return status;
    if (!same_link(s, from)) return AA_LINK_STALE;
    aa_link_search_forget(s, from, mac, 0);
    if (s->peers.count == AA_MAX_PEERS) return AA_FULL;
    aa_peer *p = &s->peers.peer[s->peers.count++];
    *p = (aa_peer){.has_ipv6 = 1};
    aa_link_address(p->ipv6, mac);
    return AA_OK;
}

int aa_link_search_forget(aa_link_search *s, aa_link from, const uint8_t mac[6], int lost) {
    if (!s || !mac || !same_link(s, from)) return 0;
    uint8_t ipv6[16];
    aa_link_address(ipv6, mac);
    if (lost && s->kept.used && same_address(s->kept.ipv6, ipv6)) {
        if (!s->kept.away) s->kept.away = 1;
        return 1;
    }
    drop(s, ipv6, lost);
    return 0;
}

int aa_link_search_keep(aa_link_search *s, const aa_endpoint *e, uint64_t grace) {
    if (!s || (e && (e->status || !e->link.scope_id))) return AA_LINK_ARGUMENT;
    if (e && !same_link(s, e->link)) return AA_LINK_STALE;
    if (!e || !s->kept.used || !same_address(s->kept.ipv6, e->peer.ipv6)) release(s);
    if (!e) return AA_OK;
    for (int i = 0; i < 16; ++i) s->kept.ipv6[i] = e->peer.ipv6[i];
    s->kept.used = 1;
    s->kept.grace = grace;
    return AA_OK;
}

void aa_link_search_back(aa_link_search *s, aa_link from, const uint8_t mac[6]) {
    if (!s || !mac || !same_link(s, from)) return;
    uint8_t ipv6[16];
    aa_link_address(ipv6, mac);
    if (s->kept.used && same_address(s->kept.ipv6, ipv6)) s->kept.away = 0;
}

int aa_link_search_away(const aa_link_search *s, const aa_endpoint *e) {
    return s && e && !e->status && same_link(s, e->link) && s->kept.used && s->kept.away &&
           same_address(s->kept.ipv6, e->peer.ipv6);
}

int aa_link_search_current(aa_link_search *s, uint64_t now,
                           const aa_peers **peers, aa_link *link) {
    if (peers) *peers = NULL;
    if (link) *link = (aa_link){0};
    if (!s || !peers || !link) return AA_LINK_ARGUMENT;
    int status = running(s, now);
    *peers = &s->peers;
    *link = s->link;
    return status;
}
