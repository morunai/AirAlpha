#include "endpoint.h"

static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? c | 32 : c; }

static int same(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; ++i) if (lower(a[i]) != lower(b[i])) return 0;
    return 1;
}

// Size of an uncompressed, non-root DNS name including its root, or 0 if invalid.
static size_t host_size(const uint8_t host[255]) {
    size_t n = 0;
    while (n < 255 && host[n]) {
        if (host[n] > 63) return 0;
        n += host[n] + 1u;
    }
    return n && n < 255 ? n + 1 : 0;
}

static int same_address(const aa_peer *a, const aa_peer *b) {
    for (size_t i = 0; i < 16; ++i) if (a->ipv6[i] != b->ipv6[i]) return 0;
    return 1;
}

static int complete(const aa_peer *p) {
    return p->has_ipv6 && p->ipv6[0] == 0xfe && (p->ipv6[1] & 0xc0) == 0x80 &&
           (aa_endpoint_is_direct(p) || (p->port && host_size(p->host)));
}

// want is direct, or has a valid instance and host. Length bytes are below 'A', so comparing the
// length first keeps every read inside the other row.
static int match(const aa_peers *peers, const aa_peer *want) {
    const aa_peer *found = NULL;
    const int direct = aa_endpoint_is_direct(want);
    for (size_t i = 0; i < peers->count; ++i) {
        const aa_peer *p = &peers->peer[i];
        if (direct ? !aa_endpoint_is_direct(p) || !same_address(p, want) :
            !same(p->instance, want->instance, want->instance[0] + 1u)) continue;
        if (found) return AA_ENDPOINT_AMBIGUOUS;
        found = p;
    }
    if (!found) return AA_ENDPOINT_GONE;
    if (direct) return AA_ENDPOINT_OK;
    if (!found->has_ipv6 || found->port != want->port ||
        !same(found->host, want->host, host_size(want->host)) ||
        !same_address(found, want)) return AA_ENDPOINT_CHANGED;
    return AA_ENDPOINT_OK;
}

static int fail(aa_endpoint *e, int status) {
    *e = (aa_endpoint){.status = status};
    return status;
}

int aa_endpoint_select(aa_endpoint *e, const aa_peers *peers, size_t index,
                       aa_link link, uint64_t now, uint64_t deadline) {
    if (!e) return AA_ENDPOINT_ARGUMENT;
    if (!peers || peers->count > AA_MAX_PEERS || index >= peers->count ||
        !link.scope_id || !link.generation) return fail(e, AA_ENDPOINT_ARGUMENT);
    const aa_peer *p = &peers->peer[index];
    if ((!p->instance[0] && !aa_endpoint_is_direct(p)) || p->instance[0] > 63)
        return fail(e, AA_ENDPOINT_ARGUMENT);
    if (now >= deadline) return fail(e, AA_ENDPOINT_EXPIRED);
    if (!complete(p)) return fail(e, AA_ENDPOINT_INCOMPLETE);
    int status = match(peers, p);
    if (status) return fail(e, status);
    *e = (aa_endpoint){.peer = *p, .link = link, .deadline = deadline, .seen = now};
    return AA_ENDPOINT_OK;
}

int aa_endpoint_use(aa_endpoint *e, const aa_peers *peers, aa_link link,
                    uint64_t now, aa_endpoint_address *out) {
    if (out) *out = (aa_endpoint_address){0};
    if (!e) return AA_ENDPOINT_ARGUMENT;
    if (e->status) return e->status;
    // A zeroed endpoint was never selected and has no scope.
    if (!e->link.scope_id || !out || !peers || peers->count > AA_MAX_PEERS || now < e->seen)
        return fail(e, AA_ENDPOINT_ARGUMENT);
    if (now >= e->deadline) return fail(e, AA_ENDPOINT_EXPIRED);
    if (link.scope_id != e->link.scope_id || link.generation != e->link.generation)
        return fail(e, AA_ENDPOINT_LINK);
    int status = match(peers, &e->peer);
    if (status) return fail(e, status);
    e->seen = now;
    for (size_t i = 0; i < 16; ++i) out->ipv6[i] = e->peer.ipv6[i];
    out->scope_id = e->link.scope_id;
    out->port = aa_endpoint_is_direct(&e->peer) ? AA_ENDPOINT_DIRECT_PORT : e->peer.port;
    return AA_ENDPOINT_OK;
}
