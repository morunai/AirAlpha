// Wire format: RFC 1035, 6762, 6763. Service behavior cross-checked against
// nolan2628/ZVE10-Plugin PR 207, 78a834074baabad923938b25c65c56d6797499c4
// research/zr-airdrop-src/ad_proto.c (AirDrop SRV, TXT flags and AAAA records)
#include "discovery.h"

enum { HEADER = 12, MAX_NAME = 255, PTR = 12, TXT = 16, AAAA = 28, SRV = 33 };

static const uint8_t service[] = "\x08_airdrop\x04_tcp\x05local"; // includes root

typedef struct {
    size_t data, end; // RDATA range. end is also the next record
    uint32_t ttl;
    uint16_t type, class;
    uint8_t name[MAX_NAME];
} record;

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

static void put16(uint8_t *p, unsigned v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void copy(uint8_t *to, const uint8_t *from, size_t n) {
    for (size_t i = 0; i < n; ++i) to[i] = from[i];
}

static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? c | 32 : c; }

static int same(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; ++i) if (lower(a[i]) != lower(b[i])) return 0;
    return 1;
}

// Names here are always validated, uncompressed and root terminated.
// Length bytes are at most 63, so lower() cannot alter them.
static size_t name_size(const uint8_t *p) {
    size_t n = 0;
    while (p[n]) n += p[n] + 1u;
    return n + 1;
}

static int same_name(const uint8_t *a, const uint8_t *b) {
    size_t n = name_size(a);
    return n == name_size(b) && same(a, b, n);
}

// Expand the name at pos. Returns the offset after its encoding, or 0.
// Every pointer must go before the segment holding it, so the walk terminates.
static size_t read_name(const uint8_t *p, size_t pos, size_t end, uint8_t out[MAX_NAME]) {
    size_t n = 0, start = pos, after = 0;
    while (pos < end) {
        size_t c = p[pos];
        if (c >= 0xc0) {
            if (end - pos < 2) return 0;
            size_t target = (c & 0x3f) << 8 | p[pos+1];
            if (target < HEADER || target >= start) return 0;
            if (!after) after = pos + 2;
            pos = start = target;
        } else {
            if (c > 63 || c >= end - pos || n + c + 1 > MAX_NAME) return 0;
            copy(out+n, p+pos, c+1);
            n += c + 1;
            pos += c + 1;
            if (!c) return after ? after : pos;
        }
    }
    return 0;
}

static int read_record(const uint8_t *p, size_t pos, size_t length, record *r) {
    pos = read_name(p, pos, length, r->name);
    if (!pos || length - pos < 10) return 0;
    r->type = get16(p+pos);
    r->class = get16(p+pos+2) & 0x7fff; // cache-flush bit
    r->ttl = (uint32_t)get16(p+pos+4) << 16 | get16(p+pos+6);
    r->data = pos + 10;
    size_t size = get16(p+pos+8);
    if (size > length - r->data) return 0;
    r->end = r->data + size;
    return 1;
}

static int valid_data(const uint8_t *p, const record *r) {
    uint8_t name[MAX_NAME];
    size_t pos = r->data;
    if (r->class != 1) return 1; // skipped later
    switch (r->type) {
    case PTR: return read_name(p, pos, r->end, name) == r->end;
    case SRV: return r->end - pos > 6 && read_name(p, pos+6, r->end, name) == r->end;
    case AAAA: return r->end - pos == 16;
    case TXT:
        while (pos < r->end) {
            if (p[pos] >= r->end - pos) return 0;
            pos += p[pos] + 1u;
        }
    }
    return 1;
}

// True only for exactly <one label>._airdrop._tcp.local.
static int is_instance(const uint8_t *name) {
    return name[0] && same_name(name + name[0] + 1, service);
}

static size_t find(const aa_peers *s, const uint8_t *name) {
    size_t i = 0;
    while (i < s->count && !same(s->peer[i].instance, name, name[0] + 1u)) ++i;
    return i;
}

static void clear(aa_peer *peer) {
    uint8_t *p = (uint8_t *)peer;
    for (size_t i = 0; i < sizeof *peer; ++i) p[i] = 0;
}

static int apply_ptr(aa_peers *s, const uint8_t *p, const record *r) {
    uint8_t name[MAX_NAME];
    if (!same_name(r->name, service)) return AA_OK;
    read_name(p, r->data, r->end, name);
    if (!is_instance(name)) return AA_OK;
    size_t i = find(s, name);
    if (!r->ttl) {
        if (i == s->count) return AA_OK;
        for (--s->count; i < s->count; ++i) s->peer[i] = s->peer[i+1];
        clear(&s->peer[i]);
    } else if (i == s->count) {
        if (i == AA_MAX_PEERS) return AA_FULL;
        clear(&s->peer[i]);
        copy(s->peer[i].instance, name, name[0] + 1u);
        ++s->count;
    }
    return AA_OK;
}

static void apply_srv(aa_peer *peer, const uint8_t *p, const record *r) {
    uint8_t host[MAX_NAME];
    uint16_t port = r->ttl ? get16(p+r->data+4) : 0;
    read_name(p, r->data+6, r->end, host);
    if (!host[0]) port = 0; // root target means service unavailable
    if (!port || !peer->port || !same_name(peer->host, host)) peer->has_ipv6 = 0;
    peer->port = port;
    if (port) copy(peer->host, host, name_size(host));
}

static void apply_txt(aa_peer *peer, const uint8_t *p, const record *r) {
    static const uint8_t key[] = "flags=";
    peer->has_flags = 0;
    peer->flags = 0;
    if (!r->ttl) return;
    for (size_t pos = r->data; pos < r->end; pos += p[pos] + 1u) {
        const uint8_t *s = p + pos + 1;
        size_t n = p[pos];
        if (n < 5 || !same(s, key, 5) || (n > 5 && s[5] != '=')) continue;
        // First occurrence wins, even when its value is unusable (RFC 6763 6.4).
        uint64_t value = 0;
        if (n < 7) return;
        for (size_t i = 6; i < n; ++i) {
            if (s[i] < '0' || s[i] > '9') return;
            value = value * 10 + (s[i] - '0');
            if (value > UINT32_MAX) return;
        }
        peer->flags = (uint32_t)value;
        peer->has_flags = 1;
        return;
    }
}

static void apply_aaaa(aa_peers *s, const uint8_t *p, const record *r) {
    const uint8_t *ip = p + r->data;
    if (ip[0] != 0xfe || (ip[1] & 0xc0) != 0x80) return;
    for (size_t i = 0; i < s->count; ++i) {
        aa_peer *peer = &s->peer[i];
        if (!peer->port || !same_name(peer->host, r->name)) continue;
        if (r->ttl) {
            copy(peer->ipv6, ip, 16);
            peer->has_ipv6 = 1;
        } else if (peer->has_ipv6) {
            size_t n = 0;
            while (n < 16 && peer->ipv6[n] == ip[n]) ++n;
            if (n == 16) peer->has_ipv6 = 0;
        }
    }
}

int aa_response(aa_peers *s, const uint8_t *p, size_t length) {
    if (!s || s->count > AA_MAX_PEERS || !p || length < HEADER || length > AA_MAX_PACKET)
        return AA_MALFORMED;
    // Require a response with opcode and rcode zero. RFC 6762 section 18.
    if ((get16(p+2) & 0xf80f) != 0x8000) return AA_IGNORED;
    size_t first = HEADER;
    uint8_t name[MAX_NAME];
    for (unsigned i = get16(p+4); i; --i) {
        first = read_name(p, first, length, name);
        if (!first || length - first < 4) return AA_MALFORMED;
        first += 4;
    }
    uint32_t answers = get16(p+6), authority = answers + get16(p+8);
    uint32_t total = authority + get16(p+10);
    int status = AA_OK;
    // Pass 0 validates everything. Later passes resolve PTR, then SRV/TXT, then
    // AAAA, so record order is irrelevant and a bad packet changes nothing.
    for (int pass = 0; pass < 4; ++pass) {
        size_t pos = first;
        record r;
        for (uint32_t i = 0; i < total; ++i, pos = r.end) {
            if (!read_record(p, pos, length, &r)) return AA_MALFORMED;
            if (!pass) {
                if (!valid_data(p, &r)) return AA_MALFORMED;
                continue;
            }
            if (r.class != 1 || (i >= answers && i < authority)) continue;
            if (pass == 1 && r.type == PTR) {
                if (apply_ptr(s, p, &r) == AA_FULL) status = AA_FULL;
            } else if (pass == 2 && (r.type == SRV || r.type == TXT) && is_instance(r.name)) {
                size_t n = find(s, r.name);
                if (n == s->count) continue;
                if (r.type == SRV) apply_srv(&s->peer[n], p, &r);
                else apply_txt(&s->peer[n], p, &r);
            } else if (pass == 3 && r.type == AAAA) {
                apply_aaaa(s, p, &r);
            }
        }
        if (!pass && pos != length) return AA_MALFORMED;
    }
    return status;
}

static size_t query(uint8_t *out, size_t cap, const uint8_t *name, size_t n,
                    unsigned type, unsigned second, int unicast) {
    size_t size = HEADER + n + 4 + (second ? 6 : 0);
    if (!out || cap < size) return 0;
    for (size_t i = 0; i < HEADER; ++i) out[i] = 0;
    out[5] = second ? 2 : 1;
    copy(out+HEADER, name, n);
    uint8_t *p = out + HEADER + n;
    unsigned class = unicast ? 0x8001 : 1;
    put16(p, type);
    put16(p+2, class);
    if (second) {
        put16(p+4, 0xc000 | HEADER); // same name as the first question
        put16(p+6, second);
        put16(p+8, class);
    }
    return size;
}

size_t aa_query_browse(uint8_t *out, size_t cap, int unicast) {
    return query(out, cap, service, sizeof service, PTR, 0, unicast);
}

size_t aa_query_resolve(uint8_t *out, size_t cap, const aa_peer *peer, int unicast) {
    if (!peer || !peer->instance[0] || peer->instance[0] > 63) return 0;
    if (peer->port)
        return peer->has_ipv6 ? 0 :
            query(out, cap, peer->host, name_size(peer->host), AAAA, 0, unicast);
    uint8_t name[64 + sizeof service];
    size_t n = peer->instance[0] + 1u;
    copy(name, peer->instance, n);
    copy(name+n, service, sizeof service);
    return query(out, cap, name, n + sizeof service, SRV, TXT, unicast);
}
