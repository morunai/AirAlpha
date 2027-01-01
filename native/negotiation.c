// Wire format references (no code copied):
// nolan2628/ZVE10-Plugin PR 207, 78a834074baabad923938b25c65c56d6797499c4
//   research/zr-airdrop-src/ad_proto.c, research/zve10-airdrop/client/zve10_airdrop.c
// seemoo-lab/opendrop opendrop/client.py, opendrop/server.py
// Both disable TLS certificate verification. This module deliberately does not.
#include "negotiation.h"
#include "upload.h"
#include <stdio.h>
#include <string.h>

enum { HEAD_ROOM = 512, MAX_OBJECTS = 64, MAX_HEADERS = 64, MAX_INFORMATIONAL = 4 };
enum { STATUS_LINE, HEADER_LINE, BODY, CHUNK_LINE, CHUNK_DATA, CHUNK_END, TRAILER_LINE, DONE };

// ---- Binary property list writer ----

typedef struct {
    uint8_t *out;
    size_t cap, pos;
    uint32_t offset[MAX_OBJECTS];
    unsigned count;
    int bad;
} writer;

static void put(writer *w, const void *data, size_t n) {
    if (w->bad || n > w->cap - w->pos) { w->bad = 1; return; }
    if (n) memcpy(w->out + w->pos, data, n);
    w->pos += n;
}

static void put_int(writer *w, uint64_t value, unsigned width) {
    while (width) {
        uint8_t b = (uint8_t)(value >> (8 * --width));
        put(w, &b, 1);
    }
}

static uint8_t object(writer *w, unsigned type, size_t n) {
    if (w->count == MAX_OBJECTS) { w->bad = 1; return 0; }
    w->offset[w->count] = (uint32_t)w->pos;
    put_int(w, type << 4 | (n < 15 ? n : 15), 1);
    if (n >= 15) {
        put_int(w, 0x12, 1); // four-byte integer
        put_int(w, n, 4);
    }
    return (uint8_t)w->count++;
}

static uint8_t data(writer *w, const uint8_t *p, size_t n) {
    uint8_t id = object(w, 4, n);
    put(w, p, n);
    return id;
}

static uint8_t text(writer *w, const char *s) {
    uint8_t id = object(w, 5, strlen(s));
    put(w, s, strlen(s));
    return id;
}

static uint8_t no(writer *w) { return object(w, 0, 8); }

// Shortest form. Only the eight-byte one is signed, callers stay below 2^63.
static uint8_t integer(writer *w, uint64_t value) {
    unsigned log = value <= UINT8_MAX ? 0 : value <= UINT16_MAX ? 1 : value <= UINT32_MAX ? 2 : 3;
    uint8_t id = object(w, 1, log);
    put_int(w, value, 1u << log);
    return id;
}

static uint8_t dict(writer *w, const uint8_t *keys, const uint8_t *values, size_t n) {
    uint8_t id = object(w, 13, n);
    put(w, keys, n);
    put(w, values, n);
    return id;
}

static void begin(writer *w, uint8_t *out, size_t cap) {
    memset(w, 0, sizeof *w);
    w->out = out;
    w->cap = cap;
    put(w, "bplist00", 8);
}

static size_t finish(writer *w, uint8_t root) {
    size_t table = w->pos;
    for (unsigned i = 0; i < w->count; ++i) put_int(w, w->offset[i], 4);
    put_int(w, 0, 6);
    put_int(w, 4, 1); // offset width
    put_int(w, 1, 1); // reference width
    put_int(w, w->count, 8);
    put_int(w, root, 8);
    put_int(w, table, 8);
    return w->bad ? 0 : w->pos;
}

// ---- Binary property list reader. Only root dictionary strings are needed ----

typedef struct {
    const uint8_t *p;
    uint64_t count, table;
    unsigned offset_width, ref_width;
    size_t keys, pairs;
} plist;

static uint64_t get_int(const uint8_t *p, unsigned width) {
    uint64_t v = 0;
    while (width--) v = v << 8 | *p++;
    return v;
}

// Object header at *pos. Advances past it and returns the count.
static int object_size(const plist *d, size_t *pos, size_t *n) {
    *n = d->p[(*pos)++] & 15;
    if (*n < 15) return 1;
    if (*pos >= d->table || d->p[*pos] >> 4 != 1 || (d->p[*pos] & 15) > 3) return 0;
    unsigned width = 1u << (d->p[(*pos)++] & 15);
    if (width > d->table - *pos) return 0;
    uint64_t v = get_int(d->p + *pos, width);
    *pos += width;
    if (v > d->table) return 0;
    *n = (size_t)v;
    return 1;
}

static int object_at(const plist *d, uint64_t ref, size_t *pos) {
    if (ref >= d->count) return 0;
    uint64_t at = get_int(d->p + d->table + ref * d->offset_width, d->offset_width);
    if (at < 8 || at >= d->table) return 0;
    *pos = (size_t)at;
    return 1;
}

static int plist_open(plist *d, const uint8_t *p, size_t size) {
    if (size < 8 + 1 + 1 + 32 || memcmp(p, "bplist00", 8)) return 0;
    const uint8_t *t = p + size - 32;
    d->p = p;
    d->offset_width = t[6];
    d->ref_width = t[7];
    d->count = get_int(t + 8, 8);
    d->table = get_int(t + 24, 8);
    if (!d->offset_width || d->offset_width > 8 || !d->ref_width || d->ref_width > 8 ||
        d->table < 9 || d->table >= size - 32 ||
        d->count > (size - 32 - d->table) / d->offset_width) return 0;
    size_t pos;
    if (!object_at(d, get_int(t + 16, 8), &pos) || p[pos] >> 4 != 13 ||
        !object_size(d, &pos, &d->pairs) ||
        d->pairs > (d->table - pos) / (2 * d->ref_width)) return 0;
    d->keys = pos;
    return 1;
}

static int put_utf8(char *out, size_t cap, size_t *n, uint32_t c) {
    // Do not let a peer name carry control or direction-changing characters.
    if (c < 0x20 || (c >= 0x7f && c < 0xa0) || c == 0x061c || c == 0x200e || c == 0x200f ||
        (c >= 0x2028 && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)) c = '?';
    unsigned size = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    if (size >= cap - *n) return 0;
    if (size == 1) {
        out[(*n)++] = (char)c;
        return 1;
    }
    static const uint8_t lead[] = {0, 0, 0xc0, 0xe0, 0xf0};
    out[(*n)++] = (char)(lead[size] | c >> (6 * (size - 1)));
    for (unsigned i = size - 1; i; --i)
        out[(*n)++] = (char)(0x80 | (c >> (6 * (i - 1)) & 0x3f));
    return 1;
}

static int read_string(const plist *d, size_t pos, char *out, size_t cap) {
    unsigned type = d->p[pos] >> 4;
    size_t n, used = 0;
    if ((type != 5 && type != 6) || !object_size(d, &pos, &n)) return 0;
    unsigned width = type - 4;
    if (n > (d->table - pos) / width) return 0;
    for (size_t i = 0; i < n; ++i) {
        uint32_t c = (uint32_t)get_int(d->p + pos + i * width, width);
        if (type == 5 && c >= 0x80) return 0;
        if (c >= 0xd800 && c < 0xe000) {
            if (c >= 0xdc00 || ++i == n) return 0;
            uint32_t low = (uint32_t)get_int(d->p + pos + i * 2, 2);
            if (low < 0xdc00 || low >= 0xe000) return 0;
            c = 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00);
        }
        if (!put_utf8(out, cap, &used, c)) return 0;
    }
    out[used] = 0;
    return 1;
}

// 1 found, 0 absent, -1 malformed, duplicated or too long.
static int lookup(const plist *d, const char *key, char *out, size_t cap) {
    int found = 0;
    out[0] = 0;
    for (size_t i = 0; i < d->pairs; ++i) {
        size_t pos, n;
        const uint8_t *refs = d->p + d->keys;
        if (!object_at(d, get_int(refs + i * d->ref_width, d->ref_width), &pos)) return -1;
        unsigned type = d->p[pos] >> 4;
        if ((type != 5 && type != 6) || !object_size(d, &pos, &n) ||
            n > (d->table - pos) / (type - 4)) return -1;
        if (type != 5 || n != strlen(key) || memcmp(d->p + pos, key, n)) continue;
        if (found || !object_at(d, get_int(refs + (d->pairs + i) * d->ref_width,
                                           d->ref_width), &pos) ||
            !read_string(d, pos, out, cap)) return -1;
        found = 1;
    }
    return found;
}

// ---- Argument checks ----

static int printable(const char *s) {
    size_t n = 0;
    if (!s) return 0;
    for (; s[n]; ++n) if (n == 63 || s[n] < 0x20 || s[n] > 0x7e) return 0;
    return n != 0;
}

static int hex(const char *s, const char *shape, int upper) {
    if (!s) return 0;
    for (; *shape; ++shape, ++s) {
        if (*shape == '-') { if (*s != '-') return 0; continue; }
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f') ||
              (upper && *s >= 'A' && *s <= 'F'))) return 0;
    }
    return !*s;
}

static int trusted(const aa_session *s) {
    static const uint8_t none[32];
    if (!s || !s->id || (s->tls_version != 0x0303 && s->tls_version != 0x0304) ||
        (s->auth != AA_AUTH_CHAIN && s->auth != AA_AUTH_PIN && s->auth != AA_AUTH_OPEN) ||
        !memcmp(s->peer_key, none, sizeof none) || !printable(s->host)) return 0;
    for (const char *c = s->host; *c; ++c)
        if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'z') ||
              (*c >= 'A' && *c <= 'Z') || strchr(".-:[]", *c))) return 0;
    return 1;
}

static int same_session(const aa_negotiation *n, const aa_session *s) {
    return trusted(s) && s->id == n->session && !memcmp(s->peer_key, n->peer_key, 32);
}

// ---- Requests ----

void aa_negotiation_init(aa_negotiation *n) {
    if (!n) return;
    memset(n, 0, sizeof *n);
    n->state = AA_IDLE;
}

void aa_abort(aa_negotiation *n) {
    if (n) n->state = AA_FAILED;
}

static size_t fail(aa_negotiation *n) {
    aa_abort(n);
    return 0;
}

// The plist is already at out + HEAD_ROOM. Put the HTTP header before it.
static size_t request(aa_negotiation *n, const aa_session *s, const char *path,
                      aa_state next, uint8_t *out, size_t body) {
    char head[HEAD_ROOM];
    int h = snprintf(head, sizeof head,
                     "POST %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Content-Type: application/octet-stream\r\n"
                     "Connection: keep-alive\r\n"
                     "Accept: */*\r\n"
                     "User-Agent: AirDrop/1.0\r\n"
                     "Accept-Language: en-us\r\n"
                     "Content-Length: %lu\r\n\r\n", path, s->host, (unsigned long)body);
    if (!body || h <= 0 || (size_t)h >= sizeof head) return fail(n);
    memmove(out + h, out + HEAD_ROOM, body);
    memcpy(out, head, (size_t)h);
    n->session = s->id;
    memcpy(n->peer_key, s->peer_key, sizeof n->peer_key);
    n->http_status = 0;
    n->phase = STATUS_LINE;
    n->chunked = n->have_length = 0;
    n->headers = n->informational = 0;
    n->line_size = n->body_size = n->remaining = 0;
    n->state = next;
    return (size_t)h + body;
}

size_t aa_discover(aa_negotiation *n, const aa_session *s, uint8_t *out, size_t cap) {
    if (!n) return 0;
    if (n->state != AA_IDLE || !trusted(s) || !out || cap < HEAD_ROOM) return fail(n);
    writer w;
    begin(&w, out + HEAD_ROOM, cap - HEAD_ROOM);
    // Empty dictionary: no SenderRecordData, so no contact identity is claimed.
    return request(n, s, "/Discover", AA_DISCOVERING, out, finish(&w, dict(&w, NULL, NULL, 0)));
}

size_t aa_ask(aa_negotiation *n, const aa_session *s, const aa_offer *o,
              uint8_t *out, size_t cap) {
    static const uint8_t jp2[12] = {0,0,0,12,'j','P',' ',' ',13,10,0x87,10};
    if (!n) return 0;
    if (n->state != AA_DISCOVERED || !trusted(s) || memcmp(s->peer_key, n->peer_key, 32) ||
        !o || !out || cap < HEAD_ROOM || cap > UINT32_MAX ||
        !printable(o->sender_name) || !printable(o->sender_model) || !printable(o->bundle_id) ||
        !hex(o->sender_id, "xxxxxxxxxxxx", 0) ||
        !hex(o->transfer_id, "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", 1) ||
        !aa_body_size(o->basename, o->file_size ? o->file_size : 1) || !o->icon != !o->icon_size ||
        (o->icon && (o->icon_size < sizeof jp2 || o->icon_size > AA_ICON_MAX ||
                     memcmp(o->icon, jp2, sizeof jp2)))) return fail(n);
    char path[sizeof n->basename + 2];
    snprintf(path, sizeof path, "./%s", o->basename);

    writer w;
    begin(&w, out + HEAD_ROOM, cap - HEAD_ROOM);
    uint8_t k[10], v[10];
    size_t count = 0;
#define PAIR(key, value) (k[count] = text(&w, key), v[count] = (value), ++count)
    PAIR("FileName", text(&w, o->basename));
    PAIR("FileType", text(&w, "public.jpeg"));
    PAIR("FileBomPath", text(&w, path));
    PAIR("FileIsDirectory", no(&w));
    PAIR("ShouldConvertMediaFormats", no(&w));
    if (o->file_size) PAIR("FileSize", integer(&w, o->file_size));
    uint8_t file = dict(&w, k, v, count);
    uint8_t files = object(&w, 10, 1);
    put(&w, &file, 1);
    count = 0;
    PAIR("id", text(&w, o->transfer_id));
    uint8_t transfer = dict(&w, k, v, count);
    count = 0;
    PAIR("files", dict(&w, NULL, NULL, 0));
    uint8_t type = dict(&w, k, v, count);
    count = 0;
    PAIR("SenderComputerName", text(&w, o->sender_name));
    PAIR("SenderModelName", text(&w, o->sender_model));
    PAIR("SenderID", text(&w, o->sender_id));
    PAIR("BundleID", text(&w, o->bundle_id));
    PAIR("ConvertMediaFormats", no(&w));
    PAIR("TransferID", transfer);
    PAIR("TransferType", type);
    PAIR("Files", files);
    PAIR("Items", object(&w, 10, 0));
    if (o->icon) PAIR("FileIcon", data(&w, o->icon, o->icon_size));
#undef PAIR
    strcpy(n->basename, o->basename); // at most 61 characters, checked above
    strcpy(n->transfer_id, o->transfer_id); // exactly 36, checked above
    n->file_size = o->file_size;
    return request(n, s, "/Ask", AA_ASKING, out, finish(&w, dict(&w, k, v, count)));
}

// ---- Response ----

static int is_name(const char *line, size_t n, const char *name) {
    if (n != strlen(name)) return 0;
    for (size_t i = 0; i < n; ++i) {
        char c = line[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c != name[i]) return 0;
    }
    return 1;
}

static int number(const char *s, unsigned base, size_t *out) {
    size_t v = 0;
    if (!*s) return 0;
    for (; *s; ++s) {
        unsigned d = *s >= '0' && *s <= '9' ? (unsigned)(*s - '0') :
                     *s >= 'a' && *s <= 'f' ? (unsigned)(*s - 'a' + 10) :
                     *s >= 'A' && *s <= 'F' ? (unsigned)(*s - 'A' + 10) : 16;
        if (d >= base) return 0;
        v = v * base + d;
        if (v > AA_RESPONSE_MAX) return 0;
    }
    *out = v;
    return 1;
}

static int status_line(aa_negotiation *n) {
    const char *l = n->line;
    if (n->line_size < 12 || memcmp(l, "HTTP/1.", 7) || (l[7] != '0' && l[7] != '1') ||
        l[8] != ' ' || l[9] < '1' || l[9] > '5' || l[10] < '0' || l[10] > '9' ||
        l[11] < '0' || l[11] > '9' || (l[12] && l[12] != ' ')) return 0;
    n->http_status = (l[9]-'0') * 100 + (l[10]-'0') * 10 + l[11]-'0';
    n->chunked = n->have_length = 0;
    n->remaining = 0;
    n->phase = HEADER_LINE;
    return 1;
}

static int header_line(aa_negotiation *n) {
    char *colon = strchr(n->line, ':');
    if (++n->headers > MAX_HEADERS || !colon || colon == n->line) return 0;
    size_t size = (size_t)(colon - n->line);
    // Also rejects folded continuation lines and "Name :".
    for (size_t i = 0; i < size; ++i) if (n->line[i] <= ' ' || n->line[i] > '~') return 0;
    char *value = colon + 1, *end = n->line + n->line_size;
    while (*value == ' ' || *value == '\t') ++value;
    while (end > value && (end[-1] == ' ' || end[-1] == '\t')) *--end = 0;
    if (is_name(n->line, size, "content-length")) {
        if (n->have_length || !number(value, 10, &n->remaining)) return 0;
        n->have_length = 1;
    } else if (is_name(n->line, size, "transfer-encoding")) {
        if (n->chunked || !is_name(value, strlen(value), "chunked")) return 0;
        n->chunked = 1;
    } else if (is_name(n->line, size, "content-encoding")) {
        return is_name(value, strlen(value), "identity");
    }
    return 1;
}

static int headers_end(aa_negotiation *n) {
    if (n->http_status < 200) {
        n->phase = STATUS_LINE;
        return n->http_status != 101 && ++n->informational <= MAX_INFORMATIONAL;
    }
    if (n->http_status != 200) {
        n->state = AA_REFUSED;
        return 1;
    }
    // A reply delimited by close cannot be told from a truncated one.
    if (n->chunked == n->have_length) return 0;
    n->phase = n->chunked ? CHUNK_LINE : n->remaining ? BODY : DONE;
    return 1;
}

static int line_end(aa_negotiation *n) {
    switch (n->phase) {
    case STATUS_LINE: return status_line(n);
    case HEADER_LINE: return n->line_size ? header_line(n) : headers_end(n);
    case CHUNK_LINE: {
        char *extension = strchr(n->line, ';');
        if (extension) *extension = 0;
        if (!number(n->line, 16, &n->remaining)) return 0;
        n->phase = n->remaining ? CHUNK_DATA : TRAILER_LINE;
        return 1;
    }
    case CHUNK_END:
        n->phase = CHUNK_LINE;
        return !n->line_size;
    case TRAILER_LINE:
        if (!n->line_size) n->phase = DONE;
        return ++n->headers <= 2 * MAX_HEADERS;
    }
    return 0;
}

static int complete(aa_negotiation *n) {
    plist d;
    if (n->state == AA_ASKING) {
        // Status 200 is the consent signal. An empty body is allowed, garbage is not.
        if (n->body_size && !plist_open(&d, n->body, n->body_size)) return 0;
        n->state = AA_ACCEPTED;
        return 1;
    }
    // No name means the receiver did not make itself discoverable to us.
    if (!plist_open(&d, n->body, n->body_size) ||
        lookup(&d, "ReceiverComputerName", n->receiver_name, sizeof n->receiver_name) != 1 ||
        !n->receiver_name[0] ||
        lookup(&d, "ReceiverModelName", n->receiver_model, sizeof n->receiver_model) < 0) return 0;
    n->state = AA_DISCOVERED;
    return 1;
}

static int consume(aa_negotiation *n, const uint8_t *p, size_t size) {
    while (size) {
        if (n->phase == DONE) return 0; // unsolicited bytes after the reply
        if (n->phase == BODY || n->phase == CHUNK_DATA) {
            size_t take = size < n->remaining ? size : n->remaining;
            if (take > sizeof n->body - n->body_size) return 0;
            memcpy(n->body + n->body_size, p, take);
            n->body_size += take;
            n->remaining -= take;
            p += take;
            size -= take;
            if (!n->remaining) n->phase = n->phase == BODY ? DONE : CHUNK_END;
            continue;
        }
        uint8_t c = *p++;
        --size;
        int cr = n->line_size && n->line[n->line_size-1] == '\r';
        if (!c || cr != (c == '\n') || n->line_size == sizeof n->line) return 0;
        if (c != '\n') {
            n->line[n->line_size++] = (char)c;
            continue;
        }
        n->line[--n->line_size] = 0;
        if (!line_end(n)) return 0;
        n->line_size = 0;
        if (n->state == AA_REFUSED) return 1;
    }
    return n->phase != DONE || complete(n);
}

aa_state aa_receive(aa_negotiation *n, const aa_session *s, const uint8_t *p, size_t size) {
    if (!n) return AA_FAILED;
    if (n->state == AA_REFUSED) return AA_REFUSED;
    if ((n->state != AA_DISCOVERING && n->state != AA_ASKING) || !same_session(n, s) ||
        (size && !p) || !consume(n, p, size)) aa_abort(n);
    return n->state;
}

const char *aa_take_consent(aa_negotiation *n, const aa_session *s) {
    if (!n) return NULL;
    if (n->state == AA_REFUSED) return NULL;
    if (n->state != AA_ACCEPTED || !same_session(n, s)) {
        aa_abort(n);
        return NULL;
    }
    n->state = AA_CONSUMED;
    return n->basename;
}
