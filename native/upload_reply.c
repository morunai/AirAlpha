// Status semantics reference (no code copied): nolan2628/ZVE10-Plugin PR 207,
// 78a834074baabad923938b25c65c56d6797499c4, research/zve10-airdrop/client/zve10_airdrop.c
// reads the /Upload reply after the last chunk and treats only status 200 as success.
// It accepts a 200 without length framing at once. Here that needs close_notify,
// because otherwise it looks the same as a truncated reply (RFC 9112 6.3 and 9.8).
// No <string.h>, so the object builds without a target sysroot.
#include "upload_reply.h"

enum { MAX_FIELDS = 64, MAX_INFORMATIONAL = 4 };
enum { STATUS_LINE, HEADER_LINE, BODY, UNTIL_CLOSE, CHUNK_LINE, CHUNK_DATA, CHUNK_END,
       TRAILER_LINE, DONE };

static int same_key(const uint8_t *a, const uint8_t *b) {
    unsigned different = 0;
    for (int i = 0; i < 32; ++i) different |= a[i] ^ b[i];
    return !different;
}

// Case-insensitive. word is lowercase.
static int is_word(const char *s, size_t n, const char *word) {
    for (; n && *word; --n, ++s, ++word)
        if ((*s >= 'A' && *s <= 'Z' ? *s + 32 : *s) != *word) return 0;
    return !n && !*word;
}

static int number(const char *s, size_t n, unsigned base, size_t *out) {
    size_t v = 0;
    if (!n) return 0;
    for (; n; --n, ++s) {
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

static int status_line(aa_reply *r) {
    const char *l = r->line, *want = "HTTP/1.";
    if (r->line_size < 12) return 0;
    for (int i = 0; want[i]; ++i) if (l[i] != want[i]) return 0;
    if ((l[7] != '0' && l[7] != '1') || l[8] != ' ' || l[9] < '1' || l[9] > '5' ||
        l[10] < '0' || l[10] > '9' || l[11] < '0' || l[11] > '9' ||
        (r->line_size > 12 && l[12] != ' ')) return 0;
    r->status = (l[9]-'0') * 100 + (l[10]-'0') * 10 + l[11]-'0';
    if (r->status >= 200) r->http_status = r->status;
    r->http10 = l[7] == '0';
    r->chunked = r->have_length = 0;
    r->remaining = 0;
    r->phase = HEADER_LINE;
    return 1;
}

// Header or trailer field. Trailers are checked but never change the framing.
static int field(aa_reply *r) {
    const char *l = r->line;
    size_t name = 0, end = r->line_size;
    if (++r->fields > MAX_FIELDS) return 0;
    while (name < end && l[name] != ':') {
        if (l[name] <= ' ' || l[name] > '~') return 0; // also folded lines and "Name :"
        ++name;
    }
    if (!name || name == end) return 0;
    if (r->phase == TRAILER_LINE) return 1;
    size_t at = name + 1;
    while (at < end && (l[at] == ' ' || l[at] == '\t')) ++at;
    while (end > at && (l[end-1] == ' ' || l[end-1] == '\t')) --end;
    if (is_word(l, name, "content-length")) {
        if (r->have_length || !number(l + at, end - at, 10, &r->remaining)) return 0;
        r->have_length = 1;
    } else if (is_word(l, name, "transfer-encoding")) {
        if (r->chunked || r->http10 || !is_word(l + at, end - at, "chunked")) return 0;
        r->chunked = 1;
    }
    return 1;
}

static int headers_end(aa_reply *r) {
    if (r->chunked && r->have_length) return 0;
    if (r->status < 200) {
        r->phase = STATUS_LINE;
        return r->status != 101 && ++r->informational <= MAX_INFORMATIONAL;
    }
    if (r->status == 204 || r->status == 304) r->phase = DONE; // never have a body
    else if (r->chunked) r->phase = CHUNK_LINE;
    else if (r->have_length) r->phase = r->remaining ? BODY : DONE;
    else r->phase = UNTIL_CLOSE;
    return 1;
}

static int line_end(aa_reply *r) {
    switch (r->phase) {
    case STATUS_LINE: return status_line(r);
    case HEADER_LINE: return r->line_size ? field(r) : headers_end(r);
    case CHUNK_LINE: {
        size_t n = 0;
        while (n < r->line_size && r->line[n] != ';') ++n;
        if (!number(r->line, n, 16, &r->remaining)) return 0;
        r->phase = r->remaining ? CHUNK_DATA : TRAILER_LINE;
        return 1;
    }
    case CHUNK_END:
        r->phase = CHUNK_LINE;
        return !r->line_size;
    case TRAILER_LINE:
        if (r->line_size) return field(r);
        r->phase = DONE;
        return 1;
    }
    return 0;
}

static int consume(aa_reply *r, const uint8_t *p, size_t size) {
    while (size) {
        if (r->phase == DONE) return 0; // unsolicited bytes after the reply
        if (r->phase == BODY || r->phase == CHUNK_DATA || r->phase == UNTIL_CLOSE) {
            // The body carries no delivery information. Count it and drop it.
            size_t take = r->phase == UNTIL_CLOSE || size < r->remaining ? size : r->remaining;
            if (take > AA_RESPONSE_MAX - r->body_size) return 0;
            r->body_size += take;
            p += take;
            size -= take;
            if (r->phase != UNTIL_CLOSE && !(r->remaining -= take))
                r->phase = r->phase == BODY ? DONE : CHUNK_END;
            continue;
        }
        uint8_t c = *p++;
        --size;
        int cr = r->line_size && r->line[r->line_size-1] == '\r';
        if (cr != (c == '\n') || c == 0x7f || (c < ' ' && c != '\t' && c != '\r' && c != '\n') ||
            r->line_size == sizeof r->line) return 0;
        if (c != '\n') {
            r->line[r->line_size++] = (char)c;
            continue;
        }
        --r->line_size;
        if (!line_end(r)) return 0;
        r->line_size = 0;
    }
    return 1;
}

static aa_reply_outcome settle(aa_reply *r) {
    if (r->phase == DONE) {
        if (r->status >= 300) r->outcome = AA_REPLY_REJECTED;
        else if (r->status != 200) r->outcome = AA_REPLY_UNKNOWN;
        else if (r->sent) r->outcome = AA_REPLY_ACKNOWLEDGED;
    }
    return r->outcome;
}

aa_reply_outcome aa_reply_begin(aa_reply *r, const aa_session *s) {
    static const uint8_t none[32];
    if (!r) return AA_REPLY_UNKNOWN;
    *r = (aa_reply){0};
    if (!s || !s->id || (s->tls_version != 0x0303 && s->tls_version != 0x0304) ||
        (s->auth != AA_AUTH_CHAIN && s->auth != AA_AUTH_PIN && s->auth != AA_AUTH_OPEN) ||
        same_key(s->peer_key, none)) return r->outcome;
    r->session = s->id;
    for (int i = 0; i < 32; ++i) r->peer_key[i] = s->peer_key[i];
    return r->outcome = AA_REPLY_WAITING;
}

aa_reply_outcome aa_reply_sent(aa_reply *r) {
    if (!r) return AA_REPLY_UNKNOWN;
    if (r->outcome != AA_REPLY_WAITING) return r->outcome;
    r->sent = 1;
    return settle(r);
}

aa_reply_outcome aa_reply_receive(aa_reply *r, const aa_session *s, const uint8_t *p, size_t size) {
    if (!r || r->outcome == AA_REPLY_UNKNOWN) return AA_REPLY_UNKNOWN;
    if (!s || s->id != r->session || !same_key(s->peer_key, r->peer_key) ||
        (size && !p) || !consume(r, p, size)) return r->outcome = AA_REPLY_UNKNOWN;
    return settle(r);
}

aa_reply_outcome aa_reply_end(aa_reply *r, int close_notify) {
    if (!r) return AA_REPLY_UNKNOWN;
    if (r->outcome == AA_REPLY_WAITING && close_notify && r->phase == UNTIL_CLOSE) {
        r->phase = DONE;
        settle(r);
    }
    if (r->outcome == AA_REPLY_WAITING) r->outcome = AA_REPLY_UNKNOWN;
    return r->outcome;
}
