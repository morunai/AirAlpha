// Deterministic mutated-reply run, built with UBSan by test_upload_reply.py.
// The input and the parser each end at an inaccessible page, so running past
// either one crashes. Also checks that the split never changes the outcome.
#include "upload_reply.h"
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static uint32_t seed = 1;
static uint32_t rnd(void) { seed ^= seed << 13; seed ^= seed >> 17; return seed ^= seed << 5; }

static uint8_t *guarded(size_t size) {
    size_t page = (size_t)getpagesize();
    size = (size + page - 1) / page * page;
    uint8_t *p = mmap(NULL, size + page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    return p == MAP_FAILED || mprotect(p + size, page, PROT_NONE) ? NULL : p + size;
}

int main(void) {
    static const char *const replies[] = {
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        ("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "3;a=b\r\nabc\r\n2\r\nde\r\n0\r\nX: y\r\n\r\n"),
        "HTTP/1.1 406 No\r\nContent-Length: 2\r\n\r\nno",
        "HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nbye"};
    aa_session s = {1, 0x0304, AA_AUTH_PIN, {1}, "[fe80::1]:8770"};
    uint8_t *r_end = guarded(sizeof(aa_reply)), *in_end = guarded(256);
    if (!r_end || !in_end) return 1;
    aa_reply *r = (aa_reply *)(void *)(r_end - sizeof *r), whole;
    unsigned count[4] = {0};
    for (int i = 0; i < 1000000; ++i) {
        uint8_t copy[256];
        const char *reply = replies[i % 4];
        size_t size = strlen(reply);
        memcpy(copy, reply, size);
        for (unsigned m = rnd() % 4; m; --m) copy[rnd() % size] = (uint8_t)rnd();
        if (!(rnd() % 8)) size = rnd() % size;
        int notify = rnd() % 2;
        memcpy(in_end - size, copy, size);
        aa_reply_begin(&whole, &s);
        aa_reply_sent(&whole);
        aa_reply_receive(&whole, &s, in_end - size, size);
        aa_reply_end(&whole, notify);
        aa_reply_begin(r, &s);
        size_t sent_at = rnd() % (size + 1);
        for (size_t at = 0; at < size;) {
            size_t part = 1 + rnd() % 31;
            if (part > size - at) part = size - at;
            if (at >= sent_at) aa_reply_sent(r);
            memcpy(in_end - part, copy + at, part);
            aa_reply_receive(r, &s, in_end - part, part);
            at += part;
        }
        aa_reply_sent(r);
        aa_reply_end(r, notify);
        if (r->outcome != whole.outcome || r->http_status != whole.http_status ||
            r->outcome == AA_REPLY_WAITING || (unsigned)r->outcome > 3 ||
            (r->outcome == AA_REPLY_ACKNOWLEDGED && r->http_status != 200) ||
            (r->outcome == AA_REPLY_REJECTED && r->http_status < 300)) return 1;
        ++count[r->outcome];
    }
    printf("%u acknowledged, %u rejected, %u unknown\n", count[AA_REPLY_ACKNOWLEDGED],
           count[AA_REPLY_REJECTED], count[AA_REPLY_UNKNOWN]);
    return !count[AA_REPLY_ACKNOWLEDGED] || !count[AA_REPLY_REJECTED] || !count[AA_REPLY_UNKNOWN];
}
