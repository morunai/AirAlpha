// Deterministic malformed-reply run, built with UBSan by test_negotiation.py.
// The input and the negotiation each end at an inaccessible page, so running
// past either one crashes. AddressSanitizer hangs at startup on macOS 26.4.
#include "negotiation.h"
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static uint32_t seed = 1;
static uint32_t rnd(void) { seed ^= seed << 13; seed ^= seed >> 17; return seed ^= seed << 5; }

// Returns the end of a writable region of at least size bytes.
static uint8_t *guarded(size_t size) {
    size_t page = (size_t)getpagesize();
    size = (size + page - 1) / page * page;
    uint8_t *p = mmap(NULL, size + page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    return p == MAP_FAILED || mprotect(p + size, page, PROT_NONE) ? NULL : p + size;
}

int main(int argc, char **argv) {
    static uint8_t reply[AA_RESPONSE_MAX], copy[AA_RESPONSE_MAX];
    uint8_t out[AA_ASK_MAX];
    aa_session s = {1, 0x0304, AA_AUTH_PIN, {1}, "[fe80::1]:8770"};
    uint8_t *n_end = guarded(sizeof(aa_negotiation)), *in_end = guarded(97);
    if (!n_end || !in_end) return 1;
    aa_negotiation *n = (aa_negotiation *)(void *)(n_end - sizeof *n);
    unsigned accepted = 0, rejected = 0;
    for (int a = 1; a < argc; ++a) {
        FILE *f = fopen(argv[a], "rb");
        if (!f) return 1;
        size_t size = fread(reply, 1, sizeof reply, f);
        fclose(f);
        for (int i = 0; i < 200000; ++i) {
            memcpy(copy, reply, size);
            for (unsigned m = 1 + rnd() % 4; m; --m) copy[rnd() % size] = (uint8_t)rnd();
            size_t length = rnd() % 8 ? size : rnd() % size;
            aa_negotiation_init(n);
            if (!aa_discover(n, &s, out, sizeof out)) return 1;
            for (size_t at = 0; at < length && n->state == AA_DISCOVERING;) {
                size_t part = 1 + rnd() % 97;
                if (part > length - at) part = length - at;
                memcpy(in_end - part, copy + at, part);
                aa_receive(n, &s, in_end - part, part);
                at += part;
            }
            if (!memchr(n->receiver_name, 0, sizeof n->receiver_name)) return 1;
            if (n->state == AA_DISCOVERED) ++accepted; else ++rejected;
        }
    }
    printf("%u mutated replies parsed, %u rejected\n", accepted, rejected);
    return !accepted || !rejected;
}
