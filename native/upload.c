// Wire format reference: nolan2628/ZVE10-Plugin PR 207, 78a834074baabad923938b25c65c56d6797499c4
// research/zr-airdrop-src/ad_proto.c and research/zve10-airdrop/client/zve10_airdrop.c
#include "upload.h"

enum { BLOCK = 128 * 1024, HEADER = 76, MAX_NAME = 61 };

static size_t valid_name(const char *s) {
    if (!s || s[0] == '.') return 0;
    size_t n = 0;
    while (s[n]) {
        char c = s[n++];
        if (n > MAX_NAME || !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.')) return 0;
    }
    if (n < 5 || s[n-4] != '.') return 0;
    return ((s[n-3]|32) == 'j' && (s[n-2]|32) == 'p' && (s[n-1]|32) == 'g') ? n : 0;
}

static uint64_t archive_size(size_t n, uint64_t bytes) {
    // Three odc headers, ".\0", "./basename\0", "TRAILER!!!\0", 512-byte padding.
    return (3 * HEADER + 2 + 3 + n + 11 + bytes + 511) & ~UINT64_C(511);
}

uint64_t aa_body_size(const char *name, uint64_t bytes) {
    size_t n = valid_name(name);
    if (!n || !bytes || bytes >= (UINT64_C(1) << 33)) return 0;
    uint64_t len = archive_size(n, bytes);
    return len + 4 * ((len + BLOCK - 1) / BLOCK);
}

static void octal(uint8_t *p, unsigned width, uint64_t value) {
    while (width) {
        p[--width] = '0' + (value & 7);
        value >>= 3;
    }
}

static size_t entry(uint8_t *p, unsigned id, unsigned mode, const char *path,
                    size_t length, uint64_t bytes) {
    octal(p, HEADER, 0);
    octal(p, 6, 070707);
    octal(p+12, 6, id);
    octal(p+18, 6, mode);
    octal(p+36, 6, id == 1 ? 2 : 1);
    octal(p+59, 6, length);
    octal(p+65, 11, bytes);
    for (size_t i = 0; i < length; ++i) p[HEADER+i] = path[i];
    return HEADER + length;
}

int aa_upload(const char *name, uint64_t bytes, void *ctx, aa_read source, aa_write sink) {
    if (!source || !sink || !aa_body_size(name, bytes)) return -1;
    size_t n = valid_name(name);
    char path[MAX_NAME+3] = "./";
    for (size_t i = 0; i <= n; ++i) path[2+i] = name[i];
    uint8_t head[2*HEADER+2+MAX_NAME+3], tail[HEADER+11+511] = {0};
    size_t h = entry(head, 1, 0040755, ".", 2, 0);
    h += entry(head+h, 2, 0100644, path, n+3, bytes);
    entry(tail, 3, 0, "TRAILER!!!", 11, 0);
    uint64_t left = archive_size(n, bytes);
    uint8_t buf[4096];
    uint64_t pos = 0;
    while (left) {
        uint32_t block = left > BLOCK ? BLOCK : (uint32_t)left;
        uint8_t tag[4] = {0x80, (uint8_t)(block>>16), (uint8_t)(block>>8), (uint8_t)block};
        if (sink(ctx, tag, sizeof tag)) return -1;
        while (block) {
            size_t count = block;
            const uint8_t *data;
            if (pos < h) {
                data = head + pos;
                if (count > h-pos) count = h-pos;
            } else if (pos < h+bytes) {
                if (count > sizeof buf) count = sizeof buf;
                if (count > h+bytes-pos) count = h+bytes-pos;
                if (source(ctx, buf, count)) return -1;
                data = buf;
            } else {
                data = tail + (pos-h-bytes);
            }
            if (sink(ctx, data, count)) return -1;
            pos += count;
            left -= count;
            block -= (uint32_t)count;
        }
    }
    return 0;
}
