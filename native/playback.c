#include "playback.h"

static size_t path_length(const char *path) {
    size_t n = 0;
    while (n < AA_PATH && path[n]) ++n;
    return n;
}

static int jpeg(const char *path, size_t n) {
    return n > 4 && path[n-4] == '.' && (path[n-3]|32) == 'j' &&
           (path[n-2]|32) == 'p' && (path[n-1]|32) == 'g';
}

int aa_photo_open(const aa_platform *p, void *ctx, uint32_t uid, aa_photo *out) {
    if (!out) return AA_PB_ARGUMENT;
    *out = (aa_photo){0};
    if (!p || !p->current_uid || !p->lookup || !p->open || !p->read || !p->close ||
        !uid || uid == UINT32_MAX) return AA_PB_ARGUMENT;

    aa_record record = {0};
    if (p->lookup(ctx, uid, &record)) return AA_PB_RECORD;
    size_t first = path_length(record.primary), second = path_length(record.secondary);
    if (first == AA_PATH || second == AA_PATH) return AA_PB_RECORD;
    if (record.content_type != AA_STILL) return AA_PB_UNSUPPORTED;
    // RAW+JPEG is one record with two files. Never substitute RAW or HEIF.
    const char *path = jpeg(record.primary, first) ? record.primary :
                       jpeg(record.secondary, second) ? record.secondary : NULL;
    if (!path) return AA_PB_UNSUPPORTED;
    const char *name = path;
    for (const char *c = path; *c; ++c)
        if (*c == '/') name = c + 1;
    if (!aa_body_size(name, 1) || path_length(name) >= sizeof out->name)
        return AA_PB_UNSUPPORTED;

    out->platform = p;
    out->ctx = ctx;
    if (p->open(ctx, path, &out->file, &out->bytes) || !out->file) {
        out->file = NULL;
        return AA_PB_OPEN;
    }
    // The zero-initialized destination already contains the terminator.
    for (size_t i = 0; name[i]; ++i) out->name[i] = name[i];
    out->body_bytes = aa_body_size(name, out->bytes);
    int rc = !out->body_bytes ? AA_PB_UNSUPPORTED :
             p->current_uid(ctx) != uid ? AA_PB_CHANGED : AA_PB_OK;
    if (rc) aa_photo_close(out);
    return rc;
}

void aa_photo_close(aa_photo *photo) {
    if (!photo || !photo->file) return;
    photo->platform->close(photo->ctx, photo->file);
    photo->file = NULL;
}

typedef struct {
    aa_photo *photo;
    void *ctx;
    aa_write sink;
} stream;

static int source(void *ctx, uint8_t *dst, size_t n) {
    aa_photo *p = ((stream *)ctx)->photo;
    return p->platform->read(p->ctx, p->file, dst, n);
}

static int forward(void *ctx, const uint8_t *src, size_t n) {
    stream *s = ctx;
    return s->sink(s->ctx, src, n);
}

int aa_photo_upload(aa_photo *photo, void *sink_ctx, aa_write sink) {
    if (!photo || !photo->file) return AA_PB_ARGUMENT;
    int rc = AA_PB_ARGUMENT;
    if (sink) {
        stream s = {photo, sink_ctx, sink};
        rc = aa_upload(photo->name, photo->bytes, &s, source, forward) ? AA_PB_TRANSFER : AA_PB_OK;
    }
    aa_photo_close(photo);
    return rc;
}
