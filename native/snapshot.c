#include "snapshot.h"

int aa_snapshot_take(aa_photo *photo, uint8_t *ram, size_t capacity, aa_snapshot *out) {
    if (out) *out = (aa_snapshot){0};
    int rc = AA_PB_ARGUMENT;
    if (out && ram && photo && photo->file) {
        if (photo->bytes > capacity) {
            rc = AA_PB_SPACE;
        } else if (photo->platform->read(photo->ctx, photo->file, ram, (size_t)photo->bytes)) {
            rc = AA_PB_TRANSFER;
        } else {
            out->data = ram;
            out->bytes = photo->bytes;
            out->body_bytes = photo->body_bytes;
            for (size_t i = 0; i < sizeof out->name; ++i) out->name[i] = photo->name[i];
            rc = AA_PB_OK;
        }
    }
    aa_photo_close(photo);
    return rc;
}

typedef struct {
    const uint8_t *next;
    void *ctx;
    aa_write sink;
} stream;

// aa_upload requests exactly snapshot->bytes in total, so next stays in bounds.
static int source(void *ctx, uint8_t *dst, size_t n) {
    stream *s = ctx;
    for (size_t i = 0; i < n; ++i) dst[i] = s->next[i];
    s->next += n;
    return 0;
}

static int forward(void *ctx, const uint8_t *src, size_t n) {
    stream *s = ctx;
    return s->sink(s->ctx, src, n);
}

int aa_snapshot_upload(const aa_snapshot *snapshot, void *sink_ctx, aa_write sink) {
    if (!snapshot || !snapshot->data || !sink) return AA_PB_ARGUMENT;
    stream s = {snapshot->data, sink_ctx, sink};
    return aa_upload(snapshot->name, snapshot->bytes, &s, source, forward) ?
           AA_PB_TRANSFER : AA_PB_OK;
}

typedef struct {
    const aa_photo_source *from;
    void *ctx;
    aa_write sink;
} relay;

static int relay_read(void *ctx, uint8_t *dst, size_t n) {
    relay *r = ctx;
    return r->from->read(r->from->ctx, dst, n);
}

static int relay_write(void *ctx, const uint8_t *src, size_t n) {
    relay *r = ctx;
    return r->sink(r->ctx, src, n);
}

int aa_source_upload(const aa_photo_source *source, void *sink_ctx, aa_write sink) {
    if (!source || source->photo.data || !source->prime || !source->read || !sink ||
        !aa_body_size(source->photo.name, source->photo.bytes)) return AA_PB_ARGUMENT;
    if (source->prime(source->ctx, source->photo.name, source->photo.bytes)) return AA_PB_SOURCE;
    relay r = {source, sink_ctx, sink};
    return aa_upload(source->photo.name, source->photo.bytes, &r, relay_read, relay_write) ?
           AA_PB_TRANSFER : AA_PB_OK;
}
