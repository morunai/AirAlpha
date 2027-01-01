#ifndef AIRALPHA_SNAPSHOT_H
#define AIRALPHA_SNAPSHOT_H
#include "playback.h"

// Optional step between aa_photo_open and sending: hold the JPEG in RAM so the
// upload does not touch the card. The caller supplies the RAM. This does not
// show that the camera has enough of it, nor that the file was unchanged
// between selection and the copy. Nothing is sent until aa_snapshot_upload.

enum { AA_PB_SPACE = -7 }; // the JPEG does not fit, nothing was read

typedef struct {
    const uint8_t *data; // caller's RAM, NULL unless the copy succeeded
    uint64_t bytes, body_bytes; // JPEG and aa_upload body sizes
    char name[64];
} aa_snapshot;

// Takes an opened photo, reads it with one read callback and always closes it,
// whatever the result. ram must not overlap photo or out. On failure *out is
// empty and the contents of ram must be discarded.
int aa_snapshot_take(aa_photo *photo, uint8_t *ram, size_t capacity, aa_snapshot *out);
// Uses only the RAM copy and makes no platform calls. May be repeated while ram
// is intact.
int aa_snapshot_upload(const aa_snapshot *snapshot, void *sink_ctx, aa_write sink);

// Explicit alternative to an aa_snapshot for a JPEG that is not held in RAM. Only the
// aa_*_source functions and aa_send_request.source take one, and none of them ever
// falls back to other data. Fill it with an adapter such as aa_verified_as_source from
// verified_source.h, not by hand. One use: its bytes can be read once.
typedef struct {
    aa_snapshot photo; // name and sizes. data must be NULL
    void *ctx;         // borrowed, like what it refers to, until the send has returned
    // Called before the first byte of /Upload is written. Returns 0 only if ctx is
    // unread, can release its first bytes, and holds exactly the photo of this name
    // and original JPEG size. May be called more than once before the first read.
    int (*prime)(void *ctx, const char *name, uint64_t bytes);
    aa_read read;      // photo.bytes in total, in order
} aa_photo_source;

// aa_snapshot_upload with the bytes of a source, primed first. AA_PB_TRANSFER if the
// source or the sink fails later, which requires discarding the partial stream.
// AA_PB_SOURCE: priming failed, nothing was written.
enum { AA_PB_SOURCE = -12 };
int aa_source_upload(const aa_photo_source *source, void *sink_ctx, aa_write sink);
#endif
