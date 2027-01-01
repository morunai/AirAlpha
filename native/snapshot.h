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
#endif
