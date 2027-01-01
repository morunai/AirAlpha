#ifndef AIRALPHA_PLAYBACK_H
#define AIRALPHA_PLAYBACK_H
#include "upload.h"

// Selection semantics follow Pilot, https://github.com/Himpq/Pilot at
// 35a4809f63aef41ee897b9c6a1e341bcddff712a (Himpq and Pilot contributors,
// GPL-3.0-only): sdk/pilot_sigma_playback.h and sdk/pilot_media_db.h.
// This is not a Pilot or Sony ABI. A target adapter must supply every callback.

enum { AA_PATH = 264, AA_STILL = 1 };

enum {
    AA_PB_OK = 0,
    AA_PB_ARGUMENT = -1,
    AA_PB_RECORD = -2,      // lookup failed or record is malformed
    AA_PB_UNSUPPORTED = -3, // no JPEG in the record, or name/size not sendable
    AA_PB_OPEN = -4,
    AA_PB_CHANGED = -5,     // the user has moved to another photo
    AA_PB_TRANSFER = -6     // read or sink failed, discard the partial stream
};

typedef struct {
    uint32_t content_type;
    char primary[AA_PATH], secondary[AA_PATH]; // NUL-terminated, "" if absent
} aa_record;

// Callbacks may block. Call from a worker, never from a playback UI callback.
typedef struct {
    uint32_t (*current_uid)(void *ctx); // 0 when no photo is displayed
    int (*lookup)(void *ctx, uint32_t uid, aa_record *out); // 0 on success
    // Read only. On success return 0, a non-null handle and the exact size.
    // On failure, leave nothing open.
    int (*open)(void *ctx, const char *path, void **file, uint64_t *bytes);
    int (*read)(void *ctx, void *file, uint8_t *dst, size_t n); // 0 for exactly n
    void (*close)(void *ctx, void *file);
} aa_platform;

typedef struct {
    const aa_platform *platform;
    void *ctx, *file;
    uint64_t bytes, body_bytes; // JPEG and aa_upload body sizes
    char name[64];
} aa_photo;

// uid is the one captured when the user opened the tool. On success, finish with
// exactly one aa_photo_upload or aa_photo_close. platform and ctx must outlive it.
int aa_photo_open(const aa_platform *platform, void *ctx, uint32_t uid, aa_photo *out);
// Sends the opened file even if playback has since moved on. Always closes it.
int aa_photo_upload(aa_photo *photo, void *sink_ctx, aa_write sink);
void aa_photo_close(aa_photo *photo); // idempotent
#endif
