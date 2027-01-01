#ifndef AIRALPHA_UPLOAD_H
#define AIRALPHA_UPLOAD_H
#include <stdint.h>
#include <stddef.h>

// Single-photo application/x-dvzip body. HTTP framing belongs to the caller.
// Supply a stable, already selected JPEG and its exact size. No I/O until
// aa_upload. Return 0 from callbacks only after consuming exactly n bytes.
// A nonzero result requires discarding the partial stream.
typedef int (*aa_read)(void *, uint8_t *, size_t);
typedef int (*aa_write)(void *, const uint8_t *, size_t);
uint64_t aa_body_size(const char *basename, uint64_t bytes); // 0 if invalid
int aa_upload(const char *basename, uint64_t bytes, void *ctx,
              aa_read source, aa_write sink);
#endif
