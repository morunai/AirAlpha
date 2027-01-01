#ifndef AIRALPHA_PHOTO_FILE_H
#define AIRALPHA_PHOTO_FILE_H
#include "playback.h"

// Read-only POSIX file callbacks for aa_platform and aa_rewind. The caller supplies an
// open media directory. Nothing here knows a mount point, or writes to the card.
//
//   aa_photo_file files = {.dir = media_fd, .app = playback_state};
//   const aa_platform platform = {my_uid, my_lookup, aa_photo_file_open,
//                                 aa_photo_file_read, aa_photo_file_close};
//   aa_photo_open(&platform, &files, uid, &photo)
//   aa_verified_open(&s, &photo, aa_photo_file_rewind, ...)
//
// aa_platform has one ctx for all callbacks, so my_uid and my_lookup also receive the
// aa_photo_file and find their own state in app. my_lookup must give paths relative to
// dir, for example "DCIM/100MSDCF/DSC01234.JPG". Absolute paths are refused, not
// converted.
//
// PATHS. Names separated by single slashes, shorter than AA_PATH. Empty names, "." and
// ".." are refused anywhere. Each directory is opened from the one before it, without
// following symbolic links, so replacing one by a link during the open does not help to
// leave dir. Needs read permission on every directory on the way.
// Not detected: hard links, other file systems mounted below dir, and a directory that
// is moved out of dir during the open.
//
// FILES. Regular files only, checked before the open so that a FIFO or device is normally
// not even opened, and again on the open file. Size 0 is reported as such, and
// aa_photo_open then refuses it. A file changed in place is not noticed unless it became
// too short: that is what aa_verified_source is for.
//
// One file at a time for each aa_photo_file, one thread, and no allocation. It must stay
// at one address while a file is open. Calls block for as long as the card does.
typedef struct {
    int dir;   // borrowed, must stay open during aa_photo_file_open. Never closed here
    void *app; // for the caller's own callbacks, not used here
    // Private to this library. Zero when no file is open.
    int is_open, failed, fd;
    uint64_t bytes, at;
} aa_photo_file;

// As in aa_platform, with an aa_photo_file as ctx. All but close return 0 on success.

// Fails without opening anything if a file is already open, which stays usable.
int aa_photo_file_open(void *ctx, const char *path, void **file, uint64_t *bytes);
// Exactly n bytes from the current position, never beyond the size reported by open.
// After a failure discard dst. All further reads and rewinds of this file then fail.
int aa_photo_file_read(void *ctx, void *file, uint8_t *dst, size_t n);
// An aa_rewind: the same descriptor, and only if the seek reports offset 0. A failure is
// final, as for a read.
int aa_photo_file_rewind(void *ctx, void *file);
// Closes once. Does nothing if no file is open.
void aa_photo_file_close(void *ctx, void *file);
#endif
