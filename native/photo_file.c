#define _GNU_SOURCE // O_NOATIME
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE // macOS hides O_NOFOLLOW otherwise
#define _FILE_OFFSET_BITS 64
#include "photo_file.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

_Static_assert(sizeof(off_t) >= 8, "files over 2 GiB need a 64-bit off_t");

enum { CHUNK = 1 << 30 }; // some systems refuse reads above INT_MAX

// Length of the name at path, up to a slash or the end. 0 if it is not allowed.
static size_t name_length(const char *path) {
    size_t n = 0;
    while (path[n] && path[n] != '/') ++n;
    if (path[0] == '.' && (n == 1 || (n == 2 && path[1] == '.'))) return 0;
    return n;
}

// Copies path only if all of it is allowed, before the file system is touched.
static int copy_path(const char *path, char out[AA_PATH]) {
    size_t n = 0;
    for (; n < AA_PATH && path[n]; ++n) out[n] = path[n];
    if (n == AA_PATH) return -1;
    out[n] = 0;
    for (const char *p = out;; ++p) {
        size_t length = name_length(p);
        if (!length) return -1; // also for a leading, double or trailing slash
        p += length;
        if (!*p) return 0;
    }
}

// Not repeated after EINTR: the number may already belong to another file.
static void drop(int fd, int borrowed) {
    if (fd != borrowed) close(fd);
}

static int open_at(int dir, const char *name, int flags) {
    int fd;
    do fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | flags);
    while (fd < 0 && errno == EINTR);
    return fd;
}

// The photo itself. Without O_NOATIME reading it may make the kernel write a new access date
// to the card. Linux refuses the flag for files of others.
static int open_photo(int dir, const char *name) {
    const int flags = O_NONBLOCK | O_NOCTTY;
#ifdef O_NOATIME
    int fd = open_at(dir, name, flags | O_NOATIME);
    if (fd >= 0 || errno != EPERM) return fd;
#endif
    return open_at(dir, name, flags);
}

// Opens a path from copy_path, which is cut into names here. -1 on failure.
static int open_below(int root, char *path) {
    int dir = root;
    char *name = path;
    for (;;) {
        char *end = name + name_length(name);
        if (!*end) break;
        *end = 0;
        int next = open_at(dir, name, O_DIRECTORY);
        drop(dir, root);
        if (next < 0) return -1;
        dir = next;
        name = end + 1;
    }
    struct stat st;
    int fd = -1;
    // Opening a device can have effects, and opening a FIFO can block. O_NONBLOCK is for
    // one that appears after the check. It does not change reads of regular files.
    if (!fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode))
        fd = open_photo(dir, name);
    drop(dir, root);
    return fd;
}

int aa_photo_file_open(void *ctx, const char *path, void **file, uint64_t *bytes) {
    aa_photo_file *f = ctx;
    if (file) *file = NULL;
    if (bytes) *bytes = 0;
    char copy[AA_PATH];
    // A negative dir could be AT_FDCWD.
    if (!f || !path || !file || !bytes || f->is_open || f->dir < 0 || copy_path(path, copy))
        return -1;
    int fd = open_below(f->dir, copy);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return -1;
    }
    f->is_open = 1;
    f->failed = 0;
    f->fd = fd;
    f->bytes = (uint64_t)st.st_size;
    f->at = 0;
    *file = f;
    *bytes = f->bytes;
    return 0;
}

static int usable(const aa_photo_file *f, const void *file) {
    return f && file == f && f->is_open && !f->failed;
}

int aa_photo_file_read(void *ctx, void *file, uint8_t *dst, size_t n) {
    aa_photo_file *f = ctx;
    if (!usable(f, file)) return -1;
    if (!n) return 0;
    if (!dst || n > f->bytes - f->at) {
        f->failed = 1;
        return -1;
    }
    while (n) {
        ssize_t got = read(f->fd, dst, n < CHUNK ? n : CHUNK);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { // 0: the file has become shorter
            f->failed = 1;
            return -1;
        }
        dst += got;
        n -= (size_t)got;
        f->at += (uint64_t)got;
    }
    return 0;
}

int aa_photo_file_rewind(void *ctx, void *file) {
    aa_photo_file *f = ctx;
    if (!usable(f, file)) return -1;
    if (lseek(f->fd, 0, SEEK_SET) != 0) {
        f->failed = 1;
        return -1;
    }
    f->at = 0;
    return 0;
}

void aa_photo_file_close(void *ctx, void *file) {
    aa_photo_file *f = ctx;
    if (!f || file != f || !f->is_open) return;
    int fd = f->fd;
    f->is_open = f->failed = f->fd = 0;
    f->bytes = f->at = 0;
    close(fd);
}
