// Run by test_photo_file.py, which makes the synthetic directory in argv[1].
// Includes the module so that its system calls can be counted and made to fail.
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE // macOS hides O_NOFOLLOW otherwise
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static struct {
    int stats, opens, closes, reads, seeks; // successful opens, all others attempted
    int open_eintr, read_eintr, read_error, read_short, read_zero;
    int seek_error, seek_wrong, fstat_error;
    void (*before_open)(const char *name);
} sys;
static int root;

static int test_fstatat(int dir, const char *name, struct stat *st, int flags) {
    ++sys.stats;
    CHECK(flags == AT_SYMLINK_NOFOLLOW);
    return fstatat(dir, name, st, flags);
}
static int test_openat(int dir, const char *name, int flags) {
    CHECK((flags & O_ACCMODE) == O_RDONLY && !(flags & (O_CREAT | O_TRUNC | O_APPEND)));
    CHECK((flags & O_NOFOLLOW) && (flags & O_CLOEXEC));
    CHECK(!strchr(name, '/') && strcmp(name, "..") && strcmp(name, "."));
    if (sys.open_eintr) { --sys.open_eintr; errno = EINTR; return -1; }
    if (sys.before_open) sys.before_open(name);
    int fd = openat(dir, name, flags);
    if (fd >= 0) ++sys.opens;
    return fd;
}
static int test_fstat(int fd, struct stat *st) {
    if (sys.fstat_error) { errno = EIO; return -1; }
    return fstat(fd, st);
}
static int test_close(int fd) {
    CHECK(fd != root);
    ++sys.closes;
    CHECK(!close(fd));
    errno = EINTR; // must not be repeated
    return -1;
}
static ssize_t test_read(int fd, void *dst, size_t n) {
    ++sys.reads;
    if (sys.read_eintr) { --sys.read_eintr; errno = EINTR; return -1; }
    if (sys.read_error) { errno = EIO; return -1; }
    if (sys.read_zero) return 0;
    if (sys.read_short && n > 3) n = 3;
    return read(fd, dst, n);
}
static off_t test_lseek(int fd, off_t at, int whence) {
    ++sys.seeks;
    CHECK(at == 0 && whence == SEEK_SET);
    if (sys.seek_error) { errno = EIO; return -1; }
    return lseek(fd, at, whence) + (sys.seek_wrong ? 1 : 0);
}

#define fstatat(a, b, c, d) test_fstatat(a, b, c, d)
#define openat(a, b, c) test_openat(a, b, c)
#define fstat(a, b) test_fstat(a, b)
#define close(a) test_close(a)
#define read(a, b, c) test_read(a, b, c)
#define lseek(a, b, c) test_lseek(a, b, c)
#include "photo_file.c"
#undef fstatat
#undef openat
#undef fstat
#undef close
#undef read
#undef lseek

#ifdef WITH_VERIFIED
#include "verified_source.h"
#endif

#define GOOD "DCIM/100MSDCF/DSC01234.JPG"
enum { SIZE = 5 * 16384 + 123 };
static uint8_t want[SIZE], got[SIZE + 1];
static aa_photo_file f;
static void *h;
static uint64_t bytes;

static void reset(void) {
    memset(&sys, 0, sizeof sys);
    f = (aa_photo_file){.dir = root, .app = &sys};
}
static int start(const char *path) {
    h = &h;
    bytes = 99;
    return aa_photo_file_open(&f, path, &h, &bytes);
}
static void begin(void) {
    reset();
    CHECK(!start(GOOD) && h == &f && bytes == SIZE);
    CHECK(sys.opens == 3 && sys.closes == 2); // both directories already closed
}
static void finish(void) {
    int closes = sys.closes;
    aa_photo_file_close(&f, h);
    aa_photo_file_close(&f, h);
    CHECK(sys.closes == closes + 1 && sys.opens == sys.closes);
    CHECK(aa_photo_file_read(&f, h, got, 1) && aa_photo_file_read(&f, h, got, 0));
    CHECK(aa_photo_file_rewind(&f, h));
    CHECK(f.dir == root && f.app == &sys && fcntl(root, F_GETFD) >= 0);
}
static void refused(const char *path) {
    CHECK(start(path) && !h && !bytes && sys.opens == sys.closes && !f.is_open);
}

static void paths(void) {
    static const char *const bad[] = {
        "", "/", "//", ".", "..", "/" GOOD, "//" GOOD, "./" GOOD, "../media/" GOOD,
        "../outside.jpg", "DCIM/../" GOOD, "DCIM/./100MSDCF/DSC01234.JPG",
        "DCIM//100MSDCF/DSC01234.JPG", "DCIM/", GOOD "/", GOOD "/.", GOOD "/..", "DCIM/.."};
    reset();
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) refused(bad[i]);
    char path[AA_PATH + 1];
    memset(path, 'a', sizeof path); // no terminator within AA_PATH
    refused(path);
    refused(NULL);
    CHECK(!sys.stats && !sys.opens); // none of them reached the file system
    path[AA_PATH - 1] = 0;           // longest allowed length, but no such file
    refused(path);
    CHECK(sys.stats == 1);
    static const char *const dots[] = {"...", "..a.jpg", ".a.jpg", "a..jpg"};
    for (size_t i = 0; i < sizeof dots / sizeof *dots; ++i) { // ordinary names
        CHECK(!start(dots[i]) && bytes == 1);
        aa_photo_file_close(&f, h);
    }
    CHECK(sys.opens == sys.closes);
}

static void types(void) {
    static const char *const unopened[] = {
        "link.jpg", "inside.jpg", "dangling.jpg", "dir.jpg", "fifo.jpg", "missing.jpg",
        "dirlink/outside.jpg", "DCIMLINK/100MSDCF/DSC01234.JPG"};
    for (size_t i = 0; i < sizeof unopened / sizeof *unopened; ++i) {
        reset();
        refused(unopened[i]);
        CHECK(!sys.opens);
    }
    reset();
    refused("missing/a.jpg");
    refused(GOOD "/a.jpg");         // a file used as a directory
    refused("DCIM/up/outside.jpg"); // a link further down
    if (geteuid()) refused("secret.jpg");
    CHECK(!start("empty.jpg") && h == &f && !bytes);
    CHECK(!aa_photo_file_read(&f, h, got, 0) && aa_photo_file_read(&f, h, got, 1));
    finish();
}

// Replacements between the check and the open.
static const char *swap_to;
static void swap(const char *name) {
    if (strcmp(name, "swap.jpg") && strcmp(name, "swapdir")) return;
    CHECK(!renameat(root, swap_to, root, name));
    sys.before_open = NULL;
}
static void races(void) {
    static const char *const file[] = {"swap-link", "swap-fifo"};
    for (size_t i = 0; i < 2; ++i) {
        reset();
        swap_to = file[i];
        sys.before_open = swap;
        refused("swap.jpg");
        CHECK(!sys.before_open && sys.opens == (int)i); // the FIFO is opened, then refused
        CHECK(!renameat(root, "swap-file", root, "swap.jpg") || i);
    }
    reset();
    CHECK(!renameat(root, "swapdir", root, "swapdir-old"));
    swap_to = "swap-dirlink";
    sys.before_open = swap;
    refused("swapdir/outside.jpg");
    CHECK(!sys.before_open && !sys.opens);
}

static void reads(void) {
    static const size_t steps[] = {1, 7, 4096, 16384, SIZE};
    for (size_t i = 0; i < sizeof steps / sizeof *steps; ++i) {
        for (int shorter = 0; shorter < 2; ++shorter) {
            begin();
            CHECK(fcntl(f.fd, F_GETFD) & FD_CLOEXEC);
            sys.read_short = shorter;
            int fd = f.fd, opens = sys.opens;
            for (int pass = 0; pass < 2; ++pass) {
                memset(got, 0xa5, sizeof got);
                sys.read_eintr = 2;
                for (size_t at = 0; at < SIZE;) {
                    size_t n = steps[i] < SIZE - at ? steps[i] : SIZE - at;
                    CHECK(!aa_photo_file_read(&f, h, got + at, n));
                    at += n;
                }
                CHECK(!memcmp(got, want, SIZE) && got[SIZE] == 0xa5);
                CHECK(!aa_photo_file_read(&f, h, NULL, 0));
                CHECK(!aa_photo_file_rewind(&f, h));
                CHECK(f.fd == fd && sys.opens == opens && lseek(fd, 0, SEEK_CUR) == 0);
            }
            finish();
        }
    }
    begin(); // rewind from the middle
    CHECK(!aa_photo_file_read(&f, h, got, 1000) && !aa_photo_file_rewind(&f, h));
    CHECK(!aa_photo_file_read(&f, h, got, 10) && !memcmp(got, want, 10));
    finish();
}

// A failure is final even if the cause has gone. Only close works after it.
static void final(void) {
    int reads = sys.reads, seeks = sys.seeks;
    sys.read_error = sys.read_zero = sys.seek_error = sys.seek_wrong = 0;
    CHECK(aa_photo_file_read(&f, h, got, 1) && aa_photo_file_rewind(&f, h));
    CHECK(sys.reads == reads && sys.seeks == seeks);
    finish();
}
static void failures(void) {
    begin(); CHECK(aa_photo_file_read(&f, h, got, SIZE + 1) && !sys.reads); final();
    begin(); CHECK(aa_photo_file_read(&f, h, got, SIZE_MAX) && !sys.reads); final();
    begin(); CHECK(aa_photo_file_read(&f, h, NULL, 1) && !sys.reads); final();
    begin(); CHECK(!aa_photo_file_read(&f, h, got, SIZE - 1));
    CHECK(aa_photo_file_read(&f, h, got, 2)); final();
    begin(); sys.read_error = 1; CHECK(aa_photo_file_read(&f, h, got, 1)); final();
    begin(); sys.read_zero = 1; CHECK(aa_photo_file_read(&f, h, got, 1)); final();
    begin(); sys.seek_error = 1; CHECK(aa_photo_file_rewind(&f, h)); final();
    begin(); sys.seek_wrong = 1; CHECK(aa_photo_file_rewind(&f, h)); final();

    reset(); sys.fstat_error = 1; refused(GOOD); CHECK(sys.opens == 3);
    reset(); sys.open_eintr = 2; CHECK(!start(GOOD)); finish();
    reset(); f.dir = -1; refused("empty.jpg"); f.dir = AT_FDCWD; refused("empty.jpg");
    CHECK(!sys.stats);

    begin(); // a second open and wrong handles leave the open file alone
    void *other = &f;
    uint64_t size = 1;
    CHECK(aa_photo_file_open(&f, "...", &other, &size) && !other && !size);
    CHECK(aa_photo_file_read(&f, NULL, got, 1) && aa_photo_file_read(NULL, h, got, 1));
    CHECK(aa_photo_file_rewind(&f, NULL) && aa_photo_file_rewind(NULL, h));
    aa_photo_file_close(&f, NULL);
    aa_photo_file_close(NULL, h);
    CHECK(aa_photo_file_open(NULL, GOOD, &other, &size));
    CHECK(aa_photo_file_open(&f, GOOD, NULL, &size) && aa_photo_file_open(&f, GOOD, &other, NULL));
    CHECK(!aa_photo_file_read(&f, h, got, SIZE) && !memcmp(got, want, SIZE));
    finish();
    CHECK(!start(GOOD)); // the same aa_photo_file can be used again
    finish();
}

static const char *record;
static uint32_t uid(void *c) { CHECK(((aa_photo_file *)c)->app == &sys); return 1; }
static int lookup(void *c, uint32_t id, aa_record *r) {
    CHECK(((aa_photo_file *)c)->app == &sys && id == 1);
    r->content_type = AA_STILL;
    strcpy(r->primary, record);
    return 0;
}
static const aa_platform platform = {uid, lookup, aa_photo_file_open, aa_photo_file_read,
                                     aa_photo_file_close};
static int sink(void *ctx, const uint8_t *p, size_t n) { (void)p; *(uint64_t *)ctx += n; return 0; }
static void playback(void) {
    aa_photo photo;
    uint64_t sent = 0;
    reset();
    record = GOOD;
    CHECK(aa_photo_open(&platform, &f, 1, &photo) == AA_PB_OK && photo.bytes == SIZE);
    CHECK(aa_photo_upload(&photo, &sent, sink) == AA_PB_OK && sent == photo.body_bytes);
    CHECK(sys.opens == sys.closes && !f.is_open);
    record = "link.jpg";
    CHECK(aa_photo_open(&platform, &f, 1, &photo) == AA_PB_OPEN);
    record = "empty.jpg";
    CHECK(aa_photo_open(&platform, &f, 1, &photo) == AA_PB_UNSUPPORTED);
    CHECK(sys.opens == sys.closes && !f.is_open);
}

#ifdef WITH_VERIFIED
static void verified(int change) {
    static uint8_t work[AA_VERIFIED_BLOCK + 6 * AA_VERIFIED_DIGEST];
    aa_photo photo;
    aa_verified_source s = {0};
    reset();
    record = "change.jpg";
    CHECK(aa_photo_open(&platform, &f, 1, &photo) == AA_PB_OK && photo.bytes == SIZE);
    int rc = aa_verified_open(&s, &photo, aa_photo_file_rewind, NULL, NULL, work, sizeof work);
    CHECK(rc == AA_PB_OK && sys.seeks == 1);
    if (change) { // 1: the last byte differs. 2: the file is one byte shorter
        int fd = openat(root, record, O_WRONLY | O_NOFOLLOW);
        uint8_t byte = want[SIZE - 1] ^ 1;
        CHECK(fd >= 0);
        CHECK(change == 1 ? pwrite(fd, &byte, 1, SIZE - 1) == 1 : !ftruncate(fd, SIZE - 1));
        CHECK(!close(fd));
    }
    memset(got, 0, sizeof got);
    rc = aa_verified_read(&s, got, SIZE);
    CHECK(rc == (change == 2 ? AA_PB_TRANSFER : change ? AA_PB_MODIFIED : AA_PB_OK));
    if (!rc) CHECK(!memcmp(got, want, SIZE));
    aa_verified_close(&s);
    CHECK(sys.opens == sys.closes && sys.opens == 1 && !f.is_open);
}
#endif

int main(int argc, char **argv) {
    CHECK(argc == 2);
    root = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(root >= 0);
    int fd = openat(root, GOOD, O_RDONLY);
    CHECK(fd >= 0 && read(fd, want, SIZE) == SIZE && !close(fd));
    paths();
    puts("PASS paths");
    types();
    races();
    puts("PASS file types, links, replacements during open");
    reads();
    failures();
    puts("PASS exact reads, rewind, failures, single close");
    playback();
    puts("PASS playback");
#ifdef WITH_VERIFIED
    for (int change = 0; change < 3; ++change) verified(change);
    puts("PASS verified source, changed and shortened file");
#endif
    CHECK(!close(root));
    return 0;
}
