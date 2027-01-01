// Links the real modules. Run by test_verified_source.py, which checks argv[2],
// made from the JPEG in argv[1]. Everything else is in memory.
// EVP_Digest is renamed to test_digest on the command line so that it can be observed.
#undef EVP_Digest
#include "verified_source.h"
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

enum { B = AA_VERIFIED_BLOCK, BIG = 13043180, GUARD = 64 };

static struct {
    size_t size, pos, flip_at, cut_to;  // cut_to 0: no truncation
    int closes, reads, rewinds, digests, is_open;
    int flip_read, cut_read, fail_read, fail_digest; // at the start of this call, from 1
    int checks, stop_check;
    int rewind_fails, rewind_stuck;
} card;
static uint8_t *disk, *original, *got;
static uint8_t *work;
static size_t capacity;

int test_digest(const void *data, size_t n, unsigned char *md, unsigned *size,
                const EVP_MD *type, ENGINE *engine);
int test_digest(const void *data, size_t n, unsigned char *md, unsigned *size,
                const EVP_MD *type, ENGINE *engine) {
    CHECK(data == work && n && n <= B); // always the private buffer
    CHECK(type == EVP_sha256());
    if (++card.digests == card.fail_digest) {
        ERR_raise(ERR_LIB_EVP, ERR_R_INTERNAL_ERROR);
        return 0;
    }
    return EVP_Digest(data, n, md, size, type, engine);
}

static int check(void *c) {
    CHECK(c == &card && card.is_open);
    CHECK(card.checks == card.reads + card.rewinds); // one before each access
    return ++card.checks == card.stop_check;
}
static uint32_t uid(void *c) { (void)c; return 1; }
static int lookup(void *c, uint32_t id, aa_record *r) {
    (void)c; (void)id;
    r->content_type = AA_STILL;
    strcpy(r->primary, "/mem/DSC01234.JPG");
    return 0;
}
static int open_card(void *c, const char *path, void **file, uint64_t *bytes) {
    (void)path;
    CHECK(c == &card && !card.is_open);
    card.is_open = 1;
    *file = disk;
    *bytes = card.size;
    return 0;
}
static int read_card(void *c, void *file, uint8_t *dst, size_t n) {
    CHECK(c == &card && file == disk && card.is_open && dst == work && n && n <= B);
    ++card.reads;
    if (card.reads == card.flip_read) disk[card.flip_at] ^= 1;
    if (card.reads == card.cut_read) card.size = card.cut_to;
    if (card.reads == card.fail_read) return -1;
    size_t have = card.pos < card.size ? card.size - card.pos : 0;
    size_t count = n < have ? n : have;
    memcpy(dst, disk + card.pos, count);
    card.pos += count;
    return count == n ? 0 : -1;
}
static void close_card(void *c, void *file) {
    CHECK(c == &card && file == disk && card.is_open);
    card.is_open = 0;
    ++card.closes;
}
static int rewind_card(void *c, void *file) {
    CHECK(c == &card && file == disk && card.is_open);
    ++card.rewinds;
    if (card.rewind_fails) return -1;
    if (!card.rewind_stuck) card.pos = 0;
    return 0;
}
static const aa_platform platform = {uid, lookup, open_card, read_card, close_card};

static aa_photo photo;
static aa_verified_source s;

// Opens a photo of this size. The work memory is exact, with guard bytes behind it.
static void fresh(size_t size) {
    memset(&card, 0, sizeof card);
    memset(&s, 0, sizeof s);
    memcpy(disk, original, size);
    memset(got, 0xa5, size + GUARD);
    card.size = size;
    CHECK(aa_photo_open(&platform, &card, 1, &photo) == AA_PB_OK);
    capacity = aa_verified_work_size(size);
    CHECK(capacity);
    memset(work, 0xa5, capacity + GUARD);
}
static int start(void) {
    return aa_verified_open(&s, &photo, rewind_card, check, &card, work, capacity);
}
static int guarded(const uint8_t *p) {
    for (size_t i = 0; i < GUARD; ++i) if (p[i] != 0xa5) return 0;
    return 1;
}
// Closed exactly once, whatever is called afterwards, and no more file access.
static void finished(int status) {
    int reads = card.reads, rewinds = card.rewinds;
    uint8_t byte = 0x5a;
    CHECK(card.closes == 1 && !photo.file);
    for (int i = 0; i < 2; ++i) {
        if (status) {
            CHECK(s.status == status && aa_verified_prime(&s) == status);
            CHECK(aa_verified_read(&s, &byte, 1) == status);
            CHECK(aa_verified_read(&s, &byte, 0) == status);
        }
        aa_verified_close(&s);
        aa_photo_close(&photo);
    }
    CHECK(s.status == status && aa_verified_read(&s, &byte, 1) == (status ? status : AA_PB_ARGUMENT));
    CHECK(aa_verified_open(&s, &photo, rewind_card, check, &card, work, capacity) == AA_PB_ARGUMENT);
    CHECK(s.status == status && byte == 0x5a && card.closes == 1);
    CHECK(card.reads == reads && card.rewinds == rewinds && guarded(work + capacity));
}
// Reads in pieces of the given lengths, repeated. Returns the released byte count,
// which is exact on success and counts whole calls on failure.
static size_t drain(const size_t *step, size_t steps, int *rc) {
    size_t at = 0, size = (size_t)photo.bytes;
    *rc = 0;
    for (size_t i = 0; at < size; ++i) {
        size_t n = step[i % steps];
        if (n > size - at) n = size - at;
        if ((*rc = aa_verified_read(&s, got + at, n))) break;
        at += n;
    }
    return at;
}
static const size_t one_block[] = {B};

static void unchanged(size_t size, const size_t *step, size_t steps, int prime) {
    int blocks = (int)(size / B + (size % B != 0)), rc;
    fresh(size);
    CHECK(start() == AA_PB_OK && !photo.file && photo.bytes == size);
    CHECK(card.reads == blocks && card.rewinds == 1 && !card.closes);
    if (prime) {
        CHECK(aa_verified_prime(&s) == AA_PB_OK && aa_verified_prime(&s) == AA_PB_OK);
        CHECK(card.reads == blocks + 1 && card.closes == (blocks == 1));
        CHECK(guarded(got));
    }
    CHECK(aa_verified_read(&s, NULL, 0) == AA_PB_OK);
    CHECK(drain(step, steps, &rc) == size && !rc);
    CHECK(!memcmp(got, original, size) && guarded(got + size));
    CHECK(card.reads == 2 * blocks && card.digests == 2 * blocks);
    CHECK(card.checks == 2 * blocks + 1);
    CHECK(card.closes == 1); // without aa_verified_close
    CHECK(aa_verified_read(&s, NULL, 0) == AA_PB_OK);
    finished(AA_PB_OK);
}

// The byte at `at` changes before the second pass. Nothing from its block comes out.
static void changed(size_t size, size_t at) {
    int blocks = (int)(size / B + (size % B != 0)), rc;
    size_t bad = at / B;
    fresh(size);
    card.flip_read = blocks + 1;
    card.flip_at = at;
    CHECK(start() == AA_PB_OK);
    CHECK(drain(one_block, 1, &rc) == bad * B && rc == AA_PB_MODIFIED);
    CHECK(!memcmp(got, original, bad * B) && guarded(got + bad * B));
    CHECK(card.reads == blocks + (int)bad + 1);
    finished(AA_PB_MODIFIED);

    // One read for everything: the good blocks may be in dst, the bad one never is.
    fresh(size);
    card.flip_read = blocks + 1;
    card.flip_at = at;
    CHECK(start() == AA_PB_OK && aa_verified_read(&s, got, size) == AA_PB_MODIFIED);
    CHECK(!memcmp(got, original, bad * B) && guarded(got + bad * B));
    finished(AA_PB_MODIFIED);
}

static void sizes(void) {
    CHECK(aa_verified_work_size(1) == B + 32);
    CHECK(aa_verified_work_size(B - 1) == B + 32);
    CHECK(aa_verified_work_size(B) == B + 32);
    CHECK(aa_verified_work_size(B + 1) == B + 64);
    CHECK(aa_verified_work_size(BIG) == 41888);
    CHECK(aa_verified_work_size((UINT64_C(1) << 33) - 1) == B + (size_t)32 * (1 << 19));
    const uint64_t bad[] = {0, UINT64_C(1) << 33, UINT64_MAX / 32, UINT64_MAX - B, UINT64_MAX};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        CHECK(!aa_verified_work_size(bad[i]));
        fresh(1);
        photo.bytes = bad[i];
        CHECK(start() == AA_PB_UNSUPPORTED && !card.reads && guarded(work));
        finished(AA_PB_UNSUPPORTED);
    }
    fresh(B + 1);
    --capacity;
    CHECK(start() == AA_PB_SPACE && !card.reads && !card.rewinds && guarded(work));
    ++capacity;
    finished(AA_PB_SPACE);
}

static void arguments(void) {
    for (int i = 0; i < 2; ++i) {
        fresh(100);
        CHECK(aa_verified_open(&s, &photo, i ? rewind_card : NULL, check, &card,
                               i ? NULL : work, capacity) == AA_PB_ARGUMENT && !card.reads);
        finished(AA_PB_ARGUMENT);
    }
    fresh(100);
    CHECK(aa_verified_open(NULL, &photo, rewind_card, check, &card, work, capacity) == AA_PB_ARGUMENT);
    CHECK(card.closes == 1 && !photo.file);
    CHECK(start() == AA_PB_ARGUMENT && card.closes == 1); // no open file
    memset(&s, 0, sizeof s);
    CHECK(aa_verified_open(&s, NULL, rewind_card, check, &card, work, capacity) == AA_PB_ARGUMENT);
    CHECK(aa_verified_open(NULL, NULL, NULL, NULL, NULL, NULL, 0) == AA_PB_ARGUMENT);

    // Never opened, or NULL.
    memset(&s, 0, sizeof s);
    CHECK(aa_verified_read(&s, got, 1) == AA_PB_ARGUMENT && !s.self && !s.status);
    CHECK(aa_verified_prime(&s) == AA_PB_ARGUMENT && aa_verified_prime(NULL) == AA_PB_ARGUMENT);
    CHECK(aa_verified_read(NULL, got, 1) == AA_PB_ARGUMENT);
    aa_verified_close(&s);
    aa_verified_close(NULL);

    // Too many bytes, at the start and after the end, and a NULL destination.
    fresh(B + 5);
    CHECK(start() == AA_PB_OK && aa_verified_read(&s, got, B + 6) == AA_PB_ARGUMENT);
    CHECK(guarded(got) && card.reads == 2);
    finished(AA_PB_ARGUMENT);
    fresh(B + 5);
    CHECK(start() == AA_PB_OK && aa_verified_read(&s, got, SIZE_MAX) == AA_PB_ARGUMENT);
    finished(AA_PB_ARGUMENT);
    fresh(B + 5);
    CHECK(start() == AA_PB_OK && aa_verified_read(&s, got, B + 5) == AA_PB_OK);
    CHECK(aa_verified_read(&s, got, 1) == AA_PB_ARGUMENT);
    finished(AA_PB_ARGUMENT);
    fresh(B + 5);
    CHECK(start() == AA_PB_OK && aa_verified_read(&s, NULL, 1) == AA_PB_ARGUMENT);
    finished(AA_PB_ARGUMENT);

    // Closed early, with verified bytes still in the buffer.
    fresh(B + 5);
    CHECK(start() == AA_PB_OK && aa_verified_read(&s, got, 3) == AA_PB_OK && !card.closes);
    aa_verified_close(&s);
    finished(AA_PB_OK);

    // A copy can neither read nor close. A second photo does not disturb s.
    fresh(B + 5);
    CHECK(start() == AA_PB_OK);
    aa_verified_source copy = s;
    CHECK(aa_verified_prime(&copy) == AA_PB_ARGUMENT);
    CHECK(aa_verified_read(&copy, got, 1) == AA_PB_ARGUMENT);
    aa_verified_close(&copy);
    CHECK(!card.closes);
    card.is_open = 0; // let the mock hand out a second handle
    CHECK(aa_photo_open(&platform, &card, 1, &photo) == AA_PB_OK);
    copy = s;
    CHECK(start() == AA_PB_ARGUMENT && !photo.file && card.closes == 1);
    CHECK(!memcmp(&copy, &s, sizeof s));
    card.is_open = 1;
    CHECK(aa_verified_read(&s, got, B + 5) == AA_PB_OK && !memcmp(got, original, B + 5));
    CHECK(card.closes == 2);
}

static void failures(void) {
    enum { SIZE = 3 * B + 7, BLOCKS = 4 };
    int rc;
    for (int i = 1; i <= 2 * BLOCKS; ++i) { // a failed read or digest at every position
        for (int hash = 0; hash < 2; ++hash) {
            int want = hash ? AA_PB_DIGEST : AA_PB_TRANSFER;
            fresh(SIZE);
            *(hash ? &card.fail_digest : &card.fail_read) = i;
            ERR_clear_error();
            ERR_raise(ERR_LIB_USER, 42);
            rc = start();
            if (i <= BLOCKS) {
                CHECK(rc == want && card.reads == i && !card.rewinds);
            } else {
                size_t good = (size_t)(i - BLOCKS - 1) * B;
                CHECK(rc == AA_PB_OK);
                CHECK(drain(one_block, 1, &rc) == good && rc == want);
                CHECK(!memcmp(got, original, good) && guarded(got + good));
            }
            finished(want);
            // The caller's OpenSSL errors are kept and none are added.
            CHECK(ERR_GET_REASON(ERR_get_error()) == 42 && !ERR_get_error());
        }
    }
    // Stopped before every read and before the rewind, which then do not happen.
    for (int i = 1; i <= 2 * BLOCKS + 1; ++i) {
        fresh(SIZE);
        card.stop_check = i;
        rc = start();
        if (i <= BLOCKS + 1) {
            CHECK(rc == AA_PB_STOPPED && card.reads == i - 1 && !card.rewinds);
        } else {
            size_t good = (size_t)(i - BLOCKS - 2) * B;
            CHECK(rc == AA_PB_OK);
            CHECK(drain(one_block, 1, &rc) == good && rc == AA_PB_STOPPED);
            CHECK(card.reads == i - 2 && !memcmp(got, original, good) && guarded(got + good));
        }
        finished(AA_PB_STOPPED);
        CHECK(card.checks == i);
    }
    fresh(SIZE);
    card.rewind_fails = 1;
    CHECK(start() == AA_PB_TRANSFER && card.reads == BLOCKS && card.rewinds == 1);
    finished(AA_PB_TRANSFER);
    fresh(SIZE); // claims success but stays at the end
    card.rewind_stuck = 1;
    CHECK(start() == AA_PB_OK && aa_verified_prime(&s) == AA_PB_TRANSFER);
    finished(AA_PB_TRANSFER);

    // Truncated in the first pass, by one byte and entirely.
    for (size_t cut = 1; cut < SIZE; cut += SIZE - 2) {
        fresh(SIZE);
        card.cut_read = 1;
        card.cut_to = cut;
        CHECK(start() == AA_PB_TRANSFER && !card.rewinds);
        finished(AA_PB_TRANSFER);
    }
    // Truncated between the passes: in the first, second and last block and by one byte.
    const size_t cuts[] = {0, 1, B - 1, B, B + 1, 3 * B, SIZE - 1};
    for (size_t i = 0; i < sizeof cuts / sizeof *cuts; ++i) {
        size_t good = cuts[i] / B * B;
        fresh(SIZE);
        card.cut_read = BLOCKS + 1;
        card.cut_to = cuts[i];
        CHECK(start() == AA_PB_OK);
        CHECK(drain(one_block, 1, &rc) == good && rc == AA_PB_TRANSFER);
        CHECK(!memcmp(got, original, good) && guarded(got + good));
        finished(AA_PB_TRANSFER);
    }

    // Priming finds a change in the first block before anything is released.
    fresh(SIZE);
    card.flip_read = BLOCKS + 1;
    CHECK(start() == AA_PB_OK && aa_verified_prime(&s) == AA_PB_MODIFIED && guarded(got));
    finished(AA_PB_MODIFIED);
    // A change after a block was verified cannot reach the output.
    fresh(SIZE);
    card.flip_read = BLOCKS + 2;
    card.flip_at = 5;
    CHECK(start() == AA_PB_OK && aa_verified_prime(&s) == AA_PB_OK);
    CHECK(drain(&(size_t){1000}, 1, &rc) == SIZE && !rc && !memcmp(got, original, SIZE));
    CHECK(disk[5] != original[5]);
    finished(AA_PB_OK);
    // Two equal-length blocks that trade places are a change too.
    fresh(SIZE);
    CHECK(start() == AA_PB_OK);
    memcpy(disk, original + B, B);
    memcpy(disk + B, original, B);
    CHECK(aa_verified_read(&s, got, 1) == AA_PB_MODIFIED);
    finished(AA_PB_MODIFIED);
}

// aa_upload with this source gives the same body as the plain upload.
typedef struct { uint8_t *data; size_t size; } body;
static int sink(void *ctx, const uint8_t *p, size_t n) {
    body *b = ctx;
    memcpy(b->data + b->size, p, n);
    b->size += n;
    return 0;
}
static int plain_read(void *c, void *file, uint8_t *dst, size_t n) {
    (void)c;
    memcpy(dst, (uint8_t *)file + card.pos, n);
    card.pos += n;
    return 0;
}
static int source_up(void *ctx, uint8_t *dst, size_t n) {
    (void)ctx;
    return aa_verified_read(&s, dst, n);
}
static void upload(size_t size) {
    aa_platform direct = platform;
    direct.read = plain_read;
    body a = {0}, b = {0};
    fresh(size);
    aa_photo_close(&photo);
    CHECK(aa_photo_open(&direct, &card, 1, &photo) == AA_PB_OK);
    a.data = malloc((size_t)photo.body_bytes);
    b.data = malloc((size_t)photo.body_bytes);
    CHECK(a.data && b.data && aa_photo_upload(&photo, &a, sink) == AA_PB_OK);
    fresh(size);
    CHECK(start() == AA_PB_OK && aa_verified_prime(&s) == AA_PB_OK);
    CHECK(!aa_upload(photo.name, photo.bytes, &b, source_up, sink));
    CHECK(a.size == photo.body_bytes && a.size == b.size && !memcmp(a.data, b.data, a.size));
    finished(AA_PB_OK);
    // A change in the last block stops aa_upload with a partial body.
    fresh(size);
    b.size = 0;
    CHECK(start() == AA_PB_OK);
    disk[size - 1] ^= 1;
    CHECK(aa_upload(photo.name, photo.bytes, &b, source_up, sink) && b.size < a.size);
    CHECK(!memcmp(a.data, b.data, b.size));
    finished(AA_PB_MODIFIED);
    free(a.data);
    free(b.data);
}

// The same with a real file and stdio.
static const char *path_in;
static int closed_files;
static int open_file(void *c, const char *path, void **file, uint64_t *bytes) {
    (void)c; (void)path;
    FILE *f = fopen(path_in, "rb");
    CHECK(f && !fseek(f, 0, SEEK_END));
    long size = ftell(f);
    CHECK(size > 0 && !fseek(f, 0, SEEK_SET));
    *file = f;
    *bytes = (uint64_t)size;
    return 0;
}
static int read_file(void *c, void *file, uint8_t *dst, size_t n) {
    (void)c;
    return fread(dst, 1, n, file) == n ? 0 : -1;
}
static void close_file(void *c, void *file) { (void)c; ++closed_files; CHECK(!fclose(file)); }
static int rewind_file(void *c, void *file) { (void)c; return fseek(file, 0, SEEK_SET) || ftell(file); }
static void real_file(const char *out) {
    static const aa_platform files = {uid, lookup, open_file, read_file, close_file};
    uint8_t part[5000];
    memset(&s, 0, sizeof s);
    CHECK(aa_photo_open(&files, NULL, 1, &photo) == AA_PB_OK && photo.bytes == BIG);
    CHECK(aa_verified_open(&s, &photo, rewind_file, NULL, NULL, work, 41888) == AA_PB_OK);
    FILE *f = fopen(out, "wb");
    CHECK(f);
    for (size_t left = BIG; left;) {
        size_t n = left < sizeof part ? left : sizeof part;
        CHECK(!aa_verified_read(&s, part, n) && fwrite(part, 1, n, f) == n);
        left -= n;
    }
    CHECK(!fclose(f) && closed_files == 1);
    aa_verified_close(&s);
    CHECK(closed_files == 1);
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    path_in = argv[1];
    disk = malloc(BIG);
    original = malloc(BIG);
    got = malloc(BIG + GUARD);
    work = malloc(aa_verified_work_size(BIG) + GUARD);
    CHECK(disk && original && got && work);
    FILE *f = fopen(path_in, "rb");
    CHECK(f && fread(original, 1, BIG, f) == BIG && fgetc(f) == EOF && !fclose(f));

    sizes();
    arguments();
    puts("PASS sizes, arguments, ownership, single use");

    const size_t odd[] = {1, 0, 4096, 7, B, 3, 2 * B + 1, B - 1, 76};
    const size_t small[] = {1, 2, B - 1, B, B + 1, 2 * B - 1, 2 * B, 2 * B + 1, 5 * B + 123};
    for (size_t i = 0; i < sizeof small / sizeof *small; ++i) {
        for (int prime = 0; prime < 2; ++prime) {
            unchanged(small[i], &(size_t){1}, 1, prime);
            unchanged(small[i], &(size_t){4096}, 1, prime);
            unchanged(small[i], &(size_t){BIG}, 1, prime);
            unchanged(small[i], odd, sizeof odd / sizeof *odd, prime);
        }
        changed(small[i], 0);
        changed(small[i], small[i] / 2);
        changed(small[i], small[i] - 1);
    }
    puts("PASS boundaries and read lengths");
    failures();
    puts("PASS read, rewind, digest, stop and truncation failures");

    unchanged(BIG, &(size_t){4096}, 1, 1);
    unchanged(BIG, &(size_t){BIG}, 1, 0);
    unchanged(BIG, odd, sizeof odd / sizeof *odd, 1);
    changed(BIG, 0);
    changed(BIG, BIG / 2);
    changed(BIG, BIG - 1);
    upload(5 * B + 123);
    upload(BIG);
    real_file(argv[2]);
    puts("PASS 13043180 bytes with 41888 bytes of work memory");
    free(disk); free(original); free(got); free(work);
    return 0;
}
