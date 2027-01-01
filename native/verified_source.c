#include "verified_source.h"
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <string.h>

enum { BLOCK = AA_VERIFIED_BLOCK, DIGEST = AA_VERIFIED_DIGEST };
#define MAX_BYTES ((UINT64_C(1) << 33) - 1) // as in aa_body_size

// The largest accepted photo needs 16 MiB + 16 KiB, so no result is ever truncated.
_Static_assert(SIZE_MAX >= UINT32_MAX, "size_t must have at least 32 bits");

static uint64_t block_count(uint64_t bytes) {
    return bytes / BLOCK + (bytes % BLOCK != 0);
}

size_t aa_verified_work_size(uint64_t bytes) {
    if (!bytes || bytes > MAX_BYTES) return 0; // before any arithmetic
    return BLOCK + (size_t)block_count(bytes) * DIGEST;
}

static int fail(aa_verified_source *s, int status) {
    s->status = status;
    s->at = s->end = 0;
    aa_photo_close(&s->photo);
    return status;
}

// Leaves the caller's OpenSSL error queue as it was: SSL_get_error depends on it.
static int digest(const uint8_t *data, size_t n, uint8_t out[DIGEST]) {
    unsigned size = 0;
    ERR_set_mark();
    // This may be the first use of OpenSSL, which must not read the host's openssl.cnf.
    int ok = OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) == 1 &&
             EVP_Digest(data, n, out, &size, EVP_sha256(), NULL) == 1 && size == DIGEST;
    ERR_pop_to_mark();
    return ok;
}

static int stopped(const aa_verified_source *s) {
    return s->check && s->check(s->check_ctx);
}

// Fills the private buffer with block i and hashes it there.
static int fetch(aa_verified_source *s, uint64_t i, size_t *n, uint8_t out[DIGEST]) {
    uint64_t rest = s->photo.bytes - i * BLOCK;
    *n = rest < BLOCK ? (size_t)rest : BLOCK;
    if (stopped(s)) return AA_PB_STOPPED;
    if (s->photo.platform->read(s->photo.ctx, s->photo.file, s->work, *n))
        return AA_PB_TRANSFER;
    return digest(s->work, *n, out) ? AA_PB_OK : AA_PB_DIGEST;
}

static uint8_t *stored(const aa_verified_source *s, uint64_t i) {
    return s->work + BLOCK + (size_t)i * DIGEST;
}

int aa_verified_open(aa_verified_source *s, aa_photo *photo, aa_rewind rewind,
                     aa_verified_check check, void *check_ctx,
                     uint8_t *work, size_t capacity) {
    if (!s || s->self) {
        aa_photo_close(photo);
        return AA_PB_ARGUMENT;
    }
    *s = (aa_verified_source){.self = s};
    if (!photo) return fail(s, AA_PB_ARGUMENT);
    s->photo = *photo;
    photo->file = NULL;
    if (!s->photo.file || !rewind || !work) return fail(s, AA_PB_ARGUMENT);
    size_t need = aa_verified_work_size(s->photo.bytes);
    if (!need) return fail(s, AA_PB_UNSUPPORTED);
    if (capacity < need) return fail(s, AA_PB_SPACE);
    s->check = check;
    s->check_ctx = check_ctx;
    s->work = work;
    s->left = s->photo.bytes;

    uint64_t blocks = block_count(s->photo.bytes);
    for (uint64_t i = 0; i < blocks; ++i) {
        size_t n;
        int rc = fetch(s, i, &n, stored(s, i));
        if (rc) return fail(s, rc);
    }
    if (stopped(s)) return fail(s, AA_PB_STOPPED);
    if (rewind(s->photo.ctx, s->photo.file)) return fail(s, AA_PB_TRANSFER);
    return AA_PB_OK;
}

// Only called with an empty buffer and bytes left, so there is a next block.
static int load(aa_verified_source *s) {
    uint8_t hash[DIGEST];
    size_t n;
    int rc = fetch(s, s->block, &n, hash);
    if (rc) return fail(s, rc);
    if (memcmp(hash, stored(s, s->block), DIGEST)) return fail(s, AA_PB_MODIFIED);
    s->at = 0;
    s->end = n;
    if (++s->block == block_count(s->photo.bytes)) aa_photo_close(&s->photo);
    return AA_PB_OK;
}

static int refused(const aa_verified_source *s) {
    if (!s || s->self != s) return AA_PB_ARGUMENT;
    if (s->status) return s->status;
    return s->work ? AA_PB_OK : AA_PB_ARGUMENT;
}

int aa_verified_prime(aa_verified_source *s) {
    int rc = refused(s);
    return rc || s->block ? rc : load(s);
}

int aa_verified_read(void *ctx, uint8_t *dst, size_t n) {
    aa_verified_source *s = ctx;
    int rc = refused(s);
    if (rc || !n) return rc;
    if (!dst || n > s->left) return fail(s, AA_PB_ARGUMENT);
    while (n) {
        if (s->at == s->end && (rc = load(s))) return rc;
        size_t count = s->end - s->at;
        if (count > n) count = n;
        memcpy(dst, s->work + s->at, count);
        s->at += count;
        s->left -= count;
        dst += count;
        n -= count;
    }
    return AA_PB_OK;
}

// Between the first pass and the first released byte.
static int unread(const aa_verified_source *s) {
    return s->left == s->photo.bytes;
}

static int prime_source(void *ctx, const char *name, uint64_t bytes) {
    aa_verified_source *s = ctx;
    int rc = refused(s);
    if (rc) return rc;
    if (!unread(s) || bytes != s->photo.bytes || strcmp(name, s->photo.name))
        return AA_PB_ARGUMENT;
    return aa_verified_prime(s);
}

int aa_verified_as_source(aa_verified_source *s, aa_photo_source *out) {
    if (!out) return AA_PB_ARGUMENT;
    *out = (aa_photo_source){0};
    int rc = refused(s);
    if (rc) return rc;
    if (!unread(s)) return AA_PB_ARGUMENT;
    uint64_t body = aa_body_size(s->photo.name, s->photo.bytes);
    if (!body || body != s->photo.body_bytes) return AA_PB_UNSUPPORTED;
    out->photo.bytes = s->photo.bytes;
    out->photo.body_bytes = body;
    memcpy(out->photo.name, s->photo.name, sizeof out->photo.name);
    out->ctx = s;
    out->prime = prime_source;
    out->read = aa_verified_read;
    return AA_PB_OK;
}

void aa_verified_close(aa_verified_source *s) {
    if (!s || s->self != s) return;
    aa_photo_close(&s->photo);
    s->work = NULL;
}
