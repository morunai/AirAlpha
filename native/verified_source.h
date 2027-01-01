#ifndef AIRALPHA_VERIFIED_SOURCE_H
#define AIRALPHA_VERIFIED_SOURCE_H
#include "snapshot.h"

// Opt-in alternative to aa_snapshot for a JPEG that does not fit in RAM. Reads the
// file twice: the first pass stores one SHA-256 per 16 KiB block, the second reads
// each block into a private buffer, checks it there and only then releases bytes
// from that same buffer. Needs libcrypto from OpenSSL 3. No allocation of its own,
// clock, sockets or retry, and it never falls back to an unverified read.
//
//   aa_photo_open(..., &photo)
//   aa_verified_source s = {0};    one per photo, never reset or reused
//   aa_verified_open(&s, &photo, rewind, check, check_ctx, work, capacity)
//   aa_verified_prime(&s)          optional, before any header is written
//   aa_verified_read(&s, ...)      an aa_read, photo.bytes in total
//   aa_verified_close(&s)          always
//
// WHAT IT SHOWS. The bytes released equal the bytes of the first pass, at the same
// offsets. It does not show that the file was unchanged before or during the first
// pass, that it is the photo the user meant, or that it is a valid JPEG. Bytes
// appended after photo.bytes are neither read nor noticed. A change can be found in
// the last block only, after the others were sent: discard the partial stream then.
//
// OWNERSHIP. aa_verified_open takes the file out of photo on every path, so that a
// later aa_photo_close(&photo) does nothing. photo keeps its name and sizes. The file
// is closed exactly once: on the first failure, when the last block has been
// verified, or by aa_verified_close, whichever comes first.
// s must stay at one address. A copy is refused and cannot close the file.
// work is borrowed until the file is closed and all bytes are read, or until
// aa_verified_close. It must not overlap s, photo or any dst, and nothing else may
// write to it. This cannot be detected. It holds photo data, nothing here wipes it.
// The platform and its ctx must outlive s, see playback.h.
//
// DEADLINE AND CANCEL. aa_verified_open reads the whole file before it returns. The
// optional check callback runs on the calling thread before every read of up to one
// block and before the rewind, in both passes, and can stop there. That is the only
// chance: a read, rewind or close that has started is NOT interrupted, and if the card
// stalls in one, the call stalls with it and no deadline here applies.
//
// So run it before the Wi-Fi link comes up, or on another thread than lwIP's and finish
// first: a second without lwIP and AWDL timers can lose the receiver.
//
// Use one thread for everything, including the close. Never call aa_verified_close or
// close the file from another thread, not even to unblock a stalled read. Set a flag
// that check reads instead. No callback may call into s.

enum { AA_VERIFIED_BLOCK = 16 * 1024, AA_VERIFIED_DIGEST = 32 };

enum {
    AA_PB_MODIFIED = -9, // a block differs from the first pass
    AA_PB_DIGEST = -10,  // OpenSSL could not compute SHA-256
    AA_PB_STOPPED = -11  // the check callback gave up
};

// Moves this open file back to offset 0 for the platform's read callback. Returns 0
// only if the position is confirmed to be 0, for example by the offset that a seek
// returned. If the platform cannot report it, or in any doubt, return nonzero. Must
// keep the same handle, never reopen by path. ctx is the photo's.
typedef int (*aa_rewind)(void *ctx, void *file);

// Returns 0 to go on, anything else to give up, which is final. Must not block. Use an
// absolute deadline.
typedef int (*aa_verified_check)(void *ctx);

typedef struct {
    int status; // read only: AA_PB_OK, or the first failure, which is final
    // Private to this library.
    aa_photo photo;
    aa_verified_check check;
    void *check_ctx;
    uint8_t *work;    // one block, then the digests. NULL once closed
    uint64_t block;   // number of blocks verified in the second pass
    uint64_t left;    // bytes not yet released
    size_t at, end;   // verified bytes in work not yet released
    const void *self; // address of s, set by the first aa_verified_open
} aa_verified_source;

// Work bytes for a JPEG of this size: one block plus 32 bytes per started block, e.g.
// 41888 for 13043180. 0 if the size is 0 or 8 GiB and more, like aa_body_size.
size_t aa_verified_work_size(uint64_t bytes);

// photo must be freshly opened, with nothing read yet. Checks the sizes, runs the first
// pass and rewinds once. check may be NULL. check_ctx is borrowed like work. Returns AA_PB_OK, or with the file closed:
// AA_PB_ARGUMENT  missing argument, used s, or no open file
// AA_PB_UNSUPPORTED  file size out of range, nothing was read
// AA_PB_SPACE  capacity is below aa_verified_work_size, nothing was read
// AA_PB_TRANSFER  read or rewind failed
// AA_PB_DIGEST, AA_PB_STOPPED
// Any call uses up s. An s already in use is not changed by another call, but the
// photo of that call is closed.
int aa_verified_open(aa_verified_source *s, aa_photo *photo, aa_rewind rewind,
                     aa_verified_check check, void *check_ctx,
                     uint8_t *work, size_t capacity);

// Reads and verifies the first block without releasing it, so that most failures are
// found before a request is started. Does nothing more once a block was read.
// Returns AA_PB_OK or the final status, as for aa_verified_read.
int aa_verified_prime(aa_verified_source *s);

// aa_read with an aa_verified_source as context, for any n. Returns 0 once all n bytes
// are in dst. After any other result the contents of dst must be discarded, although
// only verified bytes are ever written there. Failures: AA_PB_TRANSFER, AA_PB_MODIFIED,
// AA_PB_DIGEST, AA_PB_STOPPED, and AA_PB_ARGUMENT for a NULL dst or more bytes than are
// left. All are final: the file is closed and every later call returns the same code.
// After aa_verified_close, and for a copy or an s never opened, returns AA_PB_ARGUMENT
// without changing s, unless s had already failed.
int aa_verified_read(void *s, uint8_t *dst, size_t n);

// Describes s for aa_send_request.source. out gets the name and sizes of the photo that
// was opened and borrows s, which must stay at its address. Its prime is aa_verified_prime
// and also refuses another name or size, or an s from which bytes were already released.
// Returns AA_PB_OK, or with *out zeroed: the status of a failed s, AA_PB_ARGUMENT for a
// NULL, closed, copied or already read s, AA_PB_UNSUPPORTED for an unusable name or size.
// Reads nothing. Still call aa_verified_close(s) after the send, and see s->status for why
// a source failed.
//
//   aa_verified_open(&s, ...), aa_verified_as_source(&s, &source)
//   aa_send_photo with .source = &source and no snapshot
//   aa_verified_close(&s)
int aa_verified_as_source(aa_verified_source *s, aa_photo_source *out);

// Idempotent. Ends all reading and keeps status. Returns nothing about delivery.
void aa_verified_close(aa_verified_source *s);
#endif
