#ifndef AIRALPHA_SEND_WAIT_H
#define AIRALPHA_SEND_WAIT_H
#include <stdint.h>

// The wait and check callbacks of aa_send_request, see send_photo.h, for one socket, one
// absolute deadline and one optional cancel pipe. Uses only poll and CLOCK_MONOTONIC.
// Allocates nothing and never reads, writes, closes or changes a descriptor.
//
//   aa_send_wait w = {.fd = fd, .cancel_fd = -1, .deadline = e->deadline};
//   req.wait = aa_send_wait_ready; req.check = aa_send_wait_check; req.ctx = &w;
//
// aa_send_confirm gets the same ctx. If it needs more, make w the first member of a
// larger struct and pass that. confirm must end at the same deadline by itself.
//
// For aa_endpoint_tls give aa_send_wait_now() as now and use the same unit for
// e->deadline. Set fd to t->fd after each start or step that returned WANT_*, then
// call aa_send_wait_ready(&w, status == AA_ENDPOINT_TLS_WANT_WRITE):
//   AA_SEND_GO         aa_endpoint_tls_step with ready = 1, also for a socket error
//   AA_SEND_TIMEOUT    the same with ready = 0
//   anything else      aa_endpoint_tls_cancel
// This does not notice a changed link or peer table. To look at those in between, give a
// copy of w an earlier deadline. Its TIMEOUT then means a step with ready = 0.

// Everything is borrowed, and must stay open and unchanged during a call. Set all three:
// 0 is a valid descriptor, so a zeroed struct does not mean "no cancel pipe".
typedef struct {
    int fd;            // the non-blocking socket
    int cancel_fd;     // read end of a pipe, or -1 for none. Cancelled for good as soon as
                       // it is readable or its last write end is closed. The byte is never
                       // read, so use a new pipe for each attempt
    uint64_t deadline; // in the time of aa_send_wait_now
} aa_send_wait;

// Nanoseconds of CLOCK_MONOTONIC, which may stand still while the system sleeps.
// 0 if the clock failed, so that a deadline derived from it has already passed.
uint64_t aa_send_wait_now(void);

// Both take an aa_send_wait and return an aa_send_stop. A cancel comes before the
// deadline, and both before readiness. now >= deadline is AA_SEND_TIMEOUT, never early
// and at most about 1 ms late plus scheduling. AA_SEND_WAIT_FAILED is a NULL ctx, a bad
// descriptor, or a failed clock or poll.

// Sleeps until fd is writable, or readable if writable is 0. An error or hangup on fd is
// AA_SEND_GO too: the next I/O call reports it. Signals do not extend the deadline.
int aa_send_wait_ready(void *ctx, int writable);

// Never sleeps and does not look at fd. At most two or three cheap system calls.
int aa_send_wait_check(void *ctx);
#endif
