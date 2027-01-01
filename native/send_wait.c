#define _POSIX_C_SOURCE 200809L
#include "send_wait.h"
#include "send_photo.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <time.h>

enum { NS_PER_MS = 1000000, NS_PER_S = 1000000000 };

uint64_t aa_send_wait_now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0) return 0;
    return (uint64_t)t.tv_sec * NS_PER_S + (uint64_t)t.tv_nsec;
}

// Rounded up: rounding down would spin through the last millisecond.
static int poll_time(uint64_t now, uint64_t deadline) {
    if (now >= deadline) return 0;
    uint64_t left = deadline - now;
    uint64_t ms = left / NS_PER_MS + (left % NS_PER_MS != 0);
    return ms > INT_MAX ? INT_MAX : (int)ms;
}

// events 0 only looks at the cancel pipe and the deadline, without sleeping.
static int look(const aa_send_wait *w, short events) {
    // poll ignores a negative descriptor, which here is only right for "none".
    if (!w || w->cancel_fd < -1 || (events && w->fd < 0)) return AA_SEND_WAIT_FAILED;
    struct pollfd p[2] = {{.fd = w->cancel_fd, .events = POLLIN},
                          {.fd = events ? w->fd : -1, .events = events}};
    for (;;) {
        uint64_t now = aa_send_wait_now();
        if (!now) return AA_SEND_WAIT_FAILED;
        int n = poll(p, 2, events ? poll_time(now, w->deadline) : 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return AA_SEND_WAIT_FAILED;
        }
        if (n && p[0].revents)
            return p[0].revents & (POLLIN | POLLHUP) ? AA_SEND_CANCELLED : AA_SEND_WAIT_FAILED;
        now = aa_send_wait_now();
        if (!now) return AA_SEND_WAIT_FAILED;
        if (now >= w->deadline) return AA_SEND_TIMEOUT;
        if (!events) return AA_SEND_GO;
        if (n) return p[1].revents & POLLNVAL ? AA_SEND_WAIT_FAILED : AA_SEND_GO;
        // Woken before the deadline, which was too far away for one poll.
    }
}

int aa_send_wait_ready(void *ctx, int writable) {
    return look(ctx, writable ? POLLOUT : POLLIN);
}

int aa_send_wait_check(void *ctx) {
    return look(ctx, 0);
}
