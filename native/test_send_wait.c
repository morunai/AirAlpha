// Offline tests with anonymous pipes only, built plain and with UBSan by
// test_send_wait.py. The module is included so that its poll and clock can be counted
// and made to fail. Otherwise both are the real ones.
#define _POSIX_C_SOURCE 200809L
#include "endpoint_tls.h"
#include "send_photo.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static struct {
    int polls, interrupted, timeout; // record. timeout is that of the last poll
    int poll_error, early;           // script: fail once, or wake that often too early
    int clocks, clock_fails_at;      // the n-th call since reset, 0 for never
} os;

static int test_poll(struct pollfd *p, nfds_t n, int timeout) {
    ++os.polls;
    os.timeout = timeout;
    if (os.poll_error) { errno = os.poll_error; os.poll_error = 0; return -1; }
    if (os.early) { --os.early; return poll(p, n, 0); }
    int r = poll(p, n, timeout);
    int error = errno;
    if (r < 0 && error == EINTR) ++os.interrupted;
    errno = error;
    return r;
}
static int test_clock(clockid_t id, struct timespec *t) {
    CHECK(id == CLOCK_MONOTONIC);
    if (++os.clocks == os.clock_fails_at) { errno = EINVAL; return -1; }
    return clock_gettime(id, t);
}
#define poll(...) test_poll(__VA_ARGS__)
#define clock_gettime test_clock
#include "send_wait.c"
#undef poll
#undef clock_gettime

static void reset(void) { os = (__typeof__(os)){0}; }
static uint64_t after(int ms) {
    uint64_t now = aa_send_wait_now();
    CHECK(now);
    return now + (uint64_t)ms * NS_PER_MS;
}
static void nap(int ms) {
    struct timespec t = {ms / 1000, ms % 1000 * (long)NS_PER_MS};
    while (nanosleep(&t, &t)) CHECK(errno == EINTR);
}
typedef struct { int r, w; } pipe_ends;
static pipe_ends new_pipe(void) {
    int fd[2];
    CHECK(!pipe(fd));
    for (int i = 0; i < 2; ++i) CHECK(!fcntl(fd[i], F_SETFL, O_NONBLOCK));
    return (pipe_ends){fd[0], fd[1]};
}
static void put(int fd) { CHECK(write(fd, "x", 1) == 1); }
static void fill(int fd) {
    static const char block[4096];
    while (write(fd, block, sizeof block) > 0) {}
    CHECK(errno == EAGAIN);
    while (write(fd, block, 1) > 0) {}
    CHECK(errno == EAGAIN);
}
static void drain(int fd) {
    char block[4096];
    while (read(fd, block, sizeof block) > 0) {}
    CHECK(errno == EAGAIN);
}

// What a second thread does to a sleeping wait.
typedef struct { enum { PUT, DRAIN, CLOSE, SIGNALS } what; int fd, ms; pthread_t target;
                 atomic_int stop; } helper;
static void *help(void *arg) {
    helper *h = arg;
    nap(h->ms);
    if (h->what == PUT) put(h->fd);
    if (h->what == DRAIN) drain(h->fd);
    if (h->what == CLOSE) CHECK(!close(h->fd));
    while (h->what == SIGNALS && !atomic_load(&h->stop)) {
        CHECK(!pthread_kill(h->target, SIGUSR1));
        nap(h->ms);
    }
    return NULL;
}
static int helped(helper *h, aa_send_wait *w, int writable, uint64_t *took) {
    pthread_t thread;
    h->target = pthread_self();
    atomic_init(&h->stop, 0);
    reset();
    uint64_t start = aa_send_wait_now();
    CHECK(!pthread_create(&thread, NULL, help, h));
    int r = aa_send_wait_ready(w, writable);
    *took = (aa_send_wait_now() - start) / NS_PER_MS;
    atomic_store(&h->stop, 1);
    CHECK(!pthread_join(thread, NULL));
    return r;
}
static void on_signal(int n) { (void)n; }

static void readiness(void) {
    pipe_ends p = new_pipe();
    aa_send_wait in = {p.r, -1, after(10000)}, out = {p.w, -1, in.deadline};
    uint64_t took;

    // As for the status of aa_endpoint_tls: writable only for WANT_WRITE.
    CHECK(aa_send_wait_ready(&out, AA_ENDPOINT_TLS_WANT_WRITE == AA_ENDPOINT_TLS_WANT_WRITE) == AA_SEND_GO);
    helper h = {.what = PUT, .fd = p.w, .ms = 50};
    CHECK(helped(&h, &in, AA_ENDPOINT_TLS_WANT_READ == AA_ENDPOINT_TLS_WANT_WRITE, &took) == AA_SEND_GO);
    CHECK(took >= 49 && took < 5000 && os.polls == 1);
    fill(p.w);
    h = (helper){.what = DRAIN, .fd = p.r, .ms = 50};
    CHECK(helped(&h, &out, 1, &took) == AA_SEND_GO);
    CHECK(took >= 49 && took < 5000 && os.polls == 1);

    // The other end is gone: go on, and let the I/O call find out.
    CHECK(!close(p.w));
    CHECK(aa_send_wait_ready(&in, 0) == AA_SEND_GO);
    pipe_ends q = new_pipe();
    fill(q.w);
    CHECK(!close(q.r));
    out.fd = q.w;
    CHECK(aa_send_wait_ready(&out, 1) == AA_SEND_GO);
    CHECK(!close(q.w) && !close(p.r));
}

static void deadlines(void) {
    pipe_ends p = new_pipe(), cancel = new_pipe();
    aa_send_wait w = {p.r, cancel.r, 0};
    for (int with_cancel = 0; with_cancel < 2; ++with_cancel) {
        w.cancel_fd = with_cancel ? cancel.r : -1;
        reset();
        clock_t cpu = clock();
        w.deadline = after(300);
        CHECK(aa_send_wait_check(&w) == AA_SEND_GO && os.timeout == 0);
        CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_TIMEOUT);
        CHECK(aa_send_wait_now() >= w.deadline);
        CHECK(aa_send_wait_now() - w.deadline < 5ull * NS_PER_S);
        CHECK(os.polls <= 3);                                // no busy loop
        CHECK(clock() - cpu < CLOCKS_PER_SEC / 10);
        CHECK(aa_send_wait_check(&w) == AA_SEND_TIMEOUT);

        // Already over: at once, and even if the descriptor is ready.
        put(p.w);
        reset();
        CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_TIMEOUT && os.polls == 1 && !os.timeout);
        w.deadline = 0;
        CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_TIMEOUT);
        CHECK(aa_send_wait_check(&w) == AA_SEND_TIMEOUT);
        drain(p.r);
    }
    // Signals all the time. A timeout that started again each time would never end.
    helper h = {.what = SIGNALS, .ms = 10};
    uint64_t took;
    w.deadline = after(300);
    CHECK(helped(&h, &w, 0, &took) == AA_SEND_TIMEOUT);
    CHECK(aa_send_wait_now() >= w.deadline && took < 5000);
    CHECK(os.interrupted >= 2 && os.polls <= os.interrupted + 2);

    // Too far for one poll. Waking early must neither end it nor shorten it.
    put(p.w);
    reset();
    w.deadline = UINT64_MAX;
    CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_GO && os.timeout == INT_MAX);
    drain(p.r);
    reset();
    os.early = 3;
    w.deadline = after(100);
    CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_TIMEOUT && os.polls >= 4);
    CHECK(aa_send_wait_now() >= w.deadline);

    // Rounded up, so never 0 before the deadline.
    CHECK(poll_time(5, 5) == 0 && poll_time(6, 5) == 0 && poll_time(5, 6) == 1);
    CHECK(poll_time(0, NS_PER_MS) == 1 && poll_time(0, NS_PER_MS + 1) == 2);
    CHECK(poll_time(0, (uint64_t)INT_MAX * NS_PER_MS) == INT_MAX);
    CHECK(poll_time(0, (uint64_t)INT_MAX * NS_PER_MS + 1) == INT_MAX);
    CHECK(!close(p.r) && !close(p.w) && !close(cancel.r) && !close(cancel.w));
}

static void cancelling(void) {
    pipe_ends p = new_pipe();
    uint64_t took;
    for (int closing = 0; closing < 2; ++closing) {
        pipe_ends c = new_pipe();
        aa_send_wait w = {p.r, c.r, after(10000)};
        CHECK(aa_send_wait_check(&w) == AA_SEND_GO);
        helper h = {.what = closing ? CLOSE : PUT, .fd = c.w, .ms = 50};
        CHECK(helped(&h, &w, 0, &took) == AA_SEND_CANCELLED);
        CHECK(took >= 49 && took < 5000 && os.polls == 1);
        // It stays cancelled, also when ready and after the deadline.
        put(p.w);
        for (int i = 0; i < 3; ++i) {
            CHECK(aa_send_wait_check(&w) == AA_SEND_CANCELLED);
            CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_CANCELLED);
            w.deadline = 1;
        }
        drain(p.r);
        // The byte is still there, and the flags are as they were.
        char byte[2];
        CHECK(read(c.r, byte, 2) == !closing);
        CHECK(fcntl(c.r, F_GETFL) & O_NONBLOCK && fcntl(p.r, F_GETFL) & O_NONBLOCK);
        CHECK(!close(c.r) && (closing || !close(c.w)));
    }
    CHECK(!close(p.r) && !close(p.w));
}

static void failures(void) {
    pipe_ends p = new_pipe(), c = new_pipe();
    put(p.w);
    const aa_send_wait good = {p.r, c.r, after(10000)};
    aa_send_wait w = good;
    CHECK(aa_send_wait_ready(NULL, 0) == AA_SEND_WAIT_FAILED);
    CHECK(aa_send_wait_check(NULL) == AA_SEND_WAIT_FAILED);
    w.fd = -1;
    CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_WAIT_FAILED);
    CHECK(aa_send_wait_check(&w) == AA_SEND_GO); // does not look at fd
    w = good; w.cancel_fd = -2;
    CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_WAIT_FAILED);
    CHECK(aa_send_wait_check(&w) == AA_SEND_WAIT_FAILED);

    pipe_ends closed = new_pipe();
    CHECK(!close(closed.r) && !close(closed.w));
    w = good; w.fd = closed.r;
    CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_WAIT_FAILED);
    w = good; w.cancel_fd = closed.r;
    CHECK(aa_send_wait_ready(&w, 0) == AA_SEND_WAIT_FAILED);
    CHECK(aa_send_wait_check(&w) == AA_SEND_WAIT_FAILED);

    w = good;
    for (int check = 0; check < 2; ++check) {
        reset(); os.poll_error = EINVAL;
        CHECK((check ? aa_send_wait_check(&w) : aa_send_wait_ready(&w, 0)) == AA_SEND_WAIT_FAILED);
        reset(); os.poll_error = EINTR;
        CHECK((check ? aa_send_wait_check(&w) : aa_send_wait_ready(&w, 0)) == AA_SEND_GO);
        CHECK(os.polls == 2);
        for (int at = 1; at <= 2; ++at) {
            reset(); os.clock_fails_at = at;
            CHECK((check ? aa_send_wait_check(&w) : aa_send_wait_ready(&w, 0)) == AA_SEND_WAIT_FAILED);
        }
    }
    reset(); os.clock_fails_at = 1;
    CHECK(aa_send_wait_now() == 0);
    // Borrowed only: all still open.
    CHECK(!close(p.r) && !close(p.w) && !close(c.r) && !close(c.w));
}

int main(void) {
    struct sigaction s = {.sa_handler = on_signal}; // no SA_RESTART
    CHECK(!sigemptyset(&s.sa_mask) && !sigaction(SIGUSR1, &s, NULL));
    CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
    aa_send_wait w = {-1, -1, 0};
    aa_send_request req = {.wait = aa_send_wait_ready, .check = aa_send_wait_check, .ctx = &w};
    CHECK(req.check(req.ctx) == AA_SEND_TIMEOUT && req.wait(req.ctx, 1) == AA_SEND_WAIT_FAILED);
    readiness();
    deadlines();
    cancelling();
    failures();
    puts("PASS");
}
