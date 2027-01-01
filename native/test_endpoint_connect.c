// Offline unit tests, built plain and with UBSan by test_endpoint_connect.py. Every
// system call of endpoint_connect.c is replaced below at compile time, and the runner
// checks that the binary imports none of the real ones.
#include "endpoint_connect.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
enum { NOW = 1000, END = 2000, PORT = 8770 };
static const aa_link LINK = {7, 3};

static struct {
    int fd, socket_error, getfl_error, setfl_error, setfd_error, connect_error; // script
    int option_error, so_error, peer_error;
    size_t flip_at; uint8_t flip;       // changes one byte of the reported peer
    socklen_t peer_size;                // reported instead of the real size if peer_sized
    int peer_sized;
    int sockets, connects, options, names, closes, flags, fd_flags;             // record
    struct sockaddr_in6 to;
} os;

static int result(int error) { if (error) errno = error; return error ? -1 : 0; }
static int fake_socket(int family, int type, int protocol) {
    CHECK(family == AF_INET6 && type == SOCK_STREAM && protocol == IPPROTO_TCP);
    ++os.sockets;
    return os.socket_error ? result(os.socket_error) : os.fd;
}
static int set_flags(int fd, int command, int value) {
    CHECK(fd == os.fd && !os.closes && !os.connects);
    if (command == F_GETFL) return os.getfl_error ? result(os.getfl_error) : O_RDWR;
    if (command == F_SETFL) { os.flags = value; return result(os.setfl_error); }
    CHECK(command == F_SETFD);
    os.fd_flags = value;
    return result(os.setfd_error);
}
static int fake_fcntl2(int fd, int command) { return set_flags(fd, command, 0); }
static int fake_connect(int fd, const struct sockaddr *to, socklen_t size) {
    CHECK(fd == os.fd && !os.closes && size == sizeof os.to);
    CHECK(os.flags == (O_RDWR | O_NONBLOCK) && os.fd_flags == FD_CLOEXEC);
    memcpy(&os.to, to, sizeof os.to);
    ++os.connects;
    return result(os.connect_error);
}
static int fake_getsockopt(int fd, int level, int name, void *value, socklen_t *size) {
    CHECK(fd == os.fd && !os.closes && os.connects == 1);
    CHECK(level == SOL_SOCKET && name == SO_ERROR && *size == sizeof(int));
    ++os.options;
    memcpy(value, &os.so_error, sizeof(int));
    return result(os.option_error);
}
static int fake_getpeername(int fd, struct sockaddr *peer, socklen_t *size) {
    CHECK(fd == os.fd && !os.closes && *size == sizeof os.to);
    ++os.names;
    struct sockaddr_in6 from = os.to;
    ((uint8_t *)&from)[os.flip_at] ^= os.flip;
    memcpy(peer, &from, sizeof from);
    if (os.peer_sized) *size = os.peer_size;
    return result(os.peer_error);
}
// Fails after closing, as an interrupted close may. Must not be repeated or reported.
static int fake_close(int fd) { CHECK(fd == os.fd && !os.closes); ++os.closes; return result(EINTR); }

#define socket fake_socket
#define PICK(a, b, c, name, ...) name
#define fcntl(...) PICK(__VA_ARGS__, set_flags, fake_fcntl2, 0)(__VA_ARGS__)
#define connect fake_connect
#define getsockopt fake_getsockopt
#define getpeername fake_getpeername
#define close fake_close
#include "endpoint_connect.c"

static aa_peers T;
static aa_endpoint E;
static aa_connect C;

static aa_peers table(void) {
    aa_peers t = {.count = 2};
    for (size_t i = 0; i < 2; ++i) {
        aa_peer *p = &t.peer[i];
        p->instance[0] = 1; p->instance[1] = (uint8_t)('a' + i);
        memcpy(p->host, "\x02hx\x05local", 10);
        p->host[2] = (uint8_t)('a' + i);
        p->port = PORT; p->has_ipv6 = 1;
        for (size_t j = 0; j < 16; ++j) p->ipv6[j] = (uint8_t)(j * 16 + i);
        p->ipv6[0] = 0xfe; p->ipv6[1] = 0x80;
    }
    return t;
}
static void reset(void) {
    memset(&os, 0, sizeof os);
    os.fd = 5;
    os.connect_error = EINPROGRESS;
    memset(&C, 0, sizeof C);
    T = table();
    CHECK(!aa_endpoint_select(&E, &T, 1, LINK, NOW, END));
}
static int start(void) { return aa_connect_start(&C, &E, &T, LINK, NOW); }
static void pending(void) {
    reset();
    CHECK(start() == AA_CONNECT_PENDING && C.status == AA_CONNECT_PENDING && C.fd == os.fd);
}
static int step(const aa_peers *t, aa_link link, uint64_t now, int ready) {
    int fd = 99, status = aa_connect_step(&C, t, link, now, ready, &fd);
    CHECK(fd == (status == AA_CONNECT_CONNECTED ? os.fd : -1));
    return status;
}
// The attempt is over: closes as given, one connect at most, and nothing revives it.
static void over(int status, int error, int closes) {
    CHECK(C.status == status && C.error == error && C.fd == -1 && !C.endpoint);
    CHECK(os.closes == closes);
    int sockets = os.sockets, connects = os.connects, options = os.options;
    os.so_error = os.peer_error = 0;
    CHECK(step(&T, LINK, NOW, 1) == (status < 0 ? status : AA_ENDPOINT_ARGUMENT));
    CHECK(start() == AA_ENDPOINT_ARGUMENT);
    aa_connect_cancel(&C);
    CHECK(C.status == status && os.closes == closes && connects <= 1);
    CHECK(os.sockets == sockets && os.connects == connects && os.options == options);
}

static void test_connects(void) {
    static const int results[] = {EINPROGRESS, EINTR, 0}, fds[] = {5, 0};
    for (size_t i = 0; i < 3; ++i) for (size_t k = 0; k < 2; ++k) {
        reset();
        os.connect_error = results[i]; os.fd = fds[k];
        CHECK(start() == AA_CONNECT_PENDING);
        CHECK(os.to.sin6_family == AF_INET6 && os.to.sin6_port == htons(PORT));
        CHECK(os.to.sin6_scope_id == LINK.scope_id && !os.to.sin6_flowinfo);
        CHECK(!memcmp(&os.to.sin6_addr, T.peer[1].ipv6, 16));
        CHECK(step(&T, LINK, NOW+1, 0) == AA_CONNECT_PENDING && !os.options && !os.names);
        os.peer_error = ENOTCONN; // ready given too early
        CHECK(step(&T, LINK, NOW+2, 1) == AA_CONNECT_PENDING && os.options == 1);
        os.peer_error = 0;
        CHECK(step(&T, LINK, END-1, 1) == AA_CONNECT_CONNECTED && os.options == 2);
        over(AA_CONNECT_CONNECTED, 0, 0);
    }
}
static void test_start_fails(void) {
    int *const script[] = {&os.socket_error, &os.getfl_error, &os.setfl_error,
                           &os.setfd_error, &os.connect_error};
    for (size_t i = 0; i < 5; ++i) {
        reset();
        *script[i] = ENETUNREACH;
        CHECK(start() == AA_CONNECT_SYSTEM && os.connects == (i == 4));
        over(AA_CONNECT_SYSTEM, ENETUNREACH, i != 0);
    }
}
static void test_step_fails(void) {
    int *const script[] = {&os.so_error, &os.option_error, &os.peer_error};
    for (size_t i = 0; i < 3; ++i) {
        pending();
        *script[i] = ECONNREFUSED;
        CHECK(step(&T, LINK, NOW, 1) == AA_CONNECT_SYSTEM);
        over(AA_CONNECT_SYSTEM, ECONNREFUSED, 1);
    }
}
// Each change is refused before a socket exists, and later closes it without asking
// for the result, whether or not the socket is ready.
static void test_invalidated(void) {
    aa_peers gone = table(), moved = table(), twice = table();
    gone.count = 1;
    moved.peer[1].port++;
    twice.peer[0] = twice.peer[1];
    const struct { const aa_peers *t; aa_link link; uint64_t now; int want; } cases[] = {
        {&T, LINK, END, AA_ENDPOINT_EXPIRED}, {&T, LINK, UINT64_MAX, AA_ENDPOINT_EXPIRED},
        {&T, {8, 3}, NOW, AA_ENDPOINT_LINK}, {&T, {7, 4}, NOW, AA_ENDPOINT_LINK},
        {&T, LINK, NOW-1, AA_ENDPOINT_ARGUMENT}, {NULL, LINK, NOW, AA_ENDPOINT_ARGUMENT},
        {&gone, LINK, NOW, AA_ENDPOINT_GONE}, {&moved, LINK, NOW, AA_ENDPOINT_CHANGED},
        {&twice, LINK, NOW, AA_ENDPOINT_AMBIGUOUS}};
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        reset();
        CHECK(aa_connect_start(&C, &E, cases[i].t, cases[i].link, cases[i].now) == cases[i].want);
        CHECK(!os.sockets);
        over(cases[i].want, 0, 0);
        for (int ready = 0; ready < 2; ++ready) {
            pending();
            CHECK(step(cases[i].t, cases[i].link, cases[i].now, ready) == cases[i].want);
            CHECK(!os.options && !os.names);
            over(cases[i].want, 0, 1);
        }
    }
}
// A new selection in the same aa_endpoint is valid, but not for the old socket.
static void test_reselected(void) {
    const aa_link next = {7, 4}, other = {8, 3};
    const struct { size_t index; aa_link link; uint64_t end; int want; } cases[] = {
        {0, LINK, END, AA_ENDPOINT_CHANGED}, {1, LINK, END+1, AA_ENDPOINT_CHANGED},
        {1, next, END, AA_ENDPOINT_LINK}, {1, other, END, AA_ENDPOINT_LINK}};
    for (size_t i = 0; i < 4; ++i) {
        pending();
        CHECK(!aa_endpoint_select(&E, &T, cases[i].index, cases[i].link, NOW, cases[i].end));
        CHECK(step(&T, cases[i].link, NOW, 1) == cases[i].want && !os.options);
        over(cases[i].want, 0, 1);
    }
}
// As above, with address, port, link and deadline all equal: only a name tells.
static void test_renamed(void) {
    for (int i = 0; i < 6; ++i) for (int ready = 0; ready < 2; ++ready) {
        pending();
        aa_peer *p = &T.peer[1];
        size_t index = 1;
        if (i == 0) { // another row, instance and host
            memcpy(T.peer[0].ipv6, p->ipv6, 16);
            index = 0;
        } else if (i == 1) { // another instance on the same host
            memcpy(T.peer[0].ipv6, p->ipv6, 16);
            memcpy(T.peer[0].host, p->host, sizeof p->host);
            index = 0;
        } else if (i == 2) { p->instance[0] = 2; p->instance[2] = 'x'; } // longer
        else if (i == 3) p->host[1] = 'x';                               // first label
        else if (i == 4) p->host[8] = 'x';                               // last label
        else memcpy(p->host + 9, "\x01x", 3);                            // one more label
        CHECK(!aa_endpoint_select(&E, &T, index, LINK, NOW, END));
        CHECK(step(&T, LINK, NOW, ready) == AA_ENDPOINT_CHANGED);
        CHECK(!os.options && !os.names);
        over(AA_ENDPOINT_CHANGED, 0, 1);
    }
    // A shorter host, so that the old name has more labels than the new one. A zero
    // byte inside a label does not end a name.
    for (int i = 0; i < 2; ++i) {
        reset();
        if (i) T.peer[1].host[1] = 0; else memcpy(T.peer[1].host + 9, "\x01x", 3);
        CHECK(!aa_endpoint_select(&E, &T, 1, LINK, NOW, END));
        CHECK(start() == AA_CONNECT_PENDING);
        if (i) T.peer[1].host[2] = 'x'; else T.peer[1].host[9] = 0;
        CHECK(!aa_endpoint_select(&E, &T, 1, LINK, NOW, END));
        CHECK(step(&T, LINK, NOW, 1) == AA_ENDPOINT_CHANGED);
        over(AA_ENDPOINT_CHANGED, 0, 1);
    }
}
// The same peer keeps its socket at any index, in any ASCII case, selected again or not.
static void test_same_peer(void) {
    for (int i = 0; i < 4; ++i) for (int again = 0; again < 2; ++again) {
        pending();
        size_t index = 1;
        if (i == 1) { T.peer[0] = T.peer[1]; T.count = 1; index = 0; } // row 0 withdrawn
        if (i == 2) { aa_peer p = T.peer[1]; T.peer[1] = T.peer[0]; T.peer[0] = p; index = 0; }
        if (i == 3) {
            T.peer[1].instance[1] = 'B'; T.peer[1].host[2] = 'B'; T.peer[1].host[8] = 'L';
            T.peer[1].host[20] = 'x';    // after the root
            T.peer[1].instance[20] = 'x'; // after the label
        }
        if (again) CHECK(!aa_endpoint_select(&E, &T, index, LINK, NOW, END));
        CHECK(step(&T, LINK, NOW, 0) == AA_CONNECT_PENDING);
        CHECK(step(&T, LINK, NOW, 1) == AA_CONNECT_CONNECTED);
        over(AA_CONNECT_CONNECTED, 0, 0);
    }
}
static void wrong_peer(void) {
    CHECK(step(&T, LINK, NOW, 1) == AA_CONNECT_PEER && os.names == 1);
    over(AA_CONNECT_PEER, 0, 1);
}
// Every byte of the family, port, address and scope counts, and so does the length.
static void test_wrong_peer(void) {
#define FIELD(name) {offsetof(struct sockaddr_in6, name), sizeof os.to.name}
    static const struct { size_t at, size; } fields[] = {
        FIELD(sin6_family), FIELD(sin6_port), FIELD(sin6_addr), FIELD(sin6_scope_id)};
    for (size_t i = 0; i < 4; ++i) for (size_t k = 0; k < fields[i].size; ++k) {
        pending();
        os.flip_at = fields[i].at + k; os.flip = 1;
        wrong_peer();
    }
    static const socklen_t sizes[] = {0, sizeof(struct sockaddr_in), sizeof os.to - 1,
                                      sizeof os.to + 1, sizeof(struct sockaddr_storage)};
    for (size_t i = 0; i < 5; ++i) {
        pending();
        os.peer_sized = 1; os.peer_size = sizes[i];
        wrong_peer();
    }
}
static void test_cancel_arguments(void) {
    int fd = 99;
    pending();
    aa_connect_cancel(&C);
    over(AA_CONNECT_CANCELLED, 0, 1);

    pending(); // a second start leaves the first attempt alone
    CHECK(start() == AA_ENDPOINT_ARGUMENT && C.status == AA_CONNECT_PENDING);
    CHECK(os.sockets == 1 && os.connects == 1 && !os.closes);
    CHECK(aa_connect_step(&C, &T, LINK, NOW, 1, NULL) == AA_ENDPOINT_ARGUMENT);
    over(AA_ENDPOINT_ARGUMENT, 0, 1);

    reset(); // a zeroed attempt owns no socket, not even 0
    os.fd = 0;
    aa_connect_cancel(&C);
    aa_connect_cancel(NULL);
    CHECK(step(&T, LINK, NOW, 1) == AA_ENDPOINT_ARGUMENT && !os.closes);
    CHECK(aa_connect_step(NULL, &T, LINK, NOW, 1, &fd) == AA_ENDPOINT_ARGUMENT && fd == -1);
    CHECK(aa_connect_start(NULL, &E, &T, LINK, NOW) == AA_ENDPOINT_ARGUMENT);
    CHECK(aa_connect_start(&C, NULL, &T, LINK, NOW) == AA_ENDPOINT_ARGUMENT && !os.sockets);
    over(AA_ENDPOINT_ARGUMENT, 0, 0);
    reset();
    E = (aa_endpoint){0}; // never selected
    CHECK(start() == AA_ENDPOINT_ARGUMENT && !os.sockets);
}

int main(void) {
    test_connects(); test_start_fails(); test_step_fails(); test_invalidated();
    test_reselected(); test_renamed(); test_same_peer(); test_wrong_peer();
    test_cancel_arguments();
    puts("PASS endpoint_connect: connects start step invalidated reselected "
         "renamed same peer wrong peer cancel arguments");
}
