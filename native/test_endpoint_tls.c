// Offline unit tests, built plain and with UBSan by test_endpoint_tls.py. Every system
// call of endpoint_connect.c and endpoint_tls.c is replaced below at compile time, and
// aa_tls_client_* are fakes: tls_client.c and OpenSSL are not linked. The runner checks
// the imports. This tests the joining code only, not TLS.
#include "endpoint_tls.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
enum { NOW = 1000, END = 2000, PORT = 8770 };
static const aa_link LINK = {7, 3};
static const char TRUSTED[] = "configured.example", PEM[] = "configured anchors";

static struct {
    int fd, socket_error, connect_error, so_error, peer_error, wrong_peer, no_ssl; // script
    aa_tls_client_status tls;
    int sockets, connects, options, closes, news, handshakes, frees;               // record
    struct sockaddr_in6 to;
} os;
static char object; // its address stands for the SSL, which is never looked into
#define FAKE_SSL ((SSL *)(void *)&object)

static int result(int error) { if (error) errno = error; return error ? -1 : 0; }
static int fake_socket(int family, int type, int protocol) {
    CHECK(family == AF_INET6 && type == SOCK_STREAM && protocol == IPPROTO_TCP);
    ++os.sockets;
    return os.socket_error ? result(os.socket_error) : os.fd;
}
static int fake_fcntl(int fd) { CHECK(fd == os.fd && !os.closes); return 0; }
static int fake_connect(int fd, const struct sockaddr *to, socklen_t size) {
    CHECK(fd == os.fd && !os.closes && size == sizeof os.to);
    memcpy(&os.to, to, sizeof os.to);
    ++os.connects;
    return result(os.connect_error);
}
static int fake_getsockopt(int fd, int level, int name, void *value, socklen_t *size) {
    CHECK(fd == os.fd && !os.closes && level == SOL_SOCKET && name == SO_ERROR);
    CHECK(*size == sizeof(int));
    ++os.options;
    memcpy(value, &os.so_error, sizeof(int));
    return 0;
}
static int fake_getpeername(int fd, struct sockaddr *peer, socklen_t *size) {
    CHECK(fd == os.fd && !os.closes && *size == sizeof os.to);
    struct sockaddr_in6 from = os.to;
    if (os.wrong_peer) ++from.sin6_scope_id;
    memcpy(peer, &from, sizeof from);
    return result(os.peer_error);
}
// Any SSL must be gone first. Fails after closing, as an interrupted close may.
static int fake_close(int fd) {
    CHECK(fd == os.fd && !os.closes && os.frees == (os.news && !os.no_ssl));
    ++os.closes;
    return result(EINTR);
}

SSL *aa_tls_client_new(int fd, const char *peer, const char *pem, size_t pem_size) {
    CHECK(fd == os.fd && !os.closes && !os.news);
    // Exactly the configuration, nothing discovered.
    CHECK(peer == TRUSTED && pem == PEM && pem_size == sizeof PEM - 1);
    ++os.news;
    return os.no_ssl ? NULL : FAKE_SSL;
}
aa_tls_client_status aa_tls_client_handshake(SSL *ssl) {
    CHECK(ssl == FAKE_SSL && !os.frees && !os.closes);
    ++os.handshakes;
    return os.tls;
}
void aa_tls_client_free(SSL *ssl) {
    if (!ssl) return;
    CHECK(ssl == FAKE_SSL && !os.frees && !os.closes);
    ++os.frees;
}

#define socket fake_socket
#define fcntl(fd, ...) fake_fcntl(fd)
#define connect fake_connect
#define getsockopt fake_getsockopt
#define getpeername fake_getpeername
#define close fake_close
#include "endpoint_connect.c"
#include "endpoint_tls.c"

static aa_peers T;
static aa_endpoint E;
static aa_endpoint_tls C;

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
    os.tls = AA_TLS_CLIENT_WANT_READ;
    memset(&C, 0, sizeof C);
    T = table();
    CHECK(!aa_endpoint_select(&E, &T, 1, LINK, NOW, END));
}
static int start(void) {
    return aa_endpoint_tls_start(&C, &E, &T, LINK, NOW, TRUSTED, PEM, sizeof PEM - 1);
}
static int step(const aa_peers *t, aa_link link, uint64_t now, int ready) {
    aa_endpoint_tls_connection out = {FAKE_SSL, 99};
    int status = aa_endpoint_tls_step(&C, t, link, now, ready, &out);
    int given = status == AA_ENDPOINT_TLS_READY;
    CHECK(out.ssl == (given ? FAKE_SSL : NULL) && out.fd == (given ? os.fd : -1));
    CHECK(C.status == status || C.status == AA_ENDPOINT_TLS_READY || !C.status);
    return status;
}
// phase 0: connecting. 1: connected, nothing sent. 2: in the handshake.
static void reach(int phase) {
    reset();
    CHECK(start() == AA_ENDPOINT_TLS_WANT_WRITE && C.fd == os.fd);
    if (phase > 0) {
        CHECK(step(&T, LINK, NOW, 1) == AA_ENDPOINT_TLS_WANT_WRITE);
        CHECK(C.fd == os.fd && os.news == 1 && !os.handshakes);
    }
    if (phase > 1) CHECK(step(&T, LINK, NOW, 1) == AA_ENDPOINT_TLS_WANT_READ && os.handshakes == 1);
}
// The attempt is over, each resource was released once, and nothing revives it.
static void over(int status, int error, int frees, int closes) {
    CHECK(C.status == status && C.error == error && C.fd == -1);
    CHECK(!C.ssl && !C.endpoint && !C.trusted_peer && !C.pem);
    CHECK(os.frees == frees && os.closes == closes);
    int again = status < 0 ? status : AA_ENDPOINT_ARGUMENT;
    os.so_error = os.peer_error = os.socket_error = os.wrong_peer = os.no_ssl = 0;
    os.tls = AA_TLS_CLIENT_READY;
    int sockets = os.sockets, connects = os.connects, options = os.options;
    int news = os.news, handshakes = os.handshakes;
    aa_peers t = table();
    CHECK(!aa_endpoint_select(&E, &t, 1, LINK, NOW, END));
    for (int ready = 0; ready < 2; ++ready) CHECK(step(&t, LINK, NOW, ready) == again);
    CHECK(aa_endpoint_tls_step(&C, &t, LINK, NOW, 1, NULL) == again);
    CHECK(start() == AA_ENDPOINT_ARGUMENT);
    aa_endpoint_tls_cancel(&C);
    CHECK(C.status == status && os.frees == frees && os.closes == closes);
    CHECK(os.sockets == sockets && os.connects == connects && connects <= 1);
    CHECK(os.options == options && os.news == news && os.handshakes == handshakes);
}
static void ended(int phase, int got, int want) {
    CHECK(got == want);
    CHECK(os.news == (phase > 0) && os.handshakes == (phase > 1)); // no further I/O
    over(want, 0, phase > 0, 1);
}

static void test_success(void) {
    static const int fds[] = {5, 0};
    for (size_t i = 0; i < 2; ++i) {
        reset();
        os.fd = fds[i];
        CHECK(start() == AA_ENDPOINT_TLS_WANT_WRITE && C.fd == os.fd);
        CHECK(!memcmp(&os.to.sin6_addr, T.peer[1].ipv6, 16));
        CHECK(os.to.sin6_port == htons(PORT) && os.to.sin6_scope_id == LINK.scope_id);
        CHECK(step(&T, LINK, NOW, 0) == AA_ENDPOINT_TLS_WANT_WRITE && !os.options);
        os.peer_error = ENOTCONN; // ready given too early
        CHECK(step(&T, LINK, NOW, 1) == AA_ENDPOINT_TLS_WANT_WRITE && !os.news);
        os.peer_error = 0;
        CHECK(step(&T, LINK, NOW+1, 1) == AA_ENDPOINT_TLS_WANT_WRITE && os.news == 1);
        CHECK(step(&T, LINK, NOW+2, 0) == AA_ENDPOINT_TLS_WANT_WRITE && !os.handshakes);
        CHECK(step(&T, LINK, NOW+2, 1) == AA_ENDPOINT_TLS_WANT_READ && os.handshakes == 1);
        CHECK(step(&T, LINK, NOW+3, 0) == AA_ENDPOINT_TLS_WANT_READ && os.handshakes == 1);
        os.tls = AA_TLS_CLIENT_WANT_WRITE;
        CHECK(step(&T, LINK, NOW+4, 1) == AA_ENDPOINT_TLS_WANT_WRITE && C.fd == os.fd);
        os.tls = AA_TLS_CLIENT_READY;
        CHECK(step(&T, LINK, END-1, 0) == AA_ENDPOINT_TLS_WANT_WRITE);
        CHECK(step(&T, LINK, END-1, 1) == AA_ENDPOINT_TLS_READY && os.handshakes == 3);
        over(AA_ENDPOINT_TLS_READY, 0, 0, 0); // both belong to the caller
        CHECK(os.sockets == 1 && os.connects == 1 && os.news == 1);
    }
}

static void test_start_failures(void) {
    for (int i = 0; i < 5; ++i) {
        reset();
        CHECK(aa_endpoint_tls_start(&C, &E, &T, LINK, NOW, i == 0 ? NULL : i == 1 ? "" : TRUSTED,
                                    i == 2 ? NULL : PEM, i == 3 ? 0 : sizeof PEM - 1) ==
              (i < 4 ? AA_ENDPOINT_ARGUMENT : AA_ENDPOINT_TLS_WANT_WRITE));
        if (i < 4) { CHECK(!os.sockets); over(AA_ENDPOINT_ARGUMENT, 0, 0, 0); }
    }
    CHECK(aa_endpoint_tls_start(NULL, &E, &T, LINK, NOW, TRUSTED, PEM, 1) == AA_ENDPOINT_ARGUMENT);
    reset();
    CHECK(aa_endpoint_tls_start(&C, &E, &T, LINK, END, TRUSTED, PEM, 1) == AA_ENDPOINT_EXPIRED);
    over(AA_ENDPOINT_EXPIRED, 0, 0, 0);
    reset(); os.socket_error = EMFILE;
    CHECK(start() == AA_CONNECT_SYSTEM); over(AA_CONNECT_SYSTEM, EMFILE, 0, 0);
    reset(); os.connect_error = ENETDOWN;
    CHECK(start() == AA_CONNECT_SYSTEM); over(AA_CONNECT_SYSTEM, ENETDOWN, 0, 1);
    // Starting again must not disturb a pending attempt.
    for (int phase = 0; phase < 3; ++phase) {
        reach(phase);
        CHECK(start() == AA_ENDPOINT_ARGUMENT && C.fd == os.fd && !os.closes && os.sockets == 1);
        aa_endpoint_tls_cancel(&C);
        ended(phase, C.status, AA_CONNECT_CANCELLED);
    }
}

static void test_io_failures(void) {
    reach(0); os.so_error = ECONNREFUSED;
    CHECK(step(&T, LINK, NOW, 1) == AA_CONNECT_SYSTEM && !os.news);
    over(AA_CONNECT_SYSTEM, ECONNREFUSED, 0, 1);
    reach(0); os.wrong_peer = 1;
    CHECK(step(&T, LINK, NOW, 1) == AA_CONNECT_PEER && !os.news);
    over(AA_CONNECT_PEER, 0, 0, 1);
    reach(0); os.no_ssl = 1;
    CHECK(step(&T, LINK, NOW, 1) == AA_ENDPOINT_TLS_SETUP && os.news == 1 && !os.handshakes);
    over(AA_ENDPOINT_TLS_SETUP, 0, 0, 1);
    for (int phase = 1; phase < 3; ++phase) for (int i = 0; i < 2; ++i) {
        reach(phase);
        os.tls = i ? (aa_tls_client_status)4 : AA_TLS_CLIENT_FAILED; // 4 is unknown
        CHECK(step(&T, LINK, NOW, 1) == AA_ENDPOINT_TLS_FAILED && os.handshakes == phase);
        over(AA_ENDPOINT_TLS_FAILED, 0, 1, 1);
    }
}

// In each phase, with and without readiness, and with a handshake that would succeed.
static void test_revalidation(void) {
    for (int phase = 0; phase < 3; ++phase) for (int ready = 0; ready < 2; ++ready) {
#define TRY(want, table_, link_, now_) do { os.tls = AA_TLS_CLIENT_READY; \
        ended(phase, step(table_, link_, now_, ready), want); } while (0)
        aa_link scope = {8, 3}, generation = {7, 4};
        reach(phase); TRY(AA_ENDPOINT_EXPIRED, &T, LINK, END);
        reach(phase); TRY(AA_ENDPOINT_ARGUMENT, &T, LINK, NOW-1);
        reach(phase); TRY(AA_ENDPOINT_ARGUMENT, NULL, LINK, NOW);
        reach(phase); TRY(AA_ENDPOINT_LINK, &T, scope, NOW);
        reach(phase); TRY(AA_ENDPOINT_LINK, &T, generation, NOW);
        reach(phase); T.count = 1; TRY(AA_ENDPOINT_GONE, &T, LINK, NOW);
        reach(phase); T.peer[0] = T.peer[1]; TRY(AA_ENDPOINT_AMBIGUOUS, &T, LINK, NOW);
        reach(phase); ++T.peer[1].port; TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        reach(phase); ++T.peer[1].ipv6[15]; TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        reach(phase); T.peer[1].has_ipv6 = 0; TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        reach(phase); ++T.peer[1].host[2]; TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);

        // Something else selected into the same endpoint, valid by itself.
#define SELECT(index, link_, end) CHECK(!aa_endpoint_select(&E, &T, index, link_, NOW, end))
        reach(phase); SELECT(0, LINK, END); TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        reach(phase); SELECT(1, LINK, END+1); TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        reach(phase); SELECT(1, LINK, END-1); TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        reach(phase); SELECT(1, scope, END); TRY(AA_ENDPOINT_LINK, &T, scope, NOW);
        reach(phase); SELECT(1, generation, END); TRY(AA_ENDPOINT_LINK, &T, generation, NOW);
        // Another instance, then another host, at the same address and port.
        reach(phase); T.peer[0] = T.peer[1]; T.peer[0].instance[1] = 'z';
        SELECT(0, LINK, END); TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        reach(phase); ++T.peer[1].host[2];
        SELECT(1, LINK, END); TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        reach(phase); ++T.peer[1].ipv6[15];
        SELECT(1, LINK, END); TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        reach(phase); ++T.peer[1].port;
        SELECT(1, LINK, END); TRY(AA_ENDPOINT_CHANGED, &T, LINK, NOW);
        // The endpoint failed elsewhere. It stays failed although the record is fine.
        reach(phase);
        aa_endpoint_address to;
        CHECK(aa_endpoint_use(&E, &T, generation, NOW, &to) == AA_ENDPOINT_LINK);
        TRY(AA_ENDPOINT_LINK, &T, LINK, NOW);
    }
    // Same selection in another row, in other letter case, with new flags: not a change.
    reach(2);
    aa_peer p = T.peer[0]; T.peer[0] = T.peer[1]; T.peer[1] = p;
    T.peer[0].instance[1] = 'B'; T.peer[0].host[1] = 'H';
    T.peer[0].flags = 9; T.peer[0].has_flags = 1;
    CHECK(step(&T, LINK, NOW, 0) == AA_ENDPOINT_TLS_WANT_READ);
    SELECT(0, LINK, END);
    os.tls = AA_TLS_CLIENT_READY;
    CHECK(step(&T, LINK, NOW, 1) == AA_ENDPOINT_TLS_READY);
    // Selecting again must not turn back the clock.
    reach(2);
    CHECK(step(&T, LINK, NOW+5, 0) == AA_ENDPOINT_TLS_WANT_READ);
    SELECT(1, LINK, END);
    ended(2, step(&T, LINK, NOW+4, 1), AA_ENDPOINT_ARGUMENT);
}

static void test_cancel_and_misuse(void) {
    for (int phase = 0; phase < 3; ++phase) {
        reach(phase);
        aa_endpoint_tls_cancel(&C);
        ended(phase, C.status, AA_CONNECT_CANCELLED);
        reach(phase);
        ended(phase, aa_endpoint_tls_step(&C, &T, LINK, NOW, 1, NULL), AA_ENDPOINT_ARGUMENT);
    }
    reset(); // idle, with a zero descriptor number that must not be closed
    aa_endpoint_tls_cancel(&C);
    CHECK(step(&T, LINK, NOW, 1) == AA_ENDPOINT_ARGUMENT && !os.closes && !os.frees);
    CHECK(start() == AA_ENDPOINT_TLS_WANT_WRITE);
    aa_endpoint_tls_cancel(NULL);
    aa_endpoint_tls_connection out = {FAKE_SSL, 99};
    CHECK(aa_endpoint_tls_step(NULL, &T, LINK, NOW, 1, &out) == AA_ENDPOINT_ARGUMENT);
    CHECK(!out.ssl && out.fd == -1);
}

int main(void) {
    test_success();
    test_start_failures();
    test_io_failures();
    test_revalidation();
    test_cancel_and_misuse();
    puts("ok");
    return 0;
}
