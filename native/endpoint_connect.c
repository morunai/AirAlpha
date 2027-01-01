#include "endpoint_connect.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

// Ends the attempt. Closes once: after EINTR the number may already belong to others.
static int finish(aa_connect *c, int status, int error) {
    if (c->status == AA_CONNECT_PENDING) close(c->fd);
    *c = (aa_connect){.fd = -1, .status = status, .error = error};
    return status;
}

static int same_address(const aa_endpoint_address *a, const aa_endpoint_address *b) {
    for (size_t i = 0; i < 16; ++i) if (a->ipv6[i] != b->ipv6[i]) return 0;
    return a->scope_id == b->scope_id && a->port == b->port;
}

int aa_connect_start(aa_connect *c, aa_endpoint *e, const aa_peers *peers,
                     aa_link link, uint64_t now) {
    if (!c || c->status != AA_CONNECT_IDLE) return AA_ENDPOINT_ARGUMENT;
    aa_endpoint_address to;
    int status = aa_endpoint_use(e, peers, link, now, &to);
    if (status) return finish(c, status, 0);

    int fd = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return finish(c, AA_CONNECT_SYSTEM, errno);
    *c = (aa_connect){.endpoint = e, .address = to, .link = link, .deadline = e->deadline,
                      .fd = fd, .status = AA_CONNECT_PENDING};
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) return finish(c, AA_CONNECT_SYSTEM, errno);

    struct sockaddr_in6 sa = {.sin6_family = AF_INET6, .sin6_port = htons(to.port),
                              .sin6_scope_id = to.scope_id};
    for (size_t i = 0; i < 16; ++i) sa.sin6_addr.s6_addr[i] = to.ipv6[i];
    // After EINTR the connect goes on by itself and must not be called again.
    if (connect(fd, (const struct sockaddr *)&sa, sizeof sa) < 0 &&
        errno != EINPROGRESS && errno != EINTR) return finish(c, AA_CONNECT_SYSTEM, errno);
    return AA_CONNECT_PENDING;
}

int aa_connect_step(aa_connect *c, const aa_peers *peers, aa_link link, uint64_t now,
                    int ready, int *fd) {
    if (fd) *fd = -1;
    if (!c) return AA_ENDPOINT_ARGUMENT;
    if (c->status != AA_CONNECT_PENDING) return c->status < 0 ? c->status : AA_ENDPOINT_ARGUMENT;
    if (!fd) return finish(c, AA_ENDPOINT_ARGUMENT, 0);

    aa_endpoint_address to;
    int status = aa_endpoint_use(c->endpoint, peers, link, now, &to);
    if (status) return finish(c, status, 0);
    // The endpoint is valid, but must also still be the selection this socket is for.
    if (link.generation != c->link.generation || link.scope_id != c->link.scope_id)
        return finish(c, AA_ENDPOINT_LINK, 0);
    if (c->endpoint->deadline != c->deadline || !same_address(&to, &c->address))
        return finish(c, AA_ENDPOINT_CHANGED, 0);
    if (!ready) return AA_CONNECT_PENDING;

    int error = 0;
    socklen_t size = sizeof error;
    if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &error, &size) < 0) error = errno;
    if (error) return finish(c, AA_CONNECT_SYSTEM, error);
    // SO_ERROR is also 0 while still connecting. Only a connected socket has a peer.
    struct sockaddr_in6 peer;
    size = sizeof peer;
    if (getpeername(c->fd, (struct sockaddr *)&peer, &size) < 0) {
        if (errno == ENOTCONN) return AA_CONNECT_PENDING;
        return finish(c, AA_CONNECT_SYSTEM, errno);
    }
    *fd = c->fd;
    *c = (aa_connect){.fd = -1, .status = AA_CONNECT_CONNECTED};
    return AA_CONNECT_CONNECTED;
}

void aa_connect_cancel(aa_connect *c) {
    if (c && c->status == AA_CONNECT_PENDING) finish(c, AA_CONNECT_CANCELLED, 0);
}
