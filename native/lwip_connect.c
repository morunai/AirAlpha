#include "lwip_connect.h"
#include "lwip/netif.h"
#include "lwip/priv/tcp_priv.h" // tcp_abandon without RST, and tcp_input_pcb
#include "lwip/tcp.h"
#include <string.h>

#if LWIP_IPV4 || !LWIP_IPV6_SCOPES || IPV6_CUSTOM_SCOPES || !LWIP_CALLBACK_API || !NO_SYS
#error "needs the single-threaded, IPv6-only, scoped lwIP of lwip_port/lwipopts.h"
#endif

// Frees a pcb that no stream has taken. Sends nothing: if the peer did accept, lwIP answers
// whatever it sends next with a RST.
static void drop(aa_lwip_connect *c) {
    struct tcp_pcb *pcb = c->pcb;
    c->pcb = NULL;
    if (!pcb) return;
    tcp_arg(pcb, NULL);
    tcp_err(pcb, NULL); // or tcp_abandon would report its own abort
    tcp_abandon(pcb, 0);
}

// Ends the attempt. Never from inside a callback.
static int finish(aa_lwip_connect *c, int status, int error) {
    c->busy = 1; // closing may run check and the output function of the netif
    drop(c);
    if (c->bio) {
        aa_lwip_stream_close(c->stream);
        BIO_free(c->bio);
    }
    *c = (aa_lwip_connect){.status = status, .error = error};
    return status;
}

static int same_address(const aa_endpoint_address *a, const aa_endpoint_address *b) {
    return !memcmp(a->ipv6, b->ipv6, sizeof a->ipv6) && a->scope_id == b->scope_id &&
           a->port == b->port;
}

// The names are compared as in endpoint_connect.c.
static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? c | 32 : c; }

// A length byte, then that many bytes. Lengths are at most 63, so lower keeps them.
static int same_label(const uint8_t *a, const uint8_t *b) {
    for (size_t i = 0; i <= a[0]; ++i) if (lower(a[i]) != lower(b[i])) return 0;
    return 1;
}

// Both names passed aa_endpoint_select, so they end within 255 bytes. What follows the
// root is ignored.
static int same_host(const uint8_t *a, const uint8_t *b) {
    for (; a[0]; b += a[0] + 1u, a += a[0] + 1u) if (!same_label(a, b)) return 0;
    return !b[0];
}

// The endpoint against the table, link and time of now. The reason of the search goes
// first, but the endpoint always learns that it has failed.
static int use(aa_lwip_connect *c, aa_endpoint_address *to, aa_link *link) {
    const aa_peers *peers;
    uint64_t now = c->now(c->ctx);
    int search = aa_link_search_current(c->search, now, &peers, link);
    int status = aa_endpoint_use(c->endpoint, peers, *link, now, to);
    return search != AA_OK ? search : status;
}

// The caller's check and the state of the netif, for the link in *c. 0 to go on.
static int allowed(aa_lwip_connect *c) {
    aa_link current = {0};
    int answer = c->check(c->ctx, &current);
    if (c->cancelled) return AA_LWIP_CONNECT_CANCELLED; // also from inside check
    if (answer == AA_LWIP_STREAM_TIMEOUT || answer == AA_LWIP_STREAM_CANCELLED) return answer;
    if (answer) return AA_LWIP_STREAM_CHECK;
    // A removed netif is only compared, never read.
    if (current.scope_id != c->link.scope_id || current.generation != c->link.generation ||
        netif_get_by_index((u8_t)c->link.scope_id) != c->netif ||
        !netif_is_up(c->netif) || !netif_is_link_up(c->netif)) return AA_LWIP_STREAM_LINK;
    return 0;
}

// Whether this is still the selection that the connection is for. 0 to go on.
static int verify(aa_lwip_connect *c) {
    if (c->cancelled) return AA_LWIP_CONNECT_CANCELLED;
    aa_endpoint_address to;
    aa_link link;
    int status = use(c, &to, &link);
    if (status) return status;
    // The endpoint is valid, but something else may have been selected into it.
    if (link.generation != c->link.generation || link.scope_id != c->link.scope_id)
        return AA_ENDPOINT_LINK;
    if (c->endpoint->deadline != c->deadline || !same_address(&to, &c->address) ||
        !same_label(c->endpoint->peer.instance, c->instance) ||
        !same_host(c->endpoint->peer.host, c->host)) return AA_ENDPOINT_CHANGED;
    return allowed(c);
}

// lwIP callbacks. They leave *c pending, so that only the caller's own calls end it.

static err_t on_connected(void *arg, struct tcp_pcb *pcb, err_t err) {
    (void)err; // always ERR_OK
    aa_lwip_connect *c = arg;
    c->busy = 1;
    int status = verify(c);
    if (!status) {
        status = aa_lwip_stream_attach(c->stream, pcb, &c->address, c->link, c->check, c->ctx,
                                       &c->bio);
        if (status == AA_LWIP_STREAM_OPEN) {
            c->pcb = NULL; // the stream's, with all callbacks
            c->busy = 0;
            return ERR_OK;
        }
    }
    c->result = status;
    drop(c);
    c->busy = 0;
    return ERR_ABRT; // tells lwIP that pcb is gone
}

// lwIP frees the pcb itself. Only before attach.
static void on_error(void *arg, err_t err) {
    aa_lwip_connect *c = arg;
    c->pcb = NULL;
    c->result = AA_LWIP_STREAM_RESET;
    c->error = err;
}

static int inside(const aa_lwip_connect *c) {
    const struct tcp_pcb *pcb = c->bio ? c->stream->pcb : c->pcb;
    return c->busy || (pcb && pcb == tcp_input_pcb);
}

int aa_lwip_connect_start(aa_lwip_connect *c, aa_endpoint *e, aa_link_search *search,
                          struct netif *netif, uint64_t (*now)(void *),
                          aa_lwip_stream_check check, void *ctx, aa_lwip_stream *stream) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!c || c->status != AA_LWIP_CONNECT_IDLE) return AA_ENDPOINT_ARGUMENT;
    if (!e || !search || !netif || !now || !check || !stream ||
        stream->status != AA_LWIP_STREAM_IDLE ||
        netif_get_by_index(netif_get_index(netif)) != netif)
        return finish(c, AA_ENDPOINT_ARGUMENT, 0);

    *c = (aa_lwip_connect){.status = AA_LWIP_CONNECT_PENDING, .endpoint = e, .search = search,
                           .netif = netif, .now = now, .check = check, .ctx = ctx,
                           .stream = stream, .busy = 1};
    int status = use(c, &c->address, &c->link);
    if (status) return finish(c, status, 0);
    c->deadline = e->deadline;
    memcpy(c->instance, e->peer.instance, sizeof c->instance);
    memcpy(c->host, e->peer.host, sizeof c->host);
    if (c->link.scope_id != netif_get_index(netif)) return finish(c, AA_LWIP_CONNECT_SCOPE, 0);
    status = allowed(c);
    if (status) return finish(c, status, 0);

    c->pcb = tcp_new_ip_type(IPADDR_TYPE_V6);
    if (!c->pcb) return finish(c, AA_LWIP_CONNECT_MEMORY, 0);
    tcp_arg(c->pcb, c);
    tcp_err(c->pcb, on_error);
    ip_addr_t to = {0};
    _Static_assert(sizeof ip_2_ip6(&to)->addr == sizeof c->address.ipv6, "IPv6 address size");
    memcpy(ip_2_ip6(&to)->addr, c->address.ipv6, sizeof c->address.ipv6); // network order
    ip6_addr_set_zone(ip_2_ip6(&to), (u8_t)c->address.scope_id); // alone selects the netif
    // Sends the SYN. If that fails, lwIP tries again from its timers.
    err_t err = tcp_connect(c->pcb, &to, c->address.port, on_connected);
    if (err != ERR_OK) return finish(c, AA_LWIP_CONNECT_START, err);
    if (c->cancelled) return finish(c, AA_LWIP_CONNECT_CANCELLED, 0);
    c->busy = 0;
    return AA_LWIP_CONNECT_PENDING;
}

int aa_lwip_connect_step(aa_lwip_connect *c, BIO **bio) {
    LWIP_ASSERT_CORE_LOCKED();
    if (bio) *bio = NULL;
    if (!c) return AA_ENDPOINT_ARGUMENT;
    if (c->status != AA_LWIP_CONNECT_PENDING)
        return c->status < 0 ? c->status : AA_ENDPOINT_ARGUMENT;
    if (inside(c)) return AA_LWIP_CONNECT_PENDING;
    if (!bio) return finish(c, AA_ENDPOINT_ARGUMENT, 0);
    if (c->result) return finish(c, c->result, c->error);

    c->busy = 1;
    int status = verify(c);
    if (status) return finish(c, status, 0);
    c->busy = 0;
    if (!c->bio) return AA_LWIP_CONNECT_PENDING;
    // The connection may have ended again since it was attached.
    if (c->stream->status != AA_LWIP_STREAM_OPEN)
        return finish(c, c->stream->status, c->stream->error);
    *bio = c->bio;
    *c = (aa_lwip_connect){.status = AA_LWIP_CONNECT_CONNECTED};
    return AA_LWIP_CONNECT_CONNECTED;
}

int aa_lwip_connect_cancel(aa_lwip_connect *c) {
    LWIP_ASSERT_CORE_LOCKED();
    if (!c || c->status != AA_LWIP_CONNECT_PENDING) return 0;
    if (inside(c)) {
        c->cancelled = 1;
        return -1;
    }
    finish(c, AA_LWIP_CONNECT_CANCELLED, 0);
    return 0;
}
