// aa_lwip_connect over real lwIP TCP. The network, the peer process, the virtual clock and
// the certificates are those of test_lwip_stream.c, whose main and cases are not run.
// Run by test_lwip_connect.py, one case for each process.
#define main stream_main
#include "test_lwip_stream.c"
#undef main
#include "lwip_connect.h"

enum { CONNECTED = AA_LWIP_CONNECT_CONNECTED, PENDING = AA_LWIP_CONNECT_PENDING,
       CANCELLED = AA_LWIP_CONNECT_CANCELLED, SEARCH_MS = 1000000 };

typedef struct {
    conn b; // first: also the ctx of check in test_lwip_stream.c
    aa_lwip_connect c;
    aa_endpoint e;
    aa_link_search search;
    int answer_at, cancel_at, cancel_in_now, cancel_result; // number of the check that cancels
    int nows;
} attempt;

static uint64_t test_now(void *ctx) {
    attempt *a = ctx;
    now_ms += creep;
    if (++a->nows == a->cancel_in_now) a->cancel_result = aa_lwip_connect_cancel(&a->c);
    return now_ms;
}

static int test_check(void *ctx, aa_link *current) {
    attempt *a = ctx;
    if (a->b.calls + 1 == a->cancel_at) a->cancel_result = aa_lwip_connect_cancel(&a->c);
    if (a->b.calls + 1 == a->answer_at) a->b.answer = AA_LWIP_STREAM_CANCELLED;
    int answer = check(&a->b, current);
    if (!a->search.link.scope_id) *current = a->search.link; // the search has ended
    return answer;
}

static aa_peer row(const char *instance, uint8_t last, uint16_t port) {
    aa_peer p = {.port = port, .has_ipv6 = 1, .ipv6 = {0xfe, 0x80, [15] = last}};
    p.instance[0] = (uint8_t)strlen(instance);
    memcpy(p.instance + 1, instance, p.instance[0]);
    memcpy(p.host, "\5phone\5local", 13);
    return p;
}

// Fills the table directly. What reads it is tested in test_link_search.c.
static void pick(attempt *a, size_t index, uint32_t ms) {
    CHECK(aa_endpoint_select(&a->e, &a->search.peers, index, a->search.link, now_ms,
                             now_ms + ms) == AA_ENDPOINT_OK);
}

static void prepare(attempt *a, uint32_t ms) {
    memset(a, 0, sizeof *a);
    CHECK((a->b.s = calloc(1, sizeof *a->b.s)));
    CHECK(aa_link_search_up(&a->search, netif_get_index(&net), now_ms, now_ms + SEARCH_MS) == AA_OK);
    a->search.peers.peer[0] = row("Phone", 2, PORT);
    a->search.peers.peer[1] = row("Other", 3, PORT);
    a->search.peers.count = 2;
    a->b.link = a->search.link;
    pick(a, 0, ms);
    tell(NEW, 0);
}

static int start(attempt *a) {
    return aa_lwip_connect_start(&a->c, &a->e, &a->search, &net, test_now, test_check, a, a->b.s);
}

// The wait that the header describes, until the attempt is no longer pending.
static int step_all(attempt *a) {
    int status;
    while ((status = aa_lwip_connect_step(&a->c, &a->b.bio)) == PENDING) {
        CHECK(!a->b.bio);
        turn();
    }
    return status;
}

// An attempt that has failed: final, and lwIP knows neither *c nor *stream.
static void gone(attempt *a, int status, int error) {
    BIO *bio = (BIO *)a;
    CHECK(a->c.status == status && a->c.error == error);
    CHECK(aa_lwip_connect_step(&a->c, &bio) == status && !bio && !a->b.bio);
    CHECK(aa_lwip_connect_cancel(&a->c) == 0 && a->c.status == status);
    CHECK(start(a) == AA_ENDPOINT_ARGUMENT && a->c.status == status);
    CHECK(!a->c.pcb && !a->c.bio && !a->c.stream && !a->c.ctx);
    CHECK(!a->b.s->pcb && !a->b.s->bio && a->b.s->status != AA_LWIP_STREAM_OPEN);
    CHECK(!tcp_active_pcbs && !tcp_bound_pcbs);
    int calls = a->b.calls, nows = a->nows;
    memset(a->b.s, 0xa5, sizeof *a->b.s);
    free(a->b.s);
    memset(a, 0xa5, sizeof *a);
    a->b.calls = calls;
    a->nows = nows;
    int sent = tcp_out;
    drop_in = 1; // lwIP would answer late frames of the peer, which is not this connection
    settle(30000);
    drop_in = 0;
    CHECK(tcp_out == sent && a->b.calls == calls && a->nows == nows);
}

static void until_established(attempt *a) {
    for (int i = 0; !a->c.bio; ++i) { CHECK(i < 1000); turn(); }
    CHECK(a->c.status == PENDING && a->b.s->status == AA_LWIP_STREAM_OPEN);
}

// Moments in which things go wrong: the SYN is unanswered, or the connection is there and
// has data, but no step has told the caller.
enum { WAITING, ATTACHED, MOMENTS };
static void reach(attempt *a, int moment, uint32_t ms) {
    drop_out = drop_in = 0;
    prepare(a, ms);
    if (moment == ATTACHED) tell(SEND, 3000);
    else drop_in = 1;
    CHECK(start(a) == PENDING);
    if (moment == ATTACHED) until_established(a);
    settle(1000);
    CHECK(a->c.status == PENDING);
}

static void case_success(void) {
    for (int late = 0; late < 2; ++late) {
        attempt *a = malloc(sizeof *a);
        CHECK(a);
        prepare(a, 60000);
        tell(SEND, 3000); // sent by the peer as soon as it accepts
        CHECK(start(a) == PENDING);
        if (late) { until_established(a); settle(5000); }
        CHECK(step_all(a) == CONNECTED && a->c.status == CONNECTED);
        CHECK(a->b.bio && a->b.s->bio == a->b.bio && a->b.s->status == AA_LWIP_STREAM_OPEN);
        CHECK(!a->c.stream && !a->c.pcb && !a->c.bio);
        // Given away: nothing here touches the stream any more.
        BIO *bio = (BIO *)a;
        CHECK(aa_lwip_connect_cancel(&a->c) == 0 && a->c.status == CONNECTED);
        CHECK(aa_lwip_connect_step(&a->c, &bio) == AA_ENDPOINT_ARGUMENT && !bio);
        CHECK(start(a) == AA_ENDPOINT_ARGUMENT && a->c.status == CONNECTED);
        CHECK(a->b.s->status == AA_LWIP_STREAM_OPEN);
        memset(&a->c, 0xa5, sizeof a->c);
        memset(&a->e, 0xa5, sizeof a->e);

        settle(2000);
        CHECK(get_bytes(&a->b, 0, 5000) == 3000);
        CHECK(put_bytes(&a->b, 0, 20000) == 20000);
        settle(5000);
        CHECK(peer.received == 20000 && peer.accepted == 1);
        end(&a->b, AA_LWIP_STREAM_CLOSED);
        free(a);
    }
}

static void case_refused(void) {
    attempt a;
    prepare(&a, 60000);
    a.search.peers.peer[0].port = PORT + 1;
    pick(&a, 0, 60000);
    CHECK(start(&a) == PENDING);
    settle(500); // noted in a callback, and told by the next step
    CHECK(a.c.status == PENDING);
    CHECK(step_all(&a) == AA_LWIP_STREAM_RESET);
    gone(&a, AA_LWIP_STREAM_RESET, ERR_RST);
    CHECK(!peer.accepted);

    // Noted in the callback, but cancelled before the step.
    prepare(&a, 60000);
    a.search.peers.peer[0].port = PORT + 1;
    pick(&a, 0, 60000);
    CHECK(start(&a) == PENDING);
    settle(500);
    CHECK(aa_lwip_connect_cancel(&a.c) == 0);
    gone(&a, CANCELLED, 0);
}

// The SYN or its answer is lost a few times. lwIP repeats it from the caller's timers.
static void case_syn_loss(void) {
    for (int answers = 0; answers < 2; ++answers) {
        attempt a;
        prepare(&a, 60000);
        *(answers ? &drop_in : &drop_out) = 1;
        int before = tcp_out;
        CHECK(start(&a) == PENDING);
        uint32_t from = now_ms;
        while (now_ms - from < 8000) {
            turn();
            CHECK(aa_lwip_connect_step(&a.c, &a.b.bio) == PENDING);
        }
        drop_in = drop_out = 0;
        CHECK(step_all(&a) == CONNECTED && tcp_out - before >= 2);
        turn();
        CHECK(peer.accepted == 1);
        end(&a.b, AA_LWIP_STREAM_CLOSED);
    }

    // Never answered: lwIP gives up before a far deadline.
    attempt a;
    prepare(&a, 900000);
    drop_in = 1;
    CHECK(start(&a) == PENDING);
    uint32_t from = now_ms;
    CHECK(step_all(&a) == AA_LWIP_STREAM_RESET);
    CHECK(now_ms - from > 10000 && now_ms - from < 40000);
    gone(&a, AA_LWIP_STREAM_RESET, ERR_ABRT);
    drop_in = 0;
}

static void case_deadline(void) {
    attempt a;
    for (int moment = 0; moment < MOMENTS; ++moment) for (int search = 0; search < 2; ++search) {
        reach(&a, moment, 5000);
        uint64_t deadline = a.c.deadline;
        CHECK(deadline == a.e.deadline);
        if (search) a.search.deadline = deadline = now_ms + 1000;
        while (now_ms + 51 < deadline) turn();
        now_ms = (uint32_t)deadline - 1;
        CHECK(a.c.status == PENDING);
        if (moment == WAITING) CHECK(aa_lwip_connect_step(&a.c, &a.b.bio) == PENDING);
        now_ms = (uint32_t)deadline;
        int sent = tcp_out, status = search ? AA_LINK_EXPIRED : AA_ENDPOINT_EXPIRED;
        CHECK(aa_lwip_connect_step(&a.c, &a.b.bio) == status && a.e.status);
        // A connection ends with a RST, but not once the search and so the link is over.
        CHECK(tcp_out - sent == (moment == ATTACHED && !search));
        gone(&a, status, 0);
    }
    reach(&a, WAITING, 5000); // the deadline comes before an answer that arrives later
    settle(5000);
    drop_in = 0;
    settle(20000);
    CHECK(!a.b.s->bio && aa_lwip_connect_step(&a.c, &a.b.bio) == AA_ENDPOINT_EXPIRED);
    gone(&a, AA_ENDPOINT_EXPIRED, 0);
}

static aa_lwip_connect *cancel_this;
static void cancel_during_output(void) { CHECK(aa_lwip_connect_cancel(cancel_this) == -1); }

static int other_than_syn;
static void count_others(void) { // the frame was just queued
    other_than_syn += !(out.at[out.count - 1].data[67] & TCP_SYN);
}

static void case_cancel(void) {
    attempt a;
    for (int moment = 0; moment < MOMENTS; ++moment) for (int how = 0; how < 5; ++how) {
        reach(&a, moment, 60000);
        int sent = tcp_out, status = CANCELLED;
        if (how == 0) { // from outside
            CHECK(aa_lwip_connect_cancel(&a.c) == 0);
            CHECK(tcp_out - sent == (moment == ATTACHED));
        } else {
            // From inside check or now, or as the answer of check.
            a.cancel_result = 1;
            if (how == 1) a.cancel_at = a.b.calls + 1;
            if (how == 2) a.cancel_in_now = a.nows + 1;
            if (how == 3) a.b.answer = status = AA_LWIP_STREAM_CANCELLED;
            if (how == 4) { a.b.answer = 5; status = AA_LWIP_STREAM_CHECK; }
            CHECK(aa_lwip_connect_step(&a.c, &a.b.bio) == status);
            CHECK(a.cancel_result == (how < 3 ? -1 : 1));
        }
        gone(&a, status, 0);
    }
    drop_in = 0;

    // Before the SYN, which is then not sent. check is called once by start.
    for (int how = 0; how < 3; ++how) {
        prepare(&a, 60000);
        if (how == 0) a.cancel_at = 1;
        if (how == 1) a.cancel_in_now = 1;
        if (how == 2) a.b.answer = AA_LWIP_STREAM_CANCELLED;
        int sent = tcp_out;
        CHECK(start(&a) == (how == 2 ? AA_LWIP_STREAM_CANCELLED : CANCELLED) && tcp_out == sent);
        gone(&a, how == 2 ? AA_LWIP_STREAM_CANCELLED : CANCELLED, 0);
        CHECK(tcp_out == sent && !peer.accepted);
    }

    // In the connected callback, which runs check twice: here and for the stream.
    for (int call = 2; call < 4; ++call) for (int how = 0; how < 2; ++how) {
        prepare(&a, 60000);
        CHECK(start(&a) == PENDING && a.b.calls == 1);
        other_than_syn = 0;
        during_output = count_others;
        *(how ? &a.cancel_at : &a.answer_at) = call;
        while (a.b.calls < call) turn();
        during_output = NULL;
        // Nothing for a pcb that is gone. The last one was still attached, for the step to end.
        CHECK(a.c.status == PENDING && other_than_syn == (call == 3 && how));
        int status = aa_lwip_connect_step(&a.c, &a.b.bio);
        CHECK(status == (how ? CANCELLED : AA_LWIP_STREAM_CANCELLED));
        gone(&a, status, 0);
    }

    // While the SYN is sent. The address of the peer must be known for that.
    prepare(&a, 60000);
    cancel_this = &a.c;
    during_output = cancel_during_output;
    CHECK(start(&a) == CANCELLED);
    during_output = NULL;
    gone(&a, CANCELLED, 0);
    CHECK(aa_lwip_connect_cancel(NULL) == 0);

    // While the SYN waits in lwIP for the peer's MAC address. It cannot be taken back with
    // the link up, but no connection comes of it.
    netif_set_down(&net); // forgets the address
    netif_set_up(&net);
    prepare(&a, 60000);
    drop_in = 1;
    CHECK(start(&a) == PENDING);
    while (!held_packets()) turn();
    CHECK(aa_lwip_connect_cancel(&a.c) == 0);
    drop_in = 0;
    int sent = tcp_out, resets = rst_out;
    settle(20000);
    CHECK(tcp_out - sent == 2 && rst_out - resets == 1 && !peer.accepted);
    gone(&a, CANCELLED, 0);
}

static void case_selection(void) {
    static const struct { const char *what; int status; } changes[] = {
        {"another peer", AA_ENDPOINT_CHANGED}, {"another deadline", AA_ENDPOINT_CHANGED},
        {"withdrawn", AA_ENDPOINT_GONE}, {"new address", AA_ENDPOINT_CHANGED},
        {"new port", AA_ENDPOINT_CHANGED}, {"twice", AA_ENDPOINT_AMBIGUOUS},
        {"same address, other name", AA_ENDPOINT_CHANGED},
        {"same address, other host", AA_ENDPOINT_CHANGED},
        {"same name, other address", AA_ENDPOINT_CHANGED},
        {"new generation", AA_ENDPOINT_LINK}, {"never selected", AA_ENDPOINT_ARGUMENT},
        {"same again", 0}, {"other case", 0}};
    for (size_t i = 0; i < sizeof changes / sizeof *changes; ++i)
        for (int moment = 0; moment < MOMENTS; ++moment) for (int in_callback = 0; in_callback < 2; ++in_callback) {
        attempt a;
        // In the callback: the change comes after the SYN and no step sees it first.
        if (in_callback && moment == ATTACHED) continue;
        reach(&a, moment, 60000);
        aa_peers *t = &a.search.peers;
        uint32_t left = (uint32_t)a.e.deadline - now_ms;
        switch (i) {
        case 0: pick(&a, 1, left); break;
        case 1: pick(&a, 0, left + 1); break;
        case 2: t->peer[0] = t->peer[1]; t->count = 1; break;
        case 3: t->peer[0].ipv6[15] = 9; break;
        case 4: ++t->peer[0].port; break;
        case 5: t->peer[1] = t->peer[0]; break;
        case 6: t->peer[1] = row("Evil", 2, PORT); pick(&a, 1, left); break;
        case 7: memcpy(t->peer[0].host, "\5phonf", 6); pick(&a, 0, left); break;
        case 8: t->peer[0].ipv6[15] = 9; pick(&a, 0, left); break;
        case 9: {
            aa_peers keep = *t;
            CHECK(aa_link_search_rejoin(&a.search, netif_get_index(&net), now_ms, now_ms + SEARCH_MS) == AA_OK);
            *t = keep;
            pick(&a, 0, left);
            a.b.link = a.search.link;
            break;
        }
        case 10: memset(&a.e, 0, sizeof a.e); break;
        case 11: pick(&a, 0, left); break;
        case 12: memcpy(t->peer[0].instance, "\5pHONE", 6); memcpy(t->peer[0].host, "\5PHONE", 6);
                 pick(&a, 0, left); break;
        }
        drop_in = 0;
        if (in_callback) while (a.c.pcb && !a.b.s->pcb) turn();
        int status = step_all(&a);
        if (status != (changes[i].status ? changes[i].status : CONNECTED))
            fprintf(stderr, "%s, moment %d: %d\n", changes[i].what, moment, status);
        CHECK(status == (changes[i].status ? changes[i].status : CONNECTED));
        if (status < 0) gone(&a, status, 0);
        else end(&a.b, AA_LWIP_STREAM_CLOSED);
    }
}

static void link_up_again(void) {
    netif_set_up(&net);
    netif_set_link_up(&net);
}

static void connect_link_loss(void) {
    attempt a;
    for (int moment = 0; moment < MOMENTS; ++moment) for (int how = 0; how < 6; ++how) {
        reach(&a, moment, 60000);
        if (how == 5) { // also while packets wait for the peer's MAC address
            CHECK(aa_lwip_connect_cancel(&a.c) == 0);
            gone(&a, CANCELLED, 0);
            netif_set_down(&net); // forgets the address
            netif_set_up(&net);
            prepare(&a, 60000);
            drop_in = 1;
            CHECK(start(&a) == PENDING);
            while (!held_packets()) turn();
        }
        int sent = tcp_out, status = AA_LWIP_STREAM_LINK;
        if (how == 0 || how >= 3) { netif_set_link_down(&net); netif_set_down(&net); }
        if (how == 1) netif_set_link_down(&net);
        if (how == 2) ++a.b.link.generation;
        if (how == 3 || how == 5) {
            CHECK(aa_link_search_down(&a.search, netif_get_index(&net)) == AA_OK);
            status = AA_LINK_DOWN;
        }
        if (how == 4) { // it is already back, and the table was filled again
            CHECK(aa_link_search_rejoin(&a.search, netif_get_index(&net), now_ms, now_ms + SEARCH_MS) == AA_OK);
            a.search.peers.peer[0] = row("Phone", 2, PORT);
            a.search.peers.count = 1;
            status = AA_ENDPOINT_LINK;
        }
        if (how != 2 && how != 4) settle(8000); // lwIP's timers between the loss and the step
        CHECK(tcp_out == sent);
        CHECK(aa_lwip_connect_step(&a.c, &a.b.bio) == status);
        link_up_again();
        drop_in = 0;
        gone(&a, status, 0);
        CHECK(tcp_out == sent); // nor over the new link
    }
    prepare(&a, 60000); // the next one works
    CHECK(start(&a) == PENDING && step_all(&a) == CONNECTED);
    end(&a.b, AA_LWIP_STREAM_CLOSED);
}

static void case_memory(void) {
    attempt a;
    void *held[2048];
    size_t n = 0;
    struct tcp_pcb *all_pcbs[MEMP_NUM_TCP_PCB];
    for (int i = 0; i < MEMP_NUM_TCP_PCB; ++i) CHECK((all_pcbs[i] = memp_malloc(MEMP_TCP_PCB)));
    prepare(&a, 60000);
    CHECK(start(&a) == AA_LWIP_CONNECT_MEMORY);
    for (int i = 0; i < MEMP_NUM_TCP_PCB; ++i) memp_free(MEMP_TCP_PCB, all_pcbs[i]);
    gone(&a, AA_LWIP_CONNECT_MEMORY, 0);

    // No memory for the SYN.
    prepare(&a, 60000);
    for (size_t size = 4096; size >= 16; size /= 2)
        while (n < 2048 && (held[n] = mem_malloc((mem_size_t)size))) ++n;
    int status = start(&a);
    while (n) mem_free(held[--n]);
    CHECK(status == AA_LWIP_CONNECT_START);
    gone(&a, AA_LWIP_CONNECT_START, ERR_MEM);

    // No memory for the BIO, in the connected callback. The first time the method is made too.
    int failures = 0;
    for (long i = 0;; ++i) {
        prepare(&a, 60000);
        CHECK(start(&a) == PENDING);
        while (a.b.calls < 2) { countdown = i; turn(); }
        int unused = countdown >= 0;
        countdown = -1;
        ERR_clear_error();
        status = step_all(&a);
        if (status == CONNECTED) { CHECK(unused); break; }
        CHECK(!unused && status == AA_LWIP_STREAM_MEMORY && ++failures < 50);
        gone(&a, AA_LWIP_STREAM_MEMORY, 0);
    }
    CHECK(failures);
    end(&a.b, AA_LWIP_STREAM_CLOSED);
}

static void case_arguments(void) {
    attempt a;
    int sent = tcp_out;
    CHECK(aa_lwip_connect_start(NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == AA_ENDPOINT_ARGUMENT);
    for (int i = 0; i < 7; ++i) {
        prepare(&a, 60000);
        if (i == 6) a.b.s->status = AA_LWIP_STREAM_CLOSED;
        CHECK(aa_lwip_connect_start(&a.c, i == 0 ? NULL : &a.e, i == 1 ? NULL : &a.search,
                                    i == 2 ? NULL : &net, i == 3 ? NULL : test_now,
                                    i == 4 ? NULL : test_check, &a,
                                    i == 5 ? NULL : a.b.s) == AA_ENDPOINT_ARGUMENT);
        gone(&a, AA_ENDPOINT_ARGUMENT, 0);
    }
    prepare(&a, 60000);
    struct netif foreign = net; // has the index, but is not the one that lwIP knows
    CHECK(aa_lwip_connect_start(&a.c, &a.e, &a.search, &foreign, test_now, test_check, &a,
                                a.b.s) == AA_ENDPOINT_ARGUMENT);
    gone(&a, AA_ENDPOINT_ARGUMENT, 0);

    prepare(&a, 60000);
    CHECK(aa_lwip_connect_start(&a.c, &a.e, &a.search, &other, test_now, test_check, &a,
                                a.b.s) == AA_LWIP_CONNECT_SCOPE);
    gone(&a, AA_LWIP_CONNECT_SCOPE, 0);

    prepare(&a, 60000);
    netif_ip6_addr_set_state(&net, 0, IP6_ADDR_INVALID);
    CHECK(start(&a) == AA_LWIP_CONNECT_START);
    netif_ip6_addr_set_state(&net, 0, IP6_ADDR_PREFERRED);
    gone(&a, AA_LWIP_CONNECT_START, ERR_RTE);

    prepare(&a, 60000); // never started
    BIO *bio = (BIO *)&a;
    CHECK(aa_lwip_connect_step(&a.c, &bio) == AA_ENDPOINT_ARGUMENT && !bio);
    CHECK(aa_lwip_connect_step(NULL, &bio) == AA_ENDPOINT_ARGUMENT);
    CHECK(aa_lwip_connect_cancel(&a.c) == 0 && a.c.status == AA_LWIP_CONNECT_IDLE);
    CHECK(tcp_out == sent);

    CHECK(start(&a) == PENDING); // start again does not disturb it, a NULL bio ends it
    CHECK(start(&a) == AA_ENDPOINT_ARGUMENT && a.c.status == PENDING);
    CHECK(aa_lwip_connect_step(&a.c, NULL) == AA_ENDPOINT_ARGUMENT);
    gone(&a, AA_ENDPOINT_ARGUMENT, 0);
}

// A clock that advances each time it is read, as a real one does.
static void case_ticking(void) {
    for (creep = 1; creep < 6; ++creep) for (int late = 0; late < 2; ++late) {
        attempt a;
        prepare(&a, late ? 900 : 60000);
        drop_in = late;
        CHECK(start(&a) == PENDING);
        int status = step_all(&a);
        CHECK(status == (late ? AA_ENDPOINT_EXPIRED : CONNECTED));
        if (late) gone(&a, status, 0);
        else end(&a.b, AA_LWIP_STREAM_CLOSED);
    }
    creep = drop_in = 0;
}

// The peer ends the connection before the caller has learned of it.
static void case_reset_early(void) {
    attempt a;
    reach(&a, ATTACHED, 60000);
    tell(RST, 0);
    turn();
    CHECK(aa_lwip_connect_step(&a.c, &a.b.bio) == AA_LWIP_STREAM_RESET);
    gone(&a, AA_LWIP_STREAM_RESET, ERR_RST);
}

static const struct { const char *name; void (*run)(void); } connect_cases[] = {
    {"success", case_success}, {"refused", case_refused}, {"syn-loss", case_syn_loss},
    {"deadline", case_deadline}, {"cancel", case_cancel}, {"selection", case_selection},
    {"link-loss", connect_link_loss}, {"memory", case_memory}, {"arguments", case_arguments},
    {"reset-early", case_reset_early}, {"ticking", case_ticking}};

// As the main of test_lwip_stream.c.
int main(int argc, char **argv) {
    size_t i = 0, n = sizeof connect_cases / sizeof *connect_cases;
    if (argc < 2) {
        for (; i < n; ++i) puts(connect_cases[i].name);
        return 0;
    }
    while (i < n && strcmp(argv[1], connect_cases[i].name)) ++i;
    CHECK(i < n);
    alarm(100);
    signal(SIGPIPE, SIG_IGN);
    CHECK(CRYPTO_set_mem_functions(allocate, reallocate, release));
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));

    int down[2], up[2], result;
    CHECK(!pipe(down) && !pipe(up) && (peer_pid = fork()) >= 0);
    if (!peer_pid) {
        close(down[1]);
        close(up[0]);
        peer_main(down[0], up[1]);
    }
    close(down[0]);
    close(up[1]);
    to_peer = down[1];
    from_peer = up[0];
    CHECK(!aa_lwip_init());
    net_start(&other, 1);
    net_start(&net, 1);
    settle(5000);
    resources before = measure();

    connect_cases[i].run();
    drop_in = drop_out = 0;
    tell(NEW, 0);
    settle(20000);
    CHECK(!tcp_active_pcbs && !tcp_bound_pcbs && !tcp_tw_pcbs && !other_out);
    resources after = measure();
    CHECK(after.pcbs == before.pcbs && after.segments == before.segments);
    CHECK(after.pbufs == before.pbufs && after.pool == before.pool && after.heap == before.heap);
    close(to_peer);
    CHECK(waitpid(peer_pid, &result, 0) == peer_pid && WIFEXITED(result) && !WEXITSTATUS(result));
    return 0;
}
