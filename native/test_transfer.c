// Links the real modules and feeds them fixed bytes. Run by test_transfer.py.
#include "transfer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define OK200 "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
#define NO406 "HTTP/1.1 406 No\r\nContent-Length: 0\r\n\r\n"
#define UUID "01234567-89ab-4def-8123-456789ABCDEF"

static const aa_session session = {7, 0x0304, AA_AUTH_PIN, {9}, "[fe80::1]:8770"};
static const aa_upload_ids ids = {UUID, NULL, NULL};
static uint8_t jpeg[140000] = {0xff, 0xd8}; // two dvzip blocks
static aa_snapshot shot = {jpeg, sizeof jpeg, 0, "DSC01234.JPG"};

static aa_reply_outcome feed(aa_reply *r, const aa_session *s, const char *text) {
    return aa_reply_receive(r, s, (const uint8_t *)text, strlen(text));
}

// Real /Discover and /Ask, answered by fixtures.
static void accept_offer(aa_negotiation *n) {
    static const char discovered[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
        "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
        "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
        "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";
    static uint8_t out[AA_ASK_MAX];
    aa_offer offer = {"A6700", "ILCE-6700", "org.example.sender", "0123456789ab",
                      UUID, "DSC01234.JPG", NULL, 0, sizeof jpeg};
    aa_negotiation_init(n);
    CHECK(aa_discover(n, &session, out, sizeof out));
    CHECK(aa_receive(n, &session, (const uint8_t *)discovered,
                     sizeof discovered - 1) == AA_DISCOVERED);
    CHECK(aa_ask(n, &session, &offer, out, sizeof out));
    CHECK(aa_receive(n, &session, (const uint8_t *)OK200, strlen(OK200)) == AA_ACCEPTED);
}

typedef struct {
    aa_reply *reply;
    size_t size, writes, fail_at, event_at;
    const char *early;        // reply bytes that arrive during write event_at
    const aa_session *from;
    int cancel;
    uint8_t data[150000];
} wire;
static wire w;

static int sink(void *ctx, const uint8_t *p, size_t n) {
    wire *x = ctx;
    ++x->writes;
    CHECK(!x->fail_at || x->writes <= x->fail_at); // nothing after an error
    CHECK(x->reply->outcome == AA_REPLY_WAITING && !x->reply->sent); // tracked, not sent
    size_t take = x->writes == x->fail_at ? n / 2 : n;
    CHECK(take <= sizeof x->data - x->size);
    memcpy(x->data + x->size, p, take);
    x->size += take;
    if (x->writes == x->event_at) {
        if (x->early) feed(x->reply, x->from ? x->from : &session, x->early);
        if (x->cancel) aa_reply_end(x->reply, 0);
    }
    return x->writes == x->fail_at ? -1 : 0;
}

static aa_reply r;
static aa_negotiation n;

static void fresh(void) {
    memset(&r, 0, sizeof r);
    memset(&w, 0, sizeof w);
    w.reply = &r;
    accept_offer(&n);
}

static int send_photo(void) {
    return aa_transfer_send(&r, &n, &session, &shot, &ids, &w, sink);
}

// A second call must write nothing and keep the outcome, even with new consent.
static void no_retry(void) {
    aa_reply before = r;
    size_t writes = w.writes;
    CHECK(send_photo() == AA_PB_ARGUMENT);
    accept_offer(&n);
    CHECK(send_photo() == AA_PB_ARGUMENT && n.state == AA_ACCEPTED);
    CHECK(w.writes == writes && !memcmp(&before, &r, sizeof r));
}

int main(void) {
    static uint8_t whole[sizeof w.data];
    aa_session other_id = session, other_key = session, unverified = session;
    other_id.id = 8;
    other_key.peer_key[0] = 8;
    unverified.auth = AA_AUTH_NONE;
    shot.body_bytes = aa_body_size(shot.name, shot.bytes);

    // Complete request, then each way the reply can go.
    fresh();
    CHECK(send_photo() == AA_PB_OK && r.outcome == AA_REPLY_WAITING && r.sent);
    CHECK(n.state == AA_CONSUMED);
    size_t size = w.size, writes = w.writes;
    memcpy(whole, w.data, size);
    CHECK(!memcmp(whole, "POST /Upload HTTP/1.1\r\n", 23));
    CHECK(!memcmp(whole + size - 7, "\r\n0\r\n\r\n", 7));
    CHECK(feed(&r, &session, OK200) == AA_REPLY_ACKNOWLEDGED);
    no_retry();
    fresh();
    CHECK(send_photo() == AA_PB_OK && feed(&r, &session, NO406) == AA_REPLY_REJECTED);
    no_retry();
    for (size_t cut = 0; cut < strlen(OK200); ++cut) { // missing or truncated ack
        fresh();
        CHECK(send_photo() == AA_PB_OK);
        CHECK(aa_reply_receive(&r, &session, (const uint8_t *)OK200, cut) == AA_REPLY_WAITING);
        CHECK(aa_reply_end(&r, (int)(cut & 1)) == AA_REPLY_UNKNOWN);
        CHECK(feed(&r, &session, OK200) == AA_REPLY_UNKNOWN); // a late ack changes nothing
    }
    no_retry();
    puts("PASS reply after a complete request");

    // Every write fails in turn, including the last chunk, with or without an
    // early reply. An early 200 never turns a partial request into a success.
    for (size_t k = 1; k <= writes; ++k) for (int early = 0; early < 3; ++early) {
        fresh();
        w.fail_at = w.event_at = k;
        w.early = early == 1 ? OK200 : early == 2 ? NO406 : NULL;
        CHECK(send_photo() == AA_PB_TRANSFER && w.writes == k && n.state == AA_FAILED);
        CHECK(r.outcome == (early == 2 ? AA_REPLY_REJECTED : AA_REPLY_UNKNOWN) && !r.sent);
        CHECK(w.size < size && !memcmp(w.data, whole, w.size));
        if (early != 2) CHECK(feed(&r, &session, OK200) == AA_REPLY_UNKNOWN);
        no_retry();
    }
    puts("PASS partial write");

    // Events during each successful write.
    for (size_t k = 1; k <= writes; ++k) {
        fresh();
        w.event_at = k;
        w.early = OK200;
        CHECK(send_photo() == AA_PB_OK && r.outcome == AA_REPLY_ACKNOWLEDGED);
        CHECK(w.size == size && !memcmp(w.data, whole, size));
        for (int kind = 0; kind < 4; ++kind) {
            fresh();
            w.event_at = k;
            w.early = kind == 0 ? NO406 : kind < 3 ? OK200 : NULL;
            w.from = kind == 1 ? &other_id : kind == 2 ? &other_key : NULL;
            w.cancel = kind == 3;
            CHECK(send_photo() == (k == writes ? AA_PB_OK : AA_PB_TRANSFER));
            CHECK(w.writes == k); // stopped at once
            CHECK(r.outcome == (kind ? AA_REPLY_UNKNOWN : AA_REPLY_REJECTED));
        }
    }
    puts("PASS early reply and cancel");

    // Another or unverified session: no bytes, or no acknowledgement.
    const aa_session *bad[] = {&other_id, &other_key, &unverified, NULL};
    for (int i = 0; i < 4; ++i) {
        fresh();
        CHECK(aa_transfer_send(&r, &n, bad[i], &shot, &ids, &w, sink) == AA_PB_CONSENT);
        CHECK(!w.writes && r.outcome == AA_REPLY_UNKNOWN && n.state == AA_FAILED);
        fresh();
        CHECK(send_photo() == AA_PB_OK);
        // aa_reply_receive matches ID and key. auth was checked when sending began.
        if (bad[i] == &unverified) continue;
        CHECK(feed(&r, bad[i], OK200) == AA_REPLY_UNKNOWN);
        CHECK(feed(&r, &session, OK200) == AA_REPLY_UNKNOWN);
    }
    // Consent already used, by way of a new reply.
    fresh();
    CHECK(send_photo() == AA_PB_OK);
    memset(&r, 0, sizeof r);
    w.writes = 0;
    CHECK(send_photo() == AA_PB_CONSENT && !w.writes && r.outcome == AA_REPLY_UNKNOWN);
    // Transfer ID other than the one accepted in /Ask.
    fresh();
    aa_upload_ids wrong = {"11234567-89ab-4def-8123-456789ABCDEF", NULL, NULL};
    CHECK(aa_transfer_send(&r, &n, &session, &shot, &wrong, &w, sink) == AA_PB_CONSENT);
    CHECK(!w.writes && r.outcome == AA_REPLY_UNKNOWN);
    // Same name, one byte shorter than the length accepted in /Ask.
    fresh();
    aa_snapshot shorter = shot;
    shorter.bytes -= 1;
    shorter.body_bytes = aa_body_size(shorter.name, shorter.bytes);
    CHECK(aa_transfer_send(&r, &n, &session, &shorter, &ids, &w, sink) == AA_PB_CONSENT);
    CHECK(!w.writes && r.outcome == AA_REPLY_UNKNOWN && n.state == AA_FAILED);
    puts("PASS session and consent");

    for (int i = 0; i < 3; ++i) {
        fresh();
        CHECK(aa_transfer_send(&r, &n, &session, i == 0 ? NULL : &shot, i == 1 ? NULL : &ids,
                               &w, i == 2 ? NULL : sink) == AA_PB_ARGUMENT);
        CHECK(!w.writes && r.outcome == AA_REPLY_UNKNOWN && n.state == AA_FAILED);
    }
    fresh();
    CHECK(aa_transfer_send(NULL, &n, &session, &shot, &ids, &w, sink) == AA_PB_ARGUMENT);
    CHECK(!w.writes && n.state == AA_ACCEPTED);
    CHECK(aa_transfer_send(&r, NULL, &session, &shot, &ids, &w, sink) == AA_PB_CONSENT);
    CHECK(!w.writes && r.outcome == AA_REPLY_UNKNOWN);
    puts("PASS arguments");
    return 0;
}
