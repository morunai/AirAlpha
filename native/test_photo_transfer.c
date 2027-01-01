// Links the real modules and feeds them fixed bytes. Run by test_photo_transfer.py,
// which decodes the two requests written to argv[1] and argv[2].
#include "photo_transfer.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define OK200 "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
#define NO406 "HTTP/1.1 406 No\r\nContent-Length: 0\r\n\r\n"
#define UUID "01234567-89ab-4def-8123-456789ABCDEF"
#define UUID2 "11234567-89ab-4def-8123-456789ABCDEF"

enum { JPEG = 140000 }; // two dvzip blocks
static const aa_session session = {7, 0x0304, AA_AUTH_PIN, {9}, "[fe80::1]:8770"};
static uint8_t card[JPEG], ram[JPEG], decoy[JPEG], out[AA_ASK_MAX];
static aa_snapshot shot;
static aa_negotiation n;
static aa_photo_transfer t;
static size_t asked;

// An in-memory photo, so that aa_photo_open and aa_snapshot_take are the real ones.
static uint32_t uid(void *c) { (void)c; return 1; }
static int lookup(void *c, uint32_t id, aa_record *r) {
    (void)c; (void)id;
    r->content_type = AA_STILL;
    strcpy(r->primary, "/mem/DSC01234.JPG");
    return 0;
}
static int open_card(void *c, const char *path, void **file, uint64_t *bytes) {
    (void)c; (void)path;
    *file = card;
    *bytes = sizeof card;
    return 0;
}
static int read_card(void *c, void *file, uint8_t *dst, size_t size) {
    (void)c;
    memcpy(dst, file, size);
    return 0;
}
static void close_card(void *c, void *file) { (void)c; (void)file; }

typedef struct { size_t size, writes, fail_at; int reenter; uint8_t data[150000]; } wire;
static wire w;
static int sink(void *ctx, const uint8_t *p, size_t size) {
    wire *x = ctx;
    if (++x->writes == x->fail_at) return -1;
    CHECK(size <= sizeof x->data - x->size);
    memcpy(x->data + x->size, p, size);
    x->size += size;
    if (x->reenter) {
        CHECK(aa_photo_transfer_send(&t, &session, NULL, NULL, x, sink) == AA_PB_ARGUMENT);
        CHECK(!aa_photo_transfer_ask(&t, &n, &session, &shot, NULL, out, sizeof out));
        CHECK(aa_photo_transfer_receive(&t, &session, p, size) == AA_FAILED);
        aa_photo_transfer_abort(&t);
    }
    return 0;
}

static aa_offer offer(void) { // name and size are wrong on purpose
    return (aa_offer){"A6700", "ILCE-6700", "org.example.sender", "0123456789ab",
                      UUID, "WRONG.JPG", NULL, 0, shot.body_bytes};
}
static aa_state answer(const char *text) { // to the transfer
    return aa_photo_transfer_receive(&t, &session, (const uint8_t *)text, strlen(text));
}
static void discovered(void) {
    static const char reply[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
        "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
        "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
        "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";
    aa_negotiation_init(&n);
    CHECK(aa_discover(&n, &session, out, sizeof out));
    CHECK(aa_receive(&n, &session, (const uint8_t *)reply, sizeof reply - 1) == AA_DISCOVERED);
}
static void fresh(void) {
    aa_photo photo;
    aa_platform platform = {uid, lookup, open_card, read_card, close_card};
    memset(&t, 0, sizeof t);
    memset(&w, 0, sizeof w);
    CHECK(aa_photo_open(&platform, NULL, 1, &photo) == AA_PB_OK);
    CHECK(aa_snapshot_take(&photo, ram, sizeof ram, &shot) == AA_PB_OK);
    discovered();
}
static size_t ask(const aa_snapshot *s) {
    aa_offer o = offer();
    return aa_photo_transfer_ask(&t, &n, &session, s, &o, out, sizeof out);
}
static void accepted(void) {
    fresh();
    CHECK((asked = ask(&shot)) != 0);
    CHECK(n.state == AA_FAILED && t.negotiation.state == AA_ASKING); // moved
    CHECK(answer(OK200) == AA_ACCEPTED);
}
static int send_photo(void) {
    return aa_photo_transfer_send(&t, &session, NULL, NULL, &w, sink);
}
// Reset the caller's negotiation and take it through its own /Ask for the same name,
// size and session. Only the transfer ID and the answer vary.
static aa_state later(const char *transfer_id, const char *text) {
    discovered();
    aa_offer o = offer();
    o.basename = shot.name;
    o.file_size = shot.bytes;
    o.transfer_id = transfer_id;
    CHECK(aa_ask(&n, &session, &o, out, sizeof out));
    return aa_receive(&n, &session, (const uint8_t *)text, strlen(text));
}
// No call may write, or change the transfer or the negotiation.
static void rejects_reuse(void) {
    static aa_photo_transfer t0;
    static aa_negotiation n0;
    size_t writes = w.writes;
    discovered();
    memcpy(&t0, &t, sizeof t);
    memcpy(&n0, &n, sizeof n);
    CHECK(!ask(&shot) && send_photo() == AA_PB_ARGUMENT && answer(OK200) == AA_FAILED);
    aa_photo_transfer_abort(&t);
    CHECK(w.writes == writes && !memcmp(&t0, &t, sizeof t) && !memcmp(&n0, &n, sizeof n));
}
static void save(const char *path, const uint8_t *p, size_t size) {
    FILE *f = fopen(path, "wb");
    CHECK(f && fwrite(p, 1, size, f) == size && !fclose(f));
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    for (size_t i = 0; i < JPEG; ++i) card[i] = (uint8_t)(i * 31 + (i >> 8));
    card[0] = 0xff; card[1] = 0xd8;
    memset(decoy, 0x55, sizeof decoy);

    accepted();
    CHECK(t.negotiation.file_size == JPEG && shot.bytes == JPEG && shot.body_bytes > JPEG);
    CHECK(!strcmp(t.negotiation.basename, "DSC01234.JPG"));
    CHECK(t.held.data == ram && sizeof t < sizeof n + 4096); // borrowed, not copied
    save(argv[1], out, asked);
    shot.data = decoy; // same name and length, but the held snapshot is what counts
    w.reenter = 1;
    CHECK(send_photo() == AA_PB_OK && t.reply.outcome == AA_REPLY_WAITING);
    CHECK(!t.held.data && t.negotiation.state == AA_CONSUMED);
    save(argv[2], w.data, w.size);
    static uint8_t whole[sizeof w.data];
    size_t size = w.size, writes = w.writes;
    memcpy(whole, w.data, size);
    memset(ram, 0, sizeof ram); // completion passed: the reply does not need it
    CHECK(aa_reply_receive(&t.reply, &session, (const uint8_t *)OK200, strlen(OK200)) ==
          AA_REPLY_ACKNOWLEDGED);
    rejects_reuse();
    CHECK(t.reply.outcome == AA_REPLY_ACKNOWLEDGED);
    puts("PASS one snapshot from ask to acknowledgement");

    // A second ask while the first is open fails and leaves the first usable.
    accepted();
    aa_snapshot other = shot;
    other.data = decoy;
    discovered();
    CHECK(!ask(&other) && n.state == AA_DISCOVERED);
    CHECK(t.negotiation.state == AA_ACCEPTED && t.held.data == ram);
    CHECK(send_photo() == AA_PB_OK && w.size == size && !memcmp(w.data, whole, size));
    rejects_reuse();
    for (size_t k = 1; k <= writes; ++k) {
        accepted();
        w.fail_at = k;
        CHECK(send_photo() == AA_PB_TRANSFER && w.writes == k && !t.held.data);
        CHECK(t.reply.outcome == AA_REPLY_UNKNOWN);
        rejects_reuse();
    }
    puts("PASS reuse rejected");

    // No consent, or consent for something else: no bytes.
    fresh();
    CHECK(send_photo() == AA_PB_ARGUMENT && !w.writes); // before any ask
    CHECK(ask(&shot) && send_photo() == AA_PB_CONSENT && !w.writes); // before the answer
    rejects_reuse();
    fresh();
    CHECK(ask(&shot) && answer(NO406) == AA_REFUSED);
    CHECK(send_photo() == AA_PB_CONSENT && !w.writes);
    CHECK(t.negotiation.state == AA_REFUSED);
    puts("PASS consent");

    // Regression: the caller's negotiation, reset and accepted again, is not consent
    // for a transfer asked through it before, whether unanswered, refused or aborted.
    for (int i = 0; i < 6; ++i) {
        fresh();
        CHECK(ask(&shot));
        if (i / 2 == 1) CHECK(answer(NO406) == AA_REFUSED);
        if (i / 2 == 2) aa_photo_transfer_abort(&t);
        CHECK(later(i % 2 ? UUID2 : UUID, OK200) == AA_ACCEPTED);
        CHECK(send_photo() == (i / 2 == 2 ? AA_PB_ARGUMENT : AA_PB_CONSENT) && !w.writes);
        CHECK(n.state == AA_ACCEPTED && aa_take_consent(&n, &session)); // its own, unspent
        rejects_reuse();
    }
    // Nor does the later negotiation take away consent already given.
    accepted();
    CHECK(later(UUID, NO406) == AA_REFUSED);
    memset(&n, 0xa5, sizeof n);
    CHECK(send_photo() == AA_PB_OK && w.size == size && !memcmp(w.data, whole, size));
    puts("PASS consent belongs to one transfer");

    accepted();
    aa_photo_transfer_abort(&t);
    CHECK(t.negotiation.state == AA_FAILED && !t.held.data);
    rejects_reuse();
    accepted(); // a copy cannot spend the consent, the original still can
    static aa_photo_transfer copy;
    copy = t;
    CHECK(aa_photo_transfer_send(&copy, &session, NULL, NULL, &w, sink) == AA_PB_ARGUMENT);
    CHECK(aa_photo_transfer_receive(&copy, &session, NULL, 0) == AA_FAILED && !w.writes);
    CHECK(send_photo() == AA_PB_OK && w.size == size);
    puts("PASS abort and copy");

    for (int i = 0; i < 6; ++i) {
        fresh();
        aa_snapshot bad = shot;
        if (i == 1) bad.data = NULL;
        if (i == 2) bad.bytes = 0;
        if (i == 3) bad.bytes = bad.body_bytes; // dvzip size in place of the JPEG size
        if (i == 4) bad.body_bytes = bad.bytes;
        if (i == 5) memset(bad.name, 'A', sizeof bad.name); // not terminated
        CHECK(!ask(i ? &bad : NULL) && n.state == AA_FAILED && !t.held.data);
        CHECK(send_photo() == AA_PB_ARGUMENT && !w.writes);
        rejects_reuse();
    }
    fresh();
    CHECK(!aa_photo_transfer_ask(&t, &n, &session, &shot, NULL, out, sizeof out));
    CHECK(n.state == AA_FAILED);
    fresh();
    aa_offer o = offer();
    CHECK(!aa_photo_transfer_ask(&t, NULL, &session, &shot, &o, out, sizeof out));
    fresh();
    CHECK(!aa_photo_transfer_ask(&t, &n, &session, &shot, &o, out, 600)); // aa_ask itself fails
    CHECK(n.state == AA_FAILED && !t.held.data && send_photo() == AA_PB_ARGUMENT);
    fresh();
    CHECK(!aa_photo_transfer_ask(NULL, &n, &session, &shot, &o, out, sizeof out));
    CHECK(n.state == AA_DISCOVERED);
    CHECK(aa_photo_transfer_send(NULL, &session, NULL, NULL, &w, sink) == AA_PB_ARGUMENT);
    CHECK(aa_photo_transfer_receive(NULL, &session, NULL, 0) == AA_FAILED);
    aa_photo_transfer_abort(NULL);
    puts("PASS arguments");

    // The documented limit: breaking the contract is neither prevented nor noticed.
    accepted();
    ram[JPEG / 2] ^= 0xff;
    CHECK(send_photo() == AA_PB_OK && w.size == size && memcmp(w.data, whole, size));
    puts("PASS external mutation is undetected, as documented");
    return 0;
}
