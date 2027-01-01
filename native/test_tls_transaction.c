// One photo through every TLS entry point in order, as a sender would call them:
// aa_photo_open, aa_snapshot_take, aa_tls_discover_*, aa_photo_transfer_ask,
// aa_tls_offer_*, aa_tls_photo_send, aa_tls_reply_*. Each connection keeps one BIO pair
// from the handshake to close. No sockets or trust stores. The only files are the JPEG
// in argv[1] and the requests the peer decrypted, written to the directory in argv[2].
// Run by test_tls_transaction.py, which decodes them.
// Certificates and contexts come from test_tls_session.c, whose main is unused.
#define main tls_session_main
#include "test_tls_session.c"
#undef main
#include "tls_discover.h"
#include "tls_offer.h"
#include "tls_photo.h"
#include "tls_reply.h"

#define OK200 "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
#define NO406 "HTTP/1.1 406 No\r\nContent-Length: 2\r\n\r\nno"
#define PATH "/DCIM/100MSDCF/DSC01234.JPG"

// The client can put only NARROW bytes in the pair before the peer must read.
enum { NARROW = 200, WIDE = 32768 };
static uint8_t file[4096], ram[4096], got[WIDE];
static size_t file_size, received;
static int opened, waits;
static const char *dir;

// ---- Camera side: one JPEG in memory ----

static uint32_t current_uid(void *ctx) { (void)ctx; return 7; }

static int lookup_photo(void *ctx, uint32_t uid, aa_record *out) {
    (void)ctx;
    out->content_type = AA_STILL;
    strcpy(out->primary, PATH);
    return uid != 7;
}

static int open_photo(void *ctx, const char *path, void **handle, uint64_t *bytes) {
    (void)ctx;
    CHECK(!strcmp(path, PATH));
    ++opened;
    *handle = file;
    *bytes = file_size;
    return 0;
}

static int read_photo(void *ctx, void *handle, uint8_t *dst, size_t n) {
    (void)ctx;
    CHECK(n == file_size);
    memcpy(dst, handle, n);
    return 0;
}

static void close_photo(void *ctx, void *handle) {
    (void)ctx;
    CHECK(handle == file);
    --opened;
}

static const aa_platform camera = {current_uid, lookup_photo, open_photo, read_photo, close_photo};

// ---- Receiver side ----

// Decrypts what has arrived at the peer and appends it to got.
static void drain(SSL *server) {
    size_t n;
    while (SSL_read_ex(server, got + received, sizeof got - received, &n) == 1) received += n;
    CHECK(received < sizeof got && SSL_get_error(server, 0) == SSL_ERROR_WANT_READ);
    ERR_clear_error();
}

// aa_tls_wait: the pair is full, so let the peer make room.
static int make_room(void *server, int writable) {
    CHECK(writable && ++waits < 10000);
    drain(server);
    return 0;
}

static void say(SSL *server, const char *p, size_t n) {
    CHECK(SSL_write(server, p, (int)n) == (int)n);
}

// Ends one request: the peer has all of it, and it goes to a file of its own.
static void save(SSL *server, int version, const char *flow, const char *name) {
    char path[1024];
    drain(server);
    int n = snprintf(path, sizeof path, "%s/%x-%s-%s", dir, (unsigned)version, flow, name);
    CHECK(n > 0 && (size_t)n < sizeof path);
    FILE *f = fopen(path, "wbx");
    CHECK(f && fwrite(got, 1, received, f) == received && !fclose(f));
    received = 0;
}

static link_ connect_pair(int version) {
    setup s = base(version);
    link_ l = prepare(&s);
    BIO *a, *b;
    CHECK(BIO_new_bio_pair(&a, NARROW, &b, WIDE));
    SSL_set_bio(l.client, a, a); // before the first byte, and never replaced
    SSL_set_bio(l.server, b, b);
    for (int i = 0; !SSL_is_init_finished(l.client) || !SSL_is_init_finished(l.server); ++i) {
        CHECK(i < 1000);
        int c = SSL_do_handshake(l.client), e = SSL_get_error(l.client, c);
        CHECK(c == 1 || e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE);
        c = SSL_do_handshake(l.server);
        CHECK(c == 1 || SSL_get_error(l.server, c) == SSL_ERROR_WANT_READ);
    }
    return l;
}

static void transaction(int version, int accept) {
    static const char found[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
        "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
        "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
        "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";
    const char *flow = accept ? "accepted" : "refused";
    link_ l = connect_pair(version);
    received = 0;
    waits = 0;
    // The first reply read must also cope with TLS 1.3 tickets queued before it.
    CHECK(!BIO_ctrl_pending(SSL_get_rbio(l.client)) == (version == TLS1_2_VERSION));

    aa_photo photo;
    aa_snapshot shot;
    memset(ram, 0, sizeof ram);
    CHECK(aa_photo_open(&camera, NULL, 7, &photo) == AA_PB_OK && opened == 1);
    CHECK(aa_snapshot_take(&photo, ram, sizeof ram, &shot) == AA_PB_OK && !opened);

    // /Discover. Every reply comes in two records, with a wait before each.
    static aa_negotiation n;
    aa_tls_discover d;
    aa_negotiation_init(&n);
    CHECK(aa_tls_discover_start(&d, &n, l.client, PEER, HOST, make_room, l.server));
    save(l.server, version, flow, "discover");
    CHECK(aa_tls_discover_read(&d) == AA_TLS_DISCOVER_WANT_READ);
    say(l.server, found, 50);
    CHECK(aa_tls_discover_read(&d) == AA_TLS_DISCOVER_MORE);
    CHECK(aa_tls_discover_read(&d) == AA_TLS_DISCOVER_WANT_READ);
    say(l.server, found + 50, sizeof found - 1 - 50);
    CHECK(aa_tls_discover_read(&d) == AA_TLS_DISCOVER_DISCOVERED);
    CHECK(!strcmp(n.receiver_name, "iPhone"));

    // /Ask
    static aa_photo_transfer t;
    static uint8_t out[AA_ASK_MAX];
    aa_session s;
    aa_tls_writer w;
    aa_tls_offer o;
    aa_offer offer = {.sender_name = "A6700", .sender_model = "ILCE-6700",
                      .bundle_id = "org.example.sender", .sender_id = "0123456789ab",
                      .transfer_id = "01234567-89ab-4def-8123-456789ABCDEF"};
    CHECK(aa_tls_session(l.client, PEER, HOST, &s) && s.id == n.session);
    CHECK(aa_tls_writer_init(&w, l.client, PEER, &s));
    CHECK(aa_tls_writer_set_wait(&w, make_room, l.server));
    memset(&t, 0, sizeof t);
    size_t size = aa_photo_transfer_ask(&t, &n, &s, &shot, &offer, out, sizeof out);
    CHECK(size && !aa_tls_write(&w, out, size));
    CHECK(aa_tls_offer_open(&o, &t, l.client, PEER, HOST));
    save(l.server, version, flow, "ask");
    CHECK(aa_tls_offer_read(&o) == AA_TLS_OFFER_WANT_READ);
    const char *answer = accept ? OK200 : NO406;
    say(l.server, answer, 10);
    CHECK(aa_tls_offer_read(&o) == AA_TLS_OFFER_MORE);
    CHECK(aa_tls_offer_read(&o) == AA_TLS_OFFER_WANT_READ);
    CHECK(!BIO_ctrl_pending(SSL_get_rbio(l.server))); // no photo byte before consent
    say(l.server, answer + 10, strlen(answer) - 10);

    if (!accept) {
        uint64_t wire = BIO_number_written(SSL_get_wbio(l.client));
        aa_tls_reply r;
        CHECK(aa_tls_offer_read(&o) == AA_TLS_OFFER_REFUSED);
        CHECK(t.negotiation.http_status == 406 && !t.held.data);
        CHECK(!aa_tls_reply_open(&r, l.client, PEER, &s));
        CHECK(aa_tls_photo_send(&t, &w, NULL, NULL) == AA_PB_ARGUMENT);
        CHECK(aa_tls_write(&w, ram, shot.bytes)); // nor past the consent check
        CHECK(t.reply.outcome == AA_REPLY_UNKNOWN);
        // Not even an encrypted byte went out.
        CHECK(BIO_number_written(SSL_get_wbio(l.client)) == wire);
        save(l.server, version, flow, "upload");
        finish(l);
        return;
    }

    // /Upload
    aa_tls_reply r;
    CHECK(aa_tls_offer_read(&o) == AA_TLS_OFFER_ACCEPTED);
    CHECK(aa_tls_reply_open(&r, l.client, PEER, &s));
    int before = waits;
    CHECK(aa_tls_photo_send(&t, &w, NULL, NULL) == AA_PB_OK);
    CHECK(waits > before); // the writer really had to resume
    memset(ram, 0, sizeof ram); // allowed from here on
    save(l.server, version, flow, "upload");

    // Final acknowledgement
    CHECK(t.reply.outcome == AA_REPLY_WAITING);
    CHECK(aa_tls_reply_read(&r, &t.reply) == AA_TLS_REPLY_WANT_READ);
    say(l.server, OK200, 10);
    CHECK(aa_tls_reply_read(&r, &t.reply) == AA_TLS_REPLY_WANT_READ);
    CHECK(t.reply.outcome == AA_REPLY_WAITING);
    say(l.server, &OK200[10], strlen(OK200) - 10);
    CHECK(aa_tls_reply_read(&r, &t.reply) == AA_TLS_REPLY_FINAL);
    CHECK(t.reply.outcome == AA_REPLY_ACKNOWLEDGED && t.reply.http_status == 200);
    CHECK(t.reply.session == s.id);
    CHECK(aa_tls_photo_send(&t, &w, NULL, NULL) == AA_PB_ARGUMENT); // one upload

    // The same connection closes cleanly with nothing after the upload.
    unsigned char byte;
    CHECK(SSL_shutdown(l.client) == 0);
    int end = SSL_read(l.server, &byte, 1);
    CHECK(end <= 0 && SSL_get_error(l.server, end) == SSL_ERROR_ZERO_RETURN);
    finish(l);
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    dir = argv[2];
    FILE *f = fopen(argv[1], "rb");
    CHECK(f);
    file_size = fread(file, 1, sizeof file, f);
    CHECK(file_size && file_size < sizeof file && !ferror(f) && !fclose(f));
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    ca = make(NULL, "AirAlpha test CA", NULL, NULL, -3600, 3600);
    good = make(&ca, "one", "DNS:" PEER, "serverAuth", -3600, 3600);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v)
        for (int accept = 0; accept < 2; ++accept) {
            transaction(v, accept);
            printf("TLS 1.%d %s, %d write waits\n", v - TLS1_2_VERSION + 2,
                   accept ? "accepted and acknowledged" : "refused, no upload", waits);
        }
    identity *all[] = {&ca, &good};
    for (size_t i = 0; i < 2; ++i) { X509_free(all[i]->cert); EVP_PKEY_free(all[i]->key); }
    return 0;
}
