// One photo from /Discover to the final reply through aa_photo_transfer and
// aa_tls_photo_send, over in-memory BIO pairs. No sockets, files or trust stores except
// the requests the peer decrypted, written to the directory in argv[1].
// Run by test_tls_photo.py, which decodes them.
// Certificates and handshakes come from test_tls_session.c, whose main is unused.
#define main tls_session_main
#include "test_tls_session.c"
#undef main
#include "tls_photo.h"

#define OK200 "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
#define NO406 "HTTP/1.1 406 No\r\nContent-Length: 0\r\n\r\n"

// Photo, name and transfer ID are those that test_photo_transfer.py checks.
enum { JPEG = 140000, WIRE = 1 << 20 };
static uint8_t jpeg[JPEG], out[AA_ASK_MAX], got[WIRE];
static aa_photo_transfer t;
static const char *dir;

typedef struct { link_ l; aa_session s; aa_tls_writer w; } conn;

static conn start(int version, const identity *server) {
    setup s = base(version);
    s.server = server;
    conn c = {.l = establish(&s)};
    unsigned char byte;
    CHECK(SSL_read(c.l.client, &byte, 1) <= 0); // takes TLS 1.3 tickets
    ERR_clear_error();
    // A pair that holds the whole upload, as the writer needs a BIO that never
    // reports WANT_WRITE.
    BIO *a, *b;
    CHECK(!BIO_ctrl_pending(SSL_get_rbio(c.l.client)) &&
          !BIO_ctrl_pending(SSL_get_rbio(c.l.server)));
    CHECK(BIO_new_bio_pair(&a, WIRE, &b, WIRE));
    SSL_set_bio(c.l.client, a, a);
    SSL_set_bio(c.l.server, b, b);
    CHECK(aa_tls_session(c.l.client, PEER, HOST, &c.s));
    CHECK(aa_tls_writer_init(&c.w, c.l.client, PEER, &c.s));
    return c;
}

// Everything decrypted so far on one side, into got.
static size_t receive(SSL *ssl) {
    size_t total = 0, n;
    while (SSL_read_ex(ssl, got + total, sizeof got - total, &n) == 1) total += n;
    CHECK(SSL_get_error(ssl, 0) == SSL_ERROR_WANT_READ);
    ERR_clear_error();
    return total;
}

static size_t reply(conn *c, const char *p, size_t n) {
    CHECK(SSL_write(c->l.server, p, (int)n) == (int)n);
    CHECK(receive(c->l.client) == n);
    return n;
}

static aa_state answer(conn *c, const char *text) {
    return aa_photo_transfer_receive(&t, &c->s, got, reply(c, text, strlen(text)));
}

static int send_photo(aa_tls_writer *w) {
    return aa_tls_photo_send(&t, w, NULL, NULL);
}

static void save(const char *name, int version, size_t size) {
    char path[1024];
    int n = snprintf(path, sizeof path, "%s/%s-%x", dir, name, (unsigned)version);
    CHECK(n > 0 && (size_t)n < sizeof path);
    FILE *f = fopen(path, "wbx");
    CHECK(f && fwrite(got, 1, size, f) == size && !fclose(f));
}

// Leaves t waiting for the answer to /Ask, and that request in got.
static size_t ask(conn *c) {
    static const char found[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 76\r\n\r\n"
        "bplist00" "\xd1\x01\x02" "\x5f\x10\x14" "ReceiverComputerName" "\x56" "iPhone"
        "\x08\x0b\x22" "\0\0\0\0\0\0\x01\x01" "\0\0\0\0\0\0\0\x03"
        "\0\0\0\0\0\0\0\0" "\0\0\0\0\0\0\0\x29";
    static aa_negotiation n;
    aa_negotiation_init(&n);
    size_t size = aa_discover(&n, &c->s, out, sizeof out);
    CHECK(size && !aa_tls_write(&c->w, out, size) && receive(c->l.server) == size);
    CHECK(aa_receive(&n, &c->s, got, reply(c, found, sizeof found - 1)) == AA_DISCOVERED);

    aa_snapshot shot = {jpeg, JPEG, aa_body_size("DSC01234.JPG", JPEG), "DSC01234.JPG"};
    aa_offer o = {.sender_name = "A6700", .sender_model = "ILCE-6700",
                  .bundle_id = "org.example.sender", .sender_id = "0123456789ab",
                  .transfer_id = "01234567-89ab-4def-8123-456789ABCDEF"};
    memset(&t, 0, sizeof t);
    size = aa_photo_transfer_ask(&t, &n, &c->s, &shot, &o, out, sizeof out);
    CHECK(size && !aa_tls_write(&c->w, out, size));
    CHECK(receive(c->l.server) == size && !memcmp(got, out, size));
    return size;
}

// Nothing is under way to the peer, and the silence is not a dead connection.
static void silent(conn *c) {
    CHECK(!BIO_ctrl_pending(SSL_get_rbio(c->l.server)) && !receive(c->l.server));
    CHECK(!aa_tls_write(&c->w, (const uint8_t *)"live", 4));
    CHECK(receive(c->l.server) == 4 && !memcmp(got, "live", 4));
}

static void accepted(int version) {
    conn c = start(version, &good);
    save("ask", version, ask(&c));
    CHECK(answer(&c, OK200) == AA_ACCEPTED);
    CHECK(send_photo(&c.w) == AA_PB_OK);
    save("upload", version, receive(c.l.server));
    CHECK(t.reply.outcome == AA_REPLY_WAITING);
    size_t n = reply(&c, OK200, strlen(OK200));
    CHECK(aa_reply_receive(&t.reply, &c.s, got, n) == AA_REPLY_ACKNOWLEDGED);
    CHECK(send_photo(&c.w) == AA_PB_ARGUMENT); // one upload per consent
    silent(&c);
    finish(c.l);
}

static void unaccepted(int version) {
    enum { UNANSWERED, REFUSED, ABORTED, CASES };
    for (int i = 0; i < CASES; ++i) {
        conn c = start(version, &good);
        ask(&c);
        if (i == REFUSED) CHECK(answer(&c, NO406) == AA_REFUSED);
        if (i == ABORTED) aa_photo_transfer_abort(&t);
        CHECK(send_photo(&c.w) == (i == ABORTED ? AA_PB_ARGUMENT : AA_PB_CONSENT));
        silent(&c);
        finish(c.l);
    }
}

// Consent from A, writer for B: refused with nothing sent to either, and used up.
static void mismatch(int version, const identity *second) {
    conn a = start(version, &good), b = start(version, second);
    // The same certificate on both must not help.
    CHECK(a.s.id != b.s.id && !memcmp(a.s.peer_key, b.s.peer_key, 32) == (second == &good));
    ask(&a);
    CHECK(answer(&a, OK200) == AA_ACCEPTED);
    CHECK(send_photo(&b.w) == AA_PB_CONSENT);
    CHECK(t.reply.outcome == AA_REPLY_UNKNOWN);
    silent(&a);
    silent(&b);
    CHECK(send_photo(&b.w) == AA_PB_ARGUMENT); // no replay
    CHECK(send_photo(&a.w) == AA_PB_ARGUMENT); // not even with the right writer
    CHECK(answer(&a, OK200) == AA_FAILED);     // nor after a second answer
    CHECK(send_photo(&a.w) == AA_PB_ARGUMENT);
    silent(&a);
    silent(&b);

    // A new ask on the right connection still works, and B stays out of it.
    ask(&a);
    CHECK(answer(&a, OK200) == AA_ACCEPTED);
    CHECK(send_photo(&a.w) == AA_PB_OK);
    CHECK(receive(a.l.server) > JPEG);
    silent(&b);
    finish(a.l);
    finish(b.l);
}

// Accepted, but the writer is missing, never opened or already failed.
static void unusable(int version) {
    enum { MISSING, ZEROED, FAILED, CASES };
    for (int i = 0; i < CASES; ++i) {
        conn c = start(version, &good);
        ask(&c);
        CHECK(answer(&c, OK200) == AA_ACCEPTED);
        aa_tls_writer bad = {0};
        if (i == FAILED) {
            CHECK(aa_tls_writer_init(&bad, c.l.client, PEER, &c.s));
            CHECK(aa_tls_write(&bad, NULL, 1)); // closes this writer only
        }
        CHECK(send_photo(i == MISSING ? NULL : &bad) ==
              (i == FAILED ? AA_PB_TRANSFER : AA_PB_CONSENT));
        CHECK(t.reply.outcome == AA_REPLY_UNKNOWN);
        silent(&c);
        CHECK(send_photo(&c.w) == AA_PB_ARGUMENT);
        silent(&c);
        finish(c.l);
    }
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    dir = argv[1];
    CHECK(OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL));
    puts(OpenSSL_version(OPENSSL_VERSION));
    for (size_t i = 0; i < JPEG; ++i) jpeg[i] = (uint8_t)(i * 31 + (i >> 8));
    jpeg[0] = 0xff; jpeg[1] = 0xd8;
    ca = make(NULL, "AirAlpha test CA", NULL, NULL, -3600, 3600);
    good = make(&ca, "one", "DNS:" PEER, "serverAuth", -3600, 3600);
    identity second = make(&ca, "two", "DNS:" PEER, "serverAuth", -3600, 3600);
    for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; ++v) {
        accepted(v);
        unaccepted(v);
        mismatch(v, &second);
        mismatch(v, &good);
        unusable(v);
        printf("%s: same session sent, unaccepted, mismatched and unusable writer silent\n",
               v == TLS1_3_VERSION ? "TLS 1.3" : "TLS 1.2");
    }
    identity all[] = {ca, good, second};
    for (size_t i = 0; i < 3; ++i) { X509_free(all[i].cert); EVP_PKEY_free(all[i].key); }
    return 0;
}
