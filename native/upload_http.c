// Wire format reference (no code copied):
// nolan2628/ZVE10-Plugin PR 207, 78a834074baabad923938b25c65c56d6797499c4
//   research/zr-airdrop-src/ad_proto.c, research/zve10-airdrop/client/zve10_airdrop.c
// Host is added here: HTTP/1.1 requires it and PR 207 omits it.
#include "upload_http.h"

enum { HEAD_MAX = 640, TAG = 4 };

typedef struct {
    uint8_t out[HEAD_MAX];
    size_t size;
    int bad;
} head;

static void add(head *h, const char *s) {
    for (; *s; ++s) {
        if (h->size == sizeof h->out) { h->bad = 1; return; }
        h->out[h->size++] = (uint8_t)*s;
    }
}

static void add_number(head *h, uint64_t value, unsigned base) {
    char digits[21];
    size_t i = sizeof digits - 1;
    digits[i] = 0;
    do digits[--i] = "0123456789abcdef"[value % base]; while (value /= base);
    add(h, digits + i);
}

// In shape, 'x' is a hex digit, '*' is base64url, anything else is itself.
// Values that pass cannot contain CR, LF or any other separator.
static int matches(const char *s, const char *shape) {
    if (!s) return 0;
    for (; *shape; ++shape, ++s) {
        char c = *s;
        int digit = c >= '0' && c <= '9';
        int ok = *shape == 'x' ? digit || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') :
                 *shape == '*' ? digit || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                 c == '-' || c == '_' :
                 c == *shape;
        if (!ok) return 0;
    }
    return !*s;
}

static int valid_ids(const aa_upload_ids *ids) {
    return ids && matches(ids->transfer_id, "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx") &&
           (!ids->pseudonym || matches(ids->pseudonym, "pseud:**********************")) &&
           (!ids->push_token || matches(ids->push_token,
            "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"));
}

// Bounded, as a caller-built snapshot name might not be terminated.
static int same_name(const char *consent, const aa_snapshot *snapshot) {
    for (size_t i = 0; i < sizeof snapshot->name; ++i) {
        if (consent[i] != snapshot->name[i]) return 0;
        if (!consent[i]) return 1;
    }
    return 0;
}

typedef struct {
    void *ctx;
    aa_write sink;
    uint64_t total; // body bytes framed so far
    size_t left;    // bytes missing from the open chunk
} framer;

// aa_upload writes each 4-byte block tag on its own, then the block in pieces.
// The tag holds the block size, so the chunk size is known without buffering.
static int frame(void *ctx, const uint8_t *p, size_t n) {
    framer *f = ctx;
    if (!f->left) {
        if (n != TAG || p[0] != 0x80) return -1;
        size_t block = (size_t)p[1] << 16 | (size_t)p[2] << 8 | p[3];
        if (!block) return -1;
        f->left = TAG + block;
        head h;
        h.size = 0;
        h.bad = 0;
        add_number(&h, f->left, 16);
        add(&h, "\r\n");
        if (h.bad || f->sink(f->ctx, h.out, h.size)) return -1;
    }
    if (n > f->left || f->sink(f->ctx, p, n)) return -1;
    f->left -= n;
    f->total += n;
    return f->left ? 0 : f->sink(f->ctx, (const uint8_t *)"\r\n", 2);
}

// source is NULL for a photo in RAM. Otherwise snapshot is its name and sizes.
static int post(aa_negotiation *n, const aa_session *session, const aa_snapshot *snapshot,
                const aa_photo_source *source, const aa_upload_ids *ids,
                void *sink_ctx, aa_write sink) {
    // First, so that every path uses it up. This also validates session->host.
    const char *consent = aa_take_consent(n, session);
    if (!consent) return AA_PB_CONSENT;

    int rc = AA_PB_ARGUMENT;
    if (!snapshot || !sink || !valid_ids(ids)) goto failed;
    if (source ? snapshot->data || !source->prime || !source->read : !snapshot->data) goto failed;
    rc = AA_PB_CONSENT;
    if (!same_name(consent, snapshot)) goto failed;
    // The user accepted this JPEG length. Lengths only, the content is not compared.
    if (n->file_size && snapshot->bytes != n->file_size) goto failed;
    // The accepted ID holds only hex digits and '-', so as a shape it is literal.
    // Byte for byte, including case: the receiver must see one value.
    if (!matches(ids->transfer_id, n->transfer_id)) goto failed;
    rc = AA_PB_ARGUMENT;
    uint64_t total = aa_body_size(consent, snapshot->bytes);
    if (!total || total != snapshot->body_bytes) goto failed;

    head h;
    h.size = 0;
    h.bad = 0;
    add(&h, "POST /Upload HTTP/1.1\r\nHost: ");
    add(&h, session->host);
    add(&h, "\r\nUser-Agent: AirDrop/1.0\r\nTotalBytes: ");
    add_number(&h, snapshot->bytes, 10);
    add(&h, "\r\nContent-Type: application/x-dvzip");
    if (ids->pseudonym) {
        add(&h, "\r\nSenderPseudonym: ");
        add(&h, ids->pseudonym);
    }
    if (ids->push_token) {
        add(&h, "\r\nSenderPushToken: ");
        add(&h, ids->push_token);
    }
    add(&h, "\r\nTransferID: ");
    add(&h, n->transfer_id);
    add(&h, "\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n");
    if (h.bad) goto failed;

    // The last moment at which a failing source certainly sends nothing.
    rc = AA_PB_SOURCE;
    if (source && source->prime(source->ctx, snapshot->name, snapshot->bytes)) goto failed;

    rc = AA_PB_TRANSFER;
    framer f = {sink_ctx, sink, 0, 0};
    // The last chunk is what marks the body complete, so send it only if it is.
    if (sink(sink_ctx, h.out, h.size) ||
        (source ? aa_source_upload(source, &f, frame) : aa_snapshot_upload(snapshot, &f, frame)) ||
        f.left || f.total != total ||
        sink(sink_ctx, (const uint8_t *)"0\r\n\r\n", 5)) goto failed;
    return AA_PB_OK;

failed:
    aa_abort(n);
    return rc;
}

int aa_upload_http(aa_negotiation *n, const aa_session *session, const aa_snapshot *snapshot,
                   const aa_upload_ids *ids, void *sink_ctx, aa_write sink) {
    return post(n, session, snapshot, NULL, ids, sink_ctx, sink);
}

int aa_upload_http_source(aa_negotiation *n, const aa_session *session,
                          const aa_photo_source *source, const aa_upload_ids *ids,
                          void *sink_ctx, aa_write sink) {
    return post(n, session, source ? &source->photo : NULL, source, ids, sink_ctx, sink);
}
