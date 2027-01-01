#include "photo_transfer.h"

enum { FRESH = 0, ASKED, SPENT };

// False for a copy of t, so that one consent cannot be spent once per copy.
static int asked(const aa_photo_transfer *t) {
    return t && t->stage == ASKED && t->self == t;
}

static void release(aa_photo_transfer *t) {
    t->held = (aa_snapshot){0}; // the caller may now reuse the RAM
    t->self = 0;
}

size_t aa_photo_transfer_ask(aa_photo_transfer *t, aa_negotiation *n, const aa_session *session,
                             const aa_snapshot *snapshot, const aa_offer *offer,
                             uint8_t *out, size_t cap) {
    if (!t || t->stage != FRESH || t->reply.session) return 0;
    t->stage = SPENT;
    // aa_body_size is 0 for an empty JPEG or an unusable name, and is bounded.
    if (!n || !offer || !snapshot || !snapshot->data || !snapshot->body_bytes ||
        snapshot->body_bytes != aa_body_size(snapshot->name, snapshot->bytes)) {
        aa_abort(n);
        return 0;
    }
    aa_offer o = *offer;
    o.basename = snapshot->name;
    o.file_size = snapshot->bytes;
    // Moved, not shared: no later use of the caller's object can give t consent.
    t->negotiation = *n;
    aa_abort(n);
    size_t size = aa_ask(&t->negotiation, session, &o, out, cap);
    if (!size) return 0;
    t->held = *snapshot; // metadata and pointer only
    t->self = t;
    t->stage = ASKED;
    return size;
}

aa_state aa_photo_transfer_receive(aa_photo_transfer *t, const aa_session *session,
                                   const uint8_t *p, size_t size) {
    return asked(t) ? aa_receive(&t->negotiation, session, p, size) : AA_FAILED;
}

void aa_photo_transfer_abort(aa_photo_transfer *t) {
    if (!asked(t)) return;
    t->stage = SPENT;
    aa_abort(&t->negotiation);
    release(t);
}

int aa_photo_transfer_send(aa_photo_transfer *t, const aa_session *session,
                           const char *pseudonym, const char *push_token,
                           void *sink_ctx, aa_write sink) {
    if (!asked(t)) return AA_PB_ARGUMENT;
    t->stage = SPENT; // first, so that the sink cannot start a second send
    aa_upload_ids ids = {t->negotiation.transfer_id, pseudonym, push_token};
    int rc = aa_transfer_send(&t->reply, &t->negotiation, session, &t->held, &ids, sink_ctx, sink);
    release(t);
    return rc;
}
