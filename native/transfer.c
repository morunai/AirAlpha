#include "transfer.h"

typedef struct {
    const aa_reply *reply;
    void *ctx;
    aa_write sink;
} gate;

static int pass(void *ctx, const uint8_t *p, size_t n) {
    gate *g = ctx;
    return g->reply->outcome == AA_REPLY_WAITING ? g->sink(g->ctx, p, n) : -1;
}

int aa_transfer_send(aa_reply *reply, aa_negotiation *n, const aa_session *session,
                     const aa_snapshot *snapshot, const aa_upload_ids *ids,
                     void *sink_ctx, aa_write sink) {
    // A begun reply always has a nonzero session ID.
    if (!reply || reply->session) return AA_PB_ARGUMENT;
    // If this fails, the same session checks make aa_upload_http write nothing.
    aa_reply_begin(reply, session);
    gate g = {reply, sink_ctx, sink};
    int rc = aa_upload_http(n, session, snapshot, ids, &g, sink ? pass : 0);
    if (rc == AA_PB_OK) aa_reply_sent(reply);
    else aa_reply_end(reply, 0); // keeps a rejection, never leaves it waiting
    return rc;
}
