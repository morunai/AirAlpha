#ifndef AIRALPHA_UPLOAD_HTTP_H
#define AIRALPHA_UPLOAD_HTTP_H
#include "negotiation.h"
#include "snapshot.h"

// POST /Upload: request headers, then the aa_snapshot_upload body in chunked
// framing, one chunk per dvzip block. Writes the request only. Reading the
// final HTTP reply is separate work, so success here is not proof of receipt.

// No unused consent for this connection, or the filename, transfer ID or declared
// JPEG length (aa_offer.file_size, if nonzero) differs from the accepted offer.
enum { AA_PB_CONSENT = -8 };

typedef struct {
    // Required, 8-4-4-4-12 hex. MUST be the transfer_id given to aa_ask. This
    // is enforced: a different value is refused with AA_PB_CONSENT.
    const char *transfer_id;
    // Optional, NULL omits the header. PR 207 sends random values for both.
    // Whether a receiver needs them has not been tested here.
    const char *pseudonym;  // "pseud:" and 22 base64url characters
    const char *push_token; // 64 hex digits
} aa_upload_ids;

// Uses up the consent in every case, so call it once per accepted /Ask. session
// must describe the connection that sink writes to. sink follows aa_write: a
// short write must be reported as nonzero.
//
// AA_PB_OK: the whole request was written and the state is AA_CONSUMED.
// AA_PB_CONSENT, AA_PB_ARGUMENT: nothing was written.
// AA_PB_TRANSFER: the request may be partly written and is never terminated.
// Close the connection, do not reuse it.
// Errors end in AA_FAILED, except that AA_REFUSED stays AA_REFUSED.
int aa_upload_http(aa_negotiation *, const aa_session *, const aa_snapshot *,
                   const aa_upload_ids *, void *sink_ctx, aa_write sink);

// The same request with the same rules, its JPEG taken from a source that is primed
// before the first byte. Also returns AA_PB_SOURCE: priming failed, nothing was written.
// A source that fails later gives AA_PB_TRANSFER, and the last chunk is never sent.
int aa_upload_http_source(aa_negotiation *, const aa_session *, const aa_photo_source *,
                          const aa_upload_ids *, void *sink_ctx, aa_write sink);
#endif
