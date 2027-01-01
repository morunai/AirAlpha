#ifndef AIRALPHA_TLS_PHOTO_H
#define AIRALPHA_TLS_PHOTO_H
#include "photo_transfer.h"
#include "tls_writer.h"

// The entry point for sending a photo over TLS. Use it instead of passing aa_tls_write to
// aa_photo_transfer_send, which cannot tell that the sink is another connection.
//
// aa_photo_transfer_send with the session that w verified and is pinned to. There
// is no session argument, so consent and bytes cannot be for different connections.
// The consent in t must come from w's connection. This is checked before any byte
// is written, and aa_tls_write verifies the connection again on every write.
//
// Same return codes and rules as aa_photo_transfer_send. In particular:
// AA_PB_CONSENT: nothing was written. w is for another connection than the ask, is
//   NULL or was never opened, or the photo was not accepted.
// AA_PB_SOURCE: nothing was written, the source of the ask could not be primed.
// AA_PB_TRANSFER: the connection, source or writer failed, possibly before the first byte.
// Any call with an open ask uses up t, also a refused one. Calling again, even with
// the right writer, returns AA_PB_ARGUMENT and writes nothing. Send a new /Ask.
//
// w must be NULL, zeroed or set by aa_tls_writer_init.
int aa_tls_photo_send(aa_photo_transfer *t, aa_tls_writer *w,
                      const char *pseudonym, const char *push_token);
#endif
