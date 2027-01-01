#include "tls_photo.h"

int aa_tls_photo_send(aa_photo_transfer *t, aa_tls_writer *w,
                      const char *pseudonym, const char *push_token) {
    // Without a valid session the consent check refuses, and still uses up t.
    return aa_photo_transfer_send(t, w ? &w->session : 0, pseudonym, push_token,
                                  w, aa_tls_write);
}
