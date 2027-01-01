#ifndef AIRALPHA_NEGOTIATION_H
#define AIRALPHA_NEGOTIATION_H
#include <stddef.h>
#include <stdint.h>

// AirDrop /Discover and /Ask for one receiver and one JPEG. Pure byte encoder
// and decoder: no sockets, clock, randomness or allocation.
//
//   aa_negotiation_init
//   aa_discover -> send -> aa_receive until AA_DISCOVERED
//   show receiver_name, wait for the user to choose it
//   aa_ask      -> send -> aa_receive until AA_ACCEPTED
//   aa_take_consent -> POST /Upload on that same connection, body by aa_upload
//
// Every error, including a bad argument or short buffer, ends in AA_FAILED.
// Nothing leaves AA_FAILED or AA_REFUSED except aa_negotiation_init.

// TLS ADAPTER CONTRACT. This module cannot inspect the handshake, so the
// adapter must uphold all of the following. Zero-initialised is rejected.
//  1. Fill aa_session only after a completed TLS 1.2 or 1.3 handshake, in which
//     the peer proved possession of the key hashed in peer_key.
//  2. Set auth only after real verification: the chain reaches a trust anchor
//     provisioned for this purpose, or the key equals a pin the user established
//     out of band. A pin learned from this connection is not a pin.
//  3. Never report a self-signed or unknown key as authenticated. AA_AUTH_OPEN says
//     that NOBODY checked who the peer is. Set it only if the caller asked for that,
//     see AA_TLS_ANYONE in tls_session.h. 1, 4, 5 and 6 hold for it as well.
//  4. Use a new nonzero id per connection. No 0-RTT, no renegotiation.
//  5. Write the whole request before feeding the reply. Pass only decrypted,
//     integrity-checked bytes to aa_receive.
//  6. Call aa_abort on deadline, user cancel, TLS error or early close. A close
//     after AA_DISCOVERED is normal, /Ask may use a new connection.
enum { AA_AUTH_NONE = 0, AA_AUTH_CHAIN = 1, AA_AUTH_PIN = 2, AA_AUTH_OPEN = 3 };
typedef struct {
    uint64_t id;          // unique per connection
    uint32_t tls_version; // 0x0303 or 0x0304
    uint32_t auth;        // AA_AUTH_CHAIN, AA_AUTH_PIN or AA_AUTH_OPEN
    uint8_t peer_key[32]; // SHA-256 of the peer SubjectPublicKeyInfo
    const char *host;     // Host header, e.g. "[fe80::1]:8770", no zone id
} aa_session;

typedef struct {
    const char *sender_name;  // shown in the receiver prompt, printable ASCII, 1-63
    const char *sender_model; // same limits. Describe the actual device
    const char *bundle_id;    // same limits. Public clients send com.apple.finder
    const char *sender_id;    // 12 lowercase hex digits, random
    const char *transfer_id;  // random UUID, 8-4-4-4-12 hex
    const char *basename;     // same rules as aa_upload
    const uint8_t *icon;      // optional JPEG 2000 (.jp2) preview, else NULL
    size_t icon_size;         // at most AA_ICON_MAX
    // Files[0].FileSize: bytes of the original JPEG, i.e. aa_photo.bytes or
    // aa_snapshot.bytes. Never body_bytes, which is the dvzip size. Below 8 GiB.
    // When set, aa_upload_http refuses a snapshot of any other length with
    // AA_PB_CONSENT, writing nothing and using up the consent. This compares
    // lengths only: other content of the same name and length is not detected.
    // 0 omits the key and the length check, as before this field existed.
    uint64_t file_size;
} aa_offer;

typedef enum {
    AA_FAILED = 0, // protocol, authentication or caller error. Send nothing more
    AA_IDLE,
    AA_DISCOVERING,
    AA_DISCOVERED,
    AA_ASKING,
    AA_ACCEPTED,
    AA_REFUSED,    // final HTTP status other than 200, see http_status.
                   // Not proof that a person tapped Decline
    AA_CONSUMED    // consent already handed out
} aa_state;

enum { AA_RESPONSE_MAX = 16384, AA_ICON_MAX = 65536,
       AA_DISCOVER_MAX = 1024, AA_ASK_MAX = 3072 /* plus icon_size */ };

// Read the first four fields, treat the rest as private to this library.
typedef struct {
    aa_state state;
    int http_status;
    char receiver_name[256];  // UTF-8, untrusted display text, never an identity
    char receiver_model[128]; // may be empty
    uint64_t session;
    uint8_t peer_key[32];
    char basename[64];
    char transfer_id[37]; // as sent in /Ask, aa_upload_http requires the same one
    uint64_t file_size;   // as sent in /Ask, 0 if it was not declared
    int phase, chunked, have_length;
    unsigned headers, informational;
    size_t line_size, body_size, remaining;
    char line[1024];
    uint8_t body[AA_RESPONSE_MAX];
} aa_negotiation;

void aa_negotiation_init(aa_negotiation *);
// Write a complete HTTP request to out. Return its size, or 0 on failure.
size_t aa_discover(aa_negotiation *, const aa_session *, uint8_t *out, size_t cap);
// Requires AA_DISCOVERED and the same peer_key that answered /Discover.
size_t aa_ask(aa_negotiation *, const aa_session *, const aa_offer *,
              uint8_t *out, size_t cap);
// Feed reply bytes in any split. Returns the new state.
aa_state aa_receive(aa_negotiation *, const aa_session *, const uint8_t *, size_t);
void aa_abort(aa_negotiation *);
// One use. Returns the offered basename if the receiver accepted on this exact
// session, otherwise NULL. Send no photo bytes without it. The pointer lives
// as long as the negotiation.
const char *aa_take_consent(aa_negotiation *, const aa_session *);
#endif
