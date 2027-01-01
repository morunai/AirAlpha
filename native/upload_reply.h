#ifndef AIRALPHA_UPLOAD_REPLY_H
#define AIRALPHA_UPLOAD_REPLY_H
#include "negotiation.h" // aa_session and AA_RESPONSE_MAX only

// Final HTTP reply to one POST /Upload. Pure byte parser: no sockets, clock,
// allocation or retry. Does not need negotiation.c at link time.
//
//   aa_take_consent
//   aa_reply_begin       before the first /Upload byte, same session
//   write the request    aa_reply_receive may run meanwhile, a receiver can
//                        reject early. On AA_REPLY_REJECTED stop writing
//   aa_reply_sent        only after every byte, including the last chunk
//                        "0\r\n\r\n", was written successfully
//   aa_reply_receive     until the outcome is not AA_REPLY_WAITING
//   aa_reply_end         on deadline, cancel, write or TLS error, or close
//
// No outcome permits an automatic retry. After AA_REPLY_UNKNOWN the photo may
// already be on the receiver, so sending again can duplicate it. Ask the user.
typedef enum {
    AA_REPLY_UNKNOWN = 0,  // delivery unknown: reply missing, truncated, malformed
                           // or 2xx other than 200, or the request was not fully
                           // written. Final
    AA_REPLY_WAITING,
    AA_REPLY_ACKNOWLEDGED, // whole request written and a complete 200 received.
                           // Not proof that a photo was saved or can be opened
    AA_REPLY_REJECTED      // complete 3xx, 4xx or 5xx. Not proof of a user action,
                           // nor that the receiver kept nothing
} aa_reply_outcome;

// Read the first two fields, treat the rest as private.
typedef struct {
    aa_reply_outcome outcome;
    int http_status;   // final status seen, 0 if none. Diagnostic only: it may be
                       // 200 while the outcome is AA_REPLY_UNKNOWN
    uint64_t session;
    uint8_t peer_key[32];
    int sent, phase, status, http10, chunked, have_length;
    unsigned fields, informational;
    size_t line_size, body_size, remaining;
    char line[1024];
} aa_reply;

// Each returns the current outcome. Use one aa_reply per /Upload request.
aa_reply_outcome aa_reply_begin(aa_reply *, const aa_session *);
// A complete 200 that arrives early stays AA_REPLY_WAITING until this call.
aa_reply_outcome aa_reply_sent(aa_reply *);
// Feed decrypted reply bytes in any split. Extra bytes after a complete reply
// make the outcome AA_REPLY_UNKNOWN.
aa_reply_outcome aa_reply_receive(aa_reply *, const aa_session *, const uint8_t *, size_t);
// No more bytes will come. close_notify is nonzero only if the peer's TLS
// close_notify alert was received, never for a bare TCP close, reset or timeout.
// It completes a reply that has neither Content-Length nor chunked framing.
// Never returns AA_REPLY_WAITING. Keeps an outcome that was already final.
aa_reply_outcome aa_reply_end(aa_reply *, int close_notify);
#endif
