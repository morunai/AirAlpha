#include "awdl_ibss.h"
#include <string.h>

enum { MAC = 24, ETHERNET = 14, AWDL = 16, IPV6 = 40, LENGTH_MAX = 1500 };
enum { ACTION = 0xd0, DATA = 0x08 };
static const uint8_t BSSID[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};

// A PSF or MIF: vendor category, Apple's OUI, AWDL, version 1.0, subtype.
static int is_action(const uint8_t *b, size_t n) {
    static const uint8_t head[6] = {127, 0x00, 0x17, 0xf2, 8, 0x10};
    return n >= AWDL && n <= AA_AWDL_IBSS_BODY_MAX && !memcmp(b, head, sizeof head) &&
           (b[6] == 0 || b[6] == 3);
}
// LLC/SNAP, AWDL's data header with its number at 10, and an IPv6 packet.
static int is_data(const uint8_t *b, size_t n) {
    static const uint8_t head[10] = {0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00, 0x03, 0x04};
    static const uint8_t tail[4] = {0, 0, 0x86, 0xdd};
    return n >= AWDL + IPV6 && n <= LENGTH_MAX && !memcmp(b, head, sizeof head) &&
           !memcmp(b + 12, tail, sizeof tail) && b[AWDL] >> 4 == 6;
}
static int is_peer(const uint8_t own[6], const uint8_t *mac) {
    static const uint8_t none[6] = {0};
    return !(mac[0] & 1) && memcmp(mac, none, 6) && memcmp(mac, own, 6);
}
static void header(uint8_t *out, uint8_t type, const uint8_t *to, const uint8_t *from) {
    memset(out, 0, MAC); // also the sequence number
    out[0] = type;
    memcpy(out + 4, to, 6);
    memcpy(out + 10, from, 6);
    memcpy(out + 16, BSSID, 6);
}
// Whether it is a whole frame of this type, for AWDL and with consistent addresses.
static int is_ours(const aa_awdl_frame *f, uint8_t type) {
    return f->data && f->length >= MAC && f->data[0] == type && !f->data[1] &&
           !memcmp(f->data + 4, f->to, 6) && !memcmp(f->data + 16, BSSID, 6);
}

int aa_awdl_ibss_action_out(const aa_awdl_frame *f, aa_awdl_ibss_action *a) {
    if (!is_ours(f, ACTION) || !is_action(f->data + MAC, f->length - MAC)) return 0;
    if (f->channel != 6 && f->channel != 44 && f->channel != 149) return 0;
    memcpy(a->to, f->to, 6);
    memcpy(a->bssid, BSSID, 6);
    a->channel = f->channel;
    a->mhz = (uint16_t)((f->channel == 6 ? 2407 : 5000) + 5 * f->channel);
    a->body = f->data + MAC;
    a->length = f->length - MAC;
    return 1;
}

size_t aa_awdl_ibss_data_out(const aa_awdl_frame *f, uint8_t out[AA_AWDL_IBSS_ETHERNET_MAX]) {
    if (!is_ours(f, DATA) || !is_data(f->data + MAC, f->length - MAC)) return 0;
    size_t n = f->length - MAC;
    memcpy(out, f->data + 4, 12); // destination and source
    out[12] = (uint8_t)(n >> 8);
    out[13] = (uint8_t)n;
    memcpy(out + ETHERNET, f->data + MAC, n);
    return ETHERNET + n;
}

size_t aa_awdl_ibss_action_in(const uint8_t own[6], const uint8_t *f, size_t length,
                              uint8_t out[AA_AWDL_FRAME_MAX]) {
    // Not fragments, encrypted ones or those with a longer header. Retries are fine.
    if (!f || length < MAC || f[0] != ACTION || f[1] & 0xc7 || f[22] & 15) return 0;
    if (!is_peer(own, f + 10) || !is_action(f + MAC, length - MAC)) return 0;
    header(out, ACTION, f + 4, f + 10);
    memcpy(out + MAC, f + MAC, length - MAC);
    return length;
}

size_t aa_awdl_ibss_data_in(const uint8_t own[6], const uint8_t *f, size_t length,
                            uint8_t out[AA_AWDL_FRAME_MAX]) {
    if (!f || length < ETHERNET) return 0;
    size_t n = (size_t)f[12] << 8 | f[13];
    if (n > length - ETHERNET || !is_data(f + ETHERNET, n)) return 0;
    if (!is_peer(own, f + 6) || (!(f[0] & 1) && memcmp(f, own, 6))) return 0;
    header(out, DATA, f, f + 6);
    memcpy(out + MAC, f + ETHERNET, n);
    return MAC + n;
}

int aa_awdl_ibss_rssi(int dbm) { return dbm < 0 && dbm >= -127 ? dbm : AA_AWDL_NO_RSSI; }
