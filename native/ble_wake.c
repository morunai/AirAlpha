#include "ble_wake.h"

enum { COMMAND = 1, EVENT = 4, COMPLETE = 0x0e, STATUS = 0x0f };
enum { SET_ADDRESS = 0x2005, SET_PARAMETERS = 0x2006, SET_DATA = 0x2008, ENABLE = 0x200a };

// Zeroes the parameters and returns where they start.
static uint8_t *command(uint8_t *out, unsigned opcode, uint8_t size) {
    out[0] = COMMAND;
    out[1] = (uint8_t)opcode;
    out[2] = (uint8_t)(opcode >> 8);
    out[3] = size;
    for (unsigned i = 0; i < size; ++i) out[4 + i] = 0;
    return out + 4;
}

size_t aa_ble_wake_stop(uint8_t out[AA_BLE_WAKE_MAX]) {
    if (!out) return 0;
    command(out, ENABLE, 1);
    return 5;
}

size_t aa_ble_wake_start(unsigned step, const uint8_t address[6], const uint8_t tag[3],
                         uint8_t out[AA_BLE_WAKE_MAX]) {
    uint8_t *p;
    if (!address || !out) return 0;
    switch (step) {
    case 0:
        return aa_ble_wake_stop(out);
    case 1:
        p = command(out, SET_ADDRESS, 6);
        for (int i = 0; i < 6; ++i) p[i] = address[i];
        p[5] = (p[5] & 0x3f) | 0x40; // looks like a resolvable private address
        return 10;
    case 2:
        p = command(out, SET_PARAMETERS, 15);
        // Every 100 ms, or 20 to 30 ms for version 1, in units of 0.625 ms, connectable (type 0)
        p[0] = tag ? 0xa0 : 0x20;
        p[2] = tag ? 0xa0 : 0x30;
        p[5] = 1;    // own address is the random one
        p[13] = 7;   // all three advertising channels
        return 19;
    case 3: {
        // Flags, then Apple's manufacturer data: type 5 (AirDrop) with 8 bytes, the version,
        // four 2-byte contact hashes and a zero byte. The 8 are zero in version 1, and 0x40,
        // the tag and 4 zeros in version 3.
        static const uint8_t head[] = {27, 2, 0x01, 0x1a, 23, 0xff, 0x4c, 0x00, 0x05, 18};
        p = command(out, SET_DATA, 32);
        for (unsigned i = 0; i < sizeof head; ++i) p[i] = head[i];
        p += sizeof head;
        p[0] = tag ? 0x40 : 0;
        for (int i = 0; tag && i < 3; ++i) p[1 + i] = tag[i];
        p[8] = tag ? 3 : 1;
        return 36;
    }
    case 4:
        *command(out, ENABLE, 1) = 1;
        return 5;
    default:
        return 0;
    }
}

int aa_ble_wake_done(const uint8_t *sent, const uint8_t *in, size_t size) {
    if (!sent || (!in && size)) return -1;
    while (size) {
        if (in[0] != EVENT) return -1;
        if (size < 3 || size < 3u + in[2]) return 0;
        // Complete: packets, opcode, status. Status: status, packets, opcode, for an error.
        if (in[1] == COMPLETE && in[2] >= 4 && in[4] == sent[1] && in[5] == sent[2])
            return in[6] ? -1 : 1;
        if (in[1] == STATUS && in[2] >= 4 && in[5] == sent[1] && in[6] == sent[2]) return -1;
        size -= 3u + in[2];
        in += 3u + in[2];
    }
    return 0;
}
