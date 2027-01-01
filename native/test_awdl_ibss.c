// Offline test of awdl_ibss.c, run by test_awdl_ibss.py. Includes test_awdl_netif.c for its
// two nodes and the air, and puts the codec between each node and the air, with a model of
// the driver and firmware that is not taken from a real one.
// CASE FILE: codec, captures, or transfer|shared|linkloss|retry of the simulation. FILE has
// frames from the air, each after its length in 2 bytes, low byte first.
#include "awdl_ibss.h"
#include "awdl_netif.h"
#include <fcntl.h>
static int via_add(aa_awdl_netif *, const aa_awdl_config *, uint64_t (*)(void *), aa_awdl_netif_peer, void *);
static int via_receive(aa_awdl_netif *, const uint8_t *, size_t, uint64_t, int);
static int via_take(aa_awdl_netif *, aa_awdl_frame *);
#define aa_awdl_netif_add via_add
#define aa_awdl_netif_receive via_receive
#define aa_awdl_netif_take_frame via_take
#define main netif_main
#include "test_awdl_netif.c"
#undef aa_awdl_netif_add
#undef aa_awdl_netif_receive
#undef aa_awdl_netif_take_frame
#undef main

enum { ETHERNET = 14, GUARD = 0xa5 };
static const uint8_t BSSID[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
static unsigned actions_out, data_out, actions_in, data_in;

// The model.

// What the firmware puts on the air.
static size_t firmware_send(const uint8_t own[6], const aa_awdl_ibss_action *a, const uint8_t *e,
                            size_t n, uint8_t *air) {
    static uint16_t sequence = 0xabc0;
    const uint8_t *body = a ? a->body : e + ETHERNET;
    size_t length = a ? a->length : (size_t)(e[12] << 8 | e[13]);
    CHECK(a || n == ETHERNET + length);
    CHECK(!a || (!memcmp(a->bssid, BSSID, 6) && a->channel == 44 && a->mhz == 5220));
    air[0] = a ? ACTION : DATA; air[1] = 0; air[2] = 0x2c; air[3] = 0;
    memcpy(air + 4, a ? a->to : e, 6);
    memcpy(air + 10, a ? own : e + 6, 6);
    memcpy(air + 16, BSSID, 6);
    sequence += 16;
    air[22] = (uint8_t)sequence; air[23] = (uint8_t)(sequence >> 8);
    memcpy(air + MAC, body, length);
    return MAC + length;
}
// What the driver gives for a frame from the air: nl80211's for an action, else 802.3.
static size_t driver_receive(const uint8_t own[6], const uint8_t *air, size_t n, uint8_t *out) {
    if ((air[0] & 0xfc) == ACTION) {
        memcpy(out, air, n);
        out[1] = out[2] = out[3] = out[22] = out[23] = 0;
        memcpy(out + 4, own, 6); // bcmdhd puts its own address here
        return n;
    }
    size_t at = air[0] & 0x80 ? MAC + 2 : MAC; // QoS
    memcpy(out, air + 4, 12);
    out[12] = (uint8_t)((n - at) >> 8); out[13] = (uint8_t)(n - at);
    memcpy(out + ETHERNET, air + at, n - at);
    return ETHERNET + n - at;
}
static size_t codec_in(const uint8_t own[6], int action, const uint8_t *f, size_t n, uint8_t *out) {
    size_t r = action ? aa_awdl_ibss_action_in(own, f, n, out) : aa_awdl_ibss_data_in(own, f, n, out);
    CHECK(r <= AA_AWDL_FRAME_MAX);
    return r;
}
// Through the codec and the model to the air.
static size_t codec_out(const uint8_t own[6], const aa_awdl_frame *f, uint8_t *air) {
    uint8_t e[AA_AWDL_IBSS_ETHERNET_MAX + 1];
    aa_awdl_ibss_action a;
    e[sizeof e - 1] = GUARD;
    int action = aa_awdl_ibss_action_out(f, &a);
    size_t n = aa_awdl_ibss_data_out(f, e);
    CHECK(action + !!n <= 1 && e[sizeof e - 1] == GUARD);
    if (!action && !n) return 0;
    n = firmware_send(own, action ? &a : NULL, e, n, air);
    // All but the duration and the sequence number are the same again.
    CHECK(n == f->length && !memcmp(air, f->data, 2) && !memcmp(air + 4, f->data + 4, 18));
    CHECK(!memcmp(air + MAC, f->data + MAC, n - MAC));
    uint8_t echo[AA_AWDL_FRAME_MAX + ETHERNET], out[AA_AWDL_FRAME_MAX];
    CHECK(!codec_in(own, action, echo, driver_receive(own, air, n, echo), out));
    if (action) ++actions_out; else ++data_out;
    return n;
}

// The simulation.

static int retry;
static int via_add(aa_awdl_netif *n, const aa_awdl_config *config, uint64_t (*clock)(void *),
                   aa_awdl_netif_peer peer, void *ctx) {
    aa_awdl_config c = *config;
    if (retry && !child) c.shared = 2;
    return aa_awdl_netif_add(n, &c, clock, peer, ctx);
}
static int via_receive(aa_awdl_netif *n, const uint8_t *air, size_t length, uint64_t at, int rssi) {
    uint8_t f[AA_AWDL_FRAME_MAX + ETHERNET], out[AA_AWDL_FRAME_MAX];
    int action = air[0] == ACTION;
    size_t k = codec_in(n->config.mac, action, f, driver_receive(n->config.mac, air, length, f), out);
    if (!memcmp(air + 10, n->config.mac, 6)) CHECK(!k);
    else CHECK(k == length && !memcmp(out + 10, air + 10, 12) && !memcmp(out + MAC, air + MAC, k - MAC));
    if (action) ++actions_in; else ++data_in;
    return aa_awdl_netif_receive(n, out, k, at, aa_awdl_ibss_rssi(action ? rssi : 0));
}
static int via_take(aa_awdl_netif *n, aa_awdl_frame *f) {
    static uint8_t air[AA_AWDL_FRAME_MAX];
    if (!aa_awdl_netif_take_frame(n, f)) return 0;
    size_t length = codec_out(n->config.mac, f, air);
    CHECK(length == f->length);
    f->data = air;
    return 1;
}

// Bytes.

// The golden frame of owly-awdl's frame.rs (MIT), here with a whole IPv6 header.
static const uint8_t GOLDEN[MAC + AWDL + 40] = {
    0x08, 0x00, 0x00, 0x00, 0x86, 0x08, 0x04, 0x8a, 0x2b, 0xf4, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x25, 0x00, 0xff, 0x94, 0x73, 0x30, 0x12,
    0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00, 0x03, 0x04, 0x07, 0x00, 0x00, 0x00, 0x86, 0xdd,
    0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3b, 0x40};
static const uint8_t ETHERNET_HEAD[ETHERNET + AWDL] = {
    0x86, 0x08, 0x04, 0x8a, 0x2b, 0xf4, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x38,
    0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00, 0x03, 0x04, 0x07, 0x00, 0x00, 0x00, 0x86, 0xdd};
static const uint8_t ACTION_HEAD[7] = {127, 0x00, 0x17, 0xf2, 8, 0x10, 3};
static const uint8_t A[6] = {2, 0, 0, 0, 0, 1}, B[6] = {0x86, 0x08, 0x04, 0x8a, 0x2b, 0xf4};

static aa_awdl_frame as_frame(const uint8_t *data, size_t length) {
    aa_awdl_frame f = {.data = data, .length = length, .channel = 44};
    memcpy(f.to, data + 4, 6);
    return f;
}
static int accepted_out(const uint8_t *data, size_t length) {
    uint8_t air[AA_AWDL_FRAME_MAX];
    aa_awdl_frame f = as_frame(data, length);
    return codec_out(data + 10, &f, air) != 0;
}
// Calls it with a copy that ends where its allocation does, which a guard byte follows.
static size_t in(int action, const uint8_t *f, size_t n, uint8_t *out) {
    uint8_t *copy = malloc(n + 1);
    CHECK(copy);
    memcpy(copy, f, n);
    copy[n] = GUARD;
    memset(out, GUARD, AA_AWDL_FRAME_MAX + 1);
    size_t r = codec_in(B, action, copy, n, out);
    for (size_t i = r; i <= AA_AWDL_FRAME_MAX; ++i) CHECK(out[i] == GUARD);
    free(copy);
    return r;
}

// Changes each bit of the first bytes of a good frame. open says for each byte: '.' it must be
// refused, 'x' it must not, '?' it depends and is tested elsewhere.
static void bits(int action, const uint8_t *good, size_t n, size_t checked, const char *open) {
    uint8_t f[200], out[AA_AWDL_FRAME_MAX + 1];
    CHECK(strlen(open) == checked);
    for (size_t i = 0; i < checked; ++i) for (int bit = 0; bit < 8 && open[i] != '?'; ++bit) {
        memcpy(f, good, n);
        f[i] ^= (uint8_t)(1 << bit);
        CHECK(!in(action, f, n, out) == (open[i] == '.'));
    }
}

static void case_codec(void) {
    uint8_t f[AA_AWDL_FRAME_MAX + 100] = {0}, e[AA_AWDL_IBSS_ETHERNET_MAX + 1], out[AA_AWDL_FRAME_MAX + 1];
    aa_awdl_ibss_action a;

    // Data, byte by byte.
    aa_awdl_frame g = as_frame(GOLDEN, sizeof GOLDEN);
    CHECK(aa_awdl_ibss_data_out(&g, e) == 70 && !aa_awdl_ibss_action_out(&g, &a));
    CHECK(!memcmp(e, ETHERNET_HEAD, sizeof ETHERNET_HEAD) && !memcmp(e + 30, GOLDEN + 40, 40));
    CHECK(in(0, e, 70, out) == sizeof GOLDEN);
    memcpy(f, GOLDEN, sizeof GOLDEN);
    f[22] = f[23] = 0; // the number is gone
    CHECK(!memcmp(out, f, sizeof GOLDEN));
    for (size_t n = 0; n < 70; ++n) CHECK(!in(0, e, n, out) && !in(1, e, n, out));
    memcpy(f, e, 70);
    memset(f + 70, 0xee, 30); // padding goes
    CHECK(in(0, f, 100, out) == sizeof GOLDEN && !memcmp(out + 40, GOLDEN + 40, 40));
    //  destination source length  LLC/SNAP  head number pad type
    bits(0, e, 70, 31, "?....." "??????" "..........." "." "xx" "...." "?");
    e[6] = 3; CHECK(!in(0, e, 70, out)); // source: a group, none, ourselves
    memset(e + 6, 0, 6); CHECK(!in(0, e, 70, out));
    memcpy(e + 6, B, 6); CHECK(!in(0, e, 70, out));
    memcpy(e + 6, A, 6); CHECK(in(0, e, 70, out));
    memcpy(e, (const uint8_t[]){0x33, 0x33, 0, 0, 0, 0xfb}, 6); CHECK(in(0, e, 70, out));
    memcpy(e, A, 6); CHECK(!in(0, e, 70, out));
    memcpy(e, B, 6);
    e[12] = 0x86; e[13] = 0xdd; CHECK(!in(0, e, 70, out)); // Ethernet II
    e[12] = 0; e[13] = 55; CHECK(!in(0, e, 70, out)); // no whole IPv6 header
    e[13] = 57; CHECK(!in(0, e, 70, out));

    // The longest, and one more.
    memset(f, 0, sizeof f);
    memcpy(f, GOLDEN, sizeof GOLDEN);
    CHECK(accepted_out(f, MAC + 1500) && !accepted_out(f, MAC + 1501));
    CHECK(accepted_out(f, MAC + AWDL + 40) && !accepted_out(f, MAC + AWDL + 39));
    for (size_t n = 0; n < MAC + AWDL + 40; ++n) CHECK(!accepted_out(f, n));
    for (int n = 1500; n <= 1501; ++n) {
        memcpy(e, ETHERNET_HEAD, sizeof ETHERNET_HEAD);
        uint8_t big[ETHERNET + 1501] = {0};
        memcpy(big, e, sizeof ETHERNET_HEAD);
        big[30] = 0x60; big[12] = (uint8_t)(n >> 8); big[13] = (uint8_t)n;
        CHECK(in(0, big, ETHERNET + (size_t)n, out) == (n == 1500 ? MAC + 1500 : 0));
    }
    // What the firmware could not send as it is.
    static const struct { uint8_t at, value; } wrong[] = {
        {0, 0x88}, {0, 0xd0}, {0, 0x80}, {1, 1}, {1, 0x40}, {4, 0x88}, {16, 1}, {21, 0}, {24, 0xab},
        {29, 0}, {31, 6}, {32, 4}, {36, 1}, {39, 0}, {40, 0x45}};
    for (size_t i = 0; i < sizeof wrong / sizeof *wrong; ++i) {
        memcpy(f, GOLDEN, sizeof GOLDEN);
        f[wrong[i].at] = wrong[i].value;
        g = as_frame(f, sizeof GOLDEN);
        if (wrong[i].at == 4) memcpy(g.to, GOLDEN + 4, 6); // to does not fit the frame
        CHECK(!aa_awdl_ibss_data_out(&g, e) && !aa_awdl_ibss_action_out(&g, &a));
    }

    // Action frames.
    memset(f, 0, sizeof f);
    f[0] = ACTION;
    memset(f + 4, 0xff, 6);
    memcpy(f + 10, A, 6);
    memcpy(f + 16, BSSID, 6);
    f[22] = 0x50;
    memcpy(f + MAC, ACTION_HEAD, 7);
    for (int i = 7; i < 100; ++i) f[MAC + i] = (uint8_t)i;
    size_t n = MAC + 100;
    static const struct { uint8_t channel; uint16_t mhz; } channels[] = {{6, 2437}, {44, 5220}, {149, 5745}};
    for (int i = 0; i < 3; ++i) {
        g = as_frame(f, n);
        g.channel = channels[i].channel;
        CHECK(aa_awdl_ibss_action_out(&g, &a) == 1 && !aa_awdl_ibss_data_out(&g, e));
        CHECK(a.channel == g.channel && a.mhz == channels[i].mhz && a.length == 100);
        CHECK(a.body == f + MAC && !memcmp(a.to, f + 4, 6) && !memcmp(a.bssid, BSSID, 6));
    }
    g.channel = 36; CHECK(!aa_awdl_ibss_action_out(&g, &a));
    CHECK(accepted_out(f, n) && accepted_out(f, MAC + 1800) && !accepted_out(f, MAC + 1801));
    for (size_t k = 0; k < MAC + AWDL; ++k) CHECK(!accepted_out(f, k) && !in(1, f, k, out));
    CHECK(in(1, f, MAC + 1800, out) && !in(1, f, MAC + 1801, out) && !in(1, f, sizeof f, out));
    memcpy(f + 4, B, 6); // as bcmdhd gives it, without a BSSID when it cannot tell
    memset(f + 16, 0, 6);
    CHECK(in(1, f, n, out) == n && !out[22] && !memcmp(out + 16, BSSID, 6));
    CHECK(!memcmp(out + 4, f + 4, 12) && !memcmp(out + MAC, f + MAC, 100));
    //  type flags duration receiver source BSSID number category..version
    bits(1, f, n, MAC + 6, "." "?" "xx" "xxxxxx" "??????" "xxxxxx" "?x" "......");
    for (int i = 0; i < 256; ++i) {
        f[1] = (uint8_t)i; CHECK(!in(1, f, n, out) == !!(i & 0xc7)); f[1] = 0;
        f[22] = (uint8_t)i; CHECK(!in(1, f, n, out) == !!(i & 15)); f[22] = 0;
        f[MAC + 6] = (uint8_t)i; CHECK(!in(1, f, n, out) == (i != 0 && i != 3)); f[MAC + 6] = 3;
    }
    f[10] = 3; CHECK(!in(1, f, n, out));
    memset(f + 10, 0, 6); CHECK(!in(1, f, n, out));
    memcpy(f + 10, B, 6); CHECK(!in(1, f, n, out));
    memcpy(f + MAC, (const uint8_t[]){3, 0, 1, 2, 16, 0, 0}, 7); // Block Ack request
    memcpy(f + 10, A, 6); CHECK(!in(1, f, n, out));
    CHECK(!aa_awdl_ibss_data_in(B, NULL, 0, out) && !aa_awdl_ibss_action_in(B, NULL, 0, out));
    CHECK(aa_awdl_ibss_rssi(0) == AA_AWDL_NO_RSSI && aa_awdl_ibss_rssi(-60) == -60);
    CHECK(aa_awdl_ibss_rssi(-127) == -127 && aa_awdl_ibss_rssi(-128) == AA_AWDL_NO_RSSI);
    CHECK(aa_awdl_ibss_rssi(5) == AA_AWDL_NO_RSSI);

    // Garbage and damage: what is accepted must be a frame that the other way accepts.
    memcpy(f + MAC, ACTION_HEAD, 7);
    unsigned good = 0, bad = 0;
    for (int i = 0; i < 300000; ++i) {
        uint8_t b[200];
        int action = i & 1;
        size_t k = action ? n : 70;
        memcpy(b, action ? f : ETHERNET_HEAD, action ? n : sizeof ETHERNET_HEAD);
        if (!action) memcpy(b + 30, GOLDEN + 40, 40);
        if (!(rnd() % 8)) for (size_t j = 0; j < k; ++j) b[j] = (uint8_t)rnd();
        for (uint32_t j = rnd() % 4; j; --j) b[rnd() % k] = (uint8_t)rnd();
        if (!(rnd() % 4)) k = rnd() % (k + 1);
        size_t r = in(action, b, k, out);
        if (r) { ++good; CHECK(accepted_out(out, r)); } else ++bad;
    }
    CHECK(good > 50000 && bad > 50000);
}

// Frames of real iPhones and of owly, recorded by others.
static void case_captures(const char *path) {
    static uint8_t f[65536], e[65536], out[AA_AWDL_FRAME_MAX + 1], again[AA_AWDL_FRAME_MAX];
    static const uint8_t other[6] = {2, 0xee, 0, 0, 0, 1};
    unsigned count[3] = {0};
    uint8_t size_bytes[2];
    child = 0;
    CHECK((link_fd = open(path, O_RDONLY)) >= 0);
    while (all(0, size_bytes, 2)) {
        size_t n = size_bytes[0] | (size_t)size_bytes[1] << 8;
        CHECK(n > MAC + 2 && all(0, f, n) && !memcmp(f + 16, BSSID, 6));
        int action = f[0] == ACTION, qos = f[0] == 0x88;
        CHECK(action || qos || f[0] == DATA);
        const uint8_t *own = f[4] & 1 ? other : f + 4;
        size_t k = codec_in(own, action, e, driver_receive(own, f, n, e), out);
        if (action && f[MAC] == 3) { CHECK(!k); ++count[2]; continue; } // Block Ack
        size_t at = qos ? MAC + 2 : MAC;
        CHECK(k == n - at + MAC && !memcmp(out + MAC, f + at, n - at) && !memcmp(out + 10, f + 10, 12));
        aa_awdl_frame g = as_frame(out, k);
        CHECK(codec_out(out + 10, &g, again) == k);
        ++count[!action];
    }
    printf("  %u action and %u data frames, %u for Block Ack ignored\n", count[0], count[1], count[2]);
    CHECK(count[0] > 4000 && count[1] > 4000 && count[2]);
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    if (!strcmp(argv[1], "codec")) { case_codec(); return 0; }
    if (!strcmp(argv[1], "captures")) { case_captures(argv[2]); return 0; }
    retry = !strcmp(argv[1], "retry");
    char transfer[] = "transfer", *arguments[] = {argv[0], retry ? transfer : argv[1], NULL};
    int result = netif_main(2, arguments);
    printf("  through the codec: %u and %u action, %u and %u data frames\n", actions_out, actions_in,
           data_out, data_in);
    return result ? result : !(actions_out > 50 && actions_in > 50 && data_out > 100 && data_in > 100);
}
