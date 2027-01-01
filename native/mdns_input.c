#include "mdns_input.h"

enum { MDNS_PORT = 5353, DNS_HEADER = 12 };
static const uint8_t GROUP[16] = {0xff, 2, [15] = 0xfb};

static int link_local(const uint8_t *a) { return a[0] == 0xfe && (a[1] & 0xc0) == 0x80; }

static int same(const uint8_t *a, const uint8_t *b) {
    for (int i = 0; i < 16; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

// Same order as aa_mdns_rx_check.
int aa_mdns_input_feed(aa_link_search *s, const aa_mdns_input *in, uint64_t now) {
    if (!s || !in || !in->payload || !in->link.scope_id || (in->local && !link_local(in->local)))
        return AA_MDNS_INPUT_ARGUMENT;
    if (in->length < DNS_HEADER || in->length > AA_MAX_PACKET) return AA_MDNS_INPUT_LENGTH;
    if (in->source_port != MDNS_PORT || !link_local(in->source)) return AA_MDNS_INPUT_SOURCE;
    if (in->interface != in->link.scope_id) return AA_MDNS_INPUT_INTERFACE;
    // A bound socket would have checked the port.
    if (in->destination_port != MDNS_PORT ||
        (!same(in->destination, GROUP) && (!in->local || !same(in->destination, in->local))))
        return AA_MDNS_INPUT_DESTINATION;
    return aa_link_search_response(s, in->link, now, in->payload, in->length);
}
