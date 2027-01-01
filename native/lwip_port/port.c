#define _POSIX_C_SOURCE 200809L
#include "port.h"
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/sys.h"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <time.h>

// The values after lwIP's own defaults, so that a renamed option cannot be lost silently.
#if !NO_SYS || LWIP_SOCKET || LWIP_NETCONN || LWIP_IPV4 || !LWIP_IPV6 || !LWIP_TCP || \
    !LWIP_UDP || !LWIP_IPV6_MLD || !LWIP_IPV6_SCOPES || IPV6_CUSTOM_SCOPES || \
    LWIP_SINGLE_NETIF || LWIP_IPV6_FORWARD || LWIP_IPV6_AUTOCONFIG || LWIP_STATS || \
    LWIP_TCP_TIMESTAMPS || LWIP_WND_SCALE || !LWIP_TIMERS || !LWIP_MULTICAST_TX_OPTIONS
#error "lwipopts.h was not applied"
#endif
#if !CHECKSUM_GEN_TCP || !CHECKSUM_GEN_UDP || !CHECKSUM_GEN_ICMP6 || \
    !CHECKSUM_CHECK_TCP || !CHECKSUM_CHECK_UDP || !CHECKSUM_CHECK_ICMP6
#error "checksums must be made and checked in software"
#endif
#if !defined(LWIP_HOOK_TCP_ISN) || !defined(LWIP_RAND) || defined(LWIP_RAND_FOR_FUZZ) || \
    defined(LWIP_NOASSERT)
#error "random numbers or assertions were replaced"
#endif

static atomic_flag claimed = ATOMIC_FLAG_INIT;
static atomic_int owned;
static pthread_t owner;

_Noreturn void aa_lwip_fail(void) {
    abort();
}

// lwIP has no way to refuse a number, so the only safe failure is to stop.
uint32_t aa_lwip_random(void) {
    uint32_t value;
    if (RAND_bytes((unsigned char *)&value, sizeof value) != 1) aa_lwip_fail();
    return value;
}

// Milliseconds. Wraps after 49 days, as lwIP expects.
u32_t sys_now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) aa_lwip_fail();
    return (u32_t)((uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000);
}

void aa_lwip_check_owner(void) {
    if (!atomic_load_explicit(&owned, memory_order_acquire) ||
        !pthread_equal(owner, pthread_self())) aa_lwip_fail();
}

int aa_lwip_init(void) {
    unsigned char probe[16];
    // First of all: the host's openssl.cnf could load foreign modules into this process.
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) return -1;
    if (RAND_bytes(probe, sizeof probe) != 1) return -1;
    if (atomic_flag_test_and_set(&claimed)) return -1;
    owner = pthread_self();
    atomic_store_explicit(&owned, 1, memory_order_release);
    lwip_init();
    return 0;
}
