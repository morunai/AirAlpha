#ifndef AIRALPHA_LWIP_CC_H
#define AIRALPHA_LWIP_CC_H
// lwIP compiler and platform definitions for AArch64 glibc. lwIP includes this itself.
#include <limits.h>
#include <stdint.h>
#include <sys/types.h>

#if !defined(__linux__) || !defined(__GLIBC__) || !defined(__aarch64__) || \
    __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this port is only for little-endian AArch64 Linux with glibc"
#endif

// Without this lwIP declares its own ssize_t, as int, when the includer is strict C11.
#ifndef SSIZE_MAX
#define SSIZE_MAX LONG_MAX
#endif
#define LWIP_NO_UNISTD_H 1
#define LWIP_NO_CTYPE_H 1 // no locale

// All of these are in port.c.
uint32_t aa_lwip_random(void);
void aa_lwip_check_owner(void);
_Noreturn void aa_lwip_fail(void);

#define LWIP_RAND() aa_lwip_random()

// Nothing is printed: lwIP would pull in printf, and packets come from strangers.
// A broken invariant ends the process instead of continuing with damaged state.
#define LWIP_PLATFORM_DIAG(x) do { } while (0)
#define LWIP_PLATFORM_ASSERT(x) aa_lwip_fail()
#endif
