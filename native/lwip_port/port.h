#ifndef AIRALPHA_LWIP_PORT_H
#define AIRALPHA_LWIP_PORT_H

// lwIP in this process, for IPv6 without the kernel's. Optional, see README.md.
//
// SINGLE OWNER. The thread that calls aa_lwip_init is the only one that may ever call an
// lwIP function. Most of them check this and abort, but not all: pbuf_* and mem_* do not.
// The owner also calls sys_check_timeouts at least as often as the time it returned.
//
// ABORTS THE PROCESS when random numbers or the monotonic clock fail after init, when
// another thread calls in, or when lwIP finds its own state broken. Going on would mean
// guessable connections or damaged memory.
//
// No interface is included. The caller adds a netif with its input and linkoutput.

// 0 on success. -1 if OpenSSL has no random numbers, which may be tried again, or if lwIP
// was started already. lwIP cannot be stopped, so this succeeds once per process.
int aa_lwip_init(void);
#endif
