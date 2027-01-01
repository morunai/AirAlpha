# Optional userspace IPv6

This builds [lwIP](https://github.com/lwip-tcpip/lwip) with AirAlpha's own configuration,
for a target whose kernel has no usable IPv6. It is not part of `make`. lwIP itself is not
in this repository.

| lwIP | |
| --- | --- |
| Commit | `af676ca4fc19cdd4f2950a0ec3c8c2828ee7ef75`, 2026-12-04, a 2.2.2 development version and not a release |
| `src` git tree | `fb1791a6aaa6d7854387ffeb337986b37e7a83a8` |
| License | 3-clause BSD, `COPYING`. SHA-256 `ef4aac92e05e87cd1cdc140870ed52206ba03d4a7fe46c1e11d7ffa6c87d252b` |

Anyone who distributes a binary with lwIP must include the text of `COPYING`.

## Build

Unpack the GitHub archive of that commit anywhere outside the repository. The script refuses
any other or modified source. It runs only clang and lld, never an lwIP script or the result.
The link inputs are those of `link_reference.py`, see [BUILD.md](../BUILD.md).

```sh
python3 native/lwip_port/build.py \
    --lwip /abs/lwip \
    --sysroot /abs/sysroot \
    --openssl-include /abs/openssl/include \
    --openssl-lib /abs/openssl/lib \
    --lld /abs/rust-lld \
    --glibc-runtime /abs/glibc/lib \
    --glibc-dev /abs/glibc/usr/lib \
    --gcc-lib /abs/gcc/lib \
    --max-glibc 2.24 \
    --out /abs/new-directory
```

`--out` receives one object per source file and `libairalpha-lwip-reference.so`, which only
shows that the link closes. The script fails on a warning, a header from outside the inputs,
an import that is not on its list, or any failed check of `link_reference.py`. With `--modules`
it also compiles the modules that use lwIP, see "With userspace IPv6 and AWDL" in BUILD.md.

Code that includes lwIP headers needs `-I native/lwip_port -I lwip/src/include`.

## Use

`port.h` has the rules: one owner thread, and an abort instead of weak random numbers.

lwIP zones are netif indexes, not kernel interface indexes. Call `ip6_addr_assign_zone` on
every link-local address. With one netif, lwIP does not reject an address without a zone.

## Limits

- Compiled and linked only. It has never run on AArch64 and has sent no packet.
- There is no interface here. [awdl_netif.h](../awdl_netif.h) has one for AWDL, which still
  needs a radio backend.
- lwIP finds neighbours with NDP only and has no call to add a static one. The
  AWDL netif does not use NDP and derives the MAC address instead.
- Initial sequence numbers are random for each connection. Local ports only start at a
  random number and then count up.
- Received fragments are dropped, and datagrams larger than the MTU are not split.
- Router advertisements are not used for addresses, but are still parsed and can add a router.
- No TCP window scaling or timestamps. Pool sizes are estimates.
