# Native builds

`make` builds the offline modules only. It needs no target files. They include `mdns_input`,
which checks datagrams that a userspace IPv6 stack has already decoded and, unlike
`mdns_rx`, needs no system headers.

`make tls-aarch64` is opt-in. It compiles the seven TLS modules, `send_photo`,
`verified_source`, `endpoint_connect`, `endpoint_tls`, `endpoint_send`,
`photo_file`, `send_wait`, `mdns_rx` and the same offline modules into
`$(BUILD)/tls-aarch64/libairalpha-tls.a`. The `endpoint_connect`, `endpoint_tls` and
`endpoint_send` modules use POSIX sockets, `photo_file` uses POSIX files, `send_wait` uses
`poll` and the monotonic clock, and `mdns_rx` needs the system socket headers but makes no
socket calls. They are therefore only in this hosted build, not in `make`:

```sh
make tls-aarch64 BUILD=/abs/out \
    TLS_SYSROOT=/abs/sysroot \
    TLS_OPENSSL_INCLUDE=/abs/openssl/include \
    TLS_OPENSSL_LIB=/abs/openssl/lib
```

| Input | Must contain |
| --- | --- |
| `TLS_SYSROOT` | AArch64 glibc headers in `usr/include`, and `libc.so.6` |
| `TLS_OPENSSL_INCLUDE` | `openssl/*.h` from OpenSSL 3, configured for 64-bit Linux |
| `TLS_OPENSSL_LIB` | `libssl` and `libcrypto` from the same release, both `.so.3` or both `.a` |

All three are required and have no defaults. The build stops with an error if a
file is missing, a library is not AArch64 ELF, the header and `libcrypto`
versions differ, a header comes from anywhere else, or a symbol the modules
need is not provided. musl, Bionic and 32-bit targets are not supported.

These checks cannot tell whether the inputs match a particular camera. The
result is a static library. It is not linked, run or a camera executable.
After a failed run, ignore any library left by an earlier successful one.

## Reference shared library

`link_reference.py` is opt-in and not part of plain `make`. It links the 28 objects
from `make tls-aarch64` with static OpenSSL into a generic AArch64 glibc shared
library. This shows that the link closes against an older glibc. It needs
Python 3.9 or later and takes only existing files.

One command compiles everything and then links it. Every input is explicit, and
`BUILD` must be a new directory. `TLS_OPENSSL_LIB` must hold only the static libraries:

```sh
make -C native shared-aarch64 BUILD=/abs/new-directory \
    TLS_SYSROOT=/abs/sysroot \
    TLS_OPENSSL_INCLUDE=/abs/openssl/include \
    TLS_OPENSSL_LIB=/abs/openssl/lib \
    LINK_LLD=/abs/rust-lld \
    LINK_GLIBC_RUNTIME=/abs/glibc/lib \
    LINK_GLIBC_DEV=/abs/glibc/usr/lib \
    LINK_GCC_LIB=/abs/gcc/lib \
    LINK_MAX_GLIBC=2.24
```

The result is `BUILD/shared-aarch64/libairalpha-reference.so`, and its SHA-256 is
printed. The same inputs and tools should give the same bytes in any directory. To link
objects that exist already, run the script directly:

```sh
python3 native/link_reference.py \
    --lld /abs/rust-lld \
    --objects /abs/out/tls-aarch64 \
    --openssl-lib /abs/openssl/lib \
    --glibc-runtime /abs/glibc/lib \
    --glibc-dev /abs/glibc/usr/lib \
    --gcc-lib /abs/gcc/lib \
    --max-glibc 2.24 \
    --out /abs/new-directory
```

| Input | Must contain |
| --- | --- |
| `--objects` | Exactly the 28 `.o` files, built with headers from the same OpenSSL release |
| `--openssl-lib` | `libssl.a` and `libcrypto.a`, position-independent |
| `--glibc-runtime` | `libc`, `libpthread`, `libdl`, `libm` and the loader, named `libc.so.6` or `libc-2.N.so` and so on |
| `--glibc-dev` | `crti.o`, `crtn.o`, `libc_nonshared.a`, and `libpthread_nonshared.a` if the release has it |
| `--gcc-lib` | `crtbeginS.o`, `crtendS.o` and `libgcc.a` with the AArch64 outline atomics (GCC 10 or later) |

Directories may be the same. `--out` must not exist. A version script exports
only `aa_*`, reducing the risk of symbol collisions with other OpenSSL builds.
The script fails on unresolved strong symbols, text relocations, missing RELRO,
BIND_NOW or non-executable stack, any other export or dependency, or a glibc
symbol version above `--max-glibc`. A library that fails these checks keeps the
suffix `.unchecked`.

### With userspace IPv6 and AWDL

Add `LINK_LWIP=/abs/lwip`, the source described in [lwip_port/README.md](lwip_port/README.md),
and `LINK_AWDL=/abs/libairalpha_awdl.a`, built as in [awdl/README.md](awdl/README.md), to the
`make` command for one library that also has lwIP, its port, the AWDL node and the modules
that need them: `lwip_mdns`, `lwip_stream`, `lwip_connect`, `lwip_send`, `awdl_netif`, `awdl_ibss` and
`lwip_discover`. Both steps are then run:
`lwip_port/build.py --modules`, which also makes its own small library, and
`link_reference.py --lwip-objects`. Without both nothing changes.

`aa_lwip_send` is the way to send when the kernel has no IPv6. `aa_endpoint_send` and the
modules below it need a kernel socket. lwIP's own symbols are not exported.

The result has not been loaded or run. It has no camera entry point, and passing
does not show that it works on any particular device. The script does not check
that the objects and OpenSSL come from the same release.
