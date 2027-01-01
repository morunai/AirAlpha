# Native builds

`make` builds the offline modules only. It needs no target files.

`make tls-aarch64` is opt-in. It compiles the six TLS modules and the same
offline modules into `$(BUILD)/tls-aarch64/libairalpha-tls.a`:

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
